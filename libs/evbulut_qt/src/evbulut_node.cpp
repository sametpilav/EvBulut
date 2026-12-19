#include "evbulut/qt/evbulut_node.hpp"

#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/core/platform_fs.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/protocol/transfer_session.hpp"
#include "evbulut/protocol/wire_codec.hpp"
#include "evbulut/qt/qt_file_block_store.hpp"
#include "evbulut/qt/qt_monotonic_clock.hpp"
#include "evbulut/qt/qt_tcp_transport.hpp"
#include "evbulut/qt/qt_udp_discovery.hpp"
#include "evbulut/security/noise_session.hpp"

#if defined(EVBULUT_QT_HAS_OPENSSL)
    #include "evbulut/crypto/openssl_crypto_provider.hpp"
#endif

#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QTcpSocket>
#include <QUuid>

#include <cstring>

namespace evbulut::qt {
namespace {

std::vector<std::uint8_t> serializeManifest(const TransferManifest& m) {
    std::vector<std::uint8_t> out;
    const std::size_t idLen = m.transferId.size();
    const std::size_t pathLen = m.relativePath.size();
    const std::size_t chunkBytes = m.chunks.size() * (8 + 8 + 4 + CryptoConstants::kHashBytes);
    out.reserve(2 + idLen + 2 + pathLen + 8 + CryptoConstants::kHashBytes + 4 + chunkBytes);

    std::array<std::uint8_t, 8> tmp{};
    wire_le::writeU16(tmp.data(), static_cast<std::uint16_t>(idLen));
    out.insert(out.end(), tmp.begin(), tmp.begin() + 2);
    out.insert(out.end(), m.transferId.begin(), m.transferId.end());

    wire_le::writeU16(tmp.data(), static_cast<std::uint16_t>(pathLen));
    out.insert(out.end(), tmp.begin(), tmp.begin() + 2);
    out.insert(out.end(), m.relativePath.begin(), m.relativePath.end());

    wire_le::writeU64(tmp.data(), m.totalBytes);
    out.insert(out.end(), tmp.begin(), tmp.begin() + 8);
    out.insert(out.end(), m.merkleRoot.begin(), m.merkleRoot.end());

    wire_le::writeU32(tmp.data(), static_cast<std::uint32_t>(m.chunks.size()));
    out.insert(out.end(), tmp.begin(), tmp.begin() + 4);

    for (const auto& c : m.chunks) {
        wire_le::writeU64(tmp.data(), c.index);
        out.insert(out.end(), tmp.begin(), tmp.begin() + 8);
        wire_le::writeU64(tmp.data(), c.offset);
        out.insert(out.end(), tmp.begin(), tmp.begin() + 8);
        wire_le::writeU32(tmp.data(), c.length);
        out.insert(out.end(), tmp.begin(), tmp.begin() + 4);
        out.insert(out.end(), c.hash.begin(), c.hash.end());
    }
    return out;
}

Result<TransferManifest> deserializeManifest(std::span<const std::uint8_t> data) {
    TransferManifest m{};
    std::size_t off = 0;
    if (data.size() < 2) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput, "Manifest truncated");
    }
    const std::uint16_t idLen = wire_le::readU16(data.data() + off);
    off += 2;
    if (off + idLen + 2 > data.size()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput, "Manifest id truncated");
    }
    m.transferId.assign(reinterpret_cast<const char*>(data.data() + off), idLen);
    off += idLen;

    const std::uint16_t pathLen = wire_le::readU16(data.data() + off);
    off += 2;
    if (off + pathLen + 8 + CryptoConstants::kHashBytes + 4 > data.size()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput, "Manifest path truncated");
    }
    m.relativePath.assign(reinterpret_cast<const char*>(data.data() + off), pathLen);
    off += pathLen;

    m.totalBytes = wire_le::readU64(data.data() + off);
    off += 8;
    std::memcpy(m.merkleRoot.data(), data.data() + off, m.merkleRoot.size());
    off += m.merkleRoot.size();

    const std::uint32_t count = wire_le::readU32(data.data() + off);
    off += 4;
    if (count > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "Manifest chunk count exceeds policy cap");
    }

    constexpr std::size_t kEntryBytes = 8 + 8 + 4 + CryptoConstants::kHashBytes;
    if (data.size() < off + (static_cast<std::size_t>(count) * kEntryBytes)) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput, "Manifest entries truncated");
    }
    m.chunks.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        ChunkDescriptor c{};
        c.index = wire_le::readU64(data.data() + off);
        off += 8;
        c.offset = wire_le::readU64(data.data() + off);
        off += 8;
        c.length = wire_le::readU32(data.data() + off);
        off += 4;
        std::memcpy(c.hash.data(), data.data() + off, c.hash.size());
        off += c.hash.size();
        m.chunks.push_back(c);
    }
    return m;
}

SignKeyPair cloneSignKeyPair(const SignKeyPair& src, SecureWipeFn wipe) {
    SignKeyPair copy{};
    copy.publicKey = src.publicKey;
    copy.privateKey = SecretBytes(src.privateKey.span(), wipe);
    return copy;
}

class QtTransferObserver final : public ITransferObserver {
public:
    explicit QtTransferObserver(TransferHandle* handle) : handle_(handle) {}
    void onStateChanged(TransferState state) override {
        if (handle_) {
            handle_->setState(state);
        }
    }
    void onProgress(const TransferProgress& progress) override {
        if (handle_) {
            handle_->setProgress(progress);
        }
    }
    void onError(const Error& error) override {
        if (handle_) {
            handle_->fail(error);
        }
    }
private:
    TransferHandle* handle_;
};

} // namespace

struct EvBulutNode::Impl {
    std::unique_ptr<ICryptoProvider> crypto;
    SignKeyPair identity;
    QtMonotonicClock clock;
    FastCdcChunker chunker;
    std::unique_ptr<QUdpDiscoveryAdapter> discovery;
};

EvBulutNode::EvBulutNode(NodeConfig config,
                         std::unique_ptr<ICryptoProvider> crypto,
                         QObject* parent)
    : QObject(parent),
      impl_(std::make_unique<Impl>()),
      config_(std::move(config)) {
    qRegisterMetaType<evbulut::PeerInfo>();
    qRegisterMetaType<evbulut::TransferState>();
    qRegisterMetaType<evbulut::TransferProgress>();
    if (crypto) {
        impl_->crypto = std::move(crypto);
    } else {
#if defined(EVBULUT_QT_HAS_OPENSSL)
        impl_->crypto = std::make_unique<evbulut::crypto::OpenSslCryptoProvider>();
#endif
    }
    if (impl_->crypto) {
        auto idRes = impl_->crypto->generateEd25519KeyPair();
        if (idRes) {
            impl_->identity = std::move(idRes.value());
        }
    }
    connect(&server_, &QTcpServer::newConnection, this, &EvBulutNode::onNewConnection);
}

EvBulutNode::~EvBulutNode() {
    stop();
}

Result<void> EvBulutNode::start() {
    if (running_) {
        return Result<void>::ok();
    }
    if (!impl_->crypto) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "No crypto provider configured");
    }

    if (!server_.listen(QHostAddress::Any, config_.transferPort)) {
        return Error::make(ErrorCategory::Transport, ErrorCode::ConnectionFailed,
                           server_.errorString().toStdString());
    }

    if (config_.enableDiscovery) {
        impl_->discovery = std::make_unique<QUdpDiscoveryAdapter>(
            *impl_->crypto, impl_->identity, config_.discoveryPort, this);

        PeerInfo local{};
        local.displayName = config_.deviceName.toStdString();
        local.transferPort = server_.serverPort();
        local.platform = platform_fs::currentPlatformName();
        local.identityKey = impl_->identity.publicKey;

        auto discRes = impl_->discovery->start(
            local,
            [this](const PeerInfo& peer) {
                peers_[peer.peerId] = peer;
                emit peerDiscovered(peer);
            },
            [this](const std::string& peerId) {
                peers_.erase(peerId);
                emit peerLost(QString::fromStdString(peerId));
            });
        if (!discRes) {
            emit errorOccurred(QString::fromStdString(discRes.error().message));
        }
    }

    running_ = true;
    return Result<void>::ok();
}

void EvBulutNode::stop() {
    if (!running_) {
        return;
    }
    running_ = false;
    if (impl_->discovery) {
        impl_->discovery->stop();
        impl_->discovery.reset();
    }
    server_.close();
    peers_.clear();
}

std::uint16_t EvBulutNode::listeningPort() const noexcept {
    return server_.serverPort();
}

std::vector<PeerInfo> EvBulutNode::discoveredPeers() const {
    std::vector<PeerInfo> out;
    out.reserve(peers_.size());
    for (const auto& [id, info] : peers_) {
        (void)id;
        out.push_back(info);
    }
    return out;
}

void EvBulutNode::onNewConnection() {
    while (QTcpSocket* sock = server_.nextPendingConnection()) {
        struct RxContext {
            std::unique_ptr<NoiseSession> noise;
            std::unique_ptr<QtFileBlockStore> store;
            std::unique_ptr<TransferSession> session;
            std::unique_ptr<QtTransferObserver> observer;
            TransferHandle* handle{nullptr};
            QTcpTransportAdapter* transport{nullptr};
            bool accepted{false};
            TransferManifest pendingOffer{};
            std::uint64_t receivedChunks{0};
        };

        auto ctx = std::make_shared<RxContext>();
        ctx->noise = std::make_unique<NoiseSession>(
            HandshakeRole::Responder,
            *impl_->crypto,
            cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
            &impl_->clock);

        auto* transport = new QTcpTransportAdapter(
            sock,
            [this, ctx](std::span<const std::uint8_t> rawFrame) {
                auto decoded = decodeFrame(rawFrame);
                if (!decoded) {
                    if (ctx->transport) {
                        ctx->transport->close();
                    }
                    return;
                }
                const auto& hdr = decoded.value().header;
                const auto payload = decoded.value().payload;

                if (hdr.type == FrameType::HandshakeInit) {
                    auto msg2 = ctx->noise->handleInitiatorHelloAndReply(payload);
                    if (!msg2) {
                        ctx->transport->close();
                        return;
                    }
                    FrameHeader replyHdr{};
                    replyHdr.type = FrameType::HandshakeResp;
                    auto wire = encodeFrame(replyHdr, msg2.value());
                    if (wire) {
                        (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
                    }
                    return;
                }

                if (hdr.type == FrameType::HandshakeFinish) {
                    auto fin = ctx->noise->handleInitiatorFinish(payload);
                    if (!fin) {
                        ctx->transport->close();
                    }
                    return;
                }

                if (hdr.type == FrameType::OfferManifest && ctx->noise->isEstablished()) {
                    auto offerRes = deserializeManifest(payload);
                    if (!offerRes) {
                        ctx->transport->close();
                        return;
                    }
                    ctx->pendingOffer = std::move(offerRes.value());

                    const QString txId = QString::fromStdString(ctx->pendingOffer.transferId);
                    const QString relPath = QString::fromStdString(ctx->pendingOffer.relativePath);
                    const QString sas = QString::fromStdString(ctx->noise->verificationCode());

                    auto* offer = new IncomingTransfer(
                        txId, relPath, ctx->pendingOffer.totalBytes, sas,
                        [this, ctx](const QString& targetDir) -> TransferHandle* {
                            ctx->handle = new TransferHandle(
                                QString::fromStdString(ctx->pendingOffer.transferId),
                                QString::fromStdString(ctx->noise->verificationCode()),
                                this);
                            ctx->observer = std::make_unique<QtTransferObserver>(ctx->handle);
                            ctx->store = std::make_unique<QtFileBlockStore>(
                                std::filesystem::path(targetDir.toStdString()));
                            ctx->session = std::make_unique<TransferSession>(
                                ctx->pendingOffer.transferId,
                                *impl_->crypto,
                                *ctx->store,
                                impl_->chunker,
                                impl_->clock,
                                nullptr,
                                ctx->observer.get());
                            auto prep = ctx->session->prepareReceiver(ctx->pendingOffer);
                            if (!prep) {
                                ctx->handle->fail(prep.error());
                                ctx->transport->close();
                                return ctx->handle;
                            }
                            ctx->accepted = true;
                            // Notify sender to begin streaming chunks
                            FrameHeader ackHdr{};
                            ackHdr.type = FrameType::ChunkAck;
                            auto ackFrame = encodeFrame(ackHdr, {});
                            if (ackFrame) {
                                (void)ctx->transport->sendFrame(StreamId{0}, ackFrame.value());
                            }
                            return ctx->handle;
                        },
                        [ctx]() {
                            FrameHeader cancelHdr{};
                            cancelHdr.type = FrameType::ControlCancel;
                            auto wire = encodeFrame(cancelHdr, {});
                            if (wire && ctx->transport) {
                                (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
                            }
                            if (ctx->transport) {
                                ctx->transport->close();
                            }
                        },
                        this);
                    emit incomingOffer(offer);
                    return;
                }

                if (hdr.type == FrameType::ChunkData && ctx->accepted && ctx->session) {
                    auto rxRes = ctx->session->receiveChunkPacket(rawFrame, *ctx->noise);
                    if (!rxRes) {
                        if (ctx->handle) {
                            ctx->handle->fail(rxRes.error());
                        }
                        ctx->transport->close();
                        return;
                    }
                    ctx->receivedChunks += 1ULL;
                    if (ctx->receivedChunks >= ctx->pendingOffer.chunks.size()) {
                        auto finRes = ctx->session->finalizeReceiver();
                        if (!finRes && ctx->handle) {
                            ctx->handle->fail(finRes.error());
                        }
                        FrameHeader doneHdr{};
                        doneHdr.type = FrameType::ControlComplete;
                        auto doneWire = encodeFrame(doneHdr, {});
                        if (doneWire) {
                            (void)ctx->transport->sendFrame(StreamId{0}, doneWire.value());
                        }
                    }
                }
            },
            nullptr,
            this);
        ctx->transport = transport;
    }
}

TransferHandle* EvBulutNode::sendFile(const QString& peerId, const QString& localFilePath) {
    const auto it = peers_.find(peerId.toStdString());
    if (it == peers_.end()) {
        auto* failedHandle = new TransferHandle({}, {}, this);
        failedHandle->fail(Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                                       "Peer not found in discovery cache"));
        return failedHandle;
    }
    return sendFileToEndpoint(QString::fromStdString(it->second.address),
                              it->second.transferPort,
                              localFilePath);
}

TransferHandle* EvBulutNode::sendFileToEndpoint(const QString& host,
                                                std::uint16_t port,
                                                const QString& localFilePath,
                                                const QString& wireRelativePath) {
    const QString txId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto* handle = new TransferHandle(txId, {}, this);

    QFile file(localFilePath);
    if (!file.open(QIODevice::ReadOnly)) {
        handle->fail(Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                                 file.errorString().toStdString()));
        return handle;
    }
    const QByteArray fileBytes = file.readAll();
    file.close();

    const QString relPath = wireRelativePath.isEmpty()
                                ? QFileInfo(localFilePath).fileName()
                                : wireRelativePath;

    struct TxContext {
        std::vector<std::uint8_t> data;
        std::unique_ptr<NoiseSession> noise;
        std::unique_ptr<QtFileBlockStore> dummyStore;
        std::unique_ptr<TransferSession> session;
        std::unique_ptr<QtTransferObserver> observer;
        TransferManifest manifest{};
        QTcpTransportAdapter* transport{nullptr};
        TransferHandle* handle{nullptr};
    };

    auto ctx = std::make_shared<TxContext>();
    ctx->handle = handle;
    ctx->data.assign(reinterpret_cast<const std::uint8_t*>(fileBytes.constData()),
                     reinterpret_cast<const std::uint8_t*>(fileBytes.constData()) + fileBytes.size());
    ctx->noise = std::make_unique<NoiseSession>(
        HandshakeRole::Initiator,
        *impl_->crypto,
        cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
        &impl_->clock);
    ctx->dummyStore = std::make_unique<QtFileBlockStore>(std::filesystem::path("."));
    ctx->observer = std::make_unique<QtTransferObserver>(handle);
    ctx->session = std::make_unique<TransferSession>(
        txId.toStdString(),
        *impl_->crypto,
        *ctx->dummyStore,
        impl_->chunker,
        impl_->clock,
        nullptr,
        ctx->observer.get());

    auto prep = ctx->session->prepareSender(relPath.toStdString(), ctx->data);
    if (!prep) {
        handle->fail(prep.error());
        return handle;
    }
    ctx->manifest = std::move(prep.value());

    handle->setControlCallbacks(
        [ctx]() { if (ctx->session) ctx->session->pause(); },
        [ctx]() { if (ctx->session) ctx->session->resume(); },
        [ctx]() {
            if (ctx->session) ctx->session->cancel();
            if (ctx->transport) ctx->transport->close();
        });

    auto* sock = new QTcpSocket(this);
    auto* transport = new QTcpTransportAdapter(
        sock,
        [ctx](std::span<const std::uint8_t> rawFrame) {
            auto decoded = decodeFrame(rawFrame);
            if (!decoded) {
                return;
            }
            const auto& hdr = decoded.value().header;
            const auto payload = decoded.value().payload;

            if (hdr.type == FrameType::HandshakeResp) {
                auto msg3 = ctx->noise->handleResponderReplyAndFinish(payload);
                if (!msg3) {
                    ctx->handle->fail(msg3.error());
                    ctx->transport->close();
                    return;
                }
                ctx->handle->setVerificationCode(
                    QString::fromStdString(ctx->noise->verificationCode()));

                FrameHeader finHdr{};
                finHdr.type = FrameType::HandshakeFinish;
                auto finWire = encodeFrame(finHdr, msg3.value());
                if (finWire) {
                    (void)ctx->transport->sendFrame(StreamId{0}, finWire.value());
                }

                // Send manifest offer immediately after Noise_XX finishes
                FrameHeader offerHdr{};
                offerHdr.type = FrameType::OfferManifest;
                const auto manifestBytes = serializeManifest(ctx->manifest);
                auto offerWire = encodeFrame(offerHdr, manifestBytes);
                if (offerWire) {
                    (void)ctx->transport->sendFrame(StreamId{0}, offerWire.value());
                }
                return;
            }

            if (hdr.type == FrameType::ChunkAck) {
                // Receiver accepted offer: stream encrypted, Merkle-proven chunks
                for (const auto& chunk : ctx->manifest.chunks) {
                    const std::span<const std::uint8_t> slice(
                        ctx->data.data() + chunk.offset, chunk.length);
                    auto pkt = ctx->session->buildChunkPacket(
                        chunk.index, slice, *ctx->noise, StreamId{1});
                    if (!pkt) {
                        ctx->handle->fail(pkt.error());
                        ctx->transport->close();
                        return;
                    }
                    auto sendRes = ctx->transport->sendFrame(StreamId{1}, pkt.value());
                    if (!sendRes) {
                        ctx->handle->fail(sendRes.error());
                        ctx->transport->close();
                        return;
                    }
                }
                return;
            }

            if (hdr.type == FrameType::ControlComplete) {
                ctx->handle->setState(TransferState::Completed);
                ctx->transport->close();
                return;
            }

            if (hdr.type == FrameType::ControlCancel) {
                ctx->handle->setState(TransferState::Cancelled);
                ctx->transport->close();
            }
        },
        nullptr,
        this);
    ctx->transport = transport;

    connect(sock, &QTcpSocket::connected, this, [ctx]() {
        auto msg1 = ctx->noise->createInitiatorHello();
        if (!msg1) {
            ctx->handle->fail(msg1.error());
            ctx->transport->close();
            return;
        }
        FrameHeader hdr{};
        hdr.type = FrameType::HandshakeInit;
        auto wire = encodeFrame(hdr, msg1.value());
        if (wire) {
            (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
        }
    });

    sock->connectToHost(host, port);
    return handle;
}

} // namespace evbulut::qt
