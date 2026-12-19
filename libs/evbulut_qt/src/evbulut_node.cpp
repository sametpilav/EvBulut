#include "evbulut/qt/evbulut_node.hpp"

#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/core/platform_fs.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/protocol/manifest_codec.hpp"
#include "evbulut/protocol/transfer_session.hpp"
#include "evbulut/protocol/wire_codec.hpp"
#include "evbulut/qt/folder_scanner.hpp"
#include "evbulut/qt/qt_file_block_store.hpp"
#include "evbulut/qt/qt_file_byte_source.hpp"
#include "evbulut/qt/qt_monotonic_clock.hpp"
#include "evbulut/qt/qt_tcp_transport.hpp"
#include "evbulut/qt/qt_udp_discovery.hpp"
#include "evbulut/security/noise_session.hpp"

#if defined(EVBULUT_QT_HAS_OPENSSL)
    #include "evbulut/crypto/openssl_crypto_provider.hpp"
#endif

#if defined(EVBULUT_QT_HAS_ZSTD)
    #include "evbulut/compress/zstd_compression_codec.hpp"
#endif

#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QTcpSocket>
#include <QUuid>

#include <filesystem>

namespace evbulut::qt {
namespace {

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

void sendOfferForFile(std::shared_ptr<QtFileByteSource> source,
                      std::shared_ptr<TransferSession> session,
                      const std::string& wireRelPath,
                      const QString& localPath,
                      std::size_t readBufBytes,
                      QTcpTransportAdapter* transport,
                      TransferHandle* handle,
                      TransferManifest& outManifest) {
    auto openRes = source->open(localPath);
    if (!openRes) {
        if (handle) handle->fail(openRes.error());
        if (transport) transport->close();
        return;
    }
    auto prep = session->prepareSenderFromStream(wireRelPath, *source, readBufBytes);
    if (!prep) {
        if (handle) handle->fail(prep.error());
        if (transport) transport->close();
        return;
    }
    outManifest = std::move(prep.value());

    auto serRes = serializeTransferManifest(outManifest);
    if (!serRes) {
        if (handle) handle->fail(serRes.error());
        if (transport) transport->close();
        return;
    }
    FrameHeader hdr{};
    hdr.type = FrameType::OfferManifest;
    auto wire = encodeFrame(hdr, serRes.value());
    if (wire && transport) {
        (void)transport->sendFrame(StreamId{0}, wire.value());
    }
}

void streamMissingChunks(const std::vector<std::uint64_t>& missingIndices,
                         const TransferManifest& manifest,
                         QtFileByteSource& source,
                         TransferSession& session,
                         NoiseSession& noise,
                         QTcpTransportAdapter* transport,
                         TransferHandle* handle) {
    std::vector<std::uint8_t> chunkBuf;
    for (const std::uint64_t idx : missingIndices) {
        if (idx >= manifest.chunks.size()) {
            if (handle) {
                handle->fail(Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                                         "Peer requested out-of-range chunk index"));
            }
            if (transport) transport->close();
            return;
        }
        const auto& chunk = manifest.chunks[static_cast<std::size_t>(idx)];
        chunkBuf.resize(chunk.length);
        auto readRes = source.readAt(chunk.offset, chunkBuf);
        if (!readRes || readRes.value() != chunk.length) {
            if (handle) {
                handle->fail(Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                                         "Failed streaming chunk from source file"));
            }
            if (transport) transport->close();
            return;
        }
        auto pkt = session.buildChunkPacket(chunk.index, chunkBuf, noise, StreamId{1});
        if (!pkt) {
            if (handle) handle->fail(pkt.error());
            if (transport) transport->close();
            return;
        }
        auto sendRes = transport->sendFrame(StreamId{1}, pkt.value());
        if (!sendRes) {
            if (handle) handle->fail(sendRes.error());
            if (transport) transport->close();
            return;
        }
    }
}

} // namespace

struct EvBulutNode::Impl {
    std::unique_ptr<ICryptoProvider> crypto;
    std::unique_ptr<ICompressionCodec> compressor;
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
#if defined(EVBULUT_QT_HAS_ZSTD)
    if (config_.enableCompression) {
        impl_->compressor = std::make_unique<evbulut::compress::ZstdCompressionCodec>();
    }
#endif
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
            std::optional<LocalChunkIndex> dedupIndex{};
            TransferHandle* handle{nullptr};
            QTcpTransportAdapter* transport{nullptr};
            QString acceptedTargetDir{};
            bool isBundle{false};
            bool accepted{false};
            BundleManifest bundle{};
            std::size_t bundleFilesDone{0};
            TransferManifest pendingOffer{};
            std::uint64_t expectedWireChunks{0};
            std::uint64_t receivedWireChunks{0};
        };

        auto ctx = std::make_shared<RxContext>();
        ctx->noise = std::make_unique<NoiseSession>(
            HandshakeRole::Responder,
            *impl_->crypto,
            cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
            &impl_->clock);

        auto startReceivingCurrentFile = [this, ctx](const QString& targetDir) {
            if (!ctx->store) {
                ctx->store = std::make_unique<QtFileBlockStore>(
                    std::filesystem::path(targetDir.toStdString()),
                    config_.caseCollisionPolicy);
            }
            if (config_.enableDeltaDedup && !ctx->dedupIndex.has_value()) {
                ctx->dedupIndex = ctx->store->buildLocalDedupIndex(impl_->chunker, *impl_->crypto);
            }
            if (!ctx->handle) {
                ctx->handle = new TransferHandle(
                    QString::fromStdString(ctx->isBundle ? ctx->bundle.bundleId : ctx->pendingOffer.transferId),
                    QString::fromStdString(ctx->noise->verificationCode()),
                    this);
                ctx->observer = std::make_unique<QtTransferObserver>(ctx->handle);
            }

            // Ensure empty directories exist for bundle transfers safely inside root
            if (ctx->isBundle && ctx->bundleFilesDone == 0) {
                const std::filesystem::path rootPath(targetDir.toStdString());
                std::error_code ec;
                std::filesystem::create_directories(rootPath, ec);
                for (const auto& relDir : ctx->bundle.directories) {
                    auto safeDir = resolveSafelyInsideRoot(rootPath, relDir);
                    if (safeDir) {
                        std::filesystem::create_directories(safeDir.value(), ec);
                    }
                }
            }

            ctx->session = std::make_unique<TransferSession>(
                ctx->pendingOffer.transferId,
                *impl_->crypto,
                *ctx->store,
                impl_->chunker,
                impl_->clock,
                impl_->compressor.get(),
                ctx->isBundle ? nullptr : ctx->observer.get());

            // Zero-trust resume check: load .evbjournal & re-verify persisted chunks on disk
            const auto existingJournal = ctx->store->tryLoadJournalForOffer(
                ctx->pendingOffer, *impl_->crypto);

            auto missingRes = ctx->session->prepareReceiver(
                ctx->pendingOffer,
                existingJournal.has_value() ? &(*existingJournal) : nullptr);
            if (!missingRes) {
                ctx->handle->fail(missingRes.error());
                ctx->transport->close();
                return;
            }

            // Persist journal periodically & on pause/shutdown atomically
            const std::string txId = ctx->pendingOffer.transferId;
            ctx->session->setJournalFlushCallback(
                [store = ctx->store.get(), txId](const TransferJournal& j) {
                    (void)store->saveJournalAtomic(txId, j);
                },
                config_.journalFlushChunkInterval);

            // Apply cross-file local delta deduplication inside target directory
            if (ctx->dedupIndex.has_value()) {
                std::vector<std::uint8_t> buf;
                for (const std::uint64_t idx : missingRes.value()) {
                    const auto& c = ctx->pendingOffer.chunks[static_cast<std::size_t>(idx)];
                    const auto ref = ctx->dedupIndex->find(c.hash);
                    if (!ref.has_value() || ref->length != c.length) {
                        continue;
                    }
                    QtFileByteSource src;
                    if (!src.open(QString::fromStdString(ref->filePath.string()))) {
                        continue;
                    }
                    buf.resize(c.length);
                    auto r = src.readAt(ref->offset, buf);
                    if (r && r.value() == c.length) {
                        (void)ctx->session->applyVerifiedLocalChunk(idx, buf);
                    }
                }
            }

            ctx->accepted = true;
            ctx->receivedWireChunks = 0;

            const auto deltaMsg = ctx->session->buildDeltaBitmap();
            const auto missingAfterDedup = ctx->session->journal()->missingChunkIndices();
            ctx->expectedWireChunks = missingAfterDedup.size();

            // Persist updated journal (in case dedup populated chunks)
            ctx->session->flushJournalNow();

            // If all chunks already present/deduplicated/resumed, commit immediately!
            if (ctx->expectedWireChunks == 0) {
                auto deltaBytes = serializeDeltaBitmap(deltaMsg);
                if (deltaBytes) {
                    FrameHeader dHdr{};
                    dHdr.type = FrameType::DeltaBitmap;
                    auto dWire = encodeFrame(dHdr, deltaBytes.value());
                    if (dWire) (void)ctx->transport->sendFrame(StreamId{0}, dWire.value());
                }
                auto finRes = ctx->session->finalizeReceiver();
                if (!finRes) {
                    ctx->handle->fail(finRes.error());
                    ctx->transport->close();
                    return;
                }
                FrameHeader doneHdr{};
                doneHdr.type = FrameType::ControlComplete;
                auto doneWire = encodeFrame(doneHdr, {});
                if (doneWire) (void)ctx->transport->sendFrame(StreamId{0}, doneWire.value());
                if (ctx->isBundle) {
                    ctx->bundleFilesDone += 1U;
                }
                return;
            }

            auto deltaBytes = serializeDeltaBitmap(deltaMsg);
            if (!deltaBytes) {
                ctx->handle->fail(deltaBytes.error());
                ctx->transport->close();
                return;
            }
            FrameHeader deltaHdr{};
            deltaHdr.type = FrameType::DeltaBitmap;
            auto deltaWire = encodeFrame(deltaHdr, deltaBytes.value());
            if (deltaWire) {
                (void)ctx->transport->sendFrame(StreamId{0}, deltaWire.value());
            }
        };

        auto* transport = new QTcpTransportAdapter(
            sock,
            [this, ctx, startReceivingCurrentFile](std::span<const std::uint8_t> rawFrame) {
                auto decoded = decodeFrame(rawFrame);
                if (!decoded) {
                    if (ctx->transport) ctx->transport->close();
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
                    if (wire) (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
                    return;
                }

                if (hdr.type == FrameType::HandshakeFinish) {
                    if (!ctx->noise->handleInitiatorFinish(payload)) {
                        ctx->transport->close();
                    }
                    return;
                }

                if (hdr.type == FrameType::BundleOffer && ctx->noise->isEstablished()) {
                    auto bundleRes = deserializeBundleManifest(payload);
                    if (!bundleRes) {
                        ctx->transport->close();
                        return;
                    }
                    ctx->isBundle = true;
                    ctx->bundle = std::move(bundleRes.value());
                    ctx->bundleFilesDone = 0;

                    auto* offer = new IncomingTransfer(
                        QString::fromStdString(ctx->bundle.bundleId),
                        QString::fromStdString(ctx->bundle.rootName),
                        ctx->bundle.totalBytes,
                        QString::fromStdString(ctx->noise->verificationCode()),
                        [this, ctx](const QString& targetDir) -> TransferHandle* {
                            ctx->acceptedTargetDir = targetDir;
                            ctx->store = std::make_unique<QtFileBlockStore>(
                                std::filesystem::path(targetDir.toStdString()),
                                config_.caseCollisionPolicy);
                            // Create all bundle directories (including empty ones) immediately
                            const std::filesystem::path rootPath(targetDir.toStdString());
                            std::error_code ec;
                            std::filesystem::create_directories(rootPath, ec);
                            for (const auto& relDir : ctx->bundle.directories) {
                                auto safeDir = resolveSafelyInsideRoot(rootPath, relDir);
                                if (safeDir) {
                                    std::filesystem::create_directories(safeDir.value(), ec);
                                }
                            }
                            ctx->handle = new TransferHandle(
                                QString::fromStdString(ctx->bundle.bundleId),
                                QString::fromStdString(ctx->noise->verificationCode()),
                                this);
                            ctx->observer = std::make_unique<QtTransferObserver>(ctx->handle);
                            ctx->accepted = true;

                            FrameHeader ackHdr{};
                            ackHdr.type = FrameType::ChunkAck;
                            auto ackWire = encodeFrame(ackHdr, {});
                            if (ackWire) (void)ctx->transport->sendFrame(StreamId{0}, ackWire.value());
                            return ctx->handle;
                        },
                        [ctx]() {
                            FrameHeader cancelHdr{};
                            cancelHdr.type = FrameType::ControlCancel;
                            auto wire = encodeFrame(cancelHdr, {});
                            if (wire && ctx->transport) (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
                            if (ctx->transport) ctx->transport->close();
                        },
                        this);
                    emit incomingOffer(offer);
                    return;
                }

                if (hdr.type == FrameType::OfferManifest && ctx->noise->isEstablished()) {
                    auto offerRes = deserializeTransferManifest(payload);
                    if (!offerRes) {
                        ctx->transport->close();
                        return;
                    }
                    ctx->pendingOffer = std::move(offerRes.value());

                    if (ctx->isBundle && ctx->accepted && !ctx->acceptedTargetDir.isEmpty()) {
                        startReceivingCurrentFile(ctx->acceptedTargetDir);
                        return;
                    }

                    auto* offer = new IncomingTransfer(
                        QString::fromStdString(ctx->pendingOffer.transferId),
                        QString::fromStdString(ctx->pendingOffer.relativePath),
                        ctx->pendingOffer.totalBytes,
                        QString::fromStdString(ctx->noise->verificationCode()),
                        [ctx, startReceivingCurrentFile](const QString& targetDir) -> TransferHandle* {
                            ctx->acceptedTargetDir = targetDir;
                            startReceivingCurrentFile(targetDir);
                            return ctx->handle;
                        },
                        [ctx]() {
                            FrameHeader cancelHdr{};
                            cancelHdr.type = FrameType::ControlCancel;
                            auto wire = encodeFrame(cancelHdr, {});
                            if (wire && ctx->transport) (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
                            if (ctx->transport) ctx->transport->close();
                        },
                        this);
                    emit incomingOffer(offer);
                    return;
                }

                if (hdr.type == FrameType::ChunkData && ctx->accepted && ctx->session) {
                    auto rxRes = ctx->session->receiveChunkPacket(rawFrame, *ctx->noise);
                    if (!rxRes) {
                        if (ctx->handle) ctx->handle->fail(rxRes.error());
                        ctx->transport->close();
                        return;
                    }
                    ctx->receivedWireChunks += 1ULL;
                    if (ctx->receivedWireChunks >= ctx->expectedWireChunks) {
                        auto finRes = ctx->session->finalizeReceiver();
                        if (!finRes) {
                            if (ctx->handle) ctx->handle->fail(finRes.error());
                            ctx->transport->close();
                            return;
                        }
                        FrameHeader doneHdr{};
                        doneHdr.type = FrameType::ControlComplete;
                        auto doneWire = encodeFrame(doneHdr, {});
                        if (doneWire) (void)ctx->transport->sendFrame(StreamId{0}, doneWire.value());

                        if (ctx->isBundle) {
                            ctx->bundleFilesDone += 1U;
                        }
                    }
                    return;
                }

                if (hdr.type == FrameType::BundleComplete && ctx->isBundle && ctx->handle) {
                    ctx->handle->setState(TransferState::Completed);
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

TransferHandle* EvBulutNode::sendPath(const QString& peerId, const QString& localPath) {
    const auto it = peers_.find(peerId.toStdString());
    if (it == peers_.end()) {
        auto* failedHandle = new TransferHandle({}, {}, this);
        failedHandle->fail(Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                                       "Peer not found in discovery cache"));
        return failedHandle;
    }
    return sendPathToEndpoint(QString::fromStdString(it->second.address),
                              it->second.transferPort,
                              localPath);
}

TransferHandle* EvBulutNode::sendFileToEndpoint(const QString& host,
                                                std::uint16_t port,
                                                const QString& localFilePath,
                                                const QString& wireRelativePath) {
    const QString txId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto* handle = new TransferHandle(txId, {}, this);

    QFileInfo info(localFilePath);
    if (!info.exists() || !info.isFile()) {
        handle->fail(Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                                 "Source file does not exist"));
        return handle;
    }

    const std::string relPath = (wireRelativePath.isEmpty() ? info.fileName() : wireRelativePath).toStdString();

    struct TxContext {
        QString localPath{};
        std::string wirePath{};
        std::shared_ptr<QtFileByteSource> source;
        std::unique_ptr<NoiseSession> noise;
        std::unique_ptr<QtFileBlockStore> dummyStore;
        std::shared_ptr<TransferSession> session;
        std::unique_ptr<QtTransferObserver> observer;
        TransferManifest manifest{};
        QTcpTransportAdapter* transport{nullptr};
        TransferHandle* handle{nullptr};
    };

    auto ctx = std::make_shared<TxContext>();
    ctx->localPath = localFilePath;
    ctx->wirePath = relPath;
    ctx->handle = handle;
    ctx->source = std::make_shared<QtFileByteSource>();
    ctx->noise = std::make_unique<NoiseSession>(
        HandshakeRole::Initiator,
        *impl_->crypto,
        cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
        &impl_->clock);
    ctx->dummyStore = std::make_unique<QtFileBlockStore>(std::filesystem::path("."));
    ctx->observer = std::make_unique<QtTransferObserver>(handle);
    ctx->session = std::make_shared<TransferSession>(
        txId.toStdString(),
        *impl_->crypto,
        *ctx->dummyStore,
        impl_->chunker,
        impl_->clock,
        impl_->compressor.get(),
        ctx->observer.get());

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
        [this, ctx](std::span<const std::uint8_t> rawFrame) {
            auto decoded = decodeFrame(rawFrame);
            if (!decoded) return;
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
                if (finWire) (void)ctx->transport->sendFrame(StreamId{0}, finWire.value());

                sendOfferForFile(ctx->source, ctx->session, ctx->wirePath, ctx->localPath,
                                 config_.streamReadBufferBytes, ctx->transport, ctx->handle, ctx->manifest);
                return;
            }

            if (hdr.type == FrameType::DeltaBitmap) {
                auto deltaRes = deserializeDeltaBitmap(payload);
                if (!deltaRes) {
                    ctx->handle->fail(deltaRes.error());
                    ctx->transport->close();
                    return;
                }
                auto missingRes = TransferJournal::decodeMissingIndices(
                    deltaRes.value().totalChunks, deltaRes.value().missingBits);
                if (!missingRes) {
                    ctx->handle->fail(missingRes.error());
                    ctx->transport->close();
                    return;
                }
                streamMissingChunks(missingRes.value(), ctx->manifest, *ctx->source,
                                    *ctx->session, *ctx->noise, ctx->transport, ctx->handle);
                return;
            }

            if (hdr.type == FrameType::ChunkAck) {
                // Backward-compatibility: send all chunks
                std::vector<std::uint64_t> all(ctx->manifest.chunks.size());
                for (std::uint64_t i = 0; i < ctx->manifest.chunks.size(); ++i) all[static_cast<std::size_t>(i)] = i;
                streamMissingChunks(all, ctx->manifest, *ctx->source,
                                    *ctx->session, *ctx->noise, ctx->transport, ctx->handle);
                return;
            }

            if (hdr.type == FrameType::ControlComplete) {
                ctx->source->close();
                ctx->handle->setState(TransferState::Completed);
                ctx->transport->close();
                return;
            }

            if (hdr.type == FrameType::ControlCancel) {
                ctx->source->close();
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
        if (wire) (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
    });

    sock->connectToHost(host, port);
    return handle;
}

TransferHandle* EvBulutNode::sendPathToEndpoint(const QString& host,
                                                std::uint16_t port,
                                                const QString& localPath) {
    QFileInfo info(localPath);
    if (info.isFile()) {
        return sendFileToEndpoint(host, port, localPath);
    }

    const QString bundleId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto* handle = new TransferHandle(bundleId, {}, this);

    auto scanRes = FolderScanner::scan(localPath, bundleId.toStdString(), config_.caseCollisionPolicy);
    if (!scanRes) {
        handle->fail(scanRes.error());
        return handle;
    }

    struct BundleTxContext {
        BundleScanResult scan{};
        std::size_t currentIndex{0};
        std::shared_ptr<QtFileByteSource> source;
        std::unique_ptr<NoiseSession> noise;
        std::unique_ptr<QtFileBlockStore> dummyStore;
        std::shared_ptr<TransferSession> session;
        std::unique_ptr<QtTransferObserver> observer;
        TransferManifest manifest{};
        QTcpTransportAdapter* transport{nullptr};
        TransferHandle* handle{nullptr};
    };

    auto ctx = std::make_shared<BundleTxContext>();
    ctx->scan = std::move(scanRes.value());
    ctx->handle = handle;
    ctx->source = std::make_shared<QtFileByteSource>();
    ctx->noise = std::make_unique<NoiseSession>(
        HandshakeRole::Initiator,
        *impl_->crypto,
        cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
        &impl_->clock);
    ctx->dummyStore = std::make_unique<QtFileBlockStore>(std::filesystem::path("."));
    ctx->observer = std::make_unique<QtTransferObserver>(handle);

    auto sendNextFile = [this, ctx]() {
        if (ctx->currentIndex >= ctx->scan.files.size()) {
            FrameHeader doneHdr{};
            doneHdr.type = FrameType::BundleComplete;
            auto doneWire = encodeFrame(doneHdr, {});
            if (doneWire) (void)ctx->transport->sendFrame(StreamId{0}, doneWire.value());
            ctx->source->close();
            ctx->handle->setState(TransferState::Completed);
            ctx->transport->close();
            return;
        }
        const auto& file = ctx->scan.files[ctx->currentIndex];
        const std::string fileTxId =
            ctx->scan.manifest.bundleId + "-" + std::to_string(ctx->currentIndex);
        ctx->session = std::make_shared<TransferSession>(
            fileTxId,
            *impl_->crypto,
            *ctx->dummyStore,
            impl_->chunker,
            impl_->clock,
            impl_->compressor.get(),
            nullptr);
        sendOfferForFile(ctx->source, ctx->session, file.wireRelativePath, file.absolutePath,
                         config_.streamReadBufferBytes, ctx->transport, ctx->handle, ctx->manifest);
    };

    auto* sock = new QTcpSocket(this);
    auto* transport = new QTcpTransportAdapter(
        sock,
        [ctx, sendNextFile](std::span<const std::uint8_t> rawFrame) {
            auto decoded = decodeFrame(rawFrame);
            if (!decoded) return;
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
                if (finWire) (void)ctx->transport->sendFrame(StreamId{0}, finWire.value());

                auto bBytes = serializeBundleManifest(ctx->scan.manifest);
                if (!bBytes) {
                    ctx->handle->fail(bBytes.error());
                    ctx->transport->close();
                    return;
                }
                FrameHeader bHdr{};
                bHdr.type = FrameType::BundleOffer;
                auto bWire = encodeFrame(bHdr, bBytes.value());
                if (bWire) (void)ctx->transport->sendFrame(StreamId{0}, bWire.value());
                return;
            }

            if (hdr.type == FrameType::ChunkAck) {
                sendNextFile();
                return;
            }

            if (hdr.type == FrameType::DeltaBitmap) {
                auto deltaRes = deserializeDeltaBitmap(payload);
                if (!deltaRes) {
                    ctx->handle->fail(deltaRes.error());
                    ctx->transport->close();
                    return;
                }
                auto missingRes = TransferJournal::decodeMissingIndices(
                    deltaRes.value().totalChunks, deltaRes.value().missingBits);
                if (!missingRes) {
                    ctx->handle->fail(missingRes.error());
                    ctx->transport->close();
                    return;
                }
                streamMissingChunks(missingRes.value(), ctx->manifest, *ctx->source,
                                    *ctx->session, *ctx->noise, ctx->transport, ctx->handle);
                return;
            }

            if (hdr.type == FrameType::ControlComplete) {
                ctx->source->close();
                ctx->currentIndex += 1U;
                sendNextFile();
                return;
            }

            if (hdr.type == FrameType::ControlCancel) {
                ctx->source->close();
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
        if (wire) (void)ctx->transport->sendFrame(StreamId{0}, wire.value());
    });

    sock->connectToHost(host, port);
    return handle;
}

} // namespace evbulut::qt
