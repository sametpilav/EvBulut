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
#include "evbulut/qt/stream_attach_registry.hpp"
#include "evbulut/security/handshake_rate_limiter.hpp"
#include "evbulut/security/noise_session.hpp"
#include "evbulut/transport/chunk_work_queue.hpp"

#if defined(EVBULUT_QT_HAS_OPENSSL)
    #include "evbulut/crypto/openssl_crypto_provider.hpp"
#endif

#if defined(EVBULUT_QT_HAS_ZSTD)
    #include "evbulut/compress/zstd_compression_codec.hpp"
#endif

#include <QChronoTimer>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QPointer>
#include <QTcpSocket>
#include <QUuid>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <functional>

namespace evbulut::qt {
namespace {

constexpr std::size_t kStreamAttachPayloadBytes =
    MultiStreamConstants::kAttachTokenBytes + ProtocolConstants::kStreamIdFieldBytes;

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

std::uint64_t computeHighWaterMark(const TransferSession& session) noexcept {
    const auto snap = session.bdp().snapshot();
    return std::clamp(
        snap.targetWindowBytes.value,
        BackpressureConstants::kMinBackpressureBytes.value,
        BackpressureConstants::kMaxBackpressureBytes.value);
}

std::uint32_t chooseStreamCount(std::uint32_t configuredMax,
                                std::uint64_t fileBytes,
                                std::size_t missingChunkCount) noexcept {
    if (fileBytes < BackpressureConstants::kMinFileBytesForMultiStream.value ||
        missingChunkCount <= 1U) {
        return 1U;
    }
    const std::uint32_t clampedMax = std::clamp(
        configuredMax,
        BdpConstants::kMinParallelStreams,
        MultiStreamConstants::kAbsoluteMaxParallelStreams);
    return static_cast<std::uint32_t>(
        std::min<std::uint64_t>(clampedMax, static_cast<std::uint64_t>(missingChunkCount)));
}

void sendControlFrame(QTcpTransportAdapter* transport,
                      FrameType type,
                      std::span<const std::uint8_t> payload = {}) {
    if (transport == nullptr || !transport->isOpen()) {
        return;
    }
    FrameHeader hdr{};
    hdr.type = type;
    auto wire = encodeFrame(hdr, payload);
    if (wire) {
        (void)transport->sendFrame(StreamId{0}, wire.value());
    }
}

std::uint32_t computeFullJitterBackoffMs(std::uint32_t attempt,
                                         std::uint32_t initialMs,
                                         std::uint32_t maxMs,
                                         ICryptoProvider& crypto) noexcept {
    if (maxMs == 0U) {
        return 0U;
    }
    const std::uint32_t expShift =
        std::min(attempt > 0U ? attempt - 1U : 0U, ReconnectConstants::kMaxExponentShift);
    const std::uint64_t grown = static_cast<std::uint64_t>(initialMs) << expShift;
    const std::uint64_t cap = std::min<std::uint64_t>(maxMs, grown);
    if (cap == 0U) {
        return 0U;
    }
    std::array<std::uint8_t, sizeof(std::uint64_t)> rndBytes{};
    if (!crypto.fillRandom(rndBytes)) {
        return static_cast<std::uint32_t>(cap);
    }
    std::uint64_t r = 0U;
    std::memcpy(&r, rndBytes.data(), sizeof(r));
    return static_cast<std::uint32_t>(r % (cap + 1ULL));
}

bool sendOfferForFile(std::shared_ptr<QtFileByteSource> source,
                      std::shared_ptr<TransferSession> session,
                      const std::string& wireRelPath,
                      const QString& localPath,
                      std::size_t readBufBytes,
                      QTcpTransportAdapter* transport,
                      TransferHandle* handle,
                      TransferManifest& outManifest,
                      bool reuseManifest) {
    auto openRes = source->open(localPath);
    if (!openRes) {
        if (handle) handle->fail(openRes.error());
        if (transport) transport->close();
        return false;
    }
    if (!reuseManifest) {
        auto prep = session->prepareSenderFromStream(wireRelPath, *source, readBufBytes);
        if (!prep) {
            if (handle) handle->fail(prep.error());
            if (transport) transport->close();
            return false;
        }
        outManifest = std::move(prep.value());
    }

    auto serRes = serializeTransferManifest(outManifest);
    if (!serRes) {
        if (handle) handle->fail(serRes.error());
        if (transport) transport->close();
        return false;
    }
    sendControlFrame(transport, FrameType::OfferManifest, serRes.value());
    return true;
}

struct RxSessionContext {
    std::unique_ptr<NoiseSession> noise;
    std::unique_ptr<QtFileBlockStore> store;
    std::unique_ptr<TransferSession> session;
    std::unique_ptr<QtTransferObserver> observer;
    std::optional<LocalChunkIndex> dedupIndex{};
    std::optional<std::array<std::uint8_t, MultiStreamConstants::kAttachTokenBytes>> attachToken{};
    TransferHandle* handle{nullptr};
    QTcpTransportAdapter* controlTransport{nullptr};
    std::vector<QTcpTransportAdapter*> dataTransports{};
    QString acceptedTargetDir{};
    std::string peerAddress{};
    bool rateSlotHeld{false};
    bool isBundle{false};
    bool accepted{false};
    BundleManifest bundle{};
    std::size_t bundleFilesDone{0};
    TransferManifest pendingOffer{};
    std::uint64_t expectedWireChunks{0};
    std::uint64_t receivedWireChunks{0};
};

} // namespace

struct EvBulutNode::Impl {
    std::unique_ptr<ICryptoProvider> crypto;
    std::unique_ptr<ICompressionCodec> compressor;
    SignKeyPair identity;
    QtMonotonicClock clock;
    FastCdcChunker chunker;
    std::unique_ptr<HandshakeRateLimiter> rateLimiter;
    std::unique_ptr<StreamAttachRegistry<RxSessionContext>> attachRegistry;
    std::unique_ptr<QUdpDiscoveryAdapter> discovery;
};

EvBulutNode::EvBulutNode(NodeConfig config,
                         std::unique_ptr<ICryptoProvider> crypto,
                         QObject* parent,
                         std::optional<SignKeyPair> persistentIdentity)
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
        if (persistentIdentity.has_value() &&
            persistentIdentity->privateKey.size() == CryptoConstants::kSignPrivateKeyBytes) {
            impl_->identity = std::move(*persistentIdentity);
        } else {
            auto idRes = impl_->crypto->generateEd25519KeyPair();
            if (idRes) {
                impl_->identity = std::move(idRes.value());
            }
        }
        impl_->attachRegistry =
            std::make_unique<StreamAttachRegistry<RxSessionContext>>(*impl_->crypto);
    }
    HandshakeRateLimitPolicy rlPolicy{};
    rlPolicy.burst = config_.handshakeRateBurst;
    rlPolicy.tokensPerSec = config_.handshakeRatePerSec;
    impl_->rateLimiter = std::make_unique<HandshakeRateLimiter>(impl_->clock, rlPolicy);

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
        const std::string peerAddr = sock->peerAddress().toString().toStdString();
        auto ctx = std::make_shared<RxSessionContext>();
        ctx->peerAddress = peerAddr;
        ctx->noise = std::make_unique<NoiseSession>(
            HandshakeRole::Responder,
            *impl_->crypto,
            cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
            &impl_->clock);

        auto attachedFlag = std::make_shared<bool>(false);
        auto attachedOwner = std::make_shared<std::shared_ptr<RxSessionContext>>();
        auto transportHolder = std::make_shared<QTcpTransportAdapter*>(nullptr);

        auto releaseRateSlot = [this, ctx]() {
            if (ctx->rateSlotHeld && impl_->rateLimiter) {
                impl_->rateLimiter->release(ctx->peerAddress);
                ctx->rateSlotHeld = false;
            }
        };

        auto closeAllDataStreams = [ctx]() {
            for (auto* dt : ctx->dataTransports) {
                if (dt != nullptr) {
                    dt->close();
                }
            }
            ctx->dataTransports.clear();
        };

        auto handleChunkFrame = [ctx, closeAllDataStreams](
                                    std::span<const std::uint8_t> rawFrame,
                                    QTcpTransportAdapter* activeTransport) {
            if (!ctx->accepted || !ctx->session) {
                return;
            }
            auto rxRes = ctx->session->receiveChunkPacket(rawFrame, *ctx->noise);
            if (!rxRes) {
                if (ctx->handle) ctx->handle->fail(rxRes.error());
                closeAllDataStreams();
                if (ctx->controlTransport) ctx->controlTransport->close();
                if (activeTransport) activeTransport->close();
                return;
            }
            ctx->receivedWireChunks += 1ULL;
            if (ctx->receivedWireChunks >= ctx->expectedWireChunks) {
                auto finRes = ctx->session->finalizeReceiver();
                if (!finRes) {
                    if (ctx->handle) ctx->handle->fail(finRes.error());
                    closeAllDataStreams();
                    if (ctx->controlTransport) ctx->controlTransport->close();
                    return;
                }
                sendControlFrame(ctx->controlTransport, FrameType::ControlComplete);
                if (ctx->isBundle) {
                    ctx->bundleFilesDone += 1U;
                }
            }
        };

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

            const auto existingJournal = ctx->store->tryLoadJournalForOffer(
                ctx->pendingOffer, *impl_->crypto);

            auto missingRes = ctx->session->prepareReceiver(
                ctx->pendingOffer,
                existingJournal.has_value() ? &(*existingJournal) : nullptr);
            if (!missingRes) {
                ctx->handle->fail(missingRes.error());
                ctx->controlTransport->close();
                return;
            }

            const std::string txId = ctx->pendingOffer.transferId;
            ctx->session->setJournalFlushCallback(
                [store = ctx->store.get(), txId](const TransferJournal& j) {
                    (void)store->saveJournalAtomic(txId, j);
                },
                config_.journalFlushChunkInterval);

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
            ctx->expectedWireChunks = ctx->session->journal()->missingChunkIndices().size();
            ctx->session->flushJournalNow();

            auto deltaBytes = serializeDeltaBitmap(deltaMsg);
            if (!deltaBytes) {
                ctx->handle->fail(deltaBytes.error());
                ctx->controlTransport->close();
                return;
            }
            sendControlFrame(ctx->controlTransport, FrameType::DeltaBitmap, deltaBytes.value());

            if (ctx->expectedWireChunks == 0) {
                auto finRes = ctx->session->finalizeReceiver();
                if (!finRes) {
                    ctx->handle->fail(finRes.error());
                    ctx->controlTransport->close();
                    return;
                }
                sendControlFrame(ctx->controlTransport, FrameType::ControlComplete);
                if (ctx->isBundle) {
                    ctx->bundleFilesDone += 1U;
                }
            }
        };

        auto* transport = new QTcpTransportAdapter(
            sock,
            [this, ctx, attachedFlag, attachedOwner, transportHolder,
             releaseRateSlot, closeAllDataStreams, handleChunkFrame, startReceivingCurrentFile](
                std::span<const std::uint8_t> rawFrame) {
                auto decoded = decodeFrame(rawFrame);
                if (!decoded) {
                    if (*transportHolder) (*transportHolder)->close();
                    return;
                }
                const auto& hdr = decoded.value().header;
                const auto payload = decoded.value().payload;

                // Fast path for attached parallel TCP data sockets
                if (*attachedFlag) {
                    if (hdr.type == FrameType::ChunkData && *attachedOwner) {
                        auto owner = *attachedOwner;
                        auto rxRes = owner->session->receiveChunkPacket(rawFrame, *owner->noise);
                        if (!rxRes) {
                            if (owner->handle) owner->handle->fail(rxRes.error());
                            if (*transportHolder) (*transportHolder)->close();
                            if (owner->controlTransport) owner->controlTransport->close();
                            return;
                        }
                        owner->receivedWireChunks += 1ULL;
                        if (owner->receivedWireChunks >= owner->expectedWireChunks) {
                            auto finRes = owner->session->finalizeReceiver();
                            if (!finRes) {
                                if (owner->handle) owner->handle->fail(finRes.error());
                                if (owner->controlTransport) owner->controlTransport->close();
                                return;
                            }
                            sendControlFrame(owner->controlTransport, FrameType::ControlComplete);
                            if (owner->isBundle) {
                                owner->bundleFilesDone += 1U;
                            }
                        }
                    }
                    return;
                }

                // Parallel data socket binding via constant-time attach token
                if (hdr.type == FrameType::StreamAttach) {
                    if (payload.size() != kStreamAttachPayloadBytes || !impl_->attachRegistry) {
                        if (*transportHolder) (*transportHolder)->close();
                        return;
                    }
                    auto owner = impl_->attachRegistry->find(
                        payload.first(MultiStreamConstants::kAttachTokenBytes));
                    if (!owner) {
                        if (*transportHolder) (*transportHolder)->close();
                        return;
                    }
                    *attachedFlag = true;
                    *attachedOwner = owner;
                    if (*transportHolder) {
                        (*transportHolder)->setSocketBufferTargets(
                            BackpressureConstants::kMinSocketBufferBytes,
                            BackpressureConstants::kMaxSocketBufferBytes);
                        owner->dataTransports.push_back(*transportHolder);
                    }
                    return;
                }

                if (hdr.type == FrameType::HandshakeInit) {
                    impl_->rateLimiter->pruneStale();
                    if (!impl_->rateLimiter->tryAcquire(ctx->peerAddress)) {
                        emit errorOccurred(QStringLiteral("Handshake rate limit exceeded"));
                        if (*transportHolder) (*transportHolder)->close();
                        return;
                    }
                    ctx->rateSlotHeld = true;

                    auto msg2 = ctx->noise->handleInitiatorHelloAndReply(payload);
                    if (!msg2) {
                        releaseRateSlot();
                        if (*transportHolder) (*transportHolder)->close();
                        return;
                    }
                    sendControlFrame(ctx->controlTransport, FrameType::HandshakeResp, msg2.value());
                    return;
                }

                if (hdr.type == FrameType::HandshakeFinish) {
                    auto fin = ctx->noise->handleInitiatorFinish(payload);
                    releaseRateSlot();
                    if (!fin) {
                        if (*transportHolder) (*transportHolder)->close();
                        return;
                    }
                    auto tokRes = ctx->noise->deriveStreamAttachToken();
                    if (tokRes && impl_->attachRegistry) {
                        ctx->attachToken = tokRes.value();
                        impl_->attachRegistry->registerSession(*ctx->attachToken, ctx);
                    }
                    return;
                }

                if (hdr.type == FrameType::ControlRekey && ctx->noise->isEstablished()) {
                    if (payload.size() == ProtocolConstants::kBytesPerWord64) {
                        const std::uint64_t nextEpoch = wire_le::readU64(payload.data());
                        if (!ctx->noise->rekeyToEpoch(nextEpoch)) {
                            closeAllDataStreams();
                            if (*transportHolder) (*transportHolder)->close();
                        }
                    }
                    return;
                }

                if (hdr.type == FrameType::ControlPause && ctx->session) {
                    ctx->session->pause();
                    return;
                }

                if (hdr.type == FrameType::ControlResume && ctx->session) {
                    ctx->session->resume();
                    return;
                }

                if (hdr.type == FrameType::ControlCancel) {
                    if (ctx->session) ctx->session->cancel();
                    if (ctx->attachToken && impl_->attachRegistry) {
                        impl_->attachRegistry->unregisterToken(*ctx->attachToken);
                    }
                    closeAllDataStreams();
                    if (*transportHolder) (*transportHolder)->close();
                    return;
                }

                if (hdr.type == FrameType::BundleOffer && ctx->noise->isEstablished()) {
                    auto bundleRes = deserializeBundleManifest(payload);
                    if (!bundleRes) {
                        if (*transportHolder) (*transportHolder)->close();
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
                            const std::filesystem::path rootPath(targetDir.toStdString());
                            std::error_code ec;
                            std::filesystem::create_directories(rootPath, ec);
                            for (const auto& relDir : ctx->bundle.directories) {
                                auto safeDir = resolveSafelyInsideRoot(rootPath, relDir);
                                if (safeDir) std::filesystem::create_directories(safeDir.value(), ec);
                            }
                            ctx->handle = new TransferHandle(
                                QString::fromStdString(ctx->bundle.bundleId),
                                QString::fromStdString(ctx->noise->verificationCode()),
                                this);
                            ctx->observer = std::make_unique<QtTransferObserver>(ctx->handle);
                            ctx->accepted = true;
                            sendControlFrame(ctx->controlTransport, FrameType::ChunkAck);
                            return ctx->handle;
                        },
                        [this, ctx, closeAllDataStreams]() {
                            sendControlFrame(ctx->controlTransport, FrameType::ControlCancel);
                            if (ctx->attachToken && impl_->attachRegistry) {
                                impl_->attachRegistry->unregisterToken(*ctx->attachToken);
                            }
                            closeAllDataStreams();
                            if (ctx->controlTransport) ctx->controlTransport->close();
                        },
                        this,
                        ctx->noise->peerIdentityKey());
                    emit incomingOffer(offer);
                    return;
                }

                if (hdr.type == FrameType::OfferManifest && ctx->noise->isEstablished()) {
                    auto offerRes = deserializeTransferManifest(payload);
                    if (!offerRes) {
                        if (*transportHolder) (*transportHolder)->close();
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
                        [this, ctx, closeAllDataStreams]() {
                            sendControlFrame(ctx->controlTransport, FrameType::ControlCancel);
                            if (ctx->attachToken && impl_->attachRegistry) {
                                impl_->attachRegistry->unregisterToken(*ctx->attachToken);
                            }
                            closeAllDataStreams();
                            if (ctx->controlTransport) ctx->controlTransport->close();
                        },
                        this,
                        ctx->noise->peerIdentityKey());
                    emit incomingOffer(offer);
                    return;
                }

                if (hdr.type == FrameType::ChunkData) {
                    handleChunkFrame(rawFrame, *transportHolder);
                    return;
                }

                if (hdr.type == FrameType::BundleComplete && ctx->isBundle && ctx->handle) {
                    ctx->handle->setState(TransferState::Completed);
                    if (ctx->attachToken && impl_->attachRegistry) {
                        impl_->attachRegistry->unregisterToken(*ctx->attachToken);
                    }
                    closeAllDataStreams();
                }
            },
            [this, ctx, attachedFlag, releaseRateSlot, closeAllDataStreams]() {
                if (*attachedFlag) {
                    return;
                }
                releaseRateSlot();
                if (ctx->session && ctx->session->state() == TransferState::Transferring) {
                    ctx->session->flushJournalNow();
                }
                if (ctx->store && !ctx->pendingOffer.transferId.empty()) {
                    ctx->store->flushAndCloseHandle(ctx->pendingOffer.transferId);
                }
                if (ctx->attachToken && impl_->attachRegistry) {
                    impl_->attachRegistry->unregisterToken(*ctx->attachToken);
                }
                closeAllDataStreams();
            },
            this);

        *transportHolder = transport;
        ctx->controlTransport = transport;
        transport->setIdleTimeout(config_.idleTimeout);
        transport->setSocketBufferTargets(
            BackpressureConstants::kMinSocketBufferBytes,
            BackpressureConstants::kMaxSocketBufferBytes);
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

    struct SenderStream {
        StreamId streamId{1};
        QTcpTransportAdapter* transport{nullptr};
    };

    struct TxContext {
        QString host{};
        std::uint16_t port{0};
        QString localPath{};
        std::string wirePath{};
        std::shared_ptr<QtFileByteSource> source;
        std::unique_ptr<NoiseSession> noise;
        std::unique_ptr<QtFileBlockStore> dummyStore;
        std::shared_ptr<TransferSession> session;
        std::unique_ptr<QtTransferObserver> observer;
        TransferManifest manifest{};
        bool manifestReady{false};
        ChunkWorkQueue workQueue{};
        QTcpTransportAdapter* controlTransport{nullptr};
        std::vector<SenderStream> streams{};
        TransferHandle* handle{nullptr};
        QPointer<QChronoTimer> retryTimer{};
        std::uint64_t generation{0};
        std::uint32_t reconnectAttempts{0};
        std::uint64_t lastResumedBytes{0};
        bool retryPending{false};
        bool completed{false};
        bool fatal{false};
        bool paused{false};
        bool cancelled{false};
    };

    auto ctx = std::make_shared<TxContext>();
    ctx->host = host;
    ctx->port = port;
    ctx->localPath = localFilePath;
    ctx->wirePath = relPath;
    ctx->handle = handle;
    ctx->source = std::make_shared<QtFileByteSource>();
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
    ctx->retryTimer = new QChronoTimer(this);
    ctx->retryTimer->setSingleShot(true);

    auto closeDataStreams = [ctx]() {
        for (auto& st : ctx->streams) {
            if (st.transport != nullptr && st.transport != ctx->controlTransport) {
                st.transport->close();
                st.transport->deleteLater();
            }
        }
        ctx->streams.clear();
    };

    auto cleanupTimersAndTransport = [ctx, closeDataStreams]() {
        closeDataStreams();
        if (ctx->retryTimer) {
            ctx->retryTimer->stop();
            ctx->retryTimer->deleteLater();
            ctx->retryTimer = nullptr;
        }
        if (ctx->controlTransport) {
            auto* old = ctx->controlTransport;
            ctx->controlTransport = nullptr;
            old->close();
            old->deleteLater();
        }
        ctx->retryPending = false;
    };

    auto stopRetryTimer = [ctx]() {
        if (ctx->retryTimer) {
            ctx->retryTimer->stop();
        }
        ctx->retryPending = false;
    };

    auto pumpStream = [ctx](SenderStream st, std::uint64_t gen) {
        if (gen != ctx->generation || ctx->completed || ctx->fatal ||
            ctx->paused || ctx->cancelled || !st.transport || !st.transport->isOpen()) {
            return;
        }
        const std::uint64_t highWater = computeHighWaterMark(*ctx->session);
        std::vector<std::uint8_t> chunkBuf;

        while (gen == ctx->generation && !ctx->completed && !ctx->fatal &&
               !ctx->paused && !ctx->cancelled &&
               st.transport->isOpen() &&
               st.transport->bytesToWrite() < highWater) {
            const auto nextOpt = ctx->workQueue.pop();
            if (!nextOpt.has_value()) {
                break;
            }
            const std::uint64_t idx = *nextOpt;
            if (idx >= ctx->manifest.chunks.size()) {
                continue;
            }

            // Live epoch-synchronized rekey when RFC/NIST thresholds trigger
            if (ctx->noise && ctx->noise->needsRekey()) {
                const std::uint64_t nextEpoch = ctx->noise->currentKeyEpoch() + 1ULL;
                std::array<std::uint8_t, ProtocolConstants::kBytesPerWord64> epochPayload{};
                wire_le::writeU64(epochPayload.data(), nextEpoch);
                sendControlFrame(ctx->controlTransport, FrameType::ControlRekey, epochPayload);
                (void)ctx->noise->rekeyToEpoch(nextEpoch);
            }

            const auto& chunk = ctx->manifest.chunks[static_cast<std::size_t>(idx)];
            chunkBuf.resize(chunk.length);
            auto readRes = ctx->source->readAt(chunk.offset, chunkBuf);
            if (!readRes || readRes.value() != chunk.length) {
                ctx->fatal = true;
                ctx->handle->fail(Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                                               "Failed streaming chunk from source file"));
                if (ctx->controlTransport) ctx->controlTransport->close();
                return;
            }
            auto pkt = ctx->session->buildChunkPacket(chunk.index, chunkBuf, *ctx->noise, st.streamId);
            if (!pkt) {
                ctx->fatal = true;
                ctx->handle->fail(pkt.error());
                if (ctx->controlTransport) ctx->controlTransport->close();
                return;
            }
            auto sendRes = st.transport->sendFrame(st.streamId, pkt.value());
            if (!sendRes) {
                ctx->workQueue.requeueFront(idx);
                break;
            }
        }
    };

    auto pumpAllStreams = [ctx, pumpStream]() {
        const std::uint64_t gen = ctx->generation;
        for (const auto& st : ctx->streams) {
            pumpStream(st, gen);
        }
    };

    auto startParallelStreams = [this, ctx, pumpStream](const std::vector<std::uint64_t>& missing,
                                                        std::uint64_t gen) {
        if (gen != ctx->generation || ctx->completed || ctx->cancelled || ctx->fatal) {
            return;
        }
        ctx->workQueue.reset(missing);
        ctx->streams.clear();
        if (missing.empty()) {
            return;
        }

        const std::uint32_t targetStreams =
            chooseStreamCount(config_.maxParallelStreams, ctx->manifest.totalBytes, missing.size());

        // Stream 1 reuses the established control TCP connection with zero extra RTT
        SenderStream primary{StreamId{1}, ctx->controlTransport};
        ctx->streams.push_back(primary);
        connect(ctx->controlTransport, &QTcpTransportAdapter::writeBufferDrained,
                this, [pumpStream, primary, gen](qint64) { pumpStream(primary, gen); });
        pumpStream(primary, gen);

        // Streams 2..N open parallel TCP sockets and bind via authenticated StreamAttach
        if (targetStreams <= 1U) {
            return;
        }
        auto tokRes = ctx->noise->deriveStreamAttachToken();
        if (!tokRes) {
            return;
        }
        const auto token = tokRes.value();

        for (std::uint32_t s = 2U; s <= targetStreams; ++s) {
            auto* dataSock = new QTcpSocket(this);
            auto* dataTransport = new QTcpTransportAdapter(dataSock, nullptr, nullptr, this);
            dataTransport->setIdleTimeout(config_.idleTimeout);
            dataTransport->setSocketBufferTargets(
                BackpressureConstants::kMaxSocketBufferBytes,
                BackpressureConstants::kMinSocketBufferBytes);
            SenderStream aux{StreamId{s}, dataTransport};
            ctx->streams.push_back(aux);

            connect(dataTransport, &QTcpTransportAdapter::writeBufferDrained,
                    this, [pumpStream, aux, gen](qint64) { pumpStream(aux, gen); });

            connect(dataSock, &QTcpSocket::connected, this, [ctx, token, aux, pumpStream, gen]() {
                if (gen != ctx->generation || ctx->completed || ctx->cancelled || ctx->fatal) {
                    return;
                }
                std::array<std::uint8_t, kStreamAttachPayloadBytes> attachPayload{};
                std::memcpy(attachPayload.data(), token.data(), token.size());
                wire_le::writeU32(attachPayload.data() + token.size(), aux.streamId.value);
                sendControlFrame(aux.transport, FrameType::StreamAttach, attachPayload);
                pumpStream(aux, gen);
            });
            dataSock->connectToHost(ctx->host, ctx->port);
        }
    };

    auto startAttempt = std::make_shared<std::function<void()>>();
    std::weak_ptr<std::function<void()>> weakStartAttempt = startAttempt;

    auto scheduleReconnect = [this, ctx, cleanupTimersAndTransport](const QString& reason) {
        if (ctx->completed || ctx->cancelled || ctx->fatal || ctx->retryPending) {
            return;
        }
        if (!config_.autoReconnect || ctx->reconnectAttempts >= config_.maxReconnectAttempts) {
            ctx->fatal = true;
            cleanupTimersAndTransport();
            ctx->handle->fail(Error::make(ErrorCategory::Transport,
                                          ErrorCode::ConnectionClosed,
                                          reason.toStdString()));
            return;
        }

        ctx->retryPending = true;
        ++ctx->reconnectAttempts;
        ++ctx->generation;
        for (auto& st : ctx->streams) {
            if (st.transport != nullptr && st.transport != ctx->controlTransport) {
                st.transport->close();
                st.transport->deleteLater();
            }
        }
        ctx->streams.clear();
        if (ctx->controlTransport) {
            auto* old = ctx->controlTransport;
            ctx->controlTransport = nullptr;
            old->close();
            old->deleteLater();
        }
        ctx->workQueue.clear();

        if (!ctx->retryTimer) {
            return;
        }
        const std::uint32_t delayMs = computeFullJitterBackoffMs(
            ctx->reconnectAttempts,
            config_.initialReconnectBackoffMs,
            config_.maxReconnectBackoffMs,
            *impl_->crypto);
        ctx->handle->notifyReconnecting(ctx->reconnectAttempts, delayMs, reason);
        ctx->retryTimer->setInterval(std::chrono::milliseconds(delayMs));
        ctx->retryTimer->start();
    };

    // Strict DAG ownership: retryTimer (parented to `this`) owns strong ref to startAttempt;
    // startAttempt and transport lambdas only hold weak_ptr to break reference cycles.
    connect(ctx->retryTimer.data(), &QChronoTimer::timeout, this, [ctx, startAttempt]() {
        ctx->retryPending = false;
        if (!ctx->completed && !ctx->cancelled && !ctx->fatal && *startAttempt) {
            (*startAttempt)();
        }
    });

    *startAttempt = [this, ctx, startParallelStreams, closeDataStreams, stopRetryTimer,
                     cleanupTimersAndTransport, scheduleReconnect, weakStartAttempt]() {
        Q_UNUSED(weakStartAttempt);
        if (ctx->completed || ctx->cancelled || ctx->fatal) {
            return;
        }
        const std::uint64_t gen = ++ctx->generation;
        closeDataStreams();
        if (ctx->controlTransport) {
            auto* old = ctx->controlTransport;
            ctx->controlTransport = nullptr;
            old->close();
            old->deleteLater();
        }

        // Fresh Noise_XX session on every TCP attempt (zero nonce reuse, full PFS)
        ctx->noise = std::make_unique<NoiseSession>(
            HandshakeRole::Initiator,
            *impl_->crypto,
            cloneSignKeyPair(impl_->identity, impl_->crypto->secureWipeFunction()),
            &impl_->clock);

        auto* sock = new QTcpSocket(this);
        auto* transport = new QTcpTransportAdapter(
            sock,
            [this, ctx, gen, startParallelStreams, closeDataStreams, stopRetryTimer, cleanupTimersAndTransport](
                std::span<const std::uint8_t> rawFrame) {
                if (gen != ctx->generation || ctx->completed || ctx->cancelled || ctx->fatal) {
                    return;
                }
                auto decoded = decodeFrame(rawFrame);
                if (!decoded) return;
                const auto& hdr = decoded.value().header;
                const auto payload = decoded.value().payload;

                if (hdr.type == FrameType::HandshakeResp) {
                    auto msg3 = ctx->noise->handleResponderReplyAndFinish(payload);
                    if (!msg3) {
                        ctx->fatal = true;
                        stopRetryTimer();
                        ctx->handle->fail(msg3.error());
                        cleanupTimersAndTransport();
                        return;
                    }
                    ctx->handle->setVerificationCode(
                        QString::fromStdString(ctx->noise->verificationCode()));

                    sendControlFrame(ctx->controlTransport, FrameType::HandshakeFinish, msg3.value());
                    if (sendOfferForFile(ctx->source, ctx->session, ctx->wirePath, ctx->localPath,
                                         config_.streamReadBufferBytes, ctx->controlTransport,
                                         ctx->handle, ctx->manifest, ctx->manifestReady)) {
                        ctx->manifestReady = true;
                    } else {
                        ctx->fatal = true;
                        cleanupTimersAndTransport();
                    }
                    return;
                }

                if (hdr.type == FrameType::DeltaBitmap) {
                    auto deltaRes = deserializeDeltaBitmap(payload);
                    if (!deltaRes) {
                        ctx->fatal = true;
                        ctx->handle->fail(deltaRes.error());
                        cleanupTimersAndTransport();
                        return;
                    }
                    auto missingRes = TransferJournal::decodeMissingIndices(
                        deltaRes.value().totalChunks, deltaRes.value().missingBits);
                    if (!missingRes) {
                        ctx->fatal = true;
                        ctx->handle->fail(missingRes.error());
                        cleanupTimersAndTransport();
                        return;
                    }
                    ctx->lastResumedBytes = std::max(ctx->lastResumedBytes, deltaRes.value().deduplicatedBytes);
                    TransferProgress resumedProg = ctx->handle->progress();
                    resumedProg.bytesTotal = ctx->manifest.totalBytes;
                    resumedProg.bytesDeduplicated = ctx->lastResumedBytes;
                    ctx->handle->setProgress(resumedProg);
                    startParallelStreams(missingRes.value(), gen);
                    return;
                }

                if (hdr.type == FrameType::ControlComplete) {
                    ctx->completed = true;
                    ctx->workQueue.clear();
                    ctx->source->close();
                    TransferProgress doneProg = ctx->handle->progress();
                    doneProg.bytesTotal = ctx->manifest.totalBytes;
                    doneProg.bytesTransferred = ctx->manifest.totalBytes;
                    doneProg.bytesDeduplicated = ctx->lastResumedBytes;
                    doneProg.completionRatio = 1.0;
                    ctx->handle->setProgress(doneProg);
                    ctx->handle->setState(TransferState::Completed);
                    cleanupTimersAndTransport();
                    return;
                }

                if (hdr.type == FrameType::ControlCancel) {
                    ctx->cancelled = true;
                    ctx->workQueue.clear();
                    ctx->source->close();
                    ctx->handle->setState(TransferState::Cancelled);
                    cleanupTimersAndTransport();
                }
            },
            [ctx, gen, scheduleReconnect]() {
                if (gen != ctx->generation || ctx->completed || ctx->cancelled || ctx->fatal) {
                    return;
                }
                scheduleReconnect(QStringLiteral("Connection lost during transfer"));
            },
            this);
        ctx->controlTransport = transport;
        transport->setIdleTimeout(config_.idleTimeout);
        transport->setSocketBufferTargets(
            BackpressureConstants::kMaxSocketBufferBytes,
            BackpressureConstants::kMinSocketBufferBytes);

        connect(sock, &QTcpSocket::connected, this, [ctx, gen, cleanupTimersAndTransport]() {
            if (gen != ctx->generation || ctx->completed || ctx->cancelled || ctx->fatal) {
                return;
            }
            auto msg1 = ctx->noise->createInitiatorHello();
            if (!msg1) {
                ctx->fatal = true;
                ctx->handle->fail(msg1.error());
                cleanupTimersAndTransport();
                return;
            }
            sendControlFrame(ctx->controlTransport, FrameType::HandshakeInit, msg1.value());
        });

        connect(sock, &QTcpSocket::errorOccurred, this,
                [ctx, gen, sock, scheduleReconnect](QAbstractSocket::SocketError) {
                    if (gen != ctx->generation || ctx->completed || ctx->cancelled || ctx->fatal) {
                        return;
                    }
                    scheduleReconnect(sock->errorString());
                });

        sock->connectToHost(ctx->host, ctx->port);
    };

    handle->setControlCallbacks(
        [ctx]() {
            ctx->paused = true;
            if (ctx->session) ctx->session->pause();
            sendControlFrame(ctx->controlTransport, FrameType::ControlPause);
        },
        [ctx, pumpAllStreams]() {
            ctx->paused = false;
            if (ctx->session) ctx->session->resume();
            sendControlFrame(ctx->controlTransport, FrameType::ControlResume);
            pumpAllStreams();
        },
        [ctx, cleanupTimersAndTransport]() {
            ctx->cancelled = true;
            ctx->workQueue.clear();
            if (ctx->session) ctx->session->cancel();
            sendControlFrame(ctx->controlTransport, FrameType::ControlCancel);
            ctx->handle->setState(TransferState::Cancelled);
            cleanupTimersAndTransport();
        });

    (*startAttempt)();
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
        TransferManifest manifest{};
        ChunkWorkQueue workQueue{};
        QTcpTransportAdapter* transport{nullptr};
        TransferHandle* handle{nullptr};
        bool paused{false};
        bool cancelled{false};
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

    auto pumpBundle = [ctx]() {
        if (ctx->paused || ctx->cancelled || !ctx->transport || !ctx->transport->isOpen() || !ctx->session) {
            return;
        }
        const std::uint64_t highWater = computeHighWaterMark(*ctx->session);
        std::vector<std::uint8_t> chunkBuf;
        while (!ctx->paused && !ctx->cancelled &&
               ctx->transport->isOpen() &&
               ctx->transport->bytesToWrite() < highWater) {
            const auto nextOpt = ctx->workQueue.pop();
            if (!nextOpt.has_value()) break;
            const auto& chunk = ctx->manifest.chunks[static_cast<std::size_t>(*nextOpt)];
            chunkBuf.resize(chunk.length);
            auto readRes = ctx->source->readAt(chunk.offset, chunkBuf);
            if (!readRes || readRes.value() != chunk.length) {
                ctx->handle->fail(Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                                               "Failed reading bundle chunk"));
                ctx->transport->close();
                return;
            }
            auto pkt = ctx->session->buildChunkPacket(chunk.index, chunkBuf, *ctx->noise, StreamId{1});
            if (!pkt) {
                ctx->handle->fail(pkt.error());
                ctx->transport->close();
                return;
            }
            if (!ctx->transport->sendFrame(StreamId{1}, pkt.value())) {
                ctx->workQueue.requeueFront(*nextOpt);
                break;
            }
        }
    };

    auto sendNextFile = [this, ctx]() {
        if (ctx->currentIndex >= ctx->scan.files.size()) {
            sendControlFrame(ctx->transport, FrameType::BundleComplete);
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
        (void)sendOfferForFile(ctx->source, ctx->session, file.wireRelativePath, file.absolutePath,
                               config_.streamReadBufferBytes, ctx->transport, ctx->handle,
                               ctx->manifest, false);
    };

    handle->setControlCallbacks(
        [ctx]() {
            ctx->paused = true;
            sendControlFrame(ctx->transport, FrameType::ControlPause);
        },
        [ctx, pumpBundle]() {
            ctx->paused = false;
            sendControlFrame(ctx->transport, FrameType::ControlResume);
            pumpBundle();
        },
        [ctx]() {
            ctx->cancelled = true;
            ctx->workQueue.clear();
            sendControlFrame(ctx->transport, FrameType::ControlCancel);
            ctx->transport->close();
        });

    auto* sock = new QTcpSocket(this);
    auto* transport = new QTcpTransportAdapter(
        sock,
        [ctx, sendNextFile, pumpBundle](std::span<const std::uint8_t> rawFrame) {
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

                sendControlFrame(ctx->transport, FrameType::HandshakeFinish, msg3.value());
                auto bBytes = serializeBundleManifest(ctx->scan.manifest);
                if (!bBytes) {
                    ctx->handle->fail(bBytes.error());
                    ctx->transport->close();
                    return;
                }
                sendControlFrame(ctx->transport, FrameType::BundleOffer, bBytes.value());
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
                ctx->workQueue.reset(missingRes.value());
                pumpBundle();
                return;
            }

            if (hdr.type == FrameType::ControlComplete) {
                ctx->source->close();
                ctx->currentIndex += 1U;
                sendNextFile();
                return;
            }

            if (hdr.type == FrameType::ControlCancel) {
                ctx->cancelled = true;
                ctx->workQueue.clear();
                ctx->source->close();
                ctx->handle->setState(TransferState::Cancelled);
                ctx->transport->close();
            }
        },
        nullptr,
        this);
    ctx->transport = transport;
    transport->setIdleTimeout(config_.idleTimeout);

    connect(transport, &QTcpTransportAdapter::writeBufferDrained,
            this, [pumpBundle](qint64) { pumpBundle(); });

    connect(sock, &QTcpSocket::connected, this, [ctx]() {
        auto msg1 = ctx->noise->createInitiatorHello();
        if (!msg1) {
            ctx->handle->fail(msg1.error());
            ctx->transport->close();
            return;
        }
        sendControlFrame(ctx->transport, FrameType::HandshakeInit, msg1.value());
    });

    sock->connectToHost(host, port);
    return handle;
}

} // namespace evbulut::qt
