#include "hub_server.hpp"

#include "evbulut/core/platform_fs.hpp"
#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/protocol/wire_codec.hpp"
#include "evbulut/qt/qt_monotonic_clock.hpp"
#include "evbulut/qt/qt_tcp_transport.hpp"
#include "evbulut/security/handshake_rate_limiter.hpp"
#include "evbulut/security/noise_session.hpp"

#if defined(EVBULUT_HUB_HAS_ZSTD)
    #include "evbulut/compress/zstd_compression_codec.hpp"
#endif

#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTcpSocket>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <fstream>

namespace evbulut::hub {
namespace {

constexpr std::size_t kIdentityBytes =
    CryptoConstants::kSignPrivateKeyBytes + CryptoConstants::kSignPublicKeyBytes;

std::string toHex(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (const std::uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

bool fromHexExact(std::string_view hex, std::span<std::uint8_t> out) {
    if (hex.size() != out.size() * 2U) {
        return false;
    }
    auto nib = [](char c, bool& ok) -> std::uint8_t {
        if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(10 + (c - 'A'));
        ok = false;
        return 0U;
    };
    bool ok = true;
    for (std::size_t i = 0; i < out.size(); ++i) {
        const std::uint8_t hi = nib(hex[i * 2U], ok);
        const std::uint8_t lo = nib(hex[i * 2U + 1U], ok);
        if (!ok) return false;
        out[i] = static_cast<std::uint8_t>((hi << 4U) | lo);
    }
    return true;
}

std::int64_t nowEpochMs() noexcept {
    return QDateTime::currentMSecsSinceEpoch();
}

SignKeyPair cloneSignKeyPair(const SignKeyPair& src, SecureWipeFn wipe) {
    SignKeyPair copy{};
    copy.publicKey = src.publicKey;
    copy.privateKey = SecretBytes(src.privateKey.span(), wipe);
    return copy;
}

void appendU32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    const std::size_t off = out.size();
    out.resize(off + 4U);
    wire_le::writeU32(out.data() + off, v);
}

void appendU64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    const std::size_t off = out.size();
    out.resize(off + 8U);
    wire_le::writeU64(out.data() + off, v);
}

void writeFileAtomic(const std::filesystem::path& path, const QByteArray& bytes) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::filesystem::path tmp = path;
    tmp += ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return;
        out.write(bytes.constData(), static_cast<std::streamsize>(bytes.size()));
        out.flush();
    }
    (void)platform_fs::atomicReplaceFile(tmp, path);
}

QJsonObject revisionToJson(const sync::FileRevision& r) {
    QJsonArray chunks;
    for (const auto& c : r.chunks) {
        chunks.append(QJsonObject{
            {"offset", static_cast<qint64>(c.offset)},
            {"length", static_cast<int>(c.length)},
            {"digest", QString::fromStdString(sync::CasChunkStore::digestToHex(c.digest))}
        });
    }
    return QJsonObject{
        {"path", QString::fromStdString(r.normalizedPath)},
        {"revisionSeq", static_cast<qint64>(r.revisionSeq)},
        {"totalBytes", static_cast<qint64>(r.totalBytes)},
        {"modifiedEpochMs", static_cast<qint64>(r.modifiedEpochMs)},
        {"deletedAtEpochMs", static_cast<qint64>(r.deletedAtEpochMs)},
        {"lastWriter", static_cast<qint64>(r.lastWriter)},
        {"isTombstone", r.isTombstone},
        {"merkleRoot", QString::fromStdString(sync::CasChunkStore::digestToHex(r.merkleRoot))},
        {"clock", QString::fromLatin1(QByteArray(
            reinterpret_cast<const char*>(r.clock.serialize().data()),
            static_cast<qsizetype>(r.clock.serialize().size())).toHex())},
        {"chunks", chunks}
    };
}

std::optional<sync::FileRevision> jsonToRevision(const QJsonObject& obj) {
    sync::FileRevision r{};
    r.normalizedPath = obj.value("path").toString().toStdString();
    r.revisionSeq = static_cast<std::uint64_t>(obj.value("revisionSeq").toInteger(0));
    r.totalBytes = static_cast<std::uint64_t>(obj.value("totalBytes").toInteger(0));
    r.modifiedEpochMs = obj.value("modifiedEpochMs").toInteger(0);
    r.deletedAtEpochMs = obj.value("deletedAtEpochMs").toInteger(0);
    r.lastWriter = static_cast<std::uint64_t>(obj.value("lastWriter").toInteger(0));
    r.isTombstone = obj.value("isTombstone").toBool(false);

    auto merkleRes = sync::CasChunkStore::hexToDigest(obj.value("merkleRoot").toString().toStdString());
    if (merkleRes) r.merkleRoot = merkleRes.value();

    const QByteArray clockRaw = QByteArray::fromHex(obj.value("clock").toString().toLatin1());
    auto clockRes = sync::VectorClock::deserialize(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(clockRaw.constData()),
        static_cast<std::size_t>(clockRaw.size())));
    if (!clockRes) return std::nullopt;
    r.clock = std::move(clockRes.value());

    for (const auto& v : obj.value("chunks").toArray()) {
        const QJsonObject co = v.toObject();
        auto dRes = sync::CasChunkStore::hexToDigest(co.value("digest").toString().toStdString());
        if (!dRes) return std::nullopt;
        r.chunks.push_back(sync::FileChunkRef{
            static_cast<std::uint64_t>(co.value("offset").toInteger(0)),
            static_cast<std::uint32_t>(co.value("length").toInt(0)),
            dRes.value()
        });
    }
    return r;
}

void sendSealedFrame(qt::QTcpTransportAdapter* transport,
                     NoiseSession& noise,
                     FrameType type,
                     std::span<const std::uint8_t> plaintext) {
    if (!transport || !transport->isOpen()) return;
    SequenceNumber seq{0};
    auto sealed = noise.seal(StreamId{0}, {}, plaintext, seq);
    if (!sealed) return;
    FrameHeader hdr{};
    hdr.type = type;
    hdr.flags = FrameFlags::kEncrypted;
    hdr.streamId = StreamId{0};
    hdr.sequence = seq;
    auto wire = encodeFrame(hdr, sealed.value());
    if (wire) {
        (void)transport->sendFrame(StreamId{0}, wire.value());
    }
}

void sendRawFrame(qt::QTcpTransportAdapter* transport,
                  FrameType type,
                  std::span<const std::uint8_t> payload) {
    if (!transport || !transport->isOpen()) return;
    FrameHeader hdr{};
    hdr.type = type;
    auto wire = encodeFrame(hdr, payload);
    if (wire) {
        (void)transport->sendFrame(StreamId{0}, wire.value());
    }
}

} // namespace

HubServer::HubServer(HubConfig config,
                     std::unique_ptr<ICryptoProvider> crypto,
                     QObject* parent)
    : QObject(parent),
      config_(std::move(config)),
      crypto_(crypto ? std::move(crypto) : std::make_unique<crypto::OpenSslCryptoProvider>()),
      clock_(std::make_unique<qt::QtMonotonicClock>()) {
#if defined(EVBULUT_HUB_HAS_ZSTD)
    compressor_ = std::make_unique<compress::ZstdCompressionCodec>();
#endif
    cas_ = std::make_unique<sync::CasChunkStore>(config_.dataDirectory / "cas", compressor_.get());
    catalog_ = std::make_unique<sync::SyncCatalog>(
        config_.dataDirectory / "catalog", config_.maxVersionsPerFile);

    pairingTimer_.setSingleShot(true);
    connect(&pairingTimer_, &QChronoTimer::timeout, this, &HubServer::closePairingWindow);
    connect(&gcTimer_, &QChronoTimer::timeout, this, [this]() {
        (void)runGarbageCollect(false);
        (void)writeStatusFile();
    });
    connect(&statusTimer_, &QChronoTimer::timeout, this, [this]() {
        (void)writeStatusFile();
    });
    connect(&server_, &QTcpServer::newConnection, this, &HubServer::onNewConnection);
}

HubServer::~HubServer() {
    stop();
}

std::string HubServer::peerIdFromKey(const SignPublicKey& key) {
    return toHex(std::span<const std::uint8_t>(key.data(), 8U));
}

sync::DeviceId HubServer::deviceIdFromKey(const SignPublicKey& key) noexcept {
    sync::DeviceId id = 0ULL;
    std::memcpy(&id, key.data(), sizeof(id));
    return id;
}

Result<SignKeyPair> HubServer::loadOrCreateIdentity() {
    const std::filesystem::path keyPath = config_.dataDirectory / "hub_identity.key";
    std::error_code ec;
    if (std::filesystem::is_regular_file(keyPath, ec)) {
        std::ifstream in(keyPath, std::ios::binary);
        std::array<std::uint8_t, kIdentityBytes> buf{};
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        if (in.gcount() == static_cast<std::streamsize>(buf.size())) {
            SignKeyPair pair{};
            pair.privateKey = SecretBytes(
                std::span<const std::uint8_t>(buf.data(), CryptoConstants::kSignPrivateKeyBytes),
                crypto_->secureWipeFunction());
            std::memcpy(pair.publicKey.data(),
                        buf.data() + CryptoConstants::kSignPrivateKeyBytes,
                        CryptoConstants::kSignPublicKeyBytes);
            crypto_->secureWipeFunction()(buf.data(), buf.size());
            return pair;
        }
    }

    auto genRes = crypto_->generateEd25519KeyPair();
    if (!genRes) {
        return genRes.error();
    }
    std::filesystem::create_directories(config_.dataDirectory, ec);
    std::array<std::uint8_t, kIdentityBytes> raw{};
    std::memcpy(raw.data(), genRes.value().privateKey.data(), CryptoConstants::kSignPrivateKeyBytes);
    std::memcpy(raw.data() + CryptoConstants::kSignPrivateKeyBytes,
                genRes.value().publicKey.data(),
                CryptoConstants::kSignPublicKeyBytes);
    writeFileAtomic(keyPath, QByteArray(reinterpret_cast<const char*>(raw.data()),
                                        static_cast<qsizetype>(raw.size())));
    crypto_->secureWipeFunction()(raw.data(), raw.size());
    return genRes;
}

Result<void> HubServer::loadDevices() {
    devices_.clear();
    const std::filesystem::path devPath = config_.dataDirectory / "devices.json";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(devPath, ec)) {
        return Result<void>::ok();
    }
    std::ifstream in(devPath, std::ios::binary);
    if (!in.is_open()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed, "Cannot open devices.json");
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(
        QByteArray(text.data(), static_cast<qsizetype>(text.size())), &err);
    if (err.error != QJsonParseError::NoError || !doc.isArray()) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "devices.json is invalid");
    }
    for (const auto& v : doc.array()) {
        const QJsonObject o = v.toObject();
        PairedDevice d{};
        d.peerId = o.value("peerId").toString().toStdString();
        d.label = o.value("label").toString().toStdString();
        d.pairedAtEpochMs = o.value("pairedAtEpochMs").toInteger(0);
        if (!fromHexExact(o.value("publicKey").toString().toStdString(), d.publicKey)) {
            continue;
        }
        devices_[d.peerId] = std::move(d);
    }
    return Result<void>::ok();
}

Result<void> HubServer::saveDevices() const {
    QJsonArray arr;
    for (const auto& [_, d] : devices_) {
        arr.append(QJsonObject{
            {"peerId", QString::fromStdString(d.peerId)},
            {"label", QString::fromStdString(d.label)},
            {"publicKey", QString::fromStdString(toHex(d.publicKey))},
            {"pairedAtEpochMs", static_cast<qint64>(d.pairedAtEpochMs)}
        });
    }
    writeFileAtomic(config_.dataDirectory / "devices.json",
                    QJsonDocument(arr).toJson(QJsonDocument::Indented));
    return Result<void>::ok();
}

Result<void> HubServer::authorizeDevice(const SignPublicKey& publicKey, const std::string& label) {
    PairedDevice d{};
    d.peerId = peerIdFromKey(publicKey);
    d.label = label.empty() ? d.peerId : label;
    d.publicKey = publicKey;
    d.pairedAtEpochMs = nowEpochMs();
    devices_[d.peerId] = std::move(d);
    return saveDevices();
}

Result<void> HubServer::revokeDevice(const std::string& peerId) {
    devices_.erase(peerId);
    return saveDevices();
}

bool HubServer::isDeviceAuthorized(const SignPublicKey& publicKey) const noexcept {
    const std::string id = peerIdFromKey(publicKey);
    const auto it = devices_.find(id);
    if (it == devices_.end()) {
        return false;
    }
    return crypto_->constantTimeEquals(it->second.publicKey, publicKey);
}

std::vector<PairedDevice> HubServer::pairedDevices() const {
    std::vector<PairedDevice> out;
    out.reserve(devices_.size());
    for (const auto& [_, d] : devices_) {
        out.push_back(d);
    }
    return out;
}

void HubServer::openPairingWindow(std::uint32_t durationSec) {
    pairingOpen_ = true;
    pairingTimer_.setInterval(std::chrono::seconds(std::max(1U, durationSec)));
    pairingTimer_.start();
}

void HubServer::closePairingWindow() {
    pairingOpen_ = false;
    pairingTimer_.stop();
}

bool HubServer::isPairingOpen() const noexcept {
    return pairingOpen_ || checkAndConsumePairingFlag();
}

bool HubServer::checkAndConsumePairingFlag() const {
    const std::filesystem::path flag = config_.dataDirectory / "pairing.until";
    std::error_code ec;
    if (!std::filesystem::is_regular_file(flag, ec)) {
        return false;
    }
    std::ifstream in(flag);
    std::int64_t untilMs = 0;
    in >> untilMs;
    return nowEpochMs() <= untilMs;
}

Result<void> HubServer::start() {
    if (running_) {
        return Result<void>::ok();
    }
    std::error_code ec;
    std::filesystem::create_directories(config_.dataDirectory, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }

    auto idRes = loadOrCreateIdentity();
    if (!idRes) return idRes.error();
    identity_ = std::move(idRes.value());
    hubDeviceId_ = deviceIdFromKey(identity_.publicKey);

    auto devRes = loadDevices();
    if (!devRes) return devRes.error();

    auto catRes = catalog_->load();
    if (!catRes) return catRes.error();

    if (!server_.listen(QHostAddress::Any, config_.port)) {
        return Error::make(ErrorCategory::Transport, ErrorCode::ConnectionFailed,
                           server_.errorString().toStdString());
    }

    gcTimer_.setInterval(std::chrono::minutes(std::max(1U, config_.gcIntervalMinutes)));
    gcTimer_.start();
    statusTimer_.setInterval(std::chrono::seconds(10));
    statusTimer_.start();
    running_ = true;
    (void)writeStatusFile();
    return Result<void>::ok();
}

void HubServer::stop() {
    if (!running_) return;
    running_ = false;
    gcTimer_.stop();
    statusTimer_.stop();
    pairingTimer_.stop();
    server_.close();
    (void)catalog_->compact();
}

std::uint16_t HubServer::listeningPort() const noexcept {
    return server_.serverPort();
}

Result<sync::GarbageCollectReport> HubServer::runGarbageCollect(bool dryRun) {
    sync::GarbageCollectPolicy pol{};
    pol.autoPurgeTrash = config_.autoPurgeTrash;
    pol.trashRetentionDays = config_.trashRetentionDays;
    pol.orphanGraceHours = SyncConstants::kGcGracePeriodHours;
    pol.dryRun = dryRun;
    return sync::CasGarbageCollector::run(*cas_, *catalog_, pol, nowEpochMs());
}

Result<sync::FileRevision> HubServer::restorePath(std::string_view rawPath) {
    return catalog_->restoreEntry(rawPath, hubDeviceId_, nowEpochMs());
}

Result<void> HubServer::writeStatusFile() const {
    const auto st = catalog_->stats();
    const auto blobs = cas_->listAllBlobs();
    std::uint64_t storedBytes = 0;
    for (const auto& b : blobs) {
        storedBytes += b.storedBytes;
    }
    const QJsonObject obj{
        {"status", running_ ? "ok" : "stopped"},
        {"port", static_cast<int>(listeningPort())},
        {"pairedDevices", static_cast<int>(devices_.size())},
        {"liveFiles", static_cast<qint64>(st.liveFiles)},
        {"tombstones", static_cast<qint64>(st.tombstones)},
        {"historyRevisions", static_cast<qint64>(st.historyRevisions)},
        {"latestRevisionSeq", static_cast<qint64>(st.latestRevisionSeq)},
        {"casBlobs", static_cast<qint64>(blobs.size())},
        {"casStoredBytes", static_cast<qint64>(storedBytes)},
        {"autoPurgeTrash", config_.autoPurgeTrash},
        {"trashRetentionDays", static_cast<int>(config_.trashRetentionDays)},
        {"updatedAtEpochMs", static_cast<qint64>(nowEpochMs())}
    };
    writeFileAtomic(config_.dataDirectory / "status.json",
                    QJsonDocument(obj).toJson(QJsonDocument::Compact));
    return Result<void>::ok();
}

void HubServer::handleSyncFrame(
    std::uint8_t rawType,
    std::span<const std::uint8_t> plaintext,
    const SignPublicKey& peerKey,
    std::function<void(std::uint8_t, std::span<const std::uint8_t>)> replyFn) {
    const auto type = static_cast<FrameType>(rawType);
    const sync::DeviceId peerDevId = deviceIdFromKey(peerKey);

    if (type == FrameType::SyncHello) {
        std::vector<std::uint8_t> resp;
        appendU64(resp, hubDeviceId_);
        appendU64(resp, catalog_->latestRevisionSeq());
        appendU64(resp, peerDevId);
        replyFn(static_cast<std::uint8_t>(FrameType::SyncHello), resp);
        return;
    }

    if (type == FrameType::SyncDeltaRequest) {
        if (plaintext.size() < 8U) return;
        const std::uint64_t afterSeq = wire_le::readU64(plaintext.data());
        const auto changes = catalog_->changesSince(afterSeq, SyncConstants::kMaxDeltaPage);
        QJsonArray arr;
        for (const auto& r : changes) {
            arr.append(revisionToJson(r));
        }
        const QByteArray json = QJsonDocument(arr).toJson(QJsonDocument::Compact);
        replyFn(static_cast<std::uint8_t>(FrameType::SyncDeltaResponse),
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(json.constData()),
                    static_cast<std::size_t>(json.size())));
        return;
    }

    if (type == FrameType::SyncHasChunks) {
        if (plaintext.size() < 4U) return;
        const std::uint32_t count = wire_le::readU32(plaintext.data());
        if (count > SyncConstants::kMaxBatchHashes ||
            plaintext.size() != 4U + (static_cast<std::size_t>(count) * CryptoConstants::kHashBytes)) {
            return;
        }
        std::vector<HashDigest> digests(count);
        for (std::uint32_t i = 0; i < count; ++i) {
            std::memcpy(digests[i].data(),
                        plaintext.data() + 4U + (i * CryptoConstants::kHashBytes),
                        CryptoConstants::kHashBytes);
        }
        const auto exists = cas_->hasChunksBatch(digests);
        const std::size_t bitBytes = (exists.size() + 7U) / 8U;
        std::vector<std::uint8_t> missingBits(bitBytes, 0U);
        for (std::size_t i = 0; i < exists.size(); ++i) {
            if (!exists[i]) {
                missingBits[i / 8U] |= static_cast<std::uint8_t>(1U << (i % 8U));
            }
        }
        std::vector<std::uint8_t> resp;
        appendU32(resp, count);
        resp.insert(resp.end(), missingBits.begin(), missingBits.end());
        replyFn(static_cast<std::uint8_t>(FrameType::SyncMissingChunks), resp);
        return;
    }

    if (type == FrameType::SyncPutChunk) {
        if (plaintext.size() < CryptoConstants::kHashBytes) return;
        HashDigest dig{};
        std::memcpy(dig.data(), plaintext.data(), CryptoConstants::kHashBytes);
        const auto data = plaintext.subspan(CryptoConstants::kHashBytes);
        auto putRes = cas_->putChunk(dig, data, *crypto_);
        std::array<std::uint8_t, 1> status{static_cast<std::uint8_t>(putRes ? 0U : 1U)};
        replyFn(static_cast<std::uint8_t>(FrameType::ChunkAck), status);
        return;
    }

    if (type == FrameType::SyncGetChunk) {
        if (plaintext.size() != CryptoConstants::kHashBytes) return;
        HashDigest dig{};
        std::memcpy(dig.data(), plaintext.data(), CryptoConstants::kHashBytes);
        auto getRes = cas_->getChunk(dig, *crypto_);
        if (!getRes) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        std::vector<std::uint8_t> resp;
        resp.reserve(dig.size() + getRes.value().size());
        resp.insert(resp.end(), dig.begin(), dig.end());
        resp.insert(resp.end(), getRes.value().begin(), getRes.value().end());
        replyFn(static_cast<std::uint8_t>(FrameType::SyncGetChunk), resp);
        return;
    }

    if (type == FrameType::SyncCommitEntry) {
        const QJsonDocument doc = QJsonDocument::fromJson(
            QByteArray(reinterpret_cast<const char*>(plaintext.data()),
                       static_cast<qsizetype>(plaintext.size())));
        if (!doc.isObject()) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        auto revOpt = jsonToRevision(doc.object());
        if (!revOpt) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        revOpt->lastWriter = peerDevId;
        auto commitRes = catalog_->commitEntry(std::move(*revOpt));
        if (!commitRes) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        QJsonObject out{
            {"outcome", static_cast<int>(commitRes.value().outcome)},
            {"head", revisionToJson(commitRes.value().headRevision)}
        };
        if (commitRes.value().conflictCopy.has_value()) {
            out.insert("conflictCopy", revisionToJson(*commitRes.value().conflictCopy));
        }
        const QByteArray json = QJsonDocument(out).toJson(QJsonDocument::Compact);
        replyFn(static_cast<std::uint8_t>(FrameType::SyncCommitEntry),
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(json.constData()),
                    static_cast<std::size_t>(json.size())));
        return;
    }

    if (type == FrameType::SyncTombstone) {
        const QJsonDocument doc = QJsonDocument::fromJson(
            QByteArray(reinterpret_cast<const char*>(plaintext.data()),
                       static_cast<qsizetype>(plaintext.size())));
        if (!doc.isObject()) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        const QJsonObject o = doc.object();
        const std::string path = o.value("path").toString().toStdString();
        const QByteArray clockRaw = QByteArray::fromHex(o.value("clock").toString().toLatin1());
        auto clockRes = sync::VectorClock::deserialize(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(clockRaw.constData()),
            static_cast<std::size_t>(clockRaw.size())));
        if (!clockRes) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        auto tombRes = catalog_->markTombstone(path, peerDevId, clockRes.value(), nowEpochMs());
        if (!tombRes) {
            replyFn(static_cast<std::uint8_t>(FrameType::ControlError), {});
            return;
        }
        const QByteArray json = QJsonDocument(revisionToJson(tombRes.value())).toJson(QJsonDocument::Compact);
        replyFn(static_cast<std::uint8_t>(FrameType::SyncTombstone),
                std::span<const std::uint8_t>(
                    reinterpret_cast<const std::uint8_t*>(json.constData()),
                    static_cast<std::size_t>(json.size())));
    }
}

void HubServer::onNewConnection() {
    while (server_.hasPendingConnections()) {
        QTcpSocket* sock = server_.nextPendingConnection();
        if (!sock) continue;

        auto noise = std::make_shared<NoiseSession>(
            HandshakeRole::Responder,
            *crypto_,
            cloneSignKeyPair(identity_, crypto_->secureWipeFunction()),
            clock_.get());
        auto transportPtr = std::make_shared<qt::QTcpTransportAdapter*>(nullptr);

        auto* transport = new qt::QTcpTransportAdapter(
            sock,
            [this, noise, transportPtr](std::span<const std::uint8_t> rawFrame) {
                auto dec = decodeFrame(rawFrame);
                if (!dec) return;
                const auto& hdr = dec.value().header;
                const auto payload = dec.value().payload;
                auto* t = *transportPtr;
                if (!t) return;

                if (hdr.type == FrameType::HandshakeInit) {
                    auto msg2 = noise->handleInitiatorHelloAndReply(payload);
                    if (!msg2) {
                        t->close();
                        return;
                    }
                    sendRawFrame(t, FrameType::HandshakeResp, msg2.value());
                    return;
                }

                if (hdr.type == FrameType::HandshakeFinish) {
                    auto fin = noise->handleInitiatorFinish(payload);
                    if (!fin) {
                        t->close();
                        return;
                    }
                    const SignPublicKey& peerKey = noise->peerIdentityKey();
                    bool newlyPaired = false;
                    if (!isDeviceAuthorized(peerKey)) {
                        if (!isPairingOpen()) {
                            emit clientRejected(QStringLiteral("Unauthorized device (pairing window closed)"));
                            sendRawFrame(t, FrameType::ControlError, {});
                            t->close();
                            return;
                        }
                        if (authorizeDevice(peerKey, peerIdFromKey(peerKey))) {
                            newlyPaired = true;
                        }
                    }
                    emit clientAuthenticated(QString::fromStdString(peerIdFromKey(peerKey)), newlyPaired);
                    return;
                }

                if (!noise->isEstablished()) {
                    t->close();
                    return;
                }
                if (!isDeviceAuthorized(noise->peerIdentityKey())) {
                    t->close();
                    return;
                }
                if ((hdr.flags & FrameFlags::kEncrypted) == 0U) {
                    t->close();
                    return;
                }
                auto opened = noise->open(hdr.streamId, hdr.sequence, {}, payload);
                if (!opened) {
                    t->close();
                    return;
                }
                handleSyncFrame(
                    static_cast<std::uint8_t>(hdr.type),
                    opened.value(),
                    noise->peerIdentityKey(),
                    [t, noise](std::uint8_t respType, std::span<const std::uint8_t> respPlain) {
                        sendSealedFrame(t, *noise, static_cast<FrameType>(respType), respPlain);
                    });
            },
            [transportPtr]() {
                if (*transportPtr) {
                    (*transportPtr)->deleteLater();
                    *transportPtr = nullptr;
                }
            },
            this);
        *transportPtr = transport;
        transport->setIdleTimeout(SecurityLimits::kIdleTimeout);
    }
}

} // namespace evbulut::hub
