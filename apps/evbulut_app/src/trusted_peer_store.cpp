#include "trusted_peer_store.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/platform_fs.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <algorithm>
#include <cstring>
#include <filesystem>

namespace evbulut::app {
namespace {

constexpr int kStoreSchemaVersion = 1;

bool constantTimeEqualFallback(const SignPublicKey& a, const SignPublicKey& b) noexcept {
    volatile std::uint8_t diff = 0U;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff = static_cast<std::uint8_t>(diff | static_cast<std::uint8_t>(a[i] ^ b[i]));
    }
    return diff == 0U;
}

QString toHex(const SignPublicKey& key) {
    return QString::fromLatin1(
        QByteArray(reinterpret_cast<const char*>(key.data()),
                   static_cast<qsizetype>(key.size())).toHex());
}

bool fromHex(const QString& hex, SignPublicKey& out) {
    if (hex.size() != static_cast<qsizetype>(out.size() * 2U)) {
        return false;
    }
    const QByteArray raw = QByteArray::fromHex(hex.toLatin1());
    if (raw.size() != static_cast<qsizetype>(out.size())) {
        return false;
    }
    std::memcpy(out.data(), raw.constData(), out.size());
    return true;
}

std::filesystem::path toFsPath(const QString& path) {
#if defined(_WIN32)
    return std::filesystem::path(path.toStdWString());
#else
    return std::filesystem::path(path.toStdString());
#endif
}

} // namespace

TrustedPeerStore::TrustedPeerStore(QString filePath, const ICryptoProvider* crypto)
    : filePath_(std::move(filePath)), crypto_(crypto) {}

bool TrustedPeerStore::keysMatch(const SignPublicKey& a, const SignPublicKey& b) const noexcept {
    if (crypto_ != nullptr) {
        return crypto_->constantTimeEquals(a, b);
    }
    return constantTimeEqualFallback(a, b);
}

Result<void> TrustedPeerStore::load() {
    QFile file(filePath_);
    if (!file.exists()) {
        records_.clear();
        return Result<void>::ok();
    }
    if (!file.open(QIODevice::ReadOnly)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           file.errorString().toStdString());
    }

    QJsonParseError parseErr{};
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &parseErr);
    if (parseErr.error != QJsonParseError::NoError || !doc.isObject()) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Trusted peer store JSON is invalid");
    }

    const QJsonObject root = doc.object();
    const int version = root.value(QStringLiteral("version")).toInt(0);
    if (version != kStoreSchemaVersion || !root.value(QStringLiteral("peers")).isArray()) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Trusted peer store schema version mismatch");
    }

    std::unordered_map<std::string, TrustedPeerRecord> parsed;
    const QJsonArray arr = root.value(QStringLiteral("peers")).toArray();
    for (const QJsonValue& val : arr) {
        if (!val.isObject()) {
            return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                               "Trusted peer entry is not an object");
        }
        const QJsonObject obj = val.toObject();
        TrustedPeerRecord rec{};
        rec.peerId = obj.value(QStringLiteral("peerId")).toString().trimmed();
        rec.displayName = obj.value(QStringLiteral("displayName")).toString();
        rec.platform = obj.value(QStringLiteral("platform")).toString();
        rec.trustedAtEpochMs = obj.value(QStringLiteral("trustedAtEpochMs")).toInteger(0);
        const QString keyHex = obj.value(QStringLiteral("publicKey")).toString();
        if (rec.peerId.isEmpty() || !fromHex(keyHex, rec.publicKey)) {
            return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                               "Trusted peer entry has invalid peerId or publicKey");
        }
        parsed[rec.peerId.toStdString()] = std::move(rec);
    }

    records_ = std::move(parsed);
    return Result<void>::ok();
}

Result<void> TrustedPeerStore::save() const {
    const QFileInfo fi(filePath_);
    const QDir dir = fi.dir();
    if (!dir.exists() && !dir.mkpath(QStringLiteral("."))) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed,
                           "Failed to create directory for trusted peer store");
    }

    QJsonArray peersArr;
    for (const auto& rec : trustedPeers()) {
        QJsonObject obj;
        obj.insert(QStringLiteral("peerId"), rec.peerId);
        obj.insert(QStringLiteral("displayName"), rec.displayName);
        obj.insert(QStringLiteral("platform"), rec.platform);
        obj.insert(QStringLiteral("publicKey"), toHex(rec.publicKey));
        obj.insert(QStringLiteral("trustedAtEpochMs"), static_cast<qint64>(rec.trustedAtEpochMs));
        peersArr.append(obj);
    }

    QJsonObject root;
    root.insert(QStringLiteral("version"), kStoreSchemaVersion);
    root.insert(QStringLiteral("peers"), peersArr);
    const QByteArray payload = QJsonDocument(root).toJson(QJsonDocument::Indented);

    const QString tmpPath = filePath_ + QStringLiteral(".tmp");
    {
        QFile tmp(tmpPath);
        if (!tmp.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                               tmp.errorString().toStdString());
        }
        if (tmp.write(payload) != payload.size()) {
            tmp.close();
            QFile::remove(tmpPath);
            return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                               "Short write while saving trusted peer store");
        }
        tmp.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        tmp.flush();
        tmp.close();
    }

    auto replaceRes = platform_fs::atomicReplaceFile(toFsPath(tmpPath), toFsPath(filePath_));
    if (!replaceRes) {
        QFile::remove(tmpPath);
        return replaceRes;
    }
    return Result<void>::ok();
}

TrustStatus TrustedPeerStore::verifyPeer(const QString& peerId,
                                         const SignPublicKey& publicKey) const noexcept {
    if (peerId.isEmpty()) {
        return TrustStatus::Unknown;
    }
    const auto it = records_.find(peerId.toStdString());
    if (it == records_.end()) {
        return TrustStatus::Unknown;
    }
    return keysMatch(it->second.publicKey, publicKey) ? TrustStatus::Trusted : TrustStatus::KeyChanged;
}

Result<void> TrustedPeerStore::trustPeer(const QString& peerId,
                                         const QString& displayName,
                                         const SignPublicKey& publicKey,
                                         const QString& platform) {
    if (peerId.isEmpty()) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Cannot trust peer with empty peerId");
    }
    TrustedPeerRecord rec{};
    rec.peerId = peerId;
    rec.displayName = displayName.isEmpty() ? peerId : displayName;
    rec.platform = platform;
    rec.publicKey = publicKey;
    rec.trustedAtEpochMs = QDateTime::currentMSecsSinceEpoch();

    const std::string key = peerId.toStdString();
    const auto prevIt = records_.find(key);
    const bool hadPrev = (prevIt != records_.end());
    TrustedPeerRecord prev{};
    if (hadPrev) {
        prev = prevIt->second;
    }

    records_[key] = std::move(rec);
    auto saveRes = save();
    if (!saveRes) {
        if (hadPrev) {
            records_[key] = std::move(prev);
        } else {
            records_.erase(key);
        }
        return saveRes;
    }
    return Result<void>::ok();
}

Result<void> TrustedPeerStore::revokePeer(const QString& peerId) {
    const std::string key = peerId.toStdString();
    const auto it = records_.find(key);
    if (it == records_.end()) {
        return Result<void>::ok();
    }
    TrustedPeerRecord backup = it->second;
    records_.erase(it);
    auto saveRes = save();
    if (!saveRes) {
        records_[key] = std::move(backup);
        return saveRes;
    }
    return Result<void>::ok();
}

std::vector<TrustedPeerRecord> TrustedPeerStore::trustedPeers() const {
    std::vector<TrustedPeerRecord> out;
    out.reserve(records_.size());
    for (const auto& [_, rec] : records_) {
        out.push_back(rec);
    }
    std::sort(out.begin(), out.end(), [](const TrustedPeerRecord& a, const TrustedPeerRecord& b) {
        const int cmp = QString::compare(a.displayName, b.displayName, Qt::CaseInsensitive);
        if (cmp != 0) {
            return cmp < 0;
        }
        return a.peerId < b.peerId;
    });
    return out;
}

} // namespace evbulut::app
