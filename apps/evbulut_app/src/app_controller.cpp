#include "app_controller.hpp"

#include "format_utils.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/platform_fs.hpp"
#include "evbulut/crypto/openssl_crypto_provider.hpp"

#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>
#include <QVariantMap>

#include <cstring>
#include <filesystem>

namespace evbulut::app {
namespace {

constexpr std::size_t kIdentityFileBytes =
    CryptoConstants::kSignPrivateKeyBytes + CryptoConstants::kSignPublicKeyBytes;

std::filesystem::path toFsPath(const QString& path) {
#if defined(_WIN32)
    return std::filesystem::path(path.toStdWString());
#else
    return std::filesystem::path(path.toStdString());
#endif
}

QString friendlyNetworkError(const QString& raw) {
    Q_UNUSED(raw);
    return QStringLiteral("Aynı ağdaki cihazlar bulunamıyor. Ağ veya güvenlik duvarı ayarınızı kontrol edin.");
}

} // namespace

AppController::AppController(QObject* parent)
    : QObject(parent),
      crypto_(std::make_unique<crypto::OpenSslCryptoProvider>()),
      settings_(QDir(configDirectory()).filePath(QStringLiteral("settings.json")), this),
      trustStore_(QDir(configDirectory()).filePath(QStringLiteral("trusted_peers.json")), crypto_.get()),
      peerModel_(this),
      transferModel_(this),
      tray_(this) {
    connect(&tray_, &TrayManager::openRequested, this, &AppController::showWindowRequested);
    connect(&tray_, &TrayManager::openFolderRequested, this, &AppController::openTargetDirectory);
    connect(&tray_, &TrayManager::quitRequested, this, &AppController::requestQuit);

    connect(&settings_, &AppSettings::deviceNameChanged, this, [this](const QString&) {
        if (node_ && activeHandles_.empty()) {
            startNode();
        }
    });
}

AppController::~AppController() {
    if (node_) {
        node_->stop();
    }
}

QString AppController::configDirectory() {
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    return dir.isEmpty() ? QDir::home().filePath(QStringLiteral(".evbulut")) : dir;
}

std::optional<SignKeyPair> AppController::loadOrCreateIdentity(ICryptoProvider& crypto) const {
    const QString dirPath = configDirectory();
    QDir().mkpath(dirPath);
    const QString keyPath = QDir(dirPath).filePath(QStringLiteral("identity.key"));

    QFile inFile(keyPath);
    if (inFile.exists() && inFile.open(QIODevice::ReadOnly)) {
        const QByteArray raw = inFile.readAll();
        inFile.close();
        if (static_cast<std::size_t>(raw.size()) == kIdentityFileBytes) {
            SignKeyPair pair{};
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(raw.constData());
            pair.privateKey = SecretBytes(
                std::span<const std::uint8_t>(bytes, CryptoConstants::kSignPrivateKeyBytes),
                crypto.secureWipeFunction());
            std::memcpy(pair.publicKey.data(),
                        bytes + CryptoConstants::kSignPrivateKeyBytes,
                        CryptoConstants::kSignPublicKeyBytes);
            return pair;
        }
    }

    auto genRes = crypto.generateEd25519KeyPair();
    if (!genRes) {
        return std::nullopt;
    }

    QByteArray out(static_cast<qsizetype>(kIdentityFileBytes), '\0');
    std::memcpy(out.data(),
                genRes.value().privateKey.data(),
                CryptoConstants::kSignPrivateKeyBytes);
    std::memcpy(out.data() + CryptoConstants::kSignPrivateKeyBytes,
                genRes.value().publicKey.data(),
                CryptoConstants::kSignPublicKeyBytes);

    const QString tmpPath = keyPath + QStringLiteral(".tmp");
    {
        QFile tmp(tmpPath);
        if (tmp.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            tmp.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
            if (tmp.write(out) == out.size()) {
                tmp.flush();
                tmp.close();
                if (!platform_fs::atomicReplaceFile(toFsPath(tmpPath), toFsPath(keyPath))) {
                    QFile::remove(tmpPath);
                }
            } else {
                tmp.close();
                QFile::remove(tmpPath);
            }
        }
    }

    crypto.secureWipeFunction()(reinterpret_cast<std::uint8_t*>(out.data()),
                                static_cast<std::size_t>(out.size()));
    return std::move(genRes.value());
}

Result<void> AppController::start() {
    (void)settings_.load();
    QDir().mkpath(settings_.targetDirectory());

    const auto trustRes = trustStore_.load();
    if (!trustRes) {
        setNetworkWarning(QStringLiteral("Güvenilen cihaz listesi okunamadı; güvenlik için onaylar korunuyor."));
    }
    emit trustedPeersChanged();

    startNode();
    tray_.show();
    return Result<void>::ok();
}

void AppController::startNode() {
    if (node_) {
        node_->stop();
        node_.reset();
    }
    peerModel_.clear();

    // Single optimal opinionated configuration (zero user knobs).
    auto cfg = qt::NodeConfig::defaults()
                   .withDeviceName(settings_.deviceName())
                   .withTargetDirectory(settings_.targetDirectory())
                   .withTransferPort(ProtocolConstants::kDefaultTransferPort)
                   .withDiscoveryPort(ProtocolConstants::kDefaultDiscoveryPort)
                   .withDiscoveryEnabled(true)
                   .withCompressionEnabled(true)
                   .withDeltaDedupEnabled(true)
                   .withCaseCollisionPolicy(CaseCollisionPolicy::AutoSuffix)
                   .withMaxParallelStreams(MultiStreamConstants::kDefaultMaxParallelStreams);

    auto nodeCrypto = std::make_unique<crypto::OpenSslCryptoProvider>();
    auto identity = loadOrCreateIdentity(*nodeCrypto);

    node_ = std::make_unique<qt::EvBulutNode>(
        std::move(cfg), std::move(nodeCrypto), this, std::move(identity));
    wireNodeSignals();

    auto startRes = node_->start();
    if (!startRes) {
        // Fallback to an ephemeral transfer port so the user can still send immediately.
        node_->stop();
        auto fallbackCfg = qt::NodeConfig::defaults()
                               .withDeviceName(settings_.deviceName())
                               .withTargetDirectory(settings_.targetDirectory())
                               .withTransferPort(0)
                               .withDiscoveryPort(ProtocolConstants::kDefaultDiscoveryPort)
                               .withDiscoveryEnabled(true)
                               .withCompressionEnabled(true)
                               .withDeltaDedupEnabled(true)
                               .withCaseCollisionPolicy(CaseCollisionPolicy::AutoSuffix)
                               .withMaxParallelStreams(MultiStreamConstants::kDefaultMaxParallelStreams);
        auto fallbackCrypto = std::make_unique<crypto::OpenSslCryptoProvider>();
        auto fallbackIdentity = loadOrCreateIdentity(*fallbackCrypto);
        node_ = std::make_unique<qt::EvBulutNode>(
            std::move(fallbackCfg), std::move(fallbackCrypto), this, std::move(fallbackIdentity));
        wireNodeSignals();
        const auto fallbackRes = node_->start();
        if (!fallbackRes) {
            setNetworkWarning(friendlyNetworkError(QString::fromStdString(fallbackRes.error().message)));
            return;
        }
    }
    setNetworkWarning({});
}

void AppController::wireNodeSignals() {
    connect(node_.get(), &qt::EvBulutNode::peerDiscovered, this, [this](const PeerInfo& info) {
        PeerEntry entry{};
        entry.peerId = QString::fromStdString(info.peerId);
        entry.displayName = QString::fromStdString(info.displayName);
        entry.platform = QString::fromStdString(info.platform);
        entry.identityKey = info.identityKey;
        entry.trustStatus = trustStore_.verifyPeer(entry.peerId, entry.identityKey);
        peerModel_.upsertPeer(entry);
    });

    connect(node_.get(), &qt::EvBulutNode::peerLost, this, [this](const QString& peerId) {
        peerModel_.removePeer(peerId);
    });

    connect(node_.get(), &qt::EvBulutNode::errorOccurred, this, [this](const QString& msg) {
        setNetworkWarning(friendlyNetworkError(msg));
    });

    connect(node_.get(), &qt::EvBulutNode::incomingOffer, this, [this](qt::IncomingTransfer* offer) {
        if (!offer) {
            return;
        }
        PendingOffer pending{};
        pending.offer = offer;
        pending.senderPeerId = offer->senderPeerId();
        pending.senderKey = offer->senderIdentityKey();
        pending.trustStatus = trustStore_.verifyPeer(pending.senderPeerId, pending.senderKey);

        if (const auto known = peerModel_.findPeer(pending.senderPeerId)) {
            pending.senderName = known->displayName;
            pending.senderPlatform = known->platform;
        } else {
            pending.senderName = QStringLiteral("Bir cihaz");
            pending.senderPlatform = QString{};
        }

        const bool wasEmpty = offerQueue_.empty();
        offerQueue_.push_back(std::move(pending));
        if (wasEmpty) {
            emit pendingOfferChanged();
        }
        tray_.notify(QStringLiteral("Yeni dosya"),
                     QStringLiteral("%1 size dosya göndermek istiyor").arg(offerQueue_.back().senderName));
        emit showWindowRequested();
    });
}

void AppController::setNetworkWarning(const QString& message) {
    if (networkWarning_ == message) {
        return;
    }
    networkWarning_ = message;
    emit networkWarningChanged();
}

QVariantList AppController::trustedPeers() const {
    QVariantList list;
    for (const auto& rec : trustStore_.trustedPeers()) {
        QVariantMap map;
        map.insert(QStringLiteral("peerId"), rec.peerId);
        map.insert(QStringLiteral("displayName"), rec.displayName);
        map.insert(QStringLiteral("platform"), rec.platform);
        list.append(map);
    }
    return list;
}

QString AppController::pendingOfferSenderName() const {
    return offerQueue_.empty() ? QString{} : offerQueue_.front().senderName;
}

QString AppController::pendingOfferFileName() const {
    if (offerQueue_.empty() || !offerQueue_.front().offer) {
        return QString{};
    }
    const QFileInfo fi(offerQueue_.front().offer->relativePath());
    return fi.fileName().isEmpty() ? offerQueue_.front().offer->relativePath() : fi.fileName();
}

QString AppController::pendingOfferSizeText() const {
    if (offerQueue_.empty() || !offerQueue_.front().offer) {
        return QString{};
    }
    return formatByteSize(offerQueue_.front().offer->totalBytes());
}

QString AppController::pendingOfferCode() const {
    if (offerQueue_.empty() || !offerQueue_.front().offer) {
        return QString{};
    }
    return formatVerificationCode(offerQueue_.front().offer->verificationCode());
}

bool AppController::pendingOfferKeyChanged() const noexcept {
    return !offerQueue_.empty() && offerQueue_.front().trustStatus == TrustStatus::KeyChanged;
}

bool AppController::pendingOfferTrusted() const noexcept {
    return !offerQueue_.empty() && offerQueue_.front().trustStatus == TrustStatus::Trusted;
}

QStringList AppController::urlsToLocalPaths(const QList<QUrl>& urls) {
    QStringList out;
    out.reserve(urls.size());
    for (const QUrl& url : urls) {
        const QString local = url.isLocalFile() ? url.toLocalFile() : url.toString();
        if (!local.isEmpty() && QFileInfo::exists(local)) {
            out.append(local);
        }
    }
    return out;
}

bool AppController::parseEndpoint(const QString& raw, QString& outHost, std::uint16_t& outPort) {
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    const qsizetype colon = trimmed.lastIndexOf(QLatin1Char(':'));
    if (colon > 0 && colon + 1 < trimmed.size()) {
        bool ok = false;
        const uint portVal = trimmed.mid(colon + 1).toUInt(&ok);
        if (ok && portVal > 0U && portVal <= 65535U) {
            outHost = trimmed.left(colon).trimmed();
            outPort = static_cast<std::uint16_t>(portVal);
            return !outHost.isEmpty();
        }
    }
    outHost = trimmed;
    outPort = ProtocolConstants::kDefaultTransferPort;
    return true;
}

void AppController::trackTransferHandle(qt::TransferHandle* handle,
                                        const QString& displayName,
                                        TransferDirection direction) {
    if (!handle) {
        return;
    }
    const QString txId = handle->transferId();
    activeHandles_[txId.toStdString()] = handle;

    TransferItem item{};
    item.transferId = txId;
    item.name = displayName;
    item.direction = direction;
    item.state = handle->state();
    item.bytesTotal = handle->progress().bytesTotal;
    item.bytesTransferred = handle->progress().bytesTransferred;
    item.ratio = handle->progress().completionRatio;
    transferModel_.upsertTransfer(item);

    connect(handle, &qt::TransferHandle::stateChanged, this,
            [this, txId](TransferState st) {
                transferModel_.updateState(txId, st);
                if (st == TransferState::Completed ||
                    st == TransferState::Cancelled ||
                    st == TransferState::Failed) {
                    activeHandles_.erase(txId.toStdString());
                }
            });

    connect(handle, &qt::TransferHandle::progressChanged, this,
            [this, txId](const TransferProgress& prog) {
                transferModel_.updateProgress(txId, prog);
            });

    connect(handle, &qt::TransferHandle::completed, this,
            [this, displayName, direction]() {
                tray_.notify(
                    QStringLiteral("Tamamlandı"),
                    direction == TransferDirection::Send
                        ? QStringLiteral("%1 gönderildi.").arg(displayName)
                        : QStringLiteral("%1 kaydedildi.").arg(displayName));
            });

    connect(handle, &qt::TransferHandle::failed, this,
            [this, txId](const QString& reason) {
                transferModel_.setError(txId, reason);
                activeHandles_.erase(txId.toStdString());
            });
}

void AppController::sendUrlsToPeer(const QString& peerId, const QList<QUrl>& urls) {
    if (!node_) {
        return;
    }
    for (const QString& path : urlsToLocalPaths(urls)) {
        qt::TransferHandle* handle = node_->sendPath(peerId, path);
        trackTransferHandle(handle, QFileInfo(path).fileName(), TransferDirection::Send);
    }
}

void AppController::sendUrlsToEndpoint(const QString& address, const QList<QUrl>& urls) {
    if (!node_) {
        return;
    }
    QString host;
    std::uint16_t port = ProtocolConstants::kDefaultTransferPort;
    if (!parseEndpoint(address, host, port)) {
        return;
    }
    for (const QString& path : urlsToLocalPaths(urls)) {
        qt::TransferHandle* handle = node_->sendPathToEndpoint(host, port, path);
        trackTransferHandle(handle, QFileInfo(path).fileName(), TransferDirection::Send);
    }
}

void AppController::acceptPendingOffer(bool trustDevice) {
    if (offerQueue_.empty()) {
        return;
    }
    PendingOffer pending = std::move(offerQueue_.front());
    offerQueue_.pop_front();

    if (trustDevice && !pending.senderPeerId.isEmpty()) {
        if (trustStore_.trustPeer(pending.senderPeerId,
                                  pending.senderName,
                                  pending.senderKey,
                                  pending.senderPlatform)) {
            peerModel_.setTrustStatus(pending.senderPeerId, TrustStatus::Trusted);
            emit trustedPeersChanged();
        }
    }

    if (pending.offer) {
        QDir().mkpath(settings_.targetDirectory());
        const QString name = QFileInfo(pending.offer->relativePath()).fileName();
        qt::TransferHandle* handle = pending.offer->acceptToDirectory(settings_.targetDirectory());
        trackTransferHandle(handle,
                            name.isEmpty() ? pending.offer->relativePath() : name,
                            TransferDirection::Receive);
        pending.offer->deleteLater();
    }

    emit pendingOfferChanged();
}

void AppController::rejectPendingOffer() {
    if (offerQueue_.empty()) {
        return;
    }
    PendingOffer pending = std::move(offerQueue_.front());
    offerQueue_.pop_front();
    if (pending.offer) {
        pending.offer->reject();
        pending.offer->deleteLater();
    }
    emit pendingOfferChanged();
}

void AppController::pauseTransfer(const QString& transferId) {
    const auto it = activeHandles_.find(transferId.toStdString());
    if (it != activeHandles_.end() && it->second) {
        it->second->pause();
    }
}

void AppController::resumeTransfer(const QString& transferId) {
    const auto it = activeHandles_.find(transferId.toStdString());
    if (it != activeHandles_.end() && it->second) {
        it->second->resume();
    }
}

void AppController::cancelTransfer(const QString& transferId) {
    const auto it = activeHandles_.find(transferId.toStdString());
    if (it != activeHandles_.end() && it->second) {
        it->second->cancel();
    }
}

void AppController::dismissTransfer(const QString& transferId) {
    transferModel_.dismissTransfer(transferId);
}

void AppController::revokeTrustedPeer(const QString& peerId) {
    if (trustStore_.revokePeer(peerId)) {
        peerModel_.setTrustStatus(peerId, TrustStatus::Unknown);
        emit trustedPeersChanged();
    }
}

void AppController::openTargetDirectory() {
    QDir().mkpath(settings_.targetDirectory());
    QDesktopServices::openUrl(QUrl::fromLocalFile(settings_.targetDirectory()));
}

void AppController::requestQuit() {
    if (quitting_) {
        return;
    }
    quitting_ = true;
    emit quittingChanged();
    emit quitApplicationRequested();
}

} // namespace evbulut::app
