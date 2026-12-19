#pragma once

#include "app_settings.hpp"
#include "peer_list_model.hpp"
#include "transfer_list_model.hpp"
#include "tray_manager.hpp"
#include "trusted_peer_store.hpp"

#include "evbulut/qt/evbulut_node.hpp"

#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVariantList>

#include <deque>
#include <memory>
#include <unordered_map>

namespace evbulut::app {

// Single QML bridge encapsulating EvBulut's opinionated "single right way" behavior:
// - OS system theme only
// - Adaptive Zstd (EntropyGate) always ON
// - Delta deduplication always ON
// - Parallel TCP streams = MultiStreamConstants::kDefaultMaxParallelStreams
// - Incoming confirmation with 6-digit code always required
// - Close-to-tray always active when a system tray is available
class AppController : public QObject {
    Q_OBJECT
    Q_PROPERTY(evbulut::app::AppSettings* settings READ settings CONSTANT)
    Q_PROPERTY(evbulut::app::PeerListModel* peers READ peers CONSTANT)
    Q_PROPERTY(evbulut::app::TransferListModel* transfers READ transfers CONSTANT)
    Q_PROPERTY(QVariantList trustedPeers READ trustedPeers NOTIFY trustedPeersChanged)
    Q_PROPERTY(bool hasPendingOffer READ hasPendingOffer NOTIFY pendingOfferChanged)
    Q_PROPERTY(QString pendingOfferSenderName READ pendingOfferSenderName NOTIFY pendingOfferChanged)
    Q_PROPERTY(QString pendingOfferFileName READ pendingOfferFileName NOTIFY pendingOfferChanged)
    Q_PROPERTY(QString pendingOfferSizeText READ pendingOfferSizeText NOTIFY pendingOfferChanged)
    Q_PROPERTY(QString pendingOfferCode READ pendingOfferCode NOTIFY pendingOfferChanged)
    Q_PROPERTY(bool pendingOfferKeyChanged READ pendingOfferKeyChanged NOTIFY pendingOfferChanged)
    Q_PROPERTY(bool pendingOfferTrusted READ pendingOfferTrusted NOTIFY pendingOfferChanged)
    Q_PROPERTY(QString networkWarning READ networkWarning NOTIFY networkWarningChanged)
    Q_PROPERTY(bool hasSystemTray READ hasSystemTray CONSTANT)
    Q_PROPERTY(bool isQuitting READ isQuitting NOTIFY quittingChanged)

public:
    explicit AppController(QObject* parent = nullptr);
    ~AppController() override;

    [[nodiscard]] Result<void> start();

    [[nodiscard]] AppSettings* settings() noexcept { return &settings_; }
    [[nodiscard]] PeerListModel* peers() noexcept { return &peerModel_; }
    [[nodiscard]] TransferListModel* transfers() noexcept { return &transferModel_; }
    [[nodiscard]] QVariantList trustedPeers() const;

    [[nodiscard]] bool hasPendingOffer() const noexcept { return !offerQueue_.empty(); }
    [[nodiscard]] QString pendingOfferSenderName() const;
    [[nodiscard]] QString pendingOfferFileName() const;
    [[nodiscard]] QString pendingOfferSizeText() const;
    [[nodiscard]] QString pendingOfferCode() const;
    [[nodiscard]] bool pendingOfferKeyChanged() const noexcept;
    [[nodiscard]] bool pendingOfferTrusted() const noexcept;
    [[nodiscard]] QString networkWarning() const { return networkWarning_; }
    [[nodiscard]] bool hasSystemTray() const noexcept { return tray_.isAvailable(); }
    [[nodiscard]] bool isQuitting() const noexcept { return quitting_; }

    Q_INVOKABLE void sendUrlsToPeer(const QString& peerId, const QList<QUrl>& urls);
    Q_INVOKABLE void sendUrlsToEndpoint(const QString& address, const QList<QUrl>& urls);
    Q_INVOKABLE void acceptPendingOffer(bool trustDevice);
    Q_INVOKABLE void rejectPendingOffer();
    Q_INVOKABLE void pauseTransfer(const QString& transferId);
    Q_INVOKABLE void resumeTransfer(const QString& transferId);
    Q_INVOKABLE void cancelTransfer(const QString& transferId);
    Q_INVOKABLE void dismissTransfer(const QString& transferId);
    Q_INVOKABLE void revokeTrustedPeer(const QString& peerId);
    Q_INVOKABLE void openTargetDirectory();
    Q_INVOKABLE void requestQuit();

signals:
    void trustedPeersChanged();
    void pendingOfferChanged();
    void networkWarningChanged();
    void quittingChanged();
    void showWindowRequested();
    void quitApplicationRequested();

private:
    struct PendingOffer {
        QPointer<qt::IncomingTransfer> offer;
        QString senderPeerId;
        QString senderName;
        QString senderPlatform;
        SignPublicKey senderKey{};
        TrustStatus trustStatus{TrustStatus::Unknown};
    };

    void wireNodeSignals();
    void startNode();
    void trackTransferHandle(qt::TransferHandle* handle,
                             const QString& displayName,
                             TransferDirection direction);
    void setNetworkWarning(const QString& message);
    [[nodiscard]] std::optional<SignKeyPair> loadOrCreateIdentity(ICryptoProvider& crypto) const;
    [[nodiscard]] static QString configDirectory();
    [[nodiscard]] static QStringList urlsToLocalPaths(const QList<QUrl>& urls);
    [[nodiscard]] static bool parseEndpoint(const QString& raw, QString& outHost, std::uint16_t& outPort);

    std::unique_ptr<ICryptoProvider> crypto_;
    AppSettings settings_;
    TrustedPeerStore trustStore_;
    PeerListModel peerModel_;
    TransferListModel transferModel_;
    TrayManager tray_;
    std::unique_ptr<qt::EvBulutNode> node_;
    std::deque<PendingOffer> offerQueue_{};
    std::unordered_map<std::string, QPointer<qt::TransferHandle>> activeHandles_{};
    QString networkWarning_{};
    bool quitting_{false};
};

} // namespace evbulut::app
