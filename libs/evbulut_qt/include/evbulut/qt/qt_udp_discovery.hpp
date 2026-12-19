#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QChronoTimer>
#include <QObject>
#include <QUdpSocket>

#include <unordered_map>

namespace evbulut::qt {

// Signed, nonce-protected LAN UDP multicast peer discovery backend.
// Does NOT broadcast sensitive file names or user data on the LAN.
class QUdpDiscoveryAdapter final : public QObject, public IDiscoveryBackend {
    Q_OBJECT
public:
    explicit QUdpDiscoveryAdapter(ICryptoProvider& crypto,
                                  const SignKeyPair& identityKeys,
                                  std::uint16_t discoveryPort = ProtocolConstants::kDefaultDiscoveryPort,
                                  QObject* parent = nullptr);
    ~QUdpDiscoveryAdapter() override;

    [[nodiscard]] Result<void> start(const PeerInfo& localPeer,
                                     PeerCallback onDiscovered,
                                     PeerLostCallback onLost) override;
    void stop() override;

private slots:
    void onReadyRead();
    void broadcastBeacon();
    void pruneExpiredPeers();

private:
    ICryptoProvider& crypto_;
    const SignKeyPair& identityKeys_;
    std::uint16_t port_;
    QUdpSocket socket_;
    QChronoTimer beaconTimer_;
    QChronoTimer pruneTimer_;

    PeerInfo localPeer_{};
    PeerCallback onDiscovered_{};
    PeerLostCallback onLost_{};
    std::unordered_map<std::string, PeerInfo> knownPeers_{};
};

} // namespace evbulut::qt
