#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"
#include "evbulut/qt/transfer_handle.hpp"

#include <QMetaType>
#include <QObject>
#include <QString>
#include <QTcpServer>

#include <memory>
#include <unordered_map>
#include <vector>

Q_DECLARE_METATYPE(evbulut::PeerInfo)
Q_DECLARE_METATYPE(evbulut::TransferState)
Q_DECLARE_METATYPE(evbulut::TransferProgress)

namespace evbulut::qt {

struct NodeConfig {
    QString deviceName{"EvBulut-Device"};
    QString targetDirectory{"."};
    std::uint16_t transferPort{ProtocolConstants::kDefaultTransferPort};
    std::uint16_t discoveryPort{ProtocolConstants::kDefaultDiscoveryPort};
    bool enableDiscovery{true};

    [[nodiscard]] static NodeConfig defaults() { return NodeConfig{}; }
    [[nodiscard]] NodeConfig& withDeviceName(QString name) { deviceName = std::move(name); return *this; }
    [[nodiscard]] NodeConfig& withTargetDirectory(QString dir) { targetDirectory = std::move(dir); return *this; }
    [[nodiscard]] NodeConfig& withTransferPort(std::uint16_t p) { transferPort = p; return *this; }
    [[nodiscard]] NodeConfig& withDiscoveryPort(std::uint16_t p) { discoveryPort = p; return *this; }
    [[nodiscard]] NodeConfig& withDiscoveryEnabled(bool enabled) { enableDiscovery = enabled; return *this; }
};

// High-level 5-line quickstart Qt 6.8 facade for EvBulut LAN file transfers.
// Handles Noise_XX handshake, FastCDC chunking, BLAKE3 Merkle verification,
// path sanitization, atomic platform-durable writes, and LAN peer discovery.
class EvBulutNode : public QObject {
    Q_OBJECT
public:
    explicit EvBulutNode(NodeConfig config = NodeConfig::defaults(),
                         std::unique_ptr<ICryptoProvider> crypto = nullptr,
                         QObject* parent = nullptr);
    ~EvBulutNode() override;

    [[nodiscard]] Result<void> start();
    void stop();

    [[nodiscard]] bool isRunning() const noexcept { return running_; }
    [[nodiscard]] std::uint16_t listeningPort() const noexcept;
    [[nodiscard]] std::vector<PeerInfo> discoveredPeers() const;

    // Connects directly to host:port and sends a single file over Noise_XX + Merkle verified TCP.
    TransferHandle* sendFileToEndpoint(const QString& host,
                                       std::uint16_t port,
                                       const QString& localFilePath,
                                       const QString& wireRelativePath = {});

    // Convenience overload sending to an already-discovered LAN peer.
    TransferHandle* sendFile(const QString& peerId,
                             const QString& localFilePath);

signals:
    void peerDiscovered(const evbulut::PeerInfo& peer);
    void peerLost(const QString& peerId);
    void incomingOffer(evbulut::qt::IncomingTransfer* offer);
    void errorOccurred(const QString& message);

private slots:
    void onNewConnection();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    NodeConfig config_;
    bool running_{false};
    QTcpServer server_;
    std::unordered_map<std::string, PeerInfo> peers_{};
};

} // namespace evbulut::qt
