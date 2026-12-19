#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/qt/transfer_handle.hpp"

#include <QMetaType>
#include <QObject>
#include <QString>
#include <QTcpServer>

#include <memory>
#include <optional>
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
    bool enableCompression{true};
    bool enableDeltaDedup{true};
    CaseCollisionPolicy caseCollisionPolicy{CaseCollisionPolicy::AutoSuffix};
    std::size_t journalFlushChunkInterval{JournalConstants::kDefaultFlushChunkInterval};
    std::size_t streamReadBufferBytes{StreamingConstants::kDefaultReadBufferBytes};
    std::uint32_t maxParallelStreams{MultiStreamConstants::kDefaultMaxParallelStreams};
    Seconds idleTimeout{SecurityLimits::kIdleTimeout};
    std::uint32_t handshakeRateBurst{SecurityLimits::kDefaultHandshakeRateBurst};
    double handshakeRatePerSec{SecurityLimits::kDefaultHandshakeRatePerSec};
    bool autoReconnect{true};
    std::uint32_t maxReconnectAttempts{ReconnectConstants::kDefaultMaxAttempts};
    std::uint32_t initialReconnectBackoffMs{ReconnectConstants::kInitialBackoffMs};
    std::uint32_t maxReconnectBackoffMs{ReconnectConstants::kMaxBackoffMs};

    [[nodiscard]] static NodeConfig defaults() { return NodeConfig{}; }
    [[nodiscard]] NodeConfig& withDeviceName(QString name) { deviceName = std::move(name); return *this; }
    [[nodiscard]] NodeConfig& withTargetDirectory(QString dir) { targetDirectory = std::move(dir); return *this; }
    [[nodiscard]] NodeConfig& withTransferPort(std::uint16_t p) { transferPort = p; return *this; }
    [[nodiscard]] NodeConfig& withDiscoveryPort(std::uint16_t p) { discoveryPort = p; return *this; }
    [[nodiscard]] NodeConfig& withDiscoveryEnabled(bool enabled) { enableDiscovery = enabled; return *this; }
    [[nodiscard]] NodeConfig& withCompressionEnabled(bool enabled) { enableCompression = enabled; return *this; }
    [[nodiscard]] NodeConfig& withDeltaDedupEnabled(bool enabled) { enableDeltaDedup = enabled; return *this; }
    [[nodiscard]] NodeConfig& withCaseCollisionPolicy(CaseCollisionPolicy policy) { caseCollisionPolicy = policy; return *this; }
    [[nodiscard]] NodeConfig& withJournalFlushInterval(std::size_t chunks) { journalFlushChunkInterval = chunks; return *this; }
    [[nodiscard]] NodeConfig& withStreamReadBufferBytes(std::size_t bytes) { streamReadBufferBytes = bytes; return *this; }
    [[nodiscard]] NodeConfig& withMaxParallelStreams(std::uint32_t streams) { maxParallelStreams = streams; return *this; }
    [[nodiscard]] NodeConfig& withIdleTimeout(Seconds timeout) { idleTimeout = timeout; return *this; }
    [[nodiscard]] NodeConfig& withHandshakeRateLimit(std::uint32_t burst, double perSec) {
        handshakeRateBurst = burst;
        handshakeRatePerSec = perSec;
        return *this;
    }
    [[nodiscard]] NodeConfig& withAutoReconnect(bool enabled,
                                                std::uint32_t maxAttempts = ReconnectConstants::kDefaultMaxAttempts) {
        autoReconnect = enabled;
        maxReconnectAttempts = maxAttempts;
        return *this;
    }
    [[nodiscard]] NodeConfig& withReconnectBackoffMs(std::uint32_t initialMs, std::uint32_t maxMs) {
        initialReconnectBackoffMs = initialMs;
        maxReconnectBackoffMs = maxMs;
        return *this;
    }
};

// High-level 5-line quickstart Qt 6.8 facade for EvBulut LAN file & folder transfers.
// Handles Noise_XX handshake, O(maxChunk) streaming FastCDC, BLAKE3 Merkle verification,
// adaptive Shannon-gated Zstd compression, persistent CRC32C .evbjournal resume,
// wire DeltaBitmap deduplication, BDP-tuned parallel TCP striping with backpressure,
// live ControlRekey, HandshakeRateLimiter DoS defense, and pause/resume/cancel control.
class EvBulutNode : public QObject {
    Q_OBJECT
public:
    explicit EvBulutNode(NodeConfig config = NodeConfig::defaults(),
                         std::unique_ptr<ICryptoProvider> crypto = nullptr,
                         QObject* parent = nullptr,
                         std::optional<SignKeyPair> persistentIdentity = std::nullopt);
    ~EvBulutNode() override;

    [[nodiscard]] Result<void> start();
    void stop();

    [[nodiscard]] bool isRunning() const noexcept { return running_; }
    [[nodiscard]] std::uint16_t listeningPort() const noexcept;
    [[nodiscard]] std::vector<PeerInfo> discoveredPeers() const;

    TransferHandle* sendFileToEndpoint(const QString& host,
                                       std::uint16_t port,
                                       const QString& localFilePath,
                                       const QString& wireRelativePath = {});

    TransferHandle* sendPathToEndpoint(const QString& host,
                                       std::uint16_t port,
                                       const QString& localPath);

    TransferHandle* sendFile(const QString& peerId,
                             const QString& localFilePath);
    TransferHandle* sendPath(const QString& peerId,
                             const QString& localPath);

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
