#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/sync/cas_chunk_store.hpp"
#include "evbulut/sync/cas_gc.hpp"
#include "evbulut/sync/sync_catalog.hpp"
#include "evbulut/sync/vector_clock.hpp"

#include <QChronoTimer>
#include <QObject>
#include <QString>
#include <QTcpServer>

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace evbulut::hub {

struct HubConfig {
    std::filesystem::path dataDirectory{"./hub_data"};
    std::uint16_t port{ProtocolConstants::kDefaultTransferPort};
    bool autoPurgeTrash{SyncConstants::kDefaultAutoPurgeTrash}; // Default OFF
    std::uint32_t trashRetentionDays{SyncConstants::kDefaultTrashRetentionDays};
    std::uint32_t maxVersionsPerFile{SyncConstants::kMaxVersionsPerFile};
    std::uint32_t gcIntervalMinutes{60U};
    std::uint32_t pairingWindowSec{SyncConstants::kPairingWindowSec};
};

struct PairedDevice {
    std::string peerId{};
    std::string label{};
    SignPublicKey publicKey{};
    std::int64_t pairedAtEpochMs{0};
};

// Headless, allowlist-enforced EvBulut Hub server implementing EBP/1 Sync frames (0x40..0x48)
// over Noise_XX authenticated encryption.
// Zero GUI/QML dependencies — ideal for Windows Docker Desktop & Linux/arm64 containers.
class HubServer : public QObject {
    Q_OBJECT
public:
    explicit HubServer(HubConfig config,
                       std::unique_ptr<ICryptoProvider> crypto = nullptr,
                       QObject* parent = nullptr);
    ~HubServer() override;

    [[nodiscard]] Result<void> start();
    void stop();

    [[nodiscard]] bool isRunning() const noexcept { return running_; }
    [[nodiscard]] std::uint16_t listeningPort() const noexcept;
    [[nodiscard]] sync::DeviceId hubDeviceId() const noexcept { return hubDeviceId_; }
    [[nodiscard]] const HubConfig& config() const noexcept { return config_; }

    // Short-lived pairing window (unpaired devices rejected when closed!)
    void openPairingWindow(std::uint32_t durationSec = SyncConstants::kPairingWindowSec);
    void closePairingWindow();
    [[nodiscard]] bool isPairingOpen() const noexcept;

    // Allowlist management (persisted atomically to <data>/devices.json)
    [[nodiscard]] Result<void> loadDevices();
    [[nodiscard]] Result<void> saveDevices() const;
    [[nodiscard]] Result<void> authorizeDevice(const SignPublicKey& publicKey, const std::string& label);
    [[nodiscard]] Result<void> revokeDevice(const std::string& peerId);
    [[nodiscard]] bool isDeviceAuthorized(const SignPublicKey& publicKey) const noexcept;
    [[nodiscard]] std::vector<PairedDevice> pairedDevices() const;

    // GC, restore, and status
    [[nodiscard]] Result<sync::GarbageCollectReport> runGarbageCollect(bool dryRun = false);
    [[nodiscard]] Result<sync::FileRevision> restorePath(std::string_view rawPath);
    [[nodiscard]] Result<void> writeStatusFile() const;

    [[nodiscard]] sync::CasChunkStore& cas() noexcept { return *cas_; }
    [[nodiscard]] sync::SyncCatalog& catalog() noexcept { return *catalog_; }

    [[nodiscard]] static std::string peerIdFromKey(const SignPublicKey& key);
    [[nodiscard]] static sync::DeviceId deviceIdFromKey(const SignPublicKey& key) noexcept;

signals:
    void clientAuthenticated(const QString& peerId, bool newlyPaired);
    void clientRejected(const QString& reason);

private slots:
    void onNewConnection();

private:
    [[nodiscard]] Result<SignKeyPair> loadOrCreateIdentity();
    [[nodiscard]] bool checkAndConsumePairingFlag() const;
    void handleSyncFrame(std::uint8_t type,
                         std::span<const std::uint8_t> plaintext,
                         const SignPublicKey& peerKey,
                         std::function<void(std::uint8_t, std::span<const std::uint8_t>)> replyFn);

    HubConfig config_;
    std::unique_ptr<ICryptoProvider> crypto_;
    std::unique_ptr<ICompressionCodec> compressor_;
    std::unique_ptr<IClock> clock_;
    std::unique_ptr<sync::CasChunkStore> cas_;
    std::unique_ptr<sync::SyncCatalog> catalog_;
    SignKeyPair identity_{};
    sync::DeviceId hubDeviceId_{0};
    std::map<std::string, PairedDevice> devices_{};
    QTcpServer server_{};
    QChronoTimer gcTimer_{};
    QChronoTimer pairingTimer_{};
    QChronoTimer statusTimer_{};
    bool pairingOpen_{false};
    bool running_{false};
};

} // namespace evbulut::hub
