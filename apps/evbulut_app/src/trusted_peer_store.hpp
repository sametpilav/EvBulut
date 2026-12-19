#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <QString>

#include <cstdint>
#include <unordered_map>
#include <vector>

namespace evbulut::app {

enum class TrustStatus : std::uint8_t {
    Unknown = 0,
    Trusted = 1,
    KeyChanged = 2
};

struct TrustedPeerRecord {
    QString peerId{};
    QString displayName{};
    QString platform{};
    SignPublicKey publicKey{};
    std::int64_t trustedAtEpochMs{0};
};

// Persistent atomic TOFU (Trust On First Use) store mapping peerId -> Ed25519 public key.
// Uses ICryptoProvider::constantTimeEquals when provided (falls back to branchless XOR loop).
// Never silently overwrites a corrupt store file.
class TrustedPeerStore {
public:
    explicit TrustedPeerStore(QString filePath, const ICryptoProvider* crypto = nullptr);

    [[nodiscard]] Result<void> load();
    [[nodiscard]] Result<void> save() const;

    [[nodiscard]] TrustStatus verifyPeer(const QString& peerId,
                                         const SignPublicKey& publicKey) const noexcept;

    [[nodiscard]] Result<void> trustPeer(const QString& peerId,
                                         const QString& displayName,
                                         const SignPublicKey& publicKey,
                                         const QString& platform);

    [[nodiscard]] Result<void> revokePeer(const QString& peerId);

    [[nodiscard]] std::vector<TrustedPeerRecord> trustedPeers() const;
    [[nodiscard]] bool isEmpty() const noexcept { return records_.empty(); }
    [[nodiscard]] QString filePath() const { return filePath_; }

private:
    [[nodiscard]] bool keysMatch(const SignPublicKey& a, const SignPublicKey& b) const noexcept;

    QString filePath_;
    const ICryptoProvider* crypto_;
    std::unordered_map<std::string, TrustedPeerRecord> records_{};
};

} // namespace evbulut::app
