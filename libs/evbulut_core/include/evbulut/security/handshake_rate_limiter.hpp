#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>

namespace evbulut {

struct HandshakeRateLimitPolicy {
    std::uint32_t burst{SecurityLimits::kDefaultHandshakeRateBurst};
    double tokensPerSec{SecurityLimits::kDefaultHandshakeRatePerSec};
    std::size_t maxConcurrentPerPeer{SecurityLimits::kMaxConcurrentHandshakesPerPeer};
    std::size_t maxGlobalConcurrent{MultiStreamConstants::kMaxGlobalActiveHandshakes};
    Seconds staleTtl{MultiStreamConstants::kRateLimiterStaleTtl};
};

// Deterministic token-bucket handshake DoS protector with per-peer and global concurrency caps.
class HandshakeRateLimiter {
public:
    explicit HandshakeRateLimiter(IClock& clock, HandshakeRateLimitPolicy policy = {}) noexcept
        : clock_(clock), policy_(policy) {}

    // Returns true and reserves a concurrency slot if the peer is allowed to begin a handshake.
    [[nodiscard]] bool tryAcquire(const std::string& peerAddress);

    // Releases a previously reserved concurrency slot when handshake finishes or disconnects.
    void release(const std::string& peerAddress) noexcept;

    // Removes idle peer entries older than policy.staleTtl to keep memory bounded.
    void pruneStale() noexcept;

    [[nodiscard]] std::size_t activeGlobalHandshakes() const noexcept { return globalActive_; }
    [[nodiscard]] std::size_t trackedPeerCount() const noexcept { return peers_.size(); }

private:
    struct PeerBucket {
        double tokens{0.0};
        std::uint64_t lastRefillUs{0};
        std::size_t activeCount{0};
    };

    static constexpr double kMicrosecondsPerSecond = 1'000'000.0;

    IClock& clock_;
    HandshakeRateLimitPolicy policy_;
    std::unordered_map<std::string, PeerBucket> peers_{};
    std::size_t globalActive_{0};
};

} // namespace evbulut
