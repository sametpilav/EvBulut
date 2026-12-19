#include "evbulut/security/handshake_rate_limiter.hpp"

#include <algorithm>

namespace evbulut {

bool HandshakeRateLimiter::tryAcquire(const std::string& peerAddress) {
    if (globalActive_ >= policy_.maxGlobalConcurrent) {
        return false;
    }

    const std::uint64_t nowUs = clock_.nowMicroseconds();
    auto [it, inserted] = peers_.try_emplace(peerAddress);
    PeerBucket& bucket = it->second;
    if (inserted) {
        bucket.tokens = static_cast<double>(policy_.burst);
        bucket.lastRefillUs = nowUs;
    } else if (nowUs > bucket.lastRefillUs) {
        const double elapsedSec =
            static_cast<double>(nowUs - bucket.lastRefillUs) / kMicrosecondsPerSecond;
        bucket.tokens = std::min(
            static_cast<double>(policy_.burst),
            bucket.tokens + (elapsedSec * policy_.tokensPerSec));
        bucket.lastRefillUs = nowUs;
    }

    if (bucket.activeCount >= policy_.maxConcurrentPerPeer || bucket.tokens < 1.0) {
        return false;
    }

    bucket.tokens -= 1.0;
    bucket.activeCount += 1U;
    globalActive_ += 1U;
    return true;
}

void HandshakeRateLimiter::release(const std::string& peerAddress) noexcept {
    const auto it = peers_.find(peerAddress);
    if (it == peers_.end()) {
        return;
    }
    if (it->second.activeCount > 0U) {
        it->second.activeCount -= 1U;
        if (globalActive_ > 0U) {
            globalActive_ -= 1U;
        }
    }
}

void HandshakeRateLimiter::pruneStale() noexcept {
    const std::uint64_t nowUs = clock_.nowMicroseconds();
    const std::uint64_t ttlUs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<Microseconds>(policy_.staleTtl).count());

    for (auto it = peers_.begin(); it != peers_.end();) {
        if (it->second.activeCount == 0U &&
            nowUs >= it->second.lastRefillUs &&
            (nowUs - it->second.lastRefillUs) >= ttlUs) {
            it = peers_.erase(it);
        } else {
            ++it;
        }
    }
}

} // namespace evbulut
