#include "evbulut/security/handshake_rate_limiter.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

using namespace evbulut;

TEST(HandshakeRateLimiter, EnforcesBurstRefillAndConcurrencyCaps) {
    test::FakeClock clock;
    HandshakeRateLimitPolicy policy{};
    policy.burst = 3;
    policy.tokensPerSec = 1.0;
    policy.maxConcurrentPerPeer = 2;
    policy.maxGlobalConcurrent = 4;

    HandshakeRateLimiter limiter(clock, policy);

    EXPECT_TRUE(limiter.tryAcquire("192.168.1.10"));
    EXPECT_TRUE(limiter.tryAcquire("192.168.1.10"));
    // Concurrency limit (2) reached even though 1 burst token remains
    EXPECT_FALSE(limiter.tryAcquire("192.168.1.10"));

    limiter.release("192.168.1.10");
    // Now 3rd burst token succeeds
    EXPECT_TRUE(limiter.tryAcquire("192.168.1.10"));
    limiter.release("192.168.1.10");
    // Bucket empty!
    EXPECT_FALSE(limiter.tryAcquire("192.168.1.10"));

    // Different peer IP is isolated
    EXPECT_TRUE(limiter.tryAcquire("192.168.1.20"));

    // Advance 2 seconds -> refills 2 tokens
    clock.advance(2'000'000ULL);
    EXPECT_TRUE(limiter.tryAcquire("192.168.1.10"));
}

TEST(HandshakeRateLimiter, PrunesStaleIdleEntries) {
    test::FakeClock clock;
    HandshakeRateLimitPolicy policy{};
    policy.staleTtl = Seconds{5};
    HandshakeRateLimiter limiter(clock, policy);

    ASSERT_TRUE(limiter.tryAcquire("10.0.0.1"));
    limiter.release("10.0.0.1");
    EXPECT_EQ(limiter.trackedPeerCount(), 1U);

    clock.advance(6'000'000ULL);
    limiter.pruneStale();
    EXPECT_EQ(limiter.trackedPeerCount(), 0U);
}
