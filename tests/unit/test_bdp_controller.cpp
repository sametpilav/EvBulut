#include "evbulut/transport/bdp_controller.hpp"

#include <gtest/gtest.h>

using namespace evbulut;

TEST(BdpController, ScalesWindowAndStreamsForHighBandwidthLink) {
    BdpController ctrl(8);
    // Simulate 100 MiB/s with 20 ms RTT => BDP = 2 MiB
    std::uint64_t t = 0;
    for (int i = 0; i < 6; ++i) {
        t += 20'000;
        ctrl.onSample(2_MiB, Microseconds{20'000}, t);
    }
    const auto snap = ctrl.snapshot();
    EXPECT_GE(snap.targetWindowBytes.value, BdpConstants::kMinWindowBytes.value);
    EXPECT_LE(snap.targetWindowBytes.value, BdpConstants::kMaxWindowBytes.value);
    EXPECT_GT(snap.estimatedBandwidth.value, 90.0 * 1024.0 * 1024.0);
    EXPECT_GE(snap.recommendedStreams, 1U);
    EXPECT_LE(snap.recommendedStreams, 8U);
    EXPECT_GT(snap.pacingIntervalPerChunk.count(), 0);
}

TEST(BdpController, TransitionsOutOfStartupOnBandwidthPlateau) {
    BdpController ctrl(4);
    std::uint64_t t = 0;
    for (int i = 0; i < 8; ++i) {
        t += 10'000;
        ctrl.onSample(1_MiB, Microseconds{10'000}, t);
    }
    EXPECT_NE(ctrl.phase(), CongestionPhase::Startup);
}
