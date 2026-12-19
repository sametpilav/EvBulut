#include "evbulut/sync/vector_clock.hpp"

#include "evbulut/protocol/wire_codec.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <vector>

using evbulut::sync::ClockOrder;
using evbulut::sync::DeviceId;
using evbulut::sync::VectorClock;

namespace {

VectorClock makeClock(std::initializer_list<std::pair<DeviceId, std::uint64_t>> items) {
    VectorClock vc;
    for (const auto& [d, c] : items) {
        EXPECT_TRUE(vc.set(d, c).hasValue());
    }
    return vc;
}

VectorClock randomClock(std::mt19937_64& rng, const std::vector<DeviceId>& devices, std::uint64_t maxCtr) {
    VectorClock vc;
    std::uniform_int_distribution<std::uint64_t> ctrDist(0ULL, maxCtr);
    for (const DeviceId d : devices) {
        const std::uint64_t v = ctrDist(rng);
        if (v > 0ULL) {
            EXPECT_TRUE(vc.set(d, v).hasValue());
        }
    }
    return vc;
}

} // namespace

TEST(VectorClockTest, CanonicalZeroOmissionAndEquality) {
    VectorClock empty;
    EXPECT_TRUE(empty.empty());
    EXPECT_EQ(empty.get(42ULL), 0ULL);

    VectorClock a = makeClock({{1ULL, 3ULL}, {2ULL, 0ULL}});
    EXPECT_EQ(a.size(), 1U);
    EXPECT_TRUE(a.set(1ULL, 0ULL).hasValue());
    EXPECT_TRUE(a.empty());
    EXPECT_EQ(VectorClock::compare(a, empty), ClockOrder::Equal);
}

TEST(VectorClockTest, PartialOrderAndAntiSymmetry) {
    const VectorClock a = makeClock({{1ULL, 1ULL}, {2ULL, 2ULL}});
    const VectorClock b = makeClock({{1ULL, 1ULL}, {2ULL, 3ULL}});
    const VectorClock c = makeClock({{1ULL, 2ULL}, {2ULL, 3ULL}, {3ULL, 1ULL}});
    const VectorClock d = makeClock({{1ULL, 2ULL}, {2ULL, 1ULL}});

    // Irreflexivity / Equality
    EXPECT_EQ(VectorClock::compare(a, a), ClockOrder::Equal);
    EXPECT_NE(VectorClock::compare(a, a), ClockOrder::Before);

    // Strict causal chain: a < b < c
    EXPECT_EQ(VectorClock::compare(a, b), ClockOrder::Before);
    EXPECT_EQ(VectorClock::compare(b, a), ClockOrder::After);
    EXPECT_EQ(VectorClock::compare(b, c), ClockOrder::Before);
    EXPECT_EQ(VectorClock::compare(a, c), ClockOrder::Before); // Transitivity
    EXPECT_EQ(VectorClock::compare(c, a), ClockOrder::After);

    // Concurrent conflict: a || d and b || d
    EXPECT_EQ(VectorClock::compare(a, d), ClockOrder::Concurrent);
    EXPECT_EQ(VectorClock::compare(d, a), ClockOrder::Concurrent);
    EXPECT_EQ(VectorClock::compare(b, d), ClockOrder::Concurrent);
}

TEST(VectorClockTest, MultiDevicePartitionAndConvergence) {
    constexpr DeviceId kDevA = 0x101ULL;
    constexpr DeviceId kDevB = 0x202ULL;
    constexpr DeviceId kDevC = 0x303ULL;
    constexpr DeviceId kDevD = 0x404ULL;

    VectorClock base;
    ASSERT_TRUE(base.increment(kDevA).hasValue());

    // Simulate network partition: B, C, D edit independently from base
    VectorClock branchB = base;
    VectorClock branchC = base;
    VectorClock branchD = base;
    ASSERT_TRUE(branchB.increment(kDevB).hasValue());
    ASSERT_TRUE(branchC.increment(kDevC).hasValue());
    ASSERT_TRUE(branchD.increment(kDevD).hasValue());

    EXPECT_EQ(VectorClock::compare(branchB, branchC), ClockOrder::Concurrent);
    EXPECT_EQ(VectorClock::compare(branchC, branchD), ClockOrder::Concurrent);
    EXPECT_EQ(VectorClock::compare(branchB, branchD), ClockOrder::Concurrent);

    // Merge all branches -> strictly dominates every branch
    auto merged = VectorClock::merged(branchB, branchC);
    ASSERT_TRUE(merged.hasValue());
    ASSERT_TRUE(merged.value().merge(branchD).hasValue());

    EXPECT_EQ(VectorClock::compare(branchB, merged.value()), ClockOrder::Before);
    EXPECT_EQ(VectorClock::compare(branchC, merged.value()), ClockOrder::Before);
    EXPECT_EQ(VectorClock::compare(branchD, merged.value()), ClockOrder::Before);
    EXPECT_EQ(VectorClock::compare(merged.value(), merged.value()), ClockOrder::Equal);
}

TEST(VectorClockTest, JoinSemilatticePropertyFuzz1000RandomGraphs) {
    std::mt19937_64 rng(0xEBB12026ULL);
    const std::vector<DeviceId> devices{1ULL, 2ULL, 3ULL, 4ULL, 5ULL};

    for (int i = 0; i < 1000; ++i) {
        const VectorClock a = randomClock(rng, devices, 6ULL);
        const VectorClock b = randomClock(rng, devices, 6ULL);
        const VectorClock c = randomClock(rng, devices, 6ULL);

        // Reverse symmetry of compare()
        const ClockOrder ab = VectorClock::compare(a, b);
        const ClockOrder ba = VectorClock::compare(b, a);
        if (ab == ClockOrder::Equal) EXPECT_EQ(ba, ClockOrder::Equal);
        else if (ab == ClockOrder::Before) EXPECT_EQ(ba, ClockOrder::After);
        else if (ab == ClockOrder::After) EXPECT_EQ(ba, ClockOrder::Before);
        else EXPECT_EQ(ba, ClockOrder::Concurrent);

        // Transitivity: if a < b and b < c then a < c
        const ClockOrder bc = VectorClock::compare(b, c);
        if (ab == ClockOrder::Before && bc == ClockOrder::Before) {
            EXPECT_EQ(VectorClock::compare(a, c), ClockOrder::Before);
        }

        // Idempotency: merge(a, a) == a
        auto aa = VectorClock::merged(a, a);
        ASSERT_TRUE(aa.hasValue());
        EXPECT_EQ(aa.value(), a);

        // Commutativity: merge(a, b) == merge(b, a)
        auto mab = VectorClock::merged(a, b);
        auto mba = VectorClock::merged(b, a);
        ASSERT_TRUE(mab.hasValue());
        ASSERT_TRUE(mba.hasValue());
        EXPECT_EQ(mab.value(), mba.value());

        // Associativity: merge(merge(a, b), c) == merge(a, merge(b, c))
        auto mLeft = VectorClock::merged(mab.value(), c);
        auto mbc = VectorClock::merged(b, c);
        ASSERT_TRUE(mbc.hasValue());
        auto mRight = VectorClock::merged(a, mbc.value());
        ASSERT_TRUE(mLeft.hasValue());
        ASSERT_TRUE(mRight.hasValue());
        EXPECT_EQ(mLeft.value(), mRight.value());

        // Monotonicity / upper bound: a <= merge(a, b) and b <= merge(a, b)
        const ClockOrder aToM = VectorClock::compare(a, mab.value());
        const ClockOrder bToM = VectorClock::compare(b, mab.value());
        EXPECT_TRUE(aToM == ClockOrder::Before || aToM == ClockOrder::Equal);
        EXPECT_TRUE(bToM == ClockOrder::Before || bToM == ClockOrder::Equal);
    }
}

TEST(VectorClockTest, WireRoundTripAndStrictRejection) {
    const VectorClock orig = makeClock({{99ULL, 5ULL}, {7ULL, 12ULL}, {42ULL, 1ULL}});
    const auto wire = orig.serialize();
    auto dec = VectorClock::deserialize(wire);
    ASSERT_TRUE(dec.hasValue());
    EXPECT_EQ(dec.value(), orig);

    // Truncated buffer rejected
    EXPECT_FALSE(VectorClock::deserialize(std::span<const std::uint8_t>(wire.data(), wire.size() - 1U)).hasValue());
    EXPECT_FALSE(VectorClock::deserialize(std::span<const std::uint8_t>{}).hasValue());

    // Unsorted / duplicate device IDs rejected
    std::vector<std::uint8_t> badOrder(2U + 32U, 0U);
    evbulut::wire_le::writeU16(badOrder.data(), 2U);
    evbulut::wire_le::writeU64(badOrder.data() + 2U, 10ULL);
    evbulut::wire_le::writeU64(badOrder.data() + 10U, 1ULL);
    evbulut::wire_le::writeU64(badOrder.data() + 18U, 10ULL); // duplicate!
    evbulut::wire_le::writeU64(badOrder.data() + 26U, 2ULL);
    EXPECT_FALSE(VectorClock::deserialize(badOrder).hasValue());

    // Zero counter rejected
    std::vector<std::uint8_t> badZero(2U + 16U, 0U);
    evbulut::wire_le::writeU16(badZero.data(), 1U);
    evbulut::wire_le::writeU64(badZero.data() + 2U, 5ULL);
    evbulut::wire_le::writeU64(badZero.data() + 10U, 0ULL);
    EXPECT_FALSE(VectorClock::deserialize(badZero).hasValue());
}

TEST(VectorClockTest, EnforcesMaxClockEntriesDosLimit) {
    VectorClock vc;
    for (std::uint64_t i = 1ULL; i <= evbulut::SyncConstants::kMaxClockEntries; ++i) {
        ASSERT_TRUE(vc.set(i, 1ULL).hasValue());
    }
    // One entry beyond cap MUST be rejected
    EXPECT_FALSE(vc.set(evbulut::SyncConstants::kMaxClockEntries + 1ULL, 1ULL).hasValue());

    // Wire header claiming kMaxClockEntries + 1 MUST be rejected immediately
    std::array<std::uint8_t, 2> badCount{};
    evbulut::wire_le::writeU16(badCount.data(),
                               static_cast<std::uint16_t>(evbulut::SyncConstants::kMaxClockEntries + 1U));
    EXPECT_FALSE(VectorClock::deserialize(badCount).hasValue());
}
