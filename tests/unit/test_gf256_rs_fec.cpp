#include "evbulut/math/gf256_rs_fec.hpp"

#include <gtest/gtest.h>

#include <optional>
#include <random>
#include <vector>

using namespace evbulut;

TEST(Gf256, SatisfiesFieldAxioms) {
    // Multiplicative identity and inverse for all non-zero elements
    for (int a = 1; a < 256; ++a) {
        const auto x = static_cast<std::uint8_t>(a);
        EXPECT_EQ(Gf256::mul(x, 1U), x);
        EXPECT_EQ(Gf256::mul(x, 0U), 0U);
        EXPECT_EQ(Gf256::mul(x, Gf256::inv(x)), 1U);
    }
    // Distributivity sample
    EXPECT_EQ(Gf256::mul(0x57U, Gf256::add(0x83U, 0x13U)),
              Gf256::add(Gf256::mul(0x57U, 0x83U), Gf256::mul(0x57U, 0x13U)));
}

TEST(ReedSolomonFec, RecoversMaxErasuresAndRejectsExcessLoss) {
    constexpr std::size_t kData = 6;
    constexpr std::size_t kParity = 3;
    constexpr std::size_t kShardSize = 1024;

    std::mt19937 rng(4242);
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<std::vector<std::uint8_t>> data(kData, std::vector<std::uint8_t>(kShardSize));
    std::vector<std::span<const std::uint8_t>> spans;
    for (auto& s : data) {
        for (auto& b : s) b = static_cast<std::uint8_t>(dist(rng));
        spans.push_back(s);
    }

    Gf256ReedSolomonCodec codec;
    auto parityRes = codec.encode(spans, kParity);
    ASSERT_TRUE(parityRes);
    ASSERT_EQ(parityRes.value().size(), kParity);

    // Drop exactly kParity (3) data shards — must recover perfectly!
    std::vector<std::optional<std::span<const std::uint8_t>>> rx(kData + kParity);
    for (std::size_t i = 0; i < kData; ++i) {
        if (i != 0 && i != 2 && i != 5) {
            rx[i] = std::span<const std::uint8_t>(data[i]);
        }
    }
    for (std::size_t p = 0; p < kParity; ++p) {
        rx[kData + p] = std::span<const std::uint8_t>(parityRes.value()[p]);
    }

    auto recovered = codec.reconstruct(kData, kParity, rx);
    ASSERT_TRUE(recovered);
    for (std::size_t i = 0; i < kData; ++i) {
        EXPECT_EQ(recovered.value()[i], data[i]);
    }

    // Drop one more shard (kParity + 1 total lost) — must fail cleanly
    rx[1].reset();
    auto tooFew = codec.reconstruct(kData, kParity, rx);
    ASSERT_FALSE(tooFew);
    EXPECT_EQ(tooFew.error().code, ErrorCode::UnrecoverableErasure);
}

TEST(ReedSolomonFec, AdaptiveParityScalesWithLossRate) {
    EXPECT_EQ(Gf256ReedSolomonCodec::recommendParityCount(10, 0.0, 1e-6), 0U);
    const std::size_t lowLoss = Gf256ReedSolomonCodec::recommendParityCount(16, 0.01, 1e-5);
    const std::size_t highLoss = Gf256ReedSolomonCodec::recommendParityCount(16, 0.10, 1e-5);
    EXPECT_GT(lowLoss, 0U);
    EXPECT_GT(highLoss, lowLoss);
}
