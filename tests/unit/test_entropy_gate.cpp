#include "evbulut/math/entropy_gate.hpp"

#include <gtest/gtest.h>

#include <random>
#include <vector>

using namespace evbulut;

TEST(EntropyGate, ConstantDataHasZeroEntropyAndCompresses) {
    const std::vector<std::uint8_t> zeros(64 * 1024, 0x00U);
    const BitsPerByte h = computeShannonEntropy(zeros);
    EXPECT_NEAR(h.value, 0.0, 1e-9);

    EntropyGate gate;
    const auto d = gate.evaluate(zeros, BytesPerSecond{125.0 * 1024.0 * 1024.0});
    EXPECT_TRUE(d.shouldCompress);
}

TEST(EntropyGate, RandomDataApproaches8BitsAndBypassesCompression) {
    std::mt19937 rng(999);
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<std::uint8_t> noise(64 * 1024);
    for (auto& b : noise) b = static_cast<std::uint8_t>(dist(rng));

    const BitsPerByte h = computeShannonEntropy(noise);
    EXPECT_GT(h.value, 7.95);

    EntropyGate gate;
    const auto d = gate.evaluate(noise, BytesPerSecond{125.0 * 1024.0 * 1024.0});
    EXPECT_FALSE(d.shouldCompress);
}

TEST(EntropyGate, BreakEvenDisablesCompressionOnUltraFastLink) {
    // Moderately structured data (~5.0 bits/byte): ratio ~0.625
    // On a 100 Gbps link, CPU compression time dominates network transfer time.
    std::vector<std::uint8_t> data(64 * 1024);
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<std::uint8_t>(i % 32U);
    }
    EntropyGate gate;
    const auto slowLan = gate.evaluate(data, BytesPerSecond{100.0 * 1024.0 * 1024.0});
    const auto ultraLan = gate.evaluate(data, BytesPerSecond{12.5 * 1024.0 * 1024.0 * 1024.0});
    EXPECT_TRUE(slowLan.shouldCompress);
    EXPECT_FALSE(ultraLan.shouldCompress);
}
