#include "evbulut/math/fastcdc.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <random>
#include <unordered_set>

using namespace evbulut;

namespace {
std::vector<std::uint8_t> makeRandomData(std::size_t size, std::uint32_t seed) {
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<std::uint8_t> data(size);
    for (auto& b : data) b = static_cast<std::uint8_t>(dist(rng));
    return data;
}
} // namespace

TEST(FastCdc, HandlesEmptyAndTinyInputs) {
    test::TestSimpleCrypto crypto;
    FastCdcConfig cfg{};
    cfg.avgChunkLog2 = 12; // 4 KiB
    FastCdcChunker chunker(cfg);

    EXPECT_TRUE(chunker.split({}, crypto).empty());

    const std::vector<std::uint8_t> tiny(100, 0x42U);
    const auto chunks = chunker.split(tiny, crypto);
    ASSERT_EQ(chunks.size(), 1U);
    EXPECT_EQ(chunks[0].offset, 0U);
    EXPECT_EQ(chunks[0].length, 100U);
}

TEST(FastCdc, RespectsMinMaxBoundsAndDeterminism) {
    test::TestSimpleCrypto crypto;
    FastCdcConfig cfg{};
    cfg.avgChunkLog2 = 12; // avg=4 KiB, min=1 KiB, max=16 KiB
    FastCdcChunker chunker(cfg);

    const auto data = makeRandomData(512 * 1024, 1337);
    const auto c1 = chunker.split(data, crypto);
    const auto c2 = chunker.split(data, crypto);
    ASSERT_EQ(c1.size(), c2.size());

    std::size_t sum = 0;
    for (std::size_t i = 0; i < c1.size(); ++i) {
        EXPECT_EQ(c1[i].offset, c2[i].offset);
        EXPECT_EQ(c1[i].length, c2[i].length);
        EXPECT_EQ(c1[i].hash, c2[i].hash);
        EXPECT_LE(c1[i].length, cfg.maxBytes());
        if (i + 1 < c1.size()) {
            EXPECT_GE(c1[i].length, cfg.minBytes());
        }
        sum += c1[i].length;
    }
    EXPECT_EQ(sum, data.size());
}

TEST(FastCdc, PreservesMajorityOfChunksAfterByteInsertion) {
    test::TestSimpleCrypto crypto;
    FastCdcConfig cfg{};
    cfg.avgChunkLog2 = 12; // 4 KiB avg
    FastCdcChunker chunker(cfg);

    const auto original = makeRandomData(1024 * 1024, 2026);
    auto modified = original;
    // Insert 7 bytes near the beginning — fixed chunking would get 0% matches!
    const std::vector<std::uint8_t> insertBytes = {1, 2, 3, 4, 5, 6, 7};
    modified.insert(modified.begin() + 123, insertBytes.begin(), insertBytes.end());

    const auto cOrig = chunker.split(original, crypto);
    const auto cMod = chunker.split(modified, crypto);

    auto digestKey = [](const HashDigest& h) {
        return std::string(reinterpret_cast<const char*>(h.data()), h.size());
    };
    std::unordered_set<std::string> origSet;
    for (const auto& c : cOrig) origSet.insert(digestKey(c.hash));

    std::size_t matched = 0;
    for (const auto& c : cMod) {
        if (origSet.count(digestKey(c.hash)) > 0) ++matched;
    }
    const double ratio = static_cast<double>(matched) / static_cast<double>(cOrig.size());
    EXPECT_GT(ratio, 0.90);
}
