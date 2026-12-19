#include "evbulut/math/fastcdc.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <random>

using namespace evbulut;

namespace {

class VectorByteSource final : public IByteSource {
public:
    explicit VectorByteSource(const std::vector<std::uint8_t>& data) : data_(data) {}
    [[nodiscard]] std::uint64_t totalSize() const noexcept override { return data_.size(); }
    [[nodiscard]] Result<std::size_t> readAt(std::uint64_t offset,
                                             std::span<std::uint8_t> dst) override {
        if (offset >= data_.size() || dst.empty()) {
            return std::size_t{0};
        }
        const std::size_t n = std::min<std::size_t>(dst.size(), data_.size() - static_cast<std::size_t>(offset));
        std::memcpy(dst.data(), data_.data() + offset, n);
        return n;
    }
private:
    const std::vector<std::uint8_t>& data_;
};

} // namespace

TEST(StreamingFastCdc, MatchesContiguousSplitExactlyForPrimeBufferSizes) {
    test::TestSimpleCrypto crypto;
    FastCdcConfig cfg{};
    cfg.avgChunkLog2 = 12; // avg=4 KiB, min=1 KiB, max=16 KiB
    FastCdcChunker chunker(cfg);

    std::mt19937 rng(202602);
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<std::uint8_t> data(300 * 1024);
    for (auto& b : data) b = static_cast<std::uint8_t>(dist(rng));

    const auto expected = chunker.split(data, crypto);
    ASSERT_GT(expected.size(), 10U);

    VectorByteSource source(data);
    for (const std::size_t bufSize : {std::size_t{137}, std::size_t{4093}, std::size_t{65521}}) {
        auto streamed = chunker.splitStream(source, crypto, bufSize);
        ASSERT_TRUE(streamed);
        ASSERT_EQ(streamed.value().size(), expected.size());
        for (std::size_t i = 0; i < expected.size(); ++i) {
            EXPECT_EQ(streamed.value()[i].index, expected[i].index);
            EXPECT_EQ(streamed.value()[i].offset, expected[i].offset);
            EXPECT_EQ(streamed.value()[i].length, expected[i].length);
            EXPECT_EQ(streamed.value()[i].hash, expected[i].hash);
        }
    }
}

TEST(StreamingFastCdc, HandlesEmptyAndSingleByteFiles) {
    test::TestSimpleCrypto crypto;
    FastCdcChunker chunker;

    std::vector<std::uint8_t> empty;
    VectorByteSource emptySrc(empty);
    auto r0 = chunker.splitStream(emptySrc, crypto);
    ASSERT_TRUE(r0);
    EXPECT_TRUE(r0.value().empty());

    std::vector<std::uint8_t> one = {0x7FU};
    VectorByteSource oneSrc(one);
    auto r1 = chunker.splitStream(oneSrc, crypto, 1);
    ASSERT_TRUE(r1);
    ASSERT_EQ(r1.value().size(), 1U);
    EXPECT_EQ(r1.value()[0].length, 1U);
}
