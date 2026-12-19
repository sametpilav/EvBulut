#include "evbulut/math/fastcdc.hpp"

#include <algorithm>

namespace evbulut {
namespace {

constexpr std::uint64_t splitMix64Next(std::uint64_t& state) noexcept {
    state += ChunkingConstants::kGearSeed;
    std::uint64_t z = state;
    z = (z ^ (z >> ChunkingConstants::kSplitMixShift1)) * ChunkingConstants::kSplitMixMul1;
    z = (z ^ (z >> ChunkingConstants::kSplitMixShift2)) * ChunkingConstants::kSplitMixMul2;
    return z ^ (z >> ChunkingConstants::kSplitMixShift3);
}

constexpr std::array<std::uint64_t, ChunkingConstants::kGearTableSize> buildGearTable() noexcept {
    std::array<std::uint64_t, ChunkingConstants::kGearTableSize> table{};
    std::uint64_t state = ChunkingConstants::kGearSeed;
    for (std::size_t i = 0; i < table.size(); ++i) {
        table[i] = splitMix64Next(state);
    }
    return table;
}

} // namespace

FastCdcChunker::FastCdcChunker(FastCdcConfig config)
    : config_(FastCdcConfig::validated(config)),
      minSize_(config_.minBytes()),
      avgSize_(config_.avgBytes()),
      maxSize_(config_.maxBytes()),
      maskStrict_(makeHighMask(config_.avgChunkLog2 + config_.normalizationLevel)),
      maskLoose_(makeHighMask((config_.avgChunkLog2 > config_.normalizationLevel)
                                  ? (config_.avgChunkLog2 - config_.normalizationLevel)
                                  : 1U)),
      gearTable_(buildGearTable()) {}

std::size_t FastCdcChunker::findNextCutPoint(std::span<const std::uint8_t> remaining) const noexcept {
    const std::size_t n = remaining.size();
    if (n <= minSize_) {
        return n;
    }

    const std::size_t limit = std::min(n, maxSize_);
    const std::size_t normalPoint = std::min(limit, avgSize_);

    std::uint64_t fingerprint = 0;
    std::size_t i = minSize_;

    // Region 1 [minSize, avgSize): stricter mask reduces overly tiny chunks
    for (; i < normalPoint; ++i) {
        fingerprint = (fingerprint << 1U) + gearTable_[remaining[i]];
        if ((fingerprint & maskStrict_) == 0ULL) {
            return i + 1U;
        }
    }

    // Region 2 [avgSize, maxSize): looser mask keeps chunk distribution tightly centered
    for (; i < limit; ++i) {
        fingerprint = (fingerprint << 1U) + gearTable_[remaining[i]];
        if ((fingerprint & maskLoose_) == 0ULL) {
            return i + 1U;
        }
    }

    return limit;
}

std::vector<ChunkDescriptor> FastCdcChunker::split(
    std::span<const std::uint8_t> data,
    const ICryptoProvider& crypto) const {
    std::vector<ChunkDescriptor> chunks;
    if (data.empty()) {
        return chunks;
    }

    chunks.reserve((data.size() / avgSize_) + 2U);
    std::size_t offset = 0;
    std::uint64_t index = 0;

    while (offset < data.size()) {
        const std::span<const std::uint8_t> remaining = data.subspan(offset);
        const std::size_t cutLen = findNextCutPoint(remaining);
        const std::span<const std::uint8_t> slice = remaining.first(cutLen);

        ChunkDescriptor desc{};
        desc.index = index++;
        desc.offset = static_cast<std::uint64_t>(offset);
        desc.length = static_cast<std::uint32_t>(cutLen);
        desc.hash = crypto.hash(slice);
        chunks.push_back(desc);

        offset += cutLen;
    }
    return chunks;
}

} // namespace evbulut
