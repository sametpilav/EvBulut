#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace evbulut {

struct FastCdcConfig {
    std::size_t avgChunkLog2{ChunkingConstants::kDefaultAvgChunkLog2};
    std::size_t minShiftDelta{ChunkingConstants::kMinShiftDelta};
    std::size_t maxShiftDelta{ChunkingConstants::kMaxShiftDelta};
    std::size_t normalizationLevel{ChunkingConstants::kDefaultNormalizationLevel};

    [[nodiscard]] constexpr std::size_t avgBytes() const noexcept {
        return std::size_t{1} << avgChunkLog2;
    }

    [[nodiscard]] constexpr std::size_t minBytes() const noexcept {
        const std::size_t log2Min = (avgChunkLog2 > minShiftDelta)
                                        ? (avgChunkLog2 - minShiftDelta)
                                        : ChunkingConstants::kAbsoluteMinChunkLog2;
        return std::size_t{1} << log2Min;
    }

    [[nodiscard]] constexpr std::size_t maxBytes() const noexcept {
        const std::size_t log2Max = avgChunkLog2 + maxShiftDelta;
        return std::size_t{1} << (log2Max <= ChunkingConstants::kAbsoluteMaxChunkLog2
                                      ? log2Max
                                      : ChunkingConstants::kAbsoluteMaxChunkLog2);
    }

    [[nodiscard]] static constexpr FastCdcConfig validated(FastCdcConfig cfg) noexcept {
        if (cfg.avgChunkLog2 < ChunkingConstants::kAbsoluteMinChunkLog2) {
            cfg.avgChunkLog2 = ChunkingConstants::kAbsoluteMinChunkLog2;
        }
        if (cfg.avgChunkLog2 > ChunkingConstants::kAbsoluteMaxChunkLog2) {
            cfg.avgChunkLog2 = ChunkingConstants::kAbsoluteMaxChunkLog2;
        }
        if (cfg.normalizationLevel > ChunkingConstants::kMaxNormalizationLevel) {
            cfg.normalizationLevel = ChunkingConstants::kMaxNormalizationLevel;
        }
        return cfg;
    }
};

// Normalized FastCDC (Xia et al., 2020) using a deterministic SplitMix64-derived
// Gear rolling hash table and high-bit dual masks for uniform geometric cut distribution.
class FastCdcChunker final : public IChunkingStrategy {
public:
    explicit FastCdcChunker(FastCdcConfig config = {});

    [[nodiscard]] const FastCdcConfig& config() const noexcept { return config_; }

    // Finds chunk boundaries without hashing (useful for benchmarks / streaming).
    [[nodiscard]] std::size_t findNextCutPoint(std::span<const std::uint8_t> remaining) const noexcept;

    [[nodiscard]] std::vector<ChunkDescriptor> split(
        std::span<const std::uint8_t> data,
        const ICryptoProvider& crypto) const override;

    // Bounded-memory O(maxBytes) streaming chunker producing the exact same
    // chunk boundaries and hashes as split() regardless of readBufferBytes.
    [[nodiscard]] Result<std::vector<ChunkDescriptor>> splitStream(
        IByteSource& source,
        const ICryptoProvider& crypto,
        std::size_t readBufferBytes = StreamingConstants::kDefaultReadBufferBytes) const;

    [[nodiscard]] static constexpr std::uint64_t makeHighMask(std::size_t activeBits) noexcept {
        if (activeBits == 0) {
            return 0ULL;
        }
        if (activeBits >= 64U) {
            return ~0ULL;
        }
        return ~0ULL << (64U - activeBits);
    }

private:
    FastCdcConfig config_;
    std::size_t minSize_;
    std::size_t avgSize_;
    std::size_t maxSize_;
    std::uint64_t maskStrict_;
    std::uint64_t maskLoose_;
    std::array<std::uint64_t, ChunkingConstants::kGearTableSize> gearTable_;
};

} // namespace evbulut
