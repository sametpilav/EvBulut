#pragma once

#include "evbulut/core/interfaces.hpp"

namespace evbulut::compress {

// Adaptive Zstd compression codec with strict decompression-bomb bounds.
class ZstdCompressionCodec final : public ICompressionCodec {
public:
    static constexpr std::uint8_t kCodecId = 1U;

    [[nodiscard]] std::uint8_t codecId() const noexcept override { return kCodecId; }

    [[nodiscard]] Result<std::vector<std::uint8_t>> compress(
        std::span<const std::uint8_t> input,
        int level) const override;

    [[nodiscard]] Result<std::vector<std::uint8_t>> decompress(
        std::span<const std::uint8_t> input,
        std::size_t maxOutputBytes) const override;
};

} // namespace evbulut::compress
