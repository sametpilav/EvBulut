#pragma once

#include "evbulut/core/constants.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace evbulut {
namespace detail {

struct Crc32cTable {
    std::array<std::uint32_t, ProtocolConstants::kByteAlphabetSize> entries{};

    constexpr Crc32cTable() noexcept {
        for (std::uint32_t i = 0; i < static_cast<std::uint32_t>(ProtocolConstants::kByteAlphabetSize); ++i) {
            std::uint32_t crc = i;
            for (std::size_t bit = 0; bit < ProtocolConstants::kBitsPerByte; ++bit) {
                const bool lsb = (crc & 1U) != 0U;
                crc >>= 1U;
                if (lsb) {
                    crc ^= JournalConstants::kCrc32cReversedPoly;
                }
            }
            entries[i] = crc;
        }
    }
};

} // namespace detail

// Compile-time generated Castagnoli CRC32C checksum (zero magic lookup tables).
struct Crc32c {
    static constexpr detail::Crc32cTable kTable{};

    [[nodiscard]] static constexpr std::uint32_t compute(std::span<const std::uint8_t> data,
                                                         std::uint32_t initial = 0U) noexcept {
        std::uint32_t crc = ~initial;
        for (const std::uint8_t b : data) {
            const auto idx = static_cast<std::size_t>((crc ^ b) & 0xFFU);
            crc = (crc >> ProtocolConstants::kBitsPerByte) ^ kTable.entries[idx];
        }
        return ~crc;
    }
};

} // namespace evbulut
