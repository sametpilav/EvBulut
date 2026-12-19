#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace evbulut {

namespace detail {

struct Gf256Tables {
    std::array<std::uint8_t, Gf256Constants::kFieldSize * 2> exp{};
    std::array<std::uint8_t, Gf256Constants::kFieldSize> log{};

    constexpr Gf256Tables() noexcept {
        std::uint16_t x = 1;
        for (std::size_t i = 0; i < Gf256Constants::kMaxNonZeroOrder; ++i) {
            exp[i] = static_cast<std::uint8_t>(x);
            exp[i + Gf256Constants::kMaxNonZeroOrder] = static_cast<std::uint8_t>(x);
            log[x] = static_cast<std::uint8_t>(i);
            x <<= 1U;
            if ((x & Gf256Constants::kFieldSize) != 0U) {
                x ^= Gf256Constants::kPrimitivePolynomial;
            }
        }
        exp[Gf256Constants::kMaxNonZeroOrder * 2] = exp[0];
        exp[(Gf256Constants::kMaxNonZeroOrder * 2) + 1] = exp[1];
    }
};

} // namespace detail

// Compile-time generated Galois Field GF(2^8) tables using irreducible polynomial
// x^8 + x^4 + x^3 + x^2 + 1 (0x11D). Zero hardcoded magic lookup tables.
struct Gf256 {
    static constexpr detail::Gf256Tables kTables{};

    [[nodiscard]] static constexpr std::uint8_t add(std::uint8_t a, std::uint8_t b) noexcept {
        return static_cast<std::uint8_t>(a ^ b);
    }

    [[nodiscard]] static constexpr std::uint8_t mul(std::uint8_t a, std::uint8_t b) noexcept {
        if (a == 0U || b == 0U) {
            return 0U;
        }
        return kTables.exp[static_cast<std::size_t>(kTables.log[a]) +
                            static_cast<std::size_t>(kTables.log[b])];
    }

    [[nodiscard]] static constexpr std::uint8_t inv(std::uint8_t a) noexcept {
        if (a == 0U) {
            return 0U;
        }
        return kTables.exp[Gf256Constants::kMaxNonZeroOrder - kTables.log[a]];
    }

    [[nodiscard]] static constexpr std::uint8_t div(std::uint8_t a, std::uint8_t b) noexcept {
        if (a == 0U || b == 0U) {
            return 0U;
        }
        return kTables.exp[static_cast<std::size_t>(kTables.log[a]) +
                            Gf256Constants::kMaxNonZeroOrder -
                            static_cast<std::size_t>(kTables.log[b])];
    }
};

// Systematic Cauchy Reed-Solomon erasure codec over GF(2^8).
// Any k surviving shards out of (k + m) <= 255 uniquely reconstruct all k data shards.
class Gf256ReedSolomonCodec final : public IFecCodec {
public:
    [[nodiscard]] Result<std::vector<std::vector<std::uint8_t>>> encode(
        const std::vector<std::span<const std::uint8_t>>& dataShards,
        std::size_t parityCount) const override;

    [[nodiscard]] Result<std::vector<std::vector<std::uint8_t>>> reconstruct(
        std::size_t dataCount,
        std::size_t parityCount,
        const std::vector<std::optional<std::span<const std::uint8_t>>>& shards) const override;

    // Binomial tail-bound adaptive parity selector:
    // Finds minimum parity m such that P(losses > m) <= targetFailureProb.
    [[nodiscard]] static std::size_t recommendParityCount(std::size_t dataShards,
                                                          double packetLossRate,
                                                          double targetFailureProb) noexcept;
};

} // namespace evbulut
