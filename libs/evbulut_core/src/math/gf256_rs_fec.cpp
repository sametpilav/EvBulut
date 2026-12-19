#include "evbulut/math/gf256_rs_fec.hpp"

#include <algorithm>
#include <cmath>

namespace evbulut {
namespace {

// Cauchy encoding entry: 1 / (x_row ^ y_col), where row < parityCount and col < dataCount.
// x_row = row, y_col = parityCount + col => all distinct, every square submatrix invertible.
constexpr std::uint8_t cauchyEntry(std::size_t parityRow, std::size_t dataCol, std::size_t parityCount) noexcept {
    const auto x = static_cast<std::uint8_t>(parityRow);
    const auto y = static_cast<std::uint8_t>(parityCount + dataCol);
    return Gf256::inv(Gf256::add(x, y));
}

Result<std::vector<std::uint8_t>> invertMatrixGf256(std::size_t n, std::vector<std::uint8_t> mat) {
    std::vector<std::uint8_t> inv(n * n, 0U);
    for (std::size_t i = 0; i < n; ++i) {
        inv[(i * n) + i] = 1U;
    }

    for (std::size_t col = 0; col < n; ++col) {
        std::size_t pivot = col;
        while (pivot < n && mat[(pivot * n) + col] == 0U) {
            ++pivot;
        }
        if (pivot == n) {
            return Error::make(ErrorCategory::Transport, ErrorCode::UnrecoverableErasure,
                               "Decoding matrix is singular over GF(2^8)");
        }
        if (pivot != col) {
            for (std::size_t j = 0; j < n; ++j) {
                std::swap(mat[(col * n) + j], mat[(pivot * n) + j]);
                std::swap(inv[(col * n) + j], inv[(pivot * n) + j]);
            }
        }

        const std::uint8_t pivotInv = Gf256::inv(mat[(col * n) + col]);
        for (std::size_t j = 0; j < n; ++j) {
            mat[(col * n) + j] = Gf256::mul(mat[(col * n) + j], pivotInv);
            inv[(col * n) + j] = Gf256::mul(inv[(col * n) + j], pivotInv);
        }

        for (std::size_t row = 0; row < n; ++row) {
            if (row == col) {
                continue;
            }
            const std::uint8_t factor = mat[(row * n) + col];
            if (factor == 0U) {
                continue;
            }
            for (std::size_t j = 0; j < n; ++j) {
                mat[(row * n) + j] = Gf256::add(mat[(row * n) + j], Gf256::mul(factor, mat[(col * n) + j]));
                inv[(row * n) + j] = Gf256::add(inv[(row * n) + j], Gf256::mul(factor, inv[(col * n) + j]));
            }
        }
    }

    return inv;
}

} // namespace

Result<std::vector<std::vector<std::uint8_t>>> Gf256ReedSolomonCodec::encode(
    const std::vector<std::span<const std::uint8_t>>& dataShards,
    std::size_t parityCount) const {
    const std::size_t dataCount = dataShards.size();
    if (dataCount == 0U) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "dataShards must not be empty");
    }
    if (dataCount + parityCount > Gf256Constants::kMaxTotalShards) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Total shards (data + parity) exceeds GF(2^8) limit of 255");
    }
    const std::size_t shardSize = dataShards.front().size();
    for (const auto& shard : dataShards) {
        if (shard.size() != shardSize) {
            return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                               "All data shards must have equal byte length");
        }
    }

    std::vector<std::vector<std::uint8_t>> parity(
        parityCount, std::vector<std::uint8_t>(shardSize, 0U));

    for (std::size_t p = 0; p < parityCount; ++p) {
        auto& out = parity[p];
        for (std::size_t d = 0; d < dataCount; ++d) {
            const std::uint8_t coeff = cauchyEntry(p, d, parityCount);
            const auto& in = dataShards[d];
            for (std::size_t i = 0; i < shardSize; ++i) {
                out[i] = Gf256::add(out[i], Gf256::mul(coeff, in[i]));
            }
        }
    }
    return parity;
}

Result<std::vector<std::vector<std::uint8_t>>> Gf256ReedSolomonCodec::reconstruct(
    std::size_t dataCount,
    std::size_t parityCount,
    const std::vector<std::optional<std::span<const std::uint8_t>>>& shards) const {
    const std::size_t total = dataCount + parityCount;
    if (dataCount == 0U || total > Gf256Constants::kMaxTotalShards || shards.size() != total) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Invalid Reed-Solomon reconstruct parameters");
    }

    std::vector<std::size_t> presentIndices;
    presentIndices.reserve(dataCount);
    std::size_t shardSize = 0;
    bool sizeSet = false;

    for (std::size_t i = 0; i < total; ++i) {
        if (!shards[i].has_value()) {
            continue;
        }
        if (!sizeSet) {
            shardSize = shards[i]->size();
            sizeSet = true;
        } else if (shards[i]->size() != shardSize) {
            return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                               "Present shards must have identical byte lengths");
        }
        if (presentIndices.size() < dataCount) {
            presentIndices.push_back(i);
        }
    }

    if (presentIndices.size() < dataCount) {
        return Error::make(ErrorCategory::Transport, ErrorCode::UnrecoverableErasure,
                           "Insufficient surviving shards to reconstruct data");
    }

    // Fast path: all original data shards arrived intact
    bool allDataPresent = true;
    for (std::size_t d = 0; d < dataCount; ++d) {
        if (!shards[d].has_value()) {
            allDataPresent = false;
            break;
        }
    }
    if (allDataPresent) {
        std::vector<std::vector<std::uint8_t>> recovered(dataCount);
        for (std::size_t d = 0; d < dataCount; ++d) {
            recovered[d].assign(shards[d]->begin(), shards[d]->end());
        }
        return recovered;
    }

    // Build k x k submatrix of surviving rows from [I_k ; C_{m x k}]
    std::vector<std::uint8_t> subMatrix(dataCount * dataCount, 0U);
    for (std::size_t r = 0; r < dataCount; ++r) {
        const std::size_t shardIdx = presentIndices[r];
        if (shardIdx < dataCount) {
            subMatrix[(r * dataCount) + shardIdx] = 1U;
        } else {
            const std::size_t parityRow = shardIdx - dataCount;
            for (std::size_t c = 0; c < dataCount; ++c) {
                subMatrix[(r * dataCount) + c] = cauchyEntry(parityRow, c, parityCount);
            }
        }
    }

    auto invRes = invertMatrixGf256(dataCount, std::move(subMatrix));
    if (!invRes) {
        return invRes.error();
    }
    const auto& invMat = invRes.value();

    std::vector<std::vector<std::uint8_t>> recovered(
        dataCount, std::vector<std::uint8_t>(shardSize, 0U));

    for (std::size_t d = 0; d < dataCount; ++d) {
        if (shards[d].has_value()) {
            recovered[d].assign(shards[d]->begin(), shards[d]->end());
            continue;
        }
        auto& out = recovered[d];
        for (std::size_t r = 0; r < dataCount; ++r) {
            const std::uint8_t coeff = invMat[(d * dataCount) + r];
            if (coeff == 0U) {
                continue;
            }
            const auto& src = *shards[presentIndices[r]];
            for (std::size_t i = 0; i < shardSize; ++i) {
                out[i] = Gf256::add(out[i], Gf256::mul(coeff, src[i]));
            }
        }
    }

    return recovered;
}

std::size_t Gf256ReedSolomonCodec::recommendParityCount(std::size_t dataShards,
                                                        double packetLossRate,
                                                        double targetFailureProb) noexcept {
    if (dataShards == 0U || packetLossRate <= 0.0) {
        return 0U;
    }
    if (packetLossRate >= 1.0) {
        return Gf256Constants::kMaxTotalShards - std::min(dataShards, Gf256Constants::kMaxTotalShards);
    }

    const std::size_t maxParity = (dataShards < Gf256Constants::kMaxTotalShards)
                                      ? (Gf256Constants::kMaxTotalShards - dataShards)
                                      : 0U;
    const double q = 1.0 - packetLossRate;

    for (std::size_t m = 0; m <= maxParity; ++m) {
        const std::size_t n = dataShards + m;
        // Exact binomial CDF P(X <= m) using log-space numerical stability
        double cdf = 0.0;
        for (std::size_t j = 0; j <= m; ++j) {
            const double logComb = std::lgamma(static_cast<double>(n + 1)) -
                                   std::lgamma(static_cast<double>(j + 1)) -
                                   std::lgamma(static_cast<double>(n - j + 1));
            const double logTerm = logComb +
                                   static_cast<double>(j) * std::log(packetLossRate) +
                                   static_cast<double>(n - j) * std::log(q);
            cdf += std::exp(logTerm);
        }
        const double failureProb = std::max(0.0, 1.0 - cdf);
        if (failureProb <= targetFailureProb) {
            return m;
        }
    }

    return maxParity;
}

} // namespace evbulut
