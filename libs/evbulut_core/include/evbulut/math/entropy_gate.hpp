#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/units.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace evbulut {

struct EntropyGatePolicy {
    double bypassThresholdBits{EntropyConstants::kDefaultBypassThresholdBits};
    double engageThresholdBits{EntropyConstants::kDefaultEngageThresholdBits};
    std::size_t sampleBytes{EntropyConstants::kDefaultSampleBytes};
    double encodeBytesPerSec{EntropyConstants::kDefaultEncodeBytesPerSec};
    double decodeBytesPerSec{EntropyConstants::kDefaultDecodeBytesPerSec};
    double minSavingsMarginRatio{EntropyConstants::kMinSavingsMarginRatio};
};

struct EntropyDecision {
    BitsPerByte entropy{0.0};
    double estimatedMinRatio{0.0};
    bool shouldCompress{false};
};

// Computes exact Shannon entropy H(X) = -sum(p_i * log2(p_i)) over byte histogram.
[[nodiscard]] BitsPerByte computeShannonEntropy(std::span<const std::uint8_t> data) noexcept;

// Information-theoretic compression gate with CPU/network break-even inequality
// and hysteresis to prevent oscillation on borderline data.
class EntropyGate {
public:
    explicit EntropyGate(EntropyGatePolicy policy = {}) noexcept : policy_(policy) {}

    [[nodiscard]] EntropyDecision evaluate(std::span<const std::uint8_t> data,
                                           BytesPerSecond linkSpeed,
                                           bool currentlyCompressing = false) const noexcept;

    [[nodiscard]] const EntropyGatePolicy& policy() const noexcept { return policy_; }

private:
    EntropyGatePolicy policy_;
};

} // namespace evbulut
