#include "evbulut/math/entropy_gate.hpp"

#include <algorithm>
#include <array>
#include <cmath>

namespace evbulut {

BitsPerByte computeShannonEntropy(std::span<const std::uint8_t> data) noexcept {
    if (data.empty()) {
        return BitsPerByte{0.0};
    }

    std::array<std::uint64_t, ProtocolConstants::kByteAlphabetSize> histogram{};
    for (const std::uint8_t b : data) {
        histogram[b] += 1ULL;
    }

    const double invTotal = 1.0 / static_cast<double>(data.size());
    double entropy = 0.0;
    for (const std::uint64_t count : histogram) {
        if (count == 0ULL) {
            continue;
        }
        const double p = static_cast<double>(count) * invTotal;
        entropy -= p * std::log2(p);
    }

    if (entropy < 0.0) {
        entropy = 0.0;
    } else if (entropy > EntropyConstants::kMaxEntropyBitsPerByte) {
        entropy = EntropyConstants::kMaxEntropyBitsPerByte;
    }
    return BitsPerByte{entropy};
}

EntropyDecision EntropyGate::evaluate(std::span<const std::uint8_t> data,
                                      BytesPerSecond linkSpeed,
                                      bool currentlyCompressing) const noexcept {
    if (data.empty()) {
        return EntropyDecision{BitsPerByte{0.0}, 0.0, false};
    }

    const std::size_t sampleLen = std::min(data.size(), policy_.sampleBytes);
    const BitsPerByte h = computeShannonEntropy(data.first(sampleLen));
    const double minRatio = h.value / EntropyConstants::kMaxEntropyBitsPerByte;

    // Hysteresis threshold: stricter to turn ON, looser to keep ON
    const double threshold = currentlyCompressing ? policy_.bypassThresholdBits
                                                  : policy_.engageThresholdBits;
    if (h.value > threshold) {
        return EntropyDecision{h, minRatio, false};
    }

    // Break-even inequality:
    // wireTimeSavedPerByte = (1 - r_est) / B_link
    // cpuTimeCostPerByte   = (1 / C_enc) + (1 / C_dec)
    // Enable only if wireTimeSavedPerByte > cpuTimeCostPerByte * (1 + margin)
    const double safeLink = (linkSpeed.value > 0.0)
                                ? linkSpeed.value
                                : EntropyConstants::kDefaultLinkBytesPerSec;
    const double wireSaved = (1.0 - minRatio) / safeLink;
    const double cpuCost = (1.0 / policy_.encodeBytesPerSec) +
                           (1.0 / policy_.decodeBytesPerSec);
    const bool wins = wireSaved > cpuCost * (1.0 + policy_.minSavingsMarginRatio);

    return EntropyDecision{h, minRatio, wins};
}

} // namespace evbulut
