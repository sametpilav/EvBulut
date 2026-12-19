#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/units.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>

namespace evbulut {

enum class CongestionPhase : std::uint8_t {
    Startup = 0,
    Drain,
    Steady
};

struct BdpSnapshot {
    CongestionPhase phase{CongestionPhase::Startup};
    BytesPerSecond estimatedBandwidth{0.0};
    Microseconds minRtt{0};
    Bytes targetWindowBytes{BdpConstants::kInitialWindowBytes};
    Microseconds pacingIntervalPerChunk{0};
    std::uint32_t recommendedStreams{BdpConstants::kMinParallelStreams};
};

// BBR-inspired Bandwidth-Delay Product (BDP) window, pacing, and multi-stream controller.
class BdpController {
public:
    explicit BdpController(std::uint32_t maxStreams = BdpConstants::kDefaultMaxParallelStreams) noexcept;

    void onSample(Bytes deliveredBytes, Microseconds rtt, std::uint64_t nowUs) noexcept;
    [[nodiscard]] BdpSnapshot snapshot(std::size_t nominalChunkBytes = BufferPoolConstants::kDefaultBlockBytes) const noexcept;

    [[nodiscard]] double gainForPhase(CongestionPhase phase) const noexcept;
    [[nodiscard]] CongestionPhase phase() const noexcept { return phase_; }

private:
    struct BandwidthSample {
        double bytesPerSec{0.0};
        std::uint64_t timestampUs{0};
    };

    std::uint32_t maxStreams_;
    CongestionPhase phase_{CongestionPhase::Startup};
    std::deque<BandwidthSample> bwSamples_{};
    double maxBandwidth_{0.0};
    double prevPlateauBandwidth_{0.0};
    Microseconds minRtt_{0};
    std::uint64_t minRttTimestampUs_{0};
    std::size_t plateauCount_{0};
};

} // namespace evbulut
