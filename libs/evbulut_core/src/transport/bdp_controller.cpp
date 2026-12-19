#include "evbulut/transport/bdp_controller.hpp"

#include <algorithm>
#include <cmath>
#include <thread>

namespace evbulut {
namespace {

constexpr double kMicrosecondsPerSecond = 1'000'000.0;
constexpr double kStartupPlateauTolerance = 1.15; // Require >=15% growth to remain in startup
constexpr std::size_t kStartupPlateauRounds = 3;
constexpr std::uint64_t kStreamScaleQuantumBytes = 2ULL * 1024ULL * 1024ULL; // 2 MiB per extra stream

} // namespace

BdpController::BdpController(std::uint32_t maxStreams) noexcept {
    const unsigned hw = std::thread::hardware_concurrency();
    const std::uint32_t hwCap = (hw > 0U) ? static_cast<std::uint32_t>(hw)
                                          : BdpConstants::kDefaultMaxParallelStreams;
    maxStreams_ = std::clamp(maxStreams, BdpConstants::kMinParallelStreams, hwCap);
}

double BdpController::gainForPhase(CongestionPhase phase) const noexcept {
    switch (phase) {
        case CongestionPhase::Startup:
            return BdpConstants::kStartupGain;
        case CongestionPhase::Drain:
            return BdpConstants::kDrainGain;
        case CongestionPhase::Steady:
            return BdpConstants::kSteadyGain;
    }
    return BdpConstants::kSteadyGain;
}

void BdpController::onSample(Bytes deliveredBytes, Microseconds rtt, std::uint64_t nowUs) noexcept {
    const Microseconds clampedRtt = (rtt < BdpConstants::kMinRttFloor) ? BdpConstants::kMinRttFloor : rtt;

    // Windowed min-RTT filter
    const std::uint64_t minRttWindowUs = static_cast<std::uint64_t>(
        std::chrono::duration_cast<Microseconds>(BdpConstants::kMinRttFilterWindow).count());
    if (minRtt_.count() == 0 ||
        clampedRtt <= minRtt_ ||
        (nowUs >= minRttTimestampUs_ && (nowUs - minRttTimestampUs_) >= minRttWindowUs)) {
        minRtt_ = clampedRtt;
        minRttTimestampUs_ = nowUs;
    }

    if (deliveredBytes.value == 0ULL) {
        return;
    }

    const double rttSeconds = static_cast<double>(clampedRtt.count()) / kMicrosecondsPerSecond;
    const double bw = static_cast<double>(deliveredBytes.value) / rttSeconds;

    bwSamples_.push_back(BandwidthSample{bw, nowUs});
    while (bwSamples_.size() > BdpConstants::kMaxBandwidthSamples) {
        bwSamples_.pop_front();
    }

    maxBandwidth_ = 0.0;
    for (const auto& s : bwSamples_) {
        if (s.bytesPerSec > maxBandwidth_) {
            maxBandwidth_ = s.bytesPerSec;
        }
    }

    // Simple BBR-style phase transitions
    if (phase_ == CongestionPhase::Startup) {
        if (prevPlateauBandwidth_ <= 0.0 || maxBandwidth_ >= prevPlateauBandwidth_ * kStartupPlateauTolerance) {
            prevPlateauBandwidth_ = maxBandwidth_;
            plateauCount_ = 0;
        } else {
            plateauCount_ += 1U;
            if (plateauCount_ >= kStartupPlateauRounds) {
                phase_ = CongestionPhase::Drain;
            }
        }
    } else if (phase_ == CongestionPhase::Drain) {
        phase_ = CongestionPhase::Steady;
    }
}

BdpSnapshot BdpController::snapshot(std::size_t nominalChunkBytes) const noexcept {
    BdpSnapshot snap{};
    snap.phase = phase_;
    snap.estimatedBandwidth = BytesPerSecond{maxBandwidth_};
    snap.minRtt = minRtt_;

    if (maxBandwidth_ <= 0.0 || minRtt_.count() <= 0) {
        snap.targetWindowBytes = BdpConstants::kInitialWindowBytes;
        snap.pacingIntervalPerChunk = Microseconds{0};
        snap.recommendedStreams = BdpConstants::kMinParallelStreams;
        return snap;
    }

    const double rttSeconds = static_cast<double>(minRtt_.count()) / kMicrosecondsPerSecond;
    const double bdpBytes = maxBandwidth_ * rttSeconds;
    const double rawWindow = bdpBytes * gainForPhase(phase_);

    const double clampedWindow = std::clamp(
        rawWindow,
        static_cast<double>(BdpConstants::kMinWindowBytes.value),
        static_cast<double>(BdpConstants::kMaxWindowBytes.value));
    snap.targetWindowBytes = Bytes{static_cast<std::uint64_t>(clampedWindow)};

    const double pacingRate = maxBandwidth_ * BdpConstants::kPacingSafetyFactor;
    if (pacingRate > 0.0 && nominalChunkBytes > 0U) {
        const double chunkSeconds = static_cast<double>(nominalChunkBytes) / pacingRate;
        snap.pacingIntervalPerChunk = Microseconds{
            static_cast<std::int64_t>(std::max(0.0, chunkSeconds * kMicrosecondsPerSecond))};
    }

    // Scale stream parallelism monotonically with BDP target window, bounded by hardware cap
    const std::uint64_t desiredStreams =
        std::max<std::uint64_t>(BdpConstants::kMinParallelStreams,
                                snap.targetWindowBytes.value / kStreamScaleQuantumBytes);
    snap.recommendedStreams = static_cast<std::uint32_t>(
        std::min<std::uint64_t>(desiredStreams, maxStreams_));

    return snap;
}

} // namespace evbulut
