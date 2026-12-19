#pragma once

#include <chrono>
#include <compare>
#include <cstdint>

namespace evbulut {

struct Bytes {
    std::uint64_t value{0};
    constexpr auto operator<=>(const Bytes&) const noexcept = default;
};

struct BitsPerByte {
    double value{0.0};
    constexpr auto operator<=>(const BitsPerByte&) const noexcept = default;
};

struct BytesPerSecond {
    double value{0.0};
    constexpr auto operator<=>(const BytesPerSecond&) const noexcept = default;
};

struct StreamId {
    std::uint32_t value{0};
    constexpr auto operator<=>(const StreamId&) const noexcept = default;
};

struct SequenceNumber {
    std::uint64_t value{0};
    constexpr auto operator<=>(const SequenceNumber&) const noexcept = default;
};

struct ChunkIndex {
    std::uint64_t value{0};
    constexpr auto operator<=>(const ChunkIndex&) const noexcept = default;
};

using Nanoseconds = std::chrono::nanoseconds;
using Microseconds = std::chrono::microseconds;
using Milliseconds = std::chrono::milliseconds;
using Seconds = std::chrono::seconds;

[[nodiscard]] constexpr Bytes operator""_B(unsigned long long v) noexcept {
    return Bytes{static_cast<std::uint64_t>(v)};
}

[[nodiscard]] constexpr Bytes operator""_KiB(unsigned long long v) noexcept {
    return Bytes{static_cast<std::uint64_t>(v) * 1024ULL};
}

[[nodiscard]] constexpr Bytes operator""_MiB(unsigned long long v) noexcept {
    return Bytes{static_cast<std::uint64_t>(v) * 1024ULL * 1024ULL};
}

[[nodiscard]] constexpr Bytes operator""_GiB(unsigned long long v) noexcept {
    return Bytes{static_cast<std::uint64_t>(v) * 1024ULL * 1024ULL * 1024ULL};
}

} // namespace evbulut
