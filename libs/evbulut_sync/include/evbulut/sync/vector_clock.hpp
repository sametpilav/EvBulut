#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/result.hpp"

#include <cstdint>
#include <map>
#include <span>
#include <vector>

namespace evbulut::sync {

// Canonical 64-bit device identifier (typically first 8 bytes of Ed25519 public key).
using DeviceId = std::uint64_t;

enum class ClockOrder : std::uint8_t {
    Equal = 0,
    Before = 1,     // A strictly happened before B (A < B)
    After = 2,      // A strictly happened after B  (A > B)
    Concurrent = 3  // Incomparable concurrent edits  (A || B)
};

// Bounded canonical Vector Clock implementing a causal join-semilattice.
// - Zero entries are omitted so equivalent clocks have a single canonical representation.
// - Enforces SyncConstants::kMaxClockEntries to prevent unbounded metadata DoS.
class VectorClock {
public:
    VectorClock() = default;

    [[nodiscard]] std::uint64_t get(DeviceId deviceId) const noexcept;
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }
    [[nodiscard]] const std::map<DeviceId, std::uint64_t>& entries() const noexcept { return entries_; }

    // Increments the logical counter for `deviceId` (saturating to prevent wrap).
    [[nodiscard]] Result<void> increment(DeviceId deviceId);

    // Explicitly sets `deviceId`'s counter (0 removes the entry to preserve canonical form).
    [[nodiscard]] Result<void> set(DeviceId deviceId, std::uint64_t counter);

    // Component-wise maximum (join): merge(A, B) is commutative, associative, and idempotent.
    [[nodiscard]] Result<void> merge(const VectorClock& other);
    [[nodiscard]] static Result<VectorClock> merged(const VectorClock& a, const VectorClock& b);

    // Strict partial-order causal comparison.
    [[nodiscard]] static ClockOrder compare(const VectorClock& a, const VectorClock& b) noexcept;

    [[nodiscard]] bool operator==(const VectorClock& other) const noexcept {
        return entries_ == other.entries_;
    }

    // Canonical little-endian wire encoding: [count:u16] ([deviceId:u64][counter:u64])*
    // Strictly rejects non-canonical (unsorted/duplicate/zero) or oversized payloads.
    [[nodiscard]] std::vector<std::uint8_t> serialize() const;
    [[nodiscard]] static Result<VectorClock> deserialize(std::span<const std::uint8_t> bytes);

private:
    std::map<DeviceId, std::uint64_t> entries_{};
};

} // namespace evbulut::sync
