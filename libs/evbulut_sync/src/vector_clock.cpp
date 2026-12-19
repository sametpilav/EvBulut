#include "evbulut/sync/vector_clock.hpp"

#include "evbulut/protocol/wire_codec.hpp"

#include <algorithm>
#include <limits>

namespace evbulut::sync {
namespace {

constexpr std::size_t kEntryBytes =
    ProtocolConstants::kBytesPerWord64 + ProtocolConstants::kBytesPerWord64;

} // namespace

std::uint64_t VectorClock::get(DeviceId deviceId) const noexcept {
    const auto it = entries_.find(deviceId);
    return it == entries_.end() ? 0ULL : it->second;
}

Result<void> VectorClock::set(DeviceId deviceId, std::uint64_t counter) {
    if (counter == 0ULL) {
        entries_.erase(deviceId);
        return Result<void>::ok();
    }
    const auto it = entries_.find(deviceId);
    if (it != entries_.end()) {
        it->second = counter;
        return Result<void>::ok();
    }
    if (entries_.size() >= SyncConstants::kMaxClockEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "VectorClock exceeded maximum device entries");
    }
    entries_.emplace(deviceId, counter);
    return Result<void>::ok();
}

Result<void> VectorClock::increment(DeviceId deviceId) {
    const std::uint64_t cur = get(deviceId);
    const std::uint64_t next =
        (cur == std::numeric_limits<std::uint64_t>::max()) ? cur : (cur + 1ULL);
    return set(deviceId, next);
}

Result<void> VectorClock::merge(const VectorClock& other) {
    VectorClock combined = *this;
    for (const auto& [dev, ctr] : other.entries_) {
        const std::uint64_t cur = combined.get(dev);
        if (ctr > cur) {
            auto res = combined.set(dev, ctr);
            if (!res) {
                return res;
            }
        }
    }
    entries_ = std::move(combined.entries_);
    return Result<void>::ok();
}

Result<VectorClock> VectorClock::merged(const VectorClock& a, const VectorClock& b) {
    VectorClock out = a;
    auto res = out.merge(b);
    if (!res) {
        return res.error();
    }
    return out;
}

ClockOrder VectorClock::compare(const VectorClock& a, const VectorClock& b) noexcept {
    bool aLess = false;
    bool aGreater = false;

    auto itA = a.entries_.begin();
    auto itB = b.entries_.begin();
    const auto endA = a.entries_.end();
    const auto endB = b.entries_.end();

    while (itA != endA || itB != endB) {
        if (itA == endA) {
            aLess = true;
            ++itB;
        } else if (itB == endB) {
            aGreater = true;
            ++itA;
        } else if (itA->first < itB->first) {
            aGreater = true;
            ++itA;
        } else if (itB->first < itA->first) {
            aLess = true;
            ++itB;
        } else {
            if (itA->second < itB->second) {
                aLess = true;
            } else if (itA->second > itB->second) {
                aGreater = true;
            }
            ++itA;
            ++itB;
        }
        if (aLess && aGreater) {
            return ClockOrder::Concurrent;
        }
    }

    if (aLess) {
        return ClockOrder::Before;
    }
    if (aGreater) {
        return ClockOrder::After;
    }
    return ClockOrder::Equal;
}

std::vector<std::uint8_t> VectorClock::serialize() const {
    const std::size_t totalBytes =
        ProtocolConstants::kBytesPerWord16 + (entries_.size() * kEntryBytes);
    std::vector<std::uint8_t> out(totalBytes, 0U);
    wire_le::writeU16(out.data(), static_cast<std::uint16_t>(entries_.size()));

    std::size_t off = ProtocolConstants::kBytesPerWord16;
    for (const auto& [dev, ctr] : entries_) {
        wire_le::writeU64(out.data() + off, dev);
        off += ProtocolConstants::kBytesPerWord64;
        wire_le::writeU64(out.data() + off, ctr);
        off += ProtocolConstants::kBytesPerWord64;
    }
    return out;
}

Result<VectorClock> VectorClock::deserialize(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < ProtocolConstants::kBytesPerWord16) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "VectorClock buffer shorter than count prefix");
    }
    const std::uint16_t count = wire_le::readU16(bytes.data());
    if (static_cast<std::size_t>(count) > SyncConstants::kMaxClockEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "VectorClock entry count exceeds policy limit");
    }
    const std::size_t expectedBytes =
        ProtocolConstants::kBytesPerWord16 + (static_cast<std::size_t>(count) * kEntryBytes);
    if (bytes.size() != expectedBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::MalformedFrame,
                           "VectorClock byte length does not match entry count");
    }

    VectorClock out;
    std::size_t off = ProtocolConstants::kBytesPerWord16;
    DeviceId prevDevice = 0ULL;
    for (std::uint16_t i = 0; i < count; ++i) {
        const DeviceId dev = wire_le::readU64(bytes.data() + off);
        off += ProtocolConstants::kBytesPerWord64;
        const std::uint64_t ctr = wire_le::readU64(bytes.data() + off);
        off += ProtocolConstants::kBytesPerWord64;
        if (ctr == 0ULL) {
            return Error::make(ErrorCategory::Protocol, ErrorCode::MalformedFrame,
                               "VectorClock contains non-canonical zero counter");
        }
        if (i > 0U && dev <= prevDevice) {
            return Error::make(ErrorCategory::Protocol, ErrorCode::MalformedFrame,
                               "VectorClock entries are not strictly sorted / unique");
        }
        prevDevice = dev;
        out.entries_.emplace(dev, ctr);
    }
    return out;
}

} // namespace evbulut::sync
