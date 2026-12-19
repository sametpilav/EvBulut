#pragma once

#include "evbulut/sync/vector_clock.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace evbulut::sync {

struct ConflictCandidate {
    DeviceId deviceId{0};
    std::int64_t modifiedEpochMs{0};
    VectorClock clock{};
};

enum class ConflictWinner : std::uint8_t {
    Existing = 0,
    Incoming = 1
};

// Deterministic, zero-data-loss conflict resolution for concurrent VectorClock edits.
// - Never silently discards either revision.
// - Winner is chosen symmetrically by (modifiedEpochMs DESC, deviceId DESC).
// - Loser is preserved under a PathSanitizer-safe sibling filename.
class ConflictResolver {
public:
    [[nodiscard]] static ConflictWinner pickWinner(const ConflictCandidate& existing,
                                                   const ConflictCandidate& incoming) noexcept;

    [[nodiscard]] static std::string makeConflictPath(std::string_view normalizedPath,
                                                      DeviceId loserDeviceId,
                                                      std::int64_t modifiedEpochMs);
};

} // namespace evbulut::sync
