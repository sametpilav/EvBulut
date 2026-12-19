#include "evbulut/sync/conflict_resolver.hpp"

#include "evbulut/core/path_sanitizer.hpp"

#include <array>
#include <cstdio>
#include <ctime>
#include <string>

namespace evbulut::sync {
namespace {

std::string deviceShortHex(DeviceId id) {
    std::array<char, 9> buf{};
    std::snprintf(buf.data(), buf.size(), "%08x",
                  static_cast<unsigned>(id & 0xFFFFFFFFULL));
    return std::string(buf.data());
}

std::string utcTimestampCompact(std::int64_t epochMs) {
    const std::time_t secs = static_cast<std::time_t>(epochMs > 0 ? (epochMs / 1000LL) : 0LL);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &secs);
#else
    gmtime_r(&secs, &utc);
#endif
    std::array<char, 32> buf{};
    std::snprintf(buf.data(), buf.size(), "%04d%02d%02d-%02d%02d%02d",
                  utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                  utc.tm_hour, utc.tm_min, utc.tm_sec);
    return std::string(buf.data());
}

} // namespace

ConflictWinner ConflictResolver::pickWinner(const ConflictCandidate& existing,
                                            const ConflictCandidate& incoming) noexcept {
    if (incoming.modifiedEpochMs != existing.modifiedEpochMs) {
        return incoming.modifiedEpochMs > existing.modifiedEpochMs
                   ? ConflictWinner::Incoming
                   : ConflictWinner::Existing;
    }
    return incoming.deviceId >= existing.deviceId
               ? ConflictWinner::Incoming
               : ConflictWinner::Existing;
}

std::string ConflictResolver::makeConflictPath(std::string_view normalizedPath,
                                               DeviceId loserDeviceId,
                                               std::int64_t modifiedEpochMs) {
    const std::string base(normalizedPath);
    const std::size_t slashPos = base.rfind('/');
    const std::string dirPrefix = (slashPos == std::string::npos) ? std::string{} : base.substr(0, slashPos + 1);
    const std::string fileName = (slashPos == std::string::npos) ? base : base.substr(slashPos + 1);

    const std::size_t dotPos = fileName.rfind('.');
    const bool hasExt = (dotPos != std::string::npos && dotPos > 0);
    const std::string stem = hasExt ? fileName.substr(0, dotPos) : fileName;
    const std::string ext = hasExt ? fileName.substr(dotPos) : std::string{};

    const std::string suffix =
        " (conflict-" + deviceShortHex(loserDeviceId) + "-" + utcTimestampCompact(modifiedEpochMs) + ")";
    const std::string candidate = dirPrefix + stem + suffix + ext;

    auto sanitized = sanitizeRelativePath(candidate);
    return sanitized ? sanitized.value() : candidate;
}

} // namespace evbulut::sync
