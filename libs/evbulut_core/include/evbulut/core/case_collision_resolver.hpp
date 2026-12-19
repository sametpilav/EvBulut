#pragma once

#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/core/result.hpp"

#include <string>
#include <string_view>
#include <unordered_set>

namespace evbulut {

// Deterministically detects and resolves case-insensitive path collisions across
// Windows (NTFS), macOS (APFS), and Linux (ext4/btrfs) filesystems.
class CaseCollisionResolver {
public:
    explicit CaseCollisionResolver(CaseCollisionPolicy policy = CaseCollisionPolicy::AutoSuffix) noexcept
        : policy_(policy) {}

    [[nodiscard]] CaseCollisionPolicy policy() const noexcept { return policy_; }

    // Pre-registers an already-existing relative path key (e.g., from destination directory).
    void registerExisting(std::string_view relativePath);

    // Sanitizes rawPath and resolves any case-insensitive collision according to policy.
    [[nodiscard]] Result<std::string> resolve(std::string_view rawPath);

    [[nodiscard]] std::size_t registeredCount() const noexcept { return usedKeys_.size(); }

private:
    CaseCollisionPolicy policy_;
    std::unordered_set<std::string> usedKeys_{};
};

} // namespace evbulut
