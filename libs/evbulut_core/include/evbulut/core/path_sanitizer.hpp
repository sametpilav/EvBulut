#pragma once

#include "evbulut/core/result.hpp"

#include <filesystem>
#include <string>
#include <string_view>

namespace evbulut {

enum class CaseCollisionPolicy : std::uint8_t {
    Reject = 0,
    AutoSuffix
};

// Cross-platform Unicode NFC normalizer for path wire canonicalization.
// Handles macOS APFS NFD combining sequences (including Turkish & Latin diacritics).
[[nodiscard]] std::string normalizeUnicodeNfc(std::string_view utf8);

// Canonical lowercase key used to detect case-insensitive collisions on NTFS/APFS
// when transferring from case-sensitive Linux filesystems.
[[nodiscard]] std::string caseFoldKey(std::string_view utf8);

// Validates and normalizes a relative wire path against the strictest intersection
// of Windows 10/11, macOS 12+, and Ubuntu Linux security & filename rules.
// Output always uses forward slashes ('/') and NFC Unicode normalization.
[[nodiscard]] Result<std::string> sanitizeRelativePath(std::string_view rawPath);

// Resolves a sanitized relative path strictly inside rootDir, verifying component-wise
// canonical prefix containment (prevents ../ traversal and symlink escapes).
[[nodiscard]] Result<std::filesystem::path> resolveSafelyInsideRoot(
    const std::filesystem::path& rootDir,
    std::string_view rawRelativePath);

// Detects whether a filename is a Windows reserved device name (CON, PRN, AUX, NUL,
// COM1..9, LPT1..9), ignoring extension and case.
[[nodiscard]] bool isWindowsReservedDeviceName(std::string_view fileName) noexcept;

} // namespace evbulut
