#pragma once

#include "evbulut/core/result.hpp"

#include <cstdint>
#include <filesystem>

namespace evbulut::platform_fs {

// Ensures all data written to the file is durably flushed to physical storage.
// - Windows 10/11: FlushFileBuffers
// - macOS 12+: fcntl(F_FULLFSYNC) (standard fsync does not flush disk write cache!)
// - Ubuntu/Linux: fdatasync / fsync
[[nodiscard]] Result<void> syncFileDurable(const std::filesystem::path& filePath);

// Flushes parent directory metadata so atomic rename is crash-safe on POSIX.
// On Windows this is handled via MOVEFILE_WRITE_THROUGH during atomicRename.
[[nodiscard]] Result<void> syncParentDirectory(const std::filesystem::path& path);

// Atomically replaces destinationPath with sourcePath durably.
[[nodiscard]] Result<void> atomicReplaceFile(const std::filesystem::path& sourcePath,
                                             const std::filesystem::path& destinationPath);

// Preallocates file storage hint without zero-filling user memory where supported.
[[nodiscard]] Result<void> preallocateFile(const std::filesystem::path& filePath,
                                           std::uint64_t targetSizeBytes);

// Returns platform identifier string for discovery beacons ("windows", "macos", "linux").
[[nodiscard]] const char* currentPlatformName() noexcept;

} // namespace evbulut::platform_fs
