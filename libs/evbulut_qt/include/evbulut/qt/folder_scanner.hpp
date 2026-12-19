#pragma once

#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/protocol/manifest_codec.hpp"

#include <QString>

#include <vector>

namespace evbulut::qt {

struct ScannedFile {
    QString absolutePath{};
    std::string wireRelativePath{};
    std::uint64_t sizeBytes{0};
};

struct BundleScanResult {
    BundleManifest manifest{};
    std::vector<ScannedFile> files{};
    std::size_t skippedSymlinks{0};
};

// Deterministically scans a file or folder tree for cross-platform LAN transfer.
// - Normalizes wire paths to NFC forward slashes
// - Skips symlinks safely (never follows escapes or cycles)
// - Resolves cross-OS case-insensitive collisions deterministically
// - Preserves empty directories inside BundleManifest
class FolderScanner {
public:
    [[nodiscard]] static Result<BundleScanResult> scan(
        const QString& rootPath,
        const std::string& bundleId,
        CaseCollisionPolicy collisionPolicy = CaseCollisionPolicy::AutoSuffix);
};

} // namespace evbulut::qt
