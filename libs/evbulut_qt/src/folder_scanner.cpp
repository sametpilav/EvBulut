#include "evbulut/qt/folder_scanner.hpp"

#include "evbulut/core/case_collision_resolver.hpp"
#include "evbulut/core/constants.hpp"

#include <QDir>
#include <QDirIterator>
#include <QFileInfo>

#include <algorithm>

namespace evbulut::qt {

Result<BundleScanResult> FolderScanner::scan(const QString& rootPath,
                                             const std::string& bundleId,
                                             CaseCollisionPolicy collisionPolicy) {
    const QFileInfo rootInfo(rootPath);
    if (!rootInfo.exists()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Source path does not exist");
    }
    if (rootInfo.isSymLink()) {
        return Error::make(ErrorCategory::Security, ErrorCode::SymlinkEscapeRejected,
                           "Top-level symlink transfers are rejected for safety");
    }

    BundleScanResult result{};
    result.manifest.bundleId = bundleId;

    CaseCollisionResolver resolver(collisionPolicy);

    if (rootInfo.isFile()) {
        const auto wireName = sanitizeRelativePath(rootInfo.fileName().toStdString());
        if (!wireName) {
            return wireName.error();
        }
        result.manifest.rootName = wireName.value();
        const std::uint64_t sz = static_cast<std::uint64_t>(std::max<qint64>(0, rootInfo.size()));
        result.manifest.totalBytes = sz;
        result.manifest.files.push_back(BundleFileEntry{wireName.value(), sz});
        result.files.push_back(ScannedFile{rootInfo.absoluteFilePath(), wireName.value(), sz});
        return result;
    }

    if (!rootInfo.isDir()) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Source path must be a regular file or directory");
    }

    const QDir rootDir(rootInfo.absoluteFilePath());
    const auto safeRootName = sanitizeRelativePath(rootInfo.fileName().toStdString());
    result.manifest.rootName = safeRootName ? safeRootName.value() : "bundle";

    std::vector<QFileInfo> entries;
    QDirIterator it(rootInfo.absoluteFilePath(),
                    QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
                    QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        entries.push_back(it.fileInfo());
    }

    // Sort deterministically by normalized relative path across OSes
    std::sort(entries.begin(), entries.end(), [&rootDir](const QFileInfo& a, const QFileInfo& b) {
        return rootDir.relativeFilePath(a.absoluteFilePath()) <
               rootDir.relativeFilePath(b.absoluteFilePath());
    });

    for (const auto& info : entries) {
        if (info.isSymLink()) {
            result.skippedSymlinks += 1U;
            continue;
        }
        const QString relQt = rootDir.relativeFilePath(info.absoluteFilePath());
        const std::string rawRel = result.manifest.rootName + "/" + relQt.toStdString();

        if (info.isDir()) {
            if (result.manifest.directories.size() >= BundleConstants::kMaxBundleDirectories) {
                return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                                   "Directory count exceeds BundleManifest limit");
            }
            auto safeDir = sanitizeRelativePath(rawRel);
            if (!safeDir) {
                return safeDir.error();
            }
            result.manifest.directories.push_back(std::move(safeDir.value()));
        } else if (info.isFile()) {
            if (result.manifest.files.size() >= BundleConstants::kMaxBundleFiles) {
                return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                                   "File count exceeds BundleManifest limit");
            }
            auto resolvedPath = resolver.resolve(rawRel);
            if (!resolvedPath) {
                return resolvedPath.error();
            }
            const std::uint64_t sz = static_cast<std::uint64_t>(std::max<qint64>(0, info.size()));
            result.manifest.totalBytes += sz;
            result.manifest.files.push_back(BundleFileEntry{resolvedPath.value(), sz});
            result.files.push_back(ScannedFile{info.absoluteFilePath(), resolvedPath.value(), sz});
        }
    }

    return result;
}

} // namespace evbulut::qt
