#include "evbulut/qt/qt_file_block_store.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/core/platform_fs.hpp"

#include <QFile>
#include <QFileInfo>
#include <QString>

namespace evbulut::qt {

QtFileBlockStore::QtFileBlockStore(std::filesystem::path rootDirectory)
    : rootDir_(std::move(rootDirectory)) {}

Result<void> QtFileBlockStore::prepare(const std::string& transferId,
                                       const std::string& relativePath,
                                       std::uint64_t totalBytes) {
    std::error_code ec;
    std::filesystem::create_directories(rootDir_, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }

    auto resolved = resolveSafelyInsideRoot(rootDir_, relativePath);
    if (!resolved) {
        return resolved.error();
    }

    const std::filesystem::path finalPath = resolved.value();
    std::filesystem::create_directories(finalPath.parent_path(), ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }

    std::filesystem::path partPath = finalPath;
    partPath += std::filesystem::path(ProtocolConstants::kPartFileSuffix);

    // Ensure staging file exists with preallocated space hint
    auto preRes = platform_fs::preallocateFile(partPath, totalBytes);
    if (!preRes) {
        // Preallocation is an optimization; fall back to creating an empty file if filesystem rejects it
        QFile file(QString::fromStdString(partPath.string()));
        if (!file.open(QIODevice::ReadWrite)) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                               file.errorString().toStdString());
        }
        file.close();
    }

    entries_[transferId] = Entry{finalPath, partPath, totalBytes};
    return Result<void>::ok();
}

Result<void> QtFileBlockStore::writeChunk(const std::string& transferId,
                                          std::uint64_t offset,
                                          std::span<const std::uint8_t> data) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Transfer entry not prepared in block store");
    }
    if (offset > it->second.totalBytes || data.size() > it->second.totalBytes - offset) {
        return Error::make(ErrorCategory::Security, ErrorCode::OverflowDetected,
                           "Chunk write exceeds declared total file size");
    }

    QFile file(QString::fromStdString(it->second.partPath.string()));
    if (!file.open(QIODevice::ReadWrite)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           file.errorString().toStdString());
    }
    if (!file.seek(static_cast<qint64>(offset))) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                           file.errorString().toStdString());
    }
    const qint64 written = file.write(
        reinterpret_cast<const char*>(data.data()),
        static_cast<qint64>(data.size()));
    file.flush();
    file.close();

    if (written != static_cast<qint64>(data.size())) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                           "Short write to staging file");
    }
    return Result<void>::ok();
}

Result<std::vector<std::uint8_t>> QtFileBlockStore::readChunk(
    const std::string& transferId,
    std::uint64_t offset,
    std::uint32_t length) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Transfer entry not prepared in block store");
    }

    QFile file(QString::fromStdString(it->second.partPath.string()));
    if (!file.open(QIODevice::ReadOnly)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           file.errorString().toStdString());
    }
    if (!file.seek(static_cast<qint64>(offset))) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           file.errorString().toStdString());
    }

    std::vector<std::uint8_t> out(length);
    const qint64 n = file.read(reinterpret_cast<char*>(out.data()), static_cast<qint64>(length));
    file.close();
    if (n < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed, "Read error");
    }
    out.resize(static_cast<std::size_t>(n));
    return out;
}

Result<void> QtFileBlockStore::commit(const std::string& transferId) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Transfer entry not found for commit");
    }

    auto replaceRes = platform_fs::atomicReplaceFile(it->second.partPath, it->second.finalPath);
    if (!replaceRes) {
        return replaceRes;
    }

    // Strip any accidental executable/special permissions on incoming files (POSIX safety)
    QFile::setPermissions(
        QString::fromStdString(it->second.finalPath.string()),
        QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup | QFileDevice::ReadOther);

    entries_.erase(it);
    return Result<void>::ok();
}

void QtFileBlockStore::abort(const std::string& transferId) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return;
    }
    std::error_code ec;
    std::filesystem::remove(it->second.partPath, ec);
    entries_.erase(it);
}

} // namespace evbulut::qt
