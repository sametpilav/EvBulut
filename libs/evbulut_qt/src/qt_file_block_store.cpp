#include "evbulut/qt/qt_file_block_store.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/platform_fs.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/qt/qt_file_byte_source.hpp"

#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QString>

namespace evbulut::qt {
namespace {

[[nodiscard]] QString pathToQString(const std::filesystem::path& path) {
#if defined(_WIN32)
    return QString::fromStdWString(path.wstring());
#else
    return QString::fromUtf8(path.string().c_str());
#endif
}

[[nodiscard]] std::filesystem::path qStringToPath(const QString& path) {
#if defined(_WIN32)
    return std::filesystem::path(path.toStdWString());
#else
    const QByteArray utf8 = path.toUtf8();
    return std::filesystem::path(std::string(utf8.constData(), static_cast<std::size_t>(utf8.size())));
#endif
}

} // namespace

QtFileBlockStore::QtFileBlockStore(std::filesystem::path rootDirectory,
                                   CaseCollisionPolicy collisionPolicy)
    : rootDir_(std::move(rootDirectory)),
      collisionPolicy_(collisionPolicy) {}

std::filesystem::path QtFileBlockStore::sidecarPath(const std::filesystem::path& finalPath,
                                                    std::string_view suffix) const {
    std::filesystem::path p = finalPath;
    p += std::filesystem::path(suffix);
    return p;
}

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

    const std::filesystem::path partPath = sidecarPath(finalPath, ProtocolConstants::kPartFileSuffix);
    const std::filesystem::path journalPath = sidecarPath(finalPath, ProtocolConstants::kJournalFileSuffix);

    // Keep existing .evbpart intact when resuming if size matches!
    const bool existingPartMatches =
        std::filesystem::exists(partPath, ec) &&
        std::filesystem::file_size(partPath, ec) == totalBytes;
    if (!existingPartMatches) {
        auto preRes = platform_fs::preallocateFile(partPath, totalBytes);
        if (!preRes) {
            QFile file(pathToQString(partPath));
            if (!file.open(QIODevice::ReadWrite)) {
                return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                                   file.errorString().toStdString());
            }
            file.close();
        }
    }

    auto partHandle = std::make_unique<QFile>(pathToQString(partPath));
    if (!partHandle->open(QIODevice::ReadWrite)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           partHandle->errorString().toStdString());
    }

    entries_[transferId] = Entry{finalPath, partPath, journalPath, totalBytes, std::move(partHandle)};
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

    QFile* file = it->second.openPartFile.get();
    if (file == nullptr || !file->isOpen()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "Staging file handle is not open");
    }
    if (!file->seek(static_cast<qint64>(offset))) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                           file->errorString().toStdString());
    }
    const qint64 written = file->write(
        reinterpret_cast<const char*>(data.data()),
        static_cast<qint64>(data.size()));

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

    QFile* file = it->second.openPartFile.get();
    if (file == nullptr || !file->isOpen()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           "Staging file handle is not open");
    }
    if (!file->seek(static_cast<qint64>(offset))) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           file->errorString().toStdString());
    }

    std::vector<std::uint8_t> out(length);
    const qint64 n = file->read(reinterpret_cast<char*>(out.data()), static_cast<qint64>(length));
    if (n < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed, "Read error");
    }
    out.resize(static_cast<std::size_t>(n));
    return out;
}

std::optional<TransferJournal> QtFileBlockStore::tryLoadJournalForOffer(
    const TransferManifest& offer,
    const ICryptoProvider& crypto) const {
    auto resolved = resolveSafelyInsideRoot(rootDir_, offer.relativePath);
    if (!resolved) {
        return std::nullopt;
    }
    const std::filesystem::path partPath = sidecarPath(resolved.value(), ProtocolConstants::kPartFileSuffix);
    const std::filesystem::path journalPath = sidecarPath(resolved.value(), ProtocolConstants::kJournalFileSuffix);

    std::error_code ec;
    if (!std::filesystem::exists(partPath, ec) || !std::filesystem::exists(journalPath, ec)) {
        return std::nullopt;
    }
    if (std::filesystem::file_size(partPath, ec) != offer.totalBytes) {
        return std::nullopt;
    }

    QFile jFile(pathToQString(journalPath));
    if (!jFile.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    const QByteArray raw = jFile.readAll();
    jFile.close();

    auto journalRes = TransferJournal::deserialize(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(raw.constData()),
                                      static_cast<std::size_t>(raw.size())));
    if (!journalRes) {
        return std::nullopt;
    }
    TransferJournal journal = std::move(journalRes.value());
    if (journal.totalChunks() != offer.chunks.size() ||
        !crypto.constantTimeEquals(journal.merkleRoot(), offer.merkleRoot)) {
        return std::nullopt;
    }

    // Zero-trust verification: re-hash every chunk marked verified inside .evbpart!
    // Any tampered/corrupted chunk on disk is cleared so sender retransmits it cleanly.
    QFile partFile(pathToQString(partPath));
    if (!partFile.open(QIODevice::ReadOnly)) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> buf;
    for (const auto& c : offer.chunks) {
        if (!journal.isVerified(c.index)) {
            continue;
        }
        buf.resize(c.length);
        if (!partFile.seek(static_cast<qint64>(c.offset)) ||
            partFile.read(reinterpret_cast<char*>(buf.data()), static_cast<qint64>(c.length)) !=
                static_cast<qint64>(c.length)) {
            journal.clearVerified(c.index);
            continue;
        }
        const HashDigest h = crypto.hash(buf);
        if (!crypto.constantTimeEquals(h, c.hash)) {
            journal.clearVerified(c.index);
        }
    }
    partFile.close();
    return journal;
}

Result<void> QtFileBlockStore::saveJournalAtomic(const std::string& transferId,
                                                 const TransferJournal& journal) const {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Transfer entry not found for journal save");
    }

    // Ensure every chunk marked verified in the journal is flushed out of Qt's
    // userspace buffer into OS storage before publishing the updated journal.
    if (it->second.openPartFile && it->second.openPartFile->isOpen()) {
        it->second.openPartFile->flush();
    }

    const auto bytes = journal.serialize();
    std::filesystem::path tmpPath = it->second.journalPath;
    tmpPath += ".tmp";

    QFile out(pathToQString(tmpPath));
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           out.errorString().toStdString());
    }
    const qint64 w = out.write(
        reinterpret_cast<const char*>(bytes.data()),
        static_cast<qint64>(bytes.size()));
    out.flush();
    out.close();

    if (w != static_cast<qint64>(bytes.size())) {
        std::error_code ec;
        std::filesystem::remove(tmpPath, ec);
        return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                           "Failed writing temporary journal file");
    }
    return platform_fs::atomicReplaceFile(tmpPath, it->second.journalPath);
}

void QtFileBlockStore::flushAndCloseHandle(const std::string& transferId) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return;
    }
    if (it->second.openPartFile && it->second.openPartFile->isOpen()) {
        it->second.openPartFile->flush();
        it->second.openPartFile->close();
    }
}

void QtFileBlockStore::removeJournal(const std::string& transferId) const {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return;
    }
    std::error_code ec;
    std::filesystem::remove(it->second.journalPath, ec);
}

LocalChunkIndex QtFileBlockStore::buildLocalDedupIndex(const IChunkingStrategy& chunker,
                                                       const ICryptoProvider& crypto) const {
    LocalChunkIndex index(StreamingConstants::kMaxLocalDedupEntries);
    const auto* fastCdc = dynamic_cast<const FastCdcChunker*>(&chunker);
    if (fastCdc == nullptr) {
        return index;
    }

    std::uint64_t totalScanned = 0;
    const QString rootStr = pathToQString(rootDir_);
    QDirIterator it(rootStr, QDir::Files | QDir::NoSymLinks, QDirIterator::Subdirectories);
    while (it.hasNext() && !index.isFull() &&
           totalScanned < StreamingConstants::kMaxLocalDedupScanBytes.value) {
        it.next();
        const QFileInfo info = it.fileInfo();
        const std::string fileName = info.fileName().toStdString();
        // Skip temporary staging/journal files
        if (fileName.ends_with(ProtocolConstants::kPartFileSuffix) ||
            fileName.ends_with(ProtocolConstants::kJournalFileSuffix) ||
            fileName.ends_with(".tmp")) {
            continue;
        }
        QtFileByteSource src;
        if (!src.open(info.absoluteFilePath())) {
            continue;
        }
        if (src.totalSize() == 0ULL ||
            totalScanned + src.totalSize() > StreamingConstants::kMaxLocalDedupScanBytes.value) {
            continue;
        }
        auto chunksRes = fastCdc->splitStream(src, crypto);
        if (!chunksRes) {
            continue;
        }
        totalScanned += src.totalSize();
        const std::filesystem::path absPath = qStringToPath(info.absoluteFilePath());
        for (const auto& c : chunksRes.value()) {
            if (!index.insert(c.hash, LocalChunkRef{absPath, c.offset, c.length}) && index.isFull()) {
                break;
            }
        }
    }
    return index;
}

std::optional<std::filesystem::path> QtFileBlockStore::resolvedFinalPath(
    const std::string& transferId) const {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return std::nullopt;
    }
    return it->second.finalPath;
}

Result<void> QtFileBlockStore::commit(const std::string& transferId) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Transfer entry not found for commit");
    }

    // Flush and close open staging handle BEFORE durable sync & atomic rename
    if (it->second.openPartFile && it->second.openPartFile->isOpen()) {
        it->second.openPartFile->flush();
        it->second.openPartFile->close();
    }

    auto replaceRes = platform_fs::atomicReplaceFile(it->second.partPath, it->second.finalPath);
    if (!replaceRes) {
        return replaceRes;
    }

    // Remove sidecar journal now that final commit succeeded durably
    std::error_code ec;
    std::filesystem::remove(it->second.journalPath, ec);

    // Strip any accidental executable/special permissions on incoming files (POSIX safety)
    QFile::setPermissions(
        pathToQString(it->second.finalPath),
        QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ReadGroup | QFileDevice::ReadOther);

    entries_.erase(it);
    return Result<void>::ok();
}

void QtFileBlockStore::abort(const std::string& transferId) {
    const auto it = entries_.find(transferId);
    if (it == entries_.end()) {
        return;
    }
    if (it->second.openPartFile && it->second.openPartFile->isOpen()) {
        it->second.openPartFile->close();
    }
    std::error_code ec;
    std::filesystem::remove(it->second.partPath, ec);
    std::filesystem::remove(it->second.journalPath, ec);
    entries_.erase(it);
}

} // namespace evbulut::qt
