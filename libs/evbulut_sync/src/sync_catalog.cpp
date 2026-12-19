#include "evbulut/sync/sync_catalog.hpp"

#include "evbulut/core/crc32c.hpp"
#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/core/platform_fs.hpp"
#include "evbulut/protocol/wire_codec.hpp"
#include "evbulut/sync/conflict_resolver.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>

namespace evbulut::sync {
namespace {

constexpr std::size_t kWalFramePrefixBytes =
    SyncConstants::kCatalogWalMagic.size() + ProtocolConstants::kBytesPerWord32;
constexpr std::size_t kSnapshotHeaderBytes =
    SyncConstants::kCatalogSnapshotMagic.size() +
    ProtocolConstants::kVersionFieldBytes +
    ProtocolConstants::kBytesPerWord64 +
    ProtocolConstants::kBytesPerWord32;

bool readExact(std::span<const std::uint8_t> bytes, std::size_t& off, void* dst, std::size_t len) noexcept {
    if (off > bytes.size() || len > bytes.size() - off) {
        return false;
    }
    if (len > 0U) {
        std::memcpy(dst, bytes.data() + off, len);
    }
    off += len;
    return true;
}

void appendU16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    const std::size_t off = out.size();
    out.resize(off + 2U);
    wire_le::writeU16(out.data() + off, v);
}

void appendU32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    const std::size_t off = out.size();
    out.resize(off + 4U);
    wire_le::writeU32(out.data() + off, v);
}

void appendU64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    const std::size_t off = out.size();
    out.resize(off + 8U);
    wire_le::writeU64(out.data() + off, v);
}

Result<std::vector<std::uint8_t>> readFileBytes(const std::filesystem::path& path) {
    std::error_code ec;
    const auto sz = std::filesystem::file_size(path, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed, ec.message());
    }
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "Failed opening catalog file");
    }
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    if (!buf.empty()) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        if (in.gcount() != static_cast<std::streamsize>(buf.size())) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                               "Short read from catalog file");
        }
    }
    return buf;
}

} // namespace

SyncCatalog::SyncCatalog(std::filesystem::path rootDirectory, std::uint32_t maxVersionsPerFile)
    : rootDir_(std::move(rootDirectory)),
      snapshotPath_(rootDir_ / "catalog.snapshot"),
      walPath_(rootDir_ / "catalog.wal"),
      maxVersionsPerFile_(maxVersionsPerFile) {}

std::vector<std::uint8_t> SyncCatalog::serializeRevision(const FileRevision& rev) const {
    std::vector<std::uint8_t> out;
    const auto clockBytes = rev.clock.serialize();
    out.reserve(128U + rev.normalizedPath.size() + clockBytes.size() + (rev.chunks.size() * 44U));

    appendU32(out, static_cast<std::uint32_t>(rev.normalizedPath.size()));
    out.insert(out.end(), rev.normalizedPath.begin(), rev.normalizedPath.end());
    appendU64(out, rev.revisionSeq);
    appendU64(out, rev.totalBytes);
    appendU64(out, static_cast<std::uint64_t>(rev.modifiedEpochMs));
    appendU64(out, static_cast<std::uint64_t>(rev.deletedAtEpochMs));
    appendU64(out, rev.lastWriter);
    out.push_back(rev.isTombstone ? 1U : 0U);
    out.insert(out.end(), rev.merkleRoot.begin(), rev.merkleRoot.end());
    appendU32(out, static_cast<std::uint32_t>(clockBytes.size()));
    out.insert(out.end(), clockBytes.begin(), clockBytes.end());
    appendU32(out, static_cast<std::uint32_t>(rev.chunks.size()));
    for (const auto& c : rev.chunks) {
        appendU64(out, c.offset);
        appendU32(out, c.length);
        out.insert(out.end(), c.digest.begin(), c.digest.end());
    }
    return out;
}

Result<FileRevision> SyncCatalog::deserializeRevision(std::span<const std::uint8_t> bytes,
                                                      std::size_t& off) {
    std::array<std::uint8_t, 8> w64{};
    std::array<std::uint8_t, 4> w32{};

    if (!readExact(bytes, off, w32.data(), 4U)) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated path length");
    }
    const std::uint32_t pathLen = wire_le::readU32(w32.data());
    if (pathLen > SecurityLimits::kMaxRelativePathBytes || pathLen > bytes.size() - off) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Invalid path length");
    }

    FileRevision rev{};
    rev.normalizedPath.resize(pathLen);
    if (!readExact(bytes, off, rev.normalizedPath.data(), pathLen)) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated path");
    }
    if (!readExact(bytes, off, w64.data(), 8U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated revSeq");
    rev.revisionSeq = wire_le::readU64(w64.data());
    if (!readExact(bytes, off, w64.data(), 8U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated totalBytes");
    rev.totalBytes = wire_le::readU64(w64.data());
    if (!readExact(bytes, off, w64.data(), 8U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated mtime");
    rev.modifiedEpochMs = static_cast<std::int64_t>(wire_le::readU64(w64.data()));
    if (!readExact(bytes, off, w64.data(), 8U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated deletedAt");
    rev.deletedAtEpochMs = static_cast<std::int64_t>(wire_le::readU64(w64.data()));
    if (!readExact(bytes, off, w64.data(), 8U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated lastWriter");
    rev.lastWriter = wire_le::readU64(w64.data());

    std::uint8_t tomb = 0U;
    if (!readExact(bytes, off, &tomb, 1U) || tomb > 1U) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Invalid tombstone flag");
    }
    rev.isTombstone = (tomb == 1U);

    if (!readExact(bytes, off, rev.merkleRoot.data(), rev.merkleRoot.size())) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated merkleRoot");
    }
    if (!readExact(bytes, off, w32.data(), 4U)) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated clockLen");
    }
    const std::uint32_t clockLen = wire_le::readU32(w32.data());
    if (clockLen > bytes.size() - off) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Invalid clockLen");
    }
    auto clockRes = VectorClock::deserialize(bytes.subspan(off, clockLen));
    if (!clockRes) {
        return clockRes.error();
    }
    off += clockLen;
    rev.clock = std::move(clockRes.value());

    if (!readExact(bytes, off, w32.data(), 4U)) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated chunkCount");
    }
    const std::uint32_t chunkCount = wire_le::readU32(w32.data());
    if (chunkCount > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "Catalog chunk count exceeds policy limit");
    }
    rev.chunks.reserve(chunkCount);
    for (std::uint32_t i = 0; i < chunkCount; ++i) {
        FileChunkRef c{};
        if (!readExact(bytes, off, w64.data(), 8U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated chunk offset");
        c.offset = wire_le::readU64(w64.data());
        if (!readExact(bytes, off, w32.data(), 4U)) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated chunk length");
        c.length = wire_le::readU32(w32.data());
        if (!readExact(bytes, off, c.digest.data(), c.digest.size())) return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal, "Truncated chunk digest");
        rev.chunks.push_back(c);
    }
    return rev;
}

void SyncCatalog::applyRevisionUnlocked(const FileRevision& rev) {
    if (rev.revisionSeq >= nextSeq_) {
        nextSeq_ = rev.revisionSeq + 1ULL;
    }
    auto it = records_.find(rev.normalizedPath);
    if (it == records_.end()) {
        records_.emplace(rev.normalizedPath, PathRecord{rev, {}});
        return;
    }
    if (maxVersionsPerFile_ > 0U && !it->second.current.isTombstone) {
        it->second.history.push_back(std::move(it->second.current));
        while (it->second.history.size() > maxVersionsPerFile_) {
            it->second.history.erase(it->second.history.begin());
        }
    }
    it->second.current = rev;
}

Result<void> SyncCatalog::load() {
    records_.clear();
    nextSeq_ = 1ULL;

    std::error_code ec;
    if (std::filesystem::is_regular_file(snapshotPath_, ec)) {
        auto snapRes = readFileBytes(snapshotPath_);
        if (!snapRes) {
            return snapRes.error();
        }
        const auto& raw = snapRes.value();
        if (raw.size() < kSnapshotHeaderBytes + JournalConstants::kChecksumBytes) {
            return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                               "Catalog snapshot truncated");
        }
        if (!std::equal(SyncConstants::kCatalogSnapshotMagic.begin(),
                        SyncConstants::kCatalogSnapshotMagic.end(),
                        raw.begin())) {
            return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                               "Invalid catalog snapshot magic");
        }
        const std::size_t bodySize = raw.size() - JournalConstants::kChecksumBytes;
        const std::uint32_t storedCrc = wire_le::readU32(raw.data() + bodySize);
        const std::uint32_t actualCrc = Crc32c::compute(std::span<const std::uint8_t>(raw.data(), bodySize));
        if (storedCrc != actualCrc) {
            return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                               "Catalog snapshot CRC32C mismatch");
        }

        std::size_t off = SyncConstants::kCatalogSnapshotMagic.size();
        const std::uint16_t ver = wire_le::readU16(raw.data() + off);
        off += 2U;
        if (ver != SyncConstants::kCatalogFormatVersion) {
            return Error::make(ErrorCategory::Io, ErrorCode::UnsupportedVersion,
                               "Unsupported catalog snapshot version");
        }
        nextSeq_ = wire_le::readU64(raw.data() + off);
        off += 8U;
        const std::uint32_t pathCount = wire_le::readU32(raw.data() + off);
        off += 4U;

        const std::span<const std::uint8_t> body(raw.data(), bodySize);
        for (std::uint32_t i = 0; i < pathCount; ++i) {
            auto curRes = deserializeRevision(body, off);
            if (!curRes) return curRes.error();
            std::array<std::uint8_t, 4> hCntBytes{};
            if (!readExact(body, off, hCntBytes.data(), 4U)) {
                return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                                   "Truncated history count in snapshot");
            }
            const std::uint32_t hCount = wire_le::readU32(hCntBytes.data());
            PathRecord rec{std::move(curRes.value()), {}};
            rec.history.reserve(hCount);
            for (std::uint32_t h = 0; h < hCount; ++h) {
                auto hRes = deserializeRevision(body, off);
                if (!hRes) return hRes.error();
                rec.history.push_back(std::move(hRes.value()));
            }
            records_[rec.current.normalizedPath] = std::move(rec);
        }
    }

    // Replay WAL records; stop cleanly on a torn/corrupted trailing frame (crash safety).
    if (std::filesystem::is_regular_file(walPath_, ec)) {
        auto walRes = readFileBytes(walPath_);
        if (walRes) {
            const std::span<const std::uint8_t> wal(walRes.value());
            std::size_t off = 0;
            while (off + kWalFramePrefixBytes + JournalConstants::kChecksumBytes <= wal.size()) {
                if (!std::equal(SyncConstants::kCatalogWalMagic.begin(),
                                SyncConstants::kCatalogWalMagic.end(),
                                wal.begin() + static_cast<std::ptrdiff_t>(off))) {
                    break;
                }
                const std::uint32_t payloadLen = wire_le::readU32(wal.data() + off + 4U);
                const std::size_t frameTotal =
                    kWalFramePrefixBytes + payloadLen + JournalConstants::kChecksumBytes;
                if (frameTotal > wal.size() - off) {
                    break; // Torn trailing WAL frame after crash
                }
                const std::size_t crcOff = off + kWalFramePrefixBytes + payloadLen;
                const std::uint32_t storedCrc = wire_le::readU32(wal.data() + crcOff);
                const std::uint32_t actualCrc = Crc32c::compute(
                    wal.subspan(off, kWalFramePrefixBytes + payloadLen));
                if (storedCrc != actualCrc) {
                    break; // Corrupted tail frame; stop safely preserving all prior valid records
                }
                std::size_t innerOff = 0;
                auto revRes = deserializeRevision(wal.subspan(off + kWalFramePrefixBytes, payloadLen), innerOff);
                if (!revRes) {
                    break;
                }
                applyRevisionUnlocked(revRes.value());
                off += frameTotal;
            }
        }
    }
    return Result<void>::ok();
}

Result<void> SyncCatalog::appendWalRecord(const FileRevision& rev) {
    std::error_code ec;
    std::filesystem::create_directories(rootDir_, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }

    const auto body = serializeRevision(rev);
    std::vector<std::uint8_t> frame;
    frame.reserve(kWalFramePrefixBytes + body.size() + JournalConstants::kChecksumBytes);
    frame.insert(frame.end(), SyncConstants::kCatalogWalMagic.begin(), SyncConstants::kCatalogWalMagic.end());
    appendU32(frame, static_cast<std::uint32_t>(body.size()));
    frame.insert(frame.end(), body.begin(), body.end());
    const std::uint32_t crc = Crc32c::compute(frame);
    appendU32(frame, crc);

    std::ofstream out(walPath_, std::ios::binary | std::ios::app);
    if (!out.is_open()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "Failed opening catalog WAL for append");
    }
    out.write(reinterpret_cast<const char*>(frame.data()), static_cast<std::streamsize>(frame.size()));
    out.flush();
    if (!out.good()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                           "Failed appending record to catalog WAL");
    }
    out.close();
    return platform_fs::syncFileDurable(walPath_);
}

Result<void> SyncCatalog::compact() {
    std::error_code ec;
    std::filesystem::create_directories(rootDir_, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }

    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), SyncConstants::kCatalogSnapshotMagic.begin(), SyncConstants::kCatalogSnapshotMagic.end());
    appendU16(buf, SyncConstants::kCatalogFormatVersion);
    appendU64(buf, nextSeq_);
    appendU32(buf, static_cast<std::uint32_t>(records_.size()));

    for (const auto& [_, rec] : records_) {
        const auto curBytes = serializeRevision(rec.current);
        buf.insert(buf.end(), curBytes.begin(), curBytes.end());
        appendU32(buf, static_cast<std::uint32_t>(rec.history.size()));
        for (const auto& h : rec.history) {
            const auto hBytes = serializeRevision(h);
            buf.insert(buf.end(), hBytes.begin(), hBytes.end());
        }
    }
    const std::uint32_t crc = Crc32c::compute(buf);
    appendU32(buf, crc);

    std::filesystem::path tmpSnap = snapshotPath_;
    tmpSnap += ".tmp";
    {
        std::ofstream out(tmpSnap, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                               "Failed creating temporary catalog snapshot");
        }
        out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        out.flush();
        if (!out.good()) {
            out.close();
            std::filesystem::remove(tmpSnap, ec);
            return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                               "Failed writing temporary catalog snapshot");
        }
    }

    auto repRes = platform_fs::atomicReplaceFile(tmpSnap, snapshotPath_);
    if (!repRes) {
        std::filesystem::remove(tmpSnap, ec);
        return repRes;
    }

    // Truncate WAL cleanly after durable snapshot replacement
    std::filesystem::remove(walPath_, ec);
    return Result<void>::ok();
}

Result<CommitResult> SyncCatalog::commitEntry(FileRevision entry) {
    auto safePath = sanitizeRelativePath(entry.normalizedPath);
    if (!safePath) {
        return safePath.error();
    }
    entry.normalizedPath = std::move(safePath.value());

    const auto it = records_.find(entry.normalizedPath);
    if (it == records_.end()) {
        entry.revisionSeq = nextSeq_;
        auto walRes = appendWalRecord(entry);
        if (!walRes) return walRes.error();
        applyRevisionUnlocked(entry);
        return CommitResult{CommitOutcome::Applied, entry, std::nullopt};
    }

    const FileRevision& existing = it->second.current;
    const ClockOrder order = VectorClock::compare(existing.clock, entry.clock);

    if (order == ClockOrder::After || order == ClockOrder::Equal) {
        return CommitResult{CommitOutcome::RejectedStale, existing, std::nullopt};
    }

    if (order == ClockOrder::Before) {
        entry.revisionSeq = nextSeq_;
        auto walRes = appendWalRecord(entry);
        if (!walRes) return walRes.error();
        applyRevisionUnlocked(entry);
        return CommitResult{CommitOutcome::Applied, entry, std::nullopt};
    }

    // Concurrent conflict: NEVER lose either revision!
    const ConflictWinner winner = ConflictResolver::pickWinner(
        ConflictCandidate{existing.lastWriter, existing.modifiedEpochMs, existing.clock},
        ConflictCandidate{entry.lastWriter, entry.modifiedEpochMs, entry.clock});

    auto mergedClockRes = VectorClock::merged(existing.clock, entry.clock);
    if (!mergedClockRes) {
        return mergedClockRes.error();
    }

    if (winner == ConflictWinner::Incoming) {
        // Preserve existing as conflict copy, promote incoming with merged clock
        FileRevision loser = existing;
        loser.normalizedPath = ConflictResolver::makeConflictPath(
            existing.normalizedPath, existing.lastWriter, existing.modifiedEpochMs);
        loser.revisionSeq = nextSeq_;
        auto w1 = appendWalRecord(loser);
        if (!w1) return w1.error();
        applyRevisionUnlocked(loser);

        entry.clock = std::move(mergedClockRes.value());
        entry.revisionSeq = nextSeq_;
        auto w2 = appendWalRecord(entry);
        if (!w2) return w2.error();
        applyRevisionUnlocked(entry);
        return CommitResult{CommitOutcome::ConflictPreserved, entry, loser};
    }

    // Existing wins; preserve incoming as conflict copy
    FileRevision loser = std::move(entry);
    loser.normalizedPath = ConflictResolver::makeConflictPath(
        existing.normalizedPath, loser.lastWriter, loser.modifiedEpochMs);
    loser.revisionSeq = nextSeq_;
    auto w1 = appendWalRecord(loser);
    if (!w1) return w1.error();
    applyRevisionUnlocked(loser);
    return CommitResult{CommitOutcome::ConflictPreserved, existing, loser};
}

Result<FileRevision> SyncCatalog::markTombstone(std::string_view rawPath,
                                                DeviceId deletedBy,
                                                const VectorClock& clock,
                                                std::int64_t deletedAtEpochMs) {
    auto safePath = sanitizeRelativePath(rawPath);
    if (!safePath) {
        return safePath.error();
    }
    FileRevision tomb{};
    tomb.normalizedPath = std::move(safePath.value());
    tomb.revisionSeq = nextSeq_;
    tomb.totalBytes = 0ULL;
    tomb.modifiedEpochMs = deletedAtEpochMs;
    tomb.deletedAtEpochMs = deletedAtEpochMs;
    tomb.lastWriter = deletedBy;
    tomb.isTombstone = true;
    tomb.clock = clock;

    auto walRes = appendWalRecord(tomb);
    if (!walRes) {
        return walRes.error();
    }
    applyRevisionUnlocked(tomb);
    return tomb;
}

Result<FileRevision> SyncCatalog::restoreEntry(std::string_view rawPath,
                                               DeviceId restoredBy,
                                               std::int64_t nowEpochMs) {
    auto safePath = sanitizeRelativePath(rawPath);
    if (!safePath) {
        return safePath.error();
    }
    const auto it = records_.find(safePath.value());
    if (it == records_.end()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "Path not found in sync catalog");
    }
    if (!it->second.current.isTombstone) {
        return it->second.current;
    }
    if (it->second.history.empty()) {
        return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound,
                           "No prior live revision available to restore");
    }

    FileRevision restored = it->second.history.back();
    restored.isTombstone = false;
    restored.deletedAtEpochMs = 0LL;
    restored.modifiedEpochMs = nowEpochMs;
    restored.lastWriter = restoredBy;
    restored.clock = it->second.current.clock;
    auto incRes = restored.clock.increment(restoredBy);
    if (!incRes) {
        return incRes.error();
    }
    restored.revisionSeq = nextSeq_;

    auto walRes = appendWalRecord(restored);
    if (!walRes) {
        return walRes.error();
    }
    applyRevisionUnlocked(restored);
    return restored;
}

std::optional<FileRevision> SyncCatalog::getCurrent(std::string_view rawPath) const {
    auto safePath = sanitizeRelativePath(rawPath);
    if (!safePath) {
        return std::nullopt;
    }
    const auto it = records_.find(safePath.value());
    if (it == records_.end()) {
        return std::nullopt;
    }
    return it->second.current;
}

std::vector<FileRevision> SyncCatalog::getHistory(std::string_view rawPath) const {
    auto safePath = sanitizeRelativePath(rawPath);
    if (!safePath) {
        return {};
    }
    const auto it = records_.find(safePath.value());
    if (it == records_.end()) {
        return {};
    }
    return it->second.history;
}

std::vector<FileRevision> SyncCatalog::listAllCurrent() const {
    std::vector<FileRevision> out;
    out.reserve(records_.size());
    for (const auto& [_, rec] : records_) {
        out.push_back(rec.current);
    }
    return out;
}

std::vector<FileRevision> SyncCatalog::changesSince(std::uint64_t afterRevisionSeq,
                                                    std::size_t maxEntries) const {
    std::vector<FileRevision> out;
    for (const auto& [_, rec] : records_) {
        if (rec.current.revisionSeq > afterRevisionSeq) {
            out.push_back(rec.current);
        }
    }
    std::sort(out.begin(), out.end(), [](const FileRevision& a, const FileRevision& b) {
        return a.revisionSeq < b.revisionSeq;
    });
    if (out.size() > maxEntries) {
        out.resize(maxEntries);
    }
    return out;
}

std::set<HashDigest> SyncCatalog::collectReferencedDigests(bool autoPurgeTrash,
                                                           std::uint32_t trashRetentionDays,
                                                           std::int64_t nowEpochMs) const {
    std::set<HashDigest> refs;
    const std::int64_t retentionMs =
        static_cast<std::int64_t>(trashRetentionDays) * static_cast<std::int64_t>(SyncConstants::kMsPerDay);

    for (const auto& [_, rec] : records_) {
        const bool tombstoneExpired =
            autoPurgeTrash &&
            rec.current.isTombstone &&
            nowEpochMs > rec.current.deletedAtEpochMs &&
            (nowEpochMs - rec.current.deletedAtEpochMs) >= retentionMs;

        if (!rec.current.isTombstone) {
            for (const auto& c : rec.current.chunks) {
                refs.insert(c.digest);
            }
        }
        if (!tombstoneExpired) {
            for (const auto& h : rec.history) {
                for (const auto& c : h.chunks) {
                    refs.insert(c.digest);
                }
            }
        }
    }
    return refs;
}

Result<std::size_t> SyncCatalog::purgeExpiredTombstones(std::uint32_t trashRetentionDays,
                                                        std::int64_t nowEpochMs) {
    const std::int64_t retentionMs =
        static_cast<std::int64_t>(trashRetentionDays) * static_cast<std::int64_t>(SyncConstants::kMsPerDay);
    std::size_t purged = 0;
    for (auto it = records_.begin(); it != records_.end();) {
        if (it->second.current.isTombstone &&
            nowEpochMs > it->second.current.deletedAtEpochMs &&
            (nowEpochMs - it->second.current.deletedAtEpochMs) >= retentionMs) {
            it = records_.erase(it);
            ++purged;
        } else {
            ++it;
        }
    }
    if (purged > 0U) {
        auto cmpRes = compact();
        if (!cmpRes) {
            return cmpRes.error();
        }
    }
    return purged;
}

CatalogStats SyncCatalog::stats() const noexcept {
    CatalogStats s{};
    std::set<HashDigest> unique;
    for (const auto& [_, rec] : records_) {
        if (rec.current.isTombstone) {
            ++s.tombstones;
        } else {
            ++s.liveFiles;
            for (const auto& c : rec.current.chunks) {
                unique.insert(c.digest);
            }
        }
        s.historyRevisions += rec.history.size();
        for (const auto& h : rec.history) {
            for (const auto& c : h.chunks) {
                unique.insert(c.digest);
            }
        }
    }
    s.latestRevisionSeq = latestRevisionSeq();
    s.uniqueReferencedChunks = unique.size();
    return s;
}

} // namespace evbulut::sync
