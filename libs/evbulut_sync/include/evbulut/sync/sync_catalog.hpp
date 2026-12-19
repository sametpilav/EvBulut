#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/sync/vector_clock.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace evbulut::sync {

struct FileChunkRef {
    std::uint64_t offset{0};
    std::uint32_t length{0};
    HashDigest digest{};
};

struct FileRevision {
    std::string normalizedPath{};
    std::uint64_t revisionSeq{0};
    std::uint64_t totalBytes{0};
    std::int64_t modifiedEpochMs{0};
    std::int64_t deletedAtEpochMs{0};
    DeviceId lastWriter{0};
    bool isTombstone{false};
    VectorClock clock{};
    HashDigest merkleRoot{};
    std::vector<FileChunkRef> chunks{};
};

enum class CommitOutcome : std::uint8_t {
    Applied = 0,
    RejectedStale = 1,
    ConflictPreserved = 2
};

struct CommitResult {
    CommitOutcome outcome{CommitOutcome::Applied};
    FileRevision headRevision{};
    std::optional<FileRevision> conflictCopy{};
};

struct CatalogStats {
    std::uint64_t liveFiles{0};
    std::uint64_t tombstones{0};
    std::uint64_t historyRevisions{0};
    std::uint64_t latestRevisionSeq{0};
    std::uint64_t uniqueReferencedChunks{0};
};

// Crash-safe append-only CRC32C WAL + atomic snapshot metadata catalog.
// - Zero external DB dependencies (matches TransferJournal design).
// - Preserves up to `maxVersionsPerFile` previous revisions per path.
// - Enforces VectorClock CAS checks on every commit; concurrent edits NEVER lose data.
// - Tombstones are retained unless explicitly purged under an enabled retention policy.
class SyncCatalog {
public:
    explicit SyncCatalog(std::filesystem::path rootDirectory,
                         std::uint32_t maxVersionsPerFile = SyncConstants::kMaxVersionsPerFile);

    // Loads snapshot (if present) and replays valid WAL records (safely tolerates torn tail).
    [[nodiscard]] Result<void> load();

    // Writes a fresh CRC32C-verified snapshot atomically and truncates the WAL.
    [[nodiscard]] Result<void> compact();

    [[nodiscard]] Result<CommitResult> commitEntry(FileRevision entry);

    [[nodiscard]] Result<FileRevision> markTombstone(std::string_view rawPath,
                                                     DeviceId deletedBy,
                                                     const VectorClock& clock,
                                                     std::int64_t deletedAtEpochMs);

    [[nodiscard]] Result<FileRevision> restoreEntry(std::string_view rawPath,
                                                    DeviceId restoredBy,
                                                    std::int64_t nowEpochMs);

    [[nodiscard]] std::optional<FileRevision> getCurrent(std::string_view rawPath) const;
    [[nodiscard]] std::vector<FileRevision> getHistory(std::string_view rawPath) const;
    [[nodiscard]] std::vector<FileRevision> listAllCurrent() const;
    [[nodiscard]] std::vector<FileRevision> changesSince(
        std::uint64_t afterRevisionSeq,
        std::size_t maxEntries = SyncConstants::kMaxDeltaPage) const;

    // Collects every BLAKE3 digest referenced by live entries, retained versions,
    // and (when autoPurgeTrash=false: ALL tombstones; when true: unexpired tombstones).
    [[nodiscard]] std::set<HashDigest> collectReferencedDigests(
        bool autoPurgeTrash,
        std::uint32_t trashRetentionDays,
        std::int64_t nowEpochMs) const;

    // Removes tombstone metadata records strictly older than trashRetentionDays (only when enabled).
    [[nodiscard]] Result<std::size_t> purgeExpiredTombstones(
        std::uint32_t trashRetentionDays,
        std::int64_t nowEpochMs);

    [[nodiscard]] CatalogStats stats() const noexcept;
    [[nodiscard]] std::filesystem::path snapshotPath() const { return snapshotPath_; }
    [[nodiscard]] std::filesystem::path walPath() const { return walPath_; }
    [[nodiscard]] std::uint64_t latestRevisionSeq() const noexcept { return nextSeq_ > 0 ? nextSeq_ - 1ULL : 0ULL; }

private:
    struct PathRecord {
        FileRevision current{};
        std::vector<FileRevision> history{};
    };

    [[nodiscard]] Result<void> appendWalRecord(const FileRevision& rev);
    void applyRevisionUnlocked(const FileRevision& rev);
    [[nodiscard]] std::vector<std::uint8_t> serializeRevision(const FileRevision& rev) const;
    [[nodiscard]] static Result<FileRevision> deserializeRevision(
        std::span<const std::uint8_t> bytes,
        std::size_t& offset);

    std::filesystem::path rootDir_;
    std::filesystem::path snapshotPath_;
    std::filesystem::path walPath_;
    std::uint32_t maxVersionsPerFile_;
    std::uint64_t nextSeq_{1ULL};
    std::map<std::string, PathRecord> records_{};
};

} // namespace evbulut::sync
