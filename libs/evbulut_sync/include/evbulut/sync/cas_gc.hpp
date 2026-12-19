#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/sync/cas_chunk_store.hpp"
#include "evbulut/sync/sync_catalog.hpp"

#include <cstdint>

namespace evbulut::sync {

struct GarbageCollectPolicy {
    bool autoPurgeTrash{SyncConstants::kDefaultAutoPurgeTrash}; // Default OFF: safe!
    std::uint32_t trashRetentionDays{SyncConstants::kDefaultTrashRetentionDays};
    std::uint32_t orphanGraceHours{SyncConstants::kGcGracePeriodHours};
    bool dryRun{false};
};

struct GarbageCollectReport {
    std::uint64_t blobsScanned{0};
    std::uint64_t blobsMarkedLive{0};
    std::uint64_t blobsSkippedGrace{0};
    std::uint64_t blobsDeleted{0};
    std::uint64_t bytesReclaimed{0};
    std::uint64_t expiredTombstonesPurged{0};
};

// Safe mark-and-sweep CAS garbage collector.
// - Never deletes chunks referenced by live files or retained versions.
// - When autoPurgeTrash=false (default), ALL tombstone histories are preserved.
// - Unreferenced blobs newer than orphanGraceHours (24h) are always skipped (protects in-flight uploads).
class CasGarbageCollector {
public:
    [[nodiscard]] static Result<GarbageCollectReport> run(
        CasChunkStore& cas,
        SyncCatalog& catalog,
        const GarbageCollectPolicy& policy,
        std::int64_t nowEpochMs);
};

} // namespace evbulut::sync
