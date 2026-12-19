#include "evbulut/sync/cas_gc.hpp"

namespace evbulut::sync {

Result<GarbageCollectReport> CasGarbageCollector::run(
    CasChunkStore& cas,
    SyncCatalog& catalog,
    const GarbageCollectPolicy& policy,
    std::int64_t nowEpochMs) {
    GarbageCollectReport report{};

    // Mark phase: gather every digest protected by live files, version history,
    // and (if autoPurgeTrash=false: ALL tombstones; else unexpired tombstones).
    const auto marked = catalog.collectReferencedDigests(
        policy.autoPurgeTrash, policy.trashRetentionDays, nowEpochMs);

    const std::int64_t graceMs =
        static_cast<std::int64_t>(policy.orphanGraceHours) * static_cast<std::int64_t>(SyncConstants::kMsPerHour);

    for (const auto& blob : cas.listAllBlobs()) {
        ++report.blobsScanned;
        if (marked.find(blob.digest) != marked.end()) {
            ++report.blobsMarkedLive;
            continue;
        }
        const bool tooYoung =
            (graceMs > 0LL) && (nowEpochMs <= blob.mtimeEpochMs || (nowEpochMs - blob.mtimeEpochMs) < graceMs);
        if (tooYoung) {
            ++report.blobsSkippedGrace;
            continue;
        }
        if (!policy.dryRun) {
            auto rmRes = cas.removeBlob(blob.digest);
            if (!rmRes) {
                return rmRes.error();
            }
        }
        ++report.blobsDeleted;
        report.bytesReclaimed += blob.storedBytes;
    }

    if (policy.autoPurgeTrash && !policy.dryRun) {
        auto purgeRes = catalog.purgeExpiredTombstones(policy.trashRetentionDays, nowEpochMs);
        if (!purgeRes) {
            return purgeRes.error();
        }
        report.expiredTombstonesPurged = purgeRes.value();
    }
    return report;
}

} // namespace evbulut::sync
