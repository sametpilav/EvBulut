#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/sync/cas_chunk_store.hpp"
#include "evbulut/sync/cas_gc.hpp"
#include "evbulut/sync/conflict_resolver.hpp"
#include "evbulut/sync/sync_catalog.hpp"

#if defined(EVBULUT_TEST_HAS_ZSTD)
    #include "evbulut/compress/zstd_compression_codec.hpp"
#endif

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <vector>

using namespace evbulut;
using namespace evbulut::sync;

namespace {

class ScopedTempDir {
public:
    explicit ScopedTempDir(const std::string& tag) {
        static std::uint64_t seq = 0;
        path_ = std::filesystem::temp_directory_path() / ("evbulut_sync_test_" + tag + "_" + std::to_string(++seq));
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
        std::filesystem::create_directories(path_, ec);
    }
    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

private:
    std::filesystem::path path_{};
};

std::vector<std::uint8_t> makeRandomBytes(std::size_t len, std::uint32_t seed) {
    std::vector<std::uint8_t> out(len);
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto& b : out) {
        b = static_cast<std::uint8_t>(dist(rng));
    }
    return out;
}

void flipByteInFile(const std::filesystem::path& p, std::size_t offset, std::uint8_t mask) {
    std::fstream f(p, std::ios::binary | std::ios::in | std::ios::out);
    ASSERT_TRUE(f.is_open());
    f.seekg(static_cast<std::streamoff>(offset));
    char b = 0;
    f.read(&b, 1);
    ASSERT_EQ(f.gcount(), 1);
    b = static_cast<char>(static_cast<std::uint8_t>(b) ^ mask);
    f.seekp(static_cast<std::streamoff>(offset));
    f.write(&b, 1);
    f.flush();
}

} // namespace

TEST(CasChunkStoreTest, ShardLayoutIdempotencyAndBatchCheck) {
    ScopedTempDir tmp("cas_basic");
    crypto::OpenSslCryptoProvider crypto;
#if defined(EVBULUT_TEST_HAS_ZSTD)
    compress::ZstdCompressionCodec zstd;
    CasChunkStore cas(tmp.path(), &zstd);
#else
    CasChunkStore cas(tmp.path(), nullptr);
#endif

    const auto randomChunk = makeRandomBytes(128U * 1024U, 101U);
    const HashDigest dig = crypto.hash(randomChunk);
    const std::string hex = CasChunkStore::digestToHex(dig);
    const auto expectedPath = tmp.path() / "chunks" / hex.substr(0, 2) / hex.substr(2, 2) / (hex + ".blk");
    EXPECT_EQ(cas.chunkPathForDigest(dig), expectedPath);

    // Put chunk -> newly stored
    auto put1 = cas.putChunk(dig, randomChunk, crypto);
    ASSERT_TRUE(put1.hasValue());
    EXPECT_FALSE(put1.value().alreadyExisted);
    EXPECT_TRUE(std::filesystem::is_regular_file(expectedPath));

    // Put identical chunk again -> idempotent (zero rewrite)
    auto put2 = cas.putChunk(dig, randomChunk, crypto);
    ASSERT_TRUE(put2.hasValue());
    EXPECT_TRUE(put2.value().alreadyExisted);

    // Read back exact bytes
    auto got = cas.getChunk(dig, crypto);
    ASSERT_TRUE(got.hasValue());
    EXPECT_EQ(got.value(), randomChunk);

    // Batch check
    HashDigest missing{};
    missing.fill(0xAAU);
    const std::array<HashDigest, 2> query{dig, missing};
    const auto present = cas.hasChunksBatch(query);
    ASSERT_EQ(present.size(), 2U);
    EXPECT_TRUE(present[0]);
    EXPECT_FALSE(present[1]);
}

TEST(CasChunkStoreTest, DetectsBitRotTamperingTruncationAndWrongKey) {
    ScopedTempDir tmp("cas_bitrot");
    crypto::OpenSslCryptoProvider crypto;
    CasChunkStore cas(tmp.path(), nullptr);

    const auto payload = makeRandomBytes(64U * 1024U, 202U);
    const HashDigest dig = crypto.hash(payload);
    ASSERT_TRUE(cas.putChunk(dig, payload, crypto).hasValue());

    // Wrong digest on putChunk rejected
    HashDigest wrong = dig;
    wrong[0] ^= 0xFFU;
    EXPECT_FALSE(cas.putChunk(wrong, payload, crypto).hasValue());

    // 1-bit flip inside stored payload -> BLAKE3 bit-rot detected!
    const auto blobPath = cas.chunkPathForDigest(dig);
    flipByteInFile(blobPath, 20U, 0x01U);
    EXPECT_FALSE(cas.getChunk(dig, crypto).hasValue());
    EXPECT_FALSE(cas.verifyChunkIntegrity(dig, crypto).hasValue());

    // Flip back -> recovers cleanly
    flipByteInFile(blobPath, 20U, 0x01U);
    EXPECT_TRUE(cas.verifyChunkIntegrity(dig, crypto).hasValue());

    // Header magic corruption -> rejected
    flipByteInFile(blobPath, 0U, 0x01U);
    EXPECT_FALSE(cas.getChunk(dig, crypto).hasValue());
    flipByteInFile(blobPath, 0U, 0x01U);

    // Truncated blob -> rejected
    std::filesystem::resize_file(blobPath, 16U);
    EXPECT_FALSE(cas.getChunk(dig, crypto).hasValue());
}

#if defined(EVBULUT_TEST_HAS_ZSTD)
TEST(CasChunkStoreTest, EntropyGateCompressesTextAndBypassesRandom) {
    ScopedTempDir tmp("cas_zstd");
    crypto::OpenSslCryptoProvider crypto;
    compress::ZstdCompressionCodec zstd;
    CasChunkStore cas(tmp.path(), &zstd);

    // Low-entropy repeating JSON-like text -> compressed!
    std::vector<std::uint8_t> text(64U * 1024U, 'A');
    const HashDigest dText = crypto.hash(text);
    auto rText = cas.putChunk(dText, text, crypto);
    ASSERT_TRUE(rText.hasValue());
    EXPECT_TRUE(rText.value().compressed);
    EXPECT_LT(rText.value().storedBytes, text.size() / 4U);
    auto gotText = cas.getChunk(dText, crypto);
    ASSERT_TRUE(gotText.hasValue());
    EXPECT_EQ(gotText.value(), text);

    // High-entropy random bytes -> bypassed cleanly (Raw)!
    const auto rnd = makeRandomBytes(64U * 1024U, 303U);
    const HashDigest dRnd = crypto.hash(rnd);
    auto rRnd = cas.putChunk(dRnd, rnd, crypto);
    ASSERT_TRUE(rRnd.hasValue());
    EXPECT_FALSE(rRnd.value().compressed);
}
#endif

TEST(CasChunkStoreTest, DeltaDedupSingleRegionEditReusesChunks) {
    ScopedTempDir tmp("cas_delta");
    crypto::OpenSslCryptoProvider crypto;
    FastCdcChunker chunker;
    CasChunkStore cas(tmp.path(), nullptr);

    auto dataV1 = makeRandomBytes(4U * 1024U * 1024U, 404U);
    const auto chunksV1 = chunker.split(dataV1, crypto);
    ASSERT_GE(chunksV1.size(), 4U);
    for (const auto& c : chunksV1) {
        ASSERT_TRUE(cas.putChunk(c.hash, std::span<const std::uint8_t>(dataV1).subspan(c.offset, c.length), crypto).hasValue());
    }

    // Mutate only 1 byte in the middle of the 4 MiB file
    auto dataV2 = dataV1;
    dataV2[dataV2.size() / 2U] ^= 0x5AU;
    const auto chunksV2 = chunker.split(dataV2, crypto);
    std::vector<HashDigest> digestsV2;
    digestsV2.reserve(chunksV2.size());
    for (const auto& c : chunksV2) {
        digestsV2.push_back(c.hash);
    }
    const auto present = cas.hasChunksBatch(digestsV2);
    const std::size_t missingCount = static_cast<std::size_t>(
        std::count(present.begin(), present.end(), false));
    EXPECT_GE(missingCount, 1U);
    EXPECT_LE(missingCount, 2U); // Only the touched FastCDC chunk(s) need upload!
}

TEST(SyncCatalogAndGcTest, ConflictPreservationWalTornTailAndOptionalAutoPurge) {
    ScopedTempDir tmp("catalog_gc");
    crypto::OpenSslCryptoProvider crypto;
    CasChunkStore cas(tmp.path(), nullptr);
    SyncCatalog catalog(tmp.path(), 5U);
    ASSERT_TRUE(catalog.load().hasValue());

    const auto c1Data = makeRandomBytes(16U * 1024U, 11U);
    const auto c2Data = makeRandomBytes(16U * 1024U, 22U);
    const auto c3Data = makeRandomBytes(16U * 1024U, 33U);
    const HashDigest d1 = crypto.hash(c1Data);
    const HashDigest d2 = crypto.hash(c2Data);
    const HashDigest d3 = crypto.hash(c3Data);
    ASSERT_TRUE(cas.putChunk(d1, c1Data, crypto).hasValue());
    ASSERT_TRUE(cas.putChunk(d2, c2Data, crypto).hasValue());
    ASSERT_TRUE(cas.putChunk(d3, c3Data, crypto).hasValue());

    const std::int64_t t0 = 1'700'000'000'000LL;
    const std::int64_t dayMs = static_cast<std::int64_t>(SyncConstants::kMsPerDay);

    // 1. Device A commits report.txt
    VectorClock vcA;
    ASSERT_TRUE(vcA.increment(1ULL).hasValue());
    FileRevision revA{};
    revA.normalizedPath = "belgeler/rapor_şğü.txt";
    revA.totalBytes = c1Data.size();
    revA.modifiedEpochMs = t0;
    revA.lastWriter = 1ULL;
    revA.clock = vcA;
    revA.chunks.push_back({0ULL, static_cast<std::uint32_t>(c1Data.size()), d1});
    auto resA = catalog.commitEntry(revA);
    ASSERT_TRUE(resA.hasValue());
    EXPECT_EQ(resA.value().outcome, CommitOutcome::Applied);

    // 2. Stale replay is rejected cleanly
    auto resStale = catalog.commitEntry(revA);
    ASSERT_TRUE(resStale.hasValue());
    EXPECT_EQ(resStale.value().outcome, CommitOutcome::RejectedStale);

    // 3. Concurrent edit from Device B -> ConflictPreserved (ZERO silent loss!)
    VectorClock vcB;
    ASSERT_TRUE(vcB.increment(2ULL).hasValue());
    FileRevision revB = revA;
    revB.modifiedEpochMs = t0 + 5000LL;
    revB.lastWriter = 2ULL;
    revB.clock = vcB;
    revB.chunks = {{0ULL, static_cast<std::uint32_t>(c2Data.size()), d2}};
    auto resB = catalog.commitEntry(revB);
    ASSERT_TRUE(resB.hasValue());
    EXPECT_EQ(resB.value().outcome, CommitOutcome::ConflictPreserved);
    ASSERT_TRUE(resB.value().conflictCopy.has_value());
    EXPECT_TRUE(catalog.getCurrent(resB.value().conflictCopy->normalizedPath).has_value());

    // 4. Compact to snapshot, then append a torn trailing WAL byte sequence and reload
    ASSERT_TRUE(catalog.compact().hasValue());
    {
        std::ofstream wal(catalog.walPath(), std::ios::binary | std::ios::app);
        const char garbage[] = "EBWL\xFF\x00\x00\x00partial";
        wal.write(garbage, sizeof(garbage));
    }
    SyncCatalog reloaded(tmp.path(), 5U);
    ASSERT_TRUE(reloaded.load().hasValue());
    EXPECT_TRUE(reloaded.getCurrent("belgeler/rapor_şğü.txt").has_value());
    EXPECT_TRUE(reloaded.getCurrent(resB.value().conflictCopy->normalizedPath).has_value());

    // 5. Mark a tombstone deleted 60 days ago (orphan chunk d3 is older than 24h)
    VectorClock vcDel = reloaded.getCurrent("belgeler/rapor_şğü.txt")->clock;
    ASSERT_TRUE(vcDel.increment(1ULL).hasValue());
    ASSERT_TRUE(reloaded.markTombstone("belgeler/rapor_şğü.txt", 1ULL, vcDel, t0).hasValue());

    // Add a separate unreferenced blob and test 24h grace period
    const std::int64_t nowPlus60Days = t0 + (60LL * dayMs);

    // 5a. DEFAULT autoPurgeTrash=false -> EVEN 60-day-old tombstone chunks stay PROTECTED!
    GarbageCollectPolicy safePol{};
    safePol.autoPurgeTrash = false;
    safePol.trashRetentionDays = 30U;
    safePol.orphanGraceHours = 24U;
    auto gcSafe = CasGarbageCollector::run(cas, reloaded, safePol, nowPlus60Days);
    ASSERT_TRUE(gcSafe.hasValue());
    EXPECT_TRUE(cas.hasChunk(d2));
    EXPECT_TRUE(cas.hasChunk(d1));

    // 5b. Unreferenced blob d3 skipped during 24h grace window
    const auto d3BlobNow = cas.listAllBlobs();
    std::int64_t d3Mtime = nowPlus60Days;
    for (const auto& b : d3BlobNow) {
        if (b.digest == d3) {
            d3Mtime = b.mtimeEpochMs;
        }
    }
    GarbageCollectPolicy gracePol{};
    gracePol.autoPurgeTrash = false;
    gracePol.orphanGraceHours = 24U;
    auto gcGrace = CasGarbageCollector::run(cas, reloaded, gracePol, d3Mtime + 3600LL * 1000LL);
    ASSERT_TRUE(gcGrace.hasValue());
    EXPECT_TRUE(cas.hasChunk(d3));
    EXPECT_GE(gcGrace.value().blobsSkippedGrace, 1U);

    // 5c. dryRun=true reports deletions WITHOUT removing anything!
    GarbageCollectPolicy dryPol{};
    dryPol.autoPurgeTrash = true;
    dryPol.trashRetentionDays = 30U;
    dryPol.orphanGraceHours = 24U;
    dryPol.dryRun = true;
    const std::int64_t farFuture =
        std::max<std::int64_t>(nowPlus60Days, d3Mtime + (std::int64_t{30} * dayMs));
    auto gcDry = CasGarbageCollector::run(cas, reloaded, dryPol, farFuture);
    ASSERT_TRUE(gcDry.hasValue());
    EXPECT_GE(gcDry.value().blobsDeleted, 1U);
    EXPECT_TRUE(cas.hasChunk(d3)); // Still present because dryRun!

    // 5d. autoPurgeTrash=true (dryRun=false) -> purges orphan d3 and expired tombstone (revB's d2)
    dryPol.dryRun = false;
    auto gcReal = CasGarbageCollector::run(cas, reloaded, dryPol, farFuture);
    ASSERT_TRUE(gcReal.hasValue());
    EXPECT_FALSE(cas.hasChunk(d3));
    EXPECT_GE(gcReal.value().expiredTombstonesPurged, 1U);
    // Conflict copy holds revA's chunk d1 and is STILL LIVE -> MUST remain intact!
    EXPECT_TRUE(cas.hasChunk(d1));
    EXPECT_FALSE(cas.hasChunk(d2));
}
