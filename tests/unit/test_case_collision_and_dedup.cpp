#include "evbulut/core/case_collision_resolver.hpp"
#include "evbulut/core/crc32c.hpp"
#include "evbulut/protocol/local_chunk_index.hpp"
#include "evbulut/protocol/transfer_journal.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <string>

using namespace evbulut;

TEST(Crc32c, MatchesStandardCheckValue) {
    // RFC 3720 standard Castagnoli test vector: CRC32C("123456789") == 0xE3069283
    constexpr std::string_view kVec = "123456789";
    const std::span<const std::uint8_t> span(
        reinterpret_cast<const std::uint8_t*>(kVec.data()), kVec.size());
    EXPECT_EQ(Crc32c::compute(span), 0xE3069283U);
}

TEST(CaseCollisionResolver, AutoSuffixRenamesCrossOsAndNfdCollisions) {
    CaseCollisionResolver resolver(CaseCollisionPolicy::AutoSuffix);

    auto r1 = resolver.resolve("docs/Report.pdf");
    ASSERT_TRUE(r1);
    EXPECT_EQ(r1.value(), "docs/Report.pdf");

    auto r2 = resolver.resolve("docs/report.pdf");
    ASSERT_TRUE(r2);
    EXPECT_EQ(r2.value(), "docs/report (1).pdf");

    auto r3 = resolver.resolve("docs/REPORT.PDF");
    ASSERT_TRUE(r3);
    EXPECT_EQ(r3.value(), "docs/REPORT (2).PDF");

    // macOS NFD vs NFC collision
    auto nfc = resolver.resolve("docs/\xC3\x96zel.txt"); // Özel.txt
    auto nfd = resolver.resolve("docs/O\xCC\x88zel.txt");
    ASSERT_TRUE(nfc && nfd);
    EXPECT_EQ(nfc.value(), "docs/\xC3\x96zel.txt");
    EXPECT_NE(nfd.value(), nfc.value());
}

TEST(CaseCollisionResolver, RejectPolicyReturnsCaseCollisionError) {
    CaseCollisionResolver resolver(CaseCollisionPolicy::Reject);
    ASSERT_TRUE(resolver.resolve("A/File.txt"));
    auto clash = resolver.resolve("a/file.txt");
    ASSERT_FALSE(clash);
    EXPECT_EQ(clash.error().code, ErrorCode::CaseCollisionDetected);
}

TEST(LocalChunkIndex, RespectsMaxCapacityAndLookup) {
    LocalChunkIndex index(2);
    HashDigest h1{}, h2{}, h3{};
    h1.fill(1);
    h2.fill(2);
    h3.fill(3);

    EXPECT_TRUE(index.insert(h1, {"a.bin", 0, 100}));
    EXPECT_TRUE(index.insert(h2, {"b.bin", 100, 200}));
    EXPECT_TRUE(index.isFull());
    EXPECT_FALSE(index.insert(h3, {"c.bin", 0, 50}));

    auto found = index.find(h2);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->offset, 100U);
    EXPECT_EQ(found->length, 200U);
    EXPECT_FALSE(index.find(h3).has_value());
}

TEST(TransferJournalV2, DetectsSingleBitCorruptionViaCrc32c) {
    HashDigest root{};
    root.fill(0x5AU);
    TransferJournal j(12, root);
    j.markVerified(0);
    j.markVerified(5);
    j.markVerified(11);

    auto raw = j.serialize();
    auto ok = TransferJournal::deserialize(raw);
    ASSERT_TRUE(ok);
    EXPECT_EQ(ok.value().verifiedCount(), 3U);

    // Flip 1 bit inside bitmap — CRC32C MUST detect corruption!
    raw[raw.size() - 5] ^= 0x04U;
    auto bad = TransferJournal::deserialize(raw);
    ASSERT_FALSE(bad);
    EXPECT_EQ(bad.error().code, ErrorCode::CorruptJournal);

    // Verify missingBitmap <-> decodeMissingIndices round-trip
    auto missingBits = ok.value().missingBitmap();
    auto missingIdx = TransferJournal::decodeMissingIndices(12, missingBits);
    ASSERT_TRUE(missingIdx);
    EXPECT_EQ(missingIdx.value().size(), 9U);
}
