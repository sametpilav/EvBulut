#include "evbulut/protocol/manifest_codec.hpp"

#include <gtest/gtest.h>

using namespace evbulut;

TEST(ManifestCodec, TransferManifestRoundTripAndTruncation) {
    TransferManifest m{};
    m.transferId = "tx-abc-123";
    m.relativePath = "Belgeler/rapor.pdf";
    m.totalBytes = 300;
    m.merkleRoot.fill(0xABU);
    ChunkDescriptor c1{0, 0, 100, {}};
    c1.hash.fill(0x11U);
    ChunkDescriptor c2{1, 100, 200, {}};
    c2.hash.fill(0x22U);
    m.chunks = {c1, c2};

    auto bytes = serializeTransferManifest(m);
    ASSERT_TRUE(bytes);

    auto decoded = deserializeTransferManifest(bytes.value());
    ASSERT_TRUE(decoded);
    EXPECT_EQ(decoded.value().transferId, m.transferId);
    EXPECT_EQ(decoded.value().relativePath, m.relativePath);
    EXPECT_EQ(decoded.value().totalBytes, 300U);
    EXPECT_EQ(decoded.value().merkleRoot, m.merkleRoot);
    ASSERT_EQ(decoded.value().chunks.size(), 2U);
    EXPECT_EQ(decoded.value().chunks[1].hash, c2.hash);

    EXPECT_EQ(deserializeTransferManifest(std::span<const std::uint8_t>(bytes.value()).first(5)).error().code,
              ErrorCode::TruncatedInput);
}

TEST(ManifestCodec, BundleManifestRoundTripAndSumMismatch) {
    BundleManifest b{};
    b.bundleId = "bundle-42";
    b.rootName = "Proje";
    b.directories = {"Proje/bos_klasor", "Proje/alt"};
    b.files = {{"Proje/a.txt", 10}, {"Proje/alt/b.bin", 25}};
    b.totalBytes = 35;

    auto bytes = serializeBundleManifest(b);
    ASSERT_TRUE(bytes);

    auto decoded = deserializeBundleManifest(bytes.value());
    ASSERT_TRUE(decoded);
    EXPECT_EQ(decoded.value().bundleId, b.bundleId);
    EXPECT_EQ(decoded.value().directories, b.directories);
    ASSERT_EQ(decoded.value().files.size(), 2U);
    EXPECT_EQ(decoded.value().totalBytes, 35U);

    b.totalBytes = 999; // Mismatch
    auto badBytes = serializeBundleManifest(b);
    ASSERT_TRUE(badBytes);
    EXPECT_EQ(deserializeBundleManifest(badBytes.value()).error().code, ErrorCode::ManifestMismatch);
}

TEST(ManifestCodec, DeltaBitmapRoundTripAndValidation) {
    DeltaBitmapMessage d{};
    d.transferId = "tx-delta";
    d.totalChunks = 10;
    d.deduplicatedBytes = 4096;
    d.missingBits = {0b00001010U, 0b00000001U};

    auto bytes = serializeDeltaBitmap(d);
    ASSERT_TRUE(bytes);

    auto decoded = deserializeDeltaBitmap(bytes.value());
    ASSERT_TRUE(decoded);
    EXPECT_EQ(decoded.value().totalChunks, 10U);
    EXPECT_EQ(decoded.value().deduplicatedBytes, 4096U);
    EXPECT_EQ(decoded.value().missingBits, d.missingBits);

    d.missingBits.pop_back(); // Wrong length
    EXPECT_EQ(serializeDeltaBitmap(d).error().code, ErrorCode::ManifestMismatch);
}
