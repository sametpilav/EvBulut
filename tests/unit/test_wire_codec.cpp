#include "evbulut/protocol/wire_codec.hpp"

#include <gtest/gtest.h>

#include <vector>

using namespace evbulut;

TEST(WireCodec, RoundTripHeaderAndPayload) {
    FrameHeader hdr{};
    hdr.type = FrameType::ChunkData;
    hdr.flags = FrameFlags::kEncrypted | FrameFlags::kHasMerkleProof;
    hdr.streamId = StreamId{42};
    hdr.sequence = SequenceNumber{0x0102030405060708ULL};

    const std::vector<std::uint8_t> payload = {10, 20, 30, 40, 50};
    auto encoded = encodeFrame(hdr, payload);
    ASSERT_TRUE(encoded);
    EXPECT_EQ(encoded.value().size(), ProtocolConstants::kFrameHeaderBytes + payload.size());

    auto decoded = decodeFrame(encoded.value());
    ASSERT_TRUE(decoded);
    EXPECT_EQ(decoded.value().header.versionMajor, ProtocolConstants::kVersionMajor);
    EXPECT_EQ(decoded.value().header.type, FrameType::ChunkData);
    EXPECT_EQ(decoded.value().header.flags, hdr.flags);
    EXPECT_EQ(decoded.value().header.streamId.value, 42U);
    EXPECT_EQ(decoded.value().header.sequence.value, 0x0102030405060708ULL);
    EXPECT_EQ(decoded.value().payload.size(), payload.size());
    EXPECT_TRUE(std::equal(payload.begin(), payload.end(), decoded.value().payload.begin()));
}

TEST(WireCodec, RejectsInvalidMagicVersionAndTruncation) {
    FrameHeader hdr{};
    hdr.type = FrameType::OfferManifest;
    const std::vector<std::uint8_t> payload = {1, 2, 3, 4};
    auto encoded = encodeFrame(hdr, payload);
    ASSERT_TRUE(encoded);

    auto badMagic = encoded.value();
    badMagic[0] ^= 0xFFU;
    EXPECT_EQ(decodeFrame(badMagic).error().code, ErrorCode::InvalidMagic);

    auto badVer = encoded.value();
    badVer[4] = 99U;
    EXPECT_EQ(decodeFrame(badVer).error().code, ErrorCode::UnsupportedVersion);

    auto badType = encoded.value();
    badType[8] = 0xFEU;
    EXPECT_EQ(decodeFrame(badType).error().code, ErrorCode::UnexpectedFrameType);

    auto truncated = std::span<const std::uint8_t>(encoded.value()).first(encoded.value().size() - 1);
    EXPECT_EQ(decodeFrame(truncated).error().code, ErrorCode::TruncatedInput);

    auto tooShort = std::span<const std::uint8_t>(encoded.value()).first(5);
    EXPECT_EQ(decodeFrameHeader(tooShort).error().code, ErrorCode::TruncatedInput);
}

TEST(WireCodec, EnforcesPayloadSizeLimit) {
    FrameHeader hdr{};
    hdr.type = FrameType::ChunkData;
    const std::vector<std::uint8_t> payload(64, 0xAAU);
    EXPECT_EQ(encodeFrame(hdr, payload, 32).error().code, ErrorCode::FrameTooLarge);

    auto ok = encodeFrame(hdr, payload, 64);
    ASSERT_TRUE(ok);
    EXPECT_EQ(decodeFrame(ok.value(), 32).error().code, ErrorCode::FrameTooLarge);
}
