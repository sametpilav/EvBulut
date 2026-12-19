#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/core/units.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace evbulut {

enum class FrameType : std::uint8_t {
    HandshakeInit = 0x01,
    HandshakeResp = 0x02,
    HandshakeFinish = 0x03,
    StreamAttach = 0x04,
    OfferManifest = 0x10,
    DeltaBitmap = 0x11,
    BundleOffer = 0x12,
    ChunkData = 0x20,
    ChunkAck = 0x21,
    ControlPause = 0x30,
    ControlResume = 0x31,
    ControlCancel = 0x32,
    ControlComplete = 0x33,
    ControlRekey = 0x34,
    BundleComplete = 0x35,
    ControlError = 0x3F,
    // EvBulut Hub / Sync extension frames (0x40..0x48, backwards compatible with EBP/1)
    SyncHello = 0x40,
    SyncDeltaRequest = 0x41,
    SyncDeltaResponse = 0x42,
    SyncHasChunks = 0x43,
    SyncMissingChunks = 0x44,
    SyncPutChunk = 0x45,
    SyncGetChunk = 0x46,
    SyncCommitEntry = 0x47,
    SyncTombstone = 0x48
};

struct FrameFlags {
    static constexpr std::uint8_t kNone = 0x00U;
    static constexpr std::uint8_t kEncrypted = 0x01U;
    static constexpr std::uint8_t kCompressed = 0x02U;
    static constexpr std::uint8_t kHasMerkleProof = 0x04U;
    static constexpr std::uint8_t kEndOfStream = 0x08U;
};

struct FrameHeader {
    std::uint16_t versionMajor{ProtocolConstants::kVersionMajor};
    std::uint16_t versionMinor{ProtocolConstants::kVersionMinor};
    FrameType type{FrameType::ControlError};
    std::uint8_t flags{FrameFlags::kNone};
    StreamId streamId{0};
    SequenceNumber sequence{0};
    std::uint32_t payloadLength{0};
};

// Strict, alignment-independent little-endian binary helpers
namespace wire_le {

inline void writeU16(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
}

inline void writeU32(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24) & 0xFFU);
}

inline void writeU64(std::uint8_t* dst, std::uint64_t v) noexcept {
    for (std::size_t i = 0; i < ProtocolConstants::kBytesPerWord64; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * ProtocolConstants::kBitsPerByte)) & 0xFFU);
    }
}

[[nodiscard]] inline std::uint16_t readU16(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<unsigned>(src[0]) | (static_cast<unsigned>(src[1]) << 8U));
}

[[nodiscard]] inline std::uint32_t readU32(const std::uint8_t* src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8) |
           (static_cast<std::uint32_t>(src[2]) << 16) |
           (static_cast<std::uint32_t>(src[3]) << 24);
}

[[nodiscard]] inline std::uint64_t readU64(const std::uint8_t* src) noexcept {
    std::uint64_t out = 0;
    for (std::size_t i = 0; i < ProtocolConstants::kBytesPerWord64; ++i) {
        out |= static_cast<std::uint64_t>(src[i]) << (i * ProtocolConstants::kBitsPerByte);
    }
    return out;
}

} // namespace wire_le

[[nodiscard]] Result<std::vector<std::uint8_t>> encodeFrame(
    const FrameHeader& header,
    std::span<const std::uint8_t> payload,
    std::size_t maxPayloadBytes = SecurityLimits::kMaxFramePayloadBytes);

[[nodiscard]] Result<void> encodeHeaderOnly(
    const FrameHeader& header,
    std::span<std::uint8_t> outHeader);

[[nodiscard]] Result<FrameHeader> decodeFrameHeader(
    std::span<const std::uint8_t> bytes,
    std::size_t maxPayloadBytes = SecurityLimits::kMaxFramePayloadBytes);

struct DecodedFrame {
    FrameHeader header{};
    std::span<const std::uint8_t> payload{};
};

[[nodiscard]] Result<DecodedFrame> decodeFrame(
    std::span<const std::uint8_t> bytes,
    std::size_t maxPayloadBytes = SecurityLimits::kMaxFramePayloadBytes);

} // namespace evbulut
