#include "evbulut/protocol/wire_codec.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace evbulut {
namespace {

[[nodiscard]] bool isValidFrameType(std::uint8_t raw) noexcept {
    switch (static_cast<FrameType>(raw)) {
        case FrameType::HandshakeInit:
        case FrameType::HandshakeResp:
        case FrameType::HandshakeFinish:
        case FrameType::StreamAttach:
        case FrameType::OfferManifest:
        case FrameType::DeltaBitmap:
        case FrameType::BundleOffer:
        case FrameType::ChunkData:
        case FrameType::ChunkAck:
        case FrameType::ControlPause:
        case FrameType::ControlResume:
        case FrameType::ControlCancel:
        case FrameType::ControlComplete:
        case FrameType::ControlRekey:
        case FrameType::BundleComplete:
        case FrameType::ControlError:
        case FrameType::SyncHello:
        case FrameType::SyncDeltaRequest:
        case FrameType::SyncDeltaResponse:
        case FrameType::SyncHasChunks:
        case FrameType::SyncMissingChunks:
        case FrameType::SyncPutChunk:
        case FrameType::SyncGetChunk:
        case FrameType::SyncCommitEntry:
        case FrameType::SyncTombstone:
            return true;
        default:
            return false;
    }
}

} // namespace

Result<void> encodeHeaderOnly(const FrameHeader& header, std::span<std::uint8_t> outHeader) {
    if (outHeader.size() < ProtocolConstants::kFrameHeaderBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Header output buffer too small");
    }
    if (!isValidFrameType(static_cast<std::uint8_t>(header.type))) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::UnexpectedFrameType,
                           "Unknown frame type");
    }

    std::size_t off = 0;
    std::copy(ProtocolConstants::kMagic.begin(), ProtocolConstants::kMagic.end(), outHeader.data());
    off += ProtocolConstants::kMagicBytes;

    wire_le::writeU16(outHeader.data() + off, header.versionMajor);
    off += ProtocolConstants::kVersionFieldBytes;

    wire_le::writeU16(outHeader.data() + off, header.versionMinor);
    off += ProtocolConstants::kVersionFieldBytes;

    outHeader[off++] = static_cast<std::uint8_t>(header.type);
    outHeader[off++] = header.flags;

    wire_le::writeU32(outHeader.data() + off, header.streamId.value);
    off += ProtocolConstants::kStreamIdFieldBytes;

    wire_le::writeU64(outHeader.data() + off, header.sequence.value);
    off += ProtocolConstants::kSequenceFieldBytes;

    wire_le::writeU32(outHeader.data() + off, header.payloadLength);
    return Result<void>::ok();
}

Result<std::vector<std::uint8_t>> encodeFrame(const FrameHeader& header,
                                              std::span<const std::uint8_t> payload,
                                              std::size_t maxPayloadBytes) {
    if (payload.size() > maxPayloadBytes) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::FrameTooLarge,
                           "Frame payload exceeds configured maximum");
    }
    if (payload.size() > std::numeric_limits<std::uint32_t>::max()) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::OverflowDetected,
                           "Frame payload exceeds 32-bit wire length field");
    }

    FrameHeader finalized = header;
    finalized.payloadLength = static_cast<std::uint32_t>(payload.size());

    std::vector<std::uint8_t> out(ProtocolConstants::kFrameHeaderBytes + payload.size());
    auto res = encodeHeaderOnly(finalized, out);
    if (!res) {
        return res.error();
    }
    if (!payload.empty()) {
        std::memcpy(out.data() + ProtocolConstants::kFrameHeaderBytes,
                    payload.data(),
                    payload.size());
    }
    return out;
}

Result<FrameHeader> decodeFrameHeader(std::span<const std::uint8_t> bytes,
                                      std::size_t maxPayloadBytes) {
    if (bytes.size() < ProtocolConstants::kFrameHeaderBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Buffer smaller than wire frame header");
    }

    if (!std::equal(ProtocolConstants::kMagic.begin(),
                    ProtocolConstants::kMagic.end(),
                    bytes.begin())) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidMagic,
                           "Invalid EvBulut wire magic");
    }

    std::size_t off = ProtocolConstants::kMagicBytes;
    FrameHeader header{};
    header.versionMajor = wire_le::readU16(bytes.data() + off);
    off += ProtocolConstants::kVersionFieldBytes;

    header.versionMinor = wire_le::readU16(bytes.data() + off);
    off += ProtocolConstants::kVersionFieldBytes;

    if (header.versionMajor != ProtocolConstants::kVersionMajor) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::UnsupportedVersion,
                           "Unsupported EvBulut major protocol version");
    }

    const std::uint8_t rawType = bytes[off++];
    if (!isValidFrameType(rawType)) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::UnexpectedFrameType,
                           "Unknown EvBulut frame type");
    }
    header.type = static_cast<FrameType>(rawType);
    header.flags = bytes[off++];

    header.streamId = StreamId{wire_le::readU32(bytes.data() + off)};
    off += ProtocolConstants::kStreamIdFieldBytes;

    header.sequence = SequenceNumber{wire_le::readU64(bytes.data() + off)};
    off += ProtocolConstants::kSequenceFieldBytes;

    header.payloadLength = wire_le::readU32(bytes.data() + off);

    if (static_cast<std::size_t>(header.payloadLength) > maxPayloadBytes) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::FrameTooLarge,
                           "Decoded frame payload length exceeds configured limit");
    }

    return header;
}

Result<DecodedFrame> decodeFrame(std::span<const std::uint8_t> bytes,
                                 std::size_t maxPayloadBytes) {
    auto headerRes = decodeFrameHeader(bytes, maxPayloadBytes);
    if (!headerRes) {
        return headerRes.error();
    }
    const FrameHeader header = headerRes.value();
    const std::size_t payloadLen = static_cast<std::size_t>(header.payloadLength);

    if (payloadLen > std::numeric_limits<std::size_t>::max() - ProtocolConstants::kFrameHeaderBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::OverflowDetected,
                           "Frame total length integer overflow");
    }
    const std::size_t totalRequired = ProtocolConstants::kFrameHeaderBytes + payloadLen;
    if (bytes.size() < totalRequired) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Buffer smaller than declared frame length");
    }

    return DecodedFrame{
        header,
        bytes.subspan(ProtocolConstants::kFrameHeaderBytes, payloadLen)
    };
}

} // namespace evbulut
