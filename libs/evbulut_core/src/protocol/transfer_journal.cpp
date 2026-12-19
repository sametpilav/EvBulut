#include "evbulut/protocol/transfer_journal.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/crc32c.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>

namespace evbulut {
namespace {

constexpr std::size_t kJournalHeaderBytes =
    JournalConstants::kMagic.size() +
    ProtocolConstants::kVersionFieldBytes +
    ProtocolConstants::kBytesPerWord64 +
    CryptoConstants::kHashBytes +
    ProtocolConstants::kBytesPerWord32;

constexpr std::size_t bitmapByteCount(std::uint64_t totalChunks) noexcept {
    return static_cast<std::size_t>(
        (totalChunks + ProtocolConstants::kBitsPerByte - 1ULL) / ProtocolConstants::kBitsPerByte);
}

} // namespace

TransferJournal::TransferJournal(std::uint64_t totalChunks, HashDigest merkleRoot)
    : totalChunks_(totalChunks),
      merkleRoot_(merkleRoot),
      bitmap_(bitmapByteCount(totalChunks), 0U) {}

void TransferJournal::markVerified(std::uint64_t chunkIndex) noexcept {
    if (chunkIndex >= totalChunks_) {
        return;
    }
    const auto byteIdx = static_cast<std::size_t>(chunkIndex / ProtocolConstants::kBitsPerByte);
    const auto bitIdx = static_cast<unsigned>(chunkIndex % ProtocolConstants::kBitsPerByte);
    bitmap_[byteIdx] |= static_cast<std::uint8_t>(1U << bitIdx);
}

void TransferJournal::clearVerified(std::uint64_t chunkIndex) noexcept {
    if (chunkIndex >= totalChunks_) {
        return;
    }
    const auto byteIdx = static_cast<std::size_t>(chunkIndex / ProtocolConstants::kBitsPerByte);
    const auto bitIdx = static_cast<unsigned>(chunkIndex % ProtocolConstants::kBitsPerByte);
    bitmap_[byteIdx] &= static_cast<std::uint8_t>(~(1U << bitIdx));
}

bool TransferJournal::isVerified(std::uint64_t chunkIndex) const noexcept {
    if (chunkIndex >= totalChunks_) {
        return false;
    }
    const auto byteIdx = static_cast<std::size_t>(chunkIndex / ProtocolConstants::kBitsPerByte);
    const auto bitIdx = static_cast<unsigned>(chunkIndex % ProtocolConstants::kBitsPerByte);
    return (bitmap_[byteIdx] & static_cast<std::uint8_t>(1U << bitIdx)) != 0U;
}

std::uint64_t TransferJournal::verifiedCount() const noexcept {
    std::uint64_t count = 0;
    for (const std::uint8_t b : bitmap_) {
        count += static_cast<std::uint64_t>(std::popcount(b));
    }
    return std::min(count, totalChunks_);
}

bool TransferJournal::isComplete() const noexcept {
    return verifiedCount() == totalChunks_;
}

std::vector<std::uint64_t> TransferJournal::missingChunkIndices() const {
    std::vector<std::uint64_t> missing;
    missing.reserve(static_cast<std::size_t>(totalChunks_ - verifiedCount()));
    for (std::uint64_t i = 0; i < totalChunks_; ++i) {
        if (!isVerified(i)) {
            missing.push_back(i);
        }
    }
    return missing;
}

std::vector<std::uint8_t> TransferJournal::missingBitmap() const {
    std::vector<std::uint8_t> missing(bitmap_.size(), 0U);
    for (std::uint64_t i = 0; i < totalChunks_; ++i) {
        if (!isVerified(i)) {
            const auto byteIdx = static_cast<std::size_t>(i / ProtocolConstants::kBitsPerByte);
            const auto bitIdx = static_cast<unsigned>(i % ProtocolConstants::kBitsPerByte);
            missing[byteIdx] |= static_cast<std::uint8_t>(1U << bitIdx);
        }
    }
    return missing;
}

Result<std::vector<std::uint64_t>> TransferJournal::decodeMissingIndices(
    std::uint64_t totalChunks,
    std::span<const std::uint8_t> missingBits) {
    if (missingBits.size() != bitmapByteCount(totalChunks)) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "Delta bitmap length does not match total chunk count");
    }
    std::vector<std::uint64_t> indices;
    for (std::uint64_t i = 0; i < totalChunks; ++i) {
        const auto byteIdx = static_cast<std::size_t>(i / ProtocolConstants::kBitsPerByte);
        const auto bitIdx = static_cast<unsigned>(i % ProtocolConstants::kBitsPerByte);
        if ((missingBits[byteIdx] & static_cast<std::uint8_t>(1U << bitIdx)) != 0U) {
            indices.push_back(i);
        }
    }
    return indices;
}

std::vector<std::uint8_t> TransferJournal::serialize() const {
    const std::size_t bodySize = kJournalHeaderBytes + bitmap_.size();
    std::vector<std::uint8_t> out(bodySize + JournalConstants::kChecksumBytes, 0U);

    std::size_t off = 0;
    std::copy(JournalConstants::kMagic.begin(), JournalConstants::kMagic.end(), out.data());
    off += JournalConstants::kMagic.size();

    wire_le::writeU16(out.data() + off, JournalConstants::kVersion);
    off += ProtocolConstants::kVersionFieldBytes;

    wire_le::writeU64(out.data() + off, totalChunks_);
    off += ProtocolConstants::kBytesPerWord64;

    std::memcpy(out.data() + off, merkleRoot_.data(), merkleRoot_.size());
    off += merkleRoot_.size();

    wire_le::writeU32(out.data() + off, static_cast<std::uint32_t>(bitmap_.size()));
    off += ProtocolConstants::kBytesPerWord32;

    if (!bitmap_.empty()) {
        std::memcpy(out.data() + off, bitmap_.data(), bitmap_.size());
    }

    const std::uint32_t crc = Crc32c::compute(std::span<const std::uint8_t>(out.data(), bodySize));
    wire_le::writeU32(out.data() + bodySize, crc);
    return out;
}

Result<TransferJournal> TransferJournal::deserialize(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kJournalHeaderBytes + JournalConstants::kChecksumBytes) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Journal buffer smaller than header and checksum");
    }
    if (!std::equal(JournalConstants::kMagic.begin(), JournalConstants::kMagic.end(), bytes.begin())) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Invalid journal magic");
    }

    const std::size_t bodySize = bytes.size() - JournalConstants::kChecksumBytes;
    const std::uint32_t storedCrc = wire_le::readU32(bytes.data() + bodySize);
    const std::uint32_t actualCrc = Crc32c::compute(bytes.first(bodySize));
    if (storedCrc != actualCrc) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Journal CRC32C checksum mismatch");
    }

    std::size_t off = JournalConstants::kMagic.size();
    const std::uint16_t version = wire_le::readU16(bytes.data() + off);
    off += ProtocolConstants::kVersionFieldBytes;
    if (version != JournalConstants::kVersion) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Unsupported journal format version");
    }

    const std::uint64_t totalChunks = wire_le::readU64(bytes.data() + off);
    off += ProtocolConstants::kBytesPerWord64;

    if (totalChunks > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "Journal chunk count exceeds policy cap");
    }

    HashDigest root{};
    std::memcpy(root.data(), bytes.data() + off, root.size());
    off += root.size();

    const std::uint32_t bitmapBytes = wire_le::readU32(bytes.data() + off);
    off += ProtocolConstants::kBytesPerWord32;

    const std::size_t expectedBitmapBytes = bitmapByteCount(totalChunks);
    if (static_cast<std::size_t>(bitmapBytes) != expectedBitmapBytes ||
        bodySize != kJournalHeaderBytes + expectedBitmapBytes) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Journal bitmap length mismatch");
    }

    TransferJournal journal(totalChunks, root);
    if (bitmapBytes > 0U) {
        std::memcpy(journal.bitmap_.data(), bytes.data() + off, bitmapBytes);
    }
    return journal;
}

} // namespace evbulut
