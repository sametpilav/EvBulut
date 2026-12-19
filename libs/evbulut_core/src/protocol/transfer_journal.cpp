#include "evbulut/protocol/transfer_journal.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>

namespace evbulut {
namespace {

constexpr std::array<std::uint8_t, 4> kJournalMagic = {'E', 'B', 'J', '1'};
constexpr std::uint16_t kJournalVersion = 1;
constexpr std::size_t kJournalHeaderBytes =
    kJournalMagic.size() +
    ProtocolConstants::kVersionFieldBytes +
    ProtocolConstants::kBytesPerWord64 +
    CryptoConstants::kHashBytes +
    ProtocolConstants::kBytesPerWord32;

} // namespace

TransferJournal::TransferJournal(std::uint64_t totalChunks, HashDigest merkleRoot)
    : totalChunks_(totalChunks),
      merkleRoot_(merkleRoot),
      bitmap_(static_cast<std::size_t>((totalChunks + ProtocolConstants::kBitsPerByte - 1ULL) /
                                       ProtocolConstants::kBitsPerByte),
              0U) {}

void TransferJournal::markVerified(std::uint64_t chunkIndex) noexcept {
    if (chunkIndex >= totalChunks_) {
        return;
    }
    const auto byteIdx = static_cast<std::size_t>(chunkIndex / ProtocolConstants::kBitsPerByte);
    const auto bitIdx = static_cast<unsigned>(chunkIndex % ProtocolConstants::kBitsPerByte);
    bitmap_[byteIdx] |= static_cast<std::uint8_t>(1U << bitIdx);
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

std::vector<std::uint8_t> TransferJournal::serialize() const {
    std::vector<std::uint8_t> out(kJournalHeaderBytes + bitmap_.size(), 0U);
    std::size_t off = 0;
    std::copy(kJournalMagic.begin(), kJournalMagic.end(), out.data());
    off += kJournalMagic.size();

    wire_le::writeU16(out.data() + off, kJournalVersion);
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
    return out;
}

Result<TransferJournal> TransferJournal::deserialize(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kJournalHeaderBytes) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Journal buffer smaller than header");
    }
    if (!std::equal(kJournalMagic.begin(), kJournalMagic.end(), bytes.begin())) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Invalid journal magic");
    }

    std::size_t off = kJournalMagic.size();
    const std::uint16_t version = wire_le::readU16(bytes.data() + off);
    off += ProtocolConstants::kVersionFieldBytes;
    if (version != kJournalVersion) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Unsupported journal format version");
    }

    const std::uint64_t totalChunks = wire_le::readU64(bytes.data() + off);
    off += ProtocolConstants::kBytesPerWord64;

    HashDigest root{};
    std::memcpy(root.data(), bytes.data() + off, root.size());
    off += root.size();

    const std::uint32_t bitmapBytes = wire_le::readU32(bytes.data() + off);
    off += ProtocolConstants::kBytesPerWord32;

    const std::uint64_t expectedBitmapBytes =
        (totalChunks + ProtocolConstants::kBitsPerByte - 1ULL) / ProtocolConstants::kBitsPerByte;
    if (static_cast<std::uint64_t>(bitmapBytes) != expectedBitmapBytes ||
        bytes.size() < kJournalHeaderBytes + bitmapBytes) {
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
