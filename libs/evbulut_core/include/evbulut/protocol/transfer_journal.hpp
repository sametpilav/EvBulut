#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace evbulut {

// Compact persistent bitmap journal tracking verified chunks for safe resume and dedup.
// v2 format appends a Castagnoli CRC32C checksum to detect torn/corrupted writes reliably.
class TransferJournal {
public:
    TransferJournal(std::uint64_t totalChunks, HashDigest merkleRoot);

    void markVerified(std::uint64_t chunkIndex) noexcept;
    void clearVerified(std::uint64_t chunkIndex) noexcept;
    [[nodiscard]] bool isVerified(std::uint64_t chunkIndex) const noexcept;
    [[nodiscard]] std::uint64_t totalChunks() const noexcept { return totalChunks_; }
    [[nodiscard]] std::uint64_t verifiedCount() const noexcept;
    [[nodiscard]] bool isComplete() const noexcept;
    [[nodiscard]] const HashDigest& merkleRoot() const noexcept { return merkleRoot_; }
    [[nodiscard]] std::vector<std::uint64_t> missingChunkIndices() const;

    // 1 bit per chunk: bit = 1 means chunk is MISSING (needs transmission over wire).
    [[nodiscard]] std::vector<std::uint8_t> missingBitmap() const;
    [[nodiscard]] static Result<std::vector<std::uint64_t>> decodeMissingIndices(
        std::uint64_t totalChunks,
        std::span<const std::uint8_t> missingBits);

    [[nodiscard]] std::vector<std::uint8_t> serialize() const;
    [[nodiscard]] static Result<TransferJournal> deserialize(std::span<const std::uint8_t> bytes);

private:
    std::uint64_t totalChunks_{0};
    HashDigest merkleRoot_{};
    std::vector<std::uint8_t> bitmap_{};
};

} // namespace evbulut
