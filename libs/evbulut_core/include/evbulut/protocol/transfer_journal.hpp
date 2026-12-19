#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace evbulut {

// Compact persistent bitmap journal tracking verified chunks for safe resume and dedup.
class TransferJournal {
public:
    TransferJournal(std::uint64_t totalChunks, HashDigest merkleRoot);

    void markVerified(std::uint64_t chunkIndex) noexcept;
    [[nodiscard]] bool isVerified(std::uint64_t chunkIndex) const noexcept;
    [[nodiscard]] std::uint64_t totalChunks() const noexcept { return totalChunks_; }
    [[nodiscard]] std::uint64_t verifiedCount() const noexcept;
    [[nodiscard]] bool isComplete() const noexcept;
    [[nodiscard]] const HashDigest& merkleRoot() const noexcept { return merkleRoot_; }
    [[nodiscard]] std::vector<std::uint64_t> missingChunkIndices() const;

    [[nodiscard]] std::vector<std::uint8_t> serialize() const;
    [[nodiscard]] static Result<TransferJournal> deserialize(std::span<const std::uint8_t> bytes);

private:
    std::uint64_t totalChunks_{0};
    HashDigest merkleRoot_{};
    std::vector<std::uint8_t> bitmap_{};
};

} // namespace evbulut
