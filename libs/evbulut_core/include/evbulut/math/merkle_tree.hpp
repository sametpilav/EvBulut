#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace evbulut {

struct MerkleProofStep {
    HashDigest siblingHash{};
    bool siblingOnLeft{false};
};

struct MerkleProof {
    std::uint64_t leafIndex{0};
    std::uint64_t totalLeaves{0};
    std::vector<MerkleProofStep> steps{};
};

// Domain-separated binary Merkle tree (0x00 leaf prefix, 0x01 internal node prefix).
// Odd nodes are promoted without duplication to prevent second-preimage malleability.
class MerkleTree {
public:
    [[nodiscard]] static MerkleTree build(const std::vector<HashDigest>& leafContentHashes,
                                          const ICryptoProvider& crypto);

    [[nodiscard]] const HashDigest& root() const noexcept { return root_; }
    [[nodiscard]] std::size_t leafCount() const noexcept {
        return levels_.empty() ? 0U : levels_.front().size();
    }

    [[nodiscard]] Result<MerkleProof> buildProof(std::size_t leafIndex) const;

    [[nodiscard]] static bool verifyProof(const HashDigest& expectedRoot,
                                          const HashDigest& leafContentHash,
                                          const MerkleProof& proof,
                                          const ICryptoProvider& crypto);

    [[nodiscard]] static HashDigest hashLeaf(const HashDigest& contentHash,
                                             const ICryptoProvider& crypto);

    [[nodiscard]] static HashDigest hashNode(const HashDigest& left,
                                             const HashDigest& right,
                                             const ICryptoProvider& crypto);

private:
    HashDigest root_{};
    std::vector<std::vector<HashDigest>> levels_{};
};

} // namespace evbulut
