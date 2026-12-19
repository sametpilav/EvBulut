#include "evbulut/math/merkle_tree.hpp"

#include <array>
#include <cstring>

namespace evbulut {
namespace {

constexpr std::uint8_t kLeafDomainPrefix = 0x00U;
constexpr std::uint8_t kNodeDomainPrefix = 0x01U;

} // namespace

HashDigest MerkleTree::hashLeaf(const HashDigest& contentHash,
                                const ICryptoProvider& crypto) {
    std::array<std::uint8_t, 1 + CryptoConstants::kHashBytes> buf{};
    buf[0] = kLeafDomainPrefix;
    std::memcpy(buf.data() + 1, contentHash.data(), contentHash.size());
    return crypto.hash(buf);
}

HashDigest MerkleTree::hashNode(const HashDigest& left,
                                const HashDigest& right,
                                const ICryptoProvider& crypto) {
    std::array<std::uint8_t, 1 + (2 * CryptoConstants::kHashBytes)> buf{};
    buf[0] = kNodeDomainPrefix;
    std::memcpy(buf.data() + 1, left.data(), left.size());
    std::memcpy(buf.data() + 1 + left.size(), right.data(), right.size());
    return crypto.hash(buf);
}

MerkleTree MerkleTree::build(const std::vector<HashDigest>& leafContentHashes,
                             const ICryptoProvider& crypto) {
    MerkleTree tree;
    if (leafContentHashes.empty()) {
        tree.root_ = crypto.hash(std::span<const std::uint8_t>{});
        return tree;
    }

    std::vector<HashDigest> currentLevel;
    currentLevel.reserve(leafContentHashes.size());
    for (const auto& h : leafContentHashes) {
        currentLevel.push_back(hashLeaf(h, crypto));
    }
    tree.levels_.push_back(currentLevel);

    while (currentLevel.size() > 1U) {
        std::vector<HashDigest> nextLevel;
        nextLevel.reserve((currentLevel.size() + 1U) / 2U);
        for (std::size_t i = 0; i < currentLevel.size(); i += 2U) {
            if (i + 1U < currentLevel.size()) {
                nextLevel.push_back(hashNode(currentLevel[i], currentLevel[i + 1U], crypto));
            } else {
                // Promote lone odd node unchanged (prevents CVE-2012-2459 duplication attack)
                nextLevel.push_back(currentLevel[i]);
            }
        }
        tree.levels_.push_back(nextLevel);
        currentLevel = std::move(nextLevel);
    }

    tree.root_ = tree.levels_.back().front();
    return tree;
}

Result<MerkleProof> MerkleTree::buildProof(std::size_t leafIndex) const {
    if (levels_.empty() || leafIndex >= levels_.front().size()) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Leaf index out of range for Merkle proof");
    }

    MerkleProof proof{};
    proof.leafIndex = static_cast<std::uint64_t>(leafIndex);
    proof.totalLeaves = static_cast<std::uint64_t>(levels_.front().size());

    std::size_t idx = leafIndex;
    for (std::size_t level = 0; level + 1U < levels_.size(); ++level) {
        const auto& nodes = levels_[level];
        if ((idx & 1U) == 0U) {
            // Left child: sibling is idx + 1 if it exists; else promoted directly
            if (idx + 1U < nodes.size()) {
                proof.steps.push_back(MerkleProofStep{nodes[idx + 1U], false});
            }
        } else {
            // Right child: sibling is idx - 1 on the left
            proof.steps.push_back(MerkleProofStep{nodes[idx - 1U], true});
        }
        idx /= 2U;
    }

    return proof;
}

bool MerkleTree::verifyProof(const HashDigest& expectedRoot,
                             const HashDigest& leafContentHash,
                             const MerkleProof& proof,
                             const ICryptoProvider& crypto) {
    if (proof.totalLeaves == 0 || proof.leafIndex >= proof.totalLeaves) {
        return false;
    }

    HashDigest acc = hashLeaf(leafContentHash, crypto);
    for (const auto& step : proof.steps) {
        if (step.siblingOnLeft) {
            acc = hashNode(step.siblingHash, acc, crypto);
        } else {
            acc = hashNode(acc, step.siblingHash, crypto);
        }
    }

    return crypto.constantTimeEquals(acc, expectedRoot);
}

} // namespace evbulut
