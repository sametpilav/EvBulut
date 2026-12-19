#include "evbulut/math/merkle_tree.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <vector>

using namespace evbulut;

TEST(MerkleTree, VerifiesAllLeavesForOddAndPowerOfTwoCounts) {
    test::TestSimpleCrypto crypto;
    for (const std::size_t count : {1U, 2U, 3U, 5U, 7U, 8U, 13U, 16U, 31U}) {
        std::vector<HashDigest> leaves;
        for (std::size_t i = 0; i < count; ++i) {
            const std::uint8_t val = static_cast<std::uint8_t>(i);
            leaves.push_back(crypto.hash({&val, 1}));
        }

        const auto tree = MerkleTree::build(leaves, crypto);
        EXPECT_EQ(tree.leafCount(), count);

        for (std::size_t i = 0; i < count; ++i) {
            auto proofRes = tree.buildProof(i);
            ASSERT_TRUE(proofRes);
            EXPECT_TRUE(MerkleTree::verifyProof(tree.root(), leaves[i], proofRes.value(), crypto));

            // 1-bit tamper on leaf hash must fail verification
            auto tamperedLeaf = leaves[i];
            tamperedLeaf[0] ^= 0x01U;
            EXPECT_FALSE(MerkleTree::verifyProof(tree.root(), tamperedLeaf, proofRes.value(), crypto));
        }
    }
}

TEST(MerkleTree, HandlesEmptyTreeAndOutOfRangeProof) {
    test::TestSimpleCrypto crypto;
    const auto empty = MerkleTree::build({}, crypto);
    EXPECT_EQ(empty.leafCount(), 0U);
    EXPECT_FALSE(empty.buildProof(0));
}
