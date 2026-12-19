#include "trusted_peer_store.hpp"

#include "evbulut/crypto/openssl_crypto_provider.hpp"

#include <QDir>
#include <QFile>
#include <QTemporaryDir>

#include <gtest/gtest.h>

using evbulut::SignPublicKey;
using evbulut::app::TrustedPeerStore;
using evbulut::app::TrustStatus;
using evbulut::crypto::OpenSslCryptoProvider;

TEST(TrustedPeerStoreTest, UnknownTrustReloadKeyChangedRevoke) {
    QTemporaryDir tmp;
    ASSERT_TRUE(tmp.isValid());
    const QString storePath = QDir(tmp.path()).filePath(QStringLiteral("trusted_peers.json"));

    OpenSslCryptoProvider crypto;
    auto kp1 = crypto.generateEd25519KeyPair();
    auto kp2 = crypto.generateEd25519KeyPair();
    ASSERT_TRUE(kp1.hasValue());
    ASSERT_TRUE(kp2.hasValue());

    const QString peerId = QStringLiteral("aabbccddeeff0011");

    TrustedPeerStore store(storePath, &crypto);
    ASSERT_TRUE(store.load().hasValue());
    EXPECT_EQ(store.verifyPeer(peerId, kp1.value().publicKey), TrustStatus::Unknown);

    ASSERT_TRUE(store.trustPeer(peerId, QStringLiteral("Ofis-Laptop"), kp1.value().publicKey, QStringLiteral("linux")).hasValue());
    EXPECT_EQ(store.verifyPeer(peerId, kp1.value().publicKey), TrustStatus::Trusted);

    // Reload from disk and verify atomic persistence preserved the exact key
    TrustedPeerStore reloaded(storePath, &crypto);
    ASSERT_TRUE(reloaded.load().hasValue());
    EXPECT_EQ(reloaded.trustedPeers().size(), 1U);
    EXPECT_EQ(reloaded.verifyPeer(peerId, kp1.value().publicKey), TrustStatus::Trusted);

    // Same peerId presenting a different Ed25519 public key MUST flag KeyChanged
    EXPECT_EQ(reloaded.verifyPeer(peerId, kp2.value().publicKey), TrustStatus::KeyChanged);

    // Revoke removes trust cleanly and persists
    ASSERT_TRUE(reloaded.revokePeer(peerId).hasValue());
    EXPECT_EQ(reloaded.verifyPeer(peerId, kp1.value().publicKey), TrustStatus::Unknown);
    EXPECT_TRUE(reloaded.isEmpty());

    TrustedPeerStore afterRevoke(storePath, &crypto);
    ASSERT_TRUE(afterRevoke.load().hasValue());
    EXPECT_TRUE(afterRevoke.isEmpty());
}

TEST(TrustedPeerStoreTest, CorruptStoreDoesNotSilentlyOverwrite) {
    QTemporaryDir tmp;
    ASSERT_TRUE(tmp.isValid());
    const QString storePath = QDir(tmp.path()).filePath(QStringLiteral("trusted_peers.json"));

    QFile file(storePath);
    ASSERT_TRUE(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_GT(file.write("{invalid-json"), 0);
    file.close();

    TrustedPeerStore store(storePath);
    const auto loadRes = store.load();
    EXPECT_FALSE(loadRes.hasValue());
    EXPECT_TRUE(store.isEmpty());
}

TEST(TrustedPeerStoreTest, FallbackConstantTimeCheckDetectsSingleBitFlip) {
    QTemporaryDir tmp;
    ASSERT_TRUE(tmp.isValid());
    const QString storePath = QDir(tmp.path()).filePath(QStringLiteral("trusted_peers.json"));

    SignPublicKey key{};
    key.fill(0x42U);
    SignPublicKey flipped = key;
    flipped[17] ^= 0x01U;

    const QString peerId = QStringLiteral("1122334455667788");
    TrustedPeerStore store(storePath, nullptr);
    ASSERT_TRUE(store.trustPeer(peerId, QStringLiteral("Ev-PC"), key, QStringLiteral("windows")).hasValue());
    EXPECT_EQ(store.verifyPeer(peerId, key), TrustStatus::Trusted);
    EXPECT_EQ(store.verifyPeer(peerId, flipped), TrustStatus::KeyChanged);
}
