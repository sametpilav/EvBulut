#include "evbulut/core/secret_bytes.hpp"
#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/security/noise_session.hpp"
#include "evbulut/security/replay_window.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

using namespace evbulut;

TEST(Security, ReplayWindowRejectsDuplicatesAndExpiredPackets) {
    ReplayWindow win;
    EXPECT_TRUE(win.checkAndAccept(10));
    EXPECT_FALSE(win.checkAndAccept(10)); // Duplicate
    EXPECT_TRUE(win.checkAndAccept(5));   // Out-of-order inside window
    EXPECT_FALSE(win.checkAndAccept(5));
    EXPECT_TRUE(win.checkAndAccept(10 + CryptoConstants::kReplayWindowBits + 5));
    EXPECT_FALSE(win.checkAndAccept(10)); // Expired outside window
}

TEST(Security, SecretBytesWipesOnExplicitClear) {
    const std::vector<std::uint8_t> raw = {0xAA, 0xBB, 0xCC, 0xDD};
    SecretBytes secret(raw);
    EXPECT_EQ(secret.size(), 4U);
    secret.wipeNow();
    EXPECT_TRUE(secret.empty());
}

TEST(Security, NoiseXxMutualHandshakeSasAndRekey) {
    crypto::OpenSslCryptoProvider crypto;
    test::FakeClock clock;

    auto idInit = crypto.generateEd25519KeyPair();
    auto idResp = crypto.generateEd25519KeyPair();
    ASSERT_TRUE(idInit);
    ASSERT_TRUE(idResp);

    NoiseSession initiator(HandshakeRole::Initiator, crypto, std::move(idInit.value()), &clock);
    NoiseSession responder(HandshakeRole::Responder, crypto, std::move(idResp.value()), &clock);

    auto m1 = initiator.createInitiatorHello();
    ASSERT_TRUE(m1);
    auto m2 = responder.handleInitiatorHelloAndReply(m1.value());
    ASSERT_TRUE(m2);
    auto m3 = initiator.handleResponderReplyAndFinish(m2.value());
    ASSERT_TRUE(m3);
    auto fin = responder.handleInitiatorFinish(m3.value());
    ASSERT_TRUE(fin);

    EXPECT_TRUE(initiator.isEstablished());
    EXPECT_TRUE(responder.isEstablished());
    EXPECT_EQ(initiator.verificationCode().size(), ProtocolConstants::kSasDigitCount);
    EXPECT_EQ(initiator.verificationCode(), responder.verificationCode());
    EXPECT_EQ(initiator.negotiatedSuite(), responder.negotiatedSuite());

    const std::string msgText = "EvBulut end-to-end encrypted LAN payload";
    const std::vector<std::uint8_t> aad = {0x20, 0x01};
    SequenceNumber seq{0};
    auto sealed = initiator.seal(
        StreamId{1}, aad,
        {reinterpret_cast<const std::uint8_t*>(msgText.data()), msgText.size()}, seq);
    ASSERT_TRUE(sealed);

    auto opened = responder.open(StreamId{1}, seq, aad, sealed.value());
    ASSERT_TRUE(opened);
    EXPECT_EQ(std::string(opened.value().begin(), opened.value().end()), msgText);

    // Replay of same frame must be rejected
    EXPECT_EQ(responder.open(StreamId{1}, seq, aad, sealed.value()).error().code,
              ErrorCode::ReplayDetected);

    // 1-bit ciphertext tamper must fail AEAD verification
    auto tampered = sealed.value();
    tampered[0] ^= 0x01U;
    EXPECT_EQ(responder.open(StreamId{1}, SequenceNumber{99}, aad, tampered).error().code,
              ErrorCode::AuthenticationFailed);

    // Rekey both sides and verify subsequent message succeeds
    ASSERT_TRUE(initiator.rekey());
    ASSERT_TRUE(responder.rekey());
    SequenceNumber seq2{0};
    auto sealed2 = initiator.seal(
        StreamId{1}, aad,
        {reinterpret_cast<const std::uint8_t*>(msgText.data()), msgText.size()}, seq2);
    ASSERT_TRUE(sealed2);
    auto opened2 = responder.open(StreamId{1}, seq2, aad, sealed2.value());
    ASSERT_TRUE(opened2);
}

TEST(Security, NoiseXxRejectsTamperedHandshakeReply) {
    crypto::OpenSslCryptoProvider crypto;
    auto idInit = crypto.generateEd25519KeyPair();
    auto idResp = crypto.generateEd25519KeyPair();
    ASSERT_TRUE(idInit && idResp);

    NoiseSession initiator(HandshakeRole::Initiator, crypto, std::move(idInit.value()));
    NoiseSession responder(HandshakeRole::Responder, crypto, std::move(idResp.value()));

    auto m1 = initiator.createInitiatorHello();
    ASSERT_TRUE(m1);
    auto m2 = responder.handleInitiatorHelloAndReply(m1.value());
    ASSERT_TRUE(m2);
    m2.value().back() ^= 0x80U; // Tamper tag
    EXPECT_FALSE(initiator.handleResponderReplyAndFinish(m2.value()));
    EXPECT_EQ(initiator.state(), HandshakeState::Failed);
}

TEST(Security, StreamAttachTokenAndIdempotentRekeyToEpoch) {
    crypto::OpenSslCryptoProvider crypto;
    auto idInit = crypto.generateEd25519KeyPair();
    auto idResp = crypto.generateEd25519KeyPair();
    ASSERT_TRUE(idInit && idResp);

    NoiseSession initiator(HandshakeRole::Initiator, crypto, std::move(idInit.value()));
    NoiseSession responder(HandshakeRole::Responder, crypto, std::move(idResp.value()));

    auto m1 = initiator.createInitiatorHello();
    ASSERT_TRUE(m1);
    auto m2 = responder.handleInitiatorHelloAndReply(m1.value());
    ASSERT_TRUE(m2);
    auto m3 = initiator.handleResponderReplyAndFinish(m2.value());
    ASSERT_TRUE(m3);
    ASSERT_TRUE(responder.handleInitiatorFinish(m3.value()));

    auto tokI = initiator.deriveStreamAttachToken();
    auto tokR = responder.deriveStreamAttachToken();
    ASSERT_TRUE(tokI && tokR);
    EXPECT_TRUE(responder.verifyStreamAttachToken(tokI.value()));
    EXPECT_TRUE(initiator.verifyStreamAttachToken(tokR.value()));

    auto forged = tokI.value();
    forged[0] ^= 0x01U;
    EXPECT_FALSE(responder.verifyStreamAttachToken(forged));

    // Epoch-synchronized idempotent rekeying
    ASSERT_TRUE(initiator.rekeyToEpoch(2));
    ASSERT_TRUE(initiator.rekeyToEpoch(2)); // Idempotent no-op
    EXPECT_EQ(initiator.currentKeyEpoch(), 2U);
    ASSERT_TRUE(responder.rekeyToEpoch(2));
    EXPECT_EQ(responder.currentKeyEpoch(), 2U);

    const std::vector<std::uint8_t> pt = {1, 2, 3, 4};
    SequenceNumber seq{0};
    auto ct = initiator.seal(StreamId{3}, {}, pt, seq);
    ASSERT_TRUE(ct);
    auto out = responder.open(StreamId{3}, seq, {}, ct.value());
    ASSERT_TRUE(out);
    EXPECT_EQ(out.value(), pt);

    // Multiple consecutive frames reuse cached per-stream key cleanly
    for (int i = 0; i < 16; ++i) {
        const std::vector<std::uint8_t> msg = {static_cast<std::uint8_t>(i), 0xAAU, 0x55U};
        SequenceNumber s{0};
        auto c = initiator.seal(StreamId{3}, {}, msg, s);
        ASSERT_TRUE(c);
        auto d = responder.open(StreamId{3}, s, {}, c.value());
        ASSERT_TRUE(d);
        EXPECT_EQ(d.value(), msg);
    }

    // After rekeying to epoch 3, old epoch ciphertext must fail authentication
    ASSERT_TRUE(initiator.rekeyToEpoch(3));
    ASSERT_TRUE(responder.rekeyToEpoch(3));
    EXPECT_FALSE(responder.open(StreamId{3}, SequenceNumber{999}, {}, ct.value()));
}
