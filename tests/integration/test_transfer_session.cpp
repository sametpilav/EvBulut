#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/protocol/transfer_journal.hpp"
#include "evbulut/protocol/transfer_session.hpp"
#include "test_helpers.hpp"

#if defined(EVBULUT_TEST_HAS_ZSTD)
    #include "evbulut/compress/zstd_compression_codec.hpp"
#endif

#include <gtest/gtest.h>

#include <random>

using namespace evbulut;

TEST(TransferSessionIntegration, EndToEndEncryptedTransferAndDeltaResume) {
    crypto::OpenSslCryptoProvider crypto;
    test::FakeClock clock;
    test::InMemoryBlockStore senderStore;
    test::InMemoryBlockStore receiverStore;

    FastCdcConfig cdcCfg{};
    cdcCfg.avgChunkLog2 = 12; // 4 KiB average for rich multi-chunk testing
    FastCdcChunker chunker(cdcCfg);

#if defined(EVBULUT_TEST_HAS_ZSTD)
    compress::ZstdCompressionCodec zstd;
    ICompressionCodec* codecPtr = &zstd;
#else
    ICompressionCodec* codecPtr = nullptr;
#endif

    // Create 128 KiB payload (first half compressible pattern, second half random)
    std::vector<std::uint8_t> source(128 * 1024);
    for (std::size_t i = 0; i < source.size() / 2; ++i) {
        source[i] = static_cast<std::uint8_t>('A' + (i % 4U));
    }
    std::mt19937 rng(777);
    std::uniform_int_distribution<int> dist(0, 255);
    for (std::size_t i = source.size() / 2; i < source.size(); ++i) {
        source[i] = static_cast<std::uint8_t>(dist(rng));
    }

    auto idS = crypto.generateEd25519KeyPair();
    auto idR = crypto.generateEd25519KeyPair();
    ASSERT_TRUE(idS && idR);
    NoiseSession noiseS(HandshakeRole::Initiator, crypto, std::move(idS.value()), &clock);
    NoiseSession noiseR(HandshakeRole::Responder, crypto, std::move(idR.value()), &clock);

    auto m1 = noiseS.createInitiatorHello();
    ASSERT_TRUE(m1);
    auto m2 = noiseR.handleInitiatorHelloAndReply(m1.value());
    ASSERT_TRUE(m2);
    auto m3 = noiseS.handleResponderReplyAndFinish(m2.value());
    ASSERT_TRUE(m3);
    ASSERT_TRUE(noiseR.handleInitiatorFinish(m3.value()));

    TransferSession sender("tx-1", crypto, senderStore, chunker, clock, codecPtr);
    auto manifestRes = sender.prepareSender("arsiv/dosya_u\xCC\x88.bin", source);
    ASSERT_TRUE(manifestRes);
    const auto& manifest = manifestRes.value();
    ASSERT_GT(manifest.chunks.size(), 4U);

    TransferSession receiver("tx-1", crypto, receiverStore, chunker, clock, codecPtr);
    auto missing = receiver.prepareReceiver(manifest);
    ASSERT_TRUE(missing);
    EXPECT_EQ(missing.value().size(), manifest.chunks.size());

    // Transfer first half, persist journal, simulate crash/resume!
    const std::size_t split = manifest.chunks.size() / 2;
    for (std::size_t i = 0; i < split; ++i) {
        const auto& c = manifest.chunks[i];
        auto pkt = sender.buildChunkPacket(
            c.index, {source.data() + c.offset, c.length}, noiseS, StreamId{1});
        ASSERT_TRUE(pkt);
        ASSERT_TRUE(receiver.receiveChunkPacket(pkt.value(), noiseR));
        clock.advance(500);
    }

    ASSERT_NE(receiver.journal(), nullptr);
    const auto savedJournalBytes = receiver.journal()->serialize();
    auto restoredJournal = TransferJournal::deserialize(savedJournalBytes);
    ASSERT_TRUE(restoredJournal);

    // Resume on a new session instance — only remaining chunks should be requested!
    TransferSession resumedReceiver("tx-1", crypto, receiverStore, chunker, clock, codecPtr);
    // Keep already-written staging bytes in memory store for resume check
    auto savedBytes = receiverStore.readChunk("tx-1", 0, static_cast<std::uint32_t>(source.size()));
    ASSERT_TRUE(savedBytes);
    auto missingAfterResume = resumedReceiver.prepareReceiver(manifest, &restoredJournal.value());
    ASSERT_TRUE(missingAfterResume);
    ASSERT_TRUE(receiverStore.writeChunk("tx-1", 0, savedBytes.value()));
    EXPECT_EQ(missingAfterResume.value().size(), manifest.chunks.size() - split);

    for (const std::uint64_t idx : missingAfterResume.value()) {
        const auto& c = manifest.chunks[static_cast<std::size_t>(idx)];
        auto pkt = sender.buildChunkPacket(
            c.index, {source.data() + c.offset, c.length}, noiseS, StreamId{1});
        ASSERT_TRUE(pkt);
        ASSERT_TRUE(resumedReceiver.receiveChunkPacket(pkt.value(), noiseR));
    }

    ASSERT_TRUE(resumedReceiver.finalizeReceiver());
    EXPECT_EQ(resumedReceiver.state(), TransferState::Completed);
    EXPECT_EQ(receiverStore.committed("tx-1"), source);
}
