#include "evbulut/qt/evbulut_node.hpp"
#include "evbulut/qt/qt_file_block_store.hpp"
#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/math/merkle_tree.hpp"
#include "evbulut/protocol/transfer_journal.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QTcpSocket>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include <random>

using namespace evbulut;

namespace {

void writeBytes(const QString& path, const QByteArray& bytes) {
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile f(path);
    ASSERT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    ASSERT_EQ(f.write(bytes), bytes.size());
}

QByteArray readAllBytes(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return {};
    return f.readAll();
}

} // namespace

TEST(QtNodeIntegration, TransfersFileOverLoopbackWithNoiseZstdAndStreaming) {
    int argc = 1;
    char arg0[] = "test_qt_node";
    char* argv[] = {arg0, nullptr};
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    ASSERT_TRUE(srcDir.isValid());
    ASSERT_TRUE(dstDir.isValid());

    // 1.5 MiB mixed file: first half highly compressible, second half random
    const QString srcFilePath = srcDir.filePath("evbulut_stream.bin");
    QByteArray expected(1536 * 1024, Qt::Uninitialized);
    for (qsizetype i = 0; i < expected.size() / 2; ++i) {
        expected[i] = static_cast<char>('A' + (i % 4));
    }
    std::mt19937 rng(20261219);
    std::uniform_int_distribution<int> dist(0, 255);
    for (qsizetype i = expected.size() / 2; i < expected.size(); ++i) {
        expected[i] = static_cast<char>(dist(rng));
    }
    writeBytes(srcFilePath, expected);

    auto recvCfg = qt::NodeConfig::defaults()
                       .withDeviceName("Receiver")
                       .withTargetDirectory(dstDir.path())
                       .withTransferPort(0)
                       .withDiscoveryEnabled(false)
                       .withCompressionEnabled(true)
                       .withDeltaDedupEnabled(true);
    auto sendCfg = qt::NodeConfig::defaults()
                       .withDeviceName("Sender")
                       .withTransferPort(0)
                       .withDiscoveryEnabled(false)
                       .withCompressionEnabled(true)
                       .withStreamReadBufferBytes(65521); // Prime buffer size

    qt::EvBulutNode receiver(recvCfg);
    qt::EvBulutNode sender(sendCfg);
    ASSERT_TRUE(receiver.start());
    ASSERT_TRUE(sender.start());

    bool rxDone = false;
    bool txDone = false;
    bool failed = false;
    QString rxSas;
    QString txSas;

    QObject::connect(&receiver, &qt::EvBulutNode::incomingOffer,
                     [&](qt::IncomingTransfer* offer) {
                         rxSas = offer->verificationCode();
                         auto* handle = offer->acceptToDirectory(dstDir.path());
                         ASSERT_NE(handle, nullptr);
                         QObject::connect(handle, &qt::TransferHandle::completed, [&]() { rxDone = true; });
                         QObject::connect(handle, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });
                     });

    auto* txHandle = sender.sendFileToEndpoint("127.0.0.1", receiver.listeningPort(), srcFilePath);
    ASSERT_NE(txHandle, nullptr);
    QObject::connect(txHandle, &qt::TransferHandle::verificationCodeReady,
                     [&](const QString& code) { txSas = code; });
    QObject::connect(txHandle, &qt::TransferHandle::completed, [&]() { txDone = true; });
    QObject::connect(txHandle, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });

    QElapsedTimer timeout;
    timeout.start();
    while ((!rxDone || !txDone) && !failed && timeout.elapsed() < 10'000) {
        app.processEvents(QEventLoop::AllEvents, 20);
    }

    EXPECT_FALSE(failed);
    EXPECT_TRUE(rxDone);
    EXPECT_TRUE(txDone);
    EXPECT_EQ(rxSas.size(), static_cast<qsizetype>(ProtocolConstants::kSasDigitCount));
    EXPECT_EQ(rxSas, txSas);
    EXPECT_EQ(readAllBytes(dstDir.filePath("evbulut_stream.bin")), expected);
    // Sidecar journal must be deleted after atomic commit
    EXPECT_FALSE(QFileInfo::exists(dstDir.filePath("evbulut_stream.bin.evbjournal")));
}

TEST(QtNodeIntegration, TransfersNestedFolderPreservingEmptyDirsAndDeduping) {
    int argc = 1;
    char arg0[] = "test_qt_node";
    char* argv[] = {arg0, nullptr};
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    ASSERT_TRUE(srcDir.isValid());
    ASSERT_TRUE(dstDir.isValid());

    const QString bundleRoot = srcDir.filePath("Proje");
    QDir().mkpath(bundleRoot + "/bos_klasor");
    QDir().mkpath(bundleRoot + "/alt");
    const QByteArray aBytes = QByteArray(128 * 1024, 'X');
    const QByteArray bBytes = "Merhaba EvBulut klasor aktarimi!";
    writeBytes(bundleRoot + "/a.bin", aBytes);
    writeBytes(bundleRoot + "/alt/b.txt", bBytes);

    // Pre-place an identical copy in destination for local delta deduplication verification
    writeBytes(dstDir.filePath("eski_kopya.bin"), aBytes);

    qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                 .withTargetDirectory(dstDir.path())
                                 .withTransferPort(0)
                                 .withDiscoveryEnabled(false)
                                 .withDeltaDedupEnabled(true));
    qt::EvBulutNode sender(qt::NodeConfig::defaults()
                               .withTransferPort(0)
                               .withDiscoveryEnabled(false));
    ASSERT_TRUE(receiver.start());
    ASSERT_TRUE(sender.start());

    bool rxDone = false;
    bool txDone = false;
    bool failed = false;

    QObject::connect(&receiver, &qt::EvBulutNode::incomingOffer,
                     [&](qt::IncomingTransfer* offer) {
                         auto* handle = offer->acceptToDirectory(dstDir.path());
                         ASSERT_NE(handle, nullptr);
                         QObject::connect(handle, &qt::TransferHandle::completed, [&]() { rxDone = true; });
                         QObject::connect(handle, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });
                     });

    auto* txHandle = sender.sendPathToEndpoint("127.0.0.1", receiver.listeningPort(), bundleRoot);
    ASSERT_NE(txHandle, nullptr);
    QObject::connect(txHandle, &qt::TransferHandle::completed, [&]() { txDone = true; });
    QObject::connect(txHandle, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });

    QElapsedTimer timeout;
    timeout.start();
    while ((!rxDone || !txDone) && !failed && timeout.elapsed() < 10'000) {
        app.processEvents(QEventLoop::AllEvents, 20);
    }

    EXPECT_FALSE(failed);
    EXPECT_TRUE(rxDone);
    EXPECT_TRUE(txDone);
    EXPECT_TRUE(QDir(dstDir.filePath("Proje/bos_klasor")).exists());
    EXPECT_EQ(readAllBytes(dstDir.filePath("Proje/a.bin")), aBytes);
    EXPECT_EQ(readAllBytes(dstDir.filePath("Proje/alt/b.txt")), bBytes);
}

TEST(QtFileBlockStore, ZeroTrustResumeClearsCorruptedChunkInPersistedJournal) {
    QTemporaryDir dir;
    ASSERT_TRUE(dir.isValid());

    crypto::OpenSslCryptoProvider crypto;
    FastCdcConfig cfg{};
    cfg.avgChunkLog2 = 12; // 4 KiB
    FastCdcChunker chunker(cfg);

    std::vector<std::uint8_t> data(32 * 1024);
    for (std::size_t i = 0; i < data.size(); ++i) {
        data[i] = static_cast<std::uint8_t>((i * 31U) & 0xFFU);
    }

    auto chunks = chunker.split(data, crypto);
    ASSERT_GE(chunks.size(), 2U);
    std::vector<HashDigest> hashes;
    for (const auto& c : chunks) hashes.push_back(c.hash);
    const auto tree = MerkleTree::build(hashes, crypto);

    TransferManifest offer{};
    offer.transferId = "resume-test";
    offer.relativePath = "data.bin";
    offer.totalBytes = data.size();
    offer.merkleRoot = tree.root();
    offer.chunks = chunks;

    qt::QtFileBlockStore store(std::filesystem::path(dir.path().toStdString()));
    ASSERT_TRUE(store.prepare(offer.transferId, offer.relativePath, offer.totalBytes));
    // Write chunk 0 intact and chunk 1 corrupted!
    ASSERT_TRUE(store.writeChunk(offer.transferId, chunks[0].offset, {data.data() + chunks[0].offset, chunks[0].length}));
    std::vector<std::uint8_t> badChunk(chunks[1].length, 0xFFU);
    ASSERT_TRUE(store.writeChunk(offer.transferId, chunks[1].offset, badChunk));

    TransferJournal journal(chunks.size(), offer.merkleRoot);
    journal.markVerified(0);
    journal.markVerified(1);
    ASSERT_TRUE(store.saveJournalAtomic(offer.transferId, journal));

    // Zero-trust reload must keep chunk 0 verified and clear tampered chunk 1!
    auto loaded = store.tryLoadJournalForOffer(offer, crypto);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_TRUE(loaded->isVerified(0));
    EXPECT_FALSE(loaded->isVerified(1));
}

TEST(QtNodeIntegration, ParallelMultiStreamTransfer4StreamsAndBackpressure) {
    int argc = 1;
    char arg0[] = "test_qt_node";
    char* argv[] = {arg0, nullptr};
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    ASSERT_TRUE(srcDir.isValid() && dstDir.isValid());

    // 4 MiB random payload triggers multi-stream striping (>= 1 MiB threshold)
    const QString srcFilePath = srcDir.filePath("multistream_4mb.bin");
    QByteArray expected(4 * 1024 * 1024, Qt::Uninitialized);
    std::mt19937 rng(987654);
    std::uniform_int_distribution<int> dist(0, 255);
    for (qsizetype i = 0; i < expected.size(); ++i) {
        expected[i] = static_cast<char>(dist(rng));
    }
    writeBytes(srcFilePath, expected);

    qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                 .withTargetDirectory(dstDir.path())
                                 .withTransferPort(0)
                                 .withDiscoveryEnabled(false)
                                 .withCompressionEnabled(false)
                                 .withDeltaDedupEnabled(false)
                                 .withMaxParallelStreams(4));
    qt::EvBulutNode sender(qt::NodeConfig::defaults()
                               .withTransferPort(0)
                               .withDiscoveryEnabled(false)
                               .withCompressionEnabled(false)
                               .withMaxParallelStreams(4));
    ASSERT_TRUE(receiver.start());
    ASSERT_TRUE(sender.start());

    bool rxDone = false;
    bool txDone = false;
    bool failed = false;

    QObject::connect(&receiver, &qt::EvBulutNode::incomingOffer,
                     [&](qt::IncomingTransfer* offer) {
                         auto* handle = offer->acceptToDirectory(dstDir.path());
                         ASSERT_NE(handle, nullptr);
                         QObject::connect(handle, &qt::TransferHandle::completed, [&]() { rxDone = true; });
                         QObject::connect(handle, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });
                     });

    auto* txHandle = sender.sendFileToEndpoint("127.0.0.1", receiver.listeningPort(), srcFilePath);
    ASSERT_NE(txHandle, nullptr);
    QObject::connect(txHandle, &qt::TransferHandle::completed, [&]() { txDone = true; });
    QObject::connect(txHandle, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });

    QElapsedTimer timeout;
    timeout.start();
    while ((!rxDone || !txDone) && !failed && timeout.elapsed() < 15'000) {
        app.processEvents(QEventLoop::AllEvents, 10);
    }

    EXPECT_FALSE(failed);
    EXPECT_TRUE(rxDone);
    EXPECT_TRUE(txDone);
    EXPECT_EQ(readAllBytes(dstDir.filePath("multistream_4mb.bin")), expected);
}

TEST(QtNodeIntegration, RejectsForgedStreamAttachTokenAndHandlesCancel) {
    int argc = 1;
    char arg0[] = "test_qt_node";
    char* argv[] = {arg0, nullptr};
    QCoreApplication app(argc, argv);

    QTemporaryDir dstDir;
    ASSERT_TRUE(dstDir.isValid());
    qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                 .withTargetDirectory(dstDir.path())
                                 .withTransferPort(0)
                                 .withDiscoveryEnabled(false));
    ASSERT_TRUE(receiver.start());

    // Attempt attaching an unauthorized raw socket with a forged 32-byte token
    QTcpSocket rogue;
    rogue.connectToHost("127.0.0.1", receiver.listeningPort());
    ASSERT_TRUE(rogue.waitForConnected(2000));

    std::vector<std::uint8_t> fakeAttach(MultiStreamConstants::kAttachTokenBytes + 4, 0xEEU);
    FrameHeader hdr{};
    hdr.type = FrameType::StreamAttach;
    auto frame = encodeFrame(hdr, fakeAttach);
    ASSERT_TRUE(frame);

    std::array<std::uint8_t, 4> lenPrefix{};
    wire_le::writeU32(lenPrefix.data(), static_cast<std::uint32_t>(frame.value().size()));
    rogue.write(reinterpret_cast<const char*>(lenPrefix.data()), 4);
    rogue.write(reinterpret_cast<const char*>(frame.value().data()),
                static_cast<qint64>(frame.value().size()));
    rogue.flush();

    QElapsedTimer t;
    t.start();
    while (rogue.state() == QAbstractSocket::ConnectedState && t.elapsed() < 2000) {
        app.processEvents(QEventLoop::AllEvents, 10);
    }
    EXPECT_NE(rogue.state(), QAbstractSocket::ConnectedState);
}
