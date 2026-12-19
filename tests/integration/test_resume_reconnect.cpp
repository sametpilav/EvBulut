#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/math/merkle_tree.hpp"
#include "evbulut/qt/evbulut_node.hpp"
#include "evbulut/qt/qt_file_block_store.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <random>
#include <vector>

using namespace evbulut;

namespace {

void pumpUntil(const std::function<bool()>& pred, int timeoutMs = 15'000) {
    QElapsedTimer timer;
    timer.start();
    while (!pred() && timer.elapsed() < timeoutMs) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 2);
    }
}

QByteArray writeRandomFile(const QString& path, std::size_t sizeBytes, std::uint32_t seed) {
    QByteArray data(static_cast<qsizetype>(sizeBytes), Qt::Uninitialized);
    std::mt19937 rng(seed);
    std::uniform_int_distribution<int> dist(0, 255);
    for (qsizetype i = 0; i < data.size(); ++i) {
        data[i] = static_cast<char>(dist(rng));
    }
    QFile f(path);
    EXPECT_TRUE(f.open(QIODevice::WriteOnly | QIODevice::Truncate));
    EXPECT_EQ(f.write(data), data.size());
    f.close();
    return data;
}

QByteArray readAllFile(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return f.readAll();
}

// Minimal in-process fault-injection TCP proxy that cuts the FIRST client->upstream
// connection once after `cutAfterBytes` bytes, forcing a real TCP drop and auto-reconnect.
class OneShotCutProxy : public QObject {
public:
    explicit OneShotCutProxy(std::uint16_t targetPort, std::uint64_t cutAfterBytes, QObject* parent = nullptr)
        : QObject(parent), targetPort_(targetPort), cutAfterBytes_(cutAfterBytes) {
        connect(&server_, &QTcpServer::newConnection, this, &OneShotCutProxy::onAccept);
    }

    [[nodiscard]] bool start() { return server_.listen(QHostAddress::LocalHost, 0); }
    [[nodiscard]] std::uint16_t port() const { return server_.serverPort(); }
    [[nodiscard]] bool didCut() const noexcept { return cutDone_; }
    [[nodiscard]] std::uint32_t connectionCount() const noexcept { return connections_; }

private:
    void onAccept() {
        while (server_.hasPendingConnections()) {
            ++connections_;
            auto* client = server_.nextPendingConnection();
            auto* upstream = new QTcpSocket(this);
            upstream->connectToHost(QHostAddress::LocalHost, targetPort_);

            auto forwardC2S = [this, client, upstream]() {
                if (!client || !upstream || upstream->state() != QAbstractSocket::ConnectedState) {
                    return;
                }
                const QByteArray bytes = client->readAll();
                if (bytes.isEmpty()) {
                    return;
                }
                if (!cutDone_) {
                    c2sBytes_ += static_cast<std::uint64_t>(bytes.size());
                    if (c2sBytes_ >= cutAfterBytes_) {
                        cutDone_ = true;
                        client->abort();
                        upstream->abort();
                        client->deleteLater();
                        upstream->deleteLater();
                        return;
                    }
                }
                upstream->write(bytes);
            };

            auto forwardS2C = [client, upstream]() {
                if (!client || !upstream) {
                    return;
                }
                const QByteArray bytes = upstream->readAll();
                if (!bytes.isEmpty()) {
                    client->write(bytes);
                }
            };

            connect(client, &QTcpSocket::readyRead, this, forwardC2S);
            connect(upstream, &QTcpSocket::connected, this, forwardC2S);
            connect(upstream, &QTcpSocket::readyRead, this, forwardS2C);
            connect(client, &QTcpSocket::disconnected, upstream, &QTcpSocket::disconnectFromHost);
            connect(upstream, &QTcpSocket::disconnected, client, &QTcpSocket::disconnectFromHost);
        }
    }

    QTcpServer server_{};
    std::uint16_t targetPort_{0};
    std::uint64_t cutAfterBytes_{0};
    std::uint64_t c2sBytes_{0};
    std::uint32_t connections_{0};
    bool cutDone_{false};
};

} // namespace

TEST(ResumeReconnectTest, AutoReconnectsAndCompletesAfterMidTransferTcpDrop) {
    int argc = 1;
    char arg0[] = "test_resume_reconnect";
    char* argv[] = {arg0};
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    ASSERT_TRUE(srcDir.isValid());
    ASSERT_TRUE(dstDir.isValid());

    // 8 MiB incompressible payload (> journal flush interval of 16 * 256 KiB = 4 MiB)
    constexpr std::size_t kPayloadBytes = 8U * 1024U * 1024U;
    // Use Turkish UTF-8 filename to also verify Unicode path handling end-to-end!
    const QString fileName = QStringLiteral("aktarım_örneği_şğüöç.bin");
    const QString srcPath = QDir(srcDir.path()).filePath(fileName);
    const QByteArray original = writeRandomFile(srcPath, kPayloadBytes, 0x20261219U);

    qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                 .withTargetDirectory(dstDir.path())
                                 .withTransferPort(0)
                                 .withDiscoveryEnabled(false)
                                 .withCompressionEnabled(false)
                                 .withDeltaDedupEnabled(false)
                                 .withJournalFlushInterval(4U));
    ASSERT_TRUE(receiver.start().hasValue());

    // Cut the very first TCP connection around ~3.5 MiB so partial .evbpart + .evbjournal remain
    OneShotCutProxy proxy(receiver.listeningPort(), 3U * 1024U * 1024U + 512U * 1024U);
    ASSERT_TRUE(proxy.start());

    qt::EvBulutNode sender(qt::NodeConfig::defaults()
                               .withTransferPort(0)
                               .withDiscoveryEnabled(false)
                               .withCompressionEnabled(false)
                               .withMaxParallelStreams(1U)
                               .withAutoReconnect(true, 5U)
                               .withReconnectBackoffMs(20U, 100U));
    ASSERT_TRUE(sender.start().hasValue());

    bool rxDone = false;
    bool txDone = false;
    bool failed = false;
    QString failReason;
    std::uint32_t reconnectEvents = 0;
    std::uint64_t reportedDedup = 0;

    QObject::connect(&receiver, &qt::EvBulutNode::incomingOffer,
                     [&](qt::IncomingTransfer* offer) {
                         auto* h = offer->acceptToDirectory(dstDir.path());
                         ASSERT_NE(h, nullptr);
                         QObject::connect(h, &qt::TransferHandle::completed, [&]() { rxDone = true; });
                         QObject::connect(h, &qt::TransferHandle::failed, [&](const QString& r) {
                             failReason += QStringLiteral(" [rx:%1]").arg(r);
                         });
                     });

    auto* tx = sender.sendFileToEndpoint(QStringLiteral("127.0.0.1"), proxy.port(), srcPath);
    QObject::connect(tx, &qt::TransferHandle::reconnecting,
                     [&](std::uint32_t, std::uint32_t, const QString&) { ++reconnectEvents; });
    QObject::connect(tx, &qt::TransferHandle::progressChanged,
                     [&](const TransferProgress& p) {
                         reportedDedup = std::max(reportedDedup, p.bytesDeduplicated);
                     });
    QObject::connect(tx, &qt::TransferHandle::completed, [&]() { txDone = true; });
    QObject::connect(tx, &qt::TransferHandle::failed, [&](const QString& r) {
        failReason += QStringLiteral(" [tx:%1]").arg(r);
        failed = true;
    });

    pumpUntil([&]() { return (rxDone && txDone) || failed; });

    EXPECT_FALSE(failed) << failReason.toStdString();
    EXPECT_TRUE(proxy.didCut());
    EXPECT_GE(proxy.connectionCount(), 2U);
    EXPECT_GE(reconnectEvents, 1U);
    EXPECT_TRUE(txDone);
    EXPECT_TRUE(rxDone);
    EXPECT_GT(reportedDedup, 0ULL);

    const QString dstPath = QDir(dstDir.path()).filePath(fileName);
    const QByteArray received = readAllFile(dstPath);
    EXPECT_EQ(received.size(), original.size());

    crypto::OpenSslCryptoProvider crypto;
    const auto hSrc = crypto.hash(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(original.constData()),
        static_cast<std::size_t>(original.size())));
    const auto hDst = crypto.hash(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(received.constData()),
        static_cast<std::size_t>(received.size())));
    EXPECT_EQ(hSrc, hDst);
}

TEST(ResumeReconnectTest, ExplicitCancelDoesNotAutoReconnect) {
    int argc = 1;
    char arg0[] = "test_resume_reconnect";
    char* argv[] = {arg0};
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    ASSERT_TRUE(srcDir.isValid());
    ASSERT_TRUE(dstDir.isValid());

    const QString srcPath = QDir(srcDir.path()).filePath(QStringLiteral("cancel_me.bin"));
    (void)writeRandomFile(srcPath, 2U * 1024U * 1024U, 42U);

    qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                 .withTargetDirectory(dstDir.path())
                                 .withTransferPort(0)
                                 .withDiscoveryEnabled(false));
    ASSERT_TRUE(receiver.start().hasValue());

    qt::EvBulutNode sender(qt::NodeConfig::defaults()
                               .withTransferPort(0)
                               .withDiscoveryEnabled(false)
                               .withAutoReconnect(true, 5U)
                               .withReconnectBackoffMs(20U, 50U));
    ASSERT_TRUE(sender.start().hasValue());

    std::uint32_t reconnectEvents = 0;
    bool cancelled = false;
    auto* tx = sender.sendFileToEndpoint(QStringLiteral("127.0.0.1"), receiver.listeningPort(), srcPath);
    QObject::connect(tx, &qt::TransferHandle::reconnecting,
                     [&](std::uint32_t, std::uint32_t, const QString&) { ++reconnectEvents; });
    QObject::connect(tx, &qt::TransferHandle::stateChanged, [&](TransferState st) {
        if (st == TransferState::Cancelled) {
            cancelled = true;
        }
    });

    tx->cancel();
    pumpUntil([&]() { return cancelled; }, 2000);
    // Allow brief grace period to prove no stray reconnect fires after cancel
    QElapsedTimer grace;
    grace.start();
    while (grace.elapsed() < 200) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
    }

    EXPECT_TRUE(cancelled);
    EXPECT_EQ(reconnectEvents, 0U);
}

TEST(ResumeReconnectTest, ZeroTrustDetectsCorruptedPartChunkOnResume) {
    QTemporaryDir dir;
    ASSERT_TRUE(dir.isValid());

    crypto::OpenSslCryptoProvider crypto;
    FastCdcChunker chunker;
    const QByteArray payload = writeRandomFile(QDir(dir.path()).filePath(QStringLiteral("orig.bin")),
                                               2U * 1024U * 1024U, 999U);
    const std::span<const std::uint8_t> rawSpan(
        reinterpret_cast<const std::uint8_t*>(payload.constData()),
        static_cast<std::size_t>(payload.size()));
    auto chunks = chunker.split(rawSpan, crypto);
    ASSERT_GE(chunks.size(), 2U);

    TransferManifest manifest{};
    manifest.transferId = "corrupt-test";
    manifest.relativePath = "test_çğıöşü.bin";
    manifest.totalBytes = static_cast<std::uint64_t>(payload.size());
    manifest.chunks = chunks;
    // Compute matching Merkle root
    std::vector<HashDigest> leaves;
    leaves.reserve(chunks.size());
    for (const auto& c : chunks) {
        leaves.push_back(c.hash);
    }
    manifest.merkleRoot = MerkleTree::build(leaves, crypto).root();

    const std::filesystem::path root =
#if defined(_WIN32)
        std::filesystem::path(dir.path().toStdWString());
#else
        std::filesystem::path(dir.path().toUtf8().constData());
#endif

    qt::QtFileBlockStore store(root);
    ASSERT_TRUE(store.prepare(manifest.transferId, manifest.relativePath, manifest.totalBytes).hasValue());
    TransferJournal journal(static_cast<std::uint64_t>(manifest.chunks.size()), manifest.merkleRoot);
    for (const auto& c : chunks) {
        ASSERT_TRUE(store.writeChunk(manifest.transferId, c.offset, rawSpan.subspan(c.offset, c.length)).hasValue());
        journal.markVerified(c.index);
    }
    ASSERT_TRUE(store.saveJournalAtomic(manifest.transferId, journal).hasValue());

    // Corrupt 1 byte inside chunk #0 of the .evbpart staging file!
    const QString partPath = QDir(dir.path()).filePath(QStringLiteral("test_çğıöşü.bin.evbpart"));
    QFile pf(partPath);
    ASSERT_TRUE(pf.open(QIODevice::ReadWrite));
    ASSERT_TRUE(pf.seek(static_cast<qint64>(chunks[0].offset + 16U)));
    char b = 0;
    ASSERT_EQ(pf.read(&b, 1), 1);
    b ^= 0x01;
    ASSERT_TRUE(pf.seek(static_cast<qint64>(chunks[0].offset + 16U)));
    ASSERT_EQ(pf.write(&b, 1), 1);
    pf.flush();
    pf.close();

    auto loaded = store.tryLoadJournalForOffer(manifest, crypto);
    ASSERT_TRUE(loaded.has_value());
    EXPECT_FALSE(loaded->isVerified(0));
    EXPECT_TRUE(loaded->isVerified(1));
}
