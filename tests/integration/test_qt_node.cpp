#include "evbulut/qt/evbulut_node.hpp"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QTemporaryDir>

#include <gtest/gtest.h>

#include <random>

using namespace evbulut;

TEST(QtNodeIntegration, TransfersFileOverLoopbackWithNoiseAndAtomicCommit) {
    int argc = 1;
    char arg0[] = "test_qt_node";
    char* argv[] = {arg0, nullptr};
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    ASSERT_TRUE(srcDir.isValid());
    ASSERT_TRUE(dstDir.isValid());

    // Write 1 MiB random test file
    const QString srcFilePath = srcDir.filePath("evbulut_loopback.bin");
    std::mt19937 rng(20261219);
    std::uniform_int_distribution<int> dist(0, 255);
    QByteArray expected(1024 * 1024, Qt::Uninitialized);
    for (qsizetype i = 0; i < expected.size(); ++i) {
        expected[i] = static_cast<char>(dist(rng));
    }
    {
        QFile out(srcFilePath);
        ASSERT_TRUE(out.open(QIODevice::WriteOnly));
        ASSERT_EQ(out.write(expected), expected.size());
    }

    auto recvCfg = qt::NodeConfig::defaults()
                       .withDeviceName("Receiver")
                       .withTargetDirectory(dstDir.path())
                       .withTransferPort(0)
                       .withDiscoveryEnabled(false);
    auto sendCfg = qt::NodeConfig::defaults()
                       .withDeviceName("Sender")
                       .withTransferPort(0)
                       .withDiscoveryEnabled(false);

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

    QFile received(dstDir.filePath("evbulut_loopback.bin"));
    ASSERT_TRUE(received.open(QIODevice::ReadOnly));
    EXPECT_EQ(received.readAll(), expected);
}
