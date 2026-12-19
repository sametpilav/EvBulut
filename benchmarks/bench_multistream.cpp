#include "evbulut/qt/evbulut_node.hpp"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QTemporaryDir>

#include <chrono>
#include <iomanip>
#include <iostream>
#include <random>

using namespace evbulut;

namespace {
double runTransfer(QCoreApplication& app,
                   const QString& srcFile,
                   const QString& dstDir,
                   std::size_t bytes,
                   std::uint32_t streams) {
    qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                 .withTargetDirectory(dstDir)
                                 .withTransferPort(0)
                                 .withDiscoveryEnabled(false)
                                 .withCompressionEnabled(false)
                                 .withDeltaDedupEnabled(false)
                                 .withMaxParallelStreams(streams));
    qt::EvBulutNode sender(qt::NodeConfig::defaults()
                               .withTransferPort(0)
                               .withDiscoveryEnabled(false)
                               .withCompressionEnabled(false)
                               .withMaxParallelStreams(streams));
    (void)receiver.start();
    (void)sender.start();

    bool rxDone = false;
    bool txDone = false;
    bool failed = false;

    QObject::connect(&receiver, &qt::EvBulutNode::incomingOffer,
                     [&](qt::IncomingTransfer* offer) {
                         auto* h = offer->acceptToDirectory(dstDir);
                         QObject::connect(h, &qt::TransferHandle::completed, [&]() { rxDone = true; });
                         QObject::connect(h, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });
                     });

    const auto t0 = std::chrono::steady_clock::now();
    auto* tx = sender.sendFileToEndpoint("127.0.0.1", receiver.listeningPort(), srcFile);
    QObject::connect(tx, &qt::TransferHandle::completed, [&]() { txDone = true; });
    QObject::connect(tx, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });

    QElapsedTimer timeout;
    timeout.start();
    while ((!rxDone || !txDone) && !failed && timeout.elapsed() < 30'000) {
        app.processEvents(QEventLoop::AllEvents, 1);
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double sec = std::chrono::duration<double>(t1 - t0).count();
    return failed ? 0.0 : (static_cast<double>(bytes) / (1024.0 * 1024.0)) / sec;
}
} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    constexpr std::size_t kSizeBytes = 32ULL * 1024ULL * 1024ULL; // 32 MiB
    QByteArray data(static_cast<qsizetype>(kSizeBytes), Qt::Uninitialized);
    std::mt19937 rng(42);
    std::uniform_int_distribution<int> dist(0, 255);
    for (qsizetype i = 0; i < data.size(); ++i) data[i] = static_cast<char>(dist(rng));

    const QString srcPath = srcDir.filePath("bench_32mb.bin");
    QFile f(srcPath);
    if (!f.open(QIODevice::WriteOnly)) return 1;
    f.write(data);
    f.close();

    std::cout << std::fixed << std::setprecision(1);
    std::cout << "EvBulut Multi-Stream Loopback Benchmark (32 MiB encrypted + Merkle verified)\n";
    for (const std::uint32_t s : {1U, 4U, 8U}) {
        const double mbps = runTransfer(app, srcPath, dstDir.path(), kSizeBytes, s);
        std::cout << "  " << s << " stream(s) : " << mbps << " MiB/s\n";
    }
    return 0;
}
