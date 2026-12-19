#include "evbulut/qt/evbulut_node.hpp"

#include <QChronoTimer>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryDir>
#include <QTextStream>

#include <chrono>
#include <iostream>
#include <random>
#include <vector>

using namespace evbulut;

namespace {

void emitJson(const QJsonObject& obj) {
    std::cout << QJsonDocument(obj).toJson(QJsonDocument::Compact).constData() << '\n' << std::flush;
}

void printProgressBar(const TransferProgress& p) {
    constexpr int kWidth = 24;
    const int filled = static_cast<int>(p.completionRatio * kWidth);
    std::cout << "\r[";
    for (int i = 0; i < kWidth; ++i) {
        std::cout << (i < filled ? '#' : '.');
    }
    const double mibPerSec = p.throughputBytesPerSec / (1024.0 * 1024.0);
    std::cout << "] " << static_cast<int>(p.completionRatio * 100.0) << "% "
              << mibPerSec << " MiB/s ETA " << p.eta.count() << "s" << std::flush;
}

int runDiscover(QCoreApplication& app, const QStringList& args) {
    QCommandLineParser parser;
    parser.setApplicationDescription("Discover EvBulut peers on the local network.");
    QCommandLineOption timeoutOpt("timeout", "Discovery duration in seconds.", "sec", "5");
    QCommandLineOption jsonOpt("json", "Emit NDJSON events.");
    parser.addOption(timeoutOpt);
    parser.addOption(jsonOpt);
    parser.addHelpOption();
    parser.process(args);

    const bool json = parser.isSet(jsonOpt);
    const int timeoutSec = std::max(1, parser.value(timeoutOpt).toInt());

    auto cfg = qt::NodeConfig::defaults()
                   .withDeviceName("EvBulut-CLI")
                   .withTransferPort(0)
                   .withDiscoveryEnabled(true);
    qt::EvBulutNode node(cfg);
    auto startRes = node.start();
    if (!startRes) {
        if (json) {
            emitJson({{"event", "error"}, {"message", QString::fromStdString(startRes.error().message)}});
        } else {
            std::cerr << "Error: " << startRes.error().message << '\n';
        }
        return 1;
    }

    QObject::connect(&node, &qt::EvBulutNode::peerDiscovered, [&](const PeerInfo& peer) {
        if (json) {
            emitJson({
                {"event", "discovered"},
                {"peerId", QString::fromStdString(peer.peerId)},
                {"name", QString::fromStdString(peer.displayName)},
                {"address", QString::fromStdString(peer.address)},
                {"port", static_cast<int>(peer.transferPort)},
                {"platform", QString::fromStdString(peer.platform)}
            });
        } else {
            std::cout << peer.displayName << " (" << peer.platform << ") "
                      << peer.address << ":" << peer.transferPort
                      << " [id=" << peer.peerId << "]\n";
        }
    });

    QChronoTimer stopTimer;
    stopTimer.setSingleShot(true);
    stopTimer.setInterval(std::chrono::seconds(timeoutSec));
    QObject::connect(&stopTimer, &QChronoTimer::timeout, &app, &QCoreApplication::quit);
    stopTimer.start();
    return app.exec();
}

int runSend(QCoreApplication& app, const QStringList& args) {
    QCommandLineParser parser;
    parser.setApplicationDescription("Send a file or folder via EvBulut (EBP/1).");
    parser.addPositionalArgument("path", "File or directory to send.");
    QCommandLineOption toOpt("to", "Target host:port endpoint.", "host:port");
    QCommandLineOption streamsOpt("streams", "Maximum parallel TCP streams (1..16).", "count",
                                  QString::number(MultiStreamConstants::kDefaultMaxParallelStreams));
    QCommandLineOption retriesOpt("retries", "Maximum auto-reconnect attempts on transient TCP drops.", "count",
                                  QString::number(ReconnectConstants::kDefaultMaxAttempts));
    QCommandLineOption noCompressOpt("no-compress", "Disable adaptive Zstd compression.");
    QCommandLineOption noDedupOpt("no-dedup", "Disable local delta deduplication.");
    QCommandLineOption verifyHashOpt("verify-hash", "Compute and emit source file SHA-256 on completion.");
    QCommandLineOption jsonOpt("json", "Emit NDJSON events.");
    parser.addOption(toOpt);
    parser.addOption(streamsOpt);
    parser.addOption(retriesOpt);
    parser.addOption(noCompressOpt);
    parser.addOption(noDedupOpt);
    parser.addOption(verifyHashOpt);
    parser.addOption(jsonOpt);
    parser.addHelpOption();
    parser.process(args);

    const auto pos = parser.positionalArguments();
    if (pos.isEmpty() || !parser.isSet(toOpt)) {
        parser.showHelp(1);
    }

    const QString endpoint = parser.value(toOpt);
    const qsizetype colon = endpoint.lastIndexOf(':');
    if (colon <= 0) {
        std::cerr << "Error: --to must be in host:port format\n";
        return 1;
    }
    const QString host = endpoint.left(colon);
    bool portOk = false;
    const quint16 port = endpoint.mid(colon + 1).toUShort(&portOk);
    if (!portOk || port == 0) {
        std::cerr << "Error: invalid port in --to\n";
        return 1;
    }

    const bool json = parser.isSet(jsonOpt);
    const bool verifyHash = parser.isSet(verifyHashOpt);
    const std::uint32_t streams = static_cast<std::uint32_t>(std::max(1, parser.value(streamsOpt).toInt()));
    const std::uint32_t retries = static_cast<std::uint32_t>(std::max(0, parser.value(retriesOpt).toInt()));

    auto cfg = qt::NodeConfig::defaults()
                   .withDeviceName("EvBulut-CLI-Sender")
                   .withTransferPort(0)
                   .withDiscoveryEnabled(false)
                   .withCompressionEnabled(!parser.isSet(noCompressOpt))
                   .withDeltaDedupEnabled(!parser.isSet(noDedupOpt))
                   .withMaxParallelStreams(streams)
                   .withAutoReconnect(retries > 0U, retries);

    qt::EvBulutNode node(cfg);
    auto startRes = node.start();
    if (!startRes) {
        std::cerr << "Error: " << startRes.error().message << '\n';
        return 1;
    }

    int exitCode = 0;
    const QString sendPath = pos.front();
    const auto tStart = std::chrono::steady_clock::now();
    std::uint64_t lastTotalBytes = 0;
    std::uint64_t lastDedupBytes = 0;
    auto* tx = node.sendPathToEndpoint(host, port, sendPath);
    QObject::connect(tx, &qt::TransferHandle::verificationCodeReady, [&](const QString& code) {
        if (json) {
            emitJson({{"event", "sas"}, {"code", code}});
        } else {
            std::cout << "SAS verification code: " << code.toStdString() << '\n';
        }
    });
    QObject::connect(tx, &qt::TransferHandle::reconnecting,
                     [&](std::uint32_t attempt, std::uint32_t delayMs, const QString& reason) {
                         if (json) {
                             emitJson({
                                 {"event", "reconnect"},
                                 {"attempt", static_cast<int>(attempt)},
                                 {"delayMs", static_cast<int>(delayMs)},
                                 {"reason", reason}
                             });
                         } else {
                             std::cerr << "\nConnection dropped (" << reason.toStdString()
                                       << "); retry " << attempt << " in " << delayMs << " ms...\n";
                         }
                     });
    QObject::connect(tx, &qt::TransferHandle::progressChanged, [&](const TransferProgress& p) {
        lastTotalBytes = std::max(lastTotalBytes, p.bytesTotal);
        lastDedupBytes = std::max(lastDedupBytes, p.bytesDeduplicated);
        if (json) {
            emitJson({
                {"event", "progress"},
                {"bytesTransferred", static_cast<qint64>(p.bytesTransferred)},
                {"bytesTotal", static_cast<qint64>(p.bytesTotal)},
                {"bytesDeduplicated", static_cast<qint64>(p.bytesDeduplicated)},
                {"ratio", p.completionRatio},
                {"bytesPerSec", p.throughputBytesPerSec}
            });
        } else {
            printProgressBar(p);
        }
    });
    QObject::connect(tx, &qt::TransferHandle::completed, [&]() {
        const auto tEnd = std::chrono::steady_clock::now();
        const double elapsedSec = std::max(1e-6, std::chrono::duration<double>(tEnd - tStart).count());
        const double mibPerSec = (static_cast<double>(lastTotalBytes) / (1024.0 * 1024.0)) / elapsedSec;
        QString sha256Hex;
        if (verifyHash && QFileInfo(sendPath).isFile()) {
            QFile hf(sendPath);
            if (hf.open(QIODevice::ReadOnly)) {
                QCryptographicHash h(QCryptographicHash::Sha256);
                if (h.addData(&hf)) {
                    sha256Hex = QString::fromLatin1(h.result().toHex());
                }
            }
        }
        if (json) {
            QJsonObject ev{
                {"event", "completed"},
                {"bytesTotal", static_cast<qint64>(lastTotalBytes)},
                {"bytesDeduplicated", static_cast<qint64>(lastDedupBytes)},
                {"elapsedSec", elapsedSec},
                {"mibPerSec", mibPerSec}
            };
            if (!sha256Hex.isEmpty()) {
                ev.insert("sha256", sha256Hex);
            }
            emitJson(ev);
        } else {
            std::cout << "\nTransfer completed successfully (" << mibPerSec << " MiB/s, "
                      << elapsedSec << " s, resumed/dedup=" << lastDedupBytes << " B).\n";
            if (!sha256Hex.isEmpty()) {
                std::cout << "SHA-256: " << sha256Hex.toStdString() << '\n';
            }
        }
        app.quit();
    });
    QObject::connect(tx, &qt::TransferHandle::failed, [&](const QString& reason) {
        exitCode = 1;
        if (json) {
            emitJson({{"event", "error"}, {"message", reason}});
        } else {
            std::cerr << "\nTransfer failed: " << reason.toStdString() << '\n';
        }
        app.quit();
    });

    (void)app.exec();
    return exitCode;
}

int runRecv(QCoreApplication& app, const QStringList& args) {
    QCommandLineParser parser;
    parser.setApplicationDescription("Receive files or folders via EvBulut (EBP/1).");
    QCommandLineOption dirOpt("dir", "Destination directory.", "path", ".");
    QCommandLineOption portOpt("port", "TCP listening port.", "port",
                               QString::number(ProtocolConstants::kDefaultTransferPort));
    QCommandLineOption autoAcceptOpt("auto-accept", "Accept incoming offers without prompting.");
    QCommandLineOption noDedupOpt("no-dedup", "Disable local delta deduplication.");
    QCommandLineOption jsonOpt("json", "Emit NDJSON events.");
    parser.addOption(dirOpt);
    parser.addOption(portOpt);
    parser.addOption(autoAcceptOpt);
    parser.addOption(noDedupOpt);
    parser.addOption(jsonOpt);
    parser.addHelpOption();
    parser.process(args);

    const bool json = parser.isSet(jsonOpt);
    const bool autoAccept = parser.isSet(autoAcceptOpt);
    const QString targetDir = parser.value(dirOpt);
    const std::uint16_t port = static_cast<std::uint16_t>(parser.value(portOpt).toUShort());

    auto cfg = qt::NodeConfig::defaults()
                   .withDeviceName("EvBulut-CLI-Receiver")
                   .withTargetDirectory(targetDir)
                   .withTransferPort(port)
                   .withDiscoveryEnabled(false)
                   .withDeltaDedupEnabled(!parser.isSet(noDedupOpt));

    qt::EvBulutNode node(cfg);
    auto startRes = node.start();
    if (!startRes) {
        std::cerr << "Error: " << startRes.error().message << '\n';
        return 1;
    }

    if (json) {
        emitJson({{"event", "listening"}, {"port", static_cast<int>(node.listeningPort())}});
    } else {
        std::cout << "Listening on port " << node.listeningPort()
                  << " -> " << targetDir.toStdString() << '\n';
    }

    QObject::connect(&node, &qt::EvBulutNode::incomingOffer, [&](qt::IncomingTransfer* offer) {
        if (json) {
            emitJson({
                {"event", "offer"},
                {"id", offer->transferId()},
                {"path", offer->relativePath()},
                {"bytes", static_cast<qint64>(offer->totalBytes())},
                {"sas", offer->verificationCode()}
            });
        } else {
            std::cout << "Incoming offer: " << offer->relativePath().toStdString()
                      << " (" << offer->totalBytes() << " bytes), SAS="
                      << offer->verificationCode().toStdString() << '\n';
        }

        bool accepted = autoAccept;
        if (!autoAccept) {
            std::cout << "Accept transfer? [y/N]: " << std::flush;
            std::string answer;
            std::getline(std::cin, answer);
            accepted = (!answer.empty() && (answer[0] == 'y' || answer[0] == 'Y'));
        }

        if (!accepted) {
            offer->reject();
            if (json) emitJson({{"event", "rejected"}});
            return;
        }

        auto* h = offer->acceptToDirectory(targetDir);
        if (!h) {
            return;
        }
        QObject::connect(h, &qt::TransferHandle::completed, [&, json]() {
            if (json) emitJson({{"event", "completed"}});
            else std::cout << "Received successfully.\n";
        });
        QObject::connect(h, &qt::TransferHandle::failed, [&, json](const QString& reason) {
            if (json) emitJson({{"event", "error"}, {"message", reason}});
            else std::cerr << "Receive failed: " << reason.toStdString() << '\n';
        });
    });

    return app.exec();
}

int runBench(QCoreApplication& app, const QStringList& args) {
    QCommandLineParser parser;
    parser.setApplicationDescription("Run self-contained loopback encrypted+Merkle benchmark.");
    QCommandLineOption sizeOpt("size-mb", "Payload size in MiB.", "mb", "32");
    QCommandLineOption streamsOpt("streams", "Comma-separated stream counts.", "list", "1,4,8");
    QCommandLineOption jsonOpt("json", "Emit NDJSON events.");
    parser.addOption(sizeOpt);
    parser.addOption(streamsOpt);
    parser.addOption(jsonOpt);
    parser.addHelpOption();
    parser.process(args);

    const bool json = parser.isSet(jsonOpt);
    const std::size_t sizeMb = static_cast<std::size_t>(std::max(1, parser.value(sizeOpt).toInt()));
    const std::size_t totalBytes = sizeMb * 1024ULL * 1024ULL;

    QStringList streamTokens = parser.value(streamsOpt).split(',', Qt::SkipEmptyParts);
    std::vector<std::uint32_t> streamCounts;
    for (const auto& t : streamTokens) {
        const int v = t.trimmed().toInt();
        if (v > 0) streamCounts.push_back(static_cast<std::uint32_t>(v));
    }
    if (streamCounts.empty()) streamCounts.push_back(1U);

    QTemporaryDir srcDir;
    QTemporaryDir dstDir;
    if (!srcDir.isValid() || !dstDir.isValid()) {
        std::cerr << "Error: failed creating temporary directories\n";
        return 1;
    }

    QByteArray payload(static_cast<qsizetype>(totalBytes), Qt::Uninitialized);
    std::mt19937 rng(2026);
    std::uniform_int_distribution<int> dist(0, 255);
    for (qsizetype i = 0; i < payload.size(); ++i) payload[i] = static_cast<char>(dist(rng));

    const QString srcPath = srcDir.filePath("evbulut_bench.bin");
    QFile f(srcPath);
    if (!f.open(QIODevice::WriteOnly)) return 1;
    f.write(payload);
    f.close();

    if (!json) {
        std::cout << "EvBulut CLI Loopback Benchmark (" << sizeMb << " MiB encrypted + Merkle)\n";
    }

    for (const std::uint32_t streams : streamCounts) {
        qt::EvBulutNode receiver(qt::NodeConfig::defaults()
                                     .withTargetDirectory(dstDir.path())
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
        if (!receiver.start() || !sender.start()) {
            return 1;
        }

        bool rxDone = false;
        bool txDone = false;
        bool failed = false;
        QObject::connect(&receiver, &qt::EvBulutNode::incomingOffer,
                         [&](qt::IncomingTransfer* offer) {
                             auto* h = offer->acceptToDirectory(dstDir.path());
                             QObject::connect(h, &qt::TransferHandle::completed, [&]() { rxDone = true; });
                             QObject::connect(h, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });
                         });

        const auto t0 = std::chrono::steady_clock::now();
        auto* tx = sender.sendFileToEndpoint("127.0.0.1", receiver.listeningPort(), srcPath);
        QObject::connect(tx, &qt::TransferHandle::completed, [&]() { txDone = true; });
        QObject::connect(tx, &qt::TransferHandle::failed, [&](const QString&) { failed = true; });

        QElapsedTimer timeout;
        timeout.start();
        while ((!rxDone || !txDone) && !failed && timeout.elapsed() < 30'000) {
            app.processEvents(QEventLoop::AllEvents, 1);
        }
        const auto t1 = std::chrono::steady_clock::now();
        const double sec = std::max(1e-6, std::chrono::duration<double>(t1 - t0).count());
        const double mibPerSec = failed ? 0.0 : (static_cast<double>(sizeMb) / sec);

        if (failed) {
            if (json) emitJson({{"event", "error"}, {"streams", static_cast<int>(streams)}});
            return 1;
        }
        if (json) {
            emitJson({
                {"event", "bench"},
                {"sizeMb", static_cast<int>(sizeMb)},
                {"streams", static_cast<int>(streams)},
                {"mibPerSec", mibPerSec}
            });
        } else {
            std::cout << "  " << streams << " stream(s): " << mibPerSec << " MiB/s\n";
        }
    }
    return 0;
}

} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName("evbulut_cli");
    app.setApplicationVersion("0.1.0");

    QStringList allArgs = app.arguments();
    if (allArgs.size() < 2) {
        std::cout << "Usage: evbulut_cli <discover|send|recv|bench> [options]\n";
        return 1;
    }

    const QString cmd = allArgs.at(1);
    QStringList subArgs;
    subArgs.push_back(allArgs.at(0) + " " + cmd);
    for (int i = 2; i < allArgs.size(); ++i) {
        subArgs.push_back(allArgs.at(i));
    }

    if (cmd == "discover") return runDiscover(app, subArgs);
    if (cmd == "send") return runSend(app, subArgs);
    if (cmd == "recv") return runRecv(app, subArgs);
    if (cmd == "bench") return runBench(app, subArgs);

    std::cerr << "Unknown subcommand: " << cmd.toStdString()
              << "\nExpected one of: discover, send, recv, bench\n";
    return 1;
}
