#include "hub_server.hpp"

#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>

#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace evbulut;

namespace {

std::filesystem::path toFsPath(const QString& s) {
#if defined(_WIN32)
    return std::filesystem::path(s.toStdWString());
#else
    const QByteArray u = s.toUtf8();
    return std::filesystem::path(std::string(u.constData(), static_cast<std::size_t>(u.size())));
#endif
}

int runServe(QCoreApplication& app, const QStringList& args) {
    QCommandLineParser p;
    p.setApplicationDescription("Run EvBulut Hub headless home sync server.");
    QCommandLineOption dataOpt("data", "Hub data directory.", "path", "./hub_data");
    QCommandLineOption portOpt("port", "TCP listening port.", "port",
                               QString::number(ProtocolConstants::kDefaultTransferPort));
    QCommandLineOption autoPurgeOpt("auto-purge-trash",
                                    "Enable automatic purging of expired tombstones (default: OFF).");
    QCommandLineOption trashDaysOpt("trash-days", "Trash retention window in days.", "days",
                                    QString::number(SyncConstants::kDefaultTrashRetentionDays));
    p.addOption(dataOpt);
    p.addOption(portOpt);
    p.addOption(autoPurgeOpt);
    p.addOption(trashDaysOpt);
    p.addHelpOption();
    p.process(args);

    hub::HubConfig cfg{};
    cfg.dataDirectory = toFsPath(p.value(dataOpt));
    cfg.port = static_cast<std::uint16_t>(p.value(portOpt).toUShort());
    cfg.autoPurgeTrash = p.isSet(autoPurgeOpt);
    cfg.trashRetentionDays = static_cast<std::uint32_t>(std::max(1, p.value(trashDaysOpt).toInt()));

    hub::HubServer server(cfg);
    auto startRes = server.start();
    if (!startRes) {
        std::cerr << "Error starting evbulut_hub: " << startRes.error().message << '\n';
        return 1;
    }

    std::cout << "EvBulut Hub listening on port " << server.listeningPort()
              << " (data=" << cfg.dataDirectory.string()
              << ", autoPurgeTrash=" << (cfg.autoPurgeTrash ? "true" : "false")
              << ", trashDays=" << cfg.trashRetentionDays << ")\n" << std::flush;

    std::signal(SIGINT, [](int) { QCoreApplication::quit(); });
    std::signal(SIGTERM, [](int) { QCoreApplication::quit(); });
    return app.exec();
}

int runPair(const QStringList& args) {
    QCommandLineParser p;
    QCommandLineOption dataOpt("data", "Hub data directory.", "path", "./hub_data");
    QCommandLineOption timeoutOpt("timeout", "Pairing window duration in seconds.", "sec",
                                  QString::number(SyncConstants::kPairingWindowSec));
    p.addOption(dataOpt);
    p.addOption(timeoutOpt);
    p.addHelpOption();
    p.process(args);

    const std::filesystem::path dataDir = toFsPath(p.value(dataOpt));
    const std::int64_t timeoutSec = std::max(5, p.value(timeoutOpt).toInt());
    const std::int64_t untilMs = QDateTime::currentMSecsSinceEpoch() + (timeoutSec * 1000LL);
    std::error_code ec;
    std::filesystem::create_directories(dataDir, ec);
    std::ofstream out(dataDir / "pairing.until", std::ios::trunc);
    if (!out.is_open()) {
        std::cerr << "Error: cannot open pairing.until in " << dataDir.string() << '\n';
        return 1;
    }
    out << untilMs << '\n';
    std::cout << "Pairing window open for " << timeoutSec << " seconds.\n";
    return 0;
}

int runDevices(const QStringList& args) {
    QCommandLineParser p;
    QCommandLineOption dataOpt("data", "Hub data directory.", "path", "./hub_data");
    p.addOption(dataOpt);
    p.addPositionalArgument("action", "list or revoke");
    p.addPositionalArgument("peerId", "Peer ID to revoke.");
    p.addHelpOption();
    p.process(args);

    hub::HubConfig cfg{};
    cfg.dataDirectory = toFsPath(p.value(dataOpt));
    hub::HubServer hub(cfg);
    auto loadRes = hub.loadDevices();
    if (!loadRes) {
        std::cerr << "Error: " << loadRes.error().message << '\n';
        return 1;
    }
    const auto pos = p.positionalArguments();
    if (!pos.isEmpty() && pos.front() == "revoke" && pos.size() >= 2) {
        auto rev = hub.revokeDevice(pos.at(1).toStdString());
        if (!rev) {
            std::cerr << "Error: " << rev.error().message << '\n';
            return 1;
        }
        std::cout << "Revoked device: " << pos.at(1).toStdString() << '\n';
        return 0;
    }
    for (const auto& d : hub.pairedDevices()) {
        std::cout << d.peerId << "  " << d.label << '\n';
    }
    return 0;
}

int runGc(const QStringList& args) {
    QCommandLineParser p;
    QCommandLineOption dataOpt("data", "Hub data directory.", "path", "./hub_data");
    QCommandLineOption dryRunOpt("dry-run", "Report reclaimable blobs without deleting.");
    QCommandLineOption autoPurgeOpt("auto-purge-trash", "Purge tombstones older than trash-days.");
    QCommandLineOption trashDaysOpt("trash-days", "Trash retention window in days.", "days",
                                    QString::number(SyncConstants::kDefaultTrashRetentionDays));
    p.addOption(dataOpt);
    p.addOption(dryRunOpt);
    p.addOption(autoPurgeOpt);
    p.addOption(trashDaysOpt);
    p.addHelpOption();
    p.process(args);

    hub::HubConfig cfg{};
    cfg.dataDirectory = toFsPath(p.value(dataOpt));
    cfg.autoPurgeTrash = p.isSet(autoPurgeOpt);
    cfg.trashRetentionDays = static_cast<std::uint32_t>(std::max(1, p.value(trashDaysOpt).toInt()));

    hub::HubServer hub(cfg);
    auto loadRes = hub.catalog().load();
    if (!loadRes) {
        std::cerr << "Error loading catalog: " << loadRes.error().message << '\n';
        return 1;
    }
    auto repRes = hub.runGarbageCollect(p.isSet(dryRunOpt));
    if (!repRes) {
        std::cerr << "GC error: " << repRes.error().message << '\n';
        return 1;
    }
    const auto& r = repRes.value();
    QJsonObject json{
        {"dryRun", p.isSet(dryRunOpt)},
        {"autoPurgeTrash", cfg.autoPurgeTrash},
        {"blobsScanned", static_cast<qint64>(r.blobsScanned)},
        {"blobsMarkedLive", static_cast<qint64>(r.blobsMarkedLive)},
        {"blobsSkippedGrace", static_cast<qint64>(r.blobsSkippedGrace)},
        {"blobsDeleted", static_cast<qint64>(r.blobsDeleted)},
        {"bytesReclaimed", static_cast<qint64>(r.bytesReclaimed)},
        {"expiredTombstonesPurged", static_cast<qint64>(r.expiredTombstonesPurged)}
    };
    std::cout << QJsonDocument(json).toJson(QJsonDocument::Compact).constData() << '\n';
    return 0;
}

int runRestore(const QStringList& args) {
    QCommandLineParser p;
    QCommandLineOption dataOpt("data", "Hub data directory.", "path", "./hub_data");
    p.addOption(dataOpt);
    p.addPositionalArgument("path", "Relative path to restore from tombstone.");
    p.addHelpOption();
    p.process(args);
    const auto pos = p.positionalArguments();
    if (pos.isEmpty()) {
        p.showHelp(1);
    }

    hub::HubConfig cfg{};
    cfg.dataDirectory = toFsPath(p.value(dataOpt));
    hub::HubServer hub(cfg);
    if (!hub.catalog().load()) {
        std::cerr << "Error loading catalog\n";
        return 1;
    }
    auto res = hub.restorePath(pos.front().toStdString());
    if (!res) {
        std::cerr << "Restore failed: " << res.error().message << '\n';
        return 1;
    }
    std::cout << "Restored: " << res.value().normalizedPath << '\n';
    return 0;
}

int runStatus(const QStringList& args) {
    QCommandLineParser p;
    QCommandLineOption dataOpt("data", "Hub data directory.", "path", "./hub_data");
    QCommandLineOption jsonOpt("json", "Emit JSON status.");
    p.addOption(dataOpt);
    p.addOption(jsonOpt);
    p.addHelpOption();
    p.process(args);

    const std::filesystem::path statusPath = toFsPath(p.value(dataOpt)) / "status.json";
    std::ifstream in(statusPath, std::ios::binary);
    if (!in.is_open()) {
        std::cerr << "Status file not found at " << statusPath.string() << '\n';
        return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::cout << text << '\n';
    return 0;
}

} // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    app.setApplicationName("evbulut_hub");
    app.setApplicationVersion("0.1.0");

    const QStringList allArgs = app.arguments();
    if (allArgs.size() < 2) {
        std::cout << "Usage: evbulut_hub <serve|pair|devices|gc|restore|status> [options]\n";
        return 1;
    }
    const QString cmd = allArgs.at(1);
    QStringList subArgs;
    subArgs.push_back(allArgs.at(0) + " " + cmd);
    for (int i = 2; i < allArgs.size(); ++i) {
        subArgs.push_back(allArgs.at(i));
    }

    if (cmd == "serve") return runServe(app, subArgs);
    if (cmd == "pair") return runPair(subArgs);
    if (cmd == "devices") return runDevices(subArgs);
    if (cmd == "gc") return runGc(subArgs);
    if (cmd == "restore") return runRestore(subArgs);
    if (cmd == "status") return runStatus(subArgs);

    std::cerr << "Unknown subcommand: " << cmd.toStdString() << '\n';
    return 1;
}
