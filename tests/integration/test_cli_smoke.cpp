#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>

#include <gtest/gtest.h>

TEST(CliSmoke, BenchOutputsValidNdjsonAndPositiveThroughput) {
    int argc = 1;
    char arg0[] = "test_cli_smoke";
    char* argv[] = {arg0, nullptr};
    QCoreApplication app(argc, argv);

    QProcess proc;
    proc.start(QStringLiteral(EVBULUT_CLI_PATH),
               {"bench", "--size-mb", "4", "--streams", "1,4", "--json"});
    ASSERT_TRUE(proc.waitForStarted(5000));
    ASSERT_TRUE(proc.waitForFinished(30'000));
    EXPECT_EQ(proc.exitCode(), 0);

    const QByteArray stdoutBytes = proc.readAllStandardOutput();
    const QList<QByteArray> lines = stdoutBytes.split('\n');
    int benchEvents = 0;
    for (const auto& line : lines) {
        if (line.trimmed().isEmpty()) continue;
        QJsonParseError err{};
        const auto doc = QJsonDocument::fromJson(line.trimmed(), &err);
        ASSERT_EQ(err.error, QJsonParseError::NoError) << line.constData();
        const auto obj = doc.object();
        EXPECT_EQ(obj.value("event").toString(), "bench");
        EXPECT_GT(obj.value("mibPerSec").toDouble(), 0.0);
        ++benchEvents;
    }
    EXPECT_EQ(benchEvents, 2);
}
