#include "app_settings.hpp"
#include "format_utils.hpp"
#include "peer_list_model.hpp"
#include "transfer_list_model.hpp"

#include <QDir>
#include <QTemporaryDir>
#include <QUrl>

#include <gtest/gtest.h>

using evbulut::Seconds;
using evbulut::TransferProgress;
using evbulut::TransferState;
using evbulut::app::AppSettings;
using evbulut::app::PeerEntry;
using evbulut::app::PeerListModel;
using evbulut::app::TransferDirection;
using evbulut::app::TransferItem;
using evbulut::app::TransferListModel;
using evbulut::app::TrustStatus;

TEST(AppModelsTest, PeerListModelSortUpdateTrustRemove) {
    PeerListModel model;
    EXPECT_EQ(model.rowCount(), 0);

    PeerEntry zeta{};
    zeta.peerId = QStringLiteral("2222");
    zeta.displayName = QStringLiteral("Zeta");
    zeta.platform = QStringLiteral("windows");
    zeta.trustStatus = TrustStatus::Unknown;
    model.upsertPeer(zeta);

    PeerEntry alpha{};
    alpha.peerId = QStringLiteral("1111");
    alpha.displayName = QStringLiteral("alpha");
    alpha.platform = QStringLiteral("macos");
    alpha.trustStatus = TrustStatus::Unknown;
    model.upsertPeer(alpha);

    ASSERT_EQ(model.rowCount(), 2);
    EXPECT_EQ(model.data(model.index(0, 0), PeerListModel::NameRole).toString(), QStringLiteral("alpha"));
    EXPECT_EQ(model.data(model.index(1, 0), PeerListModel::NameRole).toString(), QStringLiteral("Zeta"));

    model.setTrustStatus(QStringLiteral("1111"), TrustStatus::Trusted);
    EXPECT_EQ(model.data(model.index(0, 0), PeerListModel::TrustStatusRole).toInt(),
              static_cast<int>(TrustStatus::Trusted));

    model.setTrustStatus(QStringLiteral("1111"), TrustStatus::KeyChanged);
    EXPECT_EQ(model.data(model.index(0, 0), PeerListModel::TrustStatusRole).toInt(),
              static_cast<int>(TrustStatus::KeyChanged));

    model.removePeer(QStringLiteral("2222"));
    EXPECT_EQ(model.rowCount(), 1);
    EXPECT_FALSE(model.findPeer(QStringLiteral("2222")).has_value());
    EXPECT_TRUE(model.findPeer(QStringLiteral("1111")).has_value());

    model.clear();
    EXPECT_EQ(model.rowCount(), 0);
}

TEST(AppModelsTest, TransferListModelLifecycleAndDismiss) {
    TransferListModel model;
    EXPECT_FALSE(model.hasItems());

    TransferItem tx{};
    tx.transferId = QStringLiteral("tx-1");
    tx.name = QStringLiteral("video.mp4");
    tx.direction = TransferDirection::Receive;
    tx.state = TransferState::Transferring;
    tx.bytesTotal = 1000U;
    model.upsertTransfer(tx);

    EXPECT_TRUE(model.hasItems());
    EXPECT_TRUE(model.data(model.index(0, 0), TransferListModel::CanPauseRole).toBool());
    EXPECT_FALSE(model.data(model.index(0, 0), TransferListModel::CanResumeRole).toBool());
    EXPECT_TRUE(model.data(model.index(0, 0), TransferListModel::CanCancelRole).toBool());

    TransferProgress p{};
    p.bytesTransferred = 500U;
    p.bytesTotal = 1000U;
    p.completionRatio = 0.5;
    p.throughputBytesPerSec = 50.0 * 1024.0 * 1024.0;
    p.eta = Seconds{12};
    model.updateProgress(QStringLiteral("tx-1"), p);
    EXPECT_DOUBLE_EQ(model.data(model.index(0, 0), TransferListModel::RatioRole).toDouble(), 0.5);

    model.updateState(QStringLiteral("tx-1"), TransferState::Paused);
    EXPECT_FALSE(model.data(model.index(0, 0), TransferListModel::CanPauseRole).toBool());
    EXPECT_TRUE(model.data(model.index(0, 0), TransferListModel::CanResumeRole).toBool());

    model.updateState(QStringLiteral("tx-1"), TransferState::Completed);
    EXPECT_TRUE(model.data(model.index(0, 0), TransferListModel::IsCompletedRole).toBool());
    EXPECT_TRUE(model.data(model.index(0, 0), TransferListModel::IsFinishedRole).toBool());
    EXPECT_DOUBLE_EQ(model.data(model.index(0, 0), TransferListModel::RatioRole).toDouble(), 1.0);

    model.dismissTransfer(QStringLiteral("tx-1"));
    EXPECT_FALSE(model.hasItems());
}

TEST(AppModelsTest, AppSettingsMinimalDefaultsAndPersistence) {
    QTemporaryDir tmp;
    ASSERT_TRUE(tmp.isValid());
    const QString cfgPath = QDir(tmp.path()).filePath(QStringLiteral("settings.json"));
    const QString targetDir = QDir(tmp.path()).filePath(QStringLiteral("Inbox"));

    AppSettings settings(cfgPath);
    ASSERT_TRUE(settings.load().hasValue());
    EXPECT_FALSE(settings.deviceName().isEmpty());
    EXPECT_FALSE(settings.targetDirectory().isEmpty());

    settings.setDeviceName(QStringLiteral("Salon-Bilgisayar"));
    settings.setTargetDirectoryFromUrl(QUrl::fromLocalFile(targetDir));

    AppSettings reloaded(cfgPath);
    ASSERT_TRUE(reloaded.load().hasValue());
    EXPECT_EQ(reloaded.deviceName(), QStringLiteral("Salon-Bilgisayar"));
    EXPECT_EQ(reloaded.targetDirectory(), QDir::cleanPath(targetDir));
}

TEST(AppModelsTest, FormatUtilsProducesReadableStrings) {
    EXPECT_EQ(evbulut::app::formatVerificationCode(QStringLiteral("482910")), QStringLiteral("482 910"));
    EXPECT_EQ(evbulut::app::formatEta(45), QStringLiteral("45 sn kaldı"));
    EXPECT_EQ(evbulut::app::formatEta(125), QStringLiteral("2 dk 5 sn kaldı"));
    EXPECT_EQ(evbulut::app::formatByteSize(512), QStringLiteral("512 B"));
}
