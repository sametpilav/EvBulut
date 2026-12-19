#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QAbstractListModel>
#include <QString>

#include <cstdint>
#include <vector>

namespace evbulut::app {

enum class TransferDirection : std::uint8_t {
    Send = 0,
    Receive = 1
};

struct TransferItem {
    QString transferId{};
    QString name{};
    TransferDirection direction{TransferDirection::Send};
    TransferState state{TransferState::Idle};
    double ratio{0.0};
    std::uint64_t bytesTransferred{0};
    std::uint64_t bytesTotal{0};
    double throughputBytesPerSec{0.0};
    std::int64_t etaSeconds{0};
    QString errorMessage{};
};

class TransferListModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)
    Q_PROPERTY(bool hasItems READ hasItems NOTIFY countChanged)

public:
    enum Roles {
        TransferIdRole = Qt::UserRole + 1,
        NameRole,
        DirectionRole,
        StateTextRole,
        RatioRole,
        BytesTransferredRole,
        BytesTotalRole,
        FormattedDetailRole,
        CanPauseRole,
        CanResumeRole,
        CanCancelRole,
        IsCompletedRole,
        IsFailedRole,
        IsFinishedRole,
        ErrorRole
    };

    explicit TransferListModel(QObject* parent = nullptr);

    [[nodiscard]] int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    [[nodiscard]] QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    [[nodiscard]] QHash<int, QByteArray> roleNames() const override;
    [[nodiscard]] bool hasItems() const noexcept { return !items_.empty(); }

    void upsertTransfer(const TransferItem& item);
    void updateProgress(const QString& transferId, const TransferProgress& progress);
    void updateState(const QString& transferId, TransferState state);
    void setError(const QString& transferId, const QString& message);
    void dismissTransfer(const QString& transferId);
    void clearFinished();

signals:
    void countChanged();

private:
    [[nodiscard]] int indexOfTransfer(const QString& transferId) const noexcept;
    [[nodiscard]] static bool isActiveState(TransferState state) noexcept;
    [[nodiscard]] static bool isFinishedState(TransferState state) noexcept;
    [[nodiscard]] static QString stateDisplayText(const TransferItem& item);
    [[nodiscard]] static QString detailDisplayText(const TransferItem& item);

    std::vector<TransferItem> items_{};
};

} // namespace evbulut::app
