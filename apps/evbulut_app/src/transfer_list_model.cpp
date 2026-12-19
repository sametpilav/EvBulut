#include "transfer_list_model.hpp"

#include "format_utils.hpp"

#include <algorithm>

namespace evbulut::app {

TransferListModel::TransferListModel(QObject* parent) : QAbstractListModel(parent) {}

int TransferListModel::rowCount(const QModelIndex& parent) const {
    if (parent.isValid()) {
        return 0;
    }
    return static_cast<int>(items_.size());
}

bool TransferListModel::isActiveState(TransferState state) noexcept {
    switch (state) {
        case TransferState::Handshaking:
        case TransferState::Offering:
        case TransferState::NegotiatingDelta:
        case TransferState::Transferring:
        case TransferState::Verifying:
        case TransferState::Committing:
            return true;
        default:
            return false;
    }
}

bool TransferListModel::isFinishedState(TransferState state) noexcept {
    return state == TransferState::Completed ||
           state == TransferState::Cancelled ||
           state == TransferState::Failed;
}

QString TransferListModel::stateDisplayText(const TransferItem& item) {
    switch (item.state) {
        case TransferState::Idle:
        case TransferState::Handshaking:
            return QStringLiteral("Bağlanıyor…");
        case TransferState::Offering:
        case TransferState::NegotiatingDelta:
            return QStringLiteral("Hazırlanıyor…");
        case TransferState::Transferring:
            return item.direction == TransferDirection::Send
                       ? QStringLiteral("Gönderiliyor")
                       : QStringLiteral("Alınıyor");
        case TransferState::Verifying:
        case TransferState::Committing:
            return QStringLiteral("Kaydediliyor…");
        case TransferState::Paused:
            return QStringLiteral("Duraklatıldı");
        case TransferState::Completed:
            return item.direction == TransferDirection::Send
                       ? QStringLiteral("Gönderildi")
                       : QStringLiteral("Kaydedildi");
        case TransferState::Cancelled:
            return QStringLiteral("İptal edildi");
        case TransferState::Failed:
            return QStringLiteral("Tamamlanamadı");
    }
    return QString{};
}

QString TransferListModel::detailDisplayText(const TransferItem& item) {
    if (item.state == TransferState::Failed) {
        return item.errorMessage.isEmpty() ? QStringLiteral("Bağlantı kesildi") : item.errorMessage;
    }
    if (item.state == TransferState::Completed) {
        return item.bytesTotal > 0 ? formatByteSize(item.bytesTotal) : stateDisplayText(item);
    }
    if (item.state == TransferState::Cancelled) {
        return QStringLiteral("İptal edildi");
    }

    QStringList parts;
    if (item.bytesTotal > 0) {
        parts.append(QStringLiteral("%1 / %2")
                         .arg(formatByteSize(item.bytesTransferred),
                              formatByteSize(item.bytesTotal)));
    }
    if (item.state == TransferState::Transferring) {
        const QString spd = formatSpeed(item.throughputBytesPerSec);
        if (!spd.isEmpty()) {
            parts.append(spd);
        }
        const QString eta = formatEta(item.etaSeconds);
        if (!eta.isEmpty()) {
            parts.append(eta);
        }
    }
    return parts.isEmpty() ? stateDisplayText(item) : parts.join(QStringLiteral(" · "));
}

QVariant TransferListModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= static_cast<int>(items_.size())) {
        return {};
    }
    const TransferItem& item = items_[static_cast<std::size_t>(index.row())];
    switch (role) {
        case TransferIdRole:
            return item.transferId;
        case NameRole:
            return item.name;
        case DirectionRole:
            return item.direction == TransferDirection::Send
                       ? QStringLiteral("send")
                       : QStringLiteral("receive");
        case StateTextRole:
            return stateDisplayText(item);
        case RatioRole:
            return std::clamp(item.ratio, 0.0, 1.0);
        case BytesTransferredRole:
            return static_cast<qulonglong>(item.bytesTransferred);
        case BytesTotalRole:
            return static_cast<qulonglong>(item.bytesTotal);
        case FormattedDetailRole:
            return detailDisplayText(item);
        case CanPauseRole:
            return item.state == TransferState::Transferring;
        case CanResumeRole:
            return item.state == TransferState::Paused;
        case CanCancelRole:
            return isActiveState(item.state) || item.state == TransferState::Paused;
        case IsCompletedRole:
            return item.state == TransferState::Completed;
        case IsFailedRole:
            return item.state == TransferState::Failed;
        case IsFinishedRole:
            return isFinishedState(item.state);
        case ErrorRole:
            return item.errorMessage;
        default:
            return {};
    }
}

QHash<int, QByteArray> TransferListModel::roleNames() const {
    return {
        {TransferIdRole, "transferId"},
        {NameRole, "name"},
        {DirectionRole, "direction"},
        {StateTextRole, "stateText"},
        {RatioRole, "ratio"},
        {BytesTransferredRole, "bytesTransferred"},
        {BytesTotalRole, "bytesTotal"},
        {FormattedDetailRole, "detail"},
        {CanPauseRole, "canPause"},
        {CanResumeRole, "canResume"},
        {CanCancelRole, "canCancel"},
        {IsCompletedRole, "isCompleted"},
        {IsFailedRole, "isFailed"},
        {IsFinishedRole, "isFinished"},
        {ErrorRole, "errorMessage"}
    };
}

int TransferListModel::indexOfTransfer(const QString& transferId) const noexcept {
    for (std::size_t i = 0; i < items_.size(); ++i) {
        if (items_[i].transferId == transferId) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void TransferListModel::upsertTransfer(const TransferItem& item) {
    const int idx = indexOfTransfer(item.transferId);
    if (idx >= 0) {
        items_[static_cast<std::size_t>(idx)] = item;
        const QModelIndex mIdx = index(idx, 0);
        emit dataChanged(mIdx, mIdx);
        return;
    }
    beginInsertRows(QModelIndex(), 0, 0);
    items_.insert(items_.begin(), item);
    endInsertRows();
    emit countChanged();
}

void TransferListModel::updateProgress(const QString& transferId, const TransferProgress& progress) {
    const int idx = indexOfTransfer(transferId);
    if (idx < 0) {
        return;
    }
    auto& item = items_[static_cast<std::size_t>(idx)];
    item.bytesTransferred = progress.bytesTransferred;
    item.bytesTotal = progress.bytesTotal;
    item.ratio = std::clamp(progress.completionRatio, 0.0, 1.0);
    item.throughputBytesPerSec = progress.throughputBytesPerSec;
    item.etaSeconds = progress.eta.count();
    const QModelIndex mIdx = index(idx, 0);
    emit dataChanged(mIdx, mIdx,
                     {RatioRole, BytesTransferredRole, BytesTotalRole, FormattedDetailRole});
}

void TransferListModel::updateState(const QString& transferId, TransferState state) {
    const int idx = indexOfTransfer(transferId);
    if (idx < 0) {
        return;
    }
    auto& item = items_[static_cast<std::size_t>(idx)];
    if (item.state == state) {
        return;
    }
    item.state = state;
    if (state == TransferState::Completed) {
        item.ratio = 1.0;
        item.bytesTransferred = item.bytesTotal;
        item.etaSeconds = 0;
        item.throughputBytesPerSec = 0.0;
    }
    const QModelIndex mIdx = index(idx, 0);
    emit dataChanged(mIdx, mIdx);
}

void TransferListModel::setError(const QString& transferId, const QString& message) {
    const int idx = indexOfTransfer(transferId);
    if (idx < 0) {
        return;
    }
    auto& item = items_[static_cast<std::size_t>(idx)];
    item.state = TransferState::Failed;
    item.errorMessage = message;
    item.throughputBytesPerSec = 0.0;
    item.etaSeconds = 0;
    const QModelIndex mIdx = index(idx, 0);
    emit dataChanged(mIdx, mIdx);
}

void TransferListModel::dismissTransfer(const QString& transferId) {
    const int idx = indexOfTransfer(transferId);
    if (idx < 0) {
        return;
    }
    beginRemoveRows(QModelIndex(), idx, idx);
    items_.erase(items_.begin() + idx);
    endRemoveRows();
    emit countChanged();
}

void TransferListModel::clearFinished() {
    for (int i = static_cast<int>(items_.size()) - 1; i >= 0; --i) {
        if (isFinishedState(items_[static_cast<std::size_t>(i)].state)) {
            beginRemoveRows(QModelIndex(), i, i);
            items_.erase(items_.begin() + i);
            endRemoveRows();
        }
    }
    emit countChanged();
}

} // namespace evbulut::app
