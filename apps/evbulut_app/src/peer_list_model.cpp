#include "peer_list_model.hpp"

#include <algorithm>

namespace evbulut::app {

PeerListModel::PeerListModel(QObject* parent) : QAbstractListModel(parent) {}

int PeerListModel::rowCount(const QModelIndex& parent) const {
    if (parent.isValid()) {
        return 0;
    }
    return static_cast<int>(peers_.size());
}

QVariant PeerListModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= static_cast<int>(peers_.size())) {
        return {};
    }
    const PeerEntry& p = peers_[static_cast<std::size_t>(index.row())];
    switch (role) {
        case PeerIdRole:
            return p.peerId;
        case NameRole:
            return p.displayName;
        case PlatformRole:
            return p.platform;
        case TrustStatusRole:
            return static_cast<int>(p.trustStatus);
        default:
            return {};
    }
}

QHash<int, QByteArray> PeerListModel::roleNames() const {
    return {
        {PeerIdRole, "peerId"},
        {NameRole, "name"},
        {PlatformRole, "platform"},
        {TrustStatusRole, "trustStatus"}
    };
}

int PeerListModel::indexOfPeer(const QString& peerId) const noexcept {
    for (std::size_t i = 0; i < peers_.size(); ++i) {
        if (peers_[i].peerId == peerId) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void PeerListModel::sortAndReset() {
    std::sort(peers_.begin(), peers_.end(), [](const PeerEntry& a, const PeerEntry& b) {
        const int cmp = QString::compare(a.displayName, b.displayName, Qt::CaseInsensitive);
        if (cmp != 0) {
            return cmp < 0;
        }
        return a.peerId < b.peerId;
    });
}

void PeerListModel::upsertPeer(const PeerEntry& entry) {
    const int idx = indexOfPeer(entry.peerId);
    if (idx >= 0) {
        auto& existing = peers_[static_cast<std::size_t>(idx)];
        const bool nameChanged = (existing.displayName != entry.displayName);
        existing = entry;
        if (!nameChanged) {
            const QModelIndex mIdx = index(idx, 0);
            emit dataChanged(mIdx, mIdx);
            return;
        }
        beginResetModel();
        sortAndReset();
        endResetModel();
        return;
    }

    beginResetModel();
    peers_.push_back(entry);
    sortAndReset();
    endResetModel();
    emit countChanged();
}

void PeerListModel::removePeer(const QString& peerId) {
    const int idx = indexOfPeer(peerId);
    if (idx < 0) {
        return;
    }
    beginRemoveRows(QModelIndex(), idx, idx);
    peers_.erase(peers_.begin() + idx);
    endRemoveRows();
    emit countChanged();
}

void PeerListModel::setTrustStatus(const QString& peerId, TrustStatus status) {
    const int idx = indexOfPeer(peerId);
    if (idx < 0) {
        return;
    }
    auto& p = peers_[static_cast<std::size_t>(idx)];
    if (p.trustStatus == status) {
        return;
    }
    p.trustStatus = status;
    const QModelIndex mIdx = index(idx, 0);
    emit dataChanged(mIdx, mIdx, {TrustStatusRole});
}

void PeerListModel::clear() {
    if (peers_.empty()) {
        return;
    }
    beginResetModel();
    peers_.clear();
    endResetModel();
    emit countChanged();
}

std::optional<PeerEntry> PeerListModel::findPeer(const QString& peerId) const {
    const int idx = indexOfPeer(peerId);
    if (idx < 0) {
        return std::nullopt;
    }
    return peers_[static_cast<std::size_t>(idx)];
}

} // namespace evbulut::app
