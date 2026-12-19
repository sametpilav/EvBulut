#pragma once

#include "trusted_peer_store.hpp"

#include <QAbstractListModel>
#include <QString>

#include <optional>
#include <vector>

namespace evbulut::app {

struct PeerEntry {
    QString peerId{};
    QString displayName{};
    QString platform{};
    TrustStatus trustStatus{TrustStatus::Unknown};
    SignPublicKey identityKey{};
};

class PeerListModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)

public:
    enum Roles {
        PeerIdRole = Qt::UserRole + 1,
        NameRole,
        PlatformRole,
        TrustStatusRole
    };

    explicit PeerListModel(QObject* parent = nullptr);

    [[nodiscard]] int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    [[nodiscard]] QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    [[nodiscard]] QHash<int, QByteArray> roleNames() const override;

    void upsertPeer(const PeerEntry& entry);
    void removePeer(const QString& peerId);
    void setTrustStatus(const QString& peerId, TrustStatus status);
    void clear();

    [[nodiscard]] std::optional<PeerEntry> findPeer(const QString& peerId) const;

signals:
    void countChanged();

private:
    [[nodiscard]] int indexOfPeer(const QString& peerId) const noexcept;
    void sortAndReset();

    std::vector<PeerEntry> peers_{};
};

} // namespace evbulut::app
