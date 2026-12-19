#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QObject>
#include <QString>

#include <functional>

namespace evbulut::qt {

inline constexpr std::size_t kPeerIdPrefixBytes = 8U;

[[nodiscard]] QString peerIdFromPublicKey(const SignPublicKey& publicKey);

class TransferHandle : public QObject {
    Q_OBJECT
public:
    explicit TransferHandle(QString transferId,
                            QString verificationCode = {},
                            QObject* parent = nullptr);

    [[nodiscard]] QString transferId() const noexcept { return transferId_; }
    [[nodiscard]] QString verificationCode() const noexcept { return verificationCode_; }
    [[nodiscard]] TransferState state() const noexcept { return state_; }
    [[nodiscard]] const TransferProgress& progress() const noexcept { return progress_; }

    void setVerificationCode(QString code);
    void setState(TransferState next);
    void setProgress(const TransferProgress& progress);
    void notifyReconnecting(std::uint32_t attempt, std::uint32_t delayMs, const QString& reason);
    void fail(const Error& error);

    void setControlCallbacks(std::function<void()> onPause,
                             std::function<void()> onResume,
                             std::function<void()> onCancel);

public slots:
    void pause();
    void resume();
    void cancel();

signals:
    void stateChanged(evbulut::TransferState state);
    void progressChanged(const evbulut::TransferProgress& progress);
    void verificationCodeReady(const QString& code);
    void reconnecting(std::uint32_t attempt, std::uint32_t delayMs, const QString& reason);
    void completed();
    void failed(const QString& reason);

private:
    QString transferId_;
    QString verificationCode_;
    TransferState state_{TransferState::Idle};
    TransferProgress progress_{};
    std::function<void()> onPause_{};
    std::function<void()> onResume_{};
    std::function<void()> onCancel_{};
};

class IncomingTransfer : public QObject {
    Q_OBJECT
public:
    explicit IncomingTransfer(QString transferId,
                              QString relativePath,
                              std::uint64_t totalBytes,
                              QString verificationCode,
                              std::function<TransferHandle*(const QString& targetDir)> onAccept,
                              std::function<void()> onReject,
                              QObject* parent = nullptr,
                              SignPublicKey senderIdentityKey = {});

    [[nodiscard]] QString transferId() const noexcept { return transferId_; }
    [[nodiscard]] QString relativePath() const noexcept { return relativePath_; }
    [[nodiscard]] std::uint64_t totalBytes() const noexcept { return totalBytes_; }
    [[nodiscard]] QString verificationCode() const noexcept { return verificationCode_; }
    [[nodiscard]] const SignPublicKey& senderIdentityKey() const noexcept { return senderIdentityKey_; }
    [[nodiscard]] QString senderPeerId() const { return senderPeerId_; }

public slots:
    TransferHandle* acceptToDirectory(const QString& targetDir);
    void reject();

private:
    QString transferId_;
    QString relativePath_;
    std::uint64_t totalBytes_{0};
    QString verificationCode_;
    SignPublicKey senderIdentityKey_{};
    QString senderPeerId_{};
    std::function<TransferHandle*(const QString& targetDir)> onAccept_;
    std::function<void()> onReject_;
    bool decided_{false};
};

} // namespace evbulut::qt
