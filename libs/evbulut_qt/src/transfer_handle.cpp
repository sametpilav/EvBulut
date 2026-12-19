#include "evbulut/qt/transfer_handle.hpp"

#include <algorithm>
#include <span>

namespace evbulut::qt {

QString peerIdFromPublicKey(const SignPublicKey& publicKey) {
    static constexpr char kHex[] = "0123456789abcdef";
    const auto prefix = std::span<const std::uint8_t>(publicKey.data(), kPeerIdPrefixBytes);
    QString out;
    out.reserve(static_cast<qsizetype>(prefix.size() * 2U));
    for (const std::uint8_t b : prefix) {
        out.append(QLatin1Char(kHex[(b >> 4U) & 0x0FU]));
        out.append(QLatin1Char(kHex[b & 0x0FU]));
    }
    return out;
}

TransferHandle::TransferHandle(QString transferId,
                               QString verificationCode,
                               QObject* parent)
    : QObject(parent),
      transferId_(std::move(transferId)),
      verificationCode_(std::move(verificationCode)) {}

void TransferHandle::setVerificationCode(QString code) {
    verificationCode_ = std::move(code);
    emit verificationCodeReady(verificationCode_);
}

void TransferHandle::setState(TransferState next) {
    if (state_ == next) {
        return;
    }
    state_ = next;
    emit stateChanged(state_);
    if (state_ == TransferState::Completed) {
        emit completed();
    }
}

void TransferHandle::setProgress(const TransferProgress& progress) {
    progress_ = progress;
    emit progressChanged(progress_);
}

void TransferHandle::notifyReconnecting(std::uint32_t attempt,
                                        std::uint32_t delayMs,
                                        const QString& reason) {
    emit reconnecting(attempt, delayMs, reason);
}

void TransferHandle::fail(const Error& error) {
    state_ = TransferState::Failed;
    emit stateChanged(state_);
    emit failed(QString::fromStdString(error.message));
}

void TransferHandle::setControlCallbacks(std::function<void()> onPause,
                                         std::function<void()> onResume,
                                         std::function<void()> onCancel) {
    onPause_ = std::move(onPause);
    onResume_ = std::move(onResume);
    onCancel_ = std::move(onCancel);
}

void TransferHandle::pause() {
    if (onPause_) {
        onPause_();
    }
}

void TransferHandle::resume() {
    if (onResume_) {
        onResume_();
    }
}

void TransferHandle::cancel() {
    if (onCancel_) {
        onCancel_();
    }
}

IncomingTransfer::IncomingTransfer(QString transferId,
                                   QString relativePath,
                                   std::uint64_t totalBytes,
                                   QString verificationCode,
                                   std::function<TransferHandle*(const QString& targetDir)> onAccept,
                                   std::function<void()> onReject,
                                   QObject* parent,
                                   SignPublicKey senderIdentityKey)
    : QObject(parent),
      transferId_(std::move(transferId)),
      relativePath_(std::move(relativePath)),
      totalBytes_(totalBytes),
      verificationCode_(std::move(verificationCode)),
      senderIdentityKey_(senderIdentityKey),
      senderPeerId_(std::any_of(senderIdentityKey.begin(), senderIdentityKey.end(),
                                [](std::uint8_t v) { return v != 0U; })
                        ? peerIdFromPublicKey(senderIdentityKey)
                        : QString{}),
      onAccept_(std::move(onAccept)),
      onReject_(std::move(onReject)) {}

TransferHandle* IncomingTransfer::acceptToDirectory(const QString& targetDir) {
    if (decided_) {
        return nullptr;
    }
    decided_ = true;
    return onAccept_ ? onAccept_(targetDir) : nullptr;
}

void IncomingTransfer::reject() {
    if (decided_) {
        return;
    }
    decided_ = true;
    if (onReject_) {
        onReject_();
    }
}

} // namespace evbulut::qt
