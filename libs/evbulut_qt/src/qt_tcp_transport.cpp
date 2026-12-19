#include "evbulut/qt/qt_tcp_transport.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <algorithm>
#include <array>

namespace evbulut::qt {

QTcpTransportAdapter::QTcpTransportAdapter(QTcpSocket* socket,
                                           FrameReceivedCallback onFrame,
                                           DisconnectedCallback onDisconnected,
                                           QObject* parent)
    : QObject(parent),
      socket_(socket),
      onFrame_(std::move(onFrame)),
      onDisconnected_(std::move(onDisconnected)) {
    idleTimer_.setSingleShot(true);
    connect(&idleTimer_, &QChronoTimer::timeout, this, &QTcpTransportAdapter::onIdleTimeout);

    if (socket_ != nullptr) {
        socket_->setParent(this);
        socket_->setSocketOption(QAbstractSocket::LowDelayOption, 1);
        socket_->setSocketOption(QAbstractSocket::KeepAliveOption, 1);
        connect(socket_, &QTcpSocket::readyRead, this, &QTcpTransportAdapter::onReadyRead);
        connect(socket_, &QTcpSocket::bytesWritten, this, &QTcpTransportAdapter::onBytesWritten);
        connect(socket_, &QTcpSocket::disconnected, this, &QTcpTransportAdapter::onDisconnected);
    }
}

QTcpTransportAdapter::~QTcpTransportAdapter() {
    close();
}

void QTcpTransportAdapter::setSocketBufferTargets(Bytes sendBuffer, Bytes recvBuffer) {
    if (socket_ == nullptr) {
        return;
    }
    const std::uint64_t clampedSend = std::clamp(
        sendBuffer.value,
        BackpressureConstants::kMinSocketBufferBytes.value,
        BackpressureConstants::kMaxSocketBufferBytes.value);
    const std::uint64_t clampedRecv = std::clamp(
        recvBuffer.value,
        BackpressureConstants::kMinSocketBufferBytes.value,
        BackpressureConstants::kMaxSocketBufferBytes.value);

    socket_->setSocketOption(QAbstractSocket::SendBufferSizeSocketOption,
                             static_cast<int>(clampedSend));
    socket_->setSocketOption(QAbstractSocket::ReceiveBufferSizeSocketOption,
                             static_cast<int>(clampedRecv));
}

void QTcpTransportAdapter::setIdleTimeout(Seconds timeout) {
    if (timeout.count() <= 0) {
        idleTimer_.stop();
        return;
    }
    idleTimer_.setInterval(timeout);
    idleTimer_.start();
}

void QTcpTransportAdapter::touchActivity() noexcept {
    if (idleTimer_.isActive()) {
        idleTimer_.start();
    }
}

std::uint64_t QTcpTransportAdapter::bytesToWrite() const noexcept {
    if (socket_ == nullptr) {
        return 0ULL;
    }
    const qint64 pending = socket_->bytesToWrite();
    return (pending > 0) ? static_cast<std::uint64_t>(pending) : 0ULL;
}

Result<void> QTcpTransportAdapter::sendFrame(StreamId /*stream*/,
                                             std::span<const std::uint8_t> bytes) {
    if (!isOpen()) {
        return Error::make(ErrorCategory::Transport, ErrorCode::ConnectionClosed,
                           "TCP transport socket is not open");
    }
    if (bytes.size() > SecurityLimits::kMaxFramePayloadBytes + ProtocolConstants::kFrameHeaderBytes) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::FrameTooLarge,
                           "TCP frame exceeds maximum allowed size");
    }

    std::array<std::uint8_t, ProtocolConstants::kBytesPerWord32> lenPrefix{};
    wire_le::writeU32(lenPrefix.data(), static_cast<std::uint32_t>(bytes.size()));

    const qint64 w1 = socket_->write(
        reinterpret_cast<const char*>(lenPrefix.data()),
        static_cast<qint64>(lenPrefix.size()));
    const qint64 w2 = socket_->write(
        reinterpret_cast<const char*>(bytes.data()),
        static_cast<qint64>(bytes.size()));
    if (w1 != static_cast<qint64>(lenPrefix.size()) || w2 != static_cast<qint64>(bytes.size())) {
        return Error::make(ErrorCategory::Transport, ErrorCode::ConnectionClosed,
                           socket_->errorString().toStdString());
    }
    touchActivity();
    return Result<void>::ok();
}

void QTcpTransportAdapter::close() {
    idleTimer_.stop();
    if (closing_ || socket_ == nullptr) {
        return;
    }
    closing_ = true;
    socket_->disconnectFromHost();
    socket_->close();
}

bool QTcpTransportAdapter::isOpen() const noexcept {
    return socket_ != nullptr &&
           socket_->state() == QAbstractSocket::ConnectedState &&
           !closing_;
}

void QTcpTransportAdapter::onReadyRead() {
    if (socket_ == nullptr) {
        return;
    }
    touchActivity();

    const qint64 avail = socket_->bytesAvailable();
    if (avail > 0) {
        const qsizetype oldSize = rxBuffer_.size();
        rxBuffer_.resizeForOverwrite(oldSize + static_cast<qsizetype>(avail));
        const qint64 n = socket_->read(rxBuffer_.data() + oldSize, avail);
        if (n < 0) {
            rxBuffer_.resize(oldSize);
            return;
        }
        rxBuffer_.resize(oldSize + static_cast<qsizetype>(n));
    }

    constexpr qsizetype kPrefixBytes = static_cast<qsizetype>(ProtocolConstants::kBytesPerWord32);
    const std::size_t maxWireBytes =
        SecurityLimits::kMaxFramePayloadBytes + ProtocolConstants::kFrameHeaderBytes;

    while (rxBuffer_.size() >= kPrefixBytes) {
        const std::uint32_t frameLen = wire_le::readU32(
            reinterpret_cast<const std::uint8_t*>(rxBuffer_.constData()));
        if (frameLen == 0U || static_cast<std::size_t>(frameLen) > maxWireBytes) {
            close();
            return;
        }
        const qsizetype totalNeeded = kPrefixBytes + static_cast<qsizetype>(frameLen);
        if (rxBuffer_.size() < totalNeeded) {
            break;
        }

        const std::span<const std::uint8_t> frameSpan(
            reinterpret_cast<const std::uint8_t*>(rxBuffer_.constData() + kPrefixBytes),
            static_cast<std::size_t>(frameLen));
        if (onFrame_) {
            onFrame_(frameSpan);
        }
        if (closing_) {
            return;
        }
        rxBuffer_.remove(0, totalNeeded);
    }
}

void QTcpTransportAdapter::onBytesWritten(qint64 /*bytes*/) {
    touchActivity();
    if (socket_ != nullptr) {
        emit writeBufferDrained(socket_->bytesToWrite());
    }
}

void QTcpTransportAdapter::onIdleTimeout() {
    emit idleTimedOut();
    close();
}

void QTcpTransportAdapter::onDisconnected() {
    idleTimer_.stop();
    if (onDisconnected_) {
        onDisconnected_();
    }
}

} // namespace evbulut::qt
