#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QByteArray>
#include <QChronoTimer>
#include <QObject>
#include <QTcpSocket>

#include <functional>

namespace evbulut::qt {

// Length-prefixed TCP stream adapter implementing ITransportChannel.
// Features:
//   - TCP_NODELAY + TCP Keep-Alive
//   - Qt 6.8 resizeForOverwrite() for zero-init-free hot-path reads
//   - Backpressure reporting (bytesToWrite() + writeBufferDrained signal)
//   - BDP-derived socket buffer tuning (SO_SNDBUF / SO_RCVBUF)
//   - QChronoTimer idle timeout protection
class QTcpTransportAdapter final : public QObject, public ITransportChannel {
    Q_OBJECT
public:
    using FrameReceivedCallback = std::function<void(std::span<const std::uint8_t>)>;
    using DisconnectedCallback = std::function<void()>;

    explicit QTcpTransportAdapter(QTcpSocket* socket,
                                  FrameReceivedCallback onFrame,
                                  DisconnectedCallback onDisconnected = {},
                                  QObject* parent = nullptr);
    ~QTcpTransportAdapter() override;

    [[nodiscard]] Result<void> sendFrame(StreamId stream,
                                         std::span<const std::uint8_t> bytes) override;
    void close() override;
    [[nodiscard]] bool isOpen() const noexcept override;

    [[nodiscard]] std::uint64_t bytesToWrite() const noexcept;
    void setSocketBufferTargets(Bytes sendBuffer, Bytes recvBuffer);
    void setIdleTimeout(Seconds timeout);
    void touchActivity() noexcept;

    [[nodiscard]] QTcpSocket* socket() const noexcept { return socket_; }

signals:
    void writeBufferDrained(qint64 remainingBytes);
    void idleTimedOut();

private slots:
    void onReadyRead();
    void onBytesWritten(qint64 bytes);
    void onIdleTimeout();
    void onDisconnected();

private:
    QTcpSocket* socket_;
    FrameReceivedCallback onFrame_;
    DisconnectedCallback onDisconnected_;
    QByteArray rxBuffer_{};
    QChronoTimer idleTimer_{};
    bool closing_{false};
};

} // namespace evbulut::qt
