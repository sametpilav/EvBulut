#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QByteArray>
#include <QObject>
#include <QTcpSocket>

#include <functional>

namespace evbulut::qt {

// Length-prefixed TCP stream adapter implementing ITransportChannel.
// Uses TCP_NODELAY and Qt 6.8 resizeForOverwrite() for zero-init-free hot-path reads.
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

    [[nodiscard]] QTcpSocket* socket() const noexcept { return socket_; }

private slots:
    void onReadyRead();
    void onDisconnected();

private:
    QTcpSocket* socket_;
    FrameReceivedCallback onFrame_;
    DisconnectedCallback onDisconnected_;
    QByteArray rxBuffer_{};
    bool closing_{false};
};

} // namespace evbulut::qt
