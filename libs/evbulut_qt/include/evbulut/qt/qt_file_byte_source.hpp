#pragma once

#include "evbulut/core/interfaces.hpp"

#include <QFile>
#include <QString>

namespace evbulut::qt {

// Bounded-memory QFile-backed IByteSource for streaming multi-GB files without readAll().
class QtFileByteSource final : public IByteSource {
public:
    QtFileByteSource() = default;
    ~QtFileByteSource() override = default;

    [[nodiscard]] Result<void> open(const QString& filePath);
    void close() noexcept;

    [[nodiscard]] std::uint64_t totalSize() const noexcept override { return totalSize_; }
    [[nodiscard]] Result<std::size_t> readAt(std::uint64_t offset,
                                             std::span<std::uint8_t> dst) override;

private:
    QFile file_{};
    std::uint64_t totalSize_{0};
};

} // namespace evbulut::qt
