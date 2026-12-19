#include "evbulut/qt/qt_file_byte_source.hpp"

namespace evbulut::qt {

Result<void> QtFileByteSource::open(const QString& filePath) {
    close();
    file_.setFileName(filePath);
    if (!file_.open(QIODevice::ReadOnly)) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           file_.errorString().toStdString());
    }
    const qint64 sz = file_.size();
    if (sz < 0) {
        close();
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           "Failed to determine source file size");
    }
    totalSize_ = static_cast<std::uint64_t>(sz);
    return Result<void>::ok();
}

void QtFileByteSource::close() noexcept {
    if (file_.isOpen()) {
        file_.close();
    }
    totalSize_ = 0;
}

Result<std::size_t> QtFileByteSource::readAt(std::uint64_t offset,
                                             std::span<std::uint8_t> dst) {
    if (!file_.isOpen()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "QtFileByteSource is not open");
    }
    if (dst.empty() || offset >= totalSize_) {
        return std::size_t{0};
    }
    if (!file_.seek(static_cast<qint64>(offset))) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           file_.errorString().toStdString());
    }
    const qint64 n = file_.read(
        reinterpret_cast<char*>(dst.data()),
        static_cast<qint64>(dst.size()));
    if (n < 0) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                           file_.errorString().toStdString());
    }
    return static_cast<std::size_t>(n);
}

} // namespace evbulut::qt
