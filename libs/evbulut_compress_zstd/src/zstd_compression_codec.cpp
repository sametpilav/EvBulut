#include "evbulut/compress/zstd_compression_codec.hpp"

#include <zstd.h>

namespace evbulut::compress {

Result<std::vector<std::uint8_t>> ZstdCompressionCodec::compress(
    std::span<const std::uint8_t> input,
    int level) const {
    const std::size_t bound = ZSTD_compressBound(input.size());
    std::vector<std::uint8_t> out(bound);
    const std::size_t rc = ZSTD_compress(out.data(), out.size(),
                                         input.data(), input.size(),
                                         level);
    if (ZSTD_isError(rc)) {
        return Error::make(ErrorCategory::Io, ErrorCode::CryptoBackendFailure,
                           ZSTD_getErrorName(rc));
    }
    out.resize(rc);
    return out;
}

Result<std::vector<std::uint8_t>> ZstdCompressionCodec::decompress(
    std::span<const std::uint8_t> input,
    std::size_t maxOutputBytes) const {
    const unsigned long long frameContentSize = ZSTD_getFrameContentSize(input.data(), input.size());
    if (frameContentSize == ZSTD_CONTENTSIZE_ERROR) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::MalformedFrame,
                           "Invalid Zstd compressed frame");
    }
    if (frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN &&
        frameContentSize > static_cast<unsigned long long>(maxOutputBytes)) {
        return Error::make(ErrorCategory::Security, ErrorCode::DecompressionBombRejected,
                           "Zstd content size exceeds decompression bomb policy limit");
    }

    const std::size_t targetSize =
        (frameContentSize != ZSTD_CONTENTSIZE_UNKNOWN)
            ? static_cast<std::size_t>(frameContentSize)
            : maxOutputBytes;

    std::vector<std::uint8_t> out(targetSize);
    const std::size_t rc = ZSTD_decompress(out.data(), out.size(),
                                           input.data(), input.size());
    if (ZSTD_isError(rc)) {
        return Error::make(ErrorCategory::Security, ErrorCode::DecompressionBombRejected,
                           ZSTD_getErrorName(rc));
    }
    out.resize(rc);
    return out;
}

} // namespace evbulut::compress
