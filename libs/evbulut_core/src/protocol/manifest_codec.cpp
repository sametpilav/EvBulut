#include "evbulut/protocol/manifest_codec.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <array>
#include <cstring>
#include <limits>

namespace evbulut {
namespace {

constexpr std::size_t kChunkEntryWireBytes =
    ProtocolConstants::kBytesPerWord64 + // index
    ProtocolConstants::kBytesPerWord64 + // offset
    ProtocolConstants::kBytesPerWord32 + // length
    CryptoConstants::kHashBytes;         // hash

void appendU16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    std::array<std::uint8_t, 2> tmp{};
    wire_le::writeU16(tmp.data(), v);
    out.insert(out.end(), tmp.begin(), tmp.end());
}

void appendU32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    std::array<std::uint8_t, 4> tmp{};
    wire_le::writeU32(tmp.data(), v);
    out.insert(out.end(), tmp.begin(), tmp.end());
}

void appendU64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    std::array<std::uint8_t, 8> tmp{};
    wire_le::writeU64(tmp.data(), v);
    out.insert(out.end(), tmp.begin(), tmp.end());
}

Result<void> appendString16(std::vector<std::uint8_t>& out, const std::string& s) {
    if (s.size() > std::numeric_limits<std::uint16_t>::max()) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::OverflowDetected,
                           "String exceeds 16-bit wire length limit");
    }
    appendU16(out, static_cast<std::uint16_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
    return Result<void>::ok();
}

Result<std::string> readString16(std::span<const std::uint8_t> data, std::size_t& off, std::size_t maxLen) {
    if (data.size() - off < ProtocolConstants::kBytesPerWord16) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Truncated string length field");
    }
    const std::size_t len = wire_le::readU16(data.data() + off);
    off += ProtocolConstants::kBytesPerWord16;
    if (len > maxLen) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::FrameTooLarge,
                           "String field exceeds policy limit");
    }
    if (data.size() - off < len) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Truncated string bytes");
    }
    std::string s(reinterpret_cast<const char*>(data.data() + off), len);
    off += len;
    return s;
}

} // namespace

Result<std::vector<std::uint8_t>> serializeTransferManifest(const TransferManifest& manifest) {
    if (manifest.chunks.size() > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "TransferManifest chunk count exceeds security limit");
    }
    std::vector<std::uint8_t> out;
    out.reserve(64U + manifest.transferId.size() + manifest.relativePath.size() +
                (manifest.chunks.size() * kChunkEntryWireBytes));

    if (auto r = appendString16(out, manifest.transferId); !r) {
        return r.error();
    }
    if (auto r = appendString16(out, manifest.relativePath); !r) {
        return r.error();
    }
    appendU64(out, manifest.totalBytes);
    out.insert(out.end(), manifest.merkleRoot.begin(), manifest.merkleRoot.end());
    appendU32(out, static_cast<std::uint32_t>(manifest.chunks.size()));

    for (const auto& c : manifest.chunks) {
        appendU64(out, c.index);
        appendU64(out, c.offset);
        appendU32(out, c.length);
        out.insert(out.end(), c.hash.begin(), c.hash.end());
    }
    return out;
}

Result<TransferManifest> deserializeTransferManifest(std::span<const std::uint8_t> data) {
    TransferManifest m{};
    std::size_t off = 0;

    auto idRes = readString16(data, off, SecurityLimits::kMaxDisplayNameBytes);
    if (!idRes) {
        return idRes.error();
    }
    m.transferId = std::move(idRes.value());

    auto pathRes = readString16(data, off, SecurityLimits::kMaxRelativePathBytes);
    if (!pathRes) {
        return pathRes.error();
    }
    m.relativePath = std::move(pathRes.value());

    constexpr std::size_t kTailHeaderBytes =
        ProtocolConstants::kBytesPerWord64 + CryptoConstants::kHashBytes + ProtocolConstants::kBytesPerWord32;
    if (data.size() - off < kTailHeaderBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "TransferManifest metadata truncated");
    }

    m.totalBytes = wire_le::readU64(data.data() + off);
    off += ProtocolConstants::kBytesPerWord64;
    std::memcpy(m.merkleRoot.data(), data.data() + off, m.merkleRoot.size());
    off += m.merkleRoot.size();
    const std::uint32_t count = wire_le::readU32(data.data() + off);
    off += ProtocolConstants::kBytesPerWord32;

    if (count > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "TransferManifest chunk count exceeds security limit");
    }
    const std::size_t requiredBytes = static_cast<std::size_t>(count) * kChunkEntryWireBytes;
    if (data.size() - off < requiredBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "TransferManifest chunk entries truncated");
    }

    m.chunks.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        ChunkDescriptor c{};
        c.index = wire_le::readU64(data.data() + off);
        off += ProtocolConstants::kBytesPerWord64;
        c.offset = wire_le::readU64(data.data() + off);
        off += ProtocolConstants::kBytesPerWord64;
        c.length = wire_le::readU32(data.data() + off);
        off += ProtocolConstants::kBytesPerWord32;
        std::memcpy(c.hash.data(), data.data() + off, c.hash.size());
        off += c.hash.size();
        m.chunks.push_back(c);
    }
    return m;
}

Result<std::vector<std::uint8_t>> serializeBundleManifest(const BundleManifest& bundle) {
    if (bundle.directories.size() > BundleConstants::kMaxBundleDirectories ||
        bundle.files.size() > BundleConstants::kMaxBundleFiles) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "BundleManifest entry count exceeds security limit");
    }
    std::vector<std::uint8_t> out;
    if (auto r = appendString16(out, bundle.bundleId); !r) {
        return r.error();
    }
    if (auto r = appendString16(out, bundle.rootName); !r) {
        return r.error();
    }
    appendU64(out, bundle.totalBytes);
    appendU32(out, static_cast<std::uint32_t>(bundle.directories.size()));
    for (const auto& dir : bundle.directories) {
        if (auto r = appendString16(out, dir); !r) {
            return r.error();
        }
    }
    appendU32(out, static_cast<std::uint32_t>(bundle.files.size()));
    for (const auto& f : bundle.files) {
        if (auto r = appendString16(out, f.relativePath); !r) {
            return r.error();
        }
        appendU64(out, f.sizeBytes);
    }
    return out;
}

Result<BundleManifest> deserializeBundleManifest(std::span<const std::uint8_t> data) {
    BundleManifest bundle{};
    std::size_t off = 0;

    auto idRes = readString16(data, off, SecurityLimits::kMaxDisplayNameBytes);
    if (!idRes) {
        return idRes.error();
    }
    bundle.bundleId = std::move(idRes.value());

    auto rootRes = readString16(data, off, SecurityLimits::kMaxPathComponentBytes);
    if (!rootRes) {
        return rootRes.error();
    }
    bundle.rootName = std::move(rootRes.value());

    if (data.size() - off < ProtocolConstants::kBytesPerWord64 + ProtocolConstants::kBytesPerWord32) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "BundleManifest header truncated");
    }
    bundle.totalBytes = wire_le::readU64(data.data() + off);
    off += ProtocolConstants::kBytesPerWord64;
    const std::uint32_t dirCount = wire_le::readU32(data.data() + off);
    off += ProtocolConstants::kBytesPerWord32;
    if (dirCount > BundleConstants::kMaxBundleDirectories) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "BundleManifest directory count exceeds limit");
    }

    bundle.directories.reserve(dirCount);
    for (std::uint32_t i = 0; i < dirCount; ++i) {
        auto dirRes = readString16(data, off, SecurityLimits::kMaxRelativePathBytes);
        if (!dirRes) {
            return dirRes.error();
        }
        bundle.directories.push_back(std::move(dirRes.value()));
    }

    if (data.size() - off < ProtocolConstants::kBytesPerWord32) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "BundleManifest file count truncated");
    }
    const std::uint32_t fileCount = wire_le::readU32(data.data() + off);
    off += ProtocolConstants::kBytesPerWord32;
    if (fileCount > BundleConstants::kMaxBundleFiles) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "BundleManifest file count exceeds limit");
    }

    bundle.files.reserve(fileCount);
    std::uint64_t sum = 0;
    for (std::uint32_t i = 0; i < fileCount; ++i) {
        auto pathRes = readString16(data, off, SecurityLimits::kMaxRelativePathBytes);
        if (!pathRes) {
            return pathRes.error();
        }
        if (data.size() - off < ProtocolConstants::kBytesPerWord64) {
            return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                               "BundleManifest file size truncated");
        }
        const std::uint64_t sz = wire_le::readU64(data.data() + off);
        off += ProtocolConstants::kBytesPerWord64;
        if (sz > std::numeric_limits<std::uint64_t>::max() - sum) {
            return Error::make(ErrorCategory::Protocol, ErrorCode::OverflowDetected,
                               "BundleManifest totalBytes overflow");
        }
        sum += sz;
        bundle.files.push_back(BundleFileEntry{std::move(pathRes.value()), sz});
    }
    if (sum != bundle.totalBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "BundleManifest file sizes do not sum to totalBytes");
    }
    return bundle;
}

Result<std::vector<std::uint8_t>> serializeDeltaBitmap(const DeltaBitmapMessage& delta) {
    if (delta.totalChunks > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "DeltaBitmap totalChunks exceeds security limit");
    }
    const std::size_t expectedBytes = static_cast<std::size_t>(
        (delta.totalChunks + ProtocolConstants::kBitsPerByte - 1ULL) / ProtocolConstants::kBitsPerByte);
    if (delta.missingBits.size() != expectedBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "DeltaBitmap size does not match totalChunks");
    }

    std::vector<std::uint8_t> out;
    out.reserve(32U + delta.transferId.size() + delta.missingBits.size());
    if (auto r = appendString16(out, delta.transferId); !r) {
        return r.error();
    }
    appendU64(out, delta.totalChunks);
    appendU64(out, delta.deduplicatedBytes);
    appendU32(out, static_cast<std::uint32_t>(delta.missingBits.size()));
    out.insert(out.end(), delta.missingBits.begin(), delta.missingBits.end());
    return out;
}

Result<DeltaBitmapMessage> deserializeDeltaBitmap(std::span<const std::uint8_t> data) {
    DeltaBitmapMessage msg{};
    std::size_t off = 0;

    auto idRes = readString16(data, off, SecurityLimits::kMaxDisplayNameBytes);
    if (!idRes) {
        return idRes.error();
    }
    msg.transferId = std::move(idRes.value());

    constexpr std::size_t kMetaBytes =
        (2 * ProtocolConstants::kBytesPerWord64) + ProtocolConstants::kBytesPerWord32;
    if (data.size() - off < kMetaBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "DeltaBitmap header truncated");
    }
    msg.totalChunks = wire_le::readU64(data.data() + off);
    off += ProtocolConstants::kBytesPerWord64;
    msg.deduplicatedBytes = wire_le::readU64(data.data() + off);
    off += ProtocolConstants::kBytesPerWord64;
    const std::uint32_t bitmapBytes = wire_le::readU32(data.data() + off);
    off += ProtocolConstants::kBytesPerWord32;

    if (msg.totalChunks > SecurityLimits::kMaxManifestEntries) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "DeltaBitmap totalChunks exceeds security limit");
    }
    const std::size_t expectedBytes = static_cast<std::size_t>(
        (msg.totalChunks + ProtocolConstants::kBitsPerByte - 1ULL) / ProtocolConstants::kBitsPerByte);
    if (static_cast<std::size_t>(bitmapBytes) != expectedBytes ||
        data.size() - off < expectedBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "DeltaBitmap payload length mismatch");
    }
    msg.missingBits.assign(data.begin() + static_cast<std::ptrdiff_t>(off),
                           data.begin() + static_cast<std::ptrdiff_t>(off + expectedBytes));
    return msg;
}

} // namespace evbulut
