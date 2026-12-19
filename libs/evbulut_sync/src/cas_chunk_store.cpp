#include "evbulut/sync/cas_chunk_store.hpp"

#include "evbulut/core/constants.hpp"
#include "evbulut/core/platform_fs.hpp"
#include "evbulut/math/entropy_gate.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>

namespace evbulut::sync {
namespace {

constexpr std::uint8_t kCodecRaw = 0U;
constexpr std::size_t kCasHeaderBytes =
    SyncConstants::kCasBlobMagic.size() + 1U + 1U + ProtocolConstants::kBytesPerWord32;

std::atomic<std::uint64_t> gTmpCounter{0};

std::int64_t fileTimeToEpochMs(const std::filesystem::file_time_type& ft) noexcept {
    const auto sysNow = std::chrono::system_clock::now();
    const auto fileNow = std::filesystem::file_time_type::clock::now();
    const auto sysTime = std::chrono::time_point_cast<std::chrono::milliseconds>(
        ft - fileNow + sysNow);
    return sysTime.time_since_epoch().count();
}

std::uint8_t hexNibble(char c, bool& ok) noexcept {
    if (c >= '0' && c <= '9') {
        return static_cast<std::uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<std::uint8_t>(10 + (c - 'a'));
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<std::uint8_t>(10 + (c - 'A'));
    }
    ok = false;
    return 0U;
}

Result<std::vector<std::uint8_t>> readEntireFile(const std::filesystem::path& path,
                                                 std::size_t maxBytes) {
    std::error_code ec;
    const auto sz = std::filesystem::file_size(path, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed, ec.message());
    }
    if (sz > maxBytes) {
        return Error::make(ErrorCategory::Security, ErrorCode::DecompressionBombRejected,
                           "CAS blob exceeds maximum permitted frame size");
    }
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                           "Failed opening CAS blob for reading");
    }
    std::vector<std::uint8_t> buf(static_cast<std::size_t>(sz));
    if (!buf.empty()) {
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        if (in.gcount() != static_cast<std::streamsize>(buf.size())) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileReadFailed,
                               "Short read from CAS blob");
        }
    }
    return buf;
}

} // namespace

CasChunkStore::CasChunkStore(std::filesystem::path rootDirectory,
                             ICompressionCodec* compressor)
    : rootDir_(std::move(rootDirectory)),
      chunksDir_(rootDir_ / "chunks"),
      tmpDir_(rootDir_ / "tmp"),
      compressor_(compressor) {}

std::string CasChunkStore::digestToHex(const HashDigest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2U);
    for (const std::uint8_t b : digest) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

Result<HashDigest> CasChunkStore::hexToDigest(std::string_view hex) {
    if (hex.size() != CryptoConstants::kHashBytes * 2U) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Invalid BLAKE3 hex digest length");
    }
    HashDigest out{};
    bool ok = true;
    for (std::size_t i = 0; i < out.size(); ++i) {
        const std::uint8_t hi = hexNibble(hex[i * 2U], ok);
        const std::uint8_t lo = hexNibble(hex[i * 2U + 1U], ok);
        if (!ok) {
            return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                               "Invalid hex character in digest");
        }
        out[i] = static_cast<std::uint8_t>((hi << 4U) | lo);
    }
    return out;
}

std::filesystem::path CasChunkStore::chunkPathForDigest(const HashDigest& digest) const {
    const std::string hex = digestToHex(digest);
    return chunksDir_ /
           hex.substr(0, SyncConstants::kCasShardHexChars) /
           hex.substr(SyncConstants::kCasShardHexChars, SyncConstants::kCasShardHexChars) /
           (hex + ".blk");
}

bool CasChunkStore::hasChunk(const HashDigest& digest) const noexcept {
    std::error_code ec;
    return std::filesystem::is_regular_file(chunkPathForDigest(digest), ec);
}

std::vector<bool> CasChunkStore::hasChunksBatch(std::span<const HashDigest> digests) const {
    std::vector<bool> result;
    result.reserve(digests.size());
    for (const auto& d : digests) {
        result.push_back(hasChunk(d));
    }
    return result;
}

Result<CasPutResult> CasChunkStore::putChunk(const HashDigest& expectedDigest,
                                             std::span<const std::uint8_t> plaintext,
                                             const ICryptoProvider& crypto) {
    if (plaintext.size() > SecurityLimits::kMaxDecompressedChunkBytes) {
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::FrameTooLarge,
                           "CAS chunk exceeds maximum size limit");
    }
    const HashDigest actualDigest = crypto.hash(plaintext);
    if (!crypto.constantTimeEquals(actualDigest, expectedDigest)) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "CAS putChunk BLAKE3 digest mismatch");
    }

    const std::filesystem::path finalPath = chunkPathForDigest(expectedDigest);
    std::error_code ec;
    if (std::filesystem::is_regular_file(finalPath, ec)) {
        const auto sz = std::filesystem::file_size(finalPath, ec);
        return CasPutResult{true, false, ec ? 0ULL : sz};
    }

    std::uint8_t codec = kCodecRaw;
    std::vector<std::uint8_t> compressedBuf;
    std::span<const std::uint8_t> storedPayload = plaintext;

    if (compressor_ != nullptr && !plaintext.empty()) {
        EntropyGate gate;
        const EntropyDecision dec =
            gate.evaluate(plaintext, BytesPerSecond{EntropyConstants::kDefaultLinkBytesPerSec}, false);
        if (dec.shouldCompress) {
            auto compRes = compressor_->compress(plaintext, EntropyConstants::kDefaultZstdLevel);
            if (compRes && compRes.value().size() < plaintext.size()) {
                codec = compressor_->codecId();
                compressedBuf = std::move(compRes.value());
                storedPayload = compressedBuf;
            }
        }
    }

    std::filesystem::create_directories(finalPath.parent_path(), ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }
    std::filesystem::create_directories(tmpDir_, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::DirectoryCreateFailed, ec.message());
    }

    const std::uint64_t seq = gTmpCounter.fetch_add(1ULL, std::memory_order_relaxed);
    const std::filesystem::path tmpPath =
        tmpDir_ / (digestToHex(expectedDigest) + "." + std::to_string(seq) + ".tmp");

    std::array<std::uint8_t, kCasHeaderBytes> header{};
    std::copy(SyncConstants::kCasBlobMagic.begin(),
              SyncConstants::kCasBlobMagic.end(),
              header.data());
    header[4] = SyncConstants::kCasBlobVersion;
    header[5] = codec;
    wire_le::writeU32(header.data() + 6, static_cast<std::uint32_t>(plaintext.size()));

    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return Error::make(ErrorCategory::Io, ErrorCode::FileOpenFailed,
                               "Failed creating temporary CAS blob");
        }
        out.write(reinterpret_cast<const char*>(header.data()),
                  static_cast<std::streamsize>(header.size()));
        if (!storedPayload.empty()) {
            out.write(reinterpret_cast<const char*>(storedPayload.data()),
                      static_cast<std::streamsize>(storedPayload.size()));
        }
        out.flush();
        if (!out.good()) {
            out.close();
            std::filesystem::remove(tmpPath, ec);
            return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed,
                               "Failed writing temporary CAS blob");
        }
    }

    auto replaceRes = platform_fs::atomicReplaceFile(tmpPath, finalPath);
    if (!replaceRes) {
        std::filesystem::remove(tmpPath, ec);
        return replaceRes.error();
    }

    return CasPutResult{
        false,
        codec != kCodecRaw,
        static_cast<std::uint64_t>(header.size() + storedPayload.size())
    };
}

Result<std::vector<std::uint8_t>> CasChunkStore::getChunk(const HashDigest& expectedDigest,
                                                          const ICryptoProvider& crypto) const {
    const std::filesystem::path path = chunkPathForDigest(expectedDigest);
    auto fileRes = readEntireFile(
        path, kCasHeaderBytes + SecurityLimits::kMaxDecompressedChunkBytes);
    if (!fileRes) {
        return fileRes.error();
    }
    const auto& raw = fileRes.value();
    if (raw.size() < kCasHeaderBytes) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "CAS blob smaller than header");
    }
    if (!std::equal(SyncConstants::kCasBlobMagic.begin(),
                    SyncConstants::kCasBlobMagic.end(),
                    raw.begin())) {
        return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                           "Invalid CAS blob magic");
    }
    if (raw[4] != SyncConstants::kCasBlobVersion) {
        return Error::make(ErrorCategory::Io, ErrorCode::UnsupportedVersion,
                           "Unsupported CAS blob version");
    }

    const std::uint8_t codec = raw[5];
    const std::uint32_t rawLen = wire_le::readU32(raw.data() + 6);
    if (rawLen > SecurityLimits::kMaxDecompressedChunkBytes) {
        return Error::make(ErrorCategory::Security, ErrorCode::DecompressionBombRejected,
                           "CAS blob declared rawLen exceeds cap");
    }

    const std::span<const std::uint8_t> payload(raw.data() + kCasHeaderBytes,
                                                raw.size() - kCasHeaderBytes);
    std::vector<std::uint8_t> plaintext;
    if (codec == kCodecRaw) {
        if (payload.size() != rawLen) {
            return Error::make(ErrorCategory::Io, ErrorCode::CorruptJournal,
                               "CAS raw blob payload size mismatch");
        }
        plaintext.assign(payload.begin(), payload.end());
    } else {
        if (compressor_ == nullptr || codec != compressor_->codecId()) {
            return Error::make(ErrorCategory::Policy, ErrorCode::UnsupportedFeature,
                               "No matching compression codec configured for CAS blob");
        }
        const std::size_t maxOut = std::min<std::size_t>(
            SecurityLimits::kMaxDecompressedChunkBytes,
            static_cast<std::size_t>(rawLen));
        auto decRes = compressor_->decompress(payload, maxOut);
        if (!decRes) {
            return decRes.error();
        }
        if (decRes.value().size() != rawLen) {
            return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                               "CAS decompressed blob length mismatch");
        }
        plaintext = std::move(decRes.value());
    }

    const HashDigest actualDigest = crypto.hash(plaintext);
    if (!crypto.constantTimeEquals(actualDigest, expectedDigest)) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "CAS getChunk BLAKE3 bit-rot / integrity mismatch");
    }
    return plaintext;
}

Result<void> CasChunkStore::verifyChunkIntegrity(const HashDigest& expectedDigest,
                                                 const ICryptoProvider& crypto) const {
    auto res = getChunk(expectedDigest, crypto);
    if (!res) {
        return res.error();
    }
    return Result<void>::ok();
}

std::vector<CasBlobInfo> CasChunkStore::listAllBlobs() const {
    std::vector<CasBlobInfo> blobs;
    std::error_code ec;
    if (!std::filesystem::is_directory(chunksDir_, ec)) {
        return blobs;
    }
    for (const auto& entry : std::filesystem::recursive_directory_iterator(chunksDir_, ec)) {
        if (ec || !entry.is_regular_file(ec)) {
            continue;
        }
        const auto ext = entry.path().extension().string();
        if (ext != ".blk") {
            continue;
        }
        const auto stem = entry.path().stem().string();
        auto digRes = hexToDigest(stem);
        if (!digRes) {
            continue;
        }
        std::error_code szEc;
        const auto sz = entry.file_size(szEc);
        std::error_code tmEc;
        const auto ft = entry.last_write_time(tmEc);
        blobs.push_back(CasBlobInfo{
            digRes.value(),
            szEc ? 0ULL : sz,
            tmEc ? 0LL : fileTimeToEpochMs(ft),
            entry.path()
        });
    }
    return blobs;
}

Result<void> CasChunkStore::removeBlob(const HashDigest& digest) {
    std::error_code ec;
    const std::filesystem::path p = chunkPathForDigest(digest);
    if (!std::filesystem::exists(p, ec)) {
        return Result<void>::ok();
    }
    std::filesystem::remove(p, ec);
    if (ec) {
        return Error::make(ErrorCategory::Io, ErrorCode::FileWriteFailed, ec.message());
    }
    return Result<void>::ok();
}

} // namespace evbulut::sync
