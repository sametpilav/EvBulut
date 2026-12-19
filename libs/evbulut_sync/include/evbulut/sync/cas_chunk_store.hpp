#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace evbulut::sync {

struct CasBlobInfo {
    HashDigest digest{};
    std::uint64_t storedBytes{0};
    std::int64_t mtimeEpochMs{0};
    std::filesystem::path path{};
};

struct CasPutResult {
    bool alreadyExisted{false};
    bool compressed{false};
    std::uint64_t storedBytes{0};
};

// 2-level sharded, BLAKE3-verified Content-Addressed Storage (CAS) chunk store.
// Layout: <root>/chunks/<h[0..1]>/<h[2..3]>/<full64Hex>.blk
// Blob format: magic("EBCS":4) + version(1) + codec(1: 0=Raw, 1=Zstd) + rawLen(u32 LE) + payload
// - Verifies BLAKE3 digest on both putChunk() and getChunk() (detects disk bit-rot).
// - Uses EntropyGate to skip compression on high-entropy data.
// - Writes atomically via platform_fs::atomicReplaceFile(); idempotent (zero duplicate writes).
class CasChunkStore {
public:
    explicit CasChunkStore(std::filesystem::path rootDirectory,
                           ICompressionCodec* compressor = nullptr);

    [[nodiscard]] const std::filesystem::path& rootDirectory() const noexcept { return rootDir_; }
    [[nodiscard]] std::filesystem::path chunkPathForDigest(const HashDigest& digest) const;

    [[nodiscard]] bool hasChunk(const HashDigest& digest) const noexcept;
    [[nodiscard]] std::vector<bool> hasChunksBatch(std::span<const HashDigest> digests) const;

    [[nodiscard]] Result<CasPutResult> putChunk(const HashDigest& expectedDigest,
                                                std::span<const std::uint8_t> plaintext,
                                                const ICryptoProvider& crypto);

    [[nodiscard]] Result<std::vector<std::uint8_t>> getChunk(const HashDigest& expectedDigest,
                                                             const ICryptoProvider& crypto) const;

    [[nodiscard]] Result<void> verifyChunkIntegrity(const HashDigest& expectedDigest,
                                                    const ICryptoProvider& crypto) const;

    // Enumerates all currently stored blobs on disk (used by mark-and-sweep GC & status).
    [[nodiscard]] std::vector<CasBlobInfo> listAllBlobs() const;

    // Removes a single blob by exact path (called strictly by CasGarbageCollector).
    [[nodiscard]] Result<void> removeBlob(const HashDigest& digest);

    [[nodiscard]] static std::string digestToHex(const HashDigest& digest);
    [[nodiscard]] static Result<HashDigest> hexToDigest(std::string_view hex);

private:
    std::filesystem::path rootDir_;
    std::filesystem::path chunksDir_;
    std::filesystem::path tmpDir_;
    ICompressionCodec* compressor_;
};

} // namespace evbulut::sync
