#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/protocol/local_chunk_index.hpp"
#include "evbulut/protocol/manifest_codec.hpp"
#include "evbulut/protocol/transfer_journal.hpp"

#include <QFile>

#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>

namespace evbulut::qt {

// Cross-platform durable IBlockStore backed by path_sanitizer and platform_fs.
// - Writes into a staging .evbpart file
// - Persists CRC32C-protected .evbjournal atomically across crashes/restarts
// - Zero-trust verifies persisted chunks before honoring resume bitmap
// - Flushes durably (FlushFileBuffers / fdatasync / F_FULLFSYNC) and atomically renames
class QtFileBlockStore final : public IBlockStore {
public:
    explicit QtFileBlockStore(std::filesystem::path rootDirectory,
                              CaseCollisionPolicy collisionPolicy = CaseCollisionPolicy::AutoSuffix);

    [[nodiscard]] const std::filesystem::path& rootDirectory() const noexcept { return rootDir_; }
    [[nodiscard]] CaseCollisionPolicy collisionPolicy() const noexcept { return collisionPolicy_; }

    [[nodiscard]] Result<void> prepare(const std::string& transferId,
                                       const std::string& relativePath,
                                       std::uint64_t totalBytes) override;
    [[nodiscard]] Result<void> writeChunk(const std::string& transferId,
                                          std::uint64_t offset,
                                          std::span<const std::uint8_t> data) override;
    [[nodiscard]] Result<std::vector<std::uint8_t>> readChunk(
        const std::string& transferId,
        std::uint64_t offset,
        std::uint32_t length) override;
    [[nodiscard]] Result<void> commit(const std::string& transferId) override;
    void abort(const std::string& transferId) override;

    // Persistent crash-safe journal helpers
    [[nodiscard]] std::optional<TransferJournal> tryLoadJournalForOffer(
        const TransferManifest& offer,
        const ICryptoProvider& crypto) const;
    [[nodiscard]] Result<void> saveJournalAtomic(const std::string& transferId,
                                                 const TransferJournal& journal) const;
    void flushAndCloseHandle(const std::string& transferId);
    void removeJournal(const std::string& transferId) const;

    // Bounded local chunk index for cross-file delta deduplication inside rootDirectory
    [[nodiscard]] LocalChunkIndex buildLocalDedupIndex(const IChunkingStrategy& chunker,
                                                       const ICryptoProvider& crypto) const;

    [[nodiscard]] std::optional<std::filesystem::path> resolvedFinalPath(
        const std::string& transferId) const;

private:
    struct Entry {
        std::filesystem::path finalPath{};
        std::filesystem::path partPath{};
        std::filesystem::path journalPath{};
        std::uint64_t totalBytes{0};
        std::unique_ptr<QFile> openPartFile{};
    };

    [[nodiscard]] std::filesystem::path sidecarPath(const std::filesystem::path& finalPath,
                                                    std::string_view suffix) const;

    std::filesystem::path rootDir_;
    CaseCollisionPolicy collisionPolicy_;
    std::unordered_map<std::string, Entry> entries_{};
};

} // namespace evbulut::qt
