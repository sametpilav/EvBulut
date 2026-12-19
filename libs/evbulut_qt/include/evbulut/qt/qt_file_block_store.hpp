#pragma once

#include "evbulut/core/interfaces.hpp"

#include <filesystem>
#include <string>
#include <unordered_map>

namespace evbulut::qt {

// Cross-platform durable IBlockStore backed by path_sanitizer and platform_fs.
// Writes into a staging .evbpart file, flushes durably (FlushFileBuffers / fdatasync / F_FULLFSYNC),
// and atomically renames into the destination directory.
class QtFileBlockStore final : public IBlockStore {
public:
    explicit QtFileBlockStore(std::filesystem::path rootDirectory);

    [[nodiscard]] const std::filesystem::path& rootDirectory() const noexcept { return rootDir_; }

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

private:
    struct Entry {
        std::filesystem::path finalPath{};
        std::filesystem::path partPath{};
        std::uint64_t totalBytes{0};
    };

    std::filesystem::path rootDir_;
    std::unordered_map<std::string, Entry> entries_{};
};

} // namespace evbulut::qt
