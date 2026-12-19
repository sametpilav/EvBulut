#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <optional>
#include <unordered_map>

namespace evbulut {

struct LocalChunkRef {
    std::filesystem::path filePath{};
    std::uint64_t offset{0};
    std::uint32_t length{0};
};

// Bounded local chunk hash index enabling cross-file delta deduplication inside
// a receiver's target directory without transferring redundant LAN bytes.
class LocalChunkIndex {
public:
    explicit LocalChunkIndex(std::size_t maxEntries = StreamingConstants::kMaxLocalDedupEntries) noexcept
        : maxEntries_(maxEntries) {}

    // Inserts a chunk reference if capacity allows. Returns false if full or already present.
    bool insert(const HashDigest& hash, LocalChunkRef ref);

    [[nodiscard]] std::optional<LocalChunkRef> find(const HashDigest& hash) const noexcept;
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] bool isFull() const noexcept { return entries_.size() >= maxEntries_; }
    void clear() noexcept { entries_.clear(); }

private:
    struct DigestHasher {
        std::size_t operator()(const HashDigest& h) const noexcept {
            std::size_t v = 0;
            std::memcpy(&v, h.data(), sizeof(v));
            return v;
        }
    };

    std::size_t maxEntries_;
    std::unordered_map<HashDigest, LocalChunkRef, DigestHasher> entries_{};
};

} // namespace evbulut
