#include "evbulut/protocol/local_chunk_index.hpp"

namespace evbulut {

bool LocalChunkIndex::insert(const HashDigest& hash, LocalChunkRef ref) {
    if (entries_.size() >= maxEntries_) {
        return false;
    }
    auto [it, inserted] = entries_.try_emplace(hash, std::move(ref));
    (void)it;
    return inserted;
}

std::optional<LocalChunkRef> LocalChunkIndex::find(const HashDigest& hash) const noexcept {
    const auto it = entries_.find(hash);
    if (it == entries_.end()) {
        return std::nullopt;
    }
    return it->second;
}

} // namespace evbulut
