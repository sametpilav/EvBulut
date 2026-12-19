#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace evbulut {

// Thread-safe dynamic work queue distributing missing chunk indices across
// N parallel TCP data streams (fast streams naturally pull more chunks).
class ChunkWorkQueue {
public:
    ChunkWorkQueue() = default;

    void reset(std::span<const std::uint64_t> chunkIndices) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.assign(chunkIndices.begin(), chunkIndices.end());
    }

    [[nodiscard]] std::optional<std::uint64_t> pop() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty()) {
            return std::nullopt;
        }
        const std::uint64_t idx = queue_.front();
        queue_.pop_front();
        return idx;
    }

    void requeueFront(std::uint64_t chunkIndex) {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.push_front(chunkIndex);
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        queue_.clear();
    }

    [[nodiscard]] std::size_t remaining() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    [[nodiscard]] bool empty() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.empty();
    }

private:
    mutable std::mutex mutex_{};
    std::deque<std::uint64_t> queue_{};
};

} // namespace evbulut
