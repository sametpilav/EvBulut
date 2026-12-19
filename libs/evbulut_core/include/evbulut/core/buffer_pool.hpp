#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/result.hpp"

#include <bit>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

namespace evbulut {

class SlabBufferPool;

// RAII handle returning a slab block automatically to its owning pool.
class BufferLease {
public:
    BufferLease() noexcept = default;
    BufferLease(const BufferLease&) = delete;
    BufferLease& operator=(const BufferLease&) = delete;

    BufferLease(BufferLease&& other) noexcept
        : pool_(other.pool_), index_(other.index_), data_(other.data_),
          capacity_(other.capacity_), used_(other.used_) {
        other.pool_ = nullptr;
        other.data_ = nullptr;
        other.capacity_ = 0;
        other.used_ = 0;
    }

    BufferLease& operator=(BufferLease&& other) noexcept {
        if (this != &other) {
            release();
            pool_ = other.pool_;
            index_ = other.index_;
            data_ = other.data_;
            capacity_ = other.capacity_;
            used_ = other.used_;
            other.pool_ = nullptr;
            other.data_ = nullptr;
            other.capacity_ = 0;
            other.used_ = 0;
        }
        return *this;
    }

    ~BufferLease() noexcept {
        release();
    }

    void release() noexcept;

    [[nodiscard]] bool valid() const noexcept { return data_ != nullptr; }
    [[nodiscard]] explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] std::uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }
    [[nodiscard]] std::size_t size() const noexcept { return used_; }

    void setSize(std::size_t n) noexcept {
        used_ = (n <= capacity_) ? n : capacity_;
    }

    [[nodiscard]] std::span<std::uint8_t> writableSpan() noexcept {
        return {data_, capacity_};
    }

    [[nodiscard]] std::span<const std::uint8_t> readableSpan() const noexcept {
        return {data_, used_};
    }

private:
    friend class SlabBufferPool;

    BufferLease(SlabBufferPool* pool, std::size_t index, std::uint8_t* data, std::size_t capacity) noexcept
        : pool_(pool), index_(index), data_(data), capacity_(capacity), used_(0) {}

    SlabBufferPool* pool_{nullptr};
    std::size_t index_{0};
    std::uint8_t* data_{nullptr};
    std::size_t capacity_{0};
    std::size_t used_{0};
};

// Bounded, pre-allocated contiguous slab pool eliminating per-packet heap allocations.
class SlabBufferPool : public std::enable_shared_from_this<SlabBufferPool> {
public:
    SlabBufferPool(std::size_t blockBytes = BufferPoolConstants::kDefaultBlockBytes,
                   std::size_t blockCount = BufferPoolConstants::kDefaultBlockCount)
        : blockBytes_(blockBytes),
          blockCount_(blockCount),
          storage_(blockBytes * blockCount, 0) {
        freeList_.reserve(blockCount_);
        for (std::size_t i = blockCount_; i > 0; --i) {
            freeList_.push_back(i - 1);
        }
    }

    SlabBufferPool(const SlabBufferPool&) = delete;
    SlabBufferPool& operator=(const SlabBufferPool&) = delete;

    [[nodiscard]] Result<BufferLease> acquire() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (freeList_.empty()) {
            return Error::make(ErrorCategory::ResourceLimit, ErrorCode::PoolExhausted,
                               "SlabBufferPool has no free blocks available");
        }
        const std::size_t idx = freeList_.back();
        freeList_.pop_back();
        return BufferLease(this, idx, storage_.data() + (idx * blockBytes_), blockBytes_);
    }

    [[nodiscard]] std::size_t blockBytes() const noexcept { return blockBytes_; }
    [[nodiscard]] std::size_t blockCount() const noexcept { return blockCount_; }

    [[nodiscard]] std::size_t availableBlocks() const noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        return freeList_.size();
    }

private:
    friend class BufferLease;

    void returnBlock(std::size_t index) noexcept {
        std::lock_guard<std::mutex> lock(mutex_);
        freeList_.push_back(index);
    }

    std::size_t blockBytes_;
    std::size_t blockCount_;
    std::vector<std::uint8_t> storage_;
    mutable std::mutex mutex_;
    std::vector<std::size_t> freeList_;
};

inline void BufferLease::release() noexcept {
    if (pool_ != nullptr) {
        pool_->returnBlock(index_);
        pool_ = nullptr;
        data_ = nullptr;
        capacity_ = 0;
        used_ = 0;
    }
}

} // namespace evbulut
