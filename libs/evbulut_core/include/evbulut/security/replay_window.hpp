#pragma once

#include "evbulut/core/constants.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace evbulut {

// RFC 6479 O(1) sliding anti-replay window using power-of-2 bitset words.
class ReplayWindow {
public:
    ReplayWindow() noexcept = default;

    void reset() noexcept {
        initialized_ = false;
        highestSeq_ = 0;
        words_.fill(0ULL);
    }

    // Returns true if sequence is fresh (records it), false if duplicate or too old.
    [[nodiscard]] bool checkAndAccept(std::uint64_t seq) noexcept {
        if (!initialized_) {
            initialized_ = true;
            highestSeq_ = seq;
            words_.fill(0ULL);
            words_[0] = 1ULL;
            return true;
        }

        if (seq > highestSeq_) {
            const std::uint64_t diff = seq - highestSeq_;
            if (diff >= CryptoConstants::kReplayWindowBits) {
                words_.fill(0ULL);
            } else {
                const std::size_t wordShift = static_cast<std::size_t>(diff / 64ULL);
                const std::size_t bitShift = static_cast<std::size_t>(diff % 64ULL);
                for (std::size_t i = CryptoConstants::kReplayWindowWords; i > 0; --i) {
                    const std::size_t dst = i - 1;
                    std::uint64_t val = 0ULL;
                    if (dst >= wordShift) {
                        val = words_[dst - wordShift] << bitShift;
                        if (bitShift != 0U && dst > wordShift) {
                            val |= words_[dst - wordShift - 1] >> (64U - bitShift);
                        }
                    }
                    words_[dst] = val;
                }
            }
            highestSeq_ = seq;
            words_[0] |= 1ULL;
            return true;
        }

        const std::uint64_t diff = highestSeq_ - seq;
        if (diff >= CryptoConstants::kReplayWindowBits) {
            return false; // Too old (outside window)
        }

        const std::size_t wordIdx = static_cast<std::size_t>(diff / 64ULL);
        const std::size_t bitIdx = static_cast<std::size_t>(diff % 64ULL);
        const std::uint64_t mask = 1ULL << bitIdx;
        if ((words_[wordIdx] & mask) != 0ULL) {
            return false; // Replay detected
        }
        words_[wordIdx] |= mask;
        return true;
    }

    [[nodiscard]] std::uint64_t highestSequence() const noexcept { return highestSeq_; }
    [[nodiscard]] bool isInitialized() const noexcept { return initialized_; }

private:
    bool initialized_{false};
    std::uint64_t highestSeq_{0};
    std::array<std::uint64_t, CryptoConstants::kReplayWindowWords> words_{};
};

} // namespace evbulut
