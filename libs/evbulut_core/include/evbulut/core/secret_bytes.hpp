#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace evbulut {

// Portable constant-time-safe zeroing fallback using volatile write barrier.
// Crypto providers can inject OPENSSL_cleanse for stronger compiler-barrier guarantees.
inline void defaultSecureWipe(std::uint8_t* data, std::size_t size) noexcept {
    volatile std::uint8_t* p = data;
    while (size-- > 0) {
        *p++ = 0;
    }
}

using SecureWipeFn = void (*)(std::uint8_t*, std::size_t) noexcept;

// Move-only RAII container for key material. Automatically wiped on destruction.
class SecretBytes {
public:
    explicit SecretBytes(SecureWipeFn wipe = &defaultSecureWipe) noexcept
        : wipe_(wipe ? wipe : &defaultSecureWipe) {}

    explicit SecretBytes(std::size_t size, SecureWipeFn wipe = &defaultSecureWipe)
        : data_(size, 0), wipe_(wipe ? wipe : &defaultSecureWipe) {}

    explicit SecretBytes(std::span<const std::uint8_t> src, SecureWipeFn wipe = &defaultSecureWipe)
        : data_(src.begin(), src.end()), wipe_(wipe ? wipe : &defaultSecureWipe) {}

    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;

    SecretBytes(SecretBytes&& other) noexcept
        : data_(std::move(other.data_)), wipe_(other.wipe_) {
        other.data_.clear();
    }

    SecretBytes& operator=(SecretBytes&& other) noexcept {
        if (this != &other) {
            wipeNow();
            data_ = std::move(other.data_);
            wipe_ = other.wipe_;
            other.data_.clear();
        }
        return *this;
    }

    ~SecretBytes() noexcept {
        wipeNow();
    }

    void wipeNow() noexcept {
        if (!data_.empty()) {
            wipe_(data_.data(), data_.size());
            data_.clear();
        }
    }

    [[nodiscard]] std::size_t size() const noexcept { return data_.size(); }
    [[nodiscard]] bool empty() const noexcept { return data_.empty(); }
    [[nodiscard]] std::uint8_t* data() noexcept { return data_.data(); }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_.data(); }
    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return data_; }
    [[nodiscard]] std::span<const std::uint8_t> span() const noexcept { return data_; }

private:
    std::vector<std::uint8_t> data_{};
    SecureWipeFn wipe_{&defaultSecureWipe};
};

// Fixed-size stack secret buffer (move/copy wipes source on destruction).
template <std::size_t N>
class FixedSecret {
public:
    FixedSecret() noexcept = default;

    FixedSecret(const FixedSecret&) = delete;
    FixedSecret& operator=(const FixedSecret&) = delete;

    FixedSecret(FixedSecret&& other) noexcept : bytes_(other.bytes_) {
        defaultSecureWipe(other.bytes_.data(), N);
    }

    FixedSecret& operator=(FixedSecret&& other) noexcept {
        if (this != &other) {
            wipeNow();
            bytes_ = other.bytes_;
            defaultSecureWipe(other.bytes_.data(), N);
        }
        return *this;
    }

    ~FixedSecret() noexcept {
        wipeNow();
    }

    void wipeNow() noexcept {
        defaultSecureWipe(bytes_.data(), N);
    }

    [[nodiscard]] constexpr std::size_t size() const noexcept { return N; }
    [[nodiscard]] std::uint8_t* data() noexcept { return bytes_.data(); }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return bytes_.data(); }
    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return bytes_; }
    [[nodiscard]] std::span<const std::uint8_t> span() const noexcept { return bytes_; }

private:
    std::array<std::uint8_t, N> bytes_{};
};

} // namespace evbulut
