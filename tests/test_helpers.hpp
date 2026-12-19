#pragma once

#include "evbulut/core/interfaces.hpp"

#include <cstring>
#include <unordered_map>

namespace evbulut::test {

class FakeClock final : public IClock {
public:
    explicit FakeClock(std::uint64_t initialUs = 1'000'000ULL) noexcept : nowUs_(initialUs) {}
    [[nodiscard]] std::uint64_t nowMicroseconds() const noexcept override { return nowUs_; }
    void advance(std::uint64_t deltaUs) noexcept { nowUs_ += deltaUs; }
private:
    std::uint64_t nowUs_;
};

// Lightweight deterministic hash provider for core tests without OpenSSL dependency.
class TestSimpleCrypto final : public ICryptoProvider {
public:
    [[nodiscard]] bool hasHardwareAesAcceleration() const noexcept override { return false; }
    [[nodiscard]] AeadCipherSuite preferredCipherSuite() const noexcept override {
        return AeadCipherSuite::ChaCha20Poly1305;
    }
    [[nodiscard]] SecureWipeFn secureWipeFunction() const noexcept override { return &defaultSecureWipe; }
    [[nodiscard]] Result<void> fillRandom(std::span<std::uint8_t> out) override {
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<std::uint8_t>(i);
        }
        return Result<void>::ok();
    }
    [[nodiscard]] bool constantTimeEquals(std::span<const std::uint8_t> a,
                                            std::span<const std::uint8_t> b) const noexcept override {
        if (a.size() != b.size()) return false;
        std::uint8_t diff = 0;
        for (std::size_t i = 0; i < a.size(); ++i) diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
        return diff == 0;
    }
    [[nodiscard]] HashDigest hash(std::span<const std::uint8_t> data) const override {
        // 4 independent 64-bit FNV-1a lanes ONLY for non-security unit tests (FastCDC/Merkle shape).
        std::array<std::uint64_t, 4> lanes = {
            0xCBF29CE484222325ULL, 0xAF63DC4C8601EC8CULL,
            0x9E3779B97F4A7C15ULL, 0xD1B54A32D192ED03ULL};
        for (std::size_t i = 0; i < data.size(); ++i) {
            for (std::size_t l = 0; l < lanes.size(); ++l) {
                lanes[l] ^= static_cast<std::uint64_t>(data[i] + l);
                lanes[l] *= 0x100000001B3ULL;
            }
        }
        HashDigest d{};
        std::memcpy(d.data(), lanes.data(), d.size());
        return d;
    }
    [[nodiscard]] HashDigest hashPair(const HashDigest& left, const HashDigest& right) const override {
        std::array<std::uint8_t, 64> buf{};
        std::memcpy(buf.data(), left.data(), 32);
        std::memcpy(buf.data() + 32, right.data(), 32);
        return hash(buf);
    }
    [[nodiscard]] Result<SecretBytes> hkdfSha256(std::span<const std::uint8_t>,
                                                 std::span<const std::uint8_t>,
                                                 std::span<const std::uint8_t>,
                                                 std::size_t) const override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
    [[nodiscard]] Result<KeyPair> generateX25519KeyPair() override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
    [[nodiscard]] Result<SecretBytes> computeX25519SharedSecret(const SecretBytes&, const PublicKey&) const override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
    [[nodiscard]] Result<SignKeyPair> generateEd25519KeyPair() override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
    [[nodiscard]] Result<Signature> signEd25519(const SecretBytes&, std::span<const std::uint8_t>) const override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
    [[nodiscard]] bool verifyEd25519(const SignPublicKey&, std::span<const std::uint8_t>, const Signature&) const override {
        return false;
    }
    [[nodiscard]] Result<std::vector<std::uint8_t>> aeadEncrypt(AeadCipherSuite, std::span<const std::uint8_t>,
                                                                const AeadNonce&, std::span<const std::uint8_t>,
                                                                std::span<const std::uint8_t>) const override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
    [[nodiscard]] Result<std::vector<std::uint8_t>> aeadDecrypt(AeadCipherSuite, std::span<const std::uint8_t>,
                                                                const AeadNonce&, std::span<const std::uint8_t>,
                                                                std::span<const std::uint8_t>) const override {
        return Error::make(ErrorCategory::Crypto, ErrorCode::UnsupportedFeature);
    }
};

class InMemoryBlockStore final : public IBlockStore {
public:
    [[nodiscard]] Result<void> prepare(const std::string& transferId,
                                       const std::string& /*relativePath*/,
                                       std::uint64_t totalBytes) override {
        buffers_[transferId].assign(static_cast<std::size_t>(totalBytes), 0U);
        return Result<void>::ok();
    }

    [[nodiscard]] Result<void> writeChunk(const std::string& transferId,
                                          std::uint64_t offset,
                                          std::span<const std::uint8_t> data) override {
        auto it = buffers_.find(transferId);
        if (it == buffers_.end()) return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound);
        if (offset + data.size() > it->second.size()) {
            return Error::make(ErrorCategory::Security, ErrorCode::OverflowDetected);
        }
        std::memcpy(it->second.data() + offset, data.data(), data.size());
        return Result<void>::ok();
    }

    [[nodiscard]] Result<std::vector<std::uint8_t>> readChunk(const std::string& transferId,
                                                              std::uint64_t offset,
                                                              std::uint32_t length) override {
        auto it = buffers_.find(transferId);
        if (it == buffers_.end()) return Error::make(ErrorCategory::NotFound, ErrorCode::NotFound);
        return std::vector<std::uint8_t>(it->second.begin() + static_cast<std::ptrdiff_t>(offset),
                                         it->second.begin() + static_cast<std::ptrdiff_t>(offset + length));
    }

    [[nodiscard]] Result<void> commit(const std::string& transferId) override {
        committed_[transferId] = buffers_[transferId];
        return Result<void>::ok();
    }

    void abort(const std::string& transferId) override {
        buffers_.erase(transferId);
    }

    [[nodiscard]] const std::vector<std::uint8_t>& committed(const std::string& transferId) const {
        return committed_.at(transferId);
    }

private:
    std::unordered_map<std::string, std::vector<std::uint8_t>> buffers_{};
    std::unordered_map<std::string, std::vector<std::uint8_t>> committed_{};
};

} // namespace evbulut::test
