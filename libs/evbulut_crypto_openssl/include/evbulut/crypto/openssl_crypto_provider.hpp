#pragma once

#include "evbulut/core/interfaces.hpp"

namespace evbulut::crypto {

// OpenSSL 4.x / 3.x EVP_* + BLAKE3 (when available) cryptographic backend.
// Runtime CPU probing selects AES-256-GCM on AES-NI/PCLMULQDQ (x86_64) or
// ARMv8 Crypto Extensions (arm64), and ChaCha20-Poly1305 otherwise.
class OpenSslCryptoProvider final : public ICryptoProvider {
public:
    OpenSslCryptoProvider() noexcept;
    ~OpenSslCryptoProvider() override;

    OpenSslCryptoProvider(const OpenSslCryptoProvider&) = delete;
    OpenSslCryptoProvider& operator=(const OpenSslCryptoProvider&) = delete;

    [[nodiscard]] bool hasHardwareAesAcceleration() const noexcept override;
    [[nodiscard]] AeadCipherSuite preferredCipherSuite() const noexcept override;
    [[nodiscard]] SecureWipeFn secureWipeFunction() const noexcept override;

    [[nodiscard]] Result<void> fillRandom(std::span<std::uint8_t> out) override;
    [[nodiscard]] bool constantTimeEquals(std::span<const std::uint8_t> a,
                                            std::span<const std::uint8_t> b) const noexcept override;

    [[nodiscard]] HashDigest hash(std::span<const std::uint8_t> data) const override;
    [[nodiscard]] HashDigest hashPair(const HashDigest& left, const HashDigest& right) const override;

    [[nodiscard]] Result<SecretBytes> hkdfSha256(std::span<const std::uint8_t> ikm,
                                                 std::span<const std::uint8_t> salt,
                                                 std::span<const std::uint8_t> info,
                                                 std::size_t outputBytes) const override;

    [[nodiscard]] Result<KeyPair> generateX25519KeyPair() override;
    [[nodiscard]] Result<SecretBytes> computeX25519SharedSecret(
        const SecretBytes& privateKey,
        const PublicKey& peerPublicKey) const override;

    [[nodiscard]] Result<SignKeyPair> generateEd25519KeyPair() override;
    [[nodiscard]] Result<Signature> signEd25519(const SecretBytes& privateKey,
                                                std::span<const std::uint8_t> message) const override;
    [[nodiscard]] bool verifyEd25519(const SignPublicKey& publicKey,
                                      std::span<const std::uint8_t> message,
                                      const Signature& signature) const override;

    [[nodiscard]] Result<std::vector<std::uint8_t>> aeadEncrypt(
        AeadCipherSuite suite,
        std::span<const std::uint8_t> key,
        const AeadNonce& nonce,
        std::span<const std::uint8_t> aad,
        std::span<const std::uint8_t> plaintext) const override;

    [[nodiscard]] Result<std::vector<std::uint8_t>> aeadDecrypt(
        AeadCipherSuite suite,
        std::span<const std::uint8_t> key,
        const AeadNonce& nonce,
        std::span<const std::uint8_t> aad,
        std::span<const std::uint8_t> ciphertextAndTag) const override;

private:
    bool hasHwAes_{false};
    void* hkdfHandle_{nullptr}; // Cached immutable EVP_KDF* (opaque in public header)
};

} // namespace evbulut::crypto
