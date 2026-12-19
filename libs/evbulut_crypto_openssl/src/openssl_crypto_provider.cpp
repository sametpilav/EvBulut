#include "evbulut/crypto/openssl_crypto_provider.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#if defined(EVBULUT_HAS_BLAKE3) && EVBULUT_HAS_BLAKE3
    #include <blake3.h>
#endif

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    #include <intrin.h>
#elif (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
    #include <cpuid.h>
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    #include <sys/sysctl.h>
#elif defined(__linux__) && defined(__aarch64__)
    #include <asm/hwcap.h>
    #include <sys/auxv.h>
#endif

#include <array>
#include <cstring>
#include <memory>

namespace evbulut::crypto {
namespace {

void opensslCleanseWrapper(std::uint8_t* ptr, std::size_t len) noexcept {
    OPENSSL_cleanse(ptr, len);
}

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using EvpKdfPtr = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using EvpKdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

bool detectHardwareAes() noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    int cpuInfo[4] = {0, 0, 0, 0};
    __cpuid(cpuInfo, 1);
    const bool hasPclmul = (cpuInfo[2] & (1 << 1)) != 0;
    const bool hasAesNi = (cpuInfo[2] & (1 << 25)) != 0;
    return hasAesNi && hasPclmul;
#elif (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx) == 0) {
        return false;
    }
    const bool hasPclmul = (ecx & (1U << 1U)) != 0U;
    const bool hasAesNi = (ecx & (1U << 25U)) != 0U;
    return hasAesNi && hasPclmul;
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    int hasAes = 0;
    std::size_t len = sizeof(hasAes);
    if (::sysctlbyname("hw.optional.arm.FEAT_AES", &hasAes, &len, nullptr, 0) == 0 && hasAes == 1) {
        return true;
    }
    return false;
#elif defined(__linux__) && defined(__aarch64__)
    const unsigned long hwcap = ::getauxval(AT_HWCAP);
    #if defined(HWCAP_AES) && defined(HWCAP_PMULL)
        return (hwcap & HWCAP_AES) != 0UL && (hwcap & HWCAP_PMULL) != 0UL;
    #else
        (void)hwcap;
        return false;
    #endif
#else
    return false;
#endif
}

const EVP_CIPHER* cipherForSuite(AeadCipherSuite suite) noexcept {
    switch (suite) {
        case AeadCipherSuite::Aes256Gcm:
            return EVP_aes_256_gcm();
        case AeadCipherSuite::ChaCha20Poly1305:
            return EVP_chacha20_poly1305();
    }
    return nullptr;
}

} // namespace

OpenSslCryptoProvider::OpenSslCryptoProvider() noexcept
    : hasHwAes_(detectHardwareAes()),
      hkdfHandle_(EVP_KDF_fetch(nullptr, "HKDF", nullptr)) {}

OpenSslCryptoProvider::~OpenSslCryptoProvider() {
    if (hkdfHandle_ != nullptr) {
        EVP_KDF_free(static_cast<EVP_KDF*>(hkdfHandle_));
        hkdfHandle_ = nullptr;
    }
}

bool OpenSslCryptoProvider::hasHardwareAesAcceleration() const noexcept {
    return hasHwAes_;
}

AeadCipherSuite OpenSslCryptoProvider::preferredCipherSuite() const noexcept {
    return hasHwAes_ ? AeadCipherSuite::Aes256Gcm : AeadCipherSuite::ChaCha20Poly1305;
}

SecureWipeFn OpenSslCryptoProvider::secureWipeFunction() const noexcept {
    return &opensslCleanseWrapper;
}

Result<void> OpenSslCryptoProvider::fillRandom(std::span<std::uint8_t> out) {
    if (out.empty()) {
        return Result<void>::ok();
    }
    if (RAND_bytes(out.data(), static_cast<int>(out.size())) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "OpenSSL RAND_bytes failed");
    }
    return Result<void>::ok();
}

bool OpenSslCryptoProvider::constantTimeEquals(std::span<const std::uint8_t> a,
                                                 std::span<const std::uint8_t> b) const noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

HashDigest OpenSslCryptoProvider::hash(std::span<const std::uint8_t> data) const {
    HashDigest digest{};
#if defined(EVBULUT_HAS_BLAKE3) && EVBULUT_HAS_BLAKE3
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    if (!data.empty()) {
        blake3_hasher_update(&hasher, data.data(), data.size());
    }
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
#else
    unsigned int outLen = 0;
    EVP_Digest(data.data(), data.size(), digest.data(), &outLen, EVP_sha256(), nullptr);
#endif
    return digest;
}

HashDigest OpenSslCryptoProvider::hashPair(const HashDigest& left, const HashDigest& right) const {
    std::array<std::uint8_t, 2 * CryptoConstants::kHashBytes> buf{};
    std::memcpy(buf.data(), left.data(), left.size());
    std::memcpy(buf.data() + left.size(), right.data(), right.size());
    return hash(buf);
}

Result<SecretBytes> OpenSslCryptoProvider::hkdfSha256(std::span<const std::uint8_t> ikm,
                                                      std::span<const std::uint8_t> salt,
                                                      std::span<const std::uint8_t> info,
                                                      std::size_t outputBytes) const {
    auto* kdf = static_cast<EVP_KDF*>(hkdfHandle_);
    if (kdf == nullptr) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "OpenSSL HKDF handle unavailable");
    }
    EvpKdfCtxPtr ctx(EVP_KDF_CTX_new(kdf), &EVP_KDF_CTX_free);
    if (!ctx) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to allocate HKDF context");
    }

    char digestName[] = "SHA256";
    std::array<OSSL_PARAM, 5> params = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digestName, 0),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_KEY, const_cast<std::uint8_t*>(ikm.data()), ikm.size()),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, const_cast<std::uint8_t*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, const_cast<std::uint8_t*>(info.data()), info.size()),
        OSSL_PARAM_construct_end()
    };

    SecretBytes out(outputBytes, &opensslCleanseWrapper);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params.data()) <= 0) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "OpenSSL HKDF derive failed");
    }
    return out;
}

Result<KeyPair> OpenSslCryptoProvider::generateX25519KeyPair() {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "X25519 keygen init failed");
    }
    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &rawKey) <= 0 || rawKey == nullptr) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "X25519 keygen failed");
    }
    EvpPkeyPtr pkey(rawKey, &EVP_PKEY_free);

    KeyPair pair{};
    pair.privateKey = SecretBytes(CryptoConstants::kDhPrivateKeyBytes, &opensslCleanseWrapper);
    std::size_t pubLen = pair.publicKey.size();
    std::size_t privLen = pair.privateKey.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pair.publicKey.data(), &pubLen) != 1 ||
        EVP_PKEY_get_raw_private_key(pkey.get(), pair.privateKey.data(), &privLen) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to extract X25519 raw key bytes");
    }
    return pair;
}

Result<SecretBytes> OpenSslCryptoProvider::computeX25519SharedSecret(
    const SecretBytes& privateKey,
    const PublicKey& peerPublicKey) const {
    if (privateKey.size() != CryptoConstants::kDhPrivateKeyBytes) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::InvalidKeyLength,
                           "Invalid X25519 private key length");
    }
    EvpPkeyPtr priv(EVP_PKEY_new_raw_private_key(
                        EVP_PKEY_X25519, nullptr, privateKey.data(), privateKey.size()),
                    &EVP_PKEY_free);
    EvpPkeyPtr peer(EVP_PKEY_new_raw_public_key(
                        EVP_PKEY_X25519, nullptr, peerPublicKey.data(), peerPublicKey.size()),
                    &EVP_PKEY_free);
    if (!priv || !peer) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to load X25519 keys");
    }

    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(priv.get(), nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) <= 0) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "X25519 derive init failed");
    }

    SecretBytes shared(CryptoConstants::kDhSharedSecretBytes, &opensslCleanseWrapper);
    std::size_t secretLen = shared.size();
    if (EVP_PKEY_derive(ctx.get(), shared.data(), &secretLen) <= 0 ||
        secretLen != CryptoConstants::kDhSharedSecretBytes) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "X25519 shared secret derivation failed");
    }
    return shared;
}

Result<SignKeyPair> OpenSslCryptoProvider::generateEd25519KeyPair() {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Ed25519 keygen init failed");
    }
    EVP_PKEY* rawKey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &rawKey) <= 0 || rawKey == nullptr) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Ed25519 keygen failed");
    }
    EvpPkeyPtr pkey(rawKey, &EVP_PKEY_free);

    SignKeyPair pair{};
    pair.privateKey = SecretBytes(CryptoConstants::kSignPrivateKeyBytes, &opensslCleanseWrapper);
    std::size_t pubLen = pair.publicKey.size();
    std::size_t privLen = pair.privateKey.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), pair.publicKey.data(), &pubLen) != 1 ||
        EVP_PKEY_get_raw_private_key(pkey.get(), pair.privateKey.data(), &privLen) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to extract Ed25519 raw key bytes");
    }
    return pair;
}

Result<Signature> OpenSslCryptoProvider::signEd25519(const SecretBytes& privateKey,
                                                     std::span<const std::uint8_t> message) const {
    if (privateKey.size() != CryptoConstants::kSignPrivateKeyBytes) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::InvalidKeyLength,
                           "Invalid Ed25519 private key length");
    }
    EvpPkeyPtr priv(EVP_PKEY_new_raw_private_key(
                        EVP_PKEY_ED25519, nullptr, privateKey.data(), privateKey.size()),
                    &EVP_PKEY_free);
    if (!priv) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to load Ed25519 private key");
    }
    EvpMdCtxPtr mdCtx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mdCtx || EVP_DigestSignInit(mdCtx.get(), nullptr, nullptr, nullptr, priv.get()) <= 0) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Ed25519 sign init failed");
    }

    Signature sig{};
    std::size_t sigLen = sig.size();
    if (EVP_DigestSign(mdCtx.get(), sig.data(), &sigLen, message.data(), message.size()) <= 0 ||
        sigLen != sig.size()) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Ed25519 signing failed");
    }
    return sig;
}

bool OpenSslCryptoProvider::verifyEd25519(const SignPublicKey& publicKey,
                                           std::span<const std::uint8_t> message,
                                           const Signature& signature) const {
    EvpPkeyPtr pub(EVP_PKEY_new_raw_public_key(
                       EVP_PKEY_ED25519, nullptr, publicKey.data(), publicKey.size()),
                   &EVP_PKEY_free);
    if (!pub) {
        return false;
    }
    EvpMdCtxPtr mdCtx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!mdCtx || EVP_DigestVerifyInit(mdCtx.get(), nullptr, nullptr, nullptr, pub.get()) <= 0) {
        return false;
    }
    return EVP_DigestVerify(mdCtx.get(), signature.data(), signature.size(),
                            message.data(), message.size()) == 1;
}

Result<std::vector<std::uint8_t>> OpenSslCryptoProvider::aeadEncrypt(
    AeadCipherSuite suite,
    std::span<const std::uint8_t> key,
    const AeadNonce& nonce,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext) const {
    if (key.size() != CryptoConstants::kSymmetricKeyBytes) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::InvalidKeyLength,
                           "AEAD key must be 256 bits");
    }
    const EVP_CIPHER* cipher = cipherForSuite(suite);
    if (cipher == nullptr) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Unknown AEAD cipher suite");
    }

    thread_local EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to allocate thread-local AEAD encrypt context");
    }
    EVP_CIPHER_CTX_reset(ctx.get());
    if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
                            static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD encrypt init failed");
    }

    int outLen = 0;
    if (!aad.empty() &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &outLen, aad.data(), static_cast<int>(aad.size())) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD AAD processing failed");
    }

    std::vector<std::uint8_t> out(plaintext.size() + CryptoConstants::kAeadTagBytes);
    int totalLen = 0;
    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), out.data(), &outLen,
                              plaintext.data(), static_cast<int>(plaintext.size())) != 1) {
            return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                               "AEAD encrypt update failed");
        }
        totalLen += outLen;
    }

    if (EVP_EncryptFinal_ex(ctx.get(), out.data() + totalLen, &outLen) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD encrypt finalize failed");
    }
    totalLen += outLen;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG,
                            static_cast<int>(CryptoConstants::kAeadTagBytes),
                            out.data() + totalLen) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD get tag failed");
    }
    out.resize(static_cast<std::size_t>(totalLen) + CryptoConstants::kAeadTagBytes);
    return out;
}

Result<std::vector<std::uint8_t>> OpenSslCryptoProvider::aeadDecrypt(
    AeadCipherSuite suite,
    std::span<const std::uint8_t> key,
    const AeadNonce& nonce,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertextAndTag) const {
    if (key.size() != CryptoConstants::kSymmetricKeyBytes) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::InvalidKeyLength,
                           "AEAD key must be 256 bits");
    }
    if (ciphertextAndTag.size() < CryptoConstants::kAeadTagBytes) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::AuthenticationFailed,
                           "Ciphertext shorter than AEAD authentication tag");
    }
    const EVP_CIPHER* cipher = cipherForSuite(suite);
    if (cipher == nullptr) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Unknown AEAD cipher suite");
    }

    const std::size_t ctLen = ciphertextAndTag.size() - CryptoConstants::kAeadTagBytes;
    const std::uint8_t* tagPtr = ciphertextAndTag.data() + ctLen;

    thread_local EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "Failed to allocate thread-local AEAD decrypt context");
    }
    EVP_CIPHER_CTX_reset(ctx.get());
    if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN,
                            static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD decrypt init failed");
    }

    int outLen = 0;
    if (!aad.empty() &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &outLen, aad.data(), static_cast<int>(aad.size())) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD AAD processing failed");
    }

    std::vector<std::uint8_t> out(ctLen);
    int totalLen = 0;
    if (ctLen > 0U) {
        if (EVP_DecryptUpdate(ctx.get(), out.data(), &outLen,
                              ciphertextAndTag.data(), static_cast<int>(ctLen)) != 1) {
            return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                               "AEAD decrypt update failed");
        }
        totalLen += outLen;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                            static_cast<int>(CryptoConstants::kAeadTagBytes),
                            const_cast<std::uint8_t*>(tagPtr)) != 1) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::CryptoBackendFailure,
                           "AEAD set tag failed");
    }

    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + totalLen, &outLen) <= 0) {
        opensslCleanseWrapper(out.data(), out.size());
        return Error::make(ErrorCategory::Crypto, ErrorCode::AuthenticationFailed,
                           "AEAD authentication tag verification failed");
    }
    totalLen += outLen;
    out.resize(static_cast<std::size_t>(totalLen));
    return out;
}

} // namespace evbulut::crypto
