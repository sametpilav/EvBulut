#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/core/secret_bytes.hpp"
#include "evbulut/core/units.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace evbulut {

using HashDigest = std::array<std::uint8_t, CryptoConstants::kHashBytes>;
using PublicKey = std::array<std::uint8_t, CryptoConstants::kDhPublicKeyBytes>;
using SignPublicKey = std::array<std::uint8_t, CryptoConstants::kSignPublicKeyBytes>;
using Signature = std::array<std::uint8_t, CryptoConstants::kSignatureBytes>;
using AeadNonce = std::array<std::uint8_t, CryptoConstants::kAeadNonceBytes>;

enum class AeadCipherSuite : std::uint8_t {
    ChaCha20Poly1305 = 1,
    Aes256Gcm = 2
};

struct KeyPair {
    PublicKey publicKey{};
    SecretBytes privateKey{};
};

struct SignKeyPair {
    SignPublicKey publicKey{};
    SecretBytes privateKey{};
};

struct ChunkDescriptor {
    std::uint64_t index{0};
    std::uint64_t offset{0};
    std::uint32_t length{0};
    HashDigest hash{};
};

struct PeerInfo {
    std::string peerId{};
    std::string displayName{};
    std::string address{};
    std::uint16_t transferPort{ProtocolConstants::kDefaultTransferPort};
    std::string platform{};
    SignPublicKey identityKey{};
    std::uint64_t lastSeenEpochMs{0};
};

struct TransferProgress {
    std::string transferId{};
    std::uint64_t bytesTransferred{0};
    std::uint64_t bytesTotal{0};
    std::uint64_t bytesDeduplicated{0};
    std::uint64_t chunksCompleted{0};
    std::uint64_t chunksTotal{0};
    double completionRatio{0.0};
    double throughputBytesPerSec{0.0};
    Seconds eta{0};
};

enum class TransferState : std::uint8_t {
    Idle = 0,
    Handshaking,
    Offering,
    NegotiatingDelta,
    Transferring,
    Verifying,
    Committing,
    Paused,
    Completed,
    Cancelled,
    Failed
};

// Monotonic clock abstraction for deterministic unit/network simulation tests.
class IClock {
public:
    virtual ~IClock() = default;
    [[nodiscard]] virtual std::uint64_t nowMicroseconds() const noexcept = 0;
};

// Cryptographic primitives abstraction (implemented by evbulut_crypto_openssl).
class ICryptoProvider {
public:
    virtual ~ICryptoProvider() = default;

    [[nodiscard]] virtual bool hasHardwareAesAcceleration() const noexcept = 0;
    [[nodiscard]] virtual AeadCipherSuite preferredCipherSuite() const noexcept = 0;
    [[nodiscard]] virtual SecureWipeFn secureWipeFunction() const noexcept = 0;

    [[nodiscard]] virtual Result<void> fillRandom(std::span<std::uint8_t> out) = 0;
    [[nodiscard]] virtual bool constantTimeEquals(std::span<const std::uint8_t> a,
                                                    std::span<const std::uint8_t> b) const noexcept = 0;

    [[nodiscard]] virtual HashDigest hash(std::span<const std::uint8_t> data) const = 0;
    [[nodiscard]] virtual HashDigest hashPair(const HashDigest& left, const HashDigest& right) const = 0;

    [[nodiscard]] virtual Result<SecretBytes> hkdfSha256(std::span<const std::uint8_t> ikm,
                                                         std::span<const std::uint8_t> salt,
                                                         std::span<const std::uint8_t> info,
                                                         std::size_t outputBytes) const = 0;

    [[nodiscard]] virtual Result<KeyPair> generateX25519KeyPair() = 0;
    [[nodiscard]] virtual Result<SecretBytes> computeX25519SharedSecret(
        const SecretBytes& privateKey,
        const PublicKey& peerPublicKey) const = 0;

    [[nodiscard]] virtual Result<SignKeyPair> generateEd25519KeyPair() = 0;
    [[nodiscard]] virtual Result<Signature> signEd25519(const SecretBytes& privateKey,
                                                        std::span<const std::uint8_t> message) const = 0;
    [[nodiscard]] virtual bool verifyEd25519(const SignPublicKey& publicKey,
                                              std::span<const std::uint8_t> message,
                                              const Signature& signature) const = 0;

    [[nodiscard]] virtual Result<std::vector<std::uint8_t>> aeadEncrypt(
        AeadCipherSuite suite,
        std::span<const std::uint8_t> key,
        const AeadNonce& nonce,
        std::span<const std::uint8_t> aad,
        std::span<const std::uint8_t> plaintext) const = 0;

    [[nodiscard]] virtual Result<std::vector<std::uint8_t>> aeadDecrypt(
        AeadCipherSuite suite,
        std::span<const std::uint8_t> key,
        const AeadNonce& nonce,
        std::span<const std::uint8_t> aad,
        std::span<const std::uint8_t> ciphertextAndTag) const = 0;
};

// Content chunking abstraction (FastCDC default).
class IChunkingStrategy {
public:
    virtual ~IChunkingStrategy() = default;
    [[nodiscard]] virtual std::vector<ChunkDescriptor> split(
        std::span<const std::uint8_t> data,
        const ICryptoProvider& crypto) const = 0;
};

// Compression backend abstraction (optional Zstd).
class ICompressionCodec {
public:
    virtual ~ICompressionCodec() = default;
    [[nodiscard]] virtual std::uint8_t codecId() const noexcept = 0;
    [[nodiscard]] virtual Result<std::vector<std::uint8_t>> compress(
        std::span<const std::uint8_t> input,
        int level) const = 0;
    [[nodiscard]] virtual Result<std::vector<std::uint8_t>> decompress(
        std::span<const std::uint8_t> input,
        std::size_t maxOutputBytes) const = 0;
};

// Erasure coding abstraction (systematic GF(2^8) Reed-Solomon).
class IFecCodec {
public:
    virtual ~IFecCodec() = default;
    [[nodiscard]] virtual Result<std::vector<std::vector<std::uint8_t>>> encode(
        const std::vector<std::span<const std::uint8_t>>& dataShards,
        std::size_t parityCount) const = 0;
    [[nodiscard]] virtual Result<std::vector<std::vector<std::uint8_t>>> reconstruct(
        std::size_t dataCount,
        std::size_t parityCount,
        const std::vector<std::optional<std::span<const std::uint8_t>>>& shards) const = 0;
};

// Transport abstraction (multi-stream TCP in Phase 1; in-memory simulator for tests).
class ITransportChannel {
public:
    virtual ~ITransportChannel() = default;
    [[nodiscard]] virtual Result<void> sendFrame(StreamId stream,
                                                 std::span<const std::uint8_t> bytes) = 0;
    virtual void close() = 0;
    [[nodiscard]] virtual bool isOpen() const noexcept = 0;
};

// Storage abstraction for staging, resume bitmaps, and atomic commits.
class IBlockStore {
public:
    virtual ~IBlockStore() = default;
    [[nodiscard]] virtual Result<void> prepare(const std::string& transferId,
                                               const std::string& relativePath,
                                               std::uint64_t totalBytes) = 0;
    [[nodiscard]] virtual Result<void> writeChunk(const std::string& transferId,
                                                  std::uint64_t offset,
                                                  std::span<const std::uint8_t> data) = 0;
    [[nodiscard]] virtual Result<std::vector<std::uint8_t>> readChunk(
        const std::string& transferId,
        std::uint64_t offset,
        std::uint32_t length) = 0;
    [[nodiscard]] virtual Result<void> commit(const std::string& transferId) = 0;
    virtual void abort(const std::string& transferId) = 0;
};

// LAN peer discovery backend abstraction.
class IDiscoveryBackend {
public:
    using PeerCallback = std::function<void(const PeerInfo&)>;
    using PeerLostCallback = std::function<void(const std::string& peerId)>;

    virtual ~IDiscoveryBackend() = default;
    [[nodiscard]] virtual Result<void> start(const PeerInfo& localPeer,
                                             PeerCallback onDiscovered,
                                             PeerLostCallback onLost) = 0;
    virtual void stop() = 0;
};

// Observer interface for decoupled progress / state reporting.
class ITransferObserver {
public:
    virtual ~ITransferObserver() = default;
    virtual void onStateChanged(TransferState state) = 0;
    virtual void onProgress(const TransferProgress& progress) = 0;
    virtual void onError(const Error& error) = 0;
};

// Bounded-memory random/sequential byte source for streaming multi-GB files.
class IByteSource {
public:
    virtual ~IByteSource() = default;
    [[nodiscard]] virtual std::uint64_t totalSize() const noexcept = 0;
    [[nodiscard]] virtual Result<std::size_t> readAt(std::uint64_t offset,
                                                     std::span<std::uint8_t> dst) = 0;
};

} // namespace evbulut
