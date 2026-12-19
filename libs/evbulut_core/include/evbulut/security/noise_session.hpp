#pragma once

#include "evbulut/core/constants.hpp"
#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/core/secret_bytes.hpp"
#include "evbulut/core/units.hpp"
#include "evbulut/security/replay_window.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace evbulut {

enum class HandshakeRole : std::uint8_t {
    Initiator = 0,
    Responder = 1
};

enum class HandshakeState : std::uint8_t {
    Initial = 0,
    AwaitingResponse,
    AwaitingFinish,
    Established,
    Failed
};

// Mutual-authenticated Noise_XX-inspired 3-flight handshake & AEAD framing session.
// - X25519 ephemeral + static DH for forward secrecy and identity hiding
// - Ed25519 identity signature bound to handshake transcript hash
// - Deterministic 96-bit nonce [streamId:32 | seq:64] (zero reuse risk)
// - Hardware-adaptive AEAD suite negotiation (AES-256-GCM / ChaCha20-Poly1305)
// - 6-digit Short Authentication String (SAS) verification code
// - RFC 8446 / NIST SP 800-38D rekeying thresholds
class NoiseSession {
public:
    NoiseSession(HandshakeRole role,
                 ICryptoProvider& crypto,
                 SignKeyPair localIdentity,
                 IClock* clock = nullptr);

    [[nodiscard]] HandshakeState state() const noexcept { return state_; }
    [[nodiscard]] bool isEstablished() const noexcept { return state_ == HandshakeState::Established; }
    [[nodiscard]] AeadCipherSuite negotiatedSuite() const noexcept { return suite_; }
    [[nodiscard]] const SignPublicKey& peerIdentityKey() const noexcept { return peerIdentityKey_; }
    [[nodiscard]] const std::string& verificationCode() const noexcept { return sasCode_; }
    [[nodiscard]] const HashDigest& transcriptHash() const noexcept { return transcriptHash_; }

    // 3-flight handshake API
    [[nodiscard]] Result<std::vector<std::uint8_t>> createInitiatorHello();
    [[nodiscard]] Result<std::vector<std::uint8_t>> handleInitiatorHelloAndReply(
        std::span<const std::uint8_t> msg1);
    [[nodiscard]] Result<std::vector<std::uint8_t>> handleResponderReplyAndFinish(
        std::span<const std::uint8_t> msg2);
    [[nodiscard]] Result<void> handleInitiatorFinish(
        std::span<const std::uint8_t> msg3);

    // AEAD transport protection with per-stream derived keys & anti-replay window
    [[nodiscard]] Result<std::vector<std::uint8_t>> seal(
        StreamId streamId,
        std::span<const std::uint8_t> aad,
        std::span<const std::uint8_t> plaintext,
        SequenceNumber& outSequence);

    [[nodiscard]] Result<std::vector<std::uint8_t>> open(
        StreamId streamId,
        SequenceNumber sequence,
        std::span<const std::uint8_t> aad,
        std::span<const std::uint8_t> ciphertextAndTag);

    // Rekeying support
    [[nodiscard]] bool needsRekey() const noexcept;
    [[nodiscard]] std::uint64_t currentKeyEpoch() const noexcept { return keyEpoch_; }
    [[nodiscard]] Result<void> rekey();
    [[nodiscard]] Result<void> rekeyToEpoch(std::uint64_t targetEpoch);

    // Parallel TCP data stream binding token (HKDF derived from established chaining key)
    [[nodiscard]] Result<std::array<std::uint8_t, MultiStreamConstants::kAttachTokenBytes>>
    deriveStreamAttachToken() const;
    [[nodiscard]] bool verifyStreamAttachToken(
        std::span<const std::uint8_t> candidateToken) const noexcept;

    [[nodiscard]] static AeadNonce buildNonce(StreamId streamId, SequenceNumber seq) noexcept;

private:
    struct StreamState {
        std::uint64_t nextSendSeq{0};
        ReplayWindow replayWindow{};
        std::optional<SecretBytes> cachedSendKey{};
        std::optional<SecretBytes> cachedRecvKey{};
    };

    void mixTranscript(std::span<const std::uint8_t> data);
    [[nodiscard]] Result<void> mixDh(const SecretBytes& localPriv, const PublicKey& peerPub);
    [[nodiscard]] Result<SecretBytes> deriveCurrentTempKey(std::string_view label) const;
    [[nodiscard]] Result<void> deriveTransportKeysAndSas();
    [[nodiscard]] Result<SecretBytes> deriveStreamKey(const SecretBytes& baseKey, StreamId streamId) const;
    [[nodiscard]] std::vector<std::uint8_t> buildAuthBlob(const PublicKey& localStaticPub) const;
    [[nodiscard]] Result<void> verifyAuthBlob(std::span<const std::uint8_t> blob,
                                              PublicKey& outPeerStaticPub,
                                              SignPublicKey& outPeerIdentity);

    HandshakeRole role_;
    ICryptoProvider& crypto_;
    IClock* clock_;
    HandshakeState state_{HandshakeState::Initial};
    AeadCipherSuite suite_{AeadCipherSuite::ChaCha20Poly1305};

    SignKeyPair localIdentity_;
    KeyPair localEphemeral_{};
    KeyPair localStatic_{};
    PublicKey peerEphemeral_{};
    PublicKey peerStatic_{};
    SignPublicKey peerIdentityKey_{};

    HashDigest transcriptHash_{};
    SecretBytes chainingKey_;
    SecretBytes sendKey_;
    SecretBytes recvKey_;
    std::string sasCode_{};

    std::uint64_t framesSentSinceRekey_{0};
    std::uint64_t bytesSentSinceRekey_{0};
    std::uint64_t lastRekeyUs_{0};
    std::uint64_t keyEpoch_{0};
    std::unordered_map<std::uint32_t, StreamState> streams_{};
};

} // namespace evbulut
