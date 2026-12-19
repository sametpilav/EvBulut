#include "evbulut/security/noise_session.hpp"

#include "evbulut/protocol/wire_codec.hpp"

#include <array>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace evbulut {
namespace {

constexpr std::size_t kSuiteByteSize = 1;
constexpr std::size_t kMsg1Size = CryptoConstants::kDhPublicKeyBytes + kSuiteByteSize;
constexpr std::size_t kAuthBlobSize =
    CryptoConstants::kDhPublicKeyBytes +
    CryptoConstants::kSignPublicKeyBytes +
    CryptoConstants::kSignatureBytes;
constexpr std::size_t kMsg2HeaderSize = CryptoConstants::kDhPublicKeyBytes + kSuiteByteSize;

constexpr std::string_view kProtocolName = "Noise_XX_25519_AEAD_BLAKE3_EBP1";
constexpr std::string_view kHandshakeKey1Label = "evbulut-hs-k1";
constexpr std::string_view kHandshakeKey2Label = "evbulut-hs-k2";
constexpr std::string_view kInitiatorToResponderLabel = "evbulut-tx-i2r";
constexpr std::string_view kResponderToInitiatorLabel = "evbulut-tx-r2i";
constexpr std::string_view kRekeyLabel = "evbulut-rekey-v1";

std::span<const std::uint8_t> asBytes(std::string_view sv) noexcept {
    return {reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size()};
}

AeadNonce makeHandshakeNonce(std::uint64_t step) noexcept {
    return NoiseSession::buildNonce(StreamId{0U}, SequenceNumber{step});
}

} // namespace

NoiseSession::NoiseSession(HandshakeRole role,
                           ICryptoProvider& crypto,
                           SignKeyPair localIdentity,
                           IClock* clock)
    : role_(role),
      crypto_(crypto),
      clock_(clock),
      suite_(crypto.preferredCipherSuite()),
      localIdentity_(std::move(localIdentity)),
      chainingKey_(crypto.secureWipeFunction()),
      sendKey_(crypto.secureWipeFunction()),
      recvKey_(crypto.secureWipeFunction()) {
    transcriptHash_ = crypto_.hash(asBytes(kProtocolName));
    chainingKey_ = SecretBytes(transcriptHash_, crypto_.secureWipeFunction());
}

AeadNonce NoiseSession::buildNonce(StreamId streamId, SequenceNumber seq) noexcept {
    AeadNonce nonce{};
    wire_le::writeU32(nonce.data(), streamId.value);
    wire_le::writeU64(nonce.data() + ProtocolConstants::kStreamIdFieldBytes, seq.value);
    return nonce;
}

void NoiseSession::mixTranscript(std::span<const std::uint8_t> data) {
    std::vector<std::uint8_t> combined(transcriptHash_.size() + data.size());
    std::memcpy(combined.data(), transcriptHash_.data(), transcriptHash_.size());
    if (!data.empty()) {
        std::memcpy(combined.data() + transcriptHash_.size(), data.data(), data.size());
    }
    transcriptHash_ = crypto_.hash(combined);
}

Result<void> NoiseSession::mixDh(const SecretBytes& localPriv, const PublicKey& peerPub) {
    auto dhRes = crypto_.computeX25519SharedSecret(localPriv, peerPub);
    if (!dhRes) {
        return dhRes.error();
    }
    auto nextCk = crypto_.hkdfSha256(
        dhRes.value().span(),
        chainingKey_.span(),
        asBytes(kProtocolName),
        CryptoConstants::kSymmetricKeyBytes);
    if (!nextCk) {
        return nextCk.error();
    }
    chainingKey_ = std::move(nextCk.value());
    return Result<void>::ok();
}

Result<SecretBytes> NoiseSession::deriveCurrentTempKey(std::string_view label) const {
    return crypto_.hkdfSha256(
        chainingKey_.span(),
        transcriptHash_,
        asBytes(label),
        CryptoConstants::kSymmetricKeyBytes);
}

std::vector<std::uint8_t> NoiseSession::buildAuthBlob(const PublicKey& localStaticPub) const {
    std::vector<std::uint8_t> blob(kAuthBlobSize);
    std::memcpy(blob.data(), localStaticPub.data(), localStaticPub.size());
    std::memcpy(blob.data() + localStaticPub.size(),
                localIdentity_.publicKey.data(),
                localIdentity_.publicKey.size());

    // Bind Ed25519 identity signature to current transcript hash + static X25519 key
    std::vector<std::uint8_t> signInput(transcriptHash_.size() + localStaticPub.size());
    std::memcpy(signInput.data(), transcriptHash_.data(), transcriptHash_.size());
    std::memcpy(signInput.data() + transcriptHash_.size(), localStaticPub.data(), localStaticPub.size());

    auto sigRes = crypto_.signEd25519(localIdentity_.privateKey, signInput);
    if (sigRes) {
        std::memcpy(blob.data() + localStaticPub.size() + localIdentity_.publicKey.size(),
                    sigRes.value().data(),
                    sigRes.value().size());
    }
    return blob;
}

Result<void> NoiseSession::verifyAuthBlob(std::span<const std::uint8_t> blob,
                                          PublicKey& outPeerStaticPub,
                                          SignPublicKey& outPeerIdentity) {
    if (blob.size() != kAuthBlobSize) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::HandshakeFailed,
                           "Malformed handshake authentication payload");
    }

    std::memcpy(outPeerStaticPub.data(), blob.data(), outPeerStaticPub.size());
    std::memcpy(outPeerIdentity.data(),
                blob.data() + outPeerStaticPub.size(),
                outPeerIdentity.size());
    Signature peerSig{};
    std::memcpy(peerSig.data(),
                blob.data() + outPeerStaticPub.size() + outPeerIdentity.size(),
                peerSig.size());

    std::vector<std::uint8_t> signInput(transcriptHash_.size() + outPeerStaticPub.size());
    std::memcpy(signInput.data(), transcriptHash_.data(), transcriptHash_.size());
    std::memcpy(signInput.data() + transcriptHash_.size(),
                outPeerStaticPub.data(),
                outPeerStaticPub.size());

    if (!crypto_.verifyEd25519(outPeerIdentity, signInput, peerSig)) {
        state_ = HandshakeState::Failed;
        return Error::make(ErrorCategory::Crypto, ErrorCode::AuthenticationFailed,
                           "Peer Ed25519 handshake signature verification failed");
    }
    return Result<void>::ok();
}

Result<void> NoiseSession::deriveTransportKeysAndSas() {
    auto kI2R = crypto_.hkdfSha256(
        chainingKey_.span(),
        transcriptHash_,
        asBytes(kInitiatorToResponderLabel),
        CryptoConstants::kSymmetricKeyBytes);
    if (!kI2R) {
        return kI2R.error();
    }
    auto kR2I = crypto_.hkdfSha256(
        chainingKey_.span(),
        transcriptHash_,
        asBytes(kResponderToInitiatorLabel),
        CryptoConstants::kSymmetricKeyBytes);
    if (!kR2I) {
        return kR2I.error();
    }

    if (role_ == HandshakeRole::Initiator) {
        sendKey_ = std::move(kI2R.value());
        recvKey_ = std::move(kR2I.value());
    } else {
        sendKey_ = std::move(kR2I.value());
        recvKey_ = std::move(kI2R.value());
    }

    auto sasBytes = crypto_.hkdfSha256(
        chainingKey_.span(),
        transcriptHash_,
        asBytes(ProtocolConstants::kSasDomainLabel),
        ProtocolConstants::kBytesPerWord32);
    if (!sasBytes) {
        return sasBytes.error();
    }
    const std::uint32_t rawSas = wire_le::readU32(sasBytes.value().data()) %
                                 ProtocolConstants::kSasModulus;
    std::ostringstream oss;
    oss << std::setw(static_cast<int>(ProtocolConstants::kSasDigitCount))
        << std::setfill('0') << rawSas;
    sasCode_ = oss.str();

    framesSentSinceRekey_ = 0;
    bytesSentSinceRekey_ = 0;
    keyEpoch_ = 0;
    lastRekeyUs_ = (clock_ != nullptr) ? clock_->nowMicroseconds() : 0ULL;
    state_ = HandshakeState::Established;
    return Result<void>::ok();
}

Result<std::vector<std::uint8_t>> NoiseSession::createInitiatorHello() {
    if (role_ != HandshakeRole::Initiator || state_ != HandshakeState::Initial) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "createInitiatorHello called in invalid state");
    }
    auto eph = crypto_.generateX25519KeyPair();
    if (!eph) {
        return eph.error();
    }
    auto stat = crypto_.generateX25519KeyPair();
    if (!stat) {
        return stat.error();
    }
    localEphemeral_ = std::move(eph.value());
    localStatic_ = std::move(stat.value());
    suite_ = crypto_.preferredCipherSuite();

    std::vector<std::uint8_t> msg1(kMsg1Size);
    std::memcpy(msg1.data(), localEphemeral_.publicKey.data(), localEphemeral_.publicKey.size());
    msg1[CryptoConstants::kDhPublicKeyBytes] = static_cast<std::uint8_t>(suite_);
    mixTranscript(msg1);
    state_ = HandshakeState::AwaitingResponse;
    return msg1;
}

Result<std::vector<std::uint8_t>> NoiseSession::handleInitiatorHelloAndReply(
    std::span<const std::uint8_t> msg1) {
    if (role_ != HandshakeRole::Responder || state_ != HandshakeState::Initial) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "handleInitiatorHelloAndReply called in invalid state");
    }
    if (msg1.size() != kMsg1Size) {
        state_ = HandshakeState::Failed;
        return Error::make(ErrorCategory::Crypto, ErrorCode::HandshakeFailed,
                           "Invalid initiator hello size");
    }

    std::memcpy(peerEphemeral_.data(), msg1.data(), peerEphemeral_.size());
    const auto offeredSuite = static_cast<AeadCipherSuite>(msg1[CryptoConstants::kDhPublicKeyBytes]);
    if (offeredSuite != AeadCipherSuite::Aes256Gcm &&
        offeredSuite != AeadCipherSuite::ChaCha20Poly1305) {
        state_ = HandshakeState::Failed;
        return Error::make(ErrorCategory::Crypto, ErrorCode::HandshakeFailed,
                           "Unsupported AEAD cipher suite offered");
    }
    // Prefer AES-256-GCM only when both peers support hardware AES acceleration
    suite_ = (offeredSuite == AeadCipherSuite::Aes256Gcm && crypto_.hasHardwareAesAcceleration())
                 ? AeadCipherSuite::Aes256Gcm
                 : AeadCipherSuite::ChaCha20Poly1305;
    mixTranscript(msg1);

    auto eph = crypto_.generateX25519KeyPair();
    if (!eph) {
        return eph.error();
    }
    auto stat = crypto_.generateX25519KeyPair();
    if (!stat) {
        return stat.error();
    }
    localEphemeral_ = std::move(eph.value());
    localStatic_ = std::move(stat.value());

    // DH(e_r, e_i)
    auto dhEe = mixDh(localEphemeral_.privateKey, peerEphemeral_);
    if (!dhEe) {
        state_ = HandshakeState::Failed;
        return dhEe.error();
    }

    std::array<std::uint8_t, kMsg2HeaderSize> header{};
    std::memcpy(header.data(), localEphemeral_.publicKey.data(), localEphemeral_.publicKey.size());
    header[CryptoConstants::kDhPublicKeyBytes] = static_cast<std::uint8_t>(suite_);
    mixTranscript(header);

    auto k1 = deriveCurrentTempKey(kHandshakeKey1Label);
    if (!k1) {
        state_ = HandshakeState::Failed;
        return k1.error();
    }
    const auto authBlob = buildAuthBlob(localStatic_.publicKey);
    auto encRes = crypto_.aeadEncrypt(suite_, k1.value().span(), makeHandshakeNonce(1), transcriptHash_, authBlob);
    if (!encRes) {
        state_ = HandshakeState::Failed;
        return encRes.error();
    }
    mixTranscript(encRes.value());

    // Mix DH(s_r, e_i) for flight 3 protection
    auto dhSe = mixDh(localStatic_.privateKey, peerEphemeral_);
    if (!dhSe) {
        state_ = HandshakeState::Failed;
        return dhSe.error();
    }

    std::vector<std::uint8_t> msg2(header.size() + encRes.value().size());
    std::memcpy(msg2.data(), header.data(), header.size());
    std::memcpy(msg2.data() + header.size(), encRes.value().data(), encRes.value().size());
    state_ = HandshakeState::AwaitingFinish;
    return msg2;
}

Result<std::vector<std::uint8_t>> NoiseSession::handleResponderReplyAndFinish(
    std::span<const std::uint8_t> msg2) {
    if (role_ != HandshakeRole::Initiator || state_ != HandshakeState::AwaitingResponse) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "handleResponderReplyAndFinish called in invalid state");
    }
    constexpr std::size_t kExpectedMsg2Size = kMsg2HeaderSize + kAuthBlobSize + CryptoConstants::kAeadTagBytes;
    if (msg2.size() != kExpectedMsg2Size) {
        state_ = HandshakeState::Failed;
        return Error::make(ErrorCategory::Crypto, ErrorCode::HandshakeFailed,
                           "Invalid responder reply size");
    }

    std::memcpy(peerEphemeral_.data(), msg2.data(), peerEphemeral_.size());
    const auto selectedSuite = static_cast<AeadCipherSuite>(msg2[CryptoConstants::kDhPublicKeyBytes]);
    if (selectedSuite != AeadCipherSuite::Aes256Gcm &&
        selectedSuite != AeadCipherSuite::ChaCha20Poly1305) {
        state_ = HandshakeState::Failed;
        return Error::make(ErrorCategory::Crypto, ErrorCode::HandshakeFailed,
                           "Responder selected unsupported AEAD suite");
    }
    suite_ = selectedSuite;

    // DH(e_i, e_r)
    auto dhEe = mixDh(localEphemeral_.privateKey, peerEphemeral_);
    if (!dhEe) {
        state_ = HandshakeState::Failed;
        return dhEe.error();
    }

    mixTranscript(msg2.first(kMsg2HeaderSize));

    auto k1 = deriveCurrentTempKey(kHandshakeKey1Label);
    if (!k1) {
        state_ = HandshakeState::Failed;
        return k1.error();
    }
    const auto ct = msg2.subspan(kMsg2HeaderSize);
    auto decRes = crypto_.aeadDecrypt(suite_, k1.value().span(), makeHandshakeNonce(1), transcriptHash_, ct);
    if (!decRes) {
        state_ = HandshakeState::Failed;
        return decRes.error();
    }
    auto verifyRes = verifyAuthBlob(decRes.value(), peerStatic_, peerIdentityKey_);
    if (!verifyRes) {
        return verifyRes.error();
    }
    mixTranscript(ct);

    // DH(e_i, s_r)
    auto dhEs = mixDh(localEphemeral_.privateKey, peerStatic_);
    if (!dhEs) {
        state_ = HandshakeState::Failed;
        return dhEs.error();
    }

    auto k2 = deriveCurrentTempKey(kHandshakeKey2Label);
    if (!k2) {
        state_ = HandshakeState::Failed;
        return k2.error();
    }
    const auto authBlob = buildAuthBlob(localStatic_.publicKey);
    auto encRes = crypto_.aeadEncrypt(suite_, k2.value().span(), makeHandshakeNonce(2), transcriptHash_, authBlob);
    if (!encRes) {
        state_ = HandshakeState::Failed;
        return encRes.error();
    }
    mixTranscript(encRes.value());

    // DH(s_i, e_r)
    auto dhSe = mixDh(localStatic_.privateKey, peerEphemeral_);
    if (!dhSe) {
        state_ = HandshakeState::Failed;
        return dhSe.error();
    }

    auto finalRes = deriveTransportKeysAndSas();
    if (!finalRes) {
        state_ = HandshakeState::Failed;
        return finalRes.error();
    }
    return encRes.value();
}

Result<void> NoiseSession::handleInitiatorFinish(std::span<const std::uint8_t> msg3) {
    if (role_ != HandshakeRole::Responder || state_ != HandshakeState::AwaitingFinish) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "handleInitiatorFinish called in invalid state");
    }
    constexpr std::size_t kExpectedMsg3Size = kAuthBlobSize + CryptoConstants::kAeadTagBytes;
    if (msg3.size() != kExpectedMsg3Size) {
        state_ = HandshakeState::Failed;
        return Error::make(ErrorCategory::Crypto, ErrorCode::HandshakeFailed,
                           "Invalid initiator finish size");
    }

    auto k2 = deriveCurrentTempKey(kHandshakeKey2Label);
    if (!k2) {
        state_ = HandshakeState::Failed;
        return k2.error();
    }
    auto decRes = crypto_.aeadDecrypt(suite_, k2.value().span(), makeHandshakeNonce(2), transcriptHash_, msg3);
    if (!decRes) {
        state_ = HandshakeState::Failed;
        return decRes.error();
    }
    auto verifyRes = verifyAuthBlob(decRes.value(), peerStatic_, peerIdentityKey_);
    if (!verifyRes) {
        return verifyRes.error();
    }
    mixTranscript(msg3);

    // DH(e_r, s_i)
    auto dhEs = mixDh(localEphemeral_.privateKey, peerStatic_);
    if (!dhEs) {
        state_ = HandshakeState::Failed;
        return dhEs.error();
    }
    return deriveTransportKeysAndSas();
}

Result<SecretBytes> NoiseSession::deriveStreamKey(const SecretBytes& baseKey, StreamId streamId) const {
    std::array<std::uint8_t, ProtocolConstants::kStreamIdFieldBytes> salt{};
    wire_le::writeU32(salt.data(), streamId.value);
    return crypto_.hkdfSha256(
        baseKey.span(),
        salt,
        asBytes(ProtocolConstants::kStreamKeyDomainLabel),
        CryptoConstants::kSymmetricKeyBytes);
}

Result<std::vector<std::uint8_t>> NoiseSession::seal(StreamId streamId,
                                                     std::span<const std::uint8_t> aad,
                                                     std::span<const std::uint8_t> plaintext,
                                                     SequenceNumber& outSequence) {
    if (!isEstablished()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "Cannot encrypt before handshake completes");
    }
    auto& st = streams_[streamId.value];
    if (st.nextSendSeq == UINT64_MAX) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::NonceExhausted,
                           "Per-stream nonce sequence exhausted");
    }

    const SequenceNumber seq{st.nextSendSeq++};
    if (!st.cachedSendKey.has_value()) {
        auto streamKey = deriveStreamKey(sendKey_, streamId);
        if (!streamKey) {
            return streamKey.error();
        }
        st.cachedSendKey.emplace(std::move(streamKey.value()));
    }
    auto encRes = crypto_.aeadEncrypt(suite_, st.cachedSendKey->span(), buildNonce(streamId, seq), aad, plaintext);
    if (!encRes) {
        return encRes.error();
    }

    framesSentSinceRekey_ += 1ULL;
    bytesSentSinceRekey_ += plaintext.size();
    outSequence = seq;
    return encRes;
}

Result<std::vector<std::uint8_t>> NoiseSession::open(StreamId streamId,
                                                     SequenceNumber sequence,
                                                     std::span<const std::uint8_t> aad,
                                                     std::span<const std::uint8_t> ciphertextAndTag) {
    if (!isEstablished()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "Cannot decrypt before handshake completes");
    }
    auto& st = streams_[streamId.value];
    if (!st.cachedRecvKey.has_value()) {
        auto streamKey = deriveStreamKey(recvKey_, streamId);
        if (!streamKey) {
            return streamKey.error();
        }
        st.cachedRecvKey.emplace(std::move(streamKey.value()));
    }
    auto decRes = crypto_.aeadDecrypt(suite_, st.cachedRecvKey->span(), buildNonce(streamId, sequence), aad, ciphertextAndTag);
    if (!decRes) {
        return decRes.error();
    }
    // Check replay ONLY after AEAD tag succeeds (prevents attacker advancing window with forged packets)
    if (!st.replayWindow.checkAndAccept(sequence.value)) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::ReplayDetected,
                           "Duplicate or expired frame sequence rejected");
    }
    return decRes;
}

bool NoiseSession::needsRekey() const noexcept {
    if (!isEstablished()) {
        return false;
    }
    if (framesSentSinceRekey_ >= CryptoConstants::kRekeyAfterFrames) {
        return true;
    }
    if (bytesSentSinceRekey_ >= CryptoConstants::kRekeyAfterBytes.value) {
        return true;
    }
    if (clock_ != nullptr) {
        const std::uint64_t elapsedUs = clock_->nowMicroseconds() - lastRekeyUs_;
        const std::uint64_t maxUs = static_cast<std::uint64_t>(
            std::chrono::duration_cast<Microseconds>(CryptoConstants::kRekeyAfterDuration).count());
        if (elapsedUs >= maxUs) {
            return true;
        }
    }
    return false;
}

Result<void> NoiseSession::rekey() {
    if (!isEstablished()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "Cannot rekey before session is established");
    }
    return rekeyToEpoch(keyEpoch_ + 1ULL);
}

Result<void> NoiseSession::rekeyToEpoch(std::uint64_t targetEpoch) {
    if (!isEstablished()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "Cannot rekey before session is established");
    }
    if (targetEpoch <= keyEpoch_) {
        // Idempotent: already at or past requested epoch
        return Result<void>::ok();
    }

    while (keyEpoch_ < targetEpoch) {
        std::array<std::uint8_t, ProtocolConstants::kBytesPerWord64> epochSalt{};
        wire_le::writeU64(epochSalt.data(), keyEpoch_ + 1ULL);

        auto newSend = crypto_.hkdfSha256(
            sendKey_.span(), epochSalt, asBytes(kRekeyLabel), CryptoConstants::kSymmetricKeyBytes);
        if (!newSend) {
            return newSend.error();
        }
        auto newRecv = crypto_.hkdfSha256(
            recvKey_.span(), epochSalt, asBytes(kRekeyLabel), CryptoConstants::kSymmetricKeyBytes);
        if (!newRecv) {
            return newRecv.error();
        }
        sendKey_ = std::move(newSend.value());
        recvKey_ = std::move(newRecv.value());
        keyEpoch_ += 1ULL;
    }

    framesSentSinceRekey_ = 0;
    bytesSentSinceRekey_ = 0;
    lastRekeyUs_ = (clock_ != nullptr) ? clock_->nowMicroseconds() : 0ULL;
    streams_.clear();
    return Result<void>::ok();
}

Result<std::array<std::uint8_t, MultiStreamConstants::kAttachTokenBytes>>
NoiseSession::deriveStreamAttachToken() const {
    if (!isEstablished()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::InvalidStateTransition,
                           "Cannot derive StreamAttach token before handshake completes");
    }
    auto tokRes = crypto_.hkdfSha256(
        chainingKey_.span(),
        transcriptHash_,
        asBytes(ProtocolConstants::kStreamAttachDomainLabel),
        MultiStreamConstants::kAttachTokenBytes);
    if (!tokRes) {
        return tokRes.error();
    }
    std::array<std::uint8_t, MultiStreamConstants::kAttachTokenBytes> token{};
    std::memcpy(token.data(), tokRes.value().data(), token.size());
    return token;
}

bool NoiseSession::verifyStreamAttachToken(
    std::span<const std::uint8_t> candidateToken) const noexcept {
    if (!isEstablished() || candidateToken.size() != MultiStreamConstants::kAttachTokenBytes) {
        return false;
    }
    auto expected = deriveStreamAttachToken();
    if (!expected) {
        return false;
    }
    return crypto_.constantTimeEquals(expected.value(), candidateToken);
}

} // namespace evbulut
