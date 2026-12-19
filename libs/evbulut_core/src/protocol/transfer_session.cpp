#include "evbulut/protocol/transfer_session.hpp"

#include "evbulut/core/path_sanitizer.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/protocol/wire_codec.hpp"

#include <cstring>

namespace evbulut {
namespace {

constexpr std::size_t kChunkMetaHeaderBytes =
    ProtocolConstants::kBytesPerWord64 + // chunkIndex
    ProtocolConstants::kBytesPerWord32 + // originalPlaintextLength
    ProtocolConstants::kBytesPerWord16;  // proofStepCount

constexpr std::size_t kProofStepWireBytes = 1 + CryptoConstants::kHashBytes; // side(1) + hash(32)

std::vector<std::uint8_t> serializeChunkPayload(std::uint64_t chunkIndex,
                                                std::uint32_t plaintextLen,
                                                const MerkleProof& proof,
                                                std::span<const std::uint8_t> body) {
    const std::size_t total =
        kChunkMetaHeaderBytes + (proof.steps.size() * kProofStepWireBytes) + body.size();
    std::vector<std::uint8_t> out(total);
    std::size_t off = 0;

    wire_le::writeU64(out.data() + off, chunkIndex);
    off += ProtocolConstants::kBytesPerWord64;

    wire_le::writeU32(out.data() + off, plaintextLen);
    off += ProtocolConstants::kBytesPerWord32;

    wire_le::writeU16(out.data() + off, static_cast<std::uint16_t>(proof.steps.size()));
    off += ProtocolConstants::kBytesPerWord16;

    for (const auto& step : proof.steps) {
        out[off++] = step.siblingOnLeft ? 1U : 0U;
        std::memcpy(out.data() + off, step.siblingHash.data(), step.siblingHash.size());
        off += step.siblingHash.size();
    }

    if (!body.empty()) {
        std::memcpy(out.data() + off, body.data(), body.size());
    }
    return out;
}

} // namespace

TransferSession::TransferSession(std::string transferId,
                                 ICryptoProvider& crypto,
                                 IBlockStore& blockStore,
                                 IChunkingStrategy& chunker,
                                 IClock& clock,
                                 ICompressionCodec* compressor,
                                 ITransferObserver* observer)
    : transferId_(std::move(transferId)),
      crypto_(crypto),
      blockStore_(blockStore),
      chunker_(chunker),
      clock_(clock),
      compressor_(compressor),
      observer_(observer) {
    progress_.transferId = transferId_;
}

void TransferSession::setJournalFlushCallback(JournalFlushCallback cb,
                                              std::size_t flushChunkInterval) {
    journalFlushCb_ = std::move(cb);
    flushChunkInterval_ = (flushChunkInterval > 0U) ? flushChunkInterval : 1U;
}

void TransferSession::flushJournalNow() const {
    if (journalFlushCb_ && journal_) {
        journalFlushCb_(*journal_);
    }
}

void TransferSession::maybeFlushJournal() {
    if (!journalFlushCb_ || !journal_) {
        return;
    }
    chunksSinceFlush_ += 1U;
    if (chunksSinceFlush_ >= flushChunkInterval_) {
        chunksSinceFlush_ = 0U;
        journalFlushCb_(*journal_);
    }
}

void TransferSession::setState(TransferState next) {
    state_ = next;
    if (observer_ != nullptr) {
        observer_->onStateChanged(next);
    }
}

void TransferSession::updateProgress(std::uint64_t addedBytes, bool deduplicated) {
    progress_.bytesTransferred += addedBytes;
    if (deduplicated) {
        progress_.bytesDeduplicated += addedBytes;
    }
    if (journal_) {
        progress_.chunksCompleted = journal_->verifiedCount();
    }
    progress_.chunksTotal = manifest_.chunks.size();
    progress_.bytesTotal = manifest_.totalBytes;
    progress_.completionRatio = (manifest_.totalBytes > 0)
                                    ? static_cast<double>(progress_.bytesTransferred) /
                                          static_cast<double>(manifest_.totalBytes)
                                    : 1.0;

    const std::uint64_t nowUs = clock_.nowMicroseconds();
    const std::uint64_t elapsedUs = (nowUs > startUs_) ? (nowUs - startUs_) : 1ULL;
    const double elapsedSec = static_cast<double>(elapsedUs) / 1'000'000.0;
    const std::uint64_t wireBytes = progress_.bytesTransferred - progress_.bytesDeduplicated;
    progress_.throughputBytesPerSec = static_cast<double>(wireBytes) / elapsedSec;

    if (progress_.throughputBytesPerSec > 0.0 && progress_.bytesTotal > progress_.bytesTransferred) {
        const double remaining = static_cast<double>(progress_.bytesTotal - progress_.bytesTransferred);
        progress_.eta = Seconds{static_cast<std::int64_t>(remaining / progress_.throughputBytesPerSec)};
    } else {
        progress_.eta = Seconds{0};
    }

    if (observer_ != nullptr) {
        observer_->onProgress(progress_);
    }
}

Result<TransferManifest> TransferSession::prepareSender(const std::string& rawRelativePath,
                                                        std::span<const std::uint8_t> sourceData) {
    auto safePath = sanitizeRelativePath(rawRelativePath);
    if (!safePath) {
        setState(TransferState::Failed);
        return safePath.error();
    }

    setState(TransferState::Offering);
    startUs_ = clock_.nowMicroseconds();

    auto chunks = chunker_.split(sourceData, crypto_);
    if (chunks.size() > SecurityLimits::kMaxManifestEntries) {
        setState(TransferState::Failed);
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "Chunk count exceeds security limit");
    }

    std::vector<HashDigest> hashes;
    hashes.reserve(chunks.size());
    for (const auto& c : chunks) {
        hashes.push_back(c.hash);
    }
    merkleTree_ = MerkleTree::build(hashes, crypto_);

    manifest_.transferId = transferId_;
    manifest_.relativePath = std::move(safePath.value());
    manifest_.totalBytes = static_cast<std::uint64_t>(sourceData.size());
    manifest_.merkleRoot = merkleTree_.root();
    manifest_.chunks = std::move(chunks);

    journal_.emplace(manifest_.chunks.size(), manifest_.merkleRoot);
    setState(TransferState::Transferring);
    return manifest_;
}

Result<TransferManifest> TransferSession::prepareSenderFromStream(const std::string& rawRelativePath,
                                                                  IByteSource& source,
                                                                  std::size_t readBufferBytes) {
    auto safePath = sanitizeRelativePath(rawRelativePath);
    if (!safePath) {
        setState(TransferState::Failed);
        return safePath.error();
    }

    const auto* fastCdc = dynamic_cast<const FastCdcChunker*>(&chunker_);
    if (fastCdc == nullptr) {
        setState(TransferState::Failed);
        return Error::make(ErrorCategory::Protocol, ErrorCode::UnsupportedFeature,
                           "Streaming sender requires FastCdcChunker strategy");
    }

    setState(TransferState::Offering);
    startUs_ = clock_.nowMicroseconds();

    auto chunksRes = fastCdc->splitStream(source, crypto_, readBufferBytes);
    if (!chunksRes) {
        setState(TransferState::Failed);
        return chunksRes.error();
    }
    auto chunks = std::move(chunksRes.value());
    if (chunks.size() > SecurityLimits::kMaxManifestEntries) {
        setState(TransferState::Failed);
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "Chunk count exceeds security limit");
    }

    std::vector<HashDigest> hashes;
    hashes.reserve(chunks.size());
    for (const auto& c : chunks) {
        hashes.push_back(c.hash);
    }
    merkleTree_ = MerkleTree::build(hashes, crypto_);

    manifest_.transferId = transferId_;
    manifest_.relativePath = std::move(safePath.value());
    manifest_.totalBytes = source.totalSize();
    manifest_.merkleRoot = merkleTree_.root();
    manifest_.chunks = std::move(chunks);

    journal_.emplace(manifest_.chunks.size(), manifest_.merkleRoot);
    setState(TransferState::Transferring);
    return manifest_;
}

Result<std::vector<std::uint64_t>> TransferSession::prepareReceiver(
    const TransferManifest& offer,
    const TransferJournal* existingJournal) {
    auto safePath = sanitizeRelativePath(offer.relativePath);
    if (!safePath) {
        setState(TransferState::Failed);
        return safePath.error();
    }
    if (offer.chunks.size() > SecurityLimits::kMaxManifestEntries) {
        setState(TransferState::Failed);
        return Error::make(ErrorCategory::ResourceLimit, ErrorCode::TooManyManifestEntries,
                           "Manifest entry count exceeds security limit");
    }

    // Verify chunk offsets/lengths sum cleanly to totalBytes and match Merkle root
    std::uint64_t cursor = 0;
    std::vector<HashDigest> hashes;
    hashes.reserve(offer.chunks.size());
    for (std::size_t i = 0; i < offer.chunks.size(); ++i) {
        const auto& c = offer.chunks[i];
        if (c.index != i || c.offset != cursor || c.length > SecurityLimits::kMaxDecompressedChunkBytes) {
            setState(TransferState::Failed);
            return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                               "Manifest chunk layout inconsistency detected");
        }
        cursor += c.length;
        hashes.push_back(c.hash);
    }
    if (cursor != offer.totalBytes) {
        setState(TransferState::Failed);
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "Manifest chunk sizes do not sum to totalBytes");
    }

    const MerkleTree verifyTree = MerkleTree::build(hashes, crypto_);
    if (!crypto_.constantTimeEquals(verifyTree.root(), offer.merkleRoot)) {
        setState(TransferState::Failed);
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "Manifest Merkle root mismatch");
    }

    manifest_ = offer;
    manifest_.relativePath = std::move(safePath.value());
    merkleTree_ = verifyTree;

    auto prepRes = blockStore_.prepare(transferId_, manifest_.relativePath, manifest_.totalBytes);
    if (!prepRes) {
        setState(TransferState::Failed);
        return prepRes.error();
    }

    startUs_ = clock_.nowMicroseconds();
    progress_ = TransferProgress{};
    progress_.transferId = transferId_;
    progress_.bytesTotal = manifest_.totalBytes;
    progress_.chunksTotal = manifest_.chunks.size();
    chunksSinceFlush_ = 0U;

    if (existingJournal != nullptr &&
        existingJournal->totalChunks() == manifest_.chunks.size() &&
        crypto_.constantTimeEquals(existingJournal->merkleRoot(), manifest_.merkleRoot)) {
        journal_ = *existingJournal;
        for (const auto& c : manifest_.chunks) {
            if (journal_->isVerified(c.index)) {
                updateProgress(c.length, true);
            }
        }
    } else {
        journal_.emplace(manifest_.chunks.size(), manifest_.merkleRoot);
    }

    setState(TransferState::Transferring);
    return journal_->missingChunkIndices();
}

Result<void> TransferSession::applyVerifiedLocalChunk(std::uint64_t chunkIndex,
                                                      std::span<const std::uint8_t> chunkPlaintext) {
    if (chunkIndex >= manifest_.chunks.size()) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Local chunk index out of range");
    }
    const auto& expected = manifest_.chunks[static_cast<std::size_t>(chunkIndex)];
    if (chunkPlaintext.size() != expected.length) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "Local dedup chunk length mismatch");
    }
    const HashDigest actualHash = crypto_.hash(chunkPlaintext);
    if (!crypto_.constantTimeEquals(actualHash, expected.hash)) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "Local dedup chunk hash mismatch");
    }

    auto writeRes = blockStore_.writeChunk(transferId_, expected.offset, chunkPlaintext);
    if (!writeRes) {
        return writeRes.error();
    }
    if (journal_ && !journal_->isVerified(chunkIndex)) {
        journal_->markVerified(chunkIndex);
        updateProgress(expected.length, true);
        maybeFlushJournal();
    }
    return Result<void>::ok();
}

DeltaBitmapMessage TransferSession::buildDeltaBitmap() const {
    DeltaBitmapMessage msg{};
    msg.transferId = transferId_;
    msg.totalChunks = manifest_.chunks.size();
    msg.deduplicatedBytes = progress_.bytesDeduplicated;
    msg.missingBits = journal_ ? journal_->missingBitmap() : std::vector<std::uint8_t>{};
    return msg;
}

Result<std::vector<std::uint8_t>> TransferSession::buildChunkPacket(
    std::uint64_t chunkIndex,
    std::span<const std::uint8_t> chunkPlaintext,
    NoiseSession& noise,
    StreamId streamId) {
    if (state_ == TransferState::Paused || state_ == TransferState::Cancelled) {
        return Error::make(ErrorCategory::Cancelled, ErrorCode::Cancelled,
                           "Transfer session is paused or cancelled");
    }
    if (chunkIndex >= manifest_.chunks.size()) {
        return Error::make(ErrorCategory::InvalidArgument, ErrorCode::InvalidArgument,
                           "Chunk index out of bounds");
    }

    auto proofRes = merkleTree_.buildProof(static_cast<std::size_t>(chunkIndex));
    if (!proofRes) {
        return proofRes.error();
    }

    std::uint8_t flags = FrameFlags::kEncrypted | FrameFlags::kHasMerkleProof;
    std::vector<std::uint8_t> compressedBuf;
    std::span<const std::uint8_t> body = chunkPlaintext;

    if (compressor_ != nullptr) {
        const auto snap = bdp_.snapshot(chunkPlaintext.size());
        const auto decision = entropyGate_.evaluate(
            chunkPlaintext, snap.estimatedBandwidth, lastChunkCompressed_);
        lastChunkCompressed_ = decision.shouldCompress;
        if (decision.shouldCompress) {
            auto compRes = compressor_->compress(chunkPlaintext, EntropyConstants::kDefaultZstdLevel);
            if (compRes && compRes.value().size() < chunkPlaintext.size()) {
                compressedBuf = std::move(compRes.value());
                body = compressedBuf;
                flags |= FrameFlags::kCompressed;
            }
        }
    }

    const auto plaintextPayload = serializeChunkPayload(
        chunkIndex,
        static_cast<std::uint32_t>(chunkPlaintext.size()),
        proofRes.value(),
        body);

    // Bind header metadata (type, flags, streamId) as AAD
    std::array<std::uint8_t, 6> aad{};
    aad[0] = static_cast<std::uint8_t>(FrameType::ChunkData);
    aad[1] = flags;
    wire_le::writeU32(aad.data() + 2, streamId.value);

    SequenceNumber seq{0};
    auto sealedRes = noise.seal(streamId, aad, plaintextPayload, seq);
    if (!sealedRes) {
        return sealedRes.error();
    }

    FrameHeader hdr{};
    hdr.type = FrameType::ChunkData;
    hdr.flags = flags;
    hdr.streamId = streamId;
    hdr.sequence = seq;

    return encodeFrame(hdr, sealedRes.value());
}

Result<void> TransferSession::receiveChunkPacket(std::span<const std::uint8_t> packetBytes,
                                                 NoiseSession& noise,
                                                 std::uint64_t rttUs) {
    if (state_ == TransferState::Paused || state_ == TransferState::Cancelled) {
        return Error::make(ErrorCategory::Cancelled, ErrorCode::Cancelled,
                           "Transfer session is paused or cancelled");
    }

    auto frameRes = decodeFrame(packetBytes);
    if (!frameRes) {
        return frameRes.error();
    }
    const auto& frame = frameRes.value();
    if (frame.header.type != FrameType::ChunkData) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::UnexpectedFrameType,
                           "Expected ChunkData frame");
    }

    std::array<std::uint8_t, 6> aad{};
    aad[0] = static_cast<std::uint8_t>(frame.header.type);
    aad[1] = frame.header.flags;
    wire_le::writeU32(aad.data() + 2, frame.header.streamId.value);

    auto plainRes = noise.open(frame.header.streamId, frame.header.sequence, aad, frame.payload);
    if (!plainRes) {
        return plainRes.error();
    }
    const auto& plain = plainRes.value();
    if (plain.size() < kChunkMetaHeaderBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Chunk metadata header truncated");
    }

    std::size_t off = 0;
    const std::uint64_t chunkIndex = wire_le::readU64(plain.data() + off);
    off += ProtocolConstants::kBytesPerWord64;
    const std::uint32_t origLen = wire_le::readU32(plain.data() + off);
    off += ProtocolConstants::kBytesPerWord32;
    const std::uint16_t stepCount = wire_le::readU16(plain.data() + off);
    off += ProtocolConstants::kBytesPerWord16;

    if (chunkIndex >= manifest_.chunks.size()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "Chunk index outside manifest bounds");
    }
    const auto& expectedChunk = manifest_.chunks[static_cast<std::size_t>(chunkIndex)];
    if (origLen != expectedChunk.length) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "Chunk length mismatch against manifest");
    }

    const std::size_t proofBytes = static_cast<std::size_t>(stepCount) * kProofStepWireBytes;
    if (plain.size() < off + proofBytes) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::TruncatedInput,
                           "Merkle proof steps truncated");
    }

    MerkleProof proof{};
    proof.leafIndex = chunkIndex;
    proof.totalLeaves = manifest_.chunks.size();
    proof.steps.reserve(stepCount);
    for (std::uint16_t i = 0; i < stepCount; ++i) {
        MerkleProofStep step{};
        step.siblingOnLeft = (plain[off++] != 0U);
        std::memcpy(step.siblingHash.data(), plain.data() + off, step.siblingHash.size());
        off += step.siblingHash.size();
        proof.steps.push_back(step);
    }

    const std::span<const std::uint8_t> body(plain.data() + off, plain.size() - off);
    std::vector<std::uint8_t> decompressedBuf;
    std::span<const std::uint8_t> chunkData = body;

    if ((frame.header.flags & FrameFlags::kCompressed) != 0U) {
        if (compressor_ == nullptr) {
            return Error::make(ErrorCategory::Protocol, ErrorCode::UnsupportedFeature,
                               "Received compressed chunk without compression codec");
        }
        const std::size_t maxAllowed = std::min<std::size_t>(
            SecurityLimits::kMaxDecompressedChunkBytes,
            std::max<std::size_t>(body.size() * SecurityLimits::kMaxDecompressionRatio, origLen));
        auto decRes = compressor_->decompress(body, maxAllowed);
        if (!decRes) {
            return decRes.error();
        }
        decompressedBuf = std::move(decRes.value());
        chunkData = decompressedBuf;
    }

    if (chunkData.size() != expectedChunk.length) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "Decompressed chunk length mismatch");
    }

    // Verify chunk content hash AND Merkle inclusion proof BEFORE touching storage!
    const HashDigest actualHash = crypto_.hash(chunkData);
    if (!crypto_.constantTimeEquals(actualHash, expectedChunk.hash) ||
        !MerkleTree::verifyProof(manifest_.merkleRoot, actualHash, proof, crypto_)) {
        return Error::make(ErrorCategory::Crypto, ErrorCode::IntegrityCheckFailed,
                           "Chunk hash or Merkle proof verification failed");
    }

    auto writeRes = blockStore_.writeChunk(transferId_, expectedChunk.offset, chunkData);
    if (!writeRes) {
        return writeRes.error();
    }

    if (journal_ && !journal_->isVerified(chunkIndex)) {
        journal_->markVerified(chunkIndex);
        bdp_.onSample(Bytes{chunkData.size()}, Microseconds{static_cast<std::int64_t>(rttUs)},
                      clock_.nowMicroseconds());
        updateProgress(chunkData.size(), false);
        maybeFlushJournal();
    }

    return Result<void>::ok();
}

Result<void> TransferSession::finalizeReceiver() {
    if (!journal_ || !journal_->isComplete()) {
        return Error::make(ErrorCategory::Protocol, ErrorCode::ManifestMismatch,
                           "Cannot commit transfer while chunks remain missing");
    }
    flushJournalNow();
    setState(TransferState::Committing);
    auto commitRes = blockStore_.commit(transferId_);
    if (!commitRes) {
        setState(TransferState::Failed);
        return commitRes;
    }
    setState(TransferState::Completed);
    return Result<void>::ok();
}

void TransferSession::pause() {
    if (state_ == TransferState::Transferring) {
        flushJournalNow();
        setState(TransferState::Paused);
    }
}

void TransferSession::resume() {
    if (state_ == TransferState::Paused) {
        setState(TransferState::Transferring);
    }
}

void TransferSession::cancel() {
    blockStore_.abort(transferId_);
    setState(TransferState::Cancelled);
}

} // namespace evbulut
