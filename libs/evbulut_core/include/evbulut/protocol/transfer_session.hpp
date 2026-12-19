#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"
#include "evbulut/math/entropy_gate.hpp"
#include "evbulut/math/merkle_tree.hpp"
#include "evbulut/protocol/manifest_codec.hpp"
#include "evbulut/protocol/transfer_journal.hpp"
#include "evbulut/security/noise_session.hpp"
#include "evbulut/transport/bdp_controller.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace evbulut {

// High-level decoupled transfer state machine orchestrating:
//   - Noise_XX AEAD security
//   - FastCDC content-defined chunking (in-memory or bounded-memory streaming)
//   - BLAKE3 Merkle proof verification on every incoming chunk
//   - Shannon-entropy-gated compression (when ICompressionCodec provided)
//   - BDP congestion/pacing metrics
//   - Crash-safe TransferJournal v2 (CRC32C) resume, DeltaBitmap, & atomic commit
class TransferSession {
public:
    using JournalFlushCallback = std::function<void(const TransferJournal&)>;

    TransferSession(std::string transferId,
                    ICryptoProvider& crypto,
                    IBlockStore& blockStore,
                    IChunkingStrategy& chunker,
                    IClock& clock,
                    ICompressionCodec* compressor = nullptr,
                    ITransferObserver* observer = nullptr);

    void setJournalFlushCallback(JournalFlushCallback cb,
                                 std::size_t flushChunkInterval = JournalConstants::kDefaultFlushChunkInterval);

    [[nodiscard]] TransferState state() const noexcept { return state_; }
    [[nodiscard]] const TransferProgress& progress() const noexcept { return progress_; }
    [[nodiscard]] const TransferManifest& manifest() const noexcept { return manifest_; }
    [[nodiscard]] const BdpController& bdp() const noexcept { return bdp_; }

    // Builds manifest from contiguous in-memory buffer.
    [[nodiscard]] Result<TransferManifest> prepareSender(
        const std::string& rawRelativePath,
        std::span<const std::uint8_t> sourceData);

    // Builds manifest using bounded-memory O(maxChunkBytes) streaming FastCDC.
    [[nodiscard]] Result<TransferManifest> prepareSenderFromStream(
        const std::string& rawRelativePath,
        IByteSource& source,
        std::size_t readBufferBytes = StreamingConstants::kDefaultReadBufferBytes);

    // Validates incoming manifest (path sanitizer + size invariants) and initializes receiver.
    [[nodiscard]] Result<std::vector<std::uint64_t>> prepareReceiver(
        const TransferManifest& offer,
        const TransferJournal* existingJournal = nullptr);

    // Copies & verifies a locally deduplicated chunk into storage and updates journal.
    [[nodiscard]] Result<void> applyVerifiedLocalChunk(
        std::uint64_t chunkIndex,
        std::span<const std::uint8_t> chunkPlaintext);

    // Produces compact wire DeltaBitmap message reflecting currently missing chunks.
    [[nodiscard]] DeltaBitmapMessage buildDeltaBitmap() const;

    // Encodes a single verified chunk frame (optionally Shannon-gated compressed + AEAD sealed).
    [[nodiscard]] Result<std::vector<std::uint8_t>> buildChunkPacket(
        std::uint64_t chunkIndex,
        std::span<const std::uint8_t> chunkPlaintext,
        NoiseSession& noise,
        StreamId streamId);

    // Opens, verifies AEAD + decompression bomb cap + Merkle proof, and writes chunk to store.
    [[nodiscard]] Result<void> receiveChunkPacket(
        std::span<const std::uint8_t> packetBytes,
        NoiseSession& noise,
        std::uint64_t rttUs = 1000);

    // Forces immediate persistence of the current journal state (e.g., on pause/shutdown).
    void flushJournalNow() const;

    // Finalizes transfer atomically once every chunk is verified.
    [[nodiscard]] Result<void> finalizeReceiver();

    // Pause / resume / cancel controls
    void pause();
    void resume();
    void cancel();

    [[nodiscard]] const TransferJournal* journal() const noexcept {
        return journal_ ? &(*journal_) : nullptr;
    }

private:
    void setState(TransferState next);
    void updateProgress(std::uint64_t addedBytes, bool deduplicated);
    void maybeFlushJournal();

    std::string transferId_;
    ICryptoProvider& crypto_;
    IBlockStore& blockStore_;
    IChunkingStrategy& chunker_;
    IClock& clock_;
    ICompressionCodec* compressor_;
    ITransferObserver* observer_;

    JournalFlushCallback journalFlushCb_{};
    std::size_t flushChunkInterval_{JournalConstants::kDefaultFlushChunkInterval};
    std::size_t chunksSinceFlush_{0};

    TransferState state_{TransferState::Idle};
    TransferManifest manifest_{};
    MerkleTree merkleTree_{};
    std::optional<TransferJournal> journal_{};
    EntropyGate entropyGate_{};
    BdpController bdp_{};
    TransferProgress progress_{};
    std::uint64_t startUs_{0};
    bool lastChunkCompressed_{false};
};

} // namespace evbulut
