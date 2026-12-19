#pragma once

#include "evbulut/core/units.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace evbulut {

// Every constant in EvBulut is derived from standards, physics, or named policy.
// Zero unnamed magic numbers are permitted in logic files.

struct ProtocolConstants {
    // Wire identifier: ASCII "EBP1" (EvBulut Protocol v1)
    static constexpr std::array<std::uint8_t, 4> kMagic = {'E', 'B', 'P', '1'};
    static constexpr std::uint16_t kVersionMajor = 1;
    static constexpr std::uint16_t kVersionMinor = 0;

    // Header layout: magic(4) + major(2) + minor(2) + type(1) + flags(1) +
    //                streamId(4) + sequence(8) + payloadLen(4) = 26 bytes
    static constexpr std::size_t kMagicBytes = 4;
    static constexpr std::size_t kVersionFieldBytes = 2;
    static constexpr std::size_t kTypeFieldBytes = 1;
    static constexpr std::size_t kFlagsFieldBytes = 1;
    static constexpr std::size_t kStreamIdFieldBytes = 4;
    static constexpr std::size_t kSequenceFieldBytes = 8;
    static constexpr std::size_t kPayloadLengthFieldBytes = 4;
    static constexpr std::size_t kFrameHeaderBytes =
        kMagicBytes + (2 * kVersionFieldBytes) + kTypeFieldBytes + kFlagsFieldBytes +
        kStreamIdFieldBytes + kSequenceFieldBytes + kPayloadLengthFieldBytes;

    // Default network ports (user-overridable via NodeConfig)
    static constexpr std::uint16_t kDefaultTransferPort = 47810;
    static constexpr std::uint16_t kDefaultDiscoveryPort = 47811;
    static constexpr std::string_view kDefaultMulticastGroupV4 = "239.255.77.81";
    static constexpr std::string_view kSasDomainLabel = "evbulut-ebp1-sas-v1";
    static constexpr std::string_view kStreamKeyDomainLabel = "evbulut-ebp1-stream-key-v1";
    static constexpr std::string_view kStreamAttachDomainLabel = "evbulut-ebp1-stream-attach-v1";
    static constexpr std::string_view kDiscoveryBeaconLabel = "evbulut-ebp1-beacon-v1";
    static constexpr std::string_view kPartFileSuffix = ".evbpart";
    static constexpr std::string_view kJournalFileSuffix = ".evbjournal";

    // Short Authentication String: 6 decimal digits => collision bound 1 / 10^6
    static constexpr std::uint32_t kSasModulus = 1'000'000U;
    static constexpr std::size_t kSasDigitCount = 6;

    // Bit widths
    static constexpr std::size_t kBitsPerByte = 8;
    static constexpr std::size_t kByteAlphabetSize = 1U << kBitsPerByte; // 256
    static constexpr std::size_t kBytesPerWord64 = 8;
    static constexpr std::size_t kBytesPerWord32 = 4;
    static constexpr std::size_t kBytesPerWord16 = 2;

    static_assert(kFrameHeaderBytes == 26, "Wire header byte sum invariant");
};

struct CryptoConstants {
    // Standard RFC 7748 / RFC 8032 / NIST SP 800-38D / BLAKE3 sizes
    static constexpr std::size_t kHashBytes = 32;            // BLAKE3 / SHA-256 output
    static constexpr std::size_t kSymmetricKeyBytes = 32;    // 256-bit AEAD key
    static constexpr std::size_t kAeadNonceBytes = 12;       // 96-bit nonce [streamId:32|seq:64]
    static constexpr std::size_t kAeadTagBytes = 16;         // 128-bit Poly1305 / GCM tag
    static constexpr std::size_t kDhPublicKeyBytes = 32;     // X25519
    static constexpr std::size_t kDhPrivateKeyBytes = 32;    // X25519
    static constexpr std::size_t kDhSharedSecretBytes = 32;  // X25519
    static constexpr std::size_t kSignPublicKeyBytes = 32;   // Ed25519
    static constexpr std::size_t kSignPrivateKeyBytes = 32;  // Ed25519 seed
    static constexpr std::size_t kSignatureBytes = 64;       // Ed25519
    static constexpr std::size_t kBeaconNonceBytes = 16;     // 128-bit anti-spoof nonce

    // Rekey thresholds derived well inside RFC 8446 / NIST SP 800-38D AEAD bounds
    // (AES-GCM safe limit ~2^24.5 records for P(collision) <= 2^-50)
    static constexpr std::uint64_t kRekeyAfterFrames = 1ULL << 24;
    static constexpr Bytes kRekeyAfterBytes = 64_GiB;
    static constexpr Seconds kRekeyAfterDuration = Seconds{3600};

    // RFC 6479 O(1) anti-replay sliding window: 1024-bit = 16 x 64-bit words
    static constexpr std::size_t kReplayWindowWords = 16;
    static constexpr std::size_t kReplayWindowBits = kReplayWindowWords * 64;
    static_assert(std::has_single_bit(kReplayWindowWords), "Replay window words must be power of 2");
};

struct ChunkingConstants {
    // FastCDC parameters (Xia et al., 2020): normalized dual-mask chunking
    static constexpr std::size_t kDefaultAvgChunkLog2 = 18; // 256 KiB average chunk
    static constexpr std::size_t kMinShiftDelta = 2;        // min = avg / 2^2 (64 KiB)
    static constexpr std::size_t kMaxShiftDelta = 2;        // max = avg * 2^2 (1 MiB)
    static constexpr std::size_t kDefaultNormalizationLevel = 2;
    static constexpr std::size_t kGearTableSize = ProtocolConstants::kByteAlphabetSize;

    // Deterministic SplitMix64 golden-ratio seed (Steele et al., 2014) for Gear table generation
    static constexpr std::uint64_t kGearSeed = 0x9E3779B97F4A7C15ULL;
    static constexpr std::uint64_t kSplitMixMul1 = 0xBF58476D1CE4E5B9ULL;
    static constexpr std::uint64_t kSplitMixMul2 = 0x94D049BB133111EBULL;
    static constexpr unsigned kSplitMixShift1 = 30U;
    static constexpr unsigned kSplitMixShift2 = 27U;
    static constexpr unsigned kSplitMixShift3 = 31U;

    // Hard bounds for policy validation
    static constexpr std::size_t kAbsoluteMinChunkLog2 = 10; // 1 KiB
    static constexpr std::size_t kAbsoluteMaxChunkLog2 = 23; // 8 MiB
    static constexpr std::size_t kMaxNormalizationLevel = 4;
};

struct Gf256Constants {
    // AES / Reed-Solomon irreducible primitive polynomial: x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
    static constexpr std::uint16_t kPrimitivePolynomial = 0x11DU;
    static constexpr std::size_t kFieldSize = 256;
    static constexpr std::size_t kMaxNonZeroOrder = kFieldSize - 1; // 255
    static constexpr std::uint8_t kGenerator = 0x02U;
    static constexpr std::size_t kMaxTotalShards = kMaxNonZeroOrder;
};

struct EntropyConstants {
    // Maximum Shannon entropy for byte source is log2(256) = 8.0 bits/byte
    static constexpr double kMaxEntropyBitsPerByte = 8.0;
    // Above this entropy, data is practically incompressible (ratio >= ~0.925)
    static constexpr double kDefaultBypassThresholdBits = 7.4;
    // Below this entropy (hysteresis band), compression can re-engage
    static constexpr double kDefaultEngageThresholdBits = 7.0;
    // Default sampling prefix size for fast entropy estimation
    static constexpr std::size_t kDefaultSampleBytes = 64 * 1024;
    // Conservative software speed defaults (refined dynamically at runtime)
    static constexpr double kDefaultEncodeBytesPerSec = 450.0 * 1024.0 * 1024.0; // 450 MiB/s
    static constexpr double kDefaultDecodeBytesPerSec = 1400.0 * 1024.0 * 1024.0; // 1.4 GiB/s
    static constexpr double kDefaultLinkBytesPerSec = 125.0 * 1024.0 * 1024.0;   // 1 GbE = 125 MB/s
    static constexpr double kMinSavingsMarginRatio = 0.05; // Require >=5% net time win
    static constexpr int kDefaultZstdLevel = 1;            // Real-time LAN speed/ratio optimum
};

struct SecurityLimits {
    static constexpr std::size_t kMaxFramePayloadBytes = 16U * 1024U * 1024U; // 16 MiB
    static constexpr std::size_t kMaxControlMessageBytes = 64U * 1024U;       // 64 KiB
    static constexpr std::size_t kMaxRelativePathBytes = 4096U;
    static constexpr std::size_t kMaxPathComponentBytes = 255U;
    static constexpr std::size_t kMaxManifestEntries = 100'000U;
    static constexpr std::size_t kMaxDisplayNameBytes = 128U;
    static constexpr std::size_t kMaxDecompressionRatio = 16U; // Anti zip-bomb cap
    static constexpr std::size_t kMaxDecompressedChunkBytes = 16U * 1024U * 1024U;
    static constexpr std::size_t kMaxConcurrentHandshakesPerPeer = 4U;
    static constexpr std::uint32_t kDefaultHandshakeRateBurst = 8U;
    static constexpr double kDefaultHandshakeRatePerSec = 2.0;
    static constexpr Seconds kIdleTimeout = Seconds{60};
    static constexpr Seconds kDiscoveryTtl = Seconds{15};
    static constexpr Seconds kDiscoveryInterval = Seconds{3};
};

struct BdpConstants {
    // BBR-inspired gain phases (Cardwell et al., 2016)
    static constexpr double kStartupGain = 2.0 / 0.6931471805599453; // 2 / ln(2)
    static constexpr double kDrainGain = 0.6931471805599453 / 2.0;   // ln(2) / 2
    static constexpr double kSteadyGain = 1.25;
    static constexpr double kPacingSafetyFactor = 0.95;

    static constexpr Bytes kMinWindowBytes = 256_KiB;
    static constexpr Bytes kMaxWindowBytes = 64_MiB;
    static constexpr Bytes kInitialWindowBytes = 2_MiB;
    static constexpr Microseconds kMinRttFloor = Microseconds{100};
    static constexpr Seconds kMinRttFilterWindow = Seconds{10};
    static constexpr std::size_t kMaxBandwidthSamples = 16;
    static constexpr std::uint32_t kMinParallelStreams = 1;
    static constexpr std::uint32_t kDefaultMaxParallelStreams = 8;
};

struct BufferPoolConstants {
    static constexpr std::size_t kDefaultBlockBytes = 256U * 1024U; // Matches FastCDC avg chunk
    static constexpr std::size_t kDefaultBlockCount = 64U;           // 16 MiB bounded slab pool
    static_assert(std::has_single_bit(kDefaultBlockBytes), "Slab block size must be power of 2");
    static_assert(std::has_single_bit(kDefaultBlockCount), "Slab block count must be power of 2");
};

struct JournalConstants {
    static constexpr std::array<std::uint8_t, 4> kMagic = {'E', 'B', 'J', '2'};
    static constexpr std::uint16_t kVersion = 2U;
    static constexpr std::size_t kChecksumBytes = 4U; // Castagnoli CRC32C
    // Reversed Castagnoli CRC32C polynomial (RFC 3720 / iSCSI / RocksDB standard)
    static constexpr std::uint32_t kCrc32cReversedPoly = 0x82F63B78U;
    static constexpr std::size_t kDefaultFlushChunkInterval = 16U;
    static constexpr Seconds kDefaultFlushInterval = Seconds{2};
};

struct StreamingConstants {
    static constexpr std::size_t kDefaultReadBufferBytes = 1024U * 1024U; // 1 MiB bounded read buffer
    static constexpr std::size_t kMaxLocalDedupEntries = 200'000U;
    static constexpr Bytes kMaxLocalDedupScanBytes = 4_GiB;
};

struct BundleConstants {
    static constexpr std::size_t kMaxBundleFiles = 100'000U;
    static constexpr std::size_t kMaxBundleDirectories = 50'000U;
    static constexpr std::size_t kMaxCaseCollisionSuffixAttempts = 10'000U;
};

struct BackpressureConstants {
    static constexpr Bytes kMinBackpressureBytes = 1_MiB;
    static constexpr Bytes kMaxBackpressureBytes = 8_MiB;
    static constexpr Bytes kMinSocketBufferBytes = 256_KiB;
    static constexpr Bytes kMaxSocketBufferBytes = 8_MiB;
    static constexpr Bytes kMinFileBytesForMultiStream = 1_MiB;
};

struct MultiStreamConstants {
    static constexpr std::uint32_t kDefaultMaxParallelStreams = 4U;
    static constexpr std::uint32_t kAbsoluteMaxParallelStreams = 16U;
    static constexpr std::size_t kAttachTokenBytes = 32U;
    static constexpr std::size_t kMaxGlobalActiveHandshakes = 64U;
    static constexpr Seconds kRateLimiterStaleTtl = Seconds{300};
};

struct ReconnectConstants {
    // Full-Jitter exponential backoff (uniform in [0, min(max, initial * 2^attempt)])
    static constexpr std::uint32_t kInitialBackoffMs = 250U;
    static constexpr std::uint32_t kMaxBackoffMs = 10'000U;
    static constexpr std::uint32_t kDefaultMaxAttempts = 8U;
    static constexpr std::uint32_t kMaxExponentShift = 16U;
};

struct SyncConstants {
    static constexpr std::size_t kMaxClockEntries = 64U;
    static constexpr std::uint32_t kDefaultTrashRetentionDays = 30U;
    static constexpr bool kDefaultAutoPurgeTrash = false; // Safe default: never auto-delete
    static constexpr std::uint32_t kMaxVersionsPerFile = 5U;
    static constexpr std::uint32_t kGcGracePeriodHours = 24U;
    static constexpr std::size_t kMaxDeltaPage = 512U;
    static constexpr std::size_t kMaxBatchHashes = 1024U;
    static constexpr std::uint32_t kPairingWindowSec = 120U;
    static constexpr std::size_t kCasShardHexChars = 2U;
    static constexpr std::uint8_t kCasBlobVersion = 1U;
    static constexpr std::array<std::uint8_t, 4> kCasBlobMagic = {'E', 'B', 'C', 'S'};
    static constexpr std::uint16_t kCatalogFormatVersion = 1U;
    static constexpr std::array<std::uint8_t, 4> kCatalogSnapshotMagic = {'E', 'B', 'S', 'N'};
    static constexpr std::array<std::uint8_t, 4> kCatalogWalMagic = {'E', 'B', 'W', 'L'};
    static constexpr std::uint64_t kMsPerHour = 3'600'000ULL;
    static constexpr std::uint64_t kMsPerDay = kMsPerHour * 24ULL;
};

} // namespace evbulut
