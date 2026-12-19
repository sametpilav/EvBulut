#pragma once

#include "evbulut/core/interfaces.hpp"
#include "evbulut/core/result.hpp"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace evbulut {

struct TransferManifest {
    std::string transferId{};
    std::string relativePath{}; // Sanitized NFC forward-slash wire path
    std::uint64_t totalBytes{0};
    HashDigest merkleRoot{};
    std::vector<ChunkDescriptor> chunks{};
};

struct BundleFileEntry {
    std::string relativePath{};
    std::uint64_t sizeBytes{0};
};

struct BundleManifest {
    std::string bundleId{};
    std::string rootName{};
    std::uint64_t totalBytes{0};
    std::vector<std::string> directories{}; // Includes empty dirs to preserve structure
    std::vector<BundleFileEntry> files{};
};

struct DeltaBitmapMessage {
    std::string transferId{};
    std::uint64_t totalChunks{0};
    std::uint64_t deduplicatedBytes{0};
    std::vector<std::uint8_t> missingBits{}; // bit=1 => missing (sender must transmit)
};

[[nodiscard]] Result<std::vector<std::uint8_t>> serializeTransferManifest(const TransferManifest& manifest);
[[nodiscard]] Result<TransferManifest> deserializeTransferManifest(std::span<const std::uint8_t> data);

[[nodiscard]] Result<std::vector<std::uint8_t>> serializeBundleManifest(const BundleManifest& bundle);
[[nodiscard]] Result<BundleManifest> deserializeBundleManifest(std::span<const std::uint8_t> data);

[[nodiscard]] Result<std::vector<std::uint8_t>> serializeDeltaBitmap(const DeltaBitmapMessage& delta);
[[nodiscard]] Result<DeltaBitmapMessage> deserializeDeltaBitmap(std::span<const std::uint8_t> data);

} // namespace evbulut
