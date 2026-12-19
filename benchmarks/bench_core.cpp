#include "evbulut/crypto/openssl_crypto_provider.hpp"
#include "evbulut/math/entropy_gate.hpp"
#include "evbulut/math/fastcdc.hpp"
#include "evbulut/math/gf256_rs_fec.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <random>
#include <vector>

using namespace evbulut;

namespace {
double mbPerSec(std::size_t bytes, std::chrono::nanoseconds elapsed) {
    const double sec = static_cast<double>(elapsed.count()) / 1e9;
    return (static_cast<double>(bytes) / (1024.0 * 1024.0)) / sec;
}
} // namespace

int main() {
    constexpr std::size_t kDataBytes = 32ULL * 1024ULL * 1024ULL; // 32 MiB
    std::vector<std::uint8_t> data(kDataBytes);
    std::mt19937 rng(12345);
    std::uniform_int_distribution<int> dist(0, 255);
    for (auto& b : data) b = static_cast<std::uint8_t>(dist(rng));

    crypto::OpenSslCryptoProvider crypto;
    FastCdcChunker chunker;

    std::cout << std::fixed << std::setprecision(1);
    std::cout << "EvBulut EBP/1 Micro-Benchmarks (HW AES: "
              << (crypto.hasHardwareAesAcceleration() ? "YES" : "NO") << ")\n";

    // 1. FastCDC boundary scan
    auto t0 = std::chrono::steady_clock::now();
    std::size_t off = 0;
    std::size_t cuts = 0;
    while (off < data.size()) {
        off += chunker.findNextCutPoint(std::span<const std::uint8_t>(data).subspan(off));
        ++cuts;
    }
    auto t1 = std::chrono::steady_clock::now();
    std::cout << "  FastCDC scan : " << mbPerSec(kDataBytes, t1 - t0) << " MiB/s (" << cuts << " chunks)\n";

    // 2. Hash (BLAKE3 / SHA-256)
    t0 = std::chrono::steady_clock::now();
    volatile std::uint8_t sink = crypto.hash(data)[0];
    (void)sink;
    t1 = std::chrono::steady_clock::now();
    std::cout << "  Hash         : " << mbPerSec(kDataBytes, t1 - t0) << " MiB/s\n";

    // 3. Shannon Entropy
    t0 = std::chrono::steady_clock::now();
    const auto h = computeShannonEntropy(data);
    t1 = std::chrono::steady_clock::now();
    std::cout << "  Entropy      : " << mbPerSec(kDataBytes, t1 - t0) << " MiB/s (H=" << h.value << " bits/B)\n";

    // 4. Preferred AEAD encrypt
    SecretBytes key(CryptoConstants::kSymmetricKeyBytes);
    (void)crypto.fillRandom(key.span());
    AeadNonce nonce{};
    t0 = std::chrono::steady_clock::now();
    auto enc = crypto.aeadEncrypt(crypto.preferredCipherSuite(), key.span(), nonce, {}, data);
    t1 = std::chrono::steady_clock::now();
    if (enc) {
        std::cout << "  AEAD encrypt : " << mbPerSec(kDataBytes, t1 - t0) << " MiB/s\n";
    }

    // 5. GF(2^8) RS-FEC encode (16 data + 4 parity over 4 MiB total)
    constexpr std::size_t kDataShards = 16;
    constexpr std::size_t kParityShards = 4;
    constexpr std::size_t kShardBytes = 256 * 1024;
    std::vector<std::span<const std::uint8_t>> shardSpans;
    for (std::size_t i = 0; i < kDataShards; ++i) {
        shardSpans.emplace_back(data.data() + (i * kShardBytes), kShardBytes);
    }
    Gf256ReedSolomonCodec fec;
    t0 = std::chrono::steady_clock::now();
    auto par = fec.encode(shardSpans, kParityShards);
    t1 = std::chrono::steady_clock::now();
    if (par) {
        std::cout << "  RS-FEC(16+4) : " << mbPerSec(kDataShards * kShardBytes, t1 - t0) << " MiB/s\n";
    }

    return 0;
}
