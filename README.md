# EvBulut (`EBP/1`)

Windows 10 (1809+)/11, macOS (12/13/14/15+, Apple Silicon & Intel) ve Ubuntu (22.04/24.04 LTS) bilgisayarlar arasında yüksek hızlı, uçtan uca şifreli ve matematik/mühendislik temelli yerel ağ (LAN) dosya aktarım protokolü kütüphanesi.

## Mimari Özeti

- **`evbulut_core` (Saf C++20, sıfır Qt bağımlılığı):**
  - **Normalized FastCDC** (SplitMix64 türevli deterministik Gear hash + yüksek bit çift maske)
  - **Domain-Separated BLAKE3 Merkle Tree** (`0x00` yaprak / `0x01` düğüm önekli, duplikasyonsuz tek düğüm terfisi)
  - **Shannon Entropi Kapısı** (`H(X) = -Σ pᵢ log₂ pᵢ`, CPU/ağ başa baş eşitsizliği + histerezis)
  - **Sistematik Cauchy $\mathrm{GF}(2^8)$ Reed-Solomon FEC** (`constexpr` üretilen `0x11D` Galois tabloları, binom kuyruk tabanlı adaptif parity)
  - **`Noise_XX` Benzeri 3-Adımlı Handshake** (X25519 ephemeral/static + Ed25519 transkript imzası + 6 haneli SAS doğrulama + RFC 6479 O(1) anti-replay bitset + otomatik rekeying)
  - **BDP/BBR Hız/Pencere/Pacing Denetleyicisi** + güç-of-2 **`SlabBufferPool`**
  - **Çapraz Platform Yol Güvenliği & Dayanıklı Atomik I/O** (Unicode `NFD↔NFC`, Windows reserved/ADS engeli, Win `FlushFileBuffers`+`MoveFileExW`, Linux `fdatasync`+dir `fsync`, macOS `F_FULLFSYNC`+dir `fsync`)
- **`evbulut_crypto_openssl`:** OpenSSL 4.x / 3.x modern `EVP_*` + BLAKE3 (x86_64 `AES-NI`/`PCLMULQDQ` ve ARM64 `AES`/`PMULL` donanım algılamalı `AES-256-GCM` / `ChaCha20-Poly1305`)
- **`evbulut_compress_zstd`:** Decompression-bomb korumalı adaptif Zstd adaptörü
- **`evbulut_qt` (Qt 6.8 LTS):** `EvBulutNode`, `TransferHandle`, `IncomingTransfer`, `QTcpTransportAdapter` (`resizeForOverwrite()`), `QUdpDiscoveryAdapter` (`QChronoTimer`, Ed25519 imzalı multicast beacon), `QtFileBlockStore`

## 5 Satırda Hızlı Başlangıç (Qt 6.8 LTS)

```cpp
auto cfg = evbulut::qt::NodeConfig::defaults()
    .withDeviceName("Ev-Masaustu")
    .withTargetDirectory("C:/Downloads/EvBulut");

evbulut::qt::EvBulutNode node(cfg);
QObject::connect(&node, &evbulut::qt::EvBulutNode::incomingOffer,
                 [](evbulut::qt::IncomingTransfer* offer) {
    offer->acceptToDirectory("C:/Downloads/EvBulut");
});
node.start();
```

## Derleme ve Test (Dinamik Çekirdek Paralelliği)

### Windows 10/11 (MSVC + Ninja)
```bat
scripts\all.bat
```

### Ubuntu (Windows üzerinden Docker BuildKit)
```bat
scripts\docker_test.bat
```

### Ubuntu & macOS (yerel)
```bash
./scripts/all.sh
```

## Ağ ve İzin Notları
- Varsayılan portlar: TCP `47810` (aktarım), UDP `47811` (multicast keşif, `239.255.77.81`).
- **Windows:** Windows Firewall özel ağda TCP `47810` / UDP `47811` izni.
- **Ubuntu:** `sudo ufw allow 47810/tcp && sudo ufw allow 47811/udp`.
- **macOS:** Uygulama `Info.plist` dosyasında `NSLocalNetworkUsageDescription` ve multicast entitlement tanımlanmalıdır.
