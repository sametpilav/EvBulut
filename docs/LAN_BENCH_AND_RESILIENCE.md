# EvBulut 1GbE / 10GbE LAN Aktarım ve Resume Dayanıklılık Test Kılavuzu

Bu kılavuz, **gerçek iki bilgisayar** (`Windows 11`, `Ubuntu 22.04/24.04`, `macOS 12+`) veya **sanal ağ adaptörleri** (`Hyper-V`, `WSL2`, Linux `veth` + `tc netem`) arasında EvBulut (`EBP/1`) performansını ve kopma/çökme kurtarma dayanıklılığını ölçmek için hazırlanmıştır.

---

## 1. Ön Hazırlık ve Güvenlik Duvarı

### Windows 11 (PowerShell — Yönetici)
```powershell
New-NetFirewallRule -DisplayName "EvBulut TCP" -Direction Inbound -Protocol TCP -LocalPort 47810 -Action Allow
New-NetFirewallRule -DisplayName "EvBulut Discovery UDP" -Direction Inbound -Protocol UDP -LocalPort 47811 -Action Allow
```

### Ubuntu Linux
```bash
sudo ufw allow 47810/tcp
sudo ufw allow 47811/udp
```

### Test Dosyası Üretimi (Sıkıştırılamayan Referans + SHA-256)
- **Windows (PowerShell — 4 GiB / 16 GiB):**
  ```powershell
  $out = "C:\Temp\evb_4g.bin"
  fsutil file createnew $out 4294967296
  # Gerçek yüksek entropili veri için openssl kullanın:
  openssl rand -out C:\Temp\evb_4g.bin 4294967296
  Get-FileHash C:\Temp\evb_4g.bin -Algorithm SHA256
  ```
- **Linux / macOS:**
  ```bash
  openssl rand -out /tmp/evb_4g.bin 4294967296
  sha256sum /tmp/evb_4g.bin
  ```

---

## 2. Taban Çizgisi (`iperf3`) ve Teorik Hedefler

EvBulut sonuçlarını mutlaka aynı ağdaki ham TCP (`iperf3`) ölçümüyle kıyaslayın:

```bash
# Alıcı
iperf3 -s
# Gönderici
iperf3 -c <ALICI_IP> -P 4 -t 15
```

| Bağlantı | BDP (`RTT=0.5 ms`) | Beklenen `iperf3` | EvBulut Hedef Goodput (AEAD+Merkle) |
|---|---|---|---|
| **1GbE** | ~62.5 KiB | `112–118 MiB/s` | `105–116 MiB/s` |
| **10GbE (MTU 1500)** | ~625 KiB | `1120–1160 MiB/s` | `950–1150 MiB/s` |
| **10GbE Jumbo (MTU 9000)** | ~625 KiB | `1160–1190 MiB/s` | `1080–1180 MiB/s` |

---

## 3. Senaryo T1 & T2: `1GbE` / `10GbE` Paralel Akış Ölçekleme

**Alıcı:**
```bash
evbulut_cli recv --dir /tmp/evb_inbox --port 47810 --auto-accept --no-dedup --json
```

**Gönderici (`streams = 1, 2, 4, 8, 16`):**
```bash
for s in 1 2 4 8 16; do
  evbulut_cli send /tmp/evb_4g.bin --to <ALICI_IP>:47810 --streams $s --no-compress --no-dedup --verify-hash --json
done
```

> `10GbE` için `evb_16g.bin` (16 GiB) kullanın ve her iki tarafta NVMe → NVMe veya RAM disk (`/dev/shm`) tercih ederek disk darboğazını eleyin.

---

## 4. Senaryo T3 & T4: Fault-Injection Proxy ile Kopma & Kararsız Ağ

### Tek Seferlik Sert TCP RST Kopması (T3 — %35 noktasında)
```bash
# Proxy (1.5 GiB sonra bağlantıyı TCP RST ile keser)
python3 scripts/lan_fault_proxy.py \
  --listen 0.0.0.0:47900 \
  --target <ALICI_IP>:47810 \
  --cut-at-bytes 1500000000 \
  --max-cuts 1 \
  --rst

# Gönderici (otomatik Full-Jitter yeniden bağlanma ile devam eder)
evbulut_cli send /tmp/evb_4g.bin --to <PROXY_IP>:47900 --streams 1 --retries 8 --verify-hash --json
```

Beklenen çıktılar:
- NDJSON'da `"event":"reconnect"` görünür.
- `"event":"completed"` içinde `"bytesDeduplicated" > 0`.
- Gönderici `sha256` ile alıcı `sha256sum` **birebir aynıdır**.

### Tekrarlı Kopma + Hız Sınırlama + Gecikme (T4 — Flaky Wi-Fi / 1GbE)
```bash
python3 scripts/lan_fault_proxy.py \
  --listen 0.0.0.0:47900 \
  --target <ALICI_IP>:47810 \
  --rate-mbps 1000 \
  --rtt-ms 20 \
  --cut-every-bytes 500000000 \
  --max-cuts 4 \
  --rst
```

### Linux Gerçek Paket Kaybı (`tc netem`)
```bash
# ETH arayüzünde 20ms RTT ± 5ms jitter ve %1 paket kaybı
sudo tc qdisc add dev eth0 root netem delay 10ms 2.5ms loss 1%
# Test bitince temizle:
sudo tc qdisc del dev eth0 root
```

### macOS `dnctl` / `pfctl` (Gecikme & Bant Genişliği)
```bash
sudo dnctl pipe 1 config bw 1000Mbit/s delay 10 plr 0.01
echo "dummynet in proto tcp from any to any port 47810 pipe 1" | sudo pfctl -ef -
# Test bitince temizle:
sudo dnctl -q flush && sudo pfctl -d
```

---

## 5. Senaryo T5: Alıcı Süreç Çökmesi (`SIGKILL` / `Stop-Process -Force`)

1. Gönderim `%40–60` arasındayken alıcıyı zorla öldürün:
   - Windows: `Stop-Process -Name evbulut_cli -Force`
   - Linux/macOS: `pkill -9 evbulut_cli`
2. Alıcı klasöründe `.evbpart` ve `.evbjournal` dosyalarının durduğunu doğrulayın.
3. Alıcıyı aynı `--dir` ile yeniden başlatın. Gönderici Full-Jitter backoff penceresi içinde otomatik yeniden bağlanır, `.evbjournal` v2 CRC32C doğrulaması ve sıfır-güven BLAKE3 re-hash sonrası yalnızca eksik chunk'ları alır.
4. İşlem bitince `.evbpart` / `.evbjournal` otomatik temizlenir ve hedef dosya atomik olarak yerine konur.

---

## 6. Senaryo T6: Zero-Trust Disk Bozulması

Otomatik test [test_resume_reconnect.cpp](../tests/integration/test_resume_reconnect.cpp) içinde her CI koşusunda doğrulanır. Manuel tekrar için:
1. Aktarımı yarıda kesip `.evbpart` dosyasının ilk 64 KiB içinde 1 baytı değiştirin.
2. Gönderimi tekrar başlatın; bozuk chunk yeniden indirilir ve son `SHA-256` kaynakla **birebir eşleşir**.

---

## 7. Sonuç Rapor Şablonu

| Tarih | Çift (OS/NIC) | Senaryo | `streams` | `iperf3` (MiB/s) | EvBulut (MiB/s) | Resume/Dedup (MiB) | Reconnect Sayısı | SHA-256 Eşleşme |
|---|---|---|---|---|---|---|---|---|
| YYYY-AA-GG | Win11 ↔ Ubuntu (1GbE) | T1 | 4 | | | 0 | 0 | |
| YYYY-AA-GG | Win11 ↔ Ubuntu (10GbE) | T2 | 4 | | | 0 | 0 | |
| YYYY-AA-GG | Win11 ↔ Ubuntu | T3 (`RST`) | 1 | - | | | 1 | |
| YYYY-AA-GG | Win11 ↔ Ubuntu | T4 (flaky) | 1 | - | | | 4 | |
