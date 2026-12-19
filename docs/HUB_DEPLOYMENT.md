# EvBulut Hub Kurulum Kılavuzu (Windows Docker Desktop)

Bu kılavuz, **bu PC'de Windows Docker Desktop** üzerinde 7/24 çalışan, güvenli ve düşük bellekli **EvBulut Hub (Ev Kutusu)** servisini kurmak içindir. *(Linux / Raspberry Pi `arm64` uyumluluğu da ikincil olarak korunur.)*

---

## 1. Windows Güvenlik Duvarı (`47810/tcp`)

PowerShell'i **Yönetici** olarak açıp çalıştırın:
```powershell
New-NetFirewallRule -DisplayName "EvBulut Hub TCP" -Direction Inbound -Protocol TCP -LocalPort 47810 -Action Allow
```

> **Docker Desktop Ağ Notu:** Windows'ta Docker bridge ağı UDP multicast geçişini sınırlayabilir. Evdeki cihazlar Hub'a doğrudan **`<PC_LAN_IP>:47810`** üzerinden bağlanır.

---

## 2. Konteyneri Başlatma

Depo kök dizininden:
```powershell
docker compose -f docker\compose.hub.yml up -d --build
```

Konteyner güvenlik özellikleri:
- **Non-root (`10001:10001`)**, `read_only: true` kök dosya sistemi, `cap_drop: ALL`, `no-new-privileges:true`.
- **Docker named volume (`evbulut_hub_data:/data`):** Yavaş NTFS bind mount yerine WSL2 ext4 üzerinde hızlı CAS chunk I/O ve doğru POSIX izinleri.
- **Sağlık kontrolü:** Her 30 sn'de `evbulut_hub status --data /data --json`.

Durumu kontrol etmek için:
```powershell
docker exec evbulut-hub evbulut_hub status --data /data --json
```

---

## 3. Yeni Cihaz Eşleme (`pair`) ve Yönetim

Varsayılan olarak eşlenmemiş hiçbir cihaz bağlanamaz. Kısa süreli (120 sn) eşleme penceresi açmak için:
```powershell
docker exec evbulut-hub evbulut_hub pair --data /data --timeout 120
```

Cihaz listeleme ve iptal:
```powershell
docker exec evbulut-hub evbulut_hub devices list --data /data
docker exec evbulut-hub evbulut_hub devices revoke --data /data <PEER_ID>
```

---

## 4. Çöp Kutusu & 30 Günlük Otomatik Silme (Opsiyonel)

**Varsayılan:** `autoPurgeTrash = false` — silinen dosyalar (**tombstone**) kendiliğinden **asla silinmez**.

- **Kuru koşu (silmeden raporlama):**
  ```powershell
  docker exec evbulut-hub evbulut_hub gc --data /data --dry-run
  ```
- **30 gün sonunda otomatik silmeyi açmak için** `docker/compose.hub.yml` içindeki `command` satırını güncelleyip konteyneri yenileyin:
  ```yaml
  command: ["serve", "--data", "/data", "--port", "47810", "--auto-purge-trash", "--trash-days", "30"]
  ```
- **Silinen dosyayı geri yükleme:**
  ```powershell
  docker exec evbulut-hub evbulut_hub restore --data /data "belgeler/rapor.txt"
  ```

---

## 5. Named Volume Yedekleme

```powershell
docker run --rm -v evbulut_evbulut_hub_data:/data -v "${PWD}:/backup" alpine tar czf /backup/evbulut-hub-backup.tar.gz -C /data .
```
*(Volume adını `docker volume ls` ile doğrulayın.)*
