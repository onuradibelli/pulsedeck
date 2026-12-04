# PulseDeck

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Arayüz: TR / EN](https://img.shields.io/badge/Aray%C3%BCz-TR%20%7C%20EN-6366f1.svg)](#özellikler)

[🇺🇸 For English documentation → README.md](README.md)

**PulseDeck**, Linux VPS sunucularınızı (`Ubuntu`, `Debian`, `x86_64`, `ARM64`) ağır kontrol panellerinin RAM ve CPU yükü olmadan izlemek için geliştirilmiş **sıfır veritabanlı, `Python 3 + psutil + Nginx` tabanlı** gerçek zamanlı izleme ve yönetim panelidir.

---

## Ekran Görüntüleri

### Karanlık Tema
![PulseDeck Karanlık Tema](docs/dashboard-dark.png)

### Aydınlık Tema
![PulseDeck Aydınlık Tema](docs/dashboard-light.png)

---

## Özellikler

| Alan | Yetenekler |
|---|---|
| **Canlı Telemetri (~120 ms)** | Çekirdek bazlı CPU yükü, RAM & Swap dağılımı, NVMe disk & Inode kullanımı, anlık ağ indirme/yükleme hızı ve `0–100` sağlık skoru. |
| **Güvenlik & 2FA** | `PBKDF2-HMAC-SHA256` şifre saklama, ilk kurulumda Google Authenticator / Authy QR kodu, HttpOnly oturum çerezi ve 5 hatalı denemede 15 dk IP kilidi. |
| **SSH & Fail2Ban Analizi** | Fail2Ban durumu, son başarısız SSH giriş denemeleri, GeoIP ülke analizi ve açık TCP portları (`LISTEN`, `ESTABLISHED`, `TIME_WAIT`). |
| **`systemd` & Docker** | Arka planda çalışan botları, API servislerini ve Docker konteynerlerini tek ekrandan takip etme. |
| **Yedekleme Takibi** | `rclone` tabanlı yedeklemelerin son çalışma zamanını ve arşiv durumunu canlı görüntüleme. |
| **Çoklu Dil (`TR / EN`) & Tema** | Sağ üstten tek tıkla Türkçe/İngilizce dil geçişi ve Aydınlık / Karanlık / Sistem teması. |
| **Opsiyonel Telegram Asistanı** | `ai_engine.py` ve `telegram_assistant.py` ile sistem sağlığı özeti ve Telegram üzerinden uzaktan servis yeniden başlatma. |

---

## Mimari

```text
Tarayıcı (HTTPS) ──▶ Nginx Reverse Proxy (:443)
                          │
                          ▼  (127.0.0.1:3001)
                 PulseDeck (server.py + psutil)
                   ├─ Sistem Metrikleri (~120 ms)
                   ├─ 2FA TOTP & Oturum Doğrulama (auth.json)
                   ├─ systemd / Docker / Port Kontrolü
                   ├─ Fail2Ban & SSH Log Analizi
                   └─ Yedekleme Durum Okuyucu (backup_status.json)
```

---

## Hızlı Kurulum (Linux VPS)

### 1. Depoyu Klonlayın ve Bağımlılıkları Kurun

```bash
sudo git clone https://github.com/onuradibelli/pulsedeck.git /opt/pulsedeck
cd /opt/pulsedeck
pip3 install -r requirements.txt
```

### 2. Yapılandırmayı Hazırlayın

```bash
cp config.example.json config.json
```

Kendi `systemd` servislerinizi, portlarınızı ve yedekleme hedefinizi `config.json` içinde düzenleyin. İlk çalıştırmada `auth.json` otomatik oluşturulur ve tarayıcı sizi 2FA QR kurulumuna yönlendirir.

### 3. `systemd` Servisi Olarak Başlatın

```bash
sudo cp vps-monitor.service.example /etc/systemd/system/pulsedeck.service
sudo sed -i 's|/opt/vps-monitor|/opt/pulsedeck|g' /etc/systemd/system/pulsedeck.service
sudo systemctl daemon-reload
sudo systemctl enable --now pulsedeck.service
```

### 4. Nginx Reverse Proxy Ayarı

PulseDeck dış dünyaya port açmaz, yalnızca `127.0.0.1:3001` üzerinde dinler:

```nginx
location /status {
    proxy_pass http://127.0.0.1:3001;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

---

## Yerel Demo Modu

2FA kurulumu yapmadan arayüzü kendi bilgisayarınızda incelemek için:

```bash
python3 server.py --demo
# Tarayıcıda açın: http://127.0.0.1:3001/status
```
