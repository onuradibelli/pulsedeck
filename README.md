# PulseDeck

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![UI: EN / TR](https://img.shields.io/badge/UI-EN%20%7C%20TR-6366f1.svg)](#features)
[![Zero Database](https://img.shields.io/badge/Database-None-0ea5e9.svg)](#architecture)

[🇹🇷 Türkçe Dokümantasyon için tıklayın → README.tr.md](README.tr.md)

**PulseDeck** is an ultra-lightweight, zero-database, real-time Linux VPS monitoring and management dashboard built with **Python 3 + `psutil` + Nginx**.

Built for developers and sysadmins who want complete visibility over their Linux servers (`Ubuntu`, `Debian`, `x86_64`, `ARM64`) without sacrificing hundreds of megabytes of RAM or exposing extra ports to heavy control panels.

---

## Screenshots

### Dark Mode
![PulseDeck Dark Mode](docs/dashboard-dark.png)

### Light Mode
![PulseDeck Light Mode](docs/dashboard-light.png)

---

## Why PulseDeck?

Traditional server panels spin up databases, PHP/Node runtimes, background container agents, and extra management ports before you even deploy your first app. **PulseDeck** runs as a single lightweight Python `systemd` service bound strictly to `127.0.0.1:3001`, collecting full system telemetry in **~120 ms** with minimal CPU/RAM footprint.

---

## Features

| Category | Capabilities |
|---|---|
| **Real-Time Telemetry** | Per-core CPU load, RAM & Swap breakdown, NVMe disk & inode usage, live RX/TX network throughput, and `0–100` server health score. |
| **Security & 2FA** | Built-in `PBKDF2-HMAC-SHA256` password hashing, Google Authenticator / Authy TOTP QR onboarding, HttpOnly session cookies, and 15-minute IP lockout after 5 failed attempts. |
| **SSH & Fail2Ban Audit** | Tracks Fail2Ban status, recent failed SSH login attempts, GeoIP country breakdown, and listening TCP sockets (`LISTEN`, `ESTABLISHED`, `TIME_WAIT`). |
| **`systemd` & Docker** | Monitor background bots, APIs, and Docker containers in one unified view. |
| **Cloud Backup Status** | Tracks `rclone` archive timestamps and backup health without storing credentials in the dashboard. |
| **Bilingual & Themeable** | Instant `TR \| EN` language switcher and Light / Dark / System theme support. |
| **Optional Bot & Diagnostics** | Includes `ai_engine.py` and `telegram_assistant.py` for automated health summaries and remote service restarts via Telegram. |

---

## Architecture

```text
Browser (HTTPS) ──▶ Nginx Reverse Proxy (:443)
                         │
                         ▼  (127.0.0.1:3001)
                PulseDeck (server.py + psutil)
                  ├─ System Telemetry (~120ms)
                  ├─ 2FA TOTP & Session Auth (auth.json)
                  ├─ systemd / Docker / Port Inspection
                  ├─ Fail2Ban & SSH Log Analyzer
                  └─ Backup Status Reader (backup_status.json)
```

---

## Quick Start (Linux VPS)

### 1. Clone & Install Dependencies

```bash
sudo git clone https://github.com/onuradibelli/pulsedeck.git /opt/pulsedeck
cd /opt/pulsedeck
pip3 install -r requirements.txt
```

### 2. Configure Services & Targets

```bash
cp config.example.json config.json
```

Edit `config.json` to define your own `systemd` services, listening ports, and backup label. On first launch, `auth.json` is created automatically and the web UI guides you through scanning your 2FA QR code.

### 3. Run with `systemd`

```bash
sudo cp vps-monitor.service.example /etc/systemd/system/pulsedeck.service
sudo sed -i 's|/opt/vps-monitor|/opt/pulsedeck|g' /etc/systemd/system/pulsedeck.service
sudo systemctl daemon-reload
sudo systemctl enable --now pulsedeck.service
```

### 4. Configure Nginx Reverse Proxy

PulseDeck never binds to `0.0.0.0`. Expose it securely behind HTTPS:

```nginx
location /status {
    proxy_pass http://127.0.0.1:3001;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Reload Nginx (`sudo nginx -t && sudo systemctl reload nginx`) and visit `https://your-domain.com/status` to complete your 2FA setup.

---

## Local Demo Mode

Preview the UI on macOS or Linux without 2FA setup:

```bash
python3 server.py --demo
# Open: http://127.0.0.1:3001/status
```

---

## Project Structure

```text
pulsedeck/
├── server.py                   # HTTP server, telemetry collector, 2FA & UI
├── ai_engine.py                # Optional automated health summary engine
├── telegram_assistant.py       # Optional Telegram bot for remote status & restarts
├── config.example.json         # Sample service & backup configuration
├── requirements.txt            # Minimal Python dependencies (psutil, qrcode, pillow)
├── vps-monitor.service.example # Sample systemd unit file
├── static/                     # Chart.js & PWA icons
└── docs/                       # Documentation screenshots
```
