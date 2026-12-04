#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PulseDeck Telegram Asistanı & Watchdog
- Güvenlik: Yalnızca yetkilendirilmiş ADMIN_CHAT_ID ile etkileşim kurar.
- Keyfi shell/komut çalıştırma YASAKTIR; sadece güvenli, önceden tanımlı sistem eylemlerini yürütür.
- Proaktif Watchdog: Bot çökmelerini anında tespit eder, isteğe bağlı auto-heal (otomatik onarma) yapar.
- Günlük Sabah Özeti (09:00 TSİ), Yedekleme kontrolü, Canlı API Radarı ve Log inceleme.
"""

import os
import sys
import json
import time
import datetime
import subprocess
import threading
import urllib.request
import urllib.parse
import ssl
import psutil

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'telegram_config.json')
BOOT_RECORD_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.last_boot_reported')

BOT_SERVICES = {
    'api': {'unit': 'api-gateway.service', 'name': 'API Gateway (FastAPI)'},
    'worker': {'unit': 'automation-worker.service', 'name': 'Automation Worker'},
    'bot': {'unit': 'telegram-bot.service', 'name': 'Telegram Bot'},
    'relay': {'unit': 'stream-relay.service', 'name': 'WebSocket Relay'}
}

# --- CONFIG MANAGEMENT ---

def get_default_config():
    return {
        "bot_token": "",
        "admin_chat_id": "",
        "enabled": False,
        "alerts": {
            "bot_crash": True,
            "auto_heal": True,
            "daily_briefing": True,
            "daily_briefing_time": "09:00",
            "disk_warning": True,
            "reboot_notice": True
        },
        "stats": {
            "total_alerts_sent": 0,
            "last_alert_time": "",
            "last_alert_msg": "",
            "bot_username": ""
        }
    }

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                cfg = json.load(f)
                def_cfg = get_default_config()
                for k, v in def_cfg.items():
                    if k not in cfg:
                        cfg[k] = v
                return cfg
        except Exception:
            pass
    cfg = get_default_config()
    save_config(cfg)
    return cfg

def save_config(cfg):
    os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except Exception:
        pass

# --- TELEGRAM HTTP CLIENT ---

def telegram_api_request(method, payload=None, token=None):
    if not token:
        cfg = load_config()
        token = cfg.get("bot_token", "").strip()
    if not token:
        return {"ok": False, "description": "Token bulunamadı"}

    url = f"https://api.telegram.org/bot{token}/{method}"
    headers = {"Content-Type": "application/json"}
    data_bytes = json.dumps(payload).encode('utf-8') if payload else None

    req = urllib.request.Request(url, data=data_bytes, headers=headers)
    ctx = ssl.create_default_context()

    try:
        with urllib.request.urlopen(req, context=ctx, timeout=12) as resp:
            raw = resp.read().decode('utf-8')
            return json.loads(raw)
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8') if e.fp else str(e)
        try:
            return json.loads(err_body)
        except Exception:
            return {"ok": False, "description": f"HTTP {e.code}: {err_body}"}
    except Exception as e:
        return {"ok": False, "description": str(e)}

def send_message(chat_id, text, reply_markup=None, token=None):
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup
    res = telegram_api_request("sendMessage", payload, token=token)
    if res.get("ok"):
        try:
            cfg = load_config()
            cfg["stats"]["total_alerts_sent"] = cfg["stats"].get("total_alerts_sent", 0) + 1
            cfg["stats"]["last_alert_time"] = datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")
            cfg["stats"]["last_alert_msg"] = text[:120].replace('\n', ' ')
            save_config(cfg)
        except Exception:
            pass
    return res

def edit_message(chat_id, message_id, text, reply_markup=None, token=None):
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True
    }
    if reply_markup:
        payload["reply_markup"] = reply_markup
    return telegram_api_request("editMessageText", payload, token=token)

def answer_callback(callback_query_id, text=None, alert=False, token=None):
    payload = {"callback_query_id": callback_query_id}
    if text:
        payload["text"] = text
        payload["show_alert"] = alert
    return telegram_api_request("answerCallbackQuery", payload, token=token)

def get_bot_info(token):
    res = telegram_api_request("getMe", token=token)
    if res.get("ok"):
        return res.get("result", {})
    return None

# --- SAFE SYSTEM COMMANDS & ACTIONS ---

def get_service_status(unit_name):
    try:
        out = subprocess.check_output(['systemctl', 'is-active', unit_name], stderr=subprocess.STDOUT, timeout=5).decode().strip()
        return out == 'active'
    except Exception:
        return False

def restart_service(unit_name):
    try:
        subprocess.run(['systemctl', 'restart', unit_name], check=True, timeout=15)
        time.sleep(1.5)
        return get_service_status(unit_name)
    except Exception:
        return False

def get_service_logs(unit_name, lines=15):
    try:
        out = subprocess.check_output(['journalctl', '-u', unit_name, '-n', str(lines), '--no-pager'], stderr=subprocess.STDOUT, timeout=8).decode('utf-8', errors='replace')
        return out.strip()
    except Exception as e:
        return f"Log okunamadı: {e}"

def clean_ram_cache():
    try:
        subprocess.run(['sync'], check=True, timeout=5)
        with open('/proc/sys/vm/drop_caches', 'w') as f:
            f.write('3\n')
        return True
    except Exception:
        return False

def run_radar_tests():
    targets = [
        ("GitHub API", "https://api.github.com/zen", "🐙"),
        ("Telegram Bot API", "https://api.telegram.org", "🔵"),
        ("Google Ağı", "https://www.google.com/generate_204", "🟢"),
        ("Cloudflare Edge", "https://1.1.1.1/cdn-cgi/trace", "🌐"),
        ("Local API", "http://127.0.0.1:8000/", "⚡")
    ]
    results = []
    for name, url, icon in targets:
        t0 = time.time()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PulseDeck/2.0"})
            with urllib.request.urlopen(req, timeout=4) as resp:
                code = resp.getcode()
                lat = round((time.time() - t0) * 1000, 1)
                results.append({"name": name, "icon": icon, "status": "online", "code": code, "latency_ms": lat})
        except Exception as e:
            results.append({"name": name, "icon": icon, "status": "error", "code": 0, "latency_ms": 999.0, "error": str(e)})
    return results

# --- FORMATTED TELEGRAM RESPONSES ---

def format_status_message():
    vm = psutil.virtual_memory()
    du = psutil.disk_usage('/')
    cpu_pct = psutil.cpu_percent(interval=None)
    boot_time = psutil.boot_time()
    uptime_sec = int(time.time() - boot_time)
    days, rem = divmod(uptime_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    uptime_str = f"{days}g {hours}s {mins}d" if days > 0 else f"{hours}s {mins}d"

    # Keepalive check
    keepalive_active = get_service_status('systemd-journald.service')
    shield_icon = "🛡️" if keepalive_active and vm.percent >= 20.0 else "⚠️"

    now_str = datetime.datetime.now().strftime("%d.%m.%Y %H:%M:%S")

    bot_lines = []
    for key, data in BOT_SERVICES.items():
        is_act = get_service_status(data['unit'])
        badge = "🟢 Aktif" if is_act else "🔴 DURDU"
        bot_lines.append(f"• <b>{data['name']}:</b> {badge}")

    text = f"""<b>🖥️ PULSEDECK VPS ASİSTANI</b>
⏱️ <b>Uptime:</b> {uptime_str}
📅 <b>Tarih:</b> {now_str} (TSİ)
━━━━━━━━━━━━━━━━━━━━
⚙️ <b>CPU:</b> %{cpu_pct} (4 Çekirdek ARM64)
🧠 <b>RAM:</b> %{vm.percent} ({round(vm.used/1024/1024/1024, 1)}G / 24G) {shield_icon}
💾 <b>Disk:</b> %{du.percent} ({round(du.used/1024/1024/1024, 1)}G / {round(du.total/1024/1024/1024, 1)}G)
🛡️ <b>Sistem Durumu:</b> {'Aktif (Güvenli)' if keepalive_active else 'Pasif!'}

<b>🚀 ÇALIŞAN BOTLAR:</b>
{chr(10).join(bot_lines)}"""

    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🔄 Durumu Güncelle", "callback_data": "act:status"},
                {"text": "📋 Bot Menüsü", "callback_data": "act:bots"}
            ],
            [
                {"text": "🌐 API Radarı", "callback_data": "act:radar"},
                {"text": "💾 Son Yedek", "callback_data": "act:backup"}
            ],
            [
                {"text": "🧹 Güvenli RAM Temizle", "callback_data": "act:ramclean"}
            ]
        ]
    }
    return text, keyboard

def format_bots_message():
    buttons = []
    text_lines = ["<b>🚀 BOT KONTROL & YÖNETİM MERKEZİ</b>\n"]
    for key, data in BOT_SERVICES.items():
        is_act = get_service_status(data['unit'])
        status_txt = "🟢 Aktif" if is_act else "🔴 DURDU"
        text_lines.append(f"<b>{data['name']}</b>: {status_txt}")
        # Restart button
        btn_txt = f"🔄 Yeniden Başlat: {key.capitalize()}"
        buttons.append([{"text": btn_txt, "callback_data": f"act:restart:{key}"}])

    buttons.append([
        {"text": "« Ana Duruma Dön", "callback_data": "act:status"},
        {"text": "💾 Yedek Al", "callback_data": "act:runbackup"}
    ])

    return "\n".join(text_lines), {"inline_keyboard": buttons}

def format_radar_message():
    rad = run_radar_tests()
    lines = ["<b>🌐 DIŞ SERVİS & BORSA GECİKME RADARI</b>\n"]
    for r in rad:
        status_badge = "🟢" if r['latency_ms'] < 100 else ("🟡" if r['latency_ms'] < 300 else "🔴")
        lines.append(f"{r['icon']} <b>{r['name']}:</b> {status_badge} {r['latency_ms']} ms ({r['code'] or 'ERR'})")

    now = datetime.datetime.now().strftime("%H:%M:%S")
    lines.append(f"\n<i>Ölçüm Zamanı: {now} TSİ</i>")

    keyboard = {
        "inline_keyboard": [
            [{"text": "🔄 Radarı Yenile", "callback_data": "act:radar"}],
            [{"text": "« Ana Duruma Dön", "callback_data": "act:status"}]
        ]
    }
    return "\n".join(lines), keyboard

def format_backup_message():
    backup_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'backup_status.json')
    info = None
    if os.path.exists(backup_file):
        try:
            with open(backup_file, 'r', encoding='utf-8') as f:
                info = json.load(f)
        except Exception:
            pass

    if info:
        ts = info.get('timestamp', 'Bilinmiyor')
        st = info.get('status', 'Bilinmiyor')
        size = info.get('total_size', 'Bilinmiyor')
        details = info.get('details', '')
        text = f"""<b>💾 GOOGLE DRIVE YEDEKLEME RAPORU</b>
━━━━━━━━━━━━━━━━━━━━
📅 <b>Son Yedek:</b> {ts} (TSİ)
📊 <b>Durum:</b> {'✅ ' + st if st == 'Başarılı' else '⚠️ ' + st}
📦 <b>Toplam Boyut:</b> {size}
📁 <b>Klasör:</b> Google Drive / VPS-Backups

<b>Yedeklenen Projeler:</b>
<code>{details}</code>"""
    else:
        text = "<b>💾 GOOGLE DRIVE YEDEKLEME</b>\nHenüz kayıtlı bir yedekleme raporu bulunamadı."

    keyboard = {
        "inline_keyboard": [
            [{"text": "🚀 Hemen Yedek Al", "callback_data": "act:runbackup"}],
            [{"text": "« Ana Duruma Dön", "callback_data": "act:status"}]
        ]
    }
    return text, keyboard

# --- TELEGRAM BOT EVENT DISPATCHER ---

def handle_telegram_message(msg):
    chat = msg.get("chat", {})
    chat_id = str(chat.get("id", ""))
    from_user = msg.get("from", {})
    user_id = str(from_user.get("id", ""))
    text = (msg.get("text") or "").strip()

    cfg = load_config()
    admin_chat_id = str(cfg.get("admin_chat_id", "")).strip()

    # STRICT SECURITY CHECK: Reject any message from non-admin
    if not admin_chat_id or chat_id != admin_chat_id:
        print(f"[SECURITY] Yetkisiz mesaj girişimi reddedildi: ChatID={chat_id}, UserID={user_id}, Text={text[:30]}")
        # Send security warning once
        send_message(chat_id, "⛔ <b>Erişim Engellendi:</b> Bu sunucu asistanı yalnızca yetkili VPS yöneticisi için çalışır.")
        return

    cmd = text.split()[0].lower() if text else ""
    args = text.split()[1:] if len(text.split()) > 1 else []

    if cmd in ('/start', '/yardim', '/help'):
        help_text = """👋 <b>Merhaba! PulseDeck Telegram Asistanına Hoş Geldin.</b>

Ben sunucunun sağlığını, kripto ve Telegram botlarını 7/24 izleyen akıllı asistanınım.

<b>🛠️ KULLANABİLECEĞİN KOMUTLAR:</b>
• /durum - Anlık CPU, RAM, Disk, Uptime ve Bot raporu
• /botlar - Tüm botların durumunu incele ve tek tıkla yeniden başlat
• /yenidenbaslat &lt;bot&gt; - Örn: <code>/yenidenbaslat api</code>
• /log &lt;bot&gt; - Son 15 satır logu getirir (api, worker, bot, relay)
• /api - Dış API ve ağ gecikme testi
• /yedek - Google Drive yedekleme durumu
• /yedekal - Hemen anlık Google Drive yedeği başlatır
• /ramtemizle - Güvenli Linux RAM önbellek temizliği

<i>Güvenlik Notu: Komutlar yalnızca senin ID'ne özeldir; keyfi bash komutları çalıştırılmaz.</i>"""
        keyboard = {
            "inline_keyboard": [
                [{"text": "📊 Genel Durum", "callback_data": "act:status"}, {"text": "🚀 Botlar", "callback_data": "act:bots"}],
                [{"text": "🌐 API Radarı", "callback_data": "act:radar"}, {"text": "💾 Yedek Al", "callback_data": "act:runbackup"}]
            ]
        }
        send_message(chat_id, help_text, reply_markup=keyboard)

    elif cmd in ('/durum', '/status'):
        msg_text, kbd = format_status_message()
        send_message(chat_id, msg_text, reply_markup=kbd)

    elif cmd in ('/botlar', '/bots'):
        msg_text, kbd = format_bots_message()
        send_message(chat_id, msg_text, reply_markup=kbd)

    elif cmd in ('/api', '/radar'):
        msg_text, kbd = format_radar_message()
        send_message(chat_id, msg_text, reply_markup=kbd)

    elif cmd in ('/yedek', '/backups'):
        msg_text, kbd = format_backup_message()
        send_message(chat_id, msg_text, reply_markup=kbd)

    elif cmd == '/yedekal':
        send_message(chat_id, "⏳ <b>Yedekleme Başlatılıyor...</b> Projeler arşivlenip Google Drive'a senkronize edilecek.")
        try:
            subprocess.Popen(['/usr/bin/python3', '/usr/local/bin/backup_projects.py'])
            send_message(chat_id, "🚀 <b>Yedekleme Süreci Başlatıldı!</b> Tamamlandığında durum paneline işlenecektir.")
        except Exception as e:
            send_message(chat_id, f"❌ <b>Hata:</b> Yedekleme başlatılamadı: {e}")

    elif cmd in ('/ramtemizle', '/cleancache'):
        ok = clean_ram_cache()
        if ok:
            vm = psutil.virtual_memory()
            send_message(chat_id, f"✅ <b>RAM Önbelleği Temizlendi!</b>\nGüncel RAM Doluluğu: %{vm.percent} (Bellek optimize edildi)")
        else:
            send_message(chat_id, "❌ RAM temizleme sırasında hata oluştu.")

    elif cmd in ('/yenidenbaslat', '/restart'):
        if not args:
            send_message(chat_id, "⚠️ Lütfen yeniden başlatılacak botu belirtin:\nÖrn: <code>/yenidenbaslat api</code>\n(Seçenekler: <code>api</code>, <code>worker</code>, <code>bot</code>, <code>relay</code>)")
            return
        target = args[0].lower()
        if target not in BOT_SERVICES:
            send_message(chat_id, f"❌ Bilinmeyen bot: <code>{target}</code>. Geçerli botlar: <code>{', '.join(BOT_SERVICES.keys())}</code>")
            return
        unit = BOT_SERVICES[target]['unit']
        name = BOT_SERVICES[target]['name']
        send_message(chat_id, f"⏳ <b>{name}</b> servisi yeniden başlatılıyor...")
        ok = restart_service(unit)
        if ok:
            send_message(chat_id, f"✅ <b>{name}</b> başarıyla yeniden başlatıldı ve şu an AKTİF!")
        else:
            send_message(chat_id, f"❌ <b>{name}</b> yeniden başlatılamadı veya başlamada hata verdi. Logları kontrol edin: <code>/log {target}</code>")

    elif cmd == '/log':
        if not args:
            send_message(chat_id, "⚠️ Lütfen logu görüntülenecek botu belirtin:\nÖrn: <code>/log api</code>\n(Seçenekler: <code>api</code>, <code>worker</code>, <code>bot</code>, <code>relay</code>)")
            return
        target = args[0].lower()
        if target not in BOT_SERVICES:
            send_message(chat_id, f"❌ Bilinmeyen bot: <code>{target}</code>. Geçerli botlar: <code>{', '.join(BOT_SERVICES.keys())}</code>")
            return
        unit = BOT_SERVICES[target]['unit']
        name = BOT_SERVICES[target]['name']
        logs = get_service_logs(unit, lines=15)
        # Sanitize HTML tags for safe telegram output
        safe_logs = logs.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
        reply = f"<b>📜 {name} Son Logları:</b>\n<pre>{safe_logs[-3500:]}</pre>"
        send_message(chat_id, reply)

    else:
        send_message(chat_id, "🤔 Komut anlaşılamadı. Yardım ve komut listesi için /yardim yazabilirsiniz.")

def handle_telegram_callback(cb):
    cb_id = cb.get("id")
    from_user = cb.get("from", {})
    user_id = str(from_user.get("id", ""))
    msg = cb.get("message", {})
    chat_id = str(msg.get("chat", {}).get("id", ""))
    msg_id = msg.get("message_id")
    data = cb.get("data", "")

    cfg = load_config()
    admin_chat_id = str(cfg.get("admin_chat_id", "")).strip()

    if not admin_chat_id or chat_id != admin_chat_id:
        answer_callback(cb_id, text="Yetkisiz erişim!", alert=True)
        return

    answer_callback(cb_id)

    if data == "act:status":
        text, kbd = format_status_message()
        edit_message(chat_id, msg_id, text, reply_markup=kbd)

    elif data == "act:bots":
        text, kbd = format_bots_message()
        edit_message(chat_id, msg_id, text, reply_markup=kbd)

    elif data == "act:radar":
        text, kbd = format_radar_message()
        edit_message(chat_id, msg_id, text, reply_markup=kbd)

    elif data == "act:backup":
        text, kbd = format_backup_message()
        edit_message(chat_id, msg_id, text, reply_markup=kbd)

    elif data == "act:runbackup":
        edit_message(chat_id, msg_id, "⏳ <b>Yedekleme Başlatılıyor...</b> Lütfen bekleyiniz.")
        try:
            subprocess.Popen(['/usr/bin/python3', '/usr/local/bin/backup_projects.py'])
            time.sleep(1)
            send_message(chat_id, "🚀 <b>Yedekleme Süreci Başlatıldı!</b> Dosyalar Google Drive'a aktarılıyor.")
        except Exception as e:
            send_message(chat_id, f"❌ Hata: {e}")

    elif data == "act:ramclean":
        ok = clean_ram_cache()
        if ok:
            vm = psutil.virtual_memory()
            send_message(chat_id, f"✅ <b>RAM Önbelleği Temizlendi!</b>\nGüncel RAM: %{vm.percent}")
        else:
            send_message(chat_id, "❌ RAM temizlenemedi.")

    elif data.startswith("act:restart:"):
        target = data.split(":")[-1]
        if target in BOT_SERVICES:
            unit = BOT_SERVICES[target]['unit']
            name = BOT_SERVICES[target]['name']
            send_message(chat_id, f"⏳ <b>{name}</b> yeniden başlatılıyor...")
            ok = restart_service(unit)
            if ok:
                send_message(chat_id, f"✅ <b>{name}</b> başarıyla yeniden başlatıldı ve aktif!")
            else:
                send_message(chat_id, f"❌ <b>{name}</b> başlatılamadı!")

# --- WATCHDOG & DAEMON LOOPS ---

_running = False
_cooldowns = {}

def watchdog_loop():
    global _running, _cooldowns
    last_briefing_date = None

    while _running:
        try:
            cfg = load_config()
            enabled = cfg.get("enabled", False)
            token = cfg.get("bot_token", "").strip()
            chat_id = str(cfg.get("admin_chat_id", "")).strip()

            if enabled and token and chat_id:
                alerts_cfg = cfg.get("alerts", {})
                now_ts = time.time()
                today_str = datetime.date.today().isoformat()

                # 1. BOT ÇÖKME & AUTO-HEAL KONTROLÜ
                if alerts_cfg.get("bot_crash", True):
                    for key, bdata in BOT_SERVICES.items():
                        unit = bdata['unit']
                        name = bdata['name']
                        is_active = get_service_status(unit)

                        if not is_active:
                            last_alert = _cooldowns.get(f"crash_{key}", 0)
                            # Alert at most once per 10 minutes unless resolved
                            if now_ts - last_alert > 600:
                                _cooldowns[f"crash_{key}"] = now_ts
                                auto_healed = False
                                if alerts_cfg.get("auto_heal", True):
                                    auto_healed = restart_service(unit)

                                if auto_healed:
                                    alert_text = f"""🚨 <b>KRİTİK UYARI: {name} DURMUŞTU!</b>
🛠️ <b>Akıllı Onarım:</b> Bot otomatik olarak yeniden başlatıldı ve normale döndü (Durum: 🟢 Aktif)."""
                                else:
                                    alert_text = f"""🚨 <b>KRİTİK UYARI: {name} DURDU!</b>
⏰ Zaman: {datetime.datetime.now().strftime('%H:%M:%S')}
Bot şu anda çalışmıyor. Lütfen durumu inceleyin."""

                                kbd = {
                                    "inline_keyboard": [
                                        [{"text": f"🔄 Yeniden Başlat ({key})", "callback_data": f"act:restart:{key}"}],
                                        [{"text": "📊 Sistem Durumu", "callback_data": "act:status"}]
                                    ]
                                }
                                send_message(chat_id, alert_text, reply_markup=kbd, token=token)
                        else:
                            # If active again, reset cooldown after some time
                            if f"crash_{key}" in _cooldowns and (now_ts - _cooldowns[f"crash_{key}"]) > 60:
                                del _cooldowns[f"crash_{key}"]

                # 2. DİSK DOLULUK UYARISI (>%85)
                if alerts_cfg.get("disk_warning", True):
                    du = psutil.disk_usage('/')
                    if du.percent > 85.0:
                        last_disk_alert = _cooldowns.get("disk_alert", 0)
                        if now_ts - last_disk_alert > 21600: # once every 6 hours
                            _cooldowns["disk_alert"] = now_ts
                            send_message(chat_id, f"⚠️ <b>YÜKSEK DİSK DOLULUĞU:</b> Disk kullanımı %{du.percent} seviyesine ulaştı! Boş alan: {round(du.free/1024/1024/1024, 1)} GB", token=token)

                # 3. YENİDEN BAŞLATMA BİLDİRİMİ
                if alerts_cfg.get("reboot_notice", True):
                    boot_time = psutil.boot_time()
                    last_reported_boot = 0
                    if os.path.exists(BOOT_RECORD_FILE):
                        try:
                            with open(BOOT_RECORD_FILE, 'r') as f:
                                last_reported_boot = float(f.read().strip())
                        except Exception:
                            pass
                    if abs(boot_time - last_reported_boot) > 5.0 and (now_ts - boot_time) < 600:
                        with open(BOOT_RECORD_FILE, 'w') as f:
                            f.write(str(boot_time))
                        reboot_msg = f"""🚀 <b>SUNUCU YENİDEN BAŞLATILDI!</b>
Sunucu sistemi başarıyla açıldı. Tüm botlar ve güvenlik servisleri otomatik olarak devrede."""
                        send_message(chat_id, reboot_msg, token=token)

                # 4. GÜNLÜK SABAH ÖZETİ (09:00 TSİ)
                if alerts_cfg.get("daily_briefing", True):
                    brief_time_str = alerts_cfg.get("daily_briefing_time", "09:00")
                    cur_hm = datetime.datetime.now().strftime("%H:%M")
                    if cur_hm == brief_time_str and last_briefing_date != today_str:
                        last_briefing_date = today_str
                        st_msg, kbd = format_status_message()
                        morning_text = f"☀️ <b>GÜNAYDIN! GÜNLÜK VPS ÖZETİ</b>\n{st_msg}"
                        send_message(chat_id, morning_text, reply_markup=kbd, token=token)

        except Exception as e:
            print(f"[Watchdog Error]: {e}")

        time.sleep(30)

def polling_loop():
    global _running
    offset = 0

    while _running:
        try:
            cfg = load_config()
            enabled = cfg.get("enabled", False)
            token = cfg.get("bot_token", "").strip()

            if not enabled or not token:
                time.sleep(10)
                continue

            url = f"https://api.telegram.org/bot{token}/getUpdates?offset={offset}&timeout=15"
            req = urllib.request.Request(url, headers={"User-Agent": "PulseDeck/2.0"})
            ctx = ssl.create_default_context()

            try:
                with urllib.request.urlopen(req, context=ctx, timeout=25) as resp:
                    data = json.loads(resp.read().decode('utf-8'))
                    if data.get("ok"):
                        for upd in data.get("result", []):
                            upd_id = upd.get("update_id", 0)
                            offset = max(offset, upd_id + 1)

                            if "message" in upd:
                                handle_telegram_message(upd["message"])
                            elif "callback_query" in upd:
                                handle_telegram_callback(upd["callback_query"])
            except urllib.error.HTTPError as e:
                # If 401 or conflict, backoff
                time.sleep(15)
            except Exception:
                time.sleep(5)

        except Exception as e:
            time.sleep(5)

def start_threads():
    global _running
    if _running:
        return
    _running = True

    t_watchdog = threading.Thread(target=watchdog_loop, daemon=True, name="TelegramWatchdog")
    t_watchdog.start()

    t_polling = threading.Thread(target=polling_loop, daemon=True, name="TelegramPolling")
    t_polling.start()
    print("[Telegram Assistant] Watchdog ve Polling iş parçacıkları başlatıldı.")

def stop_threads():
    global _running
    _running = False

if __name__ == '__main__':
    start_threads()
    while True:
        try:
            time.sleep(1)
        except KeyboardInterrupt:
            stop_threads()
            break
