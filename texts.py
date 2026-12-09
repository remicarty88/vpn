"""Тексты и вспомогательные помощники интерфейса (русский)."""
from __future__ import annotations

import aiosqlite

PROTO_LABELS = {
    "any": "Любой",
    "vless": "VLESS",
    "vmess": "VMess",
    "trojan": "Trojan",
    "ss": "Shadowsocks",
}


def flag(cc: str) -> str:
    if not cc or len(cc) != 2:
        return "🏳️"
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in cc.upper())


WELCOME = (
    "🌐 <b>Lumia Bogdan</b>\n\n"
    "Свободный доступ к Telegram и интернету в один тап.\n\n"
    "• Автоматически подбираю <b>самый быстрый</b> сервер\n"
    "• Обновляю список каждые пару минут\n"
    "• Отдаю только <b>живые</b> узлы\n\n"
    "👇 Выбери действие"
)

HOWTO = (
    "📘 <b>Как подключиться</b>\n\n"
    "<b>iPhone (iOS):</b>\n"
    "1. Установи бесплатный клиент <b>Hiddify</b> (или <b>Streisand</b>) из App Store\n"
    "2. В боте нажми «🚀 Подключить» → «🚀 Подключить в Hiddify»\n"
    "3. Приложение откроется и само добавит все серверы (обновляются автоматически)\n"
    "4. Выбери сервер и включи VPN\n\n"
    "<b>Android:</b>\n"
    "1. Установи <b>Hiddify</b> (или <b>v2rayNG</b>)\n"
    "2. «Подключить» → «🚀 Подключить в Hiddify»\n\n"
    "<b>Windows / macOS:</b>\n"
    "1. Установи <b>Hiddify</b> (или <b>v2rayN</b>)\n"
    "2. «Подключить» → «🚀 Подключить в Hiddify»\n\n"
    "⚠️ Серверы публичные и общие. Если один тормозит — жми «🔄 Другой сервер»."
)


def connect_text(row: aiosqlite.Row, index: int, total: int) -> str:
    name = row["country_name"] or "Без метки"
    latency = int(row["latency"]) if row["latency"] else "—"
    proto = PROTO_LABELS.get(row["proto"], row["proto"]).upper()
    keys = row.keys()
    security = (row["security"] or "").lower() if "security" in keys else ""
    transport = (row["transport"] or "").lower() if "transport" in keys else ""
    robust = security == "reality" or transport == "xhttp"
    badge = "🛡 <b>Устойчив к блокировке</b> (Reality/XHTTP)\n" if robust else ""
    return (
        f"⚡ <b>Готово к подключению</b>  ({index}/{total})\n\n"
        f"🌍 Страна: {flag(row['country'])} {name}\n"
        f"🔒 Протокол: {proto}\n"
        f"📶 Пинг: {latency} мс\n"
        f"{badge}\n"
        f"Нажми «🚀 Подключить в Hiddify» — приложение откроется и само добавит "
        f"все серверы."
    )
