"""Инлайн-клавиатуры бота."""
from __future__ import annotations

import aiosqlite
from telegram import CopyTextButton, InlineKeyboardButton, InlineKeyboardMarkup

from config import SUB_BASE_URL
from texts import PROTO_LABELS, flag


def _copy_button(label: str, text: str) -> InlineKeyboardButton | None:
    """Кнопка «скопировать в буфер». У Telegram лимит 256 символов."""
    if 1 <= len(text) <= 256:
        return InlineKeyboardButton(label, copy_text=CopyTextButton(text))
    return None


def main_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🚀 Подключить", callback_data="connect")],
        [
            InlineKeyboardButton("🌍 Страны", callback_data="countries"),
            InlineKeyboardButton("🔒 Протокол", callback_data="protocols"),
        ],
        [InlineKeyboardButton("🔗 Моя подписка", callback_data="mysub")],
        [InlineKeyboardButton("❓ Как подключить", callback_data="howto")],
    ])


def back_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([[InlineKeyboardButton("⬅️ Меню", callback_data="menu")]])


def sub_url(token: str) -> str | None:
    return f"{SUB_BASE_URL}/sub/{token}" if SUB_BASE_URL else None


def open_url(token: str) -> str | None:
    """HTTPS-страница, которая открывает Hiddify (Telegram не пускает hiddify:// в кнопки)."""
    return f"{SUB_BASE_URL}/open/{token}" if SUB_BASE_URL else None


def connect_kb(user: aiosqlite.Row, link: str | None = None) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    url = sub_url(user["sub_token"])
    open_ = open_url(user["sub_token"])
    if url and open_:
        # Кнопка открывает страницу → Hiddify сам подтянет подписку.
        rows.append([InlineKeyboardButton("🚀 Подключить в Hiddify", url=open_)])
        rows.append([InlineKeyboardButton("📋 Скопировать подписку", copy_text=CopyTextButton(url))])
    elif link:
        # Нет публичного адреса — отдаём один живой конфиг в буфер.
        copy_btn = _copy_button("📋 Скопировать конфиг", link)
        if copy_btn is not None:
            rows.append([copy_btn])
    rows.append([InlineKeyboardButton("🔄 Другой сервер", callback_data="connect:next")])
    rows.append([InlineKeyboardButton("⬅️ Меню", callback_data="menu")])
    return InlineKeyboardMarkup(rows)


def sub_kb(token: str) -> InlineKeyboardMarkup:
    url = sub_url(token)
    rows: list[list[InlineKeyboardButton]] = []
    open_ = open_url(token)
    if open_:
        rows.append([InlineKeyboardButton("🚀 Подключить в Hiddify", url=open_)])
    if url:
        rows.append([InlineKeyboardButton("📋 Скопировать подписку", copy_text=CopyTextButton(url))])
    rows.append([InlineKeyboardButton("⬅️ Меню", callback_data="menu")])
    return InlineKeyboardMarkup(rows)


def countries_kb(countries: list[aiosqlite.Row]) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    line: list[InlineKeyboardButton] = []
    for row in countries[:40]:
        line.append(InlineKeyboardButton(
            f"{flag(row['country'])} {row['country']} · {row['cnt']}",
            callback_data=f"country:{row['country']}",
        ))
        if len(line) == 2:
            rows.append(line)
            line = []
    if line:
        rows.append(line)
    rows.append([InlineKeyboardButton("🌐 Все страны", callback_data="country:any")])
    rows.append([InlineKeyboardButton("⬅️ Меню", callback_data="menu")])
    return InlineKeyboardMarkup(rows)


def protocols_kb(protos: list[aiosqlite.Row]) -> InlineKeyboardMarkup:
    """Протоколы с живыми устойчивыми серверами (Reality/XHTTP)."""
    rows = [[InlineKeyboardButton("🔓 Любой", callback_data="proto:any")]]
    for r in protos:
        label = PROTO_LABELS.get(r["proto"], r["proto"].upper())
        rows.append([InlineKeyboardButton(f"{label} · {r['cnt']}", callback_data=f"proto:{r['proto']}")])
    rows.append([InlineKeyboardButton("⬅️ Меню", callback_data="menu")])
    return InlineKeyboardMarkup(rows)
