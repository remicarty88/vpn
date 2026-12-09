"""Формирование содержимого ссылки-подписки (base64-список конфигов)."""
from __future__ import annotations

import base64
from urllib.parse import quote

import aiosqlite


def _rename(row: aiosqlite.Row) -> str:
    """Подменяет remark ссылки на брендированный 'Lumia · …'.

    Fragment после '#' — только отображаемое имя в клиенте, на подключение не влияет.
    """
    link = row["link"]
    base = link.split("#", 1)[0]
    place = row["country_name"] or row["country"] or "Server"
    latency = int(row["latency"]) if row["latency"] else 0
    remark = f"Lumia · {place}" + (f" · {latency}ms" if latency else "")
    return f"{base}#{quote(remark)}"


def build_subscription(rows: list[aiosqlite.Row]) -> str:
    payload = "\n".join(_rename(row) for row in rows)
    return base64.b64encode(payload.encode("utf-8")).decode("ascii")
