"""Формирование содержимого ссылки-подписки (base64-список конфигов)."""
from __future__ import annotations

import base64

import aiosqlite


def build_subscription(rows: list[aiosqlite.Row]) -> str:
    payload = "\n".join(row["link"] for row in rows)
    return base64.b64encode(payload.encode("utf-8")).decode("ascii")
