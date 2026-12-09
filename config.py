"""Конфигурация бота. Все значения читаются из переменных окружения."""
from __future__ import annotations

import os
from pathlib import Path

try:  # .env нужен только для локального запуска; на Railway переменные задаются в панели
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


def _get_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _get_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _get_ids(name: str) -> list[int]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return []
    return [int(p) for p in raw.replace(" ", "").split(",") if p.lstrip("-").isdigit()]


# --- Telegram ---
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
ADMIN_IDS: list[int] = _get_ids("ADMIN_IDS")

# --- Хранилище ---
DB_PATH = os.getenv("DB_PATH", "data/vpn.db").strip()
Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)

# --- Веб-сервер (выдаёт ссылки-подписки) ---
PORT = _get_int("PORT", 8080)
# Публичный адрес сервиса. На Railway подставляется автоматически.
SUB_BASE_URL = (
    os.getenv("SUB_BASE_URL", "").strip()
    or (f"https://{os.getenv('RAILWAY_PUBLIC_DOMAIN')}" if os.getenv("RAILWAY_PUBLIC_DOMAIN") else "")
).rstrip("/")

# --- Обновление и проверка конфигов ---
REFRESH_MINUTES = _get_int("REFRESH_MINUTES", 30)
CHECK_CONCURRENCY = _get_int("CHECK_CONCURRENCY", 150)
CHECK_TIMEOUT = _get_float("CHECK_TIMEOUT", 3.0)
MAX_CHECK_PER_CYCLE = _get_int("MAX_CHECK_PER_CYCLE", 1500)
SUB_SIZE = _get_int("SUB_SIZE", 40)
# Сколько секунд результат проверки считается свежим.
CONFIG_FRESH_SECONDS = _get_int("CONFIG_FRESH_SECONDS", 3 * 3600)

# --- Реальная проверка через xray-core ---
# Сколько лучших по TCP-пингу конфигов прогонять через xray за цикл.
REAL_CHECK_TOP = _get_int("REAL_CHECK_TOP", 300)
REAL_CHECK_TIMEOUT = _get_float("REAL_CHECK_TIMEOUT", 8.0)
REAL_CHECK_CONCURRENCY = _get_int("REAL_CHECK_CONCURRENCY", 120)
# Путь к бинарнику xray (если не задан — скачается автоматически в data/)
XRAY_PATH = os.getenv("XRAY_PATH", "").strip()
