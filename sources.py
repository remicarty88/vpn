"""Загрузка публичных списков конфигов из открытых GitHub-репозиториев."""
from __future__ import annotations

import base64
import logging

import aiohttp

log = logging.getLogger(__name__)

# Источники — публичные авто-обновляемые списки (VLESS / VMess / Trojan / Shadowsocks).
SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/sub/splitted/trojan.txt",
]

TIMEOUT = aiohttp.ClientTimeout(total=45)
MAX_BYTES = 6_000_000


async def _fetch_one(session: aiohttp.ClientSession, url: str) -> str:
    async with session.get(url) as resp:
        resp.raise_for_status()
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.content.iter_chunked(65536):
            chunks.append(chunk)
            total += len(chunk)
            if total >= MAX_BYTES:
                break
    text = b"".join(chunks)[:MAX_BYTES].decode("utf-8", "ignore")
    # Некоторые источники отдают список целиком в base64.
    if "://" not in text:
        try:
            text = base64.b64decode(text.strip() + "=" * (-len(text.strip()) % 4)).decode("utf-8", "ignore")
        except Exception:
            pass
    return text


async def fetch_all(session: aiohttp.ClientSession, sources: list[str] = SOURCES) -> list[str]:
    lines: list[str] = []
    for url in sources:
        name = url.rsplit("/", 1)[-1]
        try:
            text = await _fetch_one(session, url)
        except Exception as exc:
            log.warning("Источник %s недоступен: %s", name, exc)
            continue
        part = text.splitlines()
        lines.extend(part)
        log.info("Источник %s → %d строк", name, len(part))
    return lines
