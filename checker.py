"""Проверка живости конфигов: TCP-подключение, а для TLS/Reality — ещё и TLS-рукопожатие."""
from __future__ import annotations

import asyncio
import ssl
import time

from parser import Config

_TLS_SECURITY = {"tls", "reality"}


async def _check_one(cfg: Config, timeout: float, sem: asyncio.Semaphore) -> tuple[Config, bool, float | None]:
    async with sem:
        start = time.perf_counter()
        try:
            if cfg.security in _TLS_SECURITY:
                # Сервер должен не просто принимать TCP, а завершить TLS-рукопожатие.
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        cfg.host, cfg.port, ssl=ctx,
                        server_hostname=cfg.sni or cfg.host,
                        ssl_handshake_timeout=timeout,
                    ),
                    timeout + 1,
                )
            else:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(cfg.host, cfg.port), timeout
                )
        except Exception:
            return cfg, False, None
        latency = round((time.perf_counter() - start) * 1000, 1)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return cfg, True, latency


async def check_many(configs: list[Config], *, timeout: float,
                     concurrency: int) -> list[tuple[Config, bool, float | None]]:
    sem = asyncio.Semaphore(concurrency)
    return await asyncio.gather(*(_check_one(c, timeout, sem) for c in configs))
