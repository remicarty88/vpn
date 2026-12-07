import asyncio
import base64
import json
import os
import re
import ssl
import time
from typing import List, Optional
from urllib.parse import urlparse, parse_qs

import aiohttp

from sources import SOURCES
import verifier

PROBE_TIMEOUT = 1.2
# Параллелизм настраивается через переменные окружения, чтобы подобрать
# потребление CPU/RAM под тариф хостинга. Дефолты — Railway-friendly:
# много одновременных sing-box-процессов сильно кушают CPU.
PROBE_CONCURRENCY = int(os.getenv("PROBE_CONCURRENCY") or "300")
VERIFY_CONCURRENCY = int(os.getenv("VERIFY_CONCURRENCY") or "8")

# Гео-определение страны узла, чтобы отсеивать сервера, расположенные в России:
# для обхода российских блокировок нужен зарубежный выход.
GEO_API = "http://ip-api.com/batch?fields=status,countryCode,query"
GEO_CHECK_N = 150  # сколько узлов проверять за один скан

# Явно «российские» имена хостов отсеиваем без геолокации.
_RU_HOST = re.compile(r"(?:^|\.)ru$|russia", re.I)

# Один общий SSL-контекст: нам важна только живость TLS, не валидность сертификата.
_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

_PRIVATE_HOST = re.compile(
    r"^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)"
)


def _b64d(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def _bad_host(host: str) -> bool:
    if not host:
        return True
    if host.lower() in ("localhost", "::1"):
        return True
    return bool(_PRIVATE_HOST.match(host))


class Node:
    __slots__ = ("uri", "scheme", "host", "port", "tls", "sni", "latency", "ip", "cc")

    def __init__(self, uri: str, scheme: str, host: str, port: int, tls: bool, sni: str):
        self.uri = uri
        self.scheme = scheme
        self.host = host
        self.port = port
        self.tls = tls
        self.sni = sni
        self.latency: Optional[int] = None
        self.ip: Optional[str] = None
        self.cc: Optional[str] = None  # код страны (ISO-2) по геолокации IP


def _parse_std(uri: str) -> Optional[Node]:
    scheme = uri.split("://", 1)[0]
    p = urlparse(uri)
    host, port = p.hostname, p.port
    if _bad_host(host) or not port or not (0 < port < 65536):
        return None
    q = parse_qs(p.query)
    sec = (q.get("security", [""])[0] or "").lower()
    tls_flag = (q.get("tls", [""])[0] or "").lower()
    tls = scheme == "trojan" or sec in ("tls", "reality", "xtls") or tls_flag == "tls"
    sni = (q.get("sni", [""])[0] or q.get("host", [""])[0] or "").strip()
    return Node(uri, scheme, host, port, tls, sni)


def _parse_vmess(uri: str) -> Optional[Node]:
    data = json.loads(_b64d(uri[len("vmess://"):]).decode("utf-8", "ignore"))
    host = str(data.get("add", "")).strip().strip("[]")
    port = int(str(data.get("port", "0")).strip() or "0")
    if _bad_host(host) or not (0 < port < 65536):
        return None
    tls = str(data.get("tls", "")).lower() == "tls"
    sni = str(data.get("sni", "") or data.get("host", "")).strip()
    return Node(uri, "vmess", host, port, tls, sni)


def _parse_ss(uri: str) -> Optional[Node]:
    rest = uri[len("ss://"):].split("#", 1)[0]
    if "@" in rest:
        hostpart = rest.rsplit("@", 1)[1]
    else:
        decoded = _b64d(rest).decode("utf-8", "ignore")
        if "@" not in decoded:
            return None
        hostpart = decoded.rsplit("@", 1)[1]
    hostpart = hostpart.split("/", 1)[0].split("?", 1)[0]
    host, sep, port_s = hostpart.rpartition(":")
    if not sep:
        return None
    host = host.strip().strip("[]")
    port = int(port_s.strip() or "0")
    if _bad_host(host) or not (0 < port < 65536):
        return None
    return Node(uri, "ss", host, port, False, "")


def parse_uri(uri: str) -> Optional[Node]:
    uri = uri.strip()
    try:
        if uri.startswith("vmess://"):
            return _parse_vmess(uri)
        if uri.startswith(("vless://", "trojan://")):
            return _parse_std(uri)
        if uri.startswith("ss://"):
            return _parse_ss(uri)
    except Exception:
        return None
    return None


def _stealth_rank(node: Node) -> int:
    """Чем меньше — тем устойчивее узел к блокировкам DPI.

    TLS-протоколы (VLESS/VMess/Trojan/Reality) маскируются под обычный HTTPS и
    проходят цензуру, а «голый» Shadowsocks на нестандартном порту (19999/8080)
    режется первым. Поэтому в первую очередь проверяем и показываем stealth-узлы.
    """
    if node.scheme == "ss":
        return 2
    return 0 if node.tls else 1


def _looks_russian(host: str) -> bool:
    """Дешёвая эвристика по имени хоста (без геолокации)."""
    return bool(_RU_HOST.search(host or ""))


async def geo_lookup(ips: List[str]) -> dict:
    """IP -> код страны (ISO-2) через ip-api.com, пакетно (до 100 IP за запрос).

    Возвращает только успешно определённые. При любой ошибке сети — пустой словарь:
    в этом случае узлы НЕ отсеиваются (fail-open), чтобы не остаться без серверов.
    """
    uniq = [ip for ip in dict.fromkeys(ips) if ip]
    out: dict = {}
    if not uniq:
        return out
    try:
        async with aiohttp.ClientSession() as session:
            for i in range(0, len(uniq), 100):
                chunk = uniq[i : i + 100]
                async with session.post(
                    GEO_API, json=chunk, timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    if resp.status != 200:
                        continue
                    data = await resp.json()
                for item in data or []:
                    if item.get("status") == "success" and item.get("query"):
                        out[item["query"]] = (item.get("countryCode") or "").upper()
    except Exception:
        return out
    return out


async def _probe(node: Node, sem: asyncio.Semaphore) -> Optional[Node]:
    async with sem:
        start = time.perf_counter()
        try:
            if node.tls:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        node.host, node.port, ssl=_SSL_CTX, server_hostname=node.sni or node.host
                    ),
                    timeout=PROBE_TIMEOUT,
                )
            else:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(node.host, node.port), timeout=PROBE_TIMEOUT
                )
        except Exception:
            return None
        try:
            peer = writer.get_extra_info("peername")
            if peer:
                node.ip = peer[0]
        except Exception:
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        node.latency = int((time.perf_counter() - start) * 1000)
        return node


class Collector:
    def __init__(
        self,
        ttl: int,
        max_latency: int = 0,
        max_servers: int = 0,
        verify_n: int = 0,
        verify_core: Optional[str] = None,
        geo_filter: bool = True,
    ):
        self.ttl = ttl
        self.max_latency = max_latency
        self.max_servers = max_servers
        self.verify_n = verify_n
        self.verify_core = verify_core
        self.geo_filter = geo_filter
        self._nodes: List[Node] = []
        self._updated = 0.0
        self._lock = asyncio.Lock()
        self._task: Optional[asyncio.Task] = None

    async def _fetch_uris(self) -> List[str]:
        """Тянем все источники параллельно — это на порядок быстрее, чем по очереди."""
        headers = {"User-Agent": "Mozilla/5.0"}

        async def _one(session: aiohttp.ClientSession, url: str) -> List[str]:
            try:
                async with session.get(
                    url, timeout=aiohttp.ClientTimeout(total=20)
                ) as resp:
                    if resp.status != 200:
                        return []
                    text = await resp.text()
            except Exception:
                return []
            return [
                ln
                for ln in (s.strip() for s in text.splitlines())
                if ln and not ln.startswith("#")
            ]

        async with aiohttp.ClientSession(headers=headers) as session:
            parts = await asyncio.gather(*(_one(session, u) for u in SOURCES))
        uris: List[str] = []
        for part in parts:
            uris.extend(part)
        return uris

    async def _run_refresh(self) -> int:
        async with self._lock:
            uris = await self._fetch_uris()
            seen = set()
            unique: List[Node] = []
            for uri in uris:
                node = parse_uri(uri)
                if not node:
                    continue
                key = (node.scheme, node.host, node.port)
                if key in seen:
                    continue
                seen.add(key)
                unique.append(node)

            if not unique:
                return len(self._nodes)

            # 1) Быстрый предфильтр: TCP/TLS-хендшейк, дешёвый.
            #    Сортируем по «незаметности» протокола, а не только по задержке:
            #    иначе быстрые, но легко блокируемые SS-узлы вытеснят TLS-узлы.
            sem = asyncio.Semaphore(PROBE_CONCURRENCY)
            results = await asyncio.gather(*[_probe(n, sem) for n in unique])
            alive = sorted(
                (n for n in results if n is not None),
                key=lambda n: (_stealth_rank(n), n.latency),
            )

            # 2) Реальная проверка через прокси: убирает ложноположительные
            #    (edge Cloudflare и т.п.), которые отвечают на TCP, но не проксируют.
            #    Нам нужно всего `max_servers` быстрых узлов, поэтому проверяем
            #    «потоком» и останавливаемся, как только набрали запас — это в разы
            #    короче, чем прогонять через ядро весь список кандидатов.
            if self.verify_core and alive:
                want = self.max_servers or 10
                need = max(want * 2, 20)  # запас на гео-фильтр и порог задержки
                cands = alive[: self.verify_n] if self.verify_n > 0 else alive
                vsem = asyncio.Semaphore(VERIFY_CONCURRENCY)

                async def _v(n: Node) -> Optional[Node]:
                    async with vsem:
                        lat = await verifier.verify(n.uri, self.verify_core)
                    if lat is None:
                        return None
                    n.latency = lat  # теперь это реальный пинг через прокси
                    return n

                tasks = [asyncio.create_task(_v(n)) for n in cands]
                good = []
                try:
                    for fut in asyncio.as_completed(tasks):
                        node = await fut
                        if node is not None:
                            good.append(node)
                            if len(good) >= need:
                                break
                finally:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    for t in tasks:
                        try:
                            await t
                        except BaseException:
                            pass
                good.sort(key=lambda n: (_stealth_rank(n), n.latency))
            else:
                good = alive

            if self.max_latency > 0:
                good = [n for n in good if n.latency <= self.max_latency]

            # 3) Гео-фильтр: оставляем только ЗАРУБЕЖНЫЕ узлы. Сервер в России для
            #    обхода российских блокировок бесполезен, поэтому такие выкидываем.
            #    Проверяем окно топ-узлов (они и так отсортированы по скорости) и,
            #    если гео-сервис недоступен, ничего не отсеиваем (fail-open).
            if self.geo_filter and good:
                window = good[:GEO_CHECK_N]
                geo = await geo_lookup([n.ip for n in window if n.ip])
                for n in window:
                    n.cc = geo.get(n.ip) if n.ip else None
                good = [
                    n for n in good
                    if not _looks_russian(n.host) and n.cc != "RU"
                ]

            if self.max_servers > 0:
                good = good[: self.max_servers]
            self._nodes = good
            self._updated = time.time()
            return len(good)

    async def refresh(self) -> int:
        """Единый скан: параллельные вызовы присоединяются к уже идущему."""
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run_refresh())
        return await self._task

    def uris(self, limit: Optional[int] = None) -> List[str]:
        nodes = self._nodes if limit is None else self._nodes[:limit]
        return [n.uri for n in nodes]

    def nodes(self, limit: Optional[int] = None) -> List[dict]:
        ns = self._nodes if limit is None else self._nodes[:limit]
        return [
            {
                "uri": n.uri,
                "host": n.host,
                "proto": n.scheme.upper(),
                "latency": n.latency,
                "cc": n.cc or "",
            }
            for n in ns
        ]

    @property
    def count(self) -> int:
        return len(self._nodes)

    @property
    def age(self) -> float:
        return time.time() - self._updated if self._updated else float("inf")

    async def run_forever(self) -> None:
        while True:
            try:
                await self.refresh()
            except Exception:
                pass
            await asyncio.sleep(self.ttl)
