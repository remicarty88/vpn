"""Реальная проверка конфигов через xray-core.

TCP-check (checker.py) отвечает только «порт открыт». Здесь каждый конфиг
прогоняется через локальный xray: socks5-inbound → vless/vmess/trojan/ss
outbound → реальный HTTP-запрос. alive=1 получают только серверы,
которые действительно пропускают трафик.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from parser import Config

log = logging.getLogger(__name__)

_RELEASE = "https://github.com/XTLS/Xray-core/releases/latest/download"
_DATA_DIR = Path(__file__).parent / "data"
_SOCKS_BASE_PORT = 23000
_TEST_HOST = "cp.cloudflare.com"
_TEST_PORT = 80


# ---------- xray binary ----------

def _asset_name() -> str | None:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if system == "darwin":
        return "Xray-macos-arm64-v8a.zip" if machine in ("arm64", "aarch64") else "Xray-macos-64.zip"
    if system == "linux":
        if machine in ("x86_64", "amd64"):
            return "Xray-linux-64.zip"
        if machine in ("aarch64", "arm64"):
            return "Xray-linux-arm64-v8a.zip"
        if machine.startswith("arm"):
            return "Xray-linux-armv7.zip"
        return "Xray-linux-32.zip"
    if system == "windows":
        return "Xray-windows-64.zip"
    return None


def ensure_xray() -> str | None:
    """Возвращает путь к бинарнику xray, при необходимости скачивая его."""
    env_path = os.getenv("XRAY_PATH", "").strip()
    if env_path and Path(env_path).exists():
        return env_path

    exe = "xray.exe" if platform.system().lower() == "windows" else "xray"
    local = _DATA_DIR / exe
    if local.exists():
        return str(local)

    asset = _asset_name()
    if not asset:
        log.error("Неизвестная платформа для xray: %s/%s", platform.system(), platform.machine())
        return None

    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="xray-dl-"))
    zip_path = tmp / asset
    try:
        log.info("Скачиваю xray: %s", asset)
        urllib.request.urlretrieve(f"{_RELEASE}/{asset}", zip_path)
        with zipfile.ZipFile(zip_path) as zf:
            names = [n for n in zf.namelist() if n.endswith(exe) or n == exe]
            if not names:
                names = [n for n in zf.namelist() if Path(n).name == exe]
            if not names:
                raise RuntimeError("в архиве нет бинарника xray")
            zf.extract(names[0], tmp)
        src = tmp / names[0]
        shutil.move(str(src), local)
        local.chmod(local.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        log.info("xray установлен: %s", local)
        return str(local)
    except Exception as exc:
        log.error("Не удалось установить xray: %s", exc)
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------- link → xray outbound ----------

def _b64d(value: str) -> str:
    value = value.strip().replace("\n", "").replace(" ", "")
    pad = "=" * (-len(value) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(value + pad).decode("utf-8", "ignore")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
    return ""


def _qdict(query: str) -> dict[str, str]:
    return {k.lower(): v for k, v in parse_qsl(query, keep_blank_values=True)}


def _stream_settings(q: dict[str, str], fallback_host: str) -> dict:
    network = (q.get("type") or q.get("net") or "tcp").lower()
    security = (q.get("security") or "").lower()
    sni = q.get("sni") or q.get("host") or fallback_host
    out: dict = {"network": "tcp"}

    if network in ("xhttp", "splithttp"):
        out["network"] = "xhttp"
        out["xhttpSettings"] = {
            "path": q.get("path") or "/",
            "host": q.get("host") or sni,
            "mode": q.get("mode") or "auto",
        }
    elif network == "ws":
        out["network"] = "ws"
        out["wsSettings"] = {
            "path": q.get("path") or "/",
            "headers": {"Host": q.get("host") or sni},
        }
    elif network == "grpc":
        out["network"] = "grpc"
        out["grpcSettings"] = {
            "serviceName": q.get("servicename") or q.get("serviceName") or "",
            "multiMode": (q.get("mode") or "") == "multi",
        }
    elif network == "httpupgrade":
        out["network"] = "httpupgrade"
        out["httpupgradeSettings"] = {
            "path": q.get("path") or "/",
            "host": q.get("host") or sni,
        }
    elif network == "h2":
        out["network"] = "h2"
        out["httpSettings"] = {
            "path": q.get("path") or "/",
            "host": [q.get("host") or sni],
        }
    # tcp и всё неизвестное — без доп. настроек

    if security == "reality":
        pbk = q.get("pbk") or q.get("publickey") or ""
        out["security"] = "reality"
        out["realitySettings"] = {
            "serverName": sni,
            "publicKey": pbk,
            "shortId": q.get("sid") or "",
            "fingerprint": q.get("fp") or "chrome",
            "spiderX": q.get("spx") or q.get("spiderx") or "",
        }
    elif security == "tls":
        out["security"] = "tls"
        out["tlsSettings"] = {"serverName": sni}
    else:
        out["security"] = "none"
    return out


def _outbound(cfg: Config) -> dict | None:
    link = cfg.link
    proto = cfg.proto
    try:
        if proto == "vless":
            base, _, frag = link.partition("#")
            parts = urlsplit(base)
            uuid = unquote(parts.username or "")
            if not uuid or not parts.hostname:
                return None
            q = _qdict(parts.query)
            user: dict = {"id": uuid, "encryption": "none"}
            flow = q.get("flow")
            if flow:
                user["flow"] = flow
            return {
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": parts.hostname,
                    "port": parts.port or 443,
                    "users": [user],
                }]},
                "streamSettings": _stream_settings(q, parts.hostname),
            }

        if proto == "trojan":
            base, _, frag = link.partition("#")
            parts = urlsplit(base)
            password = unquote(parts.username or "")
            if not password or not parts.hostname:
                return None
            q = _qdict(parts.query)
            return {
                "protocol": "trojan",
                "settings": {"servers": [{
                    "address": parts.hostname,
                    "port": parts.port or 443,
                    "password": password,
                }]},
                "streamSettings": _stream_settings(q, parts.hostname),
            }

        if proto == "vmess":
            body = link[len("vmess://"):].split("#", 1)[0].strip()
            data = json.loads(_b64d(body) or "{}")
            if not data.get("add") or not data.get("port"):
                return None
            aid = int(data.get("aid") or 0)
            user = {"id": str(data.get("id", "")), "alterId": aid, "security": "auto"}
            q: dict[str, str] = {}
            for src, dst in (("net", "type"), ("type", "type"), ("host", "host"),
                             ("path", "path"), ("tls", "security"), ("sni", "sni"),
                             ("servicename", "serviceName")):
                if data.get(src):
                    q[dst] = str(data[src])
            # vmess tls="tls"/"reality" → security; reality-ключи в json редки
            stream = _stream_settings(q, str(data["add"]))
            if str(data.get("tls", "")).lower() == "tls":
                stream["security"] = "tls"
                stream["tlsSettings"] = {"serverName": str(data.get("sni") or data.get("host") or data["add"])}
            return {
                "protocol": "vmess",
                "settings": {"vnext": [{
                    "address": str(data["add"]),
                    "port": int(data["port"]),
                    "users": [user],
                }]},
                "streamSettings": stream,
            }

        if proto == "ss":
            base, _, frag = link.partition("#")
            body = base[len("ss://"):].split("?", 1)[0]
            userinfo, _, hostpart = body.rpartition("@")
            if not hostpart:
                decoded = _b64d(body)
                userinfo, _, hostpart = decoded.rpartition("@")
            if not userinfo or not hostpart:
                return None
            cred = _b64d(userinfo) if "%3A" in userinfo or ":" not in userinfo else unquote(userinfo)
            method, _, password = cred.partition(":")
            if not method or not password:
                return None
            host, _, port = hostpart.rpartition(":")
            return {
                "protocol": "shadowsocks",
                "settings": {"servers": [{
                    "address": host.strip("[]"),
                    "port": int(port),
                    "password": password,
                    "method": method,
                }]},
            }
    except Exception as exc:
        log.debug("Не удалось собрать outbound для %s: %s", link[:60], exc)
    return None


# ---------- socks5-тест ----------

async def _socks5_http(port: int, timeout: float) -> tuple[bool, float | None]:
    """HTTP-запрос через локальный socks5-порт xray. Проверяет весь путь до интернета."""
    start = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port), timeout
        )
        # greeting: version 5, 1 метод — no-auth
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout)
        if resp != b"\x05\x00":
            writer.close()
            return False, None
        # CONNECT к тестовому хосту по домену (atyp=3) — резолвится на сервере
        hb = _TEST_HOST.encode()
        writer.write(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + _TEST_PORT.to_bytes(2, "big"))
        await writer.drain()
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        if len(head) < 4 or head[1] != 0x00:
            writer.close()
            return False, None
        atyp = head[3]
        if atyp == 0x01:
            await reader.readexactly(4 + 2)
        elif atyp == 0x03:
            ln = (await reader.readexactly(1))[0]
            await reader.readexactly(ln + 2)
        elif atyp == 0x04:
            await reader.readexactly(16 + 2)
        # HTTP GET
        writer.write(
            f"GET / HTTP/1.1\r\nHost: {_TEST_HOST}\r\n"
            "User-Agent: LumiaCheck/1.0\r\nConnection: close\r\n\r\n".encode()
        )
        await writer.drain()
        data = await asyncio.wait_for(reader.read(256), timeout)
        writer.close()
        ok = data.startswith(b"HTTP/")
        latency = round((time.perf_counter() - start) * 1000, 1)
        return ok, latency if ok else None
    except Exception:
        return False, None


# ---------- оркестрация ----------

async def real_check(configs: list[Config], *, timeout: float,
                     concurrency: int) -> list[tuple[Config, bool, float | None]]:
    """Прогоняет конфиги через xray. Возвращает [(cfg, alive, latency_ms)]."""
    if not configs:
        return []

    xray_path = ensure_xray()
    if not xray_path:
        log.error("xray недоступен — real-check пропущен")
        return [(c, False, None) for c in configs]

    # Собираем outbound на каждый конфиг; неподдерживаемые пропускаем.
    jobs: list[tuple[Config, int, dict]] = []
    for i, cfg in enumerate(configs):
        ob = _outbound(cfg)
        if ob is not None:
            jobs.append((cfg, _SOCKS_BASE_PORT + i, ob))
    if not jobs:
        return [(c, False, None) for c in configs]

    xray_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
                "tag": f"in-{i}",
                "sniffing": {"enabled": False},
            }
            for i, (_, port, _) in enumerate(jobs)
        ],
        "outbounds": [
            {**ob, "tag": f"out-{i}"}
            for i, (_, _, ob) in enumerate(jobs)
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": [f"in-{i}"], "outboundTag": f"out-{i}"}
                for i in range(len(jobs))
            ],
        },
    }

    cfg_file = Path(tempfile.mkstemp(prefix="xray-cfg-", suffix=".json")[1])
    cfg_file.write_text(json.dumps(xray_cfg))
    proc = subprocess.Popen(
        [xray_path, "run", "-c", str(cfg_file)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )

    results: dict[int, tuple[bool, float | None]] = {}
    try:
        # Ждём, пока xray поднимет socks-порты (до ~10 сек).
        first_port = jobs[0][1]
        deadline = time.monotonic() + 10
        ready = False
        while time.monotonic() < deadline:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", first_port), 1)
                w.close()
                ready = True
                break
            except Exception:
                await asyncio.sleep(0.3)
        if not ready:
            log.error("xray не поднялся за 10 сек — real-check пропущен")
            return [(c, False, None) for c in configs]

        sem = asyncio.Semaphore(concurrency)
        job_ports = {id(cfg): port for cfg, port, _ in jobs}
        by_cfg = {id(cfg): cfg for cfg, _, _ in jobs}

        async def one(cfg: Config) -> None:
            port = job_ports[id(cfg)]
            async with sem:
                ok, lat = await _socks5_http(port, timeout)
                results[id(cfg)] = (ok, lat)

        await asyncio.gather(*(one(c) for c, _, _ in jobs))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        cfg_file.unlink(missing_ok=True)

    out = []
    for cfg, _, _ in jobs:
        ok, lat = results.get(id(cfg), (False, None))
        out.append((cfg, ok, lat))
    # Конфиги без outbound — сразу мёртвые для нашей проверки.
    checked_ids = {id(c) for c, _, _ in jobs}
    for cfg in configs:
        if id(cfg) not in checked_ids:
            out.append((cfg, False, None))
    return out
