"""Реальная проверка узлов: поднимаем локальный sing-box с outbound из конфига
и делаем настоящий HTTP-запрос через прокси. Ловит ложноположительные узлы,
которые отвечают на TCP/TLS-хендшейк (напр. edge Cloudflare), но не проксируют.
"""

import asyncio
import base64
import json
import os
import shutil
import socket
import tempfile
import time
from typing import Optional
from urllib.parse import parse_qs, unquote, urlsplit

import aiohttp

# URL для проверки: 204 без тела, быстрый.
TEST_URL = "http://cp.cloudflare.com/generate_204"


def find_core() -> Optional[str]:
    p = (os.getenv("SINGBOX_PATH") or "").strip()
    if p and os.path.exists(p):
        return p
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (
        os.path.join(here, "tools", "sing-box"),
        os.path.join(here, "bin", "sing-box"),
    ):
        if os.path.exists(cand):
            return cand
    return shutil.which("sing-box")


def _b64d(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def _first(q: dict, *keys: str) -> str:
    for k in keys:
        v = q.get(k)
        if v and v[0]:
            return v[0]
    return ""


def _transport(net: str, path: str, host: str, service: str) -> Optional[dict]:
    net = (net or "").lower()
    if net in ("ws", "websocket"):
        t = {"type": "ws", "path": path or "/"}
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": service or ""}
    if net in ("httpupgrade", "http-upgrade"):
        t = {"type": "httpupgrade", "path": path or "/"}
        if host:
            t["host"] = host
        return t
    return None  # tcp/raw — без транспорта


def _tls(sec: str, sni: str, host: str, fp: str, pbk: str, sid: str, alpn: str) -> Optional[dict]:
    sec = (sec or "").lower()
    if sec not in ("tls", "reality", "xtls"):
        return None
    t: dict = {"enabled": True, "server_name": sni or host or ""}
    if alpn:
        t["alpn"] = [a for a in alpn.split(",") if a]
    if fp:
        t["utls"] = {"enabled": True, "fingerprint": fp}
    if sec == "reality":
        t["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid or ""}
    return t


def uri_to_outbound(uri: str) -> Optional[dict]:
    """Преобразует share-ссылку в outbound для sing-box (без tag)."""
    try:
        scheme = uri.split("://", 1)[0].lower()
        if scheme == "vmess":
            return _vmess(uri)
        if scheme == "vless":
            return _vless(uri)
        if scheme == "trojan":
            return _trojan(uri)
        if scheme == "ss":
            return _ss(uri)
    except Exception:
        return None
    return None


def _vless(uri: str) -> Optional[dict]:
    sp = urlsplit(uri)
    host, port = sp.hostname, sp.port
    uid = unquote(sp.username or "")
    q = parse_qs(sp.query)
    if not host or not port or not uid:
        return None
    ob: dict = {"type": "vless", "server": host, "server_port": port, "uuid": uid}
    flow = _first(q, "flow")
    if flow:
        ob["flow"] = flow
    tr = _transport(_first(q, "type", "headerType"), _first(q, "path"), _first(q, "host"), _first(q, "serviceName"))
    if tr:
        ob["transport"] = tr
    tls = _tls(_first(q, "security"), _first(q, "sni"), _first(q, "host"), _first(q, "fp"), _first(q, "pbk"), _first(q, "sid"), _first(q, "alpn"))
    if tls:
        ob["tls"] = tls
    return ob


def _trojan(uri: str) -> Optional[dict]:
    sp = urlsplit(uri)
    host, port = sp.hostname, sp.port
    pw = unquote(sp.username or "")
    q = parse_qs(sp.query)
    if not host or not port or not pw:
        return None
    ob: dict = {"type": "trojan", "server": host, "server_port": port, "password": pw}
    tr = _transport(_first(q, "type"), _first(q, "path"), _first(q, "host"), _first(q, "serviceName"))
    if tr:
        ob["transport"] = tr
    ob["tls"] = _tls(_first(q, "security") or "tls", _first(q, "sni"), _first(q, "host"), _first(q, "fp"), "", "", _first(q, "alpn")) or {"enabled": True, "server_name": host}
    return ob


def _vmess(uri: str) -> Optional[dict]:
    data = json.loads(_b64d(uri[len("vmess://"):]).decode("utf-8", "ignore"))
    host = str(data.get("add", "")).strip().strip("[]")
    port = int(str(data.get("port", "0")) or "0")
    uid = str(data.get("id", "")).strip()
    if not host or not (0 < port < 65536) or not uid:
        return None
    ob: dict = {
        "type": "vmess",
        "server": host,
        "server_port": port,
        "uuid": uid,
        "security": str(data.get("scy", "") or "auto"),
        "alter_id": int(str(data.get("aid", "0") or "0")),
    }
    tr = _transport(str(data.get("net", "")), str(data.get("path", "")), str(data.get("host", "")), str(data.get("path", "")))
    if tr:
        ob["transport"] = tr
    if str(data.get("tls", "")).lower() == "tls":
        ob["tls"] = _tls("tls", str(data.get("sni", "") or data.get("host", "")), "", str(data.get("fp", "")), "", "", str(data.get("alpn", "")))
    return ob


def _ss(uri: str) -> Optional[dict]:
    rest = uri[len("ss://"):].split("#", 1)[0]
    name = ""
    if "@" in rest:
        userpart, hostpart = rest.rsplit("@", 1)
        try:
            userpart = base64.b64decode(userpart + "=" * (-len(userpart) % 4)).decode("utf-8", "ignore")
        except Exception:
            pass
    else:
        decoded = _b64d(rest).decode("utf-8", "ignore")
        if "@" not in decoded:
            return None
        userpart, hostpart = decoded.rsplit("@", 1)
    hostpart = hostpart.split("/", 1)[0].split("?", 1)[0]
    host, _, port_s = hostpart.rpartition(":")
    method, _, pw = userpart.partition(":")
    port = int(port_s or "0")
    if not host or not (0 < port < 65536) or not method:
        return None
    return {"type": "shadowsocks", "server": host.strip("[]"), "server_port": port, "method": method, "password": pw}


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


async def verify(uri: str, core: str, timeout: float = 6.0) -> Optional[int]:
    """Возвращает реальную задержку (мс), если узел реально проксирует, иначе None."""
    ob = uri_to_outbound(uri)
    if not ob:
        return None
    port = _free_port()
    ob["tag"] = "proxy"
    cfg = {
        "log": {"level": "error"},
        "inbounds": [{"type": "http", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [ob],
    }
    tmp = tempfile.mkdtemp(prefix="sbx-")
    cfg_path = os.path.join(tmp, "c.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            core, "run", "-c", cfg_path, "-D", tmp,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        # Ждём, пока локальный HTTP-порт поднимется.
        ok = False
        for _ in range(int(timeout / 0.15)):
            try:
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.close()
                ok = True
                break
            except Exception:
                if proc.returncode is not None:
                    return None
                await asyncio.sleep(0.15)
        if not ok:
            return None

        start = time.perf_counter()
        try:
            async with aiohttp.ClientSession() as s:
                async with s.get(
                    TEST_URL,
                    proxy=f"http://127.0.0.1:{port}",
                    timeout=aiohttp.ClientTimeout(total=timeout),
                ) as resp:
                    await resp.read()
                    if resp.status not in (200, 204):
                        return None
        except Exception:
            return None
        return int((time.perf_counter() - start) * 1000)
    finally:
        if proc is not None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(tmp, ignore_errors=True)
