"""Разбор публичных конфигов: VLESS / VMess / Trojan / Shadowsocks."""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

SUPPORTED = ("vless", "vmess", "trojan", "ss")

# Названия стран для 2-буквенных кодов, которые чаще всего встречаются в этих списках.
COUNTRY_NAMES = {
    "RU": "Россия", "DE": "Германия", "NL": "Нидерланды", "US": "США",
    "GB": "Великобритания", "FR": "Франция", "FI": "Финляндия", "SE": "Швеция",
    "PL": "Польша", "TR": "Турция", "UA": "Украина", "KZ": "Казахстан",
    "JP": "Япония", "SG": "Сингапур", "HK": "Гонконг", "CA": "Канада",
    "AT": "Австрия", "CH": "Швейцария", "CZ": "Чехия", "IT": "Италия",
    "ES": "Испания", "RO": "Румыния", "LV": "Латвия", "LT": "Литва",
    "EE": "Эстония", "IR": "Иран", "IN": "Индия", "AE": "ОАЭ",
    "NO": "Норвегия", "DK": "Дания", "BE": "Бельгия", "MD": "Молдова",
    "AM": "Армения", "GE": "Грузия", "IL": "Израиль", "KR": "Корея",
    "AU": "Австралия", "BR": "Бразилия", "VN": "Вьетнам", "TH": "Таиланд",
    "ID": "Индонезия", "MY": "Малайзия", "TW": "Тайвань", "BG": "Болгария",
    "HU": "Венгрия", "SK": "Словакия", "RS": "Сербия", "GR": "Греция",
    "PT": "Португалия", "IE": "Ирландия", "MX": "Мексика", "AR": "Аргентина",
    "SC": "Сейшелы", "CY": "Кипр", "LU": "Люксембург", "IS": "Исландия",
    "BA": "Босния", "AL": "Албания", "MK": "Македония", "HR": "Хорватия",
}

_REGIONAL = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
_CODE_IN_REMARK = re.compile(r"(?:^|[\s\[\(])([A-Z]{2})(?=$|[\s\]\)\-_])")


@dataclass(slots=True)
class Config:
    link: str
    proto: str
    host: str
    port: int
    remark: str = ""
    country: str = ""
    country_name: str = ""
    transport: str = ""
    security: str = ""
    sni: str = ""


def is_robust(security: str, transport: str) -> bool:
    """Устойчив ли конфиг к блокировкам РКН (Reality / XHTTP)."""
    return (security or "").lower() == "reality" or (transport or "").lower() == "xhttp"


def _b64decode(value: str) -> bytes:
    value = value.strip().replace("\n", "").replace(" ", "")
    pad = "=" * (-len(value) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(value + pad)
        except (binascii.Error, ValueError):
            continue
    raise ValueError("не base64")


def _detect_country(remark: str) -> tuple[str, str]:
    match = _REGIONAL.search(remark)
    if match:
        cc = "".join(chr(ord(ch) - 0x1F1E6 + ord("A")) for ch in match.group(0))
        if cc in COUNTRY_NAMES:
            return cc, COUNTRY_NAMES[cc]
    match = _CODE_IN_REMARK.search(remark.upper())
    if match and match.group(1) in COUNTRY_NAMES:
        return match.group(1), COUNTRY_NAMES[match.group(1)]
    return "", ""


def _finish(link: str, proto: str, host: str, port, remark: str,
            transport: str = "", security: str = "", sni: str = "") -> Config | None:
    host = (host or "").strip().strip("[]")
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if not host or not (0 < port < 65536):
        return None
    country, country_name = _detect_country(remark)
    return Config(link=link, proto=proto, host=host, port=port,
                  remark=remark[:120], country=country, country_name=country_name,
                  transport=(transport or "").lower()[:16], security=(security or "").lower()[:16],
                  sni=(sni or "").strip()[:120])


def _parse_standard(link: str, proto: str) -> Config | None:
    base, _, frag = link.partition("#")
    remark = unquote(frag) if frag else ""
    parts = urlsplit(base)
    qp = dict(parse_qsl(parts.query))
    transport = qp.get("type") or qp.get("net") or ""
    security = qp.get("security") or ""
    # Reality без публичного ключа (pbk) подключиться не может.
    if security.lower() == "reality" and not qp.get("pbk"):
        return None
    sni = qp.get("sni") or qp.get("host") or ""
    return _finish(link, proto, parts.hostname, parts.port, remark, transport, security, sni)


def _parse_vmess(link: str) -> Config | None:
    body = link[len("vmess://"):].split("#", 1)[0].strip()
    data = json.loads(_b64decode(body).decode("utf-8", "ignore"))
    tls = str(data.get("tls", "")).lower()
    security = "reality" if tls == "reality" else ("tls" if tls else "")
    sni = str(data.get("sni") or data.get("host") or "")
    return _finish(link, "vmess", str(data.get("add", "")), data.get("port"),
                   str(data.get("ps", "")), str(data.get("net", "")), security, sni)


def _parse_ss(link: str) -> Config | None:
    base, _, frag = link.partition("#")
    remark = unquote(frag) if frag else ""
    body = base[len("ss://"):].split("?", 1)[0]
    if "@" in body:
        _, _, hostpart = body.rpartition("@")
    else:
        decoded = _b64decode(body).decode("utf-8", "ignore")
        _, _, hostpart = decoded.rpartition("@")
    host, _, port = hostpart.rpartition(":")
    return _finish(link, "ss", host, port, remark)


def parse_line(line: str) -> Config | None:
    line = line.strip()
    if not line or line.startswith("#") or "://" not in line:
        return None
    proto = line.split("://", 1)[0].lower()
    if proto not in SUPPORTED:
        return None
    try:
        if proto == "vmess":
            return _parse_vmess(line)
        if proto == "ss":
            return _parse_ss(line)
        return _parse_standard(line, proto)
    except Exception:
        return None


def parse_text(text: str) -> list[Config]:
    return [cfg for line in text.splitlines() if (cfg := parse_line(line)) is not None]
