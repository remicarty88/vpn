import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import signal
from typing import Optional
from urllib.parse import parse_qsl, quote

from aiohttp import web

import config
import verifier
from collector import Collector

# Telegram-импорты ленивые: бот может работать и без него (только веб-сервер
# со ссылками-подписками), если задано TELEGRAM_ENABLED=0.
if config.TELEGRAM_ENABLED and config.BOT_TOKEN:
    from telegram import BotCommand, InlineKeyboardButton, InlineKeyboardMarkup, InputFile, WebAppInfo
    from telegram.constants import ParseMode
    from telegram.ext import (
        Application,
        CallbackQueryHandler,
        CommandHandler,
        ContextTypes,
    )

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("vpnbot")

_verifier_core = verifier.find_core()
if _verifier_core:
    log.info("sing-box core: %s", _verifier_core)
else:
    log.warning("sing-box core not found — узлы не будут проверяться через прокси")

collector = Collector(
    config.REFRESH_TTL,
    config.MAX_LATENCY,
    config.MAX_SERVERS,
    verify_n=config.VERIFY_N,
    verify_core=_verifier_core,
    geo_filter=config.GEO_FILTER,
)


def sign(uid: str) -> str:
    return hmac.new(config.SECRET.encode(), uid.encode(), hashlib.sha256).hexdigest()[:24]


def sub_url(uid: int) -> str:
    if not config.PUBLIC_URL:
        return ""
    return f"{config.PUBLIC_URL}/sub/{uid}/{sign(str(uid))}"


WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")


def _check_hash(pairs: dict, secret: bytes) -> str:
    check = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    return hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()


def verify_init_data(init_data: str) -> Optional[int]:
    """Проверка Telegram WebApp initData по HMAC. Возвращает user id или None."""
    if not init_data:
        return None
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received = pairs.pop("hash", "")
        if not received:
            return None
        secret = hmac.new(b"WebAppData", config.BOT_TOKEN.encode(), hashlib.sha256).digest()
        # Telegram кладёт поле signature по-разному в разных версиях клиента:
        # принимаем проверку и с ним, и без него.
        without_sig = {k: v for k, v in pairs.items() if k != "signature"}
        if not (
            hmac.compare_digest(_check_hash(pairs, secret), received)
            or hmac.compare_digest(_check_hash(without_sig, secret), received)
        ):
            return None
        user = json.loads(pairs.get("user") or "{}")
        return int(user.get("id"))
    except Exception:
        return None


def _lenient_uid(init_data: str) -> Optional[int]:
    """Мягко достаёт user id, если HMAC не сошёлся — чтобы подписка всё равно выдалась."""
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        user = json.loads(pairs.get("user") or "{}")
        return int(user.get("id"))
    except Exception:
        return None


def _keyboard() -> InlineKeyboardMarkup:
    rows = []
    if config.PUBLIC_URL:
        rows.append(
            [InlineKeyboardButton("Подключить", web_app=WebAppInfo(url=config.PUBLIC_URL + "/app"))]
        )
    rows.append([InlineKeyboardButton("Получить конфиг", callback_data="get")])
    return InlineKeyboardMarkup(rows)


async def _ensure_fresh(message=None) -> None:
    """Ленивый скан: обновляем список, только если он пуст или устарел.

    Без фонового цикла контейнер может спать между запросами и не жрать CPU/RAM.
    """
    if collector.count == 0 or collector.age >= config.REFRESH_TTL:
        if message is not None:
            await message.reply_text("Сканирую серверы (~30 сек), сейчас пришлю…")
        try:
            await collector.refresh()
        except Exception:
            log.exception("refresh failed")


async def send_configs(message) -> None:
    await _ensure_fresh(message)
    uris = collector.uris(config.TOP_N)
    if not uris:
        await message.reply_text("Сейчас нет доступных серверов. Попробуй позже.")
        return

    text = "Лучшие сервера (по скорости):\n\n" + "\n".join(f"<code>{u}</code>" for u in uris)
    url = sub_url(message.chat_id)
    if url:
        text += f"\n\n📥 Подписка (авто-обновление):\n<code>{url}</code>"
    text += "\n\nИмпортируй в Hiddify / v2rayNG / Streisand."

    await message.reply_text(text, parse_mode=ParseMode.HTML, disable_web_page_preview=True)

    all_uris = collector.uris(config.SUB_N)
    if len(all_uris) > len(uris):
        payload = base64.b64encode("\n".join(all_uris).encode()).decode()
        await message.reply_document(
            InputFile(payload.encode(), filename="servers.txt"),
            caption=f"Полный список: {len(all_uris)} рабочих конфигов.",
        )


async def start_cmd(update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        f"{config.BOT_NAME} — рабочие конфиги для обхода блокировок.\n\n"
        "Нажми кнопку, чтобы получить свежий список серверов.",
        reply_markup=_keyboard(),
    )


async def get_cmd(update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    await send_configs(update.message)


async def refresh_cmd(update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    if config.ADMIN_ID and user_id != config.ADMIN_ID:
        await update.message.reply_text("Недоступно.")
        return
    if collector.age < 120:
        await update.message.reply_text(
            f"Кэш свежий ({collector.count} серверов). Подожди пару минут."
        )
        return
    await update.message.reply_text("Пересканирую источники…")
    count = await collector.refresh()
    await update.message.reply_text(f"Готово: {count} рабочих серверов.")


async def on_callback(update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    if query.data == "get":
        await send_configs(query.message)


async def health(request: web.Request) -> web.Response:
    return web.Response(text=f"ok, {collector.count} servers")


async def sub(request: web.Request) -> web.Response:
    uid = request.match_info["uid"]
    token = request.match_info["token"]
    if not hmac.compare_digest(token, sign(uid)):
        raise web.HTTPNotFound()
    body = base64.b64encode("\n".join(collector.uris(config.SUB_N)).encode()).decode()
    return web.Response(
        text=body,
        content_type="text/plain",
        headers={"profile-title": config.BOT_NAME, "profile-update-interval": "6"},
    )


async def app_page(request: web.Request) -> web.Response:
    return web.FileResponse(os.path.join(WEB_DIR, "index.html"))


async def _read_init_data(request: web.Request) -> Optional[int]:
    try:
        data = await request.json()
    except Exception:
        data = {}
    init_data = (data or {}).get("initData", "") or ""
    return verify_init_data(init_data) or _lenient_uid(init_data)


async def api_state(request: web.Request) -> web.Response:
    uid = await _read_init_data(request)
    if collector.count == 0 or collector.age >= config.REFRESH_TTL:
        try:
            await collector.refresh()
        except Exception:
            log.exception("refresh failed")
    log.info("api_state uid=%s count=%s", uid, collector.count)
    return web.json_response(
        {
            "ok": True,
            "name": config.BOT_NAME,
            "count": collector.count,
            "age": int(collector.age) if collector.age != float("inf") else -1,
            "subUrl": sub_url(uid or 0),
            "servers": collector.nodes(config.TOP_N),
        }
    )


async def api_refresh(request: web.Request) -> web.Response:
    uid = await _read_init_data(request)
    if config.ADMIN_ID and uid != config.ADMIN_ID:
        raise web.HTTPForbidden()
    if collector.count == 0 or collector.age >= 120:
        try:
            await collector.refresh()
        except Exception:
            log.exception("refresh failed")
    return web.json_response({"ok": True, "count": collector.count})


_GO_TEMPLATE = """<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Открываю Hiddify…</title>
<style>
:root{--accent:#5b8cff;--accent2:#9a5cff;--bg:#05060b;--txt:#eef1f7;--muted:#8b93a7}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{background:var(--bg);color:var(--txt);margin:0;
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
  min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;
  padding:26px;text-align:center;background-image:
    radial-gradient(80% 50% at 50% 0%,rgba(91,140,255,.16),transparent 60%),
    radial-gradient(70% 50% at 50% 100%,rgba(154,92,255,.12),transparent 60%)}
.logo{width:72px;height:72px;border-radius:22px;display:grid;place-items:center;margin-bottom:22px;
  background:linear-gradient(135deg,var(--accent),var(--accent2));box-shadow:0 18px 46px rgba(91,140,255,.5)}
.logo svg{width:36px;height:36px;stroke:#fff;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
h1{font-size:19px;font-weight:700;margin:0 0 8px}
p{font-size:14px;color:var(--muted);max-width:330px;line-height:1.55;margin:0 0 22px}
.spin{width:26px;height:26px;border-radius:50%;border:3px solid rgba(255,255,255,.15);
  border-top-color:var(--accent);animation:sp .8s linear infinite;margin:0 auto 22px}
@keyframes sp{to{transform:rotate(360deg)}}
a.btn,button.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;
  padding:16px 28px;border-radius:16px;border:0;cursor:pointer;font-size:15.5px;font-weight:600;color:#fff;
  background:linear-gradient(135deg,var(--accent),var(--accent2));text-decoration:none;
  box-shadow:0 14px 34px rgba(91,140,255,.45);font-family:inherit}
button.ghost{background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.14);box-shadow:none;
  color:var(--txt);margin-top:12px;font-size:14px;padding:13px 22px}
.ok{display:none;font-size:12.5px;color:#3ddc97;margin-top:18px}
small{display:block;margin-top:20px;color:#7c8496;font-size:12px;max-width:340px;line-height:1.5}
</style></head>
<body>
<div class="logo"><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg></div>
<div class="spin"></div>
<h1>Открываю Hiddify…</h1>
<p>Если приложение не открылось само — нажми кнопку ниже, Hiddify спросит подтверждение и добавит профиль.</p>
<a class="btn" id="open" href="__DEEP__">Открыть Hiddify</a>
<button class="btn ghost" id="cp">Скопировать ссылку-подписку</button>
<div class="ok" id="ok">✓ Ссылка скопирована в буфер обмена</div>
<small>В Hiddify нажми <b>Добавить профиль</b> и подтверди импорт.</small>
<script>
var SUB = __SUB_JSON__, DEEP = __DEEP_JSON__;
var copied = false, navigated = false;
function markOk(){ var o=document.getElementById('ok'); if(o) o.style.display='block'; copied = true; }
function fallbackCopy(t){try{var ta=document.createElement('textarea');ta.value=t;ta.setAttribute('readonly','');
  ta.style.position='fixed';ta.style.top='-1000px';ta.style.left='0';ta.style.width='1px';ta.style.height='1px';
  ta.style.padding='0';ta.style.border='none';ta.style.outline='none';ta.style.boxShadow='none';
  ta.style.background='transparent';ta.style.opacity='0';ta.style.fontSize='16px';
  document.body.appendChild(ta);ta.focus();ta.select();ta.setSelectionRange(0,t.length);
  var ok=document.execCommand('copy');ta.remove();return ok;}catch(e){return false;}}
function copySub(){
  if(copied) return;
  // синхронный execCommand первым — успевает в жесте тапа; Clipboard API асинхронный
  if(fallbackCopy(SUB)){ markOk(); return; }
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(SUB).then(markOk).catch(function(){});
  }
}
function go(){ if(navigated) return; navigated = true; try{ location.href = DEEP; }catch(e){} }
// Кнопка «Открыть Hiddify» — обычный <a href="hiddify://…">. Тап по нему и есть
// «жест пользователя», без которого браузер не запускает стороннее приложение.
var openBtn=document.getElementById('open');
if(openBtn) openBtn.addEventListener('click', copySub);
document.getElementById('cp').onclick=copySub;
document.addEventListener('touchstart', copySub, {once:true, passive:true});
document.addEventListener('click', copySub, {once:true});
// Автозапуск — по возможности; если браузер требует тап, жми кнопку выше.
setTimeout(go, 900);
</script>
</body></html>"""


async def go_page(request: web.Request) -> web.Response:
    """HTTPS-страница, редиректящая в Hiddify по кастомной схеме.

    Она нужна потому, что Telegram блокирует открытие hiddify:// напрямую из
    мини-аппа. Открываем эту страницу через WebApp.openLink — она открывается в
    браузере, а браузер уже может запустить приложение. Заодно кладём ссылку-
    подписку в буфер обмена, чтобы её можно было вставить вручную.
    """
    sub = (request.query.get("u") or "").strip()
    if not sub.startswith(("http://", "https://")):
        return web.Response(text="bad url", status=400)
    name = (config.BOT_NAME or "VPN").strip() or "VPN"
    # Официальный формат, который РЕАЛЬНО открывает приложение Hiddify:
    #   hiddify://import/<ссылка>#<имя>
    # (см. hiddify.com/app/URL-Scheme). Формат install-sub?url= приложение при
    # открытии по ссылке не понимает — только при вставке из буфера.
    deep = "hiddify://import/" + sub + "#" + quote(name, safe="")
    page = (
        _GO_TEMPLATE
        .replace("__DEEP__", html.escape(deep, quote=True))
        .replace("__DEEP_JSON__", json.dumps(deep))
        .replace("__SUB_JSON__", json.dumps(sub))
    )
    return web.Response(text=page, content_type="text/html")


async def main() -> None:
    run_bot = config.TELEGRAM_ENABLED and bool(config.BOT_TOKEN)

    web_app = web.Application()
    # Корень отдаёт само приложение (Mini App), а не текстовый healthcheck —
    # чтобы по прямому адресу домена сразу открывался интерфейс. Health переехал
    # на /health (им пользуется healthcheck Railway).
    web_app.router.add_get("/", app_page)
    web_app.router.add_get("/health", health)
    web_app.router.add_get("/app", app_page)
    web_app.router.add_get("/go", go_page)
    web_app.router.add_post("/api/state", api_state)
    web_app.router.add_post("/api/refresh", api_refresh)
    web_app.router.add_get("/sub/{uid}/{token}", sub)

    app = None
    if run_bot:
        app = Application.builder().token(config.BOT_TOKEN).build()
        app.add_handler(CommandHandler("start", start_cmd))
        app.add_handler(CommandHandler(["get", "vpn"], get_cmd))
        app.add_handler(CommandHandler("refresh", refresh_cmd))
        app.add_handler(CallbackQueryHandler(on_callback))

        # Если есть публичный URL — webhook (Telegram шлёт нам обновления,
        # это ingress, контейнер может спать). Иначе — polling.
        use_webhook = bool(config.PUBLIC_URL)
        if use_webhook:
            async def webhook_handler(request: web.Request) -> web.Response:
                try:
                    data = await request.json()
                except Exception:
                    return web.Response(status=400)
                from telegram import Update
                update = Update.de_json(data, app.bot)
                if update is not None:
                    await app.update_queue.put(update)
                return web.Response(text="ok")

            web_app.router.add_post("/webhook", webhook_handler)

    runner = web.AppRunner(web_app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", config.PORT).start()
    log.info("web server on :%s", config.PORT)

    if run_bot:
        await app.initialize()
        await app.bot.set_my_commands(
            [
                BotCommand("start", "Начать"),
                BotCommand("get", "Получить конфиг"),
            ]
        )
        await app.start()

        if use_webhook:
            webhook_url = config.PUBLIC_URL.rstrip("/") + "/webhook"
            await app.bot.set_webhook(url=webhook_url)
            log.info("bot started (webhook: %s)", webhook_url)
        else:
            await app.updater.start_polling()
            log.info("bot started (polling)")
    else:
        log.info("telegram bot disabled (TELEGRAM_ENABLED=0 or no BOT_TOKEN)")

    # Фонового цикла сканирования НЕТ: список обновляется лениво по запросу
    # (см. _ensure_fresh), чтобы контейнер мог спать и не жрать CPU/RAM.

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()

    if run_bot:
        if use_webhook:
            try:
                await app.bot.delete_webhook()
            except Exception:
                pass
        else:
            await app.updater.stop()
        await app.stop()
        await app.shutdown()
    await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
