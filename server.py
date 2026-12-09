"""HTTP-сервер: отдаёт ссылки-подписки и страницу-редирект в Hiddify."""
from __future__ import annotations

import json
import logging
from html import escape

from aiohttp import web

from config import CONFIG_FRESH_SECONDS, SUB_BASE_URL, SUB_SIZE
from subscription import build_subscription

log = logging.getLogger(__name__)

_OPEN_PAGE = """<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0b0f1a">
<title>Подключение — Lumia Bogdan</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
background:radial-gradient(1200px 600px at 50% -10%,#1b2a52 0%,#0b0f1a 55%);color:#e8ecf5;
display:flex;align-items:center;justify-content:center;padding:24px;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:420px;text-align:center;
background:linear-gradient(180deg,rgba(255,255,255,.06),rgba(255,255,255,.02));
border:1px solid rgba(255,255,255,.08);border-radius:24px;padding:36px 26px 30px;
box-shadow:0 24px 60px rgba(0,0,0,.55)}
.logo{width:74px;height:74px;margin:0 auto 18px;border-radius:20px;display:flex;align-items:center;justify-content:center;
font-size:36px;background:linear-gradient(135deg,#2f6bff,#7aa2ff);box-shadow:0 12px 30px rgba(47,107,255,.45)}
h1{margin:0 0 8px;font-size:21px;font-weight:700}
p{margin:0;color:#9fb0cc;font-size:14px;line-height:1.5}
.spinner{width:34px;height:34px;margin:22px auto;border-radius:50%;
border:3px solid rgba(255,255,255,.15);border-top-color:#5b8cff;animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.btn{display:block;width:100%;margin-top:12px;padding:15px 20px;border-radius:14px;border:0;
font-size:16px;font-weight:600;text-decoration:none;cursor:pointer;font-family:inherit}
.btn-primary{background:linear-gradient(135deg,#2f6bff,#5b8cff);color:#fff;box-shadow:0 10px 24px rgba(47,107,255,.4)}
.btn-ghost{background:rgba(255,255,255,.07);color:#cfe0ff;border:1px solid rgba(255,255,255,.12)}
.status{margin-top:14px;font-size:14px;min-height:20px;line-height:1.5;color:#9fb0cc}
.status.ok{color:#7ef0a8}
.status.warn{color:#ffca7a}
</style>
</head>
<body>
<div class="card">
  <div class="logo">🛡️</div>
  <h1>Подключаю Hiddify</h1>
  <p>Копирую подписку в буфер и открываю приложение</p>
  <div class="spinner"></div>
  <div class="status" id="copystat"></div>
  <a class="btn btn-primary" href="__DEEP_HTML__">Открыть Hiddify</a>
  <button class="btn btn-ghost" id="copy" type="button">Скопировать ссылку</button>
</div>
<script>
  var DEEP = __DEEP_JS__, SUB = __SUB_JS__;

  function legacyCopy() {
    try {
      var ta = document.createElement('textarea');
      ta.value = SUB;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, SUB.length);
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (e) { return false; }
  }

  function copySub() {
    return new Promise(function (resolve) {
      if (legacyCopy()) { resolve(true); return; }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(SUB).then(
          function () { resolve(true); },
          function () { resolve(false); }
        );
      } else { resolve(false); }
    });
  }

  function setStatus(ok) {
    var el = document.getElementById('copystat');
    if (ok) { el.textContent = '✅ Подписка скопирована в буфер'; el.className = 'status ok'; }
    else { el.textContent = 'Нажми «Скопировать ссылку», если вставишь вручную'; el.className = 'status warn'; }
  }

  copySub().then(setStatus);
  setTimeout(function () { location.href = DEEP; }, 800);

  document.getElementById('copy').addEventListener('click', function () {
    var b = this;
    copySub().then(function (ok) {
      b.textContent = ok ? 'Скопировано ✓' : 'Скопируй вручную';
      setStatus(ok);
      setTimeout(function () { b.textContent = 'Скопировать ссылку'; }, 1800);
    });
  });
</script>
</body>
</html>"""


def build_app(db) -> web.Application:
    app = web.Application()

    async def health(_request: web.Request) -> web.Response:
        return web.json_response({"status": "ok"})

    async def root(_request: web.Request) -> web.Response:
        return web.Response(text="Lumia Bogdan — сервис работает.", content_type="text/plain")

    async def sub(request: web.Request) -> web.Response:
        token = request.match_info["token"]
        user = await db.get_user_by_token(token)
        if user is None:
            raise web.HTTPNotFound(text="unknown token")
        rows = await db.pick_configs(
            proto=user["proto_pref"],
            country=user["country_pref"],
            limit=SUB_SIZE,
            fresh_seconds=CONFIG_FRESH_SECONDS,
        )
        body = build_subscription(rows)
        headers = {
            "profile-title": "Lumia Bogdan",
            "profile-update-interval": "6",
            "subscription-userinfo": "upload=0; download=0; total=0; expire=0",
        }
        return web.Response(text=body, content_type="text/plain", headers=headers)

    async def open_app(request: web.Request) -> web.Response:
        """Страница, которая открывает Hiddify и сразу добавляет подписку."""
        if not SUB_BASE_URL:
            raise web.HTTPNotFound(text="open page unavailable")
        token = request.match_info["token"]
        user = await db.get_user_by_token(token)
        if user is None:
            raise web.HTTPNotFound(text="unknown token")
        sub_link = f"{SUB_BASE_URL}/sub/{token}"
        # Hiddify 5.9: приложение открывает схема hiddify://import/<link>#<name>.
        # Устаревшая hiddify://install-sub?url=… работает только при вставке из буфера внутри приложения.
        deep = f"hiddify://import/{sub_link}#Lumia%20Bogdan"
        html = (
            _OPEN_PAGE
            .replace("__DEEP_HTML__", escape(deep, quote=True))
            .replace("__DEEP_JS__", json.dumps(deep))
            .replace("__SUB_JS__", json.dumps(sub_link))
        )
        return web.Response(text=html, content_type="text/html")

    app.router.add_get("/", root)
    app.router.add_get("/healthz", health)
    app.router.add_get("/sub/{token}", sub)
    app.router.add_get("/open/{token}", open_app)
    return app


async def start_server(db, port: int) -> web.AppRunner:
    app = build_app(db)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", port)
    await site.start()
    log.info("HTTP-сервер запущен на 0.0.0.0:%d", port)
    return runner
