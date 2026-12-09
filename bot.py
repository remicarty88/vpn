"""Точка входа: Telegram-бот, который выдаёт живые VPN-конфиги и ссылку-подписку."""
from __future__ import annotations

import logging
import random
import time
from pathlib import Path

import aiohttp
from telegram import BotCommand, LinkPreviewOptions, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
)

import config
import keyboards
import texts
from checker import check_many
from db import Database
from realcheck import real_check
from parser import parse_line
from server import start_server
from sources import fetch_all

logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s: %(message)s", level=logging.INFO)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("lumi")

db = Database()
HERO = Path(__file__).parent / "assets" / "hero.jpg"
NO_PREVIEW = LinkPreviewOptions(is_disabled=True)


# --- Фоновая обработка конфигов ---
def _cfg_row(cfg) -> dict:
    return {
        "link": cfg.link, "proto": cfg.proto, "host": cfg.host, "port": cfg.port,
        "remark": cfg.remark, "country": cfg.country, "country_name": cfg.country_name,
        "transport": cfg.transport, "security": cfg.security,
    }


async def refresh_configs(context: ContextTypes.DEFAULT_TYPE) -> None:
    session: aiohttp.ClientSession = context.application.bot_data["session"]
    log.info("Обновляю списки конфигов…")
    lines = await fetch_all(session)

    seen: set[str] = set()
    configs = []
    for line in lines:
        cfg = parse_line(line)
        if cfg is None:
            continue
        key = f"{cfg.host}:{cfg.port}"
        if key in seen:
            continue
        seen.add(key)
        configs.append(cfg)

    if not configs:
        log.warning("Не удалось собрать конфиги — источники недоступны")
        return

    if len(configs) > config.MAX_CHECK_PER_CYCLE:
        configs = random.sample(configs, config.MAX_CHECK_PER_CYCLE)
    log.info("Проверяю %d уникальных конфигов…", len(configs))

    await db.upsert_configs([_cfg_row(c) for c in configs])
    results = await check_many(configs, timeout=config.CHECK_TIMEOUT, concurrency=config.CHECK_CONCURRENCY)

    # Этап 2: реальная проверка через xray для лучших кандидатов.
    # alive=1 получают только серверы, пропустившие реальный трафик.
    tcp_alive = [r for r in results if r[1]]
    tcp_alive.sort(key=lambda r: r[2] if r[2] is not None else float("inf"))
    top = tcp_alive[: config.REAL_CHECK_TOP]
    if top:
        real = await real_check(
            [c for c, _, _ in top],
            timeout=config.REAL_CHECK_TIMEOUT,
            concurrency=config.REAL_CHECK_CONCURRENCY,
        )
        real_map = {cfg.link: (ok, lat) for cfg, ok, lat in real}
        real_alive = sum(1 for ok, _ in real_map.values() if ok)
        log.info("xray-проверка: живых %d из %d", real_alive, len(real))
        if real_alive == 0:
            # xray не смог проверить никого — считаем, что он сломан, и
            # откатываемся на TCP-результаты, чтобы не обнулить базу.
            log.warning("xray не подтвердил ни одного конфига — использую TCP-результаты")
        else:
            new_results = []
            for cfg, tcp_ok, tcp_lat in results:
                if not tcp_ok:
                    new_results.append((cfg, False, None))
                elif cfg.link in real_map:
                    ok, lat = real_map[cfg.link]
                    new_results.append((cfg, ok, lat))
                else:
                    # TCP жив, но xray не проверял — не доверяем.
                    new_results.append((cfg, False, None))
            results = new_results

    now = int(time.time())
    await db.mark_checked([
        (1 if alive else 0, latency, now, cfg.link)
        for cfg, alive, latency in results
    ])
    alive = sum(1 for _, is_alive, _ in results if is_alive)
    log.info("Готово: живых %d из %d", alive, len(results))


# --- Вспомогательный рендер (правит сообщение, иначе шлёт новое) ---
async def _render(query, text: str, kb) -> None:
    try:
        await query.edit_message_text(
            text, parse_mode=ParseMode.HTML, reply_markup=kb, link_preview_options=NO_PREVIEW
        )
    except BadRequest:
        await query.message.reply_text(
            text, parse_mode=ParseMode.HTML, reply_markup=kb, link_preview_options=NO_PREVIEW
        )


# --- Команды ---
async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    await db.upsert_user(user.id, user.username, user.first_name)
    if HERO.exists():
        with HERO.open("rb") as photo:
            await update.message.reply_photo(
                photo=photo, caption=texts.WELCOME, parse_mode=ParseMode.HTML,
                reply_markup=keyboards.main_menu(),
            )
    else:
        await update.message.reply_text(
            texts.WELCOME, parse_mode=ParseMode.HTML, reply_markup=keyboards.main_menu()
        )


async def cmd_menu(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        texts.WELCOME, parse_mode=ParseMode.HTML, reply_markup=keyboards.main_menu()
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        texts.HOWTO, parse_mode=ParseMode.HTML, reply_markup=keyboards.back_menu(),
        link_preview_options=NO_PREVIEW,
    )


async def cmd_stats(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if config.ADMIN_IDS and update.effective_user.id not in config.ADMIN_IDS:
        return
    s = await db.stats()
    await update.message.reply_text(
        f"📊 <b>Статистика</b>\n"
        f"Конфигов в базе: {s['configs']}\n"
        f"Живых сейчас: {s['alive']}\n"
        f"Пользователей: {s['users']}",
        parse_mode=ParseMode.HTML,
    )


# --- Callback-сценарии ---
async def show_connect(update: Update, context: ContextTypes.DEFAULT_TYPE, *, next_server: bool) -> None:
    query = update.callback_query
    user = await db.upsert_user(
        update.effective_user.id, update.effective_user.username, update.effective_user.first_name
    )
    rows = await db.pick_configs(
        proto=user["proto_pref"], country=user["country_pref"],
        limit=config.SUB_SIZE, fresh_seconds=config.CONFIG_FRESH_SECONDS,
    )
    if not rows:
        await _render(query, "⏳ Собираю живые серверы, загляни через минуту.", keyboards.back_menu())
        return

    index = context.user_data.get("ci", 0)
    if next_server:
        index = (index + 1) % len(rows)
    context.user_data["ci"] = index

    row = rows[index]
    await _render(query, texts.connect_text(row, index + 1, len(rows)), keyboards.connect_kb(user, row["link"]))


async def show_countries(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    rows = await db.countries(config.CONFIG_FRESH_SECONDS)
    if not rows:
        await _render(query, "⏳ Пока нет данных по странам. Попробуй чуть позже.", keyboards.back_menu())
        return
    await _render(query, "🌍 <b>Выбери страну</b>\nЧисло рядом — сколько живых серверов.", keyboards.countries_kb(rows))


async def show_mysub(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    user = await db.upsert_user(
        update.effective_user.id, update.effective_user.username, update.effective_user.first_name
    )
    url = keyboards.sub_url(user["sub_token"])
    if not url:
        await _render(
            query,
            "🔗 <b>Личная подписка</b>\n\n"
            "Ссылка появится после деплоя с публичным адресом. Пока пользуйся способом 2 "
            "из «Подключить» — это готовая строка-конфиг.",
            keyboards.back_menu(),
        )
        return
    text = (
        "🔗 <b>Твоя личная подписка</b>\n\n"
        "Жми «🚀 Подключить в Hiddify» — приложение откроется и само добавит подписку "
        "со всеми серверами и будет обновлять их автоматически."
    )
    await _render(query, text, keyboards.sub_kb(user["sub_token"]))


async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    data = query.data or ""

    if data == "menu":
        await _render(query, texts.WELCOME, keyboards.main_menu())
    elif data.startswith("connect"):
        await show_connect(update, context, next_server=data.endswith("next"))
    elif data == "countries":
        await show_countries(update, context)
    elif data.startswith("country:"):
        cc = data.split(":", 1)[1]
        await db.set_pref(update.effective_user.id, country=cc)
        await show_connect(update, context, next_server=False)
    elif data == "protocols":
        rows = await db.protocols(config.CONFIG_FRESH_SECONDS)
        await _render(
            query,
            "🔒 <b>Выбери протокол</b>\nОбычно лучший вариант — VLESS.",
            keyboards.protocols_kb(rows),
        )
    elif data.startswith("proto:"):
        proto = data.split(":", 1)[1]
        await db.set_pref(update.effective_user.id, proto=proto)
        await show_connect(update, context, next_server=False)
    elif data == "mysub":
        await show_mysub(update, context)
    elif data == "howto":
        await _render(query, texts.HOWTO, keyboards.back_menu())
    else:
        await _render(query, texts.WELCOME, keyboards.main_menu())


# --- Жизненный цикл приложения ---
async def post_init(app: Application) -> None:
    await db.connect()
    app.bot_data["session"] = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=45))
    try:
        app.bot_data["runner"] = await start_server(db, config.PORT)
    except OSError as exc:
        # Порт занят — бот продолжает работать, но ссылки-подписки недоступны.
        log.warning("Не удалось запустить веб-сервер на порту %d: %s", config.PORT, exc)
        app.bot_data["runner"] = None
    await app.bot.set_my_commands([
        BotCommand("start", "Запустить / меню"),
        BotCommand("menu", "Главное меню"),
        BotCommand("help", "Как подключиться"),
    ])
    if app.job_queue is not None:
        app.job_queue.run_repeating(refresh_configs, interval=config.REFRESH_MINUTES * 60, first=3)


async def post_shutdown(app: Application) -> None:
    runner = app.bot_data.get("runner")
    if runner is not None:
        await runner.cleanup()
    session = app.bot_data.get("session")
    if session is not None:
        await session.close()
    await db.close()


def main() -> None:
    if not config.BOT_TOKEN:
        raise SystemExit("Не задан BOT_TOKEN. Скопируй .env.example в .env и заполни.")

    app = (
        Application.builder()
        .token(config.BOT_TOKEN)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("menu", cmd_menu))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("stats", cmd_stats))
    app.add_handler(CallbackQueryHandler(on_callback))

    log.info("Бот запускается…")
    app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
