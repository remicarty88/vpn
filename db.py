"""Асинхронное хранилище на SQLite (aiosqlite)."""
from __future__ import annotations

import secrets
import time

import aiosqlite

from config import DB_PATH

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    tg_id        INTEGER PRIMARY KEY,
    username     TEXT,
    first_name   TEXT,
    sub_token    TEXT UNIQUE,
    proto_pref   TEXT DEFAULT 'any',
    country_pref TEXT DEFAULT 'any',
    created_at   INTEGER,
    last_seen    INTEGER
);

CREATE TABLE IF NOT EXISTS configs (
    link         TEXT PRIMARY KEY,
    proto        TEXT NOT NULL,
    host         TEXT NOT NULL,
    port         INTEGER NOT NULL,
    remark       TEXT,
    country      TEXT,
    country_name TEXT,
    transport    TEXT,
    security     TEXT,
    alive        INTEGER DEFAULT 0,
    latency      REAL,
    checked_at   INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_configs_lookup ON configs (alive, country, proto, latency);
"""


class Database:
    def __init__(self, path: str = DB_PATH):
        self.path = path
        self._db: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self._db = await aiosqlite.connect(self.path)
        self._db.row_factory = aiosqlite.Row
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._db.executescript(_SCHEMA)
        await self._migrate()
        await self._db.commit()

    async def _migrate(self) -> None:
        """Добавляет недостающие колонки в уже существующую базу."""
        cur = await self.db.execute("PRAGMA table_info(configs)")
        cols = {row["name"] for row in await cur.fetchall()}
        for col in ("transport", "security"):
            if col not in cols:
                await self.db.execute(f"ALTER TABLE configs ADD COLUMN {col} TEXT")

    async def close(self) -> None:
        if self._db is not None:
            await self._db.close()
            self._db = None

    @property
    def db(self) -> aiosqlite.Connection:
        if self._db is None:
            raise RuntimeError("База данных не подключена")
        return self._db

    # --- Пользователи ---
    async def get_user(self, tg_id: int) -> aiosqlite.Row | None:
        cur = await self.db.execute("SELECT * FROM users WHERE tg_id = ?", (tg_id,))
        return await cur.fetchone()

    async def get_user_by_token(self, token: str) -> aiosqlite.Row | None:
        cur = await self.db.execute("SELECT * FROM users WHERE sub_token = ?", (token,))
        return await cur.fetchone()

    async def upsert_user(self, tg_id: int, username: str | None, first_name: str | None) -> aiosqlite.Row:
        now = int(time.time())
        row = await self.get_user(tg_id)
        if row is None:
            await self.db.execute(
                "INSERT INTO users (tg_id, username, first_name, sub_token, created_at, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (tg_id, username, first_name, secrets.token_urlsafe(16), now, now),
            )
        else:
            await self.db.execute(
                "UPDATE users SET username = ?, first_name = ?, last_seen = ? WHERE tg_id = ?",
                (username, first_name, now, tg_id),
            )
        await self.db.commit()
        return await self.get_user(tg_id)

    async def set_pref(self, tg_id: int, *, proto: str | None = None, country: str | None = None) -> None:
        if proto is not None:
            await self.db.execute("UPDATE users SET proto_pref = ? WHERE tg_id = ?", (proto, tg_id))
        if country is not None:
            await self.db.execute("UPDATE users SET country_pref = ? WHERE tg_id = ?", (country, tg_id))
        await self.db.commit()

    # --- Конфиги ---
    async def upsert_configs(self, rows: list[dict]) -> None:
        if not rows:
            return
        await self.db.executemany(
            """
            INSERT INTO configs (link, proto, host, port, remark, country, country_name, transport, security)
            VALUES (:link, :proto, :host, :port, :remark, :country, :country_name, :transport, :security)
            ON CONFLICT(link) DO UPDATE SET
                remark = excluded.remark,
                country = excluded.country,
                country_name = excluded.country_name,
                transport = excluded.transport,
                security = excluded.security
            """,
            rows,
        )
        await self.db.commit()

    async def mark_checked(self, results: list[tuple[int, float | None, int, str]]) -> None:
        if not results:
            return
        await self.db.executemany(
            "UPDATE configs SET alive = ?, latency = ?, checked_at = ? WHERE link = ?",
            results,
        )
        await self.db.commit()

    async def pick_configs(self, *, proto: str = "any", country: str = "any",
                           limit: int, fresh_seconds: int) -> list[aiosqlite.Row]:
        """Только устойчивые к блокировке (Reality/XHTTP) конфиги, по наименьшему пингу."""
        sql = (
            "SELECT * FROM configs WHERE alive = 1 AND checked_at >= ?"
            " AND (LOWER(security) = 'reality' OR LOWER(transport) = 'xhttp')"
        )
        args: list = [int(time.time()) - fresh_seconds]
        if proto != "any":
            sql += " AND proto = ?"
            args.append(proto)
        if country != "any":
            sql += " AND country = ?"
            args.append(country)
        sql += " ORDER BY latency ASC LIMIT ?"
        args.append(limit)
        cur = await self.db.execute(sql, args)
        return list(await cur.fetchall())

    async def countries(self, fresh_seconds: int, min_count: int = 1) -> list[aiosqlite.Row]:
        """Страны, где есть живые устойчивые к блокировке серверы (Reality/XHTTP)."""
        cur = await self.db.execute(
            """
            SELECT country, country_name, COUNT(*) AS cnt
            FROM configs
            WHERE alive = 1 AND checked_at >= ? AND country != ''
              AND (LOWER(security) = 'reality' OR LOWER(transport) = 'xhttp')
            GROUP BY country
            HAVING cnt >= ?
            ORDER BY cnt DESC
            """,
            (int(time.time()) - fresh_seconds, min_count),
        )
        return await cur.fetchall()

    async def protocols(self, fresh_seconds: int) -> list[aiosqlite.Row]:
        """Протоколы, у которых есть живые устойчивые к блокировке серверы."""
        cur = await self.db.execute(
            """
            SELECT proto, COUNT(*) AS cnt
            FROM configs
            WHERE alive = 1 AND checked_at >= ?
              AND (LOWER(security) = 'reality' OR LOWER(transport) = 'xhttp')
            GROUP BY proto
            ORDER BY cnt DESC
            """,
            (int(time.time()) - fresh_seconds,),
        )
        return await cur.fetchall()

    async def stats(self) -> dict:
        cur = await self.db.execute("SELECT COUNT(*) AS n FROM configs")
        total = (await cur.fetchone())["n"]
        cur = await self.db.execute("SELECT COUNT(*) AS n FROM configs WHERE alive = 1")
        alive = (await cur.fetchone())["n"]
        cur = await self.db.execute("SELECT COUNT(*) AS n FROM users")
        users = (await cur.fetchone())["n"]
        return {"configs": total, "alive": alive, "users": users}
