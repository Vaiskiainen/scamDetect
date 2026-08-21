
import logging
from typing import Any

import aiosqlite

logger = logging.getLogger("scam_detect.database")

_MIGRATIONS: list[tuple[int, str]] = [
    (1, """
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY
        );

        CREATE TABLE IF NOT EXISTS guild_settings (
            guild_id          INTEGER PRIMARY KEY,
            log_channel_id    INTEGER DEFAULT 0,
            auto_delete       INTEGER DEFAULT 1,
            timeout_duration  INTEGER DEFAULT 0,
            spam_threshold    INTEGER DEFAULT 5,
            spam_interval     INTEGER DEFAULT 5
        );

        CREATE TABLE IF NOT EXISTS blocklist_domains (
            guild_id  INTEGER,
            domain    TEXT,
            PRIMARY KEY (guild_id, domain)
        );

        CREATE TABLE IF NOT EXISTS blocklist_keywords (
            guild_id  INTEGER,
            keyword   TEXT,
            PRIMARY KEY (guild_id, keyword)
        );

        CREATE TABLE IF NOT EXISTS allowlist_domains (
            guild_id  INTEGER,
            domain    TEXT,
            PRIMARY KEY (guild_id, domain)
        );

        CREATE TABLE IF NOT EXISTS incidents (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            guild_id        INTEGER,
            user_id         INTEGER,
            user_tag        TEXT,
            message_content TEXT,
            reason          TEXT,
            action_taken    TEXT,
            timestamp       DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """),
]

_ALLOWED_SETTING_KEYS = frozenset({
    "log_channel_id",
    "auto_delete",
    "timeout_duration",
    "spam_threshold",
    "spam_interval",
})


class Database:
    def __init__(self, db_path: str = "bot_data.db") -> None:
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        """Open the connection, apply any pending migrations, and return."""
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._conn.execute("PRAGMA foreign_keys=ON")
        await self._migrate()
        logger.info("Database ready: %s", self.db_path)

    async def close(self) -> None:
        if self._conn:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database.init() must be called before using the database.")
        return self._conn

    async def _migrate(self) -> None:
        # Bootstrap the version table if it doesn't exist yet.
        await self.conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY)"
        )
        await self.conn.commit()

        async with self.conn.execute("SELECT MAX(version) FROM schema_version") as cur:
            row = await cur.fetchone()
        current_version: int = row[0] or 0

        pending = [(v, sql) for v, sql in _MIGRATIONS if v > current_version]
        if not pending:
            return

        for version, sql in pending:
            logger.info("Applying DB migration v%d…", version)
            for statement in filter(None, (s.strip() for s in sql.split(";"))):
                await self.conn.execute(statement)
            await self.conn.execute(
                "INSERT OR REPLACE INTO schema_version (version) VALUES (?)", (version,)
            )
            await self.conn.commit()

        logger.info("Database schema is up to date (v%d).", pending[-1][0])


    async def get_settings(self, guild_id: int) -> dict[str, Any]:
        async with self.conn.execute(
            "SELECT * FROM guild_settings WHERE guild_id = ?", (guild_id,)
        ) as cur:
            row = await cur.fetchone()

        if row:
            return dict(row)

        await self.conn.execute(
            "INSERT OR IGNORE INTO guild_settings (guild_id) VALUES (?)", (guild_id,)
        )
        await self.conn.commit()

        async with self.conn.execute(
            "SELECT * FROM guild_settings WHERE guild_id = ?", (guild_id,)
        ) as cur:
            return dict(await cur.fetchone())

    async def update_setting(self, guild_id: int, key: str, value: Any) -> None:
        if key not in _ALLOWED_SETTING_KEYS:
            raise ValueError(f"Invalid settings key: {key!r}")

        await self.conn.execute(
            "INSERT OR IGNORE INTO guild_settings (guild_id) VALUES (?)", (guild_id,)
        )
        # Key is validated against a whitelist above — safe to interpolate.
        await self.conn.execute(
            f"UPDATE guild_settings SET {key} = ? WHERE guild_id = ?", (value, guild_id)
        )
        await self.conn.commit()

    async def add_blocklist_domain(self, guild_id: int, domain: str) -> bool:
        try:
            await self.conn.execute(
                "INSERT INTO blocklist_domains (guild_id, domain) VALUES (?, ?)",
                (guild_id, domain.lower().strip()),
            )
            await self.conn.commit()
            return True
        except aiosqlite.IntegrityError:
            return False

    async def remove_blocklist_domain(self, guild_id: int, domain: str) -> bool:
        async with self.conn.execute(
            "DELETE FROM blocklist_domains WHERE guild_id = ? AND domain = ?",
            (guild_id, domain.lower().strip()),
        ) as cur:
            affected = cur.rowcount
        await self.conn.commit()
        return affected > 0

    async def get_blocklist_domains(self, guild_id: int) -> list[str]:
        async with self.conn.execute(
            "SELECT domain FROM blocklist_domains WHERE guild_id = ?", (guild_id,)
        ) as cur:
            return [row[0] for row in await cur.fetchall()]

    async def add_blocklist_keyword(self, guild_id: int, keyword: str) -> bool:
        try:
            await self.conn.execute(
                "INSERT INTO blocklist_keywords (guild_id, keyword) VALUES (?, ?)",
                (guild_id, keyword.lower().strip()),
            )
            await self.conn.commit()
            return True
        except aiosqlite.IntegrityError:
            return False

    async def remove_blocklist_keyword(self, guild_id: int, keyword: str) -> bool:
        async with self.conn.execute(
            "DELETE FROM blocklist_keywords WHERE guild_id = ? AND keyword = ?",
            (guild_id, keyword.lower().strip()),
        ) as cur:
            affected = cur.rowcount
        await self.conn.commit()
        return affected > 0

    async def get_blocklist_keywords(self, guild_id: int) -> list[str]:
        async with self.conn.execute(
            "SELECT keyword FROM blocklist_keywords WHERE guild_id = ?", (guild_id,)
        ) as cur:
            return [row[0] for row in await cur.fetchall()]
        
    async def add_allowlist_domain(self, guild_id: int, domain: str) -> bool:
        try:
            await self.conn.execute(
                "INSERT INTO allowlist_domains (guild_id, domain) VALUES (?, ?)",
                (guild_id, domain.lower().strip()),
            )
            await self.conn.commit()
            return True
        except aiosqlite.IntegrityError:
            return False

    async def remove_allowlist_domain(self, guild_id: int, domain: str) -> bool:
        async with self.conn.execute(
            "DELETE FROM allowlist_domains WHERE guild_id = ? AND domain = ?",
            (guild_id, domain.lower().strip()),
        ) as cur:
            affected = cur.rowcount
        await self.conn.commit()
        return affected > 0

    async def get_allowlist_domains(self, guild_id: int) -> list[str]:
        async with self.conn.execute(
            "SELECT domain FROM allowlist_domains WHERE guild_id = ?", (guild_id,)
        ) as cur:
            return [row[0] for row in await cur.fetchall()]

    async def log_incident(
        self,
        guild_id: int,
        user_id: int,
        user_tag: str,
        message_content: str,
        reason: str,
        action_taken: str,
    ) -> None:
        await self.conn.execute(
            """
            INSERT INTO incidents
                (guild_id, user_id, user_tag, message_content, reason, action_taken)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (guild_id, user_id, user_tag, message_content, reason, action_taken),
        )
        await self.conn.commit()

    async def get_incident_stats(self, guild_id: int) -> dict[str, Any]:
        async with self.conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE guild_id = ?", (guild_id,)
        ) as cur:
            total: int = (await cur.fetchone())[0]

        async with self.conn.execute(
            """
            SELECT reason, COUNT(*) AS count
            FROM incidents
            WHERE guild_id = ?
            GROUP BY reason
            ORDER BY count DESC
            """,
            (guild_id,),
        ) as cur:
            by_reason = {row[0]: row[1] for row in await cur.fetchall()}

        async with self.conn.execute(
            """
            SELECT user_tag, COUNT(*) AS count
            FROM incidents
            WHERE guild_id = ?
            GROUP BY user_id
            ORDER BY count DESC
            LIMIT 5
            """,
            (guild_id,),
        ) as cur:
            top_offenders = [{"user": row[0], "count": row[1]} for row in await cur.fetchall()]

        return {"total": total, "by_reason": by_reason, "top_offenders": top_offenders}
