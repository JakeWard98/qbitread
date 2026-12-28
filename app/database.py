import logging
import os
import sqlite3
import time
from contextlib import asynccontextmanager

import aiosqlite

from app.auth.security import new_token_version
from app.config import settings

logger = logging.getLogger(__name__)

db_path = settings.DATABASE_PATH
os.makedirs(os.path.dirname(db_path), mode=0o700, exist_ok=True)

CREATE_USERS_TABLE = """\
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(128) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    created_at DATETIME,
    password_meets_policy BOOLEAN NOT NULL DEFAULT 1,
    token_version VARCHAR(64) NOT NULL DEFAULT ''
)
"""

CREATE_APP_SETTINGS_TABLE = """\
CREATE TABLE IF NOT EXISTS app_settings (
    key VARCHAR(50) PRIMARY KEY,
    value TEXT NOT NULL
)
"""

# Session tokens revoked by logout, kept only until they would have expired.
CREATE_REVOKED_TOKENS_TABLE = """\
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti VARCHAR(64) PRIMARY KEY,
    expires_at INTEGER NOT NULL
)
"""


# SQLite's FTS5 full-text extension keeps having memory-safety bugs that can
# run code (CVE-2026-119373, CVE-2026-119374, CVE-2026-154739, CVE-2026-154740,
# CVE-2026-159452; CVSS 4.0 8.5). Debian has no fixed libsqlite3 yet, and
# qbitread never uses full-text search. Reaching FTS5 code needs a virtual
# table, which an attacker gets either by running SQL (CREATE VIRTUAL TABLE,
# ATTACH, or writing the schema or raw pages) or by planting a crafted
# database file. Every connection blocks both ways in.
_DENIED_ACTIONS = frozenset({
    sqlite3.SQLITE_CREATE_VTABLE,
    sqlite3.SQLITE_DROP_VTABLE,
    sqlite3.SQLITE_ATTACH,
    sqlite3.SQLITE_DETACH,
})


def _authorizer(action, _arg1, _arg2, _db_name, _source):
    return sqlite3.SQLITE_DENY if action in _DENIED_ACTIONS else sqlite3.SQLITE_OK


def _pragma_only(action, _arg1, _arg2, _db_name, _source):
    return sqlite3.SQLITE_OK if action == sqlite3.SQLITE_PRAGMA else sqlite3.SQLITE_DENY


class _HardenedConnection(sqlite3.Connection):
    """A sqlite3 connection that cannot reach virtual-table code.

    DEFENSIVE blocks writable_schema and writes to sqlite_dbpage and shadow
    tables, and TRUSTED_SCHEMA off stops a view or trigger from running unsafe
    functions. A database that already holds a virtual table is refused,
    without connecting to it: qbitread never creates one, so the file has been
    tampered with.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        try:
            self.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
            self.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
            # table_list compiles a SELECT on any table whose columns are not
            # yet known, and for a virtual table that runs the module's
            # connect code (FTS5 reads its config) before the check below can
            # refuse it. Allow nothing but the pragma itself while it runs; the
            # table type comes from the parsed schema either way.
            self.set_authorizer(_pragma_only)
            if any(row[2] == "virtual" for row in self.execute("PRAGMA table_list")):
                raise sqlite3.DatabaseError(
                    "database contains a virtual table, which qbitread never "
                    "creates; refusing to open it"
                )
            self.set_authorizer(_authorizer)
        except BaseException:
            self.close()
            raise


def _connect():
    # aiosqlite builds the connection in its worker thread, through `factory`.
    return aiosqlite.connect(db_path, factory=_HardenedConnection)


@asynccontextmanager
async def get_connection():
    async with _connect() as conn:
        conn.row_factory = aiosqlite.Row
        yield conn


async def get_db():
    async with _connect() as conn:
        conn.row_factory = aiosqlite.Row
        yield conn


async def _migrate_is_admin_to_role(conn):
    """Migrate old is_admin boolean column to role string column via table rebuild."""
    cursor = await conn.execute("PRAGMA table_info(users)")
    columns = {row[1] for row in await cursor.fetchall()}

    if "is_admin" not in columns or "role" in columns:
        return

    logger.info("Migrating users table: is_admin -> role")
    await conn.execute(
        "CREATE TABLE users_new ("
        "  id INTEGER PRIMARY KEY,"
        "  username VARCHAR(50) NOT NULL UNIQUE,"
        "  password VARCHAR(128) NOT NULL,"
        "  role VARCHAR(20) NOT NULL DEFAULT 'user',"
        "  created_at DATETIME"
        ")"
    )
    await conn.execute(
        "INSERT INTO users_new (id, username, password, role, created_at) "
        "SELECT id, username, password, "
        "  CASE WHEN is_admin = 1 THEN 'admin' ELSE 'user' END, "
        "  created_at "
        "FROM users"
    )
    await conn.execute("DROP TABLE users")
    await conn.execute("ALTER TABLE users_new RENAME TO users")
    logger.info("Users table migration complete")


async def _migrate_manager_to_monitor(conn):
    """Rename legacy 'manager' role to 'monitor'."""
    cursor = await conn.execute("SELECT COUNT(*) FROM users WHERE role='manager'")
    count = (await cursor.fetchone())[0]
    if count == 0:
        return
    logger.info("Migrating %d user(s) from role 'manager' to 'monitor'", count)
    await conn.execute("UPDATE users SET role='monitor' WHERE role='manager'")


async def _migrate_add_password_meets_policy(conn):
    """Add password_meets_policy column to existing users table."""
    cursor = await conn.execute("PRAGMA table_info(users)")
    columns = {row[1] for row in await cursor.fetchall()}

    if "password_meets_policy" in columns:
        return

    logger.info("Adding password_meets_policy column to users table")
    await conn.execute(
        "ALTER TABLE users ADD COLUMN password_meets_policy BOOLEAN NOT NULL DEFAULT 0"
    )
    logger.info("password_meets_policy column added (existing users default to 0)")


async def _migrate_add_token_version(conn):
    """Add the per-user token_version column and give every user without one a
    random value. Tokens issued before this column existed carry no version and
    stop validating, so every user signs in once after the upgrade."""
    cursor = await conn.execute("PRAGMA table_info(users)")
    columns = {row[1] for row in await cursor.fetchall()}
    if "token_version" not in columns:
        logger.info("Adding token_version column to users table")
        await conn.execute(
            "ALTER TABLE users ADD COLUMN token_version VARCHAR(64) NOT NULL DEFAULT ''"
        )
    cursor = await conn.execute("SELECT id FROM users WHERE token_version = ''")
    for row in await cursor.fetchall():
        await conn.execute(
            "UPDATE users SET token_version = ? WHERE id = ?", (new_token_version(), row[0])
        )


async def _migrate_add_app_settings(conn):
    """Create app_settings table and seed refresh_rate from env/default on first run."""
    await conn.execute(CREATE_APP_SETTINGS_TABLE)
    await conn.execute(
        "INSERT OR IGNORE INTO app_settings (key, value) VALUES ('refresh_rate', ?)",
        (str(settings.REFRESH_RATE),),
    )


async def init_db():
    new_db = not os.path.exists(db_path)
    async with _connect() as conn:
        if new_db:
            # The DB holds bcrypt hashes: create it owner-only. SQLite gives
            # its journal/WAL files the same mode as the DB file. Existing
            # DBs are left as they are, in case operators rely on the mode.
            try:
                os.chmod(db_path, 0o600)
            except OSError as exc:
                logger.warning("Could not restrict permissions on %s: %s", db_path, exc)
        conn.row_factory = aiosqlite.Row
        # Check if users table exists before running migrations
        cursor = await conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
        )
        if await cursor.fetchone() is not None:
            await _migrate_is_admin_to_role(conn)
            await _migrate_add_password_meets_policy(conn)
            await _migrate_manager_to_monitor(conn)
        await conn.execute(CREATE_USERS_TABLE)
        await _migrate_add_token_version(conn)
        await _migrate_add_app_settings(conn)
        await conn.execute(CREATE_REVOKED_TOKENS_TABLE)
        await conn.execute("DELETE FROM revoked_tokens WHERE expires_at <= ?", (int(time.time()),))
        await conn.commit()
