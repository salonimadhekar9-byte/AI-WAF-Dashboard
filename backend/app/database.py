"""
database.py — SQLite database setup using aiosqlite.

Tables:
  - users            : admin accounts
  - security_events  : every inspected request record
  - alerts           : high-severity alerts
  - firewall_config  : key/value config store
  - audit_log        : admin actions audit trail

All SQL uses parameterized queries to prevent injection.
"""
import aiosqlite
import logging
from pathlib import Path
from app.config import BACKEND_DIR, settings

logger = logging.getLogger(__name__)


def resolve_database_path(database_url: str) -> str:
    """Resolve relative SQLite paths against the backend directory, not the process cwd."""
    path = Path(database_url)
    if not path.is_absolute():
        path = BACKEND_DIR / path
    return str(path)


DB_PATH = resolve_database_path(settings.database_url)


async def get_db() -> aiosqlite.Connection:
    """Dependency: yields an open aiosqlite connection."""
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row  # rows act like dicts
    try:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA foreign_keys=ON")
        yield db
    finally:
        await db.close()


async def init_db() -> None:
    """Create all tables and seed default firewall config."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA foreign_keys=ON")

        # ── Users ──────────────────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE,
                hashed_pw   TEXT    NOT NULL,
                role        TEXT    NOT NULL DEFAULT 'admin',
                created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
                last_login  TEXT
            )
        """)

        # ── Security Events ────────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id        TEXT    NOT NULL UNIQUE,
                timestamp       TEXT    NOT NULL,
                method          TEXT    NOT NULL,
                path            TEXT    NOT NULL,
                query_params    TEXT,
                content_type    TEXT,
                body_size       INTEGER DEFAULT 0,
                client_id       TEXT,
                threat_category TEXT,
                risk_score      INTEGER NOT NULL DEFAULT 0,
                severity        TEXT    NOT NULL DEFAULT 'low',
                detection_reason TEXT,
                decision        TEXT    NOT NULL,
                rule_triggered  TEXT,
                ml_score        REAL,
                waf_mode        TEXT    NOT NULL DEFAULT 'monitor'
            )
        """)
        await db.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_timestamp
            ON security_events(timestamp DESC)
        """)
        await db.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_severity
            ON security_events(severity)
        """)
        await db.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_decision
            ON security_events(decision)
        """)

        # ── Alerts ────────────────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id    TEXT    REFERENCES security_events(event_id),
                message     TEXT    NOT NULL,
                severity    TEXT    NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
            )
        """)

        # ── Firewall Config ────────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS firewall_config (
                key         TEXT PRIMARY KEY,
                value       TEXT NOT NULL,
                updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """)

        # ── Audit Log ──────────────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                actor       TEXT    NOT NULL,
                action      TEXT    NOT NULL,
                detail      TEXT,
                ip          TEXT,
                timestamp   TEXT    NOT NULL DEFAULT (datetime('now'))
            )
        """)

        # ── Blocked IPs ────────────────────────────────────────────────────
        await db.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip          TEXT    PRIMARY KEY,
                reason      TEXT,
                blocked_by  TEXT    NOT NULL DEFAULT 'admin',
                blocked_at  TEXT    NOT NULL DEFAULT (datetime('now'))
            )
        """)

        # Seed default firewall config values (skip if already present)
        defaults = [
            ("waf_mode",          settings.waf_mode),
            ("max_body_size",     str(settings.waf_max_body_size)),
            ("rate_limit",        str(settings.waf_rate_limit)),
            ("rate_window",       str(settings.waf_rate_window)),
            ("sqli_enabled",      "true"),
            ("xss_enabled",       "true"),
            ("path_traversal_enabled", "true"),
            ("cmdi_enabled",      "true"),
            ("ml_enabled",        "false"),
            ("ml_threshold",      "0.7"),
        ]
        for key, value in defaults:
            await db.execute(
                """INSERT OR IGNORE INTO firewall_config(key, value)
                   VALUES (?, ?)""",
                (key, value)
            )

        await db.commit()
    logger.info("Database initialised at %s", DB_PATH)
    await ensure_admin_user()


async def ensure_admin_user(
    username: str | None = None,
    password: str | None = None,
) -> bool:
    """
    Create the bootstrap admin account if it does not already exist.

    Returns True when a user is created, False when the username already exists.
    Never overwrites an existing password.
    """
    # Imported here to avoid a circular import with app.auth
    from app.auth import hash_password

    username = (username if username is not None else settings.admin_username).strip()
    password = password if password is not None else settings.admin_password

    if not username or not password:
        logger.warning("Admin bootstrap skipped because username or password is empty")
        return False

    if settings.environment == "production" and password == "changeme":
        logger.warning(
            "Refusing to seed the default development password in production. "
            "Set ADMIN_PASSWORD or run init_db.py with a strong password."
        )
        return False

    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ) as cur:
            existing = await cur.fetchone()

        if existing:
            logger.info("Admin user already exists; password was not changed")
            return False

        hashed = hash_password(password)
        await db.execute(
            "INSERT INTO users(username, hashed_pw, role) VALUES(?, ?, ?)",
            (username, hashed, "admin"),
        )
        await db.commit()

    logger.info("Created missing admin user '%s'", username)
    return True
