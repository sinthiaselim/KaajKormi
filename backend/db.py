"""Database layer supporting MySQL (primary) and SQLite (fallback/test mode).

Environment variables:
- DB_ENGINE: 'auto' (default), 'mysql', or 'sqlite'
- DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME (MySQL settings)
- SQLITE_PATH (default: backend/kaajkormi.db)
"""

import os
import re
import sqlite3
from datetime import datetime

try:
    import mysql.connector
    from mysql.connector import Error as MySQLError
except ImportError:
    mysql = None
    MySQLError = Exception

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_ENGINE_ENV = os.environ.get("DB_ENGINE", "auto").lower()
DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_PORT = int(os.environ.get("DB_PORT", "3306"))
DB_USER = os.environ.get("DB_USER", "root")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_NAME = os.environ.get("DB_NAME", "kaajkormi_db")
SQLITE_PATH = os.environ.get("SQLITE_PATH", os.path.join(BASE_DIR, "kaajkormi.db"))

_ACTIVE_ENGINE = None

SQLITE_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS encryption_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT NOT NULL UNIQUE,
    algorithm TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    encrypted_by_algorithm TEXT NOT NULL,
    public_key TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    created_by INTEGER NULL,
    created_at TEXT NOT NULL,
    rotated_at TEXT NULL,
    integrity_tag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    email_lookup_hash TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('customer', 'worker', 'admin')),
    phone TEXT,
    address TEXT,
    loyalty_points INTEGER DEFAULT 0,
    encrypted_totp_secret TEXT NULL,
    is_active INTEGER DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NULL,
    integrity_tag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE,
    rsa_public_key TEXT NOT NULL,
    encrypted_rsa_private_key TEXT NOT NULL,
    rsa_fingerprint TEXT NOT NULL,
    ecc_public_key TEXT NOT NULL,
    encrypted_ecc_private_key TEXT NOT NULL,
    ecc_fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS workers (
    user_id INTEGER PRIMARY KEY,
    job_category TEXT NOT NULL,
    wage REAL NOT NULL,
    experience INTEGER DEFAULT 0,
    skills TEXT,
    availability INTEGER DEFAULT 1,
    rating_avg REAL DEFAULT 0.00,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    key_id TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NULL,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    worker_id INTEGER NOT NULL,
    status TEXT DEFAULT 'pending',
    request_date TEXT DEFAULT CURRENT_TIMESTAMP,
    scheduled_date TEXT NULL,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (customer_id) REFERENCES users(id),
    FOREIGN KEY (worker_id) REFERENCES workers(user_id)
);

CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL,
    amount_paid REAL NOT NULL,
    payment_method TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    sender_name TEXT,
    sender_number TEXT,
    transaction_id TEXT,
    payment_date TEXT DEFAULT CURRENT_TIMESTAMP,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (request_id) REFERENCES requests(id)
);

CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL,
    rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
    comment TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (request_id) REFERENCES requests(id)
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER NOT NULL,
    receiver_id INTEGER NOT NULL,
    message TEXT,
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (sender_id) REFERENCES users(id),
    FOREIGN KEY (receiver_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS two_factor_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    otp_salt TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    encrypted_otp TEXT NOT NULL,
    attempts INTEGER DEFAULT 0,
    expires_at TEXT NOT NULL,
    used INTEGER DEFAULT 0,
    ip_address_hash TEXT,
    browser_hash TEXT,
    created_at TEXT NOT NULL,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    ip_address_hash TEXT NOT NULL,
    browser_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_activity TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    is_revoked INTEGER DEFAULT 0,
    integrity_tag TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER NULL,
    event_type TEXT NOT NULL,
    target TEXT,
    encrypted_details TEXT,
    ip_address_hash TEXT,
    previous_integrity_tag TEXT NOT NULL,
    created_at TEXT NOT NULL,
    integrity_tag TEXT NOT NULL
);
"""


def _convert_params_to_sqlite(sql: str) -> str:
    # Replace MySQL %s placeholders with SQLite ? placeholders
    return sql.replace("%s", "?")


def _parse_dt_if_str(row_dict: dict) -> dict:
    for key in ("created_at", "timestamp", "request_date", "payment_date", "scheduled_date"):
        val = row_dict.get(key)
        if isinstance(val, str) and re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", val):
            try:
                row_dict[key] = datetime.strptime(val[:19], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                pass
    return row_dict


class SQLiteCursorWrapper:
    """Thin wrapper matching mysql-connector cursor(dictionary=True) behavior."""

    def __init__(self, raw_cursor, dictionary: bool = False):
        self._cur = raw_cursor
        self._dict = dictionary

    def execute(self, sql: str, params=()):
        q = _convert_params_to_sqlite(sql)
        if params is None:
            params = ()
        return self._cur.execute(q, params)

    def _convert_row(self, row):
        if row is None:
            return None
        if self._dict:
            cols = [d[0] for d in self._cur.description]
            return _parse_dt_if_str(dict(zip(cols, row)))
        return tuple(row)

    def fetchone(self):
        return self._convert_row(self._cur.fetchone())

    def fetchall(self):
        return [self._convert_row(r) for r in self._cur.fetchall()]

    @property
    def lastrowid(self):
        return self._cur.lastrowid

    @property
    def rowcount(self):
        return self._cur.rowcount

    def close(self):
        self._cur.close()


class SQLiteConnectionWrapper:
    """Thin wrapper matching mysql-connector connection API."""

    engine = "sqlite"

    def __init__(self, raw_conn):
        self._conn = raw_conn

    def cursor(self, dictionary: bool = False):
        return SQLiteCursorWrapper(self._conn.cursor(), dictionary=dictionary)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def is_connected(self):
        return self._conn is not None

    def close(self):
        self._conn.close()


class MySQLConnectionWrapper:
    engine = "mysql"

    def __init__(self, raw_conn):
        self._conn = raw_conn

    def cursor(self, dictionary: bool = False):
        return self._conn.cursor(dictionary=dictionary)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def is_connected(self):
        return self._conn.is_connected()

    def close(self):
        self._conn.close()


def _try_mysql():
    if mysql is None:
        return None
    try:
        conn = mysql.connector.connect(
            host=DB_HOST,
            port=DB_PORT,
            user=DB_USER,
            password=DB_PASSWORD,
            database=DB_NAME,
            connection_timeout=3,
        )
        return MySQLConnectionWrapper(conn)
    except Exception:
        return None


def _connect_sqlite():
    os.makedirs(os.path.dirname(os.path.abspath(SQLITE_PATH)), exist_ok=True)
    raw = sqlite3.connect(SQLITE_PATH, timeout=15)
    raw.execute("PRAGMA foreign_keys = ON;")
    return SQLiteConnectionWrapper(raw)


def get_active_engine() -> str:
    global _ACTIVE_ENGINE
    if _ACTIVE_ENGINE is None:
        conn = get_db_connection()
        if conn:
            conn.close()
    return _ACTIVE_ENGINE or "sqlite"


def get_db_connection():
    """Establish a connection to MySQL or SQLite (when DB_ENGINE=sqlite or auto fallback)."""
    global _ACTIVE_ENGINE
    engine_pref = os.environ.get("DB_ENGINE", DB_ENGINE_ENV).lower()

    if engine_pref == "sqlite":
        _ACTIVE_ENGINE = "sqlite"
        return _connect_sqlite()

    if engine_pref == "mysql":
        conn = _try_mysql()
        if conn is None:
            print(f"Error connecting to MySQL at {DB_HOST}:{DB_PORT}/{DB_NAME}")
            return None
        _ACTIVE_ENGINE = "mysql"
        return conn

    # Auto mode: prefer MySQL if reachable; fall back cleanly to SQLite
    if _ACTIVE_ENGINE != "sqlite":
        conn = _try_mysql()
        if conn is not None:
            _ACTIVE_ENGINE = "mysql"
            return conn
        print(f"[DB] MySQL not reachable at {DB_HOST}:{DB_PORT}; using local SQLite database at {SQLITE_PATH}")
    _ACTIVE_ENGINE = "sqlite"
    return _connect_sqlite()


def init_db():
    """Initialize database schema on the active engine."""
    engine_pref = os.environ.get("DB_ENGINE", DB_ENGINE_ENV).lower()
    if engine_pref != "sqlite" and mysql is not None:
        try:
            raw = mysql.connector.connect(
                host=DB_HOST, port=DB_PORT, user=DB_USER, password=DB_PASSWORD, connection_timeout=3
            )
            cur = raw.cursor()
            cur.execute(f"CREATE DATABASE IF NOT EXISTS {DB_NAME}")
            raw.commit()
            cur.close()
            raw.close()
            print(f"[DB] MySQL database '{DB_NAME}' verified.")
        except Exception as e:
            if engine_pref == "mysql":
                print(f"[DB] Error creating MySQL database: {e}")
                return

    conn = get_db_connection()
    if conn is None:
        print("[DB] Could not connect to database to initialize schema.")
        return

    try:
        if conn.engine == "sqlite":
            conn._conn.executescript(SQLITE_SCHEMA)
            conn.commit()
            print(f"[DB] SQLite schema initialized at {SQLITE_PATH}.")
        else:
            schema_path = os.path.join(BASE_DIR, "schema.sql")
            with open(schema_path, "r", encoding="utf-8") as f:
                schema = f.read()
            cur = conn.cursor()
            for command in schema.split(";"):
                lines = [ln for ln in command.splitlines() if ln.strip() and not ln.strip().startswith("--")]
                stmt = "\n".join(lines).strip()
                if stmt:
                    cur.execute(stmt)
            conn.commit()
            cur.close()
            print("[DB] MySQL schema initialized.")
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
