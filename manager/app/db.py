"""SQLite storage: users, settings, activity log and background jobs."""
import sqlite3
import time
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY,
    username    TEXT UNIQUE NOT NULL,
    pw_hash     TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'admin',
    must_change INTEGER NOT NULL DEFAULT 0,
    created     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity (
    id       INTEGER PRIMARY KEY,
    ts       REAL NOT NULL,
    username TEXT,
    action   TEXT NOT NULL,
    detail   TEXT
);
CREATE TABLE IF NOT EXISTS jobs (
    id        INTEGER PRIMARY KEY,
    kind      TEXT NOT NULL,
    title     TEXT NOT NULL,
    state     TEXT NOT NULL,
    username  TEXT,
    created   REAL NOT NULL,
    started   REAL,
    finished  REAL,
    exit_code INTEGER,
    log_path  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS generators (
    id            INTEGER PRIMARY KEY,
    name          TEXT UNIQUE NOT NULL,
    hostname      TEXT UNIQUE NOT NULL,
    fortigate     TEXT NOT NULL DEFAULT '',
    mgmt_ip       TEXT UNIQUE NOT NULL,
    data_ip       TEXT UNIQUE NOT NULL,
    gateway       TEXT NOT NULL,
    dns           TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'new',
    version       TEXT NOT NULL DEFAULT '',
    last_check    TEXT NOT NULL DEFAULT '',   -- JSON list of check items
    last_check_at REAL,
    last_deploy   TEXT NOT NULL DEFAULT '',   -- JSON written by deploy.yml
    deployed_at   REAL,
    last_job_id   INTEGER,
    created       REAL NOT NULL,
    updated       REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS test_runs (
    id         INTEGER PRIMARY KEY,
    test_type  TEXT NOT NULL,
    title      TEXT NOT NULL,
    options    TEXT NOT NULL,              -- JSON: source, mode, groups
    item_count INTEGER NOT NULL,
    username   TEXT,
    state      TEXT NOT NULL,              -- running, done
    created    REAL NOT NULL,
    finished   REAL
);
CREATE TABLE IF NOT EXISTS test_run_generators (
    run_id       INTEGER NOT NULL,
    generator_id INTEGER NOT NULL,
    gen_name     TEXT NOT NULL,
    job_id       INTEGER,
    state        TEXT NOT NULL,            -- queued, running, succeeded, failed
    message      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, generator_id)
);
CREATE TABLE IF NOT EXISTS results (
    id           INTEGER PRIMARY KEY,
    run_id       INTEGER NOT NULL,
    generator_id INTEGER NOT NULL,
    gen_name     TEXT NOT NULL,
    test_type    TEXT NOT NULL,
    item         TEXT NOT NULL,            -- URL, file or application
    category_id  INTEGER,
    category     TEXT NOT NULL DEFAULT '',
    grp          TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    verdict      TEXT NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    http_code    INTEGER,
    time_ms      INTEGER,
    bytes        INTEGER,
    ts           REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS results_run ON results(run_id);
CREATE INDEX IF NOT EXISTS results_ts ON results(ts);
CREATE TABLE IF NOT EXISTS profiles (
    id        INTEGER PRIMARY KEY,
    name      TEXT UNIQUE NOT NULL,
    selection TEXT NOT NULL,               -- JSON, see profiles.py
    note      TEXT NOT NULL DEFAULT '',
    builtin   INTEGER NOT NULL DEFAULT 0,
    created   REAL NOT NULL,
    updated   REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS schedules (
    id            INTEGER PRIMARY KEY,
    name          TEXT UNIQUE NOT NULL,
    profile_id    INTEGER NOT NULL,
    generator_ids TEXT NOT NULL,           -- JSON list, or "all" for every ready generator
    every_min     INTEGER NOT NULL,
    window_start  TEXT NOT NULL DEFAULT '', -- HH:MM, empty = all day
    window_end    TEXT NOT NULL DEFAULT '',
    enabled       INTEGER NOT NULL DEFAULT 1,
    next_run_at   REAL,
    last_run_id   INTEGER,
    last_run_at   REAL,
    last_message  TEXT NOT NULL DEFAULT '',
    username      TEXT,
    created       REAL NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


@contextmanager
def session():
    conn = connect()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init() -> None:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    config.JOB_LOG_DIR.mkdir(parents=True, exist_ok=True)
    config.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    config.RUN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    with session() as conn:
        conn.executescript(SCHEMA)
        for key, value in config.DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (key, value))
        # Jobs cannot survive a restart; mark leftovers as failed.
        conn.execute(
            "UPDATE jobs SET state='failed', finished=? WHERE state IN ('queued', 'running')",
            (time.time(),),
        )
        _add_column(conn, "generators", "extra_ips", "TEXT NOT NULL DEFAULT ''")
        _add_column(conn, "generators", "data_subnet", "TEXT NOT NULL DEFAULT ''")   # '' = Settings default
        _add_column(conn, "results", "src_ip", "TEXT NOT NULL DEFAULT ''")
        _add_column(conn, "test_run_generators", "expected", "INTEGER")
        _add_column(conn, "test_run_generators", "sources", "INTEGER")
        _add_column(conn, "test_runs", "schedule_id", "INTEGER")
        # 0.8.0 default matched ordinary pages that say "has been blocked"; replace it if unchanged.
        conn.execute("UPDATE settings SET value=? WHERE key='block_page_text' AND value=?",
                     ("Web Page Blocked\nWeb Filter Violation", "Web Page Blocked\nWeb Filter Violation\nhas been blocked"))
        conn.execute(
            "UPDATE generators SET status='error' WHERE status IN ('checking', 'deploying')"
        )
        conn.execute("UPDATE test_run_generators SET state='failed', message='Interrupted by a restart' "
                     "WHERE state IN ('queued', 'running')")
        conn.execute("UPDATE test_runs SET state='done', finished=? WHERE state='running'", (time.time(),))


def get_settings() -> dict:
    with session() as conn:
        return {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM settings")}


def _add_column(conn, table: str, column: str, decl: str) -> None:
    """Add a column to an existing database (upgrades from older versions)."""
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def set_settings(**values: str) -> None:
    with session() as conn:
        conn.executemany(
            "INSERT INTO settings(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [(k, str(v)) for k, v in values.items()],
        )


def log_activity(username: str | None, action: str, detail: str = "") -> None:
    with session() as conn:
        conn.execute(
            "INSERT INTO activity(ts, username, action, detail) VALUES (?, ?, ?, ?)",
            (time.time(), username, action, detail),
        )
