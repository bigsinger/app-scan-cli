from __future__ import annotations
from pathlib import Path
import sqlite3


SCHEMA_SQL = """
-- Rules tables
CREATE TABLE IF NOT EXISTS sdk_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    label       TEXT NOT NULL,
    match_type  INTEGER NOT NULL,
    is_regex    INTEGER NOT NULL DEFAULT 0,
    regex_name  TEXT,
    category    TEXT,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_sdk_rules_name ON sdk_rules(name);
CREATE INDEX IF NOT EXISTS idx_sdk_rules_type ON sdk_rules(match_type);

CREATE TABLE IF NOT EXISTS app_type_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    app_type        TEXT NOT NULL,
    feature_type    TEXT NOT NULL,
    feature_value   TEXT NOT NULL,
    is_regex        INTEGER NOT NULL DEFAULT 0,
    confidence      REAL NOT NULL DEFAULT 0.5,
    description     TEXT,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_app_type_rules_type ON app_type_rules(app_type);

CREATE TABLE IF NOT EXISTS feature_rules (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    feature_type    TEXT NOT NULL,
    feature_name    TEXT NOT NULL,
    match_type      TEXT NOT NULL,
    match_value     TEXT NOT NULL,
    is_regex        INTEGER NOT NULL DEFAULT 0,
    description     TEXT,
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at      TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_feature_rules_type ON feature_rules(feature_type);

-- Scan result tables
CREATE TABLE IF NOT EXISTS scan_jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT NOT NULL UNIQUE,
    target      TEXT NOT NULL,
    target_type TEXT,
    file_hash   TEXT,
    file_size   INTEGER,
    app_type    TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    started_at  TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT,
    options_json TEXT,
    summary_json TEXT,
    error       TEXT
);

CREATE TABLE IF NOT EXISTS scan_sections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT NOT NULL,
    section_id  TEXT NOT NULL,
    section_name TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    result_path TEXT,
    item_count  INTEGER DEFAULT 0,
    started_at  TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT
);

-- Sync metadata
CREATE TABLE IF NOT EXISTS sync_metadata (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source      TEXT NOT NULL UNIQUE,
    version     TEXT,
    etag        TEXT,
    last_synced TEXT,
    record_count INTEGER DEFAULT 0
);
"""


def init_database(db_path: str | Path) -> sqlite3.Connection:
    """Initialize database with all tables."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript("PRAGMA journal_mode=DELETE;")
    conn.executescript("PRAGMA foreign_keys=ON;")
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    return conn


def run_migrations(conn: sqlite3.Connection):
    """Future migration support — placeholder."""
    pass
