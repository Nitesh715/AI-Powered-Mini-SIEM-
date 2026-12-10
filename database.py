"""SQLite database setup and connection lifecycle helpers."""

from contextlib import contextmanager
import sqlite3
from pathlib import Path
from flask import current_app, g, has_app_context

DB_PATH = Path(__file__).resolve().parent / "siem.db"


def _resolve_db_path(db_path=None):
    if db_path is not None:
        return Path(db_path)
    if has_app_context() and current_app.config.get("DB_PATH"):
        return Path(current_app.config["DB_PATH"])
    return DB_PATH


def _connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    """Return a request-scoped SQLite connection inside Flask, or a new connection outside."""
    path = _resolve_db_path()
    if has_app_context():
        conn = g.get("_siem_db")
        if conn is None:
            conn = _connect(path)
            g._siem_db = conn
        return conn
    return _connect(path)


@contextmanager
def db_session():
    """Yield a SQLite connection and close it when outside a Flask request context."""
    if has_app_context():
        yield get_db()
        return
    conn = _connect(_resolve_db_path())
    try:
        yield conn
    finally:
        conn.close()


def close_db(_exc=None):
    """Close the request-scoped SQLite connection at app context teardown."""
    conn = g.pop("_siem_db", None)
    if conn is not None:
        conn.close()


def init_app(app):
    """Register database teardown cleanup on the Flask application."""
    app.teardown_appcontext(close_db)


def _ensure_column(db, table, column, definition):
    cols = {row["name"] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db(db_path=None):
    """Initialize tables, migrate columns if needed, and create query indexes."""
    path = _resolve_db_path(db_path)
    conn = _connect(path)
    try:
        conn.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL,
            event_type TEXT NOT NULL,
            username TEXT DEFAULT '',
            source_ip TEXT DEFAULT '',
            details TEXT DEFAULT '',
            risk_score INTEGER DEFAULT 0,
            anomaly_score INTEGER DEFAULT 0
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            severity TEXT NOT NULL,
            reason TEXT NOT NULL,
            mitre_ids TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            acknowledged_at TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
        )""")
        _ensure_column(conn, "events", "anomaly_score", "INTEGER DEFAULT 0")
        _ensure_column(conn, "alerts", "mitre_ids", "TEXT DEFAULT ''")
        _ensure_column(conn, "alerts", "remediation", "TEXT DEFAULT ''")
        _ensure_column(conn, "alerts", "acknowledged_at", "TEXT DEFAULT ''")
        _ensure_column(conn, "alerts", "notes", "TEXT DEFAULT ''")

        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_username ON events(username)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_event_id ON alerts(event_id)")
        conn.commit()
    finally:
        conn.close()
