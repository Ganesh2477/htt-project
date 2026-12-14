from datetime import datetime
from pathlib import Path
import sqlite3
import psycopg
from psycopg.rows import dict_row
from config import Config

_ACTIVE_ENGINE = None

SQLITE_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'SOC Analyst',
  is_active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_username ON users (username);

CREATE TABLE IF NOT EXISTS threats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  indicator TEXT NOT NULL,
  indicator_type TEXT NOT NULL DEFAULT 'IP' CHECK (indicator_type IN ('IP', 'URL', 'Domain', 'Hash')),
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'Medium' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  confidence INTEGER NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
  country_code TEXT DEFAULT 'XX',
  country TEXT DEFAULT 'Unknown',
  description TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'Simulated Demo Feed',
  is_simulated INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Blocked', 'Mitigated')),
  created_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  detected_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_threats_severity ON threats (severity);
CREATE INDEX IF NOT EXISTS idx_threats_type ON threats (indicator_type);
CREATE INDEX IF NOT EXISTS idx_threats_detected ON threats (detected_at);
CREATE INDEX IF NOT EXISTS idx_threats_indicator ON threats (indicator);

CREATE TABLE IF NOT EXISTS ip_analysis (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  ip_address TEXT NOT NULL,
  ip_version TEXT NOT NULL DEFAULT 'IPv4',
  is_private INTEGER NOT NULL DEFAULT 0,
  country_code TEXT DEFAULT NULL,
  country TEXT DEFAULT NULL,
  isp TEXT DEFAULT NULL,
  asn TEXT DEFAULT NULL,
  classification TEXT NOT NULL,
  confidence_score INTEGER NOT NULL DEFAULT 0,
  confidence_available INTEGER NOT NULL DEFAULT 0,
  reports_count INTEGER NOT NULL DEFAULT 0,
  malicious_votes INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL,
  api_source TEXT NOT NULL,
  is_simulated INTEGER NOT NULL DEFAULT 1,
  raw_evidence TEXT NULL,
  analyzed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ip_address ON ip_analysis (ip_address);
CREATE INDEX IF NOT EXISTS idx_ip_analyzed_at ON ip_analysis (analyzed_at);

CREATE TABLE IF NOT EXISTS url_analysis (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  url TEXT NOT NULL,
  scheme TEXT NOT NULL,
  domain TEXT NOT NULL,
  tld TEXT DEFAULT NULL,
  classification TEXT NOT NULL DEFAULT 'Unknown'
    CHECK (classification IN ('Safe (no known threat found)', 'Suspicious', 'Malicious', 'Unknown')),
  risk_score INTEGER NOT NULL DEFAULT 0,
  phishing_detected INTEGER NOT NULL DEFAULT 0,
  findings_json TEXT NULL,
  api_source TEXT NOT NULL,
  is_simulated INTEGER NOT NULL DEFAULT 1,
  analyzed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_url_domain ON url_analysis (domain);
CREATE INDEX IF NOT EXISTS idx_url_analyzed_at ON url_analysis (analyzed_at);

CREATE TABLE IF NOT EXISTS security_alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  threat_id INTEGER NULL REFERENCES threats(id) ON DELETE SET NULL,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'Suspicious IP'
    CHECK (category IN (
      'Suspicious IP',
      'Malicious URL',
      'Phishing Activity',
      'Unusual Network Activity',
      'Potential Security Incident'
    )),
  severity TEXT NOT NULL DEFAULT 'Medium' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  status TEXT NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'Acknowledged', 'Resolved')),
  description TEXT NOT NULL,
  acknowledged_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  acknowledged_at TEXT NULL DEFAULT NULL,
  resolved_at TEXT NULL DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts (status);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON security_alerts (category);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON security_alerts (created_at);

CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  alert_id INTEGER NULL REFERENCES security_alerts(id) ON DELETE SET NULL,
  created_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  assigned_to INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'High' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
  status TEXT NOT NULL DEFAULT 'New' CHECK (status IN ('New', 'Investigating', 'Resolved', 'Closed')),
  description TEXT NOT NULL,
  investigation_notes_json TEXT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents (created_at);

CREATE TABLE IF NOT EXISTS threat_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  threat_id INTEGER NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
  changed_by INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  event_type TEXT NOT NULL,
  previous_severity TEXT DEFAULT NULL,
  new_severity TEXT DEFAULT NULL,
  previous_status TEXT DEFAULT NULL,
  new_status TEXT DEFAULT NULL,
  details TEXT NOT NULL,
  recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_history_threat_id ON threat_history (threat_id);
CREATE INDEX IF NOT EXISTS idx_history_recorded ON threat_history (recorded_at);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
  username TEXT DEFAULT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT DEFAULT NULL,
  details TEXT NOT NULL,
  ip_address TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs (action);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (created_at);
"""


def _normalize_param(val):
    if isinstance(val, datetime):
        return val.isoformat()
    return val


class DualCursor:
    """Unified DB cursor translating %s placeholders cleanly for SQLite while keeping native PostgreSQL %s."""

    def __init__(self, raw_cursor, engine: str):
        self._cur = raw_cursor
        self.engine = engine

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._cur.close()

    def execute(self, sql: str, params=None):
        if self.engine == 'sqlite':
            sqlite_sql = sql.replace('%s', '?')
            if params is not None:
                norm_params = tuple(_normalize_param(p) for p in params)
                return self._cur.execute(sqlite_sql, norm_params)
            return self._cur.execute(sqlite_sql)
        if params is not None:
            return self._cur.execute(sql, params)
        return self._cur.execute(sql)

    def fetchone(self):
        row = self._cur.fetchone()
        if row is None:
            return None
        return dict(row)

    def fetchall(self):
        return [dict(r) for r in self._cur.fetchall()]

    @property
    def lastrowid(self):
        return self._cur.lastrowid


class DualConnection:
    def __init__(self, raw_conn, engine: str):
        self._conn = raw_conn
        self.engine = engine

    def cursor(self):
        return DualCursor(self._conn.cursor(), self.engine)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


def _postgres_dsn(dbname: str | None = None) -> str:
    if Config.DATABASE_URL:
        return Config.DATABASE_URL
    db = dbname or Config.DB_NAME
    return (
        f'host={Config.DB_HOST} port={Config.DB_PORT} '
        f'user={Config.DB_USER} password={Config.DB_PASSWORD} dbname={db}'
    )


def _try_postgres_connect(dbname: str | None = None):
    return psycopg.connect(
        _postgres_dsn(dbname),
        row_factory=dict_row,
        connect_timeout=4,
    )


def resolve_engine() -> str:
    global _ACTIVE_ENGINE
    if _ACTIVE_ENGINE is not None:
        return _ACTIVE_ENGINE

    mode = Config.DB_ENGINE
    if mode == 'sqlite':
        _ACTIVE_ENGINE = 'sqlite'
        return _ACTIVE_ENGINE

    if mode == 'postgres':
        _ACTIVE_ENGINE = 'postgres'
        return _ACTIVE_ENGINE

    # Auto mode: attempt PostgreSQL only if DATABASE_URL or DB_PASSWORD is set or local PG accepts connection
    should_try_pg = bool(Config.DATABASE_URL or Config.DB_PASSWORD)
    if should_try_pg:
        try:
            conn = _try_postgres_connect('postgres' if not Config.DATABASE_URL else None)
            conn.close()
            _ACTIVE_ENGINE = 'postgres'
            return _ACTIVE_ENGINE
        except Exception:
            pass
    else:
        try:
            conn = _try_postgres_connect('postgres')
            conn.close()
            _ACTIVE_ENGINE = 'postgres'
            return _ACTIVE_ENGINE
        except Exception:
            pass

    _ACTIVE_ENGINE = 'sqlite'
    return _ACTIVE_ENGINE


def get_active_engine_label() -> str:
    eng = resolve_engine()
    if eng == 'postgres':
        return 'PostgreSQL'
    return 'SQLite (Zero-Config Local Fallback)'


def get_db_connection() -> DualConnection:
    engine = resolve_engine()
    if engine == 'postgres':
        raw = _try_postgres_connect()
        return DualConnection(raw, 'postgres')

    db_path = Path(Config.SQLITE_PATH)
    if not db_path.is_absolute():
        db_path = Path(__file__).resolve().parents[1] / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(db_path), timeout=15, check_same_thread=False)
    raw.row_factory = sqlite3.Row
    raw.execute('PRAGMA foreign_keys = ON;')
    return DualConnection(raw, 'sqlite')


def insert_returning_id(cur: DualCursor, sql: str, params=None) -> int:
    if cur.engine == 'postgres':
        stmt = sql.rstrip().rstrip(';')
        if 'RETURNING' not in stmt.upper():
            stmt += ' RETURNING id'
        cur.execute(stmt, params)
        row = cur.fetchone()
        return int(row['id'])
    cur.execute(sql, params)
    return int(cur.lastrowid)


def init_database():
    engine = resolve_engine()
    if engine == 'postgres':
        # Ensure target database exists when connecting via host/port rather than DATABASE_URL
        if not Config.DATABASE_URL:
            admin_conn = psycopg.connect(
                _postgres_dsn('postgres'),
                autocommit=True,
                row_factory=dict_row,
            )
            try:
                with admin_conn.cursor() as cur:
                    cur.execute(
                        'SELECT 1 FROM pg_database WHERE datname = %s',
                        (Config.DB_NAME,),
                    )
                    if not cur.fetchone():
                        safe_db = Config.DB_NAME.replace('"', '')
                        cur.execute(f'CREATE DATABASE "{safe_db}"')
            finally:
                admin_conn.close()

        schema_path = Path(__file__).resolve().parents[2] / 'database' / 'schema.sql'
        sql_text = schema_path.read_text(encoding='utf-8')
        lines = [line for line in sql_text.splitlines() if not line.strip().startswith('--')]
        statements = [stmt.strip() for stmt in '\n'.join(lines).split(';') if stmt.strip()]
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                for stmt in statements:
                    cur.execute(stmt)
            conn.commit()
        finally:
            conn.close()
        return

    # SQLite initialization
    conn = get_db_connection()
    try:
        conn._conn.executescript(SQLITE_SCHEMA)
        conn.commit()
    finally:
        conn.close()


def check_db_health() -> tuple[bool, str]:
    try:
        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute('SELECT 1 AS ok')
                row = cur.fetchone()
                return bool(row and row.get('ok') == 1), f'{get_active_engine_label()} connected'
        finally:
            conn.close()
    except Exception as exc:
        return False, str(exc)
