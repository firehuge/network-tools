"""Tables for the optional integrations (SMTP + email reports, monitoring API tokens). Created on first use with
CREATE TABLE IF NOT EXISTS, so `app/db.py` is untouched and an existing database upgrades in place.
The SMTP password is stored only as a vault token (`smtp_config.password_enc`); API tokens only as SHA-256 hashes."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS smtp_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 587,
  security TEXT NOT NULL DEFAULT 'starttls',                 -- starttls | tls | none
  username TEXT NOT NULL DEFAULT '', password_enc TEXT,      -- vault token or NULL
  from_addr TEXT NOT NULL DEFAULT '', recipients TEXT NOT NULL DEFAULT '[]',
  verify_tls INTEGER NOT NULL DEFAULT 1, ca_file TEXT NOT NULL DEFAULT '',
  last_status TEXT NOT NULL DEFAULT 'never', last_kind TEXT NOT NULL DEFAULT '', last_attempt TEXT, last_ok TEXT, last_error TEXT NOT NULL DEFAULT '',
  updated TEXT, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS report_schedules (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
  frequency TEXT NOT NULL DEFAULT 'daily',                    -- daily | weekly
  weekday INTEGER NOT NULL DEFAULT 0, hour_utc INTEGER NOT NULL DEFAULT 6,   -- weekday 0 = Monday
  filters TEXT NOT NULL DEFAULT '{}', recipients TEXT NOT NULL DEFAULT '[]', formats TEXT NOT NULL DEFAULT '["csv","xlsx"]',
  created TEXT NOT NULL, last_slot TEXT, attempts INTEGER NOT NULL DEFAULT 0,
  last_status TEXT NOT NULL DEFAULT 'never', last_attempt TEXT, last_error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, prefix TEXT UNIQUE NOT NULL, token_hash TEXT NOT NULL,
  scopes TEXT NOT NULL, allowed_ips TEXT NOT NULL DEFAULT '[]',
  created TEXT NOT NULL, created_by TEXT NOT NULL, expires TEXT NOT NULL,
  revoked_at TEXT, revoked_by TEXT, last_used TEXT, last_ip TEXT, use_count INTEGER NOT NULL DEFAULT 0
);
-- latest central revocation result per certificate version / served endpoint (revcheck.py)
CREATE TABLE IF NOT EXISTS revocation_status (
  id INTEGER PRIMARY KEY, source TEXT NOT NULL,              -- managed | endpoint
  key TEXT NOT NULL, cert_id INTEGER, version_id INTEGER, subject TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '',
  serial TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,     -- good | revoked | unknown | error
  code TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', revoked_at TEXT,
  this_update TEXT, next_update TEXT, url TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
  checked TEXT NOT NULL, alerted_status TEXT NOT NULL DEFAULT '', UNIQUE(source, key)
);
"""


def ensure(db) -> None:
    """Idempotent; remembers per DB object so it costs one attribute check afterwards."""
    if getattr(db, "_integ_ready", False):
        return
    with db._lock:
        db._conn.executescript(SCHEMA)
    db._integ_ready = True
