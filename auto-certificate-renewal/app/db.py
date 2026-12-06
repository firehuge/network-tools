"""SQLite storage. One file, WAL mode, small schema. Secrets are stored only as vault tokens."""
import os
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS issuers (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,      -- acme | adcs | localca
  settings TEXT NOT NULL DEFAULT '{}',                                         -- non-secret JSON
  secret_enc TEXT,                                                              -- vault token (JSON) or NULL
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  issuer_id INTEGER NOT NULL REFERENCES issuers(id),
  common_name TEXT NOT NULL, sans TEXT NOT NULL DEFAULT '[]',
  key_type TEXT NOT NULL DEFAULT 'ec256',                                       -- ec256 | ec384 | rsa2048 | rsa3072 | rsa4096
  profile TEXT NOT NULL DEFAULT '',                                             -- ACME profile (classic, tlsserver, shortlived) or AD CS template
  renew_before_days INTEGER,
  key_exception TEXT,                                                           -- reason when a non-default weak key (rsa2048) is allowed                                                    -- NULL = automatic (ARI, else 1/3 of lifetime left)
  enabled INTEGER NOT NULL DEFAULT 1,
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cert_versions (
  id INTEGER PRIMARY KEY, cert_id INTEGER NOT NULL REFERENCES certificates(id),
  serial TEXT NOT NULL, sha256 TEXT NOT NULL, not_before TEXT NOT NULL, not_after TEXT NOT NULL,
  cert_pem TEXT NOT NULL, chain_pem TEXT NOT NULL DEFAULT '', key_enc TEXT NOT NULL,
  ari_start TEXT, ari_end TEXT, renew_at TEXT, ari_checked TEXT,
  issued TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,        -- adapter kind
  host TEXT NOT NULL, port INTEGER, settings TEXT NOT NULL DEFAULT '{}', creds_enc TEXT,
  verify_tls INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
  id INTEGER PRIMARY KEY, cert_id INTEGER NOT NULL REFERENCES certificates(id),
  device_id INTEGER NOT NULL REFERENCES devices(id),
  binding TEXT NOT NULL DEFAULT '{}',                                           -- adapter-specific: where to bind
  dry_run INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1,
  deployed_version INTEGER, deployed_object TEXT, last_status TEXT, last_run TEXT,
  objects TEXT NOT NULL DEFAULT '[]',                                           -- ACR objects on the device, oldest first
  UNIQUE(cert_id, device_id, binding)
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, target_id INTEGER, cert_id INTEGER,
  started TEXT NOT NULL, finished TEXT, status TEXT NOT NULL, dry_run INTEGER NOT NULL DEFAULT 0,
  steps TEXT NOT NULL DEFAULT '[]', error TEXT
);
CREATE TABLE IF NOT EXISTS device_inventory (
  device_id INTEGER PRIMARY KEY REFERENCES devices(id), ts TEXT NOT NULL, rows TEXT NOT NULL DEFAULT '[]', error TEXT,
  identity TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS windows (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, spec TEXT NOT NULL, created TEXT NOT NULL      -- policy.py window JSON
);
CREATE TABLE IF NOT EXISTS policies (
  scope TEXT NOT NULL, scope_id INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL DEFAULT '{}',          -- global|device|cert|binding|group
  PRIMARY KEY (scope, scope_id)
);
CREATE TABLE IF NOT EXISTS cert_groups (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT NOT NULL DEFAULT '',
  rules TEXT NOT NULL DEFAULT '{}', created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id INTEGER NOT NULL REFERENCES cert_groups(id) ON DELETE CASCADE,
  cert_id INTEGER REFERENCES certificates(id), target_id INTEGER REFERENCES targets(id)
);
CREATE TABLE IF NOT EXISTS teams (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, role TEXT NOT NULL,
  teams TEXT NOT NULL DEFAULT '[]', disabled INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL, team TEXT, requested_by TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT, decision_note TEXT,
  created TEXT NOT NULL, decided TEXT, result TEXT
);
CREATE TABLE IF NOT EXISTS discovered_endpoints (
  id INTEGER PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL, sni TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', issuer TEXT NOT NULL DEFAULT '', sans TEXT NOT NULL DEFAULT '[]',
  not_after TEXT, self_signed INTEGER NOT NULL DEFAULT 0, managed INTEGER NOT NULL DEFAULT 0, managed_cert TEXT,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, UNIQUE(host, port, sni)
);
CREATE TABLE IF NOT EXISTS ct_entries (
  id INTEGER PRIMARY KEY, domain TEXT NOT NULL, crtsh_id INTEGER UNIQUE, serial TEXT NOT NULL, issuer TEXT NOT NULL DEFAULT '',
  common_name TEXT NOT NULL DEFAULT '', names TEXT NOT NULL DEFAULT '[]', not_before TEXT, not_after TEXT,
  known INTEGER NOT NULL DEFAULT 0, acknowledged INTEGER NOT NULL DEFAULT 0, note TEXT, first_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocation_checks (
  id INTEGER PRIMARY KEY, subject TEXT NOT NULL, serial TEXT NOT NULL, source TEXT NOT NULL, method TEXT NOT NULL,
  status TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', ts TEXT NOT NULL, UNIQUE(source, serial, method)
);
CREATE TABLE IF NOT EXISTS dns_accounts (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,                -- route53 | challtestsrv
  settings TEXT NOT NULL DEFAULT '{}', secret_enc TEXT, enabled INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}', prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


class DB:
    def __init__(self, path):
        self.path = str(path)
        self._lock = threading.RLock()
        if str(self.path) != ":memory:" and not os.path.exists(self.path):
            os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))  # database holds encrypted secrets: owner-only
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.executescript(SCHEMA)
        self._migrate()

    MIGRATIONS = [("certificates", "key_exception", "TEXT"), ("targets", "objects", "TEXT NOT NULL DEFAULT '[]'"),
                  ("device_inventory", "identity", "TEXT NOT NULL DEFAULT '{}'"),
                  ("certificates", "tags", "TEXT NOT NULL DEFAULT '[]'"), ("certificates", "exposure", "TEXT"),
                  ("targets", "exposure", "TEXT"), ("targets", "exposure_auto", "TEXT"), ("targets", "tags", "TEXT NOT NULL DEFAULT '[]'"),
                  ("certificates", "team", "TEXT"), ("devices", "team", "TEXT"),
                  ("certificates", "pending_key_enc", "TEXT"),
                  ("targets", "prev_binding", "TEXT"), ("targets", "prev_version", "INTEGER"),
                  ("cert_versions", "revoked_at", "TEXT"), ("cert_versions", "revoke_reason", "TEXT"),
                  # 1.0 GUI: Customer > Device type > Manufacturer > Device (existing rows become "Default"; type NULL = from the adapter)
                  ("devices", "customer", "TEXT NOT NULL DEFAULT 'Default'"), ("certificates", "customer", "TEXT NOT NULL DEFAULT 'Default'"),
                  ("devices", "device_type", "TEXT"), ("issuers", "enabled", "INTEGER NOT NULL DEFAULT 1")]

    def _migrate(self):
        """Add columns introduced after a database was created (never drops or rewrites data)."""
        for table, col, ddl in self.MIGRATIONS:
            cols = {r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}
            if col not in cols:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")

    def q(self, sql, args=(), one=False):
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        rows = [dict(r) for r in rows]
        return (rows[0] if rows else None) if one else rows

    def ex(self, sql, args=()):
        with self._lock:
            cur = self._conn.execute(sql, args)
            return cur.lastrowid

    @contextmanager
    def tx(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
