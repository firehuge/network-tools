"""Upgrade & schema migration safety gate (legacy pre-p4 / 1.6.0-beta.1 -> 27.x).

Verifies:
1. Upgrading an existing legacy SQLite DB (created with core SCHEMA + SCHEMA2
   and seeded assets, findings, certs, settings) produces zero data loss.
2. Upgraded DB achieves 100% table, column, and index parity with a fresh DB.
3. PRAGMA integrity_check == 'ok' and PRAGMA foreign_key_check == [].
4. Re-running full app initialization a second time is strictly idempotent.
5. Core compliance posture API returns HTTP 200 on the upgraded DB.
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile


def _run_boot(db_path: str, data_dir: str, check_api: bool = False) -> None:
    env = dict(
        os.environ,
        ITOPS_DB=db_path,
        DATA_DIR=data_dir,
        ITOPS_POLLER="0",
        ITOPS_SCANNER="0",
        ITOPS_RUNNER="0",
        ITOPS_P4="1",
    )
    code = (
        "from fastapi.testclient import TestClient\n"
        "import app.main as main_mod\n"
        "with TestClient(main_mod.app) as c:\n"
        + (
            "    r = c.get('/api/v1/compliance/enterprise-server-posture')\n"
            "    assert r.status_code == 200, r.status_code\n"
            if check_api
            else "    pass\n"
        )
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Boot failed:\nSTDOUT:\n{proc.stdout[-1500:]}\nSTDERR:\n{proc.stderr[-1500:]}"


def _inspect_schema(db_path: str):
    conn = sqlite3.connect(db_path)
    try:
        tables = {}
        for (t,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ):
            tables[t] = [r[1] for r in conn.execute(f"PRAGMA table_info({t})")]
        indexes = {
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
            )
        }
        return tables, indexes
    finally:
        conn.close()


def test_v2600_legacy_upgrade_zero_data_loss_and_schema_parity():
    import app.db as db_mod

    td = tempfile.mkdtemp(prefix="mmit_v2600_mig_")
    try:
        upg_db = os.path.join(td, "upgraded.db")
        fresh_db = os.path.join(td, "fresh.db")
        u_dir = os.path.join(td, "u_data")
        f_dir = os.path.join(td, "f_data")
        os.makedirs(u_dir, exist_ok=True)
        os.makedirs(f_dir, exist_ok=True)

        # 1. Seed a legacy pre-upgrade SQLite DB (core SCHEMA + SCHEMA2 only, before init3..init13/p4 migrations)
        conn = sqlite3.connect(upg_db)
        try:
            conn.executescript(db_mod.SCHEMA)
            conn.executescript(db_mod.SCHEMA2)
            conn.execute(
                "INSERT INTO assets (name, type, vendor, ip, site) VALUES ('legacy-srv-01', 'linux', 'Rocky', '192.0.2.10', 'LAB')"
            )
            aid = conn.execute("SELECT id FROM assets WHERE name='legacy-srv-01'").fetchone()[0]
            conn.execute(
                "INSERT INTO findings (asset_id, source, ref, title, severity, status) VALUES (?, 'cis', 'CIS-5.2.1', 'Legacy SSH weak MAC', 'high', 'Open')",
                (aid,),
            )
            conn.execute(
                "INSERT INTO certs (name, host, port, subject) VALUES ('legacy-cert', '192.0.2.10', 443, 'CN=legacy.example.invalid')"
            )
            conn.execute("INSERT OR REPLACE INTO settings (k, v) VALUES ('legacy_custom_key', 'keep-me-123')")
            conn.commit()
        finally:
            conn.close()

        # 2. Boot current app twice against the legacy DB (upgrade + idempotency)
        _run_boot(upg_db, u_dir, check_api=True)
        _run_boot(upg_db, u_dir, check_api=True)

        # 3. Boot current app once against a fresh DB for exact parity diff
        _run_boot(fresh_db, f_dir, check_api=False)

        t_upg, i_upg = _inspect_schema(upg_db)
        t_fresh, i_fresh = _inspect_schema(fresh_db)

        missing_tables = sorted(set(t_fresh) - set(t_upg))
        assert missing_tables == [], f"Missing tables after upgrade: {missing_tables}"

        missing_cols = {
            t: [c for c in t_fresh[t] if c not in t_upg[t]]
            for t in sorted(set(t_fresh) & set(t_upg))
            if any(c not in t_upg[t] for c in t_fresh[t])
        }
        assert missing_cols == {}, f"Missing columns after upgrade: {missing_cols}"

        missing_indexes = sorted(i_fresh - i_upg)
        assert missing_indexes == [], f"Missing indexes after upgrade: {missing_indexes}"

        # 4. Integrity, FK hygiene, and zero data loss
        conn = sqlite3.connect(upg_db)
        try:
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
            assert conn.execute(
                "SELECT name, type, vendor, ip, site FROM assets WHERE name='legacy-srv-01'"
            ).fetchall() == [("legacy-srv-01", "linux", "Rocky", "192.0.2.10", "LAB")]
            assert conn.execute(
                "SELECT title, severity, status FROM findings WHERE title='Legacy SSH weak MAC'"
            ).fetchall() == [("Legacy SSH weak MAC", "high", "Open")]
            assert conn.execute(
                "SELECT name, host, port, subject FROM certs WHERE name='legacy-cert'"
            ).fetchall() == [("legacy-cert", "192.0.2.10", 443, "CN=legacy.example.invalid")]
            assert conn.execute(
                "SELECT k, v FROM settings WHERE k='legacy_custom_key'"
            ).fetchall() == [("legacy_custom_key", "keep-me-123")]
        finally:
            conn.close()
    finally:
        shutil.rmtree(td, ignore_errors=True)
