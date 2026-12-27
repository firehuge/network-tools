"""Enterprise Backup/Restore Roundtrip & 1,000-Asset / 10,000-Finding Scale Gate (v2610).

Verifies:
1. Online SQLite backup + WAL checkpoint + SHA-256 digest + simulated DB loss
   + clean restore achieves 100% row recovery, PRAGMA integrity_check == 'ok',
   PRAGMA foreign_key_check == [], and HTTP 200 on core compliance API.
2. Under realistic enterprise scale (1,000 assets + 10,000 findings), the full
   1,700-pillar enterprise server posture audit completes cleanly with zero
   errors/locks and within a strict wall-clock latency budget.
"""
from __future__ import annotations

import hashlib
import importlib
import os
import shutil
import sqlite3
import tempfile
import time

from fastapi.testclient import TestClient


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def test_v2610_backup_restore_roundtrip_and_1000_asset_10000_finding_scale():
    td = tempfile.mkdtemp(prefix="mmit_v2610_scale_")
    try:
        db_path = os.path.join(td, "itops.db")
        bak_path = os.path.join(td, "itops.backup.db")
        os.environ["ITOPS_DB"] = db_path
        os.environ["DATA_DIR"] = td
        os.environ["ITOPS_POLLER"] = "0"
        os.environ["ITOPS_SCANNER"] = "0"
        os.environ["ITOPS_RUNNER"] = "0"
        os.environ["ITOPS_P4"] = "1"

        import app.db as db_mod
        import app.main as main_mod

        importlib.reload(db_mod)
        importlib.reload(main_mod)
        from app.p4 import grc

        with TestClient(main_mod.app) as client:
            # 1. Bulk-seed 1,000 assets (RFC 5737) and 10,000 findings
            conn = sqlite3.connect(db_path)
            try:
                assets_rows = [
                    (
                        f"ent-srv-{i:04d}",
                        "linux" if i % 3 else "windows",
                        "Rocky" if i % 3 else "Microsoft",
                        f"198.51.100.{(i % 250) + 1}",
                        f"DC-{(i % 4) + 1}",
                    )
                    for i in range(1, 1001)
                ]
                conn.executemany(
                    "INSERT INTO assets (name, type, vendor, ip, site) VALUES (?, ?, ?, ?, ?)",
                    assets_rows,
                )
                asset_ids = [
                    r[0]
                    for r in conn.execute(
                        "SELECT id FROM assets WHERE name LIKE 'ent-srv-%' ORDER BY id"
                    )
                ]
                assert len(asset_ids) == 1000

                sevs = ("critical", "high", "medium", "low")
                statuses = ("Open", "Open", "Pending Verification", "Resolved")
                findings_rows = [
                    (
                        asset_ids[i % 1000],
                        "cis",
                        f"CIS-{(i % 50) + 1}.1",
                        f"Scale benchmark finding #{i}",
                        sevs[i % 4],
                        statuses[i % 4],
                    )
                    for i in range(10000)
                ]
                conn.executemany(
                    "INSERT INTO findings (asset_id, source, ref, title, severity, status) VALUES (?, ?, ?, ?, ?, ?)",
                    findings_rows,
                )
                conn.execute(
                    "INSERT OR REPLACE INTO settings (k, v) VALUES ('scale_backup_canary', 'canary-ok-2610')"
                )
                conn.commit()
            finally:
                conn.close()

            # 2. Measure full 1,700-pillar enterprise server posture audit under 1k assets / 10k findings
            t0 = time.perf_counter()
            rep = grc.audit_enterprise_server_posture(top_n=25)
            elapsed = time.perf_counter() - t0
            print(f"[v2610 SCALE] 1,000 assets / 10,000 findings -> 1,700-pillar audit completed in {elapsed:.2f}s")
            assert rep["summary"]["pillars_total"] == 1700
            assert elapsed < 45.0, f"1,700-pillar audit exceeded 45s latency budget: {elapsed:.2f}s"

            # 3. Online SQLite backup + WAL checkpoint + SHA-256 digest
            src = sqlite3.connect(db_path)
            dst = sqlite3.connect(bak_path)
            try:
                src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                src.backup(dst)
            finally:
                dst.close()
                src.close()
            bak_sha = _sha256_file(bak_path)
            assert len(bak_sha) == 64

            # 4. Simulate catastrophic DB loss & restore from backup
            for suffix in ("", "-wal", "-shm"):
                p = db_path + suffix
                if os.path.exists(p):
                    os.remove(p)
            shutil.copy2(bak_path, db_path)
            assert _sha256_file(db_path) == bak_sha

            # 5. Verify restored DB integrity, FK hygiene, exact counts, and live API 200
            conn = sqlite3.connect(db_path)
            try:
                assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
                assert (
                    conn.execute(
                        "SELECT COUNT(*) FROM assets WHERE name LIKE 'ent-srv-%'"
                    ).fetchone()[0]
                    == 1000
                )
                assert (
                    conn.execute(
                        "SELECT COUNT(*) FROM findings WHERE title LIKE 'Scale benchmark finding #%'"
                    ).fetchone()[0]
                    == 10000
                )
                assert conn.execute(
                    "SELECT v FROM settings WHERE k='scale_backup_canary'"
                ).fetchone() == ("canary-ok-2610",)
            finally:
                conn.close()

            r = client.get("/api/v1/compliance/enterprise-server-posture")
            assert r.status_code == 200, r.status_code
    finally:
        shutil.rmtree(td, ignore_errors=True)
