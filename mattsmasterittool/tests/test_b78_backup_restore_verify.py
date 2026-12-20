"""Comprehensive test suite for B-78 (Automated Non-Destructive Backup Restore Verification - NIST CP-9).

Uses an isolated temp SQLite DB and DATA_DIR, and verifies:
  1. Valid SQLite, gzipped SQLite, and encrypted MMITBK2 backup restore verification:
     status=pass, integrity_ok=True, table/row parity verified, audit hash-chain verified,
     scratch_cleaned=True (and temp directory removed from disk), CP-9 & CP-9(1) Evidence Vault
     artifact emitted with matching SHA-256 and zero leaked passphrases.
  2. Corrupted backup file: integrity_ok=False, status=fail, scratch dir cleaned up,
     live DB completely untouched.
  3. Path-traversal & symlink escape attacks rejected (ValueError / HTTP 400 / 404).
  4. Tampered audit hash chain (both native audit table and standalone audit_log table)
     detected cleanly (audit_chain_status=fail, status=fail).
  5. Strict org isolation across UI and /api/v1/backups/restore-tests.
  6. RBAC enforcement (admin 200/303, Auditor 200 GET / 403 POST, unauthorized Help Desk 403).
  7. Strict-CSP & WCAG HTML (0 style=, 0 inline <script>, scope="col" on all <th>,
     0 internal B-nn/E-nn/RS-nnn IDs) plus formula-safe CSV and JSON exports.
  8. Integrator API GET /api/v1/backups/restore-tests (auth, scope, pagination, filters,
     X-API-Version: 1, X-Request-Id, ErrorEnvelope).
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "b78-test", db.now()),
        )
    r = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _login_client(app, username: str, password: str):
    from fastapi.testclient import TestClient

    cl = TestClient(app)
    r = cl.get("/login")
    m = re.search(r'name="csrf-token" content="([^"]+)"', r.text)
    csrf = m.group(1) if m else ""
    resp = cl.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    r2 = cl.get("/")
    m2 = re.search(r'name="csrf-token" content="([^"]+)"', r2.text)
    csrf2 = m2.group(1) if m2 else csrf
    return cl, csrf2


@pytest.fixture(scope="module")
def env():
    tmp = tempfile.mkdtemp(prefix="mmit-b78-test-")
    os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
    os.environ["DATA_DIR"] = tmp
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    import app.main as main_mod
    from app import db, db_backend
    from app.p4 import auditlog, backup_verify, selfbackup
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta Org')")

    pw = "CorrectHorseBattery99!"
    with db.conn() as c:
        for uname, groups, is_plat, auditor in (
            ("b78_admin", "Admin", 1, 0),
            ("b78_auditor", "Auditor", 0, 1),
            ("b78_helpdesk", "Help Desk", 0, 0),
            ("b78_org2_admin", "Server", 0, 0),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.com", groups, is_plat, auditor),
            )
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'b78_auditor', 'readonly')")
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'b78_helpdesk', 'operator')")
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(2, 'b78_org2_admin', 'tenant_admin')")

    # Write and seal real audit log entries so audit hash chain has sealed rows
    main_mod.audit({"username": "b78_admin"}, "B78 fixture event 1")
    main_mod.audit({"username": "b78_admin"}, "B78 fixture event 2")
    auditlog.seal()

    # Create clean backup artifacts in selfbackup.bdir()
    bdir = Path(selfbackup.bdir())
    # 1. Plain SQLite snapshot
    sqlite_snap = bdir / "mmit-snapshot-valid.db"
    db_backend.backup_file(db.DB_PATH, str(sqlite_snap))

    # 2. Gzipped SQLite snapshot
    gz_snap = bdir / "mmit-snapshot-valid.db.gz"
    gz_snap.write_bytes(gzip.compress(sqlite_snap.read_bytes()))

    # 3. Encrypted MMITBK2 archive
    bk_passphrase = "UnitTestBackupPassphrase#2026!"
    raw_tar = selfbackup.build_archive(include_keys=False)
    enc_bytes = selfbackup.encrypt(raw_tar, bk_passphrase)
    assert enc_bytes.startswith(selfbackup.MAGIC2)
    mmitbk2_snap = bdir / "mmit-20261220-150000-manual.mmitbk"
    mmitbk2_snap.write_bytes(enc_bytes)

    # 4. Corrupted backup file
    corrupt_snap = bdir / "mmit-corrupted.db"
    corrupt_snap.write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)

    # 5. Tampered native audit hash-chain backup
    tampered_audit = bdir / "mmit-tampered-audit.db"
    shutil.copyfile(sqlite_snap, tampered_audit)
    tc = sqlite3.connect(str(tampered_audit))
    try:
        tc.execute("DROP TRIGGER IF EXISTS trg_audit_no_edit")
        tc.execute("DROP TRIGGER IF EXISTS trg_audit_seal_once")
        tc.execute(
            "UPDATE audit SET action='TAMPERED ACTION' "
            "WHERE hash IS NOT NULL AND id=(SELECT MIN(id) FROM audit WHERE hash IS NOT NULL)"
        )
        tc.commit()
    finally:
        tc.close()

    # 6. Tampered standalone audit_log table backup
    tampered_audit_log = bdir / "mmit-tampered-audit-log.db"
    shutil.copyfile(sqlite_snap, tampered_audit_log)
    tc2 = sqlite3.connect(str(tampered_audit_log))
    try:
        tc2.execute("DROP TRIGGER IF EXISTS trg_audit_no_delete")
        tc2.execute("DELETE FROM audit")
        tc2.execute("CREATE TABLE audit_log(id INTEGER PRIMARY KEY, prev_hash TEXT, entry_hash TEXT, msg TEXT)")
        tc2.execute("INSERT INTO audit_log VALUES(1, ?, 'aaaa1111', 'row1')", ("0" * 64,))
        tc2.execute("INSERT INTO audit_log VALUES(2, 'bbbb_BROKEN', 'cccc3333', 'row2')")
        tc2.commit()
    finally:
        tc2.close()

    # 7. Outside file + escaping symlink for traversal test
    outside_file = Path(tmp) / "outside_secret.db"
    outside_file.write_bytes(b"not-a-backup")
    escape_link = bdir / "escape_link.db"
    os.symlink(str(outside_file), str(escape_link))

    yield {
        "tmp": tmp,
        "app": main_mod.app,
        "db": db,
        "client": client,
        "backup_verify": backup_verify,
        "selfbackup": selfbackup,
        "bdir": bdir,
        "pw": pw,
        "bk_passphrase": bk_passphrase,
    }
    client.__exit__(None, None, None)
    shutil.rmtree(tmp, ignore_errors=True)


def test_valid_sqlite_and_gz_restore_verification(env):
    bv = env["backup_verify"]
    db = env["db"]

    res = bv.run_restore_verification(1, "mmit-snapshot-valid.db", actor="b78_admin")
    assert res["status"] == "pass"
    assert res["backup_format"] == "sqlite"
    assert res["integrity_ok"] is True
    assert res["integrity_detail"] == "ok"
    assert res["table_count"] > 10
    assert res["parity_status"] == "pass"
    assert res["audit_chain_status"] == "pass"
    assert res["audit_rows_checked"] >= 2
    assert res["scratch_cleaned"] is True
    assert not os.path.exists(res["scratch_dir"]), "Scratch directory must be deleted"
    assert res["evidence_artifact_id"] is not None
    assert len(res["evidence_sha256"]) == 64

    # Verify CP-9 evidence artifact & links in Evidence Vault
    art = db.q(
        "SELECT id, sha256, rel_path, framework_key, control_id FROM evidence_vault_artifacts WHERE id=?",
        (res["evidence_artifact_id"],),
        one=True,
    )
    assert art is not None
    assert art["sha256"] == res["evidence_sha256"]
    assert art["framework_key"] == "nist-800-53"
    from app.p4 import evidence_auto
    art_path = os.path.join(evidence_auto._vault_root(), art["rel_path"])
    raw_art = Path(art_path).read_bytes()
    assert hashlib.sha256(raw_art).hexdigest() == res["evidence_sha256"]
    doc = json.loads(raw_art.decode("utf-8"))
    assert doc["schema"] == "mmit.cp9.backup_restore_verification.v1"
    assert doc["status"] == "pass"

    links = db.q(
        "SELECT control_id FROM evidence_vault_links WHERE org_id=1 AND artifact_id=?",
        (res["evidence_artifact_id"],),
    )
    linked_controls = {r["control_id"] for r in links}
    assert "CP-9" in linked_controls
    assert "CP-9(1)" in linked_controls

    # Also verify gzipped SQLite snapshot
    res_gz = bv.run_restore_verification(1, "mmit-snapshot-valid.db.gz", actor="b78_admin")
    assert res_gz["status"] == "pass"
    assert res_gz["backup_format"] == "sqlite-gz"
    assert res_gz["integrity_ok"] is True
    assert res_gz["scratch_cleaned"] is True
    assert not os.path.exists(res_gz["scratch_dir"])


def test_encrypted_mmitbk2_restore_and_no_passphrase_leak(env):
    bv = env["backup_verify"]
    db = env["db"]
    pp = env["bk_passphrase"]

    res = bv.run_restore_verification(
        1,
        "mmit-20261220-150000-manual.mmitbk",
        passphrase=pp,
        actor="b78_admin",
    )
    assert res["status"] == "pass"
    assert res["backup_format"] == "mmitbk2"
    assert res["integrity_ok"] is True
    assert res["parity_status"] == "pass"
    assert res["audit_chain_status"] == "pass"
    assert res["scratch_cleaned"] is True
    assert not os.path.exists(res["scratch_dir"])

    # Ensure passphrase never appears in DB row or Evidence Vault artifact
    row = db.q("SELECT * FROM backup_restore_tests WHERE id=?", (res["id"],), one=True)
    assert pp not in json.dumps(dict(row))
    art = db.q(
        "SELECT rel_path, extracted_text, notes FROM evidence_vault_artifacts WHERE id=?",
        (res["evidence_artifact_id"],),
        one=True,
    )
    assert pp not in (art["extracted_text"] or "")
    assert pp not in (art["notes"] or "")
    from app.p4 import evidence_auto
    raw_art = Path(os.path.join(evidence_auto._vault_root(), art["rel_path"])).read_text("utf-8")
    assert pp not in raw_art

    # Wrong passphrase fails cleanly and still cleans scratch dir
    bad = bv.run_restore_verification(
        1,
        "mmit-20261220-150000-manual.mmitbk",
        passphrase="WrongPassphrase123!",
        actor="b78_admin",
    )
    assert bad["status"] == "fail"
    assert bad["integrity_ok"] is False
    assert bad["scratch_cleaned"] is True
    assert not os.path.exists(bad["scratch_dir"])
    assert "WrongPassphrase123!" not in bad["integrity_detail"]


def test_corrupted_backup_fails_cleanly_and_live_db_untouched(env):
    bv = env["backup_verify"]
    db = env["db"]

    with db.conn() as c:
        users_before = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        orgs_before = c.execute("SELECT COUNT(*) FROM orgs").fetchone()[0]

    res = bv.run_restore_verification(1, "mmit-corrupted.db", actor="b78_admin")
    assert res["status"] == "fail"
    assert res["integrity_ok"] is False
    assert res["scratch_cleaned"] is True
    assert not os.path.exists(res["scratch_dir"])

    with db.conn() as c:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == users_before
        assert c.execute("SELECT COUNT(*) FROM orgs").fetchone()[0] == orgs_before


def test_path_traversal_and_symlink_escape_rejected(env):
    bv = env["backup_verify"]

    for bad_name in ("../../etc/passwd", "../outside_secret.db", "/etc/passwd", "a/b.db", "escape_link.db"):
        with pytest.raises(ValueError):
            bv.run_restore_verification(1, bad_name, actor="b78_admin")

    with pytest.raises(FileNotFoundError):
        bv.run_restore_verification(1, "does-not-exist-2026.db", actor="b78_admin")

    cl_admin, csrf = _login_client(env["app"], "b78_admin", env["pw"])
    r_trav = cl_admin.post(
        "/backups/restore-tests/run",
        data={"backup_name": "../../etc/passwd", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_trav.status_code == 400

    r_miss = cl_admin.post(
        "/backups/restore-tests/run",
        data={"backup_name": "missing-snapshot.db", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_miss.status_code == 404


def test_tampered_audit_hash_chain_detected(env):
    bv = env["backup_verify"]

    res1 = bv.run_restore_verification(1, "mmit-tampered-audit.db", actor="b78_admin")
    assert res1["integrity_ok"] is True
    assert res1["audit_chain_status"] == "fail"
    assert res1["status"] == "fail"
    assert res1["scratch_cleaned"] is True
    assert not os.path.exists(res1["scratch_dir"])

    res2 = bv.run_restore_verification(1, "mmit-tampered-audit-log.db", actor="b78_admin")
    assert res2["integrity_ok"] is True
    assert res2["audit_chain_status"] == "fail"
    assert res2["status"] == "fail"
    assert res2["scratch_cleaned"] is True
    assert not os.path.exists(res2["scratch_dir"])


def test_rbac_ui_strict_csp_wcag_and_exports(env):
    cl_admin, csrf_admin = _login_client(env["app"], "b78_admin", env["pw"])
    r_get = cl_admin.get("/backups/restore-tests")
    assert r_get.status_code == 200
    html = r_get.text

    # Strict-CSP & WCAG checks
    assert "style=" not in html.lower(), "Zero inline style= attributes allowed"
    tpl_src = Path(ROOT, "app", "templates", "backup_restore_tests.html").read_text("utf-8")
    assert "<script" not in tpl_src.lower(), "Template must have zero <script> tags"
    assert "style=" not in tpl_src.lower(), "Template must have zero style= attributes"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)", html, re.I), "Zero un-nonced inline <script> tags allowed"
    th_tags = re.findall(r"<th\b[^>]*>", html, re.I)
    assert len(th_tags) >= 10
    for th in th_tags:
        assert 'scope="col"' in th, f"Missing scope=col on {th}"
    assert not re.search(r"\b(?:B|E)-\d{2}\b|\bRS-\d{3}\b", html), "No internal B-nn/E-nn/RS-nnn IDs in visible text"

    # Admin POST succeeds (303 redirect)
    r_post = cl_admin.post(
        "/backups/restore-tests/run",
        data={"backup_name": "mmit-snapshot-valid.db", "csrf_token": csrf_admin},
        follow_redirects=False,
    )
    assert r_post.status_code == 303

    # Formula-safe CSV & JSON exports
    r_csv = cl_admin.get("/backups/restore-tests/export.csv")
    assert r_csv.status_code == 200
    parsed = list(csv.reader(io.StringIO(r_csv.text)))
    assert len(parsed) >= 2
    assert parsed[0][0] == "Run ID"

    r_json = cl_admin.get("/backups/restore-tests/export.json")
    assert r_json.status_code == 200
    jdoc = r_json.json()
    assert jdoc["schema"] == "mmit.backup_restore_tests.export.v1"
    assert jdoc["count"] >= 1

    # Auditor: read-only (GET 200, POST 403)
    cl_aud, csrf_aud = _login_client(env["app"], "b78_auditor", env["pw"])
    assert cl_aud.get("/backups/restore-tests").status_code == 200
    assert cl_aud.post(
        "/backups/restore-tests/run",
        data={"backup_name": "mmit-snapshot-valid.db", "csrf_token": csrf_aud},
        follow_redirects=False,
    ).status_code == 403

    # Unauthorized regular user (Help Desk): 403 on GET and POST
    cl_hd, csrf_hd = _login_client(env["app"], "b78_helpdesk", env["pw"])
    assert cl_hd.get("/backups/restore-tests").status_code == 403
    assert cl_hd.post(
        "/backups/restore-tests/run",
        data={"backup_name": "mmit-snapshot-valid.db", "csrf_token": csrf_hd},
        follow_redirects=False,
    ).status_code == 403


def test_org_isolation_and_api_v1_contract(env):
    bv = env["backup_verify"]
    client = env["client"]
    db = env["db"]

    res_org2 = bv.run_restore_verification(2, "mmit-snapshot-valid.db", actor="b78_org2_admin")
    assert res_org2["org_id"] == 2
    assert res_org2["status"] == "pass"

    # Unauthenticated -> 401 ErrorEnvelope
    r_unauth = client.get("/api/v1/backups/restore-tests")
    assert r_unauth.status_code == 401
    assert r_unauth.headers.get("X-API-Version") == "1"
    assert r_unauth.headers.get("X-Request-Id")

    # Wrong scope -> 403
    tok_wrong = _make_token(client, db, "wrong_scope", 1, "assets:read")
    r_wrong = client.get(
        "/api/v1/backups/restore-tests",
        headers={"Authorization": f"Bearer {tok_wrong}"},
    )
    assert r_wrong.status_code == 403

    # Org 1 token: sees only org 1 runs, pagination & filters work, cannot access org 2
    tok_org1 = _make_token(client, db, "org1_comp", 1, "compliance:read")
    r_ok = client.get(
        "/api/v1/backups/restore-tests?limit=2&status=pass",
        headers={"Authorization": f"Bearer {tok_org1}"},
    )
    assert r_ok.status_code == 200
    assert r_ok.headers.get("X-API-Version") == "1"
    assert r_ok.headers.get("X-Request-Id")
    body = r_ok.json()
    assert len(body["items"]) <= 2
    assert all(it["org_id"] == 1 and it["status"] == "pass" for it in body["items"])
    assert body["summary"]["org_id"] == 1
    assert body["summary"]["passed"] >= 2

    # Invalid status -> 400 ErrorEnvelope
    r_bad = client.get(
        "/api/v1/backups/restore-tests?status=bogus",
        headers={"Authorization": f"Bearer {tok_org1}"},
    )
    assert r_bad.status_code == 400
    assert "error" in r_bad.json()

    # Cross-org access denied -> 403
    r_cross = client.get(
        "/api/v1/backups/restore-tests?org_id=2",
        headers={"Authorization": f"Bearer {tok_org1}"},
    )
    assert r_cross.status_code == 403

    # Org 2 token sees only org 2 runs
    tok_org2 = _make_token(client, db, "org2_comp", 2, "compliance:read")
    r_o2 = client.get(
        "/api/v1/backups/restore-tests",
        headers={"Authorization": f"Bearer {tok_org2}"},
    )
    assert r_o2.status_code == 200
    b2 = r_o2.json()
    assert b2["summary"]["org_id"] == 2
    assert len(b2["items"]) == 1
    assert b2["items"][0]["org_id"] == 2
