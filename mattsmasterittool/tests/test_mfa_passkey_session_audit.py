import os
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("ITOPS_POLLER", "0")
os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
os.environ.setdefault("ITOPS_P4", "0")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app.db as adb
from app.main import app as fastapi_app
from app.p4 import mfa as p4_mfa
from app.p4 import passkeys as p4_pk
from app.p4 import sessions as p4_sess
from app.p4 import tenancy as p4_ten


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_mfa_passkey_session.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(p4_ten.SCHEMA)
            c.executescript(p4_pk.SCHEMA)
            c.executescript(p4_sess.SCHEMA)
            cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
            if "platform_admin" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN platform_admin INTEGER DEFAULT 0")
            c.execute("DELETE FROM users")
        p4_mfa.migrate()
        yield db_path


def test_clean_empty_mfa_scores_100(isolated_db):
    res = p4_mfa.audit_mfa_passkey_session_assurance()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_priv_no_mfa_totp_only_unenrolled_org_off_and_stale_session(isolated_db):
    u1 = adb.ex("INSERT INTO users(username, pw_hash, platform_admin, totp_enabled) VALUES('pa_nomfa', 'h', 1, 0)")
    adb.ex("INSERT INTO users(username, pw_hash, platform_admin, totp_enabled) VALUES('pa_totp', 'h', 1, 1)")
    adb.ex("INSERT INTO users(username, pw_hash, platform_admin, totp_enabled) VALUES('std_nomfa', 'h', 0, 0)")
    adb.ex("INSERT INTO orgs(name, ts, require_mfa) VALUES('Tenant A', '2026-12-25T00:00:00Z', 0)")
    old_epoch = time.time() - (48 * 3600)
    adb.ex(
        "INSERT INTO user_sessions(sid, ref, uid, created, last_seen, ip, ua) "
        "VALUES('sid-old', 'r1', ?, ?, ?, '192.0.2.10', 'browser')",
        (u1, old_epoch, old_epoch),
    )

    res = p4_mfa.audit_mfa_passkey_session_assurance()
    codes = {f["code"] for f in res["findings"]}
    assert "MFA_PRIVILEGED_NO_MFA" in codes
    assert "MFA_PRIVILEGED_NO_PASSKEY" in codes
    assert "MFA_USER_UNENROLLED" in codes
    assert "MFA_ORG_POLICY_DISABLED" in codes
    assert "SESSION_EXCEEDS_MAX_LIFETIME" in codes
    assert res["summary"]["score"] <= 60


def test_healthy_passkey_and_fresh_session_passes_cleanly(isolated_db):
    u1 = adb.ex("INSERT INTO users(username, pw_hash, platform_admin, totp_enabled) VALUES('pa_fido', 'h', 1, 1)")
    adb.ex(
        "INSERT INTO webauthn_creds(user_id, cred_id, public_key) VALUES(?, 'cred-1', 'pubkey-1')",
        (u1,),
    )
    adb.ex("INSERT INTO orgs(name, ts, require_mfa) VALUES('Tenant Secure', '2026-12-25T00:00:00Z', 1)")
    now_epoch = time.time() - 60
    adb.ex(
        "INSERT INTO user_sessions(sid, ref, uid, created, last_seen, ip, ua) "
        "VALUES('sid-fresh', 'r2', ?, ?, ?, '198.51.100.5', 'browser')",
        (u1, now_epoch, now_epoch),
    )
    res = p4_mfa.audit_mfa_passkey_session_assurance()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_mfa, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/mfa-passkey-session-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/mfa-passkey-session-audit?format=md")
        assert r_md.status_code == 200
        assert "MFA, FIDO2 Passkey & Session Assurance Audit" in r_md.text
