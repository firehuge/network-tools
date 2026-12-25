import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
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
from app.p4 import pwpolicy as p4_pw


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_pwpolicy_hygiene.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        p4_pw.migrate()
        with adb.conn() as c:
            cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
            if "must_change_pw" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN must_change_pw INTEGER DEFAULT 0")
            c.execute("DELETE FROM users")
        yield db_path


def test_clean_default_pwpolicy_scores_100(isolated_db):
    res = p4_pw.audit_password_policy_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_weak_length_blocklist_off_excessive_breakglass_and_stale_pw(isolated_db):
    old_ts = (datetime.now(timezone.utc) - timedelta(days=420)).strftime("%Y-%m-%dT%H:%M:%SZ")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('pw_min_length', '7')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('pw_blocklist', '0')")
    for i in range(3):
        adb.ex(
            "INSERT INTO users(username, pw_hash, break_glass, must_change_pw, pw_changed_ts) VALUES(?, 'h', 1, 0, '')",
            (f"bg{i}",),
        )
    adb.ex(
        "INSERT INTO users(username, pw_hash, break_glass, must_change_pw, pw_changed_ts) VALUES('stale_user', 'h', 0, 1, ?)",
        (old_ts,),
    )

    res = p4_pw.audit_password_policy_hygiene()
    codes = {f["code"] for f in res["findings"]}
    assert "PW_MIN_LENGTH_WEAK" in codes
    assert "PW_BLOCKLIST_DISABLED" in codes
    assert "PW_EXCESSIVE_BREAK_GLASS_ACCOUNTS" in codes
    assert "PW_USER_ROTATION_PENDING" in codes
    assert "PW_USER_PASSWORD_STALE" in codes
    assert res["summary"]["score"] <= 55


def test_healthy_pwpolicy_passes_cleanly(isolated_db):
    now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('pw_min_length', '16')")
    adb.ex("INSERT OR REPLACE INTO settings(k, v) VALUES('pw_blocklist', '1')")
    adb.ex(
        "INSERT INTO users(username, pw_hash, break_glass, must_change_pw, pw_changed_ts) VALUES('ops_admin', 'h', 1, 0, ?)",
        (now_ts,),
    )
    res = p4_pw.audit_password_policy_hygiene()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch("app.main.user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch("app.main.require", return_value=None):
        r_json = client.get("/api/v1/compliance/password-policy-hygiene-audit")
        assert r_json.status_code == 200
        assert r_json.json()["summary"]["score"] == 100

        r_md = client.get("/api/v1/compliance/password-policy-hygiene-audit?format=md")
        assert r_md.status_code == 200
        assert "Password Policy, Blocklist & Break-Glass Account Hygiene Audit" in r_md.text
