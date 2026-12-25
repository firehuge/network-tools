import os
import sys
import tempfile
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
from app.p4 import tenancy as p4_ten


@pytest.fixture()
def isolated_db(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_tenancy_rbac_isolation.db"
        monkeypatch.setattr(adb, "DB_PATH", db_path)
        monkeypatch.setattr(adb, "DATA_DIR", Path(td))
        adb.init()
        with adb.conn() as c:
            c.executescript(p4_ten.SCHEMA)
            cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
            if "platform_admin" not in cols:
                c.execute("ALTER TABLE users ADD COLUMN platform_admin INTEGER DEFAULT 0")
            c.execute("DELETE FROM users")
        yield db_path


def test_clean_empty_tenancy_scores_100(isolated_db):
    res = p4_ten.audit_tenancy_rbac_isolation()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_detects_role_sprawl_orphan_org_and_unscoped_clients(isolated_db):
    # 4 platform admins (exceeds default max 3) + 1 unscoped user
    for i in range(4):
        adb.ex("INSERT INTO users(username, pw_hash, platform_admin) VALUES(?, 'h', 1)", (f"pa{i}",))
    adb.ex("INSERT INTO users(username, pw_hash, platform_admin) VALUES('orphan_user', 'h', 0)")

    # 1 orphan org + 1 admin-heavy org (3/4 = 75% tenant_admin)
    adb.ex("INSERT INTO orgs(name, ts) VALUES('Empty Tenant', '2026-12-24T00:00:00Z')")
    o2 = adb.ex("INSERT INTO orgs(name, ts) VALUES('Heavy Admin Tenant', '2026-12-24T00:00:00Z')")
    for u, r in [("a1", "tenant_admin"), ("a2", "tenant_admin"), ("a3", "tenant_admin"), ("op1", "operator")]:
        adb.ex("INSERT INTO org_members(username, org_id, role) VALUES(?, ?, ?)", (u, o2, r))

    # Unscoped wildcard API client
    adb.ex(
        "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes) "
        "VALUES(NULL, 'Legacy Sync', 'cid-legacy', 'hash1', '*')"
    )

    res = p4_ten.audit_tenancy_rbac_isolation()
    codes = {f["code"] for f in res["findings"]}
    assert "TENANCY_EXCESSIVE_PLATFORM_ADMINS" in codes
    assert "TENANCY_UNSCOPED_USER" in codes
    assert "TENANCY_ORPHAN_ORG_NO_MEMBERS" in codes
    assert "TENANCY_EXCESSIVE_TENANT_ADMINS" in codes
    assert "TENANCY_CLIENT_UNSCOPED_ORG" in codes
    assert "TENANCY_CLIENT_WILDCARD_SCOPE" in codes
    assert res["summary"]["score"] <= 55


def test_healthy_multi_tenant_setup_passes_cleanly(isolated_db):
    adb.ex("INSERT INTO users(username, pw_hash, platform_admin) VALUES('owner1', 'h', 1)")
    adb.ex("INSERT INTO users(username, pw_hash, platform_admin) VALUES('op1', 'h', 0)")
    o1 = adb.ex("INSERT INTO orgs(name, ts) VALUES('Primary Ops', '2026-12-24T00:00:00Z')")
    adb.ex("INSERT INTO org_members(username, org_id, role) VALUES('op1', ?, 'operator')", (o1,))
    adb.ex(
        "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes) "
        "VALUES(?, 'ReadOnly Bot', 'cid-ro', 'hash2', 'compliance:read')",
        (o1,),
    )
    res = p4_ten.audit_tenancy_rbac_isolation()
    assert res["summary"]["score"] == 100
    assert res["summary"]["findings_total"] == 0


def test_http_endpoint_json_and_markdown(isolated_db):
    client = TestClient(fastapi_app)
    with patch.object(p4_ten, "user", return_value={"id": 1, "username": "admin", "role": "admin", "is_admin": 1}), \
         patch.object(p4_ten, "require", return_value=None):
        r_json = client.get("/api/v1/compliance/tenancy-rbac-isolation-audit")
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["summary"]["score"] == 100
        assert "audited_at" in body

        r_md = client.get("/api/v1/compliance/tenancy-rbac-isolation-audit?format=md")
        assert r_md.status_code == 200
        assert "Multi-Tenant Isolation, RBAC Role-Sprawl & API Client Audit" in r_md.text
