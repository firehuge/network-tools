"""Comprehensive test suite for B-38 Enterprise Connectors:
- CrowdStrike Falcon read-only inventory connector
- Opt-in Ansible runner for the existing queue
- AWS / Azure / GCP live inventory connector hooks
- Strict-CSP UI, RBAC, and /api/v1/ endpoints
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import types
from pathlib import Path

D = tempfile.mkdtemp(prefix="mmit_b38_test_")
os.environ["ITOPS_DB"] = os.path.join(D, "test.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_ANSIBLE_ENABLED", None)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import httpx
import pytest
from fastapi.testclient import TestClient

import app.main as M
from app import db
from app.db import ex, hashpw, now, q
from app.p4 import apiq, enterprise_connectors as EC, rbac, tenancy as ten

client = TestClient(M.app)
client.__enter__()


def _ensure_org(name: str) -> int:
    row = q("SELECT id FROM orgs WHERE name=?", (name,), one=True)
    if row:
        return int(row["id"])
    return int(ex("INSERT INTO orgs(name, ts) VALUES(?, ?)", (name, now())))


def _make_pat(org_id: int, scopes: str) -> str:
    cid = f"mmit_b38_{org_id}_{abs(hash(scopes)) % 100000}"
    ex(
        "INSERT OR IGNORE INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
        (org_id, "B38 Test Client", cid, hashpw("Client-Secret-99!"), scopes, "admin", now()),
    )
    tok = apiq.PAT_PREFIX + f"b38_{org_id}_{abs(hash((org_id, scopes)))}"
    th = apiq._hash(tok)
    ex(
        "INSERT OR REPLACE INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,allow_ips,use_count,revoked,org_ids) "
        "VALUES(?,?,?,?,?,?,?,?,?,'',0,0,?)",
        (th, cid, org_id, scopes, 4102444800.0, "pat", "b38-test", "admin", now(), str(org_id)),
    )
    return tok


def _login_user(username: str, password: str, groups: list[str], *, org_id: int | None = None, tenant_admin: bool = False) -> TestClient:
    ex("DELETE FROM users WHERE username=?", (username,))
    ex("DELETE FROM rbac_assign WHERE username=?", (username,))
    ex(
        "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin) VALUES(?,?,?,?,?,'local',?)",
        (username, hashpw(password), username, f"{username}@example.com", ",".join(groups), 1 if "Admin" in groups else 0),
    )
    if org_id is not None:
        ex(
            "INSERT OR IGNORE INTO org_members(username, org_id, role) VALUES(?,?,?)",
            (username, org_id, "admin" if tenant_admin else "operator"),
        )
    tc = TestClient(M.app)
    lg = tc.get("/login")
    m = re.search(r'name="csrf_token" value="([^"]+)"', lg.text)
    data = {"username": username, "password": password}
    if m:
        data["csrf_token"] = m.group(1)
    r = tc.post("/login", data=data, follow_redirects=False)
    assert r.status_code in (302, 303), (username, r.status_code)
    return tc


# ---------------------------------------------------------------------------
# 1. CrowdStrike Falcon Read-Only Inventory Connector
# ---------------------------------------------------------------------------
def test_falcon_base_url_allowlist_and_ssrf_rejection():
    for good in (
        "https://api.crowdstrike.com",
        "https://api.us-2.crowdstrike.com/",
        "https://api.eu-1.crowdstrike.com",
        "https://api.laggar.gcw.crowdstrike.com",
    ):
        assert EC.validate_falcon_base_url(good) == good.rstrip("/")

    for bad in (
        "",
        "http://api.crowdstrike.com",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://172.16.0.10",
        "https://10.0.0.5",
        "https://[::1]",
        "https://evil.example.com",
        "https://api.crowdstrike.com/extra",
        "https://user:pass@api.crowdstrike.com",
    ):
        with pytest.raises(ValueError):
            EC.validate_falcon_base_url(bad)


def test_falcon_disabled_by_default_and_secret_encrypted():
    org_a = _ensure_org("B38 Falcon Org A")
    cfg = EC.get_falcon_config(org_a)
    assert cfg["enabled"] == 0
    assert cfg["secret_set"] is False

    called = {"n": 0}

    def _boom(request: httpx.Request) -> httpx.Response:
        called["n"] += 1
        return httpx.Response(500)

    res = EC.sync_falcon_inventory(org_a, transport=httpx.MockTransport(_boom))
    assert res["ok"] is False
    assert res["status"] == "disabled"
    assert called["n"] == 0

    secret_val = "falcon-super-secret-value-987654"
    saved = EC.save_falcon_config(
        org_a,
        enabled=True,
        base_url="https://api.laggar.gcw.crowdstrike.com",
        client_id="falcon-client-01",
        client_secret=secret_val,
        sync_spotlight=True,
        actor="admin",
    )
    assert saved["secret_set"] is True
    assert secret_val not in json.dumps(saved)
    raw_row = q("SELECT secret_enc FROM falcon_connectors WHERE org_id=?", (org_a,), one=True)
    assert raw_row["secret_enc"] and secret_val not in raw_row["secret_enc"]


def test_falcon_oauth2_paginated_sync_spotlight_idempotent_and_org_isolated():
    org_a = _ensure_org("B38 Falcon Sync A")
    org_b = _ensure_org("B38 Falcon Sync B")

    # Seed matching asset in org A using RFC 5737 IP
    asset_id = int(
        ex(
            "INSERT INTO assets(name, ip, type, org_id, status) VALUES(?,?,?,?,?)",
            ("app-srv-01.example.com", "192.0.2.10", "Server", org_a, "Active"),
        )
    )
    EC.save_falcon_config(
        org_a,
        enabled=True,
        base_url="https://api.crowdstrike.com",
        client_id="cid-a",
        client_secret="csec-a-secret-1234",
        sync_spotlight=True,
        actor="admin",
    )

    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/oauth2/token":
            return httpx.Response(200, json={"access_token": "tok_mock_123", "token_type": "bearer"})
        assert request.headers.get("Authorization") == "Bearer tok_mock_123"
        if request.url.path == "/devices/queries/devices-scroll/v1":
            off = request.url.params.get("offset")
            if not off:
                return httpx.Response(200, json={"resources": ["dev-001"], "meta": {"pagination": {"offset": "page2"}}})
            return httpx.Response(200, json={"resources": ["dev-002"], "meta": {"pagination": {"offset": ""}}})
        if request.url.path == "/devices/entities/devices/v2":
            return httpx.Response(
                200,
                json={
                    "resources": [
                        {
                            "device_id": "dev-001",
                            "hostname": "app-srv-01.example.com",
                            "platform_name": "Linux",
                            "os_version": "Rocky Linux 9",
                            "agent_version": "7.18.0",
                            "local_ip": "192.0.2.10",
                            "external_ip": "198.51.100.10",
                            "status": "normal",
                            "tags": ["FalconGroupingTags/Prod"],
                            "last_seen": "2026-12-20T12:00:00Z",
                        },
                        {
                            "device_id": "dev-002",
                            "hostname": "db-srv-02.example.com",
                            "platform_name": "Windows",
                            "os_version": "Windows Server 2022",
                            "agent_version": "7.18.1",
                            "local_ip": "203.0.113.20",
                            "external_ip": "198.51.100.20",
                            "status": "contained",
                            "tags": ["FalconGroupingTags/DB"],
                            "last_seen": "2026-12-20T12:05:00Z",
                        },
                    ]
                },
            )
        if request.url.path == "/spotlight/queries/vulnerabilities/v1":
            return httpx.Response(200, json={"resources": [{"aid": "dev-001"}, {"aid": "dev-001"}, {"aid": "dev-002"}]})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)

    # Dry-run writes 0 rows
    dry = EC.sync_falcon_inventory(org_a, dry_run=True, transport=transport)
    assert dry["ok"] is True
    assert dry["status"] == "dry_run_ok"
    assert dry["hosts_discovered"] == 2
    assert dry["hosts_upserted"] == 0
    assert q("SELECT COUNT(*) c FROM falcon_hosts WHERE org_id=?", (org_a,), one=True)["c"] == 0

    # Real sync + idempotent re-sync
    res1 = EC.sync_falcon_inventory(org_a, dry_run=False, transport=transport)
    assert res1["ok"] is True
    assert res1["hosts_upserted"] == 2
    assert res1["spotlight_vulns"] == 3

    res2 = EC.sync_falcon_inventory(org_a, dry_run=False, transport=transport)
    assert res2["ok"] is True
    rows_a = q("SELECT * FROM falcon_hosts WHERE org_id=? ORDER BY device_id", (org_a,))
    assert len(rows_a) == 2
    assert rows_a[0]["asset_id"] == asset_id
    assert rows_a[0]["spotlight_vulns"] == 2
    assert rows_a[1]["containment_status"] == "contained"

    # Org B isolation via API
    tok_a = _make_pat(org_a, "assets:read")
    tok_b = _make_pat(org_b, "assets:read")
    ra = client.get("/api/v1/connectors/falcon/hosts?limit=1", headers={"Authorization": f"Bearer {tok_a}"})
    assert ra.status_code == 200
    assert ra.headers.get("X-API-Version") == "1"
    body_a = ra.json()
    assert body_a["count"] == 1 and body_a["total"] == 2 and body_a["next_page"] == 2, body_a

    rb = client.get("/api/v1/connectors/falcon/hosts", headers={"Authorization": f"Bearer {tok_b}"})
    assert rb.status_code == 200
    assert rb.json()["items"] == []


# ---------------------------------------------------------------------------
# 2. Opt-In Ansible Runner for the Existing Queue
# ---------------------------------------------------------------------------
def test_ansible_runner_disabled_by_default_and_traversal_rejected(monkeypatch):
    org_a = _ensure_org("B38 Ansible Org A")
    pb_root = Path(D) / "playbooks"
    pb_root.mkdir(exist_ok=True)
    good_pb = pb_root / "baseline.yml"
    good_pb.write_text("---\n- hosts: targets\n  tasks: []\n", encoding="utf-8")

    # Outside file + symlink escape
    outside = Path(D) / "outside.yml"
    outside.write_text("---\n", encoding="utf-8")
    escape_link = pb_root / "escape.yml"
    if not escape_link.exists():
        escape_link.symlink_to(outside)

    # Disabled when env var unset
    monkeypatch.delenv("MMIT_ANSIBLE_ENABLED", raising=False)
    EC.save_ansible_config(org_a, enabled=True, playbook_root=str(pb_root), actor="admin")
    with pytest.raises(PermissionError):
        EC.run_ansible_playbook(org_a, playbook="baseline.yml", targets=["192.0.2.10"])

    # Disabled when org toggle is off even if env var is set
    monkeypatch.setenv("MMIT_ANSIBLE_ENABLED", "1")
    EC.save_ansible_config(org_a, enabled=False, playbook_root=str(pb_root), actor="admin")
    with pytest.raises(PermissionError):
        EC.run_ansible_playbook(org_a, playbook="baseline.yml", targets=["192.0.2.10"])

    # Path traversal, absolute path, symlink escape, shell metacharacters, bad extension
    for bad_pb in (
        "../outside.yml",
        str(outside),
        "escape.yml",
        "baseline.yml;id",
        "baseline.sh",
    ):
        with pytest.raises(ValueError):
            EC.validate_playbook_path(bad_pb, str(pb_root))

    # Invalid target metacharacters
    with pytest.raises(ValueError):
        EC.validate_targets(org_a, targets=["192.0.2.10; rm -rf /"])


def test_ansible_runner_exec_shell_false_check_mode_secret_masking_and_queue_sync(monkeypatch):
    org_a = _ensure_org("B38 Ansible Exec A")
    org_b = _ensure_org("B38 Ansible Exec B")
    pb_root = Path(D) / "playbooks_exec"
    pb_root.mkdir(exist_ok=True)
    (pb_root / "harden.yml").write_text("---\n- hosts: targets\n  tasks: []\n", encoding="utf-8")

    monkeypatch.setenv("MMIT_ANSIBLE_ENABLED", "1")
    EC.save_ansible_config(org_a, enabled=True, playbook_root=str(pb_root), default_timeout_sec=30, actor="admin")

    # Insert a queued job into the existing ansible_jobs table
    qid = int(
        ex(
            "INSERT INTO ansible_jobs(change_id, job_path, playbook, status, ts) VALUES(?,?,?,?,?)",
            (1, "/tmp/job.json", "harden.yml", "Queued", now()),
        )
    )

    captured: dict = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = list(argv)
        captured["shell"] = kwargs.get("shell")
        captured["inv_exists_during_run"] = os.path.exists(argv[2])
        captured["inv_path"] = argv[2]
        return types.SimpleNamespace(
            returncode=0,
            stdout="PLAY RECAP 192.0.2.15 ok=2 using secret SuperSecretPass1234",
            stderr="",
        )

    res = EC.run_ansible_playbook(
        org_a,
        playbook="harden.yml",
        targets=["192.0.2.15", "web-01.example.com"],
        check_mode=True,
        extra_vars={"env": "prod", "db_password": "SuperSecretPass1234", "nested": {"api_token": "tok_secret_9999"}},
        queue_job_id=qid,
        actor="admin",
        executor=fake_run,
        ansible_bin_path="/usr/bin/ansible-playbook",
    )

    assert captured["shell"] is False
    assert "--check" in captured["argv"]
    assert captured["inv_exists_during_run"] is True
    assert not os.path.exists(captured["inv_path"])
    assert res["temp_dir_cleaned"] is True
    assert res["status"] == "succeeded"
    assert res["rc"] == 0
    assert res["check_mode"] is True
    assert res["extra_vars_masked"]["db_password"] == "***REDACTED***"
    assert res["extra_vars_masked"]["nested"]["api_token"] == "***REDACTED***"
    assert "SuperSecretPass1234" not in res["output_summary"]
    assert "***REDACTED***" in res["output_summary"]

    # Verify queue table updated
    qrow = q("SELECT status, check_mode, output FROM ansible_jobs WHERE id=?", (qid,), one=True)
    assert qrow["status"] == "Check passed"
    assert qrow["check_mode"] == 1
    assert "SuperSecretPass1234" not in qrow["output"]

    # Verify org isolation via API
    tok_a = _make_pat(org_a, "assets:read")
    tok_b = _make_pat(org_b, "assets:read")
    ra = client.get("/api/v1/connectors/ansible/runs", headers={"Authorization": f"Bearer {tok_a}"})
    assert ra.status_code == 200 and ra.json()["total"] >= 1
    rb = client.get("/api/v1/connectors/ansible/runs", headers={"Authorization": f"Bearer {tok_b}"})
    assert rb.status_code == 200 and rb.json()["items"] == []


# ---------------------------------------------------------------------------
# 3. AWS / Azure / GCP Live Inventory Connector Hooks
# ---------------------------------------------------------------------------
def test_cloud_connectors_disabled_sdk_missing_and_mocked_sync():
    org_a = _ensure_org("B38 Cloud Org A")
    org_b = _ensure_org("B38 Cloud Org B")

    # Disabled by default across all 3 providers
    for prov in ("aws", "azure", "gcp"):
        c = EC.get_cloud_connector(org_a, prov)
        assert c["enabled"] == 0
        r = EC.sync_cloud_inventory(org_a, prov)
        assert r["ok"] is False and r["status"] == "disabled"

    # Graceful sdk_not_installed when optional SDK missing
    class MissingSdkDriver(EC.CloudInventoryDriver):
        provider = "gcp"
        sdk_module = "nonexistent_cloud_sdk_xyz_b38"
        install_hint = "pip install google-cloud-compute"

    EC.save_cloud_connector(
        org_a,
        provider="gcp",
        enabled=True,
        auth_mode="workload_identity",
        account_or_project="gov-demo-proj",
        region="us-central1",
        credentials_secret='{"private_key": "gcp-secret-key-5555"}',
        actor="admin",
    )
    missing_res = EC.sync_cloud_inventory(org_a, "gcp", driver=MissingSdkDriver())
    assert missing_res["ok"] is False
    assert missing_res["status"] == "sdk_not_installed"

    # Secret encrypted at rest and never returned
    raw_c = q("SELECT secret_enc FROM cloud_inv_connectors WHERE org_id=? AND provider='gcp'", (org_a,), one=True)
    assert raw_c["secret_enc"] and "gcp-secret-key-5555" not in raw_c["secret_enc"]
    pub_c = EC.get_cloud_connector(org_a, "gcp")
    assert pub_c["secret_set"] is True
    assert "gcp-secret-key-5555" not in json.dumps(pub_c)

    # Mocked live sync for AWS + Azure + GCP with idempotent upsert
    class MockCloudDriver(EC.CloudInventoryDriver):
        def __init__(self, prov: str, items: list[dict]):
            self.provider = prov
            self._items = items

        def sdk_available(self) -> bool:
            return True

        def _discover_live(self, config, secret_blob, *, dry_run=False):
            if dry_run:
                return {"ok": True, "status": "dry_run_ok", "message": f"Verified {self.provider}", "resources": []}
            return {"ok": True, "status": "ok", "message": f"Synced {len(self._items)}", "resources": self._items}

    EC.save_cloud_connector(org_a, provider="aws", enabled=True, auth_mode="iam_role", account_or_project="111122223333", region="us-east-1")
    EC.save_cloud_connector(org_a, provider="azure", enabled=True, auth_mode="service_principal", account_or_project="sub-0001", region="eastus")

    aws_drv = MockCloudDriver("aws", [
        {"account_or_project": "111122223333", "region": "us-east-1", "resource_type": "aws.ec2.instance", "resource_id": "i-0123456789abcdef0", "name": "web-01", "state": "running", "tags": {"Env": "Prod"}},
        {"account_or_project": "111122223333", "region": "global", "resource_type": "aws.s3.bucket", "resource_id": "mmit-audit-logs", "name": "mmit-audit-logs", "state": "active", "tags": {}},
    ])
    az_drv = MockCloudDriver("azure", [
        {"account_or_project": "sub-0001", "region": "eastus", "resource_type": "azure.compute.vm", "resource_id": "/subscriptions/sub-0001/vm/app-01", "name": "app-01", "state": "Succeeded", "tags": {}},
    ])
    gcp_drv = MockCloudDriver("gcp", [
        {"account_or_project": "gov-demo-proj", "region": "us-central1-a", "resource_type": "gcp.compute.instance", "resource_id": "9001", "name": "gce-node-01", "state": "running", "tags": {}},
    ])

    assert EC.sync_cloud_inventory(org_a, "aws", dry_run=True, driver=aws_drv)["status"] == "dry_run_ok"
    assert EC.sync_cloud_inventory(org_a, "aws", driver=aws_drv)["resources_upserted"] == 2
    assert EC.sync_cloud_inventory(org_a, "aws", driver=aws_drv)["resources_upserted"] == 2  # idempotent
    assert EC.sync_cloud_inventory(org_a, "azure", driver=az_drv)["resources_upserted"] == 1
    assert EC.sync_cloud_inventory(org_a, "gcp", driver=gcp_drv)["resources_upserted"] == 1

    rows = q("SELECT * FROM cloud_inv_resources WHERE org_id=?", (org_a,))
    assert len(rows) == 4

    # API & tenant isolation
    tok_a = _make_pat(org_a, "assets:read")
    tok_b = _make_pat(org_b, "assets:read")
    ra = client.get("/api/v1/connectors/cloud/resources?provider=aws", headers={"Authorization": f"Bearer {tok_a}"})
    assert ra.status_code == 200 and ra.json()["total"] == 2
    rb = client.get("/api/v1/connectors/cloud/resources", headers={"Authorization": f"Bearer {tok_b}"})
    assert rb.status_code == 200 and rb.json()["items"] == []

    # Status endpoint never leaks secrets and requires assets:read
    st_ok = client.get("/api/v1/connectors/status", headers={"Authorization": f"Bearer {tok_a}"})
    assert st_ok.status_code == 200
    assert "gcp-secret-key-5555" not in st_ok.text
    assert st_ok.json()["cloud"]["gcp"]["secret_set"] is True

    tok_wrong = _make_pat(org_a, "findings:read")
    st_403 = client.get("/api/v1/connectors/status", headers={"Authorization": f"Bearer {tok_wrong}"})
    assert st_403.status_code == 403


# ---------------------------------------------------------------------------
# 4. Strict-CSP UI & RBAC
# ---------------------------------------------------------------------------
def test_ui_rbac_and_strict_csp_accessibility():
    org_a = _ensure_org("B38 UI Org A")
    admin_c = _login_user("b38_admin", "Admin-Pass-38!", ["Admin"])
    r = admin_c.get(f"/integrations/enterprise?org_id={org_a}")
    assert r.status_code == 200
    html = r.text
    assert "Enterprise connectors" in html
    assert "CrowdStrike Falcon read-only inventory" in html
    # Strict CSP: zero inline <script> inside main content and zero inline style="" attributes
    main_html = html.split("<main", 1)[-1].split("</main>", 1)[0] if "<main" in html else html
    assert not re.search(r"<script\b", main_html, re.I), "Inline <script> found in template"
    assert not re.search(r'\bstyle\s*=\s*"', main_html, re.I), 'Inline style="" attribute found in template'
    # Accessibility: every <th> has scope="col"
    ths = re.findall(r"<th\b[^>]*>", main_html, re.I)
    assert len(ths) >= 16
    for th in ths:
        assert 'scope="col"' in th, f"Missing scope=col on {th}"
    # Zero internal IDs in visible text
    assert not re.search(r"\b[BE]-\d+\b|\bRS-\d+\b", main_html)

    # Tenant admin gets 200
    tadmin_c = _login_user("b38_tadmin", "TAdmin-Pass-38!", ["Help Desk"], org_id=org_a, tenant_admin=True)
    assert tadmin_c.get(f"/integrations/enterprise?org_id={org_a}").status_code == 200

    # Unauthorized non-admin staff role gets 403
    staff_c = _login_user("b38_staff", "Staff-Pass-38!", ["Network"], org_id=org_a)
    assert staff_c.get(f"/integrations/enterprise?org_id={org_a}").status_code == 403
