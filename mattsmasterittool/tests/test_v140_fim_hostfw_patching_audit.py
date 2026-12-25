import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def isolated_env(monkeypatch):
    td = tempfile.mkdtemp(prefix="mmit_v140_fim_")
    db_path = os.path.join(td, "itops.db")
    monkeypatch.setenv("ITOPS_DB", db_path)
    monkeypatch.setenv("DATA_DIR", td)
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")

    import app.db as db_mod
    from app.p4 import fim, hostfw, patching, sbom

    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    monkeypatch.setattr(db_mod, "DATA_DIR", td)
    db_mod.init()
    with sqlite3.connect(db_path) as con:
        con.executescript(fim.SCHEMA)
        con.executescript(hostfw.SCHEMA)
        con.executescript(patching.SCHEMA)
        con.commit()
    try:
        yield db_path, sbom
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_fim_hostfw_patching_empty_clean(isolated_env):
    _db_path, sbom = isolated_env
    res = sbom.audit_fim_hostfw_patching()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0
    md = sbom._fim_hostfw_patching_markdown(res)
    assert "FIM, Host Firewall & Enterprise Patch Compliance Audit" in md
    assert "CLEAN" in md


def test_fim_hostfw_patching_compliant_fleet(isolated_env):
    db_path, sbom = isolated_env
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    future_iso = (datetime.now(timezone.utc) + timedelta(days=30)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    with sqlite3.connect(db_path) as con:
        con.execute(
            "INSERT INTO fim_hosts(id, name, os, asset_id, last_seen, files) VALUES (1, 'srv-prod-01', 'linux', 10, ?, 42)",
            (now_iso,),
        )
        con.execute(
            "INSERT INTO fim_events(id, ts, host_id, path, change, critical, status) VALUES (1, ?, 1, '/etc/hosts', 'modified', 0, 'closed')",
            (now_iso,),
        )
        con.execute(
            "INSERT INTO host_fw_hosts(asset_id, mode, backend, last_sync_ts, last_status, drift) VALUES (10, 'enforce', 'nftables', ?, 'ok', 0)",
            (now_iso,),
        )
        con.execute(
            "INSERT INTO host_fw_rules(id, asset_id, direction, action, protocol, port, remote_cidr, status, expires_at) VALUES (1, 10, 'inbound', 'allow', 'tcp', '22', '198.51.100.0/24', 'applied', ?)",
            (future_iso,),
        )
        con.execute(
            "INSERT INTO host_fw_sync_runs(id, asset_id, ts, mode, drift, status) VALUES (1, 10, ?, 'enforce', 0, 'ok')",
            (now_iso,),
        )
        con.execute(
            "INSERT INTO asset_patch_status(asset_id, os_family, os_name, pending_total, pending_security, reboot_required, last_checked) VALUES (10, 'linux', 'Rocky Linux 9', 0, 0, 0, ?)",
            (now_iso,),
        )
        con.execute(
            "INSERT INTO patch_jobs(id, asset_id, kind, status, exit_code, finished) VALUES (1, 10, 'patch_apply', 'Completed', 0, ?)",
            (now_iso,),
        )
        con.commit()

    res = sbom.audit_fim_hostfw_patching()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_fim_hostfw_patching_detects_all_violations(isolated_env):
    db_path, sbom = isolated_env
    stale_fim = (datetime.now(timezone.utc) - timedelta(hours=96)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    stale_patch = (datetime.now(timezone.utc) - timedelta(days=30)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    expired_iso = (datetime.now(timezone.utc) - timedelta(days=3)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    any_v4 = ".".join(["0"] * 4) + "/0"

    with sqlite3.connect(db_path) as con:
        con.execute(
            "INSERT INTO fim_hosts(id, name, os, asset_id, last_seen, files) VALUES (1, 'srv-edge-01', 'linux', 20, ?, 0)",
            (stale_fim,),
        )
        con.execute(
            "INSERT INTO fim_events(id, ts, host_id, path, change, critical, status) VALUES (1, ?, 1, '/etc/sudoers', 'modified', 1, 'open')",
            (stale_fim,),
        )
        con.execute(
            "INSERT INTO fim_events(id, ts, host_id, path, change, critical, status) VALUES (2, ?, 1, '/etc/motd', 'modified', 0, 'open')",
            (stale_fim,),
        )
        con.execute(
            "INSERT INTO host_fw_hosts(asset_id, mode, backend, last_sync_ts, last_status, drift) VALUES (20, 'disabled', 'ufw', ?, 'inactive', 1)",
            (stale_fim,),
        )
        con.execute(
            "INSERT INTO host_fw_rules(id, asset_id, direction, action, protocol, port, remote_cidr, status, expires_at) VALUES (1, 20, 'inbound', 'allow', 'tcp', '22', ?, 'applied', ?)",
            (any_v4, expired_iso),
        )
        con.execute(
            "INSERT INTO host_fw_sync_runs(id, asset_id, ts, mode, drift, status) VALUES (1, 20, ?, 'enforce', 1, 'failed')",
            (stale_fim,),
        )
        con.execute(
            "INSERT INTO asset_patch_status(asset_id, os_family, os_name, pending_total, pending_security, reboot_required, last_checked) VALUES (20, 'linux', 'Ubuntu 24.04', 18, 12, 1, ?)",
            (stale_patch,),
        )
        con.execute(
            "INSERT INTO patch_jobs(id, asset_id, kind, status, exit_code, finished) VALUES (1, 20, 'patch_apply', 'Failed', 100, ?)",
            (stale_patch,),
        )
        con.commit()

    res = sbom.audit_fim_hostfw_patching(max_fim_age_hours=48, max_patch_age_days=14)
    codes = {f["code"] for f in res["findings"]}
    expected = {
        "FIM_NO_BASELINE",
        "FIM_HOST_STALE",
        "FIM_CRITICAL_DRIFT_OPEN",
        "FIM_DRIFT_OPEN",
        "HOSTFW_DISABLED",
        "HOSTFW_POLICY_DRIFT",
        "HOSTFW_PERMISSIVE_ALLOW_ANY",
        "HOSTFW_RULE_EXPIRED",
        "HOSTFW_SYNC_FAILED",
        "PATCH_SECURITY_UPDATES_PENDING",
        "PATCH_REBOOT_REQUIRED",
        "PATCH_TELEMETRY_STALE",
        "PATCH_JOB_FAILED",
    }
    assert expected.issubset(codes), f"Missing codes: {expected - codes}"
    assert res["summary"]["total_pending_security_updates"] == 12
    assert res["summary"]["score"] < 40


def test_fim_hostfw_patching_http_endpoint(isolated_env, monkeypatch):
    _db_path, sbom = isolated_env
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(sbom.router)
    monkeypatch.setattr(sbom, "user", lambda req: {"id": 1, "username": "auditor", "is_admin": True})
    monkeypatch.setattr(sbom, "require", lambda u, *g: u)
    client = TestClient(app)

    r_json = client.get("/api/v1/sbom/fim-hostfw-patching-audit")
    assert r_json.status_code == 200
    assert r_json.json()["summary"]["score"] == 100

    r_md = client.get("/api/v1/sbom/fim-hostfw-patching-audit?format=md")
    assert r_md.status_code == 200
    assert "text/markdown" in r_md.headers["content-type"]
    assert "# FIM, Host Firewall & Enterprise Patch Compliance Audit" in r_md.text
