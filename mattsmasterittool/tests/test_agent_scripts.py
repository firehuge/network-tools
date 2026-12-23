"""Tests for Agent Script Runner (Top-20 built-in Bash/PowerShell library, custom scripts,
host opt-in, two-person approval, HMAC + SHA-256 verification, and local agent execution)."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

D = tempfile.mkdtemp(prefix="mmit-agent-scripts-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
os.environ.pop("MMIT_E2E", None)

ROOT = Path(__file__).resolve().parents[1]
for _p in (str(ROOT), str(ROOT / "agent")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pytest
from fastapi.testclient import TestClient

import app.main as M
from app import agents as ag
from app.db import ex, now, q
from app.p4 import agent_scripts as as_mod
import mmit_agent as A


@pytest.fixture(scope="module")
def env():
    with TestClient(M.app):
        pass
    as_mod.ensure_builtin_scripts()
    org = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Org Scripts", None, now()))
    pw = M.hashpw("TestPass!2026#Safe")
    for uname, groups, padmin in (
        ("scr_alice", "Server", 0),
        ("scr_bob", "Admin,Server", 1),
    ):
        ex(
            "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,?)",
            (uname, pw, uname, uname + "@example.test", groups, padmin),
        )
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (uname, org, "tenant_admin"))
    client = TestClient(M.app)
    _eid, etok = ag.new_enrollment("scr", "any", "scr_bob", 1, 20)
    r1 = client.post("/api/agent/enroll", json={"token": etok, "hostname": "scr-linux-01", "platform": "ubuntu", "version": A.VERSION, "ip": "192.0.2.10", "caps": A.CAPS})
    r2 = client.post("/api/agent/enroll", json={"token": etok, "hostname": "scr-linux-02", "platform": "fedora", "version": A.VERSION, "ip": "192.0.2.11", "caps": A.CAPS})
    assert r1.status_code == 200 and r2.status_code == 200
    j1, j2 = r1.json(), r2.json()
    ex("UPDATE assets SET org_id=? WHERE id IN (?,?)", (org, j1["asset_id"], j2["asset_id"]))
    yield {"client": client, "org": org, "a1": j1["asset_id"], "tok1": j1["agent_key"], "a2": j2["asset_id"], "tok2": j2["agent_key"]}
    shutil.rmtree(D, ignore_errors=True)


def test_builtin_20_scripts_and_ui_csp_wcag(env):
    scripts = as_mod.list_scripts(None)
    builtins = [s for s in scripts if int(s["builtin"]) == 1]
    assert len(builtins) == 20
    assert sum(1 for s in builtins if s["platform"] == "linux") == 10
    assert sum(1 for s in builtins if s["platform"] == "windows") == 10
    for s in builtins:
        assert s["sha256"] == hashlib.sha256(s["body"].encode("utf-8")).hexdigest()

    client = TestClient(M.app)
    gl = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', gl.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', gl.text)
    csrf = m.group(1) if m else ""
    r_login = client.post("/login", data={"username": "scr_bob", "password": "TestPass!2026#Safe", "csrf_token": csrf}, follow_redirects=False)
    assert r_login.status_code in (302, 303), r_login.text
    r = client.get("/agent-scripts")
    assert r.status_code == 200
    html = r.text
    assert "linux-disk-inode-health" in html
    assert "win-disk-volume-health" in html
    tpl_src = (ROOT / "app/templates/agent_scripts.html").read_text(encoding="utf-8")
    assert "<script" not in tpl_src.lower()
    assert 'style="' not in tpl_src
    for m in re.finditer(r"<th\b[^>]*>", html, re.I):
        assert 'scope="col"' in m.group(0)


def test_host_optin_two_person_approval_and_live_agent_exec(env, tmp_path, monkeypatch):
    a1, a2, tok1, tok2 = env["a1"], env["a2"], env["tok1"], env["tok2"]
    alice = {"username": "scr_alice", "role": "user", "groups": "Server", "platform_admin": 0}
    bob = {"username": "scr_bob", "role": "admin", "groups": "Admin,Server", "platform_admin": 1}

    scripts = as_mod.list_scripts(None)
    ro_script = next(s for s in scripts if s["slug"] == "linux-cpu-mem-hogs")
    maint_script = next(s for s in scripts if s["slug"] == "linux-journal-vacuum")

    # 1. Off-by-default blocks execution
    with pytest.raises(Exception) as exc:
        as_mod.request_script_run(alice, ro_script["id"], [a1], "check load")
    assert "not enabled" in str(exc.value).lower()

    # 2. Enable host a1 (built-in only) and a2 (custom allowed)
    as_mod.set_host_policy(bob, a1, enabled=True, allow_custom=False, max_timeout_sec=90)
    as_mod.set_host_policy(bob, a2, enabled=True, allow_custom=True, max_timeout_sec=90)

    # 3. Read-only built-in script runs 1-click across multiple hosts
    jids = as_mod.request_script_run(alice, ro_script["id"], [a1, a2], "multi-host load check", "INC-1001")
    assert len(jids) == 2
    j1 = q("SELECT * FROM agent_script_jobs WHERE id=?", (jids[0],), one=True)
    assert j1["status"] == "approved"
    assert as_mod.verify_script_job_signature(dict(j1))

    # 4. Maintenance script requires two-person approval
    m_jids = as_mod.request_script_run(alice, maint_script["id"], [a1], "prune logs")
    mj = q("SELECT * FROM agent_script_jobs WHERE id=?", (m_jids[0],), one=True)
    assert mj["status"] == "pending"
    with pytest.raises(Exception) as exc_self:
        as_mod.approve_script_job(alice, m_jids[0])
    assert "two-person" in str(exc_self.value).lower()
    as_mod.approve_script_job(bob, m_jids[0], "approved for maintenance")
    mj2 = q("SELECT * FROM agent_script_jobs WHERE id=?", (m_jids[0],), one=True)
    assert mj2["status"] == "approved"
    assert as_mod.verify_script_job_signature(dict(mj2))

    # 5. Custom script blocked on a1 (allow_custom=0), allowed on a2 (pending 2-person approval)
    cid = as_mod.create_custom_script(
        alice,
        slug="linux-echo-smoke",
        name="Echo Smoke Test",
        platform="linux",
        body="#!/usr/bin/env bash\necho MMIT_SCRIPT_LIVE_OK\n",
        risk_tier="read_only",
        timeout_sec=20,
    )
    with pytest.raises(Exception) as exc_cust:
        as_mod.request_script_run(alice, cid, [a1], "test custom")
    assert "custom scripts are disabled" in str(exc_cust.value).lower()

    cjids = as_mod.request_script_run(alice, cid, [a2], "test custom on a2")
    cj = q("SELECT * FROM agent_script_jobs WHERE id=?", (cjids[0],), one=True)
    assert cj["status"] == "pending"
    as_mod.approve_script_job(bob, cjids[0], "ok")

    # 6. End-to-end agent poll + real bash execution via TestClient
    client = env["client"]

    def _fake_optional_call(server, path, ctx, key, data=None, method="GET"):
        headers = {"X-Agent-Token": key}
        resp = client.get(path, headers=headers) if method == "GET" else client.post(path, json=data, headers=headers)
        return resp.json() if resp.status_code == 200 else None

    monkeypatch.setattr(A, "_optional_call", _fake_optional_call)

    # Without local opt-in, agent refuses with rc=126
    monkeypatch.delenv("MMIT_ALLOW_SCRIPTS", raising=False)
    handled = A.poll_agent_scripts("https://test.invalid", tok1, None, key_dir=str(tmp_path))
    assert handled >= 1
    j1_after = q("SELECT * FROM agent_script_jobs WHERE id=?", (jids[0],), one=True)
    assert j1_after["status"] == "failed"
    assert j1_after["exit_code"] == 126
    assert "not enabled" in (j1_after["stderr"] or "").lower()

    # With local opt-in enabled, agent runs real Bash script and reports stdout + exit_code=0
    monkeypatch.setenv("MMIT_ALLOW_SCRIPTS", "1")
    handled2 = A.poll_agent_scripts("https://test.invalid", tok2, None, key_dir=str(tmp_path))
    assert handled2 >= 1
    cj_after = q("SELECT * FROM agent_script_jobs WHERE id=?", (cjids[0],), one=True)
    assert cj_after["status"] == "completed"
    assert cj_after["exit_code"] == 0
    assert "MMIT_SCRIPT_LIVE_OK" in (cj_after["stdout"] or "")

    # 7. Custom script update & delete (built-in cannot be deleted)
    as_mod.update_custom_script(alice, cid, "Echo Smoke v2", "#!/usr/bin/env bash\necho V2_OK\n")
    as_mod.delete_custom_script(bob, cid)
    with pytest.raises(Exception):
        as_mod.delete_custom_script(bob, ro_script["id"])


def test_agent_refuses_sha256_mismatch(tmp_path, monkeypatch):
    reports = []

    def _fake_call(server, path, ctx, key, data=None, method="GET"):
        if method == "GET":
            return {
                "jobs": [{
                    "job_id": 99,
                    "platform": "linux",
                    "sha256": "0" * 64,
                    "timeout_sec": 10,
                    "body": "echo SHOULD_NOT_RUN\n",
                }]
            }
        reports.append(data)
        return {"ok": True}

    monkeypatch.setattr(A, "_optional_call", _fake_call)
    monkeypatch.setenv("MMIT_ALLOW_SCRIPTS", "1")
    assert A.poll_agent_scripts("https://test.invalid", "tok", None, key_dir=str(tmp_path)) == 1
    assert len(reports) == 1
    assert reports[0]["exit_code"] == 126
    assert "sha-256" in reports[0]["stderr"].lower()
    assert "SHOULD_NOT_RUN" not in reports[0]["stdout"]
