"""Unit & FastAPI TestClient tests for Agent Telemetry Suite and Approval-Gated Service Restarter."""
from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile

D = tempfile.mkdtemp(prefix="mmit-agtel-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import pytest
from fastapi.testclient import TestClient

import app.main as M
from app import agents
from app.db import ex, now, q
from app.p4 import agent_telemetry as AT, service_restarter as SR


def _setup_fixture():
    with TestClient(M.app):
        pass
    org_a = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
    org_b = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Org Beta", None, now()))

    def mk_user(username, groups, org_id, org_role="tenant_admin", platform_admin=0):
        pw = M.hashpw("TestPass!2026#Strong")
        ex(
            "INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,?)",
            (username, pw, username, f"{username}@example.test", groups, platform_admin),
        )
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (username, org_id, org_role))

    mk_user("ops_a", "Server", org_a, "tenant_admin", 0)
    mk_user("approver_a", "ISSO,Admin", org_a, "tenant_admin", 0)
    mk_user("ops_b", "Server,Admin", org_b, "tenant_admin", 0)
    mk_user("cust_a", "Customer", org_a, "readonly", 0)

    aid_a = ex(
        "INSERT INTO assets(name, type, ip, site, org_id) VALUES(?,?,?,?,?)",
        ("web-01.example.test", "Server", "192.0.2.10", "DC1", org_a),
    )
    aid_b = ex(
        "INSERT INTO assets(name, type, ip, site, org_id) VALUES(?,?,?,?,?)",
        ("db-01.example.test", "Server", "198.51.100.20", "DC2", org_b),
    )

    tok_a = "agk_test_alpha_token_19202010"
    tok_b = "agk_test_beta_token_19851100"
    ex(
        "INSERT INTO agents(asset_id, hostname, platform, os, version, key_hash, key_prefix, enrolled, last_seen, revoked) VALUES(?,?,?,?,?,?,?,?,?,0)",
        (aid_a, "web-01.example.test", "ubuntu", "Ubuntu 24.04", "2.4.2", agents.H(tok_a), tok_a[:10], now(), now()),
    )
    ex(
        "INSERT INTO agents(asset_id, hostname, platform, os, version, key_hash, key_prefix, enrolled, last_seen, revoked) VALUES(?,?,?,?,?,?,?,?,?,0)",
        (aid_b, "db-01.example.test", "ubuntu", "Ubuntu 24.04", "2.4.2", agents.H(tok_b), tok_b[:10], now(), now()),
    )
    return {
        "org_a": org_a,
        "org_b": org_b,
        "aid_a": aid_a,
        "aid_b": aid_b,
        "tok_a": tok_a,
        "tok_b": tok_b,
    }


FIX = _setup_fixture()


def _login(username: str) -> tuple[TestClient, str]:
    c = TestClient(M.app)
    r = c.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r.text)
    csrf = m.group(1) if m else ""
    r2 = c.post("/login", data={"username": username, "password": "TestPass!2026#Strong", "csrf_token": csrf}, follow_redirects=False)
    assert r2.status_code in (302, 303), r2.text
    r3 = c.get("/service-restarter")
    m2 = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r3.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r3.text)
    return c, (m2.group(1) if m2 else csrf)


def test_telemetry_ingest_hygiene_scrub_fim_and_tenant_isolation():
    c = TestClient(M.app)

    # Bad agent key rejected
    r_bad = c.post("/api/agent/telemetry", headers={"X-Agent-Token": "invalid-key"}, json={"listeners": []})
    assert r_bad.status_code == 401

    payload = {
        "platform": "linux",
        "listeners": [
            {"proto": "tcp", "bind_addr": "0.0.0.0", "port": 443, "pid": 1024, "process_name": "nginx", "unit_name": "nginx.service", "state": "LISTEN"},
            {"proto": "udp", "bind_addr": "192.0.2.10", "port": 514, "pid": 880, "process_name": "rsyslogd", "unit_name": "rsyslog.service", "state": "UNCONN"},
        ],
        "nics": [
            {"iface": "eth0", "mac": "02:00:00:00:00:10", "state": "UP", "cidrs": ["192.0.2.10/24"], "mtu": 1500, "speed": "1000Mb/s"},
        ],
        "routes": [
            {"destination": "default", "gateway": "192.0.2.1", "iface": "eth0", "metric": 100, "proto": "static", "scope": "global"},
            {"destination": "192.0.2.0/24", "gateway": "", "iface": "eth0", "metric": 100, "proto": "kernel", "scope": "link"},
        ],
        "hygiene": [
            {"kind": "admin_member", "principal": "opsadmin", "detail": "member of local group 'sudo'", "severity": "Info"},
            {"kind": "sudoers_finding", "principal": "deploy", "detail": "/etc/sudoers.d/deploy:1 grants NOPASSWD ALL", "severity": "High"},
            {"kind": "ssh_authorized_keys", "principal": "root", "detail": "1 key(s) (ssh-dss)", "severity": "Info", "fingerprint": "SHA256:abcdef123456"},
            {"kind": "ssh_authorized_keys", "principal": "leak", "detail": "-----BEGIN RSA PRIVATE KEY----- secret", "severity": "Info"},
        ],
        "local_certs": [
            {"path": "/etc/ssl/certs/web.crt", "subject": "CN=web-01.example.test", "issuer": "CN=Lab CA", "not_after": "2027-01-05T00:00:00Z", "sans": ["web-01.example.test"], "sha256": "deadbeef"},
            {"path": "/etc/ssl/private/web.key", "subject": "MUST_SKIP", "issuer": "MUST_SKIP"},
        ],
        "sbom": {
            "pkg_manager": "dpkg",
            "pkg_count": 412,
            "top_packages": [{"name": "openssl", "version": "3.0.13"}, {"name": "nginx", "version": "1.24.0"}],
        },
    }

    r = c.post("/api/agent/telemetry", headers={"X-Agent-Token": FIX["tok_a"]}, json=payload)
    assert r.status_code == 200, r.text
    rec = r.json()["recorded"]
    assert rec["listeners"] == 2
    assert rec["nics"] == 1
    assert rec["routes"] == 2
    assert rec["hygiene"] == 4
    assert rec["local_certs"] == 1  # .key file skipped
    assert rec["sbom_packages"] == 412

    # Verify private key scrubbed and weak ssh-dss escalated to High
    hyg = q("SELECT * FROM agent_hygiene WHERE asset_id=?", (FIX["aid_a"],))
    by_p = {h["principal"]: h for h in hyg}
    assert by_p["root"]["severity"] == "High"
    assert "PRIVATE KEY" not in by_p["leak"]["detail"]
    assert by_p["leak"]["detail"] == "[redacted-private-key-refused]"

    # Verify normalized helper functions
    assert len(AT.get_host_listeners(FIX["aid_a"])) == 2
    net = AT.get_host_network(FIX["aid_a"])
    assert net["nics"][0]["cidrs"] == ["192.0.2.10/24"]
    assert any(rt["destination"] == "default" and rt["gateway"] == "192.0.2.1" for rt in net["routes"])

    # Link FIM host & open event for web-01.example.test
    fid = ex("INSERT INTO fim_hosts(name, os, token_hash, asset_id, last_seen, created) VALUES(?,?,?,?,?,?)", ("web-01.example.test", "linux", "fimhash1", FIX["aid_a"], now(), now()))
    ex("INSERT INTO fim_baseline(host_id, path, sha256, size, mode, owner) VALUES(?,?,?,?,?,?)", (fid, "/etc/sudoers", "aa11", 512, "0440", "root"))
    ex("INSERT INTO fim_events(host_id, path, change, old, new, critical, status, ts) VALUES(?,?,?,?,?,?,?,?)", (fid, "/etc/sudoers", "modified", "aa11", "bb22", 1, "open", now()))

    # Org A user sees telemetry + FIM link
    ca, _ = _login("ops_a")
    s_a = ca.get("/api/agent-telemetry/summary")
    assert s_a.status_code == 200
    js = s_a.json()
    assert js["hosts_reporting"] == 1
    assert js["listeners"] == 2
    assert js["fim_linked_hosts"] == 1
    assert js["fim_open_events"] == 1

    det_a = ca.get(f"/api/agent-telemetry/asset/{FIX['aid_a']}")
    assert det_a.status_code == 200
    assert det_a.json()["fim"]["open_events"] == 1

    # UI renders cleanly across all tabs with zero inline style/script and zero internal IDs
    for tab in ("listeners", "network", "hygiene", "certs_sbom", "fim"):
        page = ca.get(f"/agent-telemetry?tab={tab}")
        assert page.status_code == 200, tab
        assert "style=" not in page.text.lower()
        assert not re.search(r"\bB-\d{2}\b", page.text)

    # Tenant isolation: Org B cannot see Org A asset
    cb, _ = _login("ops_b")
    assert cb.get(f"/api/agent-telemetry/asset/{FIX['aid_a']}").status_code == 404
    assert cb.get("/api/agent-telemetry/summary").json()["hosts_reporting"] == 0

    # Customer role forbidden
    cc, _ = _login("cust_a")
    assert cc.get("/agent-telemetry").status_code == 403
    assert cc.get("/api/agent-telemetry/summary").status_code == 403

    # Also verify /api/agent/ingest accepts inline telemetry
    r_ing = c.post(
        "/api/agent/ingest",
        headers={"X-Agent-Token": FIX["tok_a"]},
        json={"cpu": 10.0, "mem": 20.0, "disk": 30.0, "uptime": "1d", "telemetry": {"listeners": [{"proto": "tcp", "bind_addr": "127.0.0.1", "port": 8080, "pid": 42, "process_name": "app"}]}},
    )
    assert r_ing.status_code == 200
    assert r_ing.json()["telemetry_recorded"]["listeners"] == 1


def test_service_restarter_guardrails_two_person_approval_and_agent_lifecycle():
    # 1. Regex & injection validation
    for bad in ("", "nginx; rm -rf /", "nginx && id", "../etc/passwd", "-bad", "svc with space", "a/b", "svc|cat"):
        with pytest.raises(ValueError):
            SR.validate_service_name(bad)
    assert SR.validate_service_name("nginx.service") == "nginx.service"
    assert SR.validate_service_name("php8.2-fpm@main.service") == "php8.2-fpm@main.service"

    ca, csrf_a = _login("ops_a")
    capp, csrf_app = _login("approver_a")
    cb, _ = _login("ops_b")
    raw = TestClient(M.app)

    # 2. Denylisted critical service blocked by default
    r_deny = capp.post(
        "/service-restarter/allowlist",
        data={"asset_id": FIX["aid_a"], "service_name": "sshd.service", "platform": "linux", "csrf_token": csrf_app},
        follow_redirects=False,
    )
    assert r_deny.status_code == 400

    # 3. Requesting an unallowlisted service is rejected
    r_unallow = ca.post(
        "/service-restarter/request",
        data={"asset_id": FIX["aid_a"], "service_name": "nginx.service", "reason": "Memory leak", "csrf_token": csrf_a},
        follow_redirects=False,
    )
    assert r_unallow.status_code == 403

    # 4. Allowlist nginx.service on asset A
    r_al = capp.post(
        "/service-restarter/allowlist",
        data={"asset_id": FIX["aid_a"], "service_name": "nginx.service", "platform": "linux", "notes": "Web proxy", "csrf_token": csrf_app},
        follow_redirects=False,
    )
    assert r_al.status_code in (302, 303)

    # 5. Operator requests restart -> status pending
    r_req = ca.post(
        "/service-restarter/request",
        data={"asset_id": FIX["aid_a"], "service_name": "nginx.service", "reason": "Worker hung", "ticket_ref": "INC-2001", "csrf_token": csrf_a},
        follow_redirects=False,
    )
    assert r_req.status_code in (302, 303)
    job = q("SELECT * FROM service_restart_jobs WHERE asset_id=? ORDER BY id DESC LIMIT 1", (FIX["aid_a"],), one=True)
    assert job and job["status"] == "pending"

    # 6. Unapproved job is NEVER dispatched to agent
    poll_before = raw.get("/api/agent/service-restart/pending", headers={"X-Agent-Token": FIX["tok_a"]})
    assert poll_before.status_code == 200
    assert poll_before.json()["jobs"] == []

    # 7. Self-approval is blocked (403)
    r_self = ca.post(
        f"/service-restarter/jobs/{job['id']}/approve",
        data={"decision_note": "self", "csrf_token": csrf_a},
        follow_redirects=False,
    )
    assert r_self.status_code == 403

    # 8. Distinct approver approves -> signed & queued
    r_ok = capp.post(
        f"/service-restarter/jobs/{job['id']}/approve",
        data={"decision_note": "Approved per INC-2001", "csrf_token": csrf_app},
        follow_redirects=False,
    )
    assert r_ok.status_code in (302, 303)
    job_app = q("SELECT * FROM service_restart_jobs WHERE id=?", (job["id"],), one=True)
    assert job_app["status"] == "approved"
    assert SR.verify_job_signature(job_app)

    # 9. Agent polls pending -> receives signed job once, status becomes dispatched
    poll_after = raw.get("/api/agent/service-restart/pending", headers={"X-Agent-Token": FIX["tok_a"]})
    assert poll_after.status_code == 200
    jobs = poll_after.json()["jobs"]
    assert len(jobs) == 1
    assert jobs[0]["job_id"] == job["id"]
    assert jobs[0]["service_name"] == "nginx.service"
    assert jobs[0]["signature"] == job_app["signature"]

    # Second poll returns empty (already dispatched)
    assert raw.get("/api/agent/service-restart/pending", headers={"X-Agent-Token": FIX["tok_a"]}).json()["jobs"] == []

    # Cross-agent report attempt fails with 404
    r_cross = raw.post(
        "/api/agent/service-restart/report",
        headers={"X-Agent-Token": FIX["tok_b"]},
        json={"job_id": job["id"], "pre_state": "failed", "post_state": "active", "exit_code": 0},
    )
    assert r_cross.status_code == 404

    # 10. Real agent reports pre/post state & exit code 0 -> completed
    r_rep = raw.post(
        "/api/agent/service-restart/report",
        headers={"X-Agent-Token": FIX["tok_a"]},
        json={"job_id": job["id"], "pre_state": "failed", "post_state": "active", "exit_code": 0, "output": "restarted cleanly"},
    )
    assert r_rep.status_code == 200
    assert r_rep.json()["status"] == "completed"
    job_done = q("SELECT * FROM service_restart_jobs WHERE id=?", (job["id"],), one=True)
    assert job_done["pre_state"] == "failed" and job_done["post_state"] == "active" and job_done["exit_code"] == 0

    # 11. Rejection path never dispatches
    ca.post(
        "/service-restarter/request",
        data={"asset_id": FIX["aid_a"], "service_name": "nginx.service", "reason": "Unplanned restart", "csrf_token": csrf_a},
        follow_redirects=False,
    )
    job2 = q("SELECT * FROM service_restart_jobs WHERE asset_id=? ORDER BY id DESC LIMIT 1", (FIX["aid_a"],), one=True)
    r_rej = capp.post(f"/service-restarter/jobs/{job2['id']}/reject", data={"decision_note": "Wait for maintenance window", "csrf_token": csrf_app}, follow_redirects=False)
    assert r_rej.status_code in (302, 303)
    assert raw.get("/api/agent/service-restart/pending", headers={"X-Agent-Token": FIX["tok_a"]}).json()["jobs"] == []

    # 12. Audit trail recorded
    audits = [r["action"] for r in q("SELECT action FROM audit WHERE action LIKE 'service-restarter%'")]
    assert any("allowlist add" in a for a in audits)
    assert any("request #" in a for a in audits)
    assert any("approve #" in a for a in audits)
    assert any("result #" in a for a in audits)

    # 13. Tenant isolation & UI rendering
    assert cb.get("/api/service-restarter/jobs").json()["jobs"] == []
    assert len(ca.get("/api/service-restarter/jobs").json()["jobs"]) == 2
    ui = ca.get("/service-restarter")
    assert ui.status_code == 200
    assert "nginx.service" in ui.text
    assert "style=" not in ui.text.lower()
    assert not re.search(r"\bB-\d{2}\b", ui.text)


def teardown_module():
    shutil.rmtree(D, ignore_errors=True)
