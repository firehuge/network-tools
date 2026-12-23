"""Agent 2.5.0: telemetry suite upload (POST /api/agent/telemetry) and approval-gated service restart
(GET /api/agent/service-restart/pending -> POST /api/agent/service-restart/report), for the Linux/macOS agent
(agent/mmit_agent.py) and the Windows agent (agent/mmit-agent.ps1)."""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

D = tempfile.mkdtemp(prefix="mmit-agent250-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for pth in (ROOT, os.path.join(ROOT, "agent")):
    if pth not in sys.path:
        sys.path.insert(0, pth)

import pytest
from fastapi.testclient import TestClient

import app.main as M
from app import agents as ag
from app.db import ex, now, q
import mmit_agent as A

SERVER = "http://testserver"
PS1 = open(os.path.join(ROOT, "agent", "mmit-agent.ps1"), encoding="utf-8").read()


# ------------------------------------------------------------------ TestClient <-> urllib bridge
class _Resp:
    def __init__(self, content, headers):
        self._c, self.headers = content, headers

    def read(self, n=-1):
        return self._c

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Bridge:
    """Routes the agent's urllib calls into the FastAPI TestClient and records every call."""

    def __init__(self, client, force_status=None):
        self.client, self.force_status, self.calls = client, force_status or {}, []

    def __call__(self, req, timeout=None, context=None):
        url = req.full_url
        path = url[len(SERVER):] if url.startswith(SERVER) else url
        method = req.get_method()
        self.calls.append((method, path))
        if path in self.force_status:
            code = self.force_status[path]
            raise urllib.error.HTTPError(url, code, "forced", {}, io.BytesIO(b'{"detail":"forced"}'))
        headers = {k: v for k, v in req.header_items()}
        r = self.client.request(method, path, headers=headers, content=req.data)
        if r.status_code >= 400:
            raise urllib.error.HTTPError(url, r.status_code, "err", dict(r.headers), io.BytesIO(r.content))
        return _Resp(r.content, dict(r.headers))


@pytest.fixture(scope="module")
def env():
    with TestClient(M.app):
        pass
    org = ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,?,?)", ("Org Agent250", None, now()))
    pw = M.hashpw("TestPass!2026#Strong")
    for name, groups in (("a250_ops", "Server"), ("a250_approver", "ISSO,Admin")):
        ex("INSERT INTO users(username, pw_hash, name, email, groups, platform_admin) VALUES(?,?,?,?,?,?)",
           (name, pw, name, name + "@example.test", groups, 1))
        ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (name, org, "tenant_admin"))
    raw = TestClient(M.app)
    _eid, etok = ag.new_enrollment("a250", "any", "padm", 1, 20)
    r = raw.post("/api/agent/enroll", json={"token": etok, "hostname": "a250-web-01", "platform": "ubuntu",
                                             "version": A.VERSION, "ip": "", "caps": A.CAPS})
    assert r.status_code == 200, r.text
    j = r.json()
    raw.post("/api/agent/ingest", json=dict(A.ident(), cpu=1.0), headers={"X-Agent-Token": j["agent_key"]})
    return {"raw": raw, "key": j["agent_key"], "aid": j["asset_id"], "org": org}


@pytest.fixture()
def bridge(env, monkeypatch):
    b = Bridge(env["raw"])
    monkeypatch.setattr(A, "_http_open", b)
    A._TELEMETRY_UNSUPPORTED.clear()
    yield b
    A._TELEMETRY_UNSUPPORTED.clear()


def _login(username):
    c = TestClient(M.app)
    r = c.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r.text)
    csrf = m.group(1) if m else ""
    r2 = c.post("/login", data={"username": username, "password": "TestPass!2026#Strong", "csrf_token": csrf}, follow_redirects=False)
    assert r2.status_code in (302, 303), r2.text
    r3 = c.get("/service-restarter")
    m2 = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r3.text) or re.search(r'value="([^"]+)"[^>]*name="csrf_token"', r3.text)
    return c, (m2.group(1) if m2 else csrf)


def _queue_approved_job(env, service):
    capp, csrf = _login("a250_approver")
    cops, csrf_ops = _login("a250_ops")
    r = capp.post("/service-restarter/allowlist", data={"asset_id": env["aid"], "service_name": service, "platform": "linux", "csrf_token": csrf},
                  follow_redirects=False)
    assert r.status_code in (302, 303, 400), r.text   # 400 = already allowlisted from an earlier test
    r = cops.post("/service-restarter/request", data={"asset_id": env["aid"], "service_name": service, "reason": "agent 2.5.0 test", "csrf_token": csrf_ops},
                  follow_redirects=False)
    assert r.status_code in (302, 303), r.text
    job = q("SELECT * FROM service_restart_jobs WHERE asset_id=? ORDER BY id DESC LIMIT 1", (env["aid"],), one=True)
    assert job["status"] == "pending" and job["service_name"] == service
    r = capp.post(f"/service-restarter/jobs/{job['id']}/approve", data={"decision_note": "ok", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code in (302, 303), r.text
    return job["id"]


class FakeRun:
    """subprocess.run stand-in that records argv and never touches the host."""

    def __init__(self, restart_rc=0, raise_timeout=False):
        self.calls, self.restart_rc, self.raise_timeout = [], restart_rc, raise_timeout
        self.restarted = False

    def __call__(self, argv, **kw):
        assert kw.get("shell", False) is False, "agent must never use shell=True"
        assert isinstance(argv, list)
        self.calls.append((list(argv), kw.get("timeout")))
        if argv[:2] == ["systemctl", "restart"]:
            if self.raise_timeout:
                raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
            self.restarted = True
            return subprocess.CompletedProcess(argv, self.restart_rc, "", "" if self.restart_rc == 0 else "Job failed")
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if self.restarted else 3, "active\n" if self.restarted else "failed\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


# ------------------------------------------------------------------ versions & capabilities
def test_versions_are_250_everywhere():
    assert A.VERSION == "2.5.0"
    assert ag.AGENT_VERSION == "2.5.0"
    assert '$Version = "2.5.0"' in PS1


def test_capabilities_advertised():
    assert {"agent_update", "telemetry", "service_restart"} <= set(A.CAPS)
    assert {"agent_update", "telemetry", "service_restart"} <= set(A.ident()["caps"])
    assert '$Caps = @("agent_update", "telemetry", "service_restart", "script_runner")' in PS1


def test_enrolled_agent_caps_stored(env):
    g = q("SELECT caps FROM agents WHERE asset_id=?", (env["aid"],), one=True)
    assert {"telemetry", "service_restart"} <= set(json.loads(g["caps"] or "[]"))


# ------------------------------------------------------------------ telemetry
def test_collect_telemetry_schema_and_bounds():
    p = A.collect_telemetry()
    assert p["version"] == "2.5.0" and p["platform"] in ("linux", "macos", "windows")
    t = p["telemetry"]
    for k in ("listeners", "nics", "routes"):
        assert isinstance(t[k], list)
    assert t["nics"], "at least one NIC section so the host counts as reporting"
    for n in t["nics"]:
        assert n["iface"] and isinstance(n["cidrs"], list)
    for li in t["listeners"]:
        assert 1 <= li["port"] <= 65535 and li["proto"] in ("tcp", "tcp6", "udp", "udp6")
    h = t["host"]
    for k in ("cpu_percent", "mem_percent", "disk_percent", "loadavg", "uptime_seconds", "net_dev", "services_active", "services_failed"):
        assert k in h
    json.dumps(p)   # serialisable


def test_collect_telemetry_survives_missing_sources(monkeypatch):
    monkeypatch.setattr(A, "_read_text", lambda *a, **k: "")
    monkeypatch.setattr(A.shutil, "which", lambda c: None)
    monkeypatch.setattr(A.os, "listdir", lambda p: (_ for _ in ()).throw(OSError("nope")))
    p = A.collect_telemetry()
    assert p["telemetry"]["listeners"] == [] and p["telemetry"]["nics"]


def test_e2e_send_telemetry_records_host(env, bridge):
    payload = A.collect_telemetry()
    res = A.send_telemetry(SERVER, env["key"], None, payload)
    assert isinstance(res, dict) and res.get("ok") is True and res.get("asset_id") == env["aid"]
    assert ("POST", "/api/agent/telemetry") in bridge.calls
    c, _ = _login("a250_approver")
    s = c.get("/api/agent-telemetry/summary")
    assert s.status_code == 200 and s.json()["hosts_reporting"] >= 1
    page = c.get("/agent-telemetry")
    assert page.status_code == 200 and "a250-web-01" in page.text.lower()
    assert q("SELECT COUNT(*) n FROM agent_nics WHERE asset_id=?", (env["aid"],), one=True)["n"] >= 1


def test_send_telemetry_collects_when_no_payload(env, bridge):
    assert A.send_telemetry(SERVER, env["key"], None) is not None


def test_send_telemetry_bad_key_is_non_fatal(env, bridge):
    assert A.send_telemetry(SERVER, "agk_not_a_real_key", None, {"telemetry": {"nics": []}}) is None


@pytest.mark.parametrize("code", [404, 500])
def test_send_telemetry_older_or_failing_server_non_fatal(env, monkeypatch, code):
    b = Bridge(env["raw"], force_status={"/api/agent/telemetry": code})
    monkeypatch.setattr(A, "_http_open", b)
    A._TELEMETRY_UNSUPPORTED.clear()
    assert A.send_telemetry(SERVER, env["key"], None, {"telemetry": {}}) is None
    if code == 404:
        A.send_telemetry(SERVER, env["key"], None, {"telemetry": {}})
        assert len(b.calls) == 1, "a 404 marks the endpoint unsupported; the agent stops asking"
    A._TELEMETRY_UNSUPPORTED.clear()


def test_send_telemetry_network_error_non_fatal(env, monkeypatch):
    def boom(*a, **k):
        raise urllib.error.URLError("connection refused")
    monkeypatch.setattr(A, "_http_open", boom)
    assert A.send_telemetry(SERVER, env["key"], None, {"telemetry": {}}) is None


# ------------------------------------------------------------------ service restart
def test_e2e_restart_job_completes(env, bridge, monkeypatch):
    jid = _queue_approved_job(env, "nginx.service")
    fake = FakeRun()
    monkeypatch.setattr(A.subprocess, "run", fake)
    monkeypatch.setattr(A.shutil, "which", lambda c: "/usr/bin/" + c)
    monkeypatch.setattr(A.platform, "system", lambda: "Linux")
    assert A.poll_service_restarts(SERVER, env["key"], None) == 1
    restarts = [c for c in fake.calls if c[0][:2] == ["systemctl", "restart"]]
    assert restarts == [(["systemctl", "restart", "nginx.service"], 30)]
    job = q("SELECT * FROM service_restart_jobs WHERE id=?", (jid,), one=True)
    assert job["status"] == "completed" and job["exit_code"] == 0
    assert job["pre_state"] == "failed" and job["post_state"] == "active"
    assert ("POST", "/api/agent/service-restart/report") in bridge.calls


def test_failed_restart_reported_as_failed(env, bridge, monkeypatch):
    jid = _queue_approved_job(env, "redis.service")
    monkeypatch.setattr(A.subprocess, "run", FakeRun(restart_rc=1))
    monkeypatch.setattr(A.shutil, "which", lambda c: "/usr/bin/" + c)
    monkeypatch.setattr(A.platform, "system", lambda: "Linux")
    assert A.poll_service_restarts(SERVER, env["key"], None) == 1
    job = q("SELECT * FROM service_restart_jobs WHERE id=?", (jid,), one=True)
    assert job["status"] == "failed" and job["exit_code"] == 1


def test_restart_timeout_is_bounded_and_reported(env, bridge, monkeypatch):
    jid = _queue_approved_job(env, "cron.service")
    monkeypatch.setattr(A.subprocess, "run", FakeRun(raise_timeout=True))
    monkeypatch.setattr(A.shutil, "which", lambda c: "/usr/bin/" + c)
    monkeypatch.setattr(A.platform, "system", lambda: "Linux")
    assert A.poll_service_restarts(SERVER, env["key"], None) == 1
    job = q("SELECT * FROM service_restart_jobs WHERE id=?", (jid,), one=True)
    assert job["status"] == "failed" and job["exit_code"] == 124


BAD_NAMES = ["; id", "../etc", "-f", "foo && bar", "", "a" * 129, "svc|cat", "a/b", "svc name", "$(id)", "x\ny", None, 42]


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_valid_service_name_rejects_malicious(bad):
    assert A.valid_service_name(bad) is False


@pytest.mark.parametrize("good", ["nginx", "nginx.service", "php8.2-fpm@main", "systemd_unit", "a" * 128])
def test_valid_service_name_accepts_plain(good):
    assert A.valid_service_name(good) is True


@pytest.mark.parametrize("bad", BAD_NAMES)
def test_malicious_job_never_runs_subprocess(monkeypatch, bad):
    reports = []

    def fake_call(server, path, ctx, key, body=None, method="POST"):
        if path == "/api/agent/service-restart/pending":
            return {"jobs": [{"job_id": 999, "service_name": bad}]}
        reports.append((path, body))
        return {"ok": True}
    fake = FakeRun()
    monkeypatch.setattr(A, "_optional_call", fake_call)
    monkeypatch.setattr(A.subprocess, "run", fake)
    monkeypatch.setattr(A.shutil, "which", lambda c: "/usr/bin/" + c)
    assert A.poll_service_restarts(SERVER, "k", None) == 1
    assert fake.calls == [], "no systemctl call for an invalid service name"
    assert reports and reports[0][0] == "/api/agent/service-restart/report" and reports[0][1]["exit_code"] == 126


def test_denylisted_service_not_restarted(monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(A, "_optional_call", lambda s, p, c, k, body=None, method="POST":
                        {"jobs": [{"job_id": 1, "service_name": "sshd.service"}]} if p.endswith("/pending") else {"ok": True})
    monkeypatch.setattr(A.subprocess, "run", fake)
    A.poll_service_restarts(SERVER, "k", None)
    assert fake.calls == []


def test_agent_source_never_uses_shell_true():
    src = open(os.path.join(ROOT, "agent", "mmit_agent.py"), encoding="utf-8").read()
    assert "shell=True" not in src


@pytest.mark.parametrize("code", [404, 500])
def test_poll_restarts_older_or_failing_server_non_fatal(env, monkeypatch, code):
    b = Bridge(env["raw"], force_status={"/api/agent/service-restart/pending": code})
    monkeypatch.setattr(A, "_http_open", b)
    A._TELEMETRY_UNSUPPORTED.clear()
    fake = FakeRun()
    monkeypatch.setattr(A.subprocess, "run", fake)
    assert A.poll_service_restarts(SERVER, env["key"], None) == 0
    assert fake.calls == []
    A._TELEMETRY_UNSUPPORTED.clear()


def test_poll_restarts_network_error_non_fatal(monkeypatch):
    def boom(*a, **k):
        raise urllib.error.URLError("down")
    monkeypatch.setattr(A, "_http_open", boom)
    assert A.poll_service_restarts(SERVER, "k", None) == 0


def test_poll_restarts_malformed_response_non_fatal(monkeypatch):
    monkeypatch.setattr(A, "_optional_call", lambda *a, **k: {"jobs": "not-a-list"})
    assert A.poll_service_restarts(SERVER, "k", None) == 0
    monkeypatch.setattr(A, "_optional_call", lambda *a, **k: {"jobs": [None, "x", {"job_id": "abc", "service_name": "nginx"}]})
    assert A.poll_service_restarts(SERVER, "k", None) == 0


def test_main_loop_calls_telemetry_and_restart_every_interval():
    src = open(os.path.join(ROOT, "agent", "mmit_agent.py"), encoding="utf-8").read()
    main = src[src.index("def main():"):]
    assert "send_telemetry(a.server, key, ctx)" in main
    assert "poll_service_restarts(a.server, key, ctx)" in main


# ------------------------------------------------------------------ Windows agent
def test_windows_agent_has_250_telemetry_and_restart():
    for needle in ('$Version = "2.5.0"', '"/api/agent/telemetry"', '"/api/agent/service-restart/pending"',
                   '"/api/agent/service-restart/report"', "Restart-Service -Name $svc -Force -ErrorAction Stop",
                   "Send-MmitTelemetry", "Get-CimInstance", "Get-Service"):
        assert needle in PS1, needle
    assert "$svc -cnotmatch '^[A-Za-z0-9_.@-]{1,128}$'" in PS1
    assert '$svc.StartsWith("-")' in PS1
    assert "Send-MmitTelemetry $key" in PS1 and "Invoke-MmitServiceRestarts $key" in PS1


def test_http_open_refuses_non_http_schemes():
    for bad in ("file:///etc/passwd", "ftp://example.invalid/x", "gopher://127.0.0.1/"):
        with pytest.raises(ValueError):
            A._http_open(urllib.request.Request(bad), timeout=5)


def test_collect_hygiene_certs_sbom_shapes():
    hyg = A._collect_hygiene()
    assert isinstance(hyg, list)
    for item in hyg:
        assert item["kind"] in ("admin_member", "sudoers_finding", "ssh_authorized_keys")
    certs = A._collect_local_certs()
    assert isinstance(certs, list)
    sb = A._collect_sbom()
    assert isinstance(sb, dict)


def test_full_telemetry_and_cmdb_asset_panel(env, bridge):
    payload = {
        "version": A.VERSION,
        "platform": "linux",
        "telemetry": {
            "nics": [{"iface": "eth0", "mac": "00:00:5e:00:53:01", "state": "up", "cidrs": ["192.0.2.10/24"], "mtu": 1500}],
            "listeners": [{"proto": "tcp", "local_addr": "0.0.0.0", "port": 443, "pid": 100, "process_name": "nginx", "exposed": True}],
            "routes": [{"dst": "default", "gateway": "192.0.2.1", "iface": "eth0"}],
            "hygiene": [{"kind": "admin_member", "principal": "opsadmin", "detail": "group=sudo", "severity": "Info", "fingerprint": ""}],
            "local_certs": [{"path": "/etc/nginx/ssl/site.pem", "subject": "CN=app.example.invalid", "issuer": "CN=LabCA", "not_after": "2027-06-01", "days_left": 180, "sans": ["DNS:app.example.invalid"], "sha256": "a" * 64}],
            "sbom": {"pkg_manager": "dpkg", "pkg_count": 412, "top_packages": [{"name": "openssl", "version": "3.0.13"}]},
        },
    }
    res = A.send_telemetry(SERVER, env["key"], None, payload)
    assert res is not None
    c, _ = _login("a250_approver")
    r = c.get(f"/assets/{env['aid']}")
    assert r.status_code == 200
    assert "Live Agent Telemetry" in r.text
    assert "/agent-telemetry?asset_id=" in r.text
    assert "app.example.invalid" in r.text
    assert "412" in r.text
    assert "opsadmin" in r.text


def test_env_survives_readonly_tmp_protect_system_strict(monkeypatch, tmp_path):
    """Under systemd ProtectSystem=strict, /tmp is read-only so tempfile.gettempdir() raises FileNotFoundError."""
    monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(A.tempfile, "gettempdir", lambda: (_ for _ in ()).throw(FileNotFoundError("read-only /tmp")))
    env = A._env()
    assert env["HOME"] == str(tmp_path)
    assert env["LC_ALL"] == "C"
