"""GUI Install button + root install helper (app/install_helper.py). No root, no systemd: the helper's run() is driven
directly with a fake package manager; the privilege-boundary rules are what is asserted."""
import base64
import hashlib
import io
import json
import os
import re
import tarfile
import time
import types

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import audit, install_helper as H, update as U, version


def _key():
    k = Ed25519PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _src_tar(ver):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, body in [("app/version.py", f'VERSION = "{ver}"\n'), ("BUILD_INFO", "ACR_BUILD_DATE=2026-12-06\nACR_GIT_SHA=abc1234\n")] + \
                [(f"app/{m}", "# x\n") for m in H.MODULES if m != "version.py"]:
            b = body.encode()
            ti = tarfile.TarInfo(f"acr-src-{ver}/{name}"); ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
    return buf.getvalue()


def release(d, ver, key, kind="deb", tamper=False):
    d.mkdir(parents=True, exist_ok=True)
    art = {"deb": f"auto-certificate-renewal_{ver}-1_all.deb", "checkout": f"acr-src-{ver}.tar.gz"}[kind]
    (d / art).write_bytes(_src_tar(ver) if kind == "checkout" else b"deb" + ver.encode())
    (d / "release.json").write_text(json.dumps({"name": "auto-certificate-renewal", "version": ver}))
    sums = "".join(f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in sorted([art, "release.json"]))
    (d / "SHA256SUMS").write_text(sums)
    (d / "SHA256SUMS.sig").write_text(base64.b64encode(key.sign(sums.encode())).decode())
    if tamper:
        (d / art).write_bytes(b"evil")
    return d / art


class FakeRun:
    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on

    def __call__(self, cmd, **kw):
        self.calls.append([str(c) for c in cmd])
        bad = self.fail_on and any(self.fail_on in str(c) for c in cmd)
        return types.SimpleNamespace(returncode=1 if bad else 0, stdout="", stderr="boom" if bad else "")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    key, pub = _key()
    keys = {"t": pub}
    data, code, state = tmp_path / "data", tmp_path / "code", tmp_path / "state"
    for d in (data / "update-requests", code / "app"):
        d.mkdir(parents=True)
    (code / "app" / "version.py").write_text('VERSION = "1.0.0"\n')
    import sqlite3
    sqlite3.connect(str(data / "acr.db")).execute("CREATE TABLE t(x)").connection.commit()
    c = H.Conf(instance="acr", layout="system", kind="deb", data_dir=str(data), code_dir=str(code), service_user="acr",
               service_unit="acr.service", health_url="https://127.0.0.1:8443/healthz", state_dir=str(state))
    monkeypatch.setenv("ACR_UPDATE_NO_RESTART", "1")
    monkeypatch.setattr(H, "HEALTH_TIMEOUT", 0)
    ns = types.SimpleNamespace(key=key, keys=keys, data=data, code=code, state=state, c=c, run=FakeRun(), healthy=True)

    def factory(conf, log, _k):
        return U.Updater(cfg=H._Cfg(conf), kind=conf.kind, log=log, run=ns.run, keys=keys,
                         health=lambda v: ns.healthy, sleep=lambda s: None, prefix=str(code))
    ns.factory = factory
    ns.stage = lambda ver, tamper=False, rollback="1.0.0", kind="deb": (
        release(data / "updates" / f"gui-{ver}", ver, key, kind, tamper),
        rollback and release(data / "updates" / f"gui-{ver}" / "rollback", rollback, key, kind))
    ns.request = lambda raw: (data / "update-requests" / "install.json").write_bytes(raw if isinstance(raw, bytes) else json.dumps(raw).encode())
    ns.events = lambda: [e["event"] for e in H.read_events(state)]
    ns.go = lambda now=None: H.run(c, now=(lambda: now) if now else time.time, updater=factory, check_owner=False)
    return ns


@pytest.mark.parametrize("raw", [
    b'{"version": "1.0.1", "at": 1, "cmd": "rm -rf /"}', b'{"version": "../../etc", "at": 1}', b'{"version": "1.0.1"}',
    b'{"version": "1.0.1", "at": true}', b'{"version": "1.0.1", "at": "now"}', b"[1,2]", b"\xff\xfe", b"x" * 300,
    b'{"version": "1.0.1;id", "at": 1}', b'{"version": "1.0.1", "at": 99999999999}'])
def test_request_format_is_strict(raw):
    with pytest.raises(H.HelperError):
        H.parse_request(raw.replace(b'"at": 1,', f'"at": {int(time.time())},'.encode()).replace(b'"at": 1}', f'"at": {int(time.time())}}}'.encode()), time.time())


def test_install_now_success(setup):
    s = setup
    s.stage("1.0.1")
    s.request({"version": "1.0.1", "at": int(time.time())})
    r = s.go()
    assert r["status"] == "updated" and r["to"] == "1.0.1"
    assert s.events() == ["start", "success"]
    st = H.read_status(s.state)
    assert st["last"]["status"] == "updated" and st["installed"] == "1.0.1" and st["state"] == "idle"
    assert not (s.data / "update-requests" / "install.json").exists()
    flat = [" ".join(c) for c in s.run.calls]
    assert any("apt-get install" in c and str(s.state) in c for c in flat)  # installs the ROOT-OWNED copy, not the data-dir file
    assert any(c.endswith("migrate") for c in flat)
    assert (s.state / "work").is_dir() and oct(os.stat(s.state / "work").st_mode)[-3:] == "700"


def test_scheduled_then_runs_on_time(setup):
    s = setup
    s.stage("1.0.1")
    at = int(time.time()) + 3600
    s.request({"version": "1.0.1", "at": at})
    assert s.go()["status"] == "scheduled"
    assert s.go()["status"] == "scheduled"           # the minutely timer: no duplicate event
    assert s.events() == ["scheduled"] and H.read_status(s.state)["pending"]["at"] == at
    assert s.go(now=at + 5)["status"] == "updated"
    assert s.events() == ["scheduled", "start", "success"]


def test_minute_timer_runs_only_while_scheduled(setup):
    s = setup
    s.stage("1.0.1")
    calls = []
    go = lambda: H.run(s.c, updater=s.factory, check_owner=False, timer=calls.append)
    s.request({"version": "1.0.1", "at": int(time.time()) + 3600})
    go(); go()
    H.cancel_request(s.data); go()
    assert calls == [True, True, False]


def test_cancel_is_seen_by_helper(setup):
    s = setup
    s.stage("1.0.1")
    s.request({"version": "1.0.1", "at": int(time.time()) + 3600})
    s.go()
    assert H.cancel_request(s.data)
    assert s.go()["status"] == "cancelled" and s.go()["status"] == "idle"
    assert s.events() == ["scheduled", "cancelled"] and s.run.calls == []


def test_failed_health_rolls_back(setup):
    s = setup
    s.stage("1.0.1")
    s.healthy = False
    s.request({"version": "1.0.1", "at": int(time.time())})
    r = s.go()
    assert r["status"] in ("rolled back", "rollback incomplete")
    assert s.events() == ["start", "failure", "rollback"]
    flat = [" ".join(c) for c in s.run.calls]
    assert sum("apt-get install" in c for c in flat) == 2 and any("1.0.0" in c and "apt-get" in c for c in flat)
    assert H.read_status(s.state).get("installed") != "1.0.1"


@pytest.mark.parametrize("case", ["downgrade", "same", "tampered", "no-rollback", "wrong-rollback", "unsigned", "floor"])
def test_refusals_change_nothing(setup, case):
    s = setup
    ver = {"downgrade": "0.9.0", "same": "1.0.0"}.get(case, "1.0.1")
    if case in ("downgrade", "same"):
        s.stage(ver)
    elif case == "tampered":
        s.stage(ver, tamper=True)
    elif case == "no-rollback":
        s.stage(ver, rollback=None)
    elif case == "wrong-rollback":
        s.stage(ver, rollback="0.9.0")
    elif case == "unsigned":
        s.stage(ver); (s.data / "updates" / f"gui-{ver}" / "SHA256SUMS.sig").unlink()
    elif case == "floor":  # version.py in a user-owned checkout was rewritten to look older: the helper's own record wins
        s.stage(ver); s.state.mkdir(exist_ok=True); (s.state / "status.json").write_text(json.dumps({"installed": "2.0.0"}))
    s.request({"version": ver, "at": int(time.time())})
    r = s.go()
    assert r["status"] == "refused", r
    assert s.events()[-2:] == ["start", "failure"]
    assert s.run.calls == []


def test_symlinked_request_and_spool_are_ignored(setup, tmp_path):
    s = setup
    s.stage("1.0.1")
    secret = tmp_path / "root-only"
    secret.write_text(json.dumps({"version": "1.0.1", "at": int(time.time())}))
    os.symlink(secret, s.data / "update-requests" / "install.json")
    r = s.go()
    assert r["status"] == "rejected" and s.run.calls == []
    assert secret.exists()
    # a symlinked package inside the download folder is refused too
    d = s.data / "updates" / "gui-1.0.1"
    art = next(d.glob("*.deb"))
    real = tmp_path / "real.deb"; real.write_bytes(art.read_bytes()); art.unlink(); os.symlink(real, art)
    s.request({"version": "1.0.1", "at": int(time.time())})
    assert s.go()["status"] == "refused" and s.run.calls == []


def test_bad_request_is_rejected_and_removed(setup):
    s = setup
    s.request(b'{"version": "1.0.1", "at": 1, "path": "/etc/shadow"}')
    assert s.go()["status"] == "rejected"
    assert not (s.data / "update-requests" / "install.json").exists() and s.events() == ["rejected"]


def test_checkout_install_runs_as_service_user(setup, monkeypatch):
    s = setup
    c = s.c
    c.layout, c.kind, c.service_user = "checkout", "checkout", "acrsvc"
    c.service_python = str(s.code / ".venv/bin/python")
    for k, v in (("ACR_SERVICE_USER", "acrsvc"), ("ACR_CODE_DIR", str(s.code)), ("ACR_SERVICE_PYTHON", c.service_python)):
        monkeypatch.setenv(k, v)
    s.stage("1.0.1", kind="checkout")
    s.request({"version": "1.0.1", "at": int(time.time())})
    monkeypatch.setattr(H, "install_helper_code", lambda inst, files: None)
    r = s.go()
    assert r["status"] == "updated", r
    writes = [c for c in s.run.calls if c[0] == "runuser"]
    assert writes and all(c[:4] == ["runuser", "-u", "acrsvc", "--"] for c in writes)
    assert any("tar -xzf -" in " ".join(c) for c in writes) and any("app.cli migrate" in " ".join(c) for c in writes)
    assert not any(c[0] in ("apt-get", "dnf", "cp", "tar") for c in s.run.calls)


def test_conf_roundtrip_and_strict_parse():
    c = H.Conf(instance="lab-gui", layout="checkout", kind="checkout", data_dir="/home/u/acr-data", code_dir="/home/u/acr",
               service_user="u", service_unit="lab-gui.service", health_url="https://127.0.0.1:8443/healthz",
               version_dropin="/etc/systemd/system/lab-gui.service.d/version.conf")
    c2 = H.parse_conf(c.dump())
    assert (c2.instance, c2.kind, c2.service_unit, c2.version_dropin) == ("lab-gui", "checkout", "lab-gui.service", c.version_dropin)
    for bad in ("RESTART_CMD=rm -rf /\n", "HEALTH_URL=https://evil.example/healthz\n", "SERVICE_UNIT=x;y.service\n", "LAYOUT=system\n"):
        with pytest.raises(H.HelperError):
            H.parse_conf(c.dump() + bad if "=" in bad and bad.split("=")[0] not in H.CONF_KEYS else
                         re.sub(rf"^{bad.split('=')[0]}=.*$", bad.strip(), c.dump(), flags=re.M))


def test_units_are_opt_in_and_root_only():
    c = H.Conf(instance="acr", layout="system", kind="deb", data_dir="/var/lib/acr", code_dir="/opt/acr", service_user="acr",
               service_unit="acr.service", health_url="https://127.0.0.1:8443/healthz")
    u = H.unit_files(c, "/usr/bin/python3")
    assert set(u) == {"acr-update-helper-acr.service", "acr-update-helper-acr.path", "acr-update-helper-acr.timer"}
    assert "\n[Install]" not in u["acr-update-helper-acr.timer"]  # started by the helper only while something is scheduled
    svc = u["acr-update-helper-acr.service"]
    assert "User=" not in svc and "Type=oneshot" in svc and "/usr/local/lib/acr-update-helper/acr/run.py run acr" in svc
    assert "PathModified=/var/lib/acr/update-requests" in u["acr-update-helper-acr.path"]
    # nothing enables the helper on install: install.sh and the package scripts do not mention it
    for f in ("deploy/linux/install.sh", "packaging/linux/postinst.sh"):
        assert "update-helper" not in open(f).read()


def test_trusted_path(tmp_path):
    assert H.trusted_path("/usr/bin/env") or os.geteuid() != 0
    assert not H.trusted_path(tmp_path / "nope")
    (tmp_path / "f").write_text("x")
    assert not H.trusted_path(tmp_path / "f")  # owned by the test user, not root


# ---------------- web side
def _client(cfg, tmp_path):
    from app.web import create_app
    c = TestClient(create_app(cfg, start_scheduler=False))
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    return c


def _csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/about").text).group(1)


@pytest.fixture
def web(cfg, tmp_path, monkeypatch):
    key, pub = _key()
    monkeypatch.setattr(U, "PINNED_KEYS", {"t": base64.b64encode(pub).decode()})
    monkeypatch.setenv("ACR_INSTALL_KIND", "deb")
    state_root = tmp_path / "helper-state"
    monkeypatch.setattr(H, "STATE_ROOT", state_root)
    cur = version.VERSION
    nxt = "99.0.0"
    release(tmp_path / "updates" / f"gui-{nxt}", nxt, key)
    release(tmp_path / "updates" / f"gui-{nxt}" / "rollback", cur, key)

    def enable():
        (state_root / "acr").mkdir(parents=True)
        (state_root / "acr" / "helper.json").write_text(json.dumps({"instance": "acr", "enabled": True, "kind": "deb", "data_dir": str(tmp_path)}))
    return types.SimpleNamespace(enable=enable, state=state_root / "acr", nxt=nxt, data=tmp_path)


def test_disabled_shows_command_and_how_to_enable(cfg, tmp_path, web):
    c = _client(cfg, tmp_path)
    t = c.get("/about").text
    assert "sudo acr update --version 99.0.0" in t and "update --enable-gui-install" in t
    assert 'name="ack"' not in t and "Get the latest version" in t and version.BUILD_DATE in t
    r = c.post("/about/install", data={"csrf": _csrf(c), "ack": "yes", "version": web.nxt})
    assert r.status_code == 409 and not (tmp_path / "update-requests" / "install.json").exists()


def test_enabled_install_flow(cfg, tmp_path, web, svc):
    web.enable()
    c = _client(cfg, tmp_path)
    t = c.get("/about").text
    assert 'name="ack"' in t and "Install now" in t and 'type="datetime-local"' in t and "server time" in t
    assert "a backup of the database" in t.lower() and "restored automatically" in t
    tok = _csrf(c)
    assert c.post("/about/install", data={"csrf": tok, "version": web.nxt}).status_code == 400          # no acknowledgement
    assert c.post("/about/install", data={"csrf": "bad", "ack": "yes", "version": web.nxt}).status_code == 400
    assert c.post("/about/install", data={"csrf": tok, "ack": "yes", "version": "98.0.0"}).status_code == 409  # not the download
    later = time.strftime("%Y-%m-%dT%H:%M", time.localtime(time.time() + 7200))
    r = c.post("/about/install", data={"csrf": tok, "ack": "yes", "version": web.nxt, "when": "later", "at": later})
    assert r.status_code == 200 and "scheduled for" in r.text and "Cancel scheduled install" in r.text
    req = json.loads((tmp_path / "update-requests" / "install.json").read_text())
    assert set(req) == {"version", "at"} and req["version"] == web.nxt
    assert c.post("/about/install", data={"csrf": tok, "ack": "yes", "version": web.nxt}).status_code == 409  # one at a time
    r = c.post("/about/install", data={"csrf": tok, "action": "cancel"})
    assert "cancelled" in r.text and not (tmp_path / "update-requests" / "install.json").exists()
    past = time.strftime("%Y-%m-%dT%H:%M", time.localtime(time.time() - 600))
    assert c.post("/about/install", data={"csrf": tok, "ack": "yes", "version": web.nxt, "when": "later", "at": past}).status_code == 400
    r = c.post("/about/install", data={"csrf": tok, "ack": "yes", "version": web.nxt, "when": "now"})
    assert "Installing 99.0.0 now" in r.text
    acts = [a["action"] for a in svc.db.q("SELECT action FROM audit WHERE action LIKE 'update.install.%' ORDER BY id")]
    assert acts == ["update.install.schedule", "update.install.cancel", "update.install.request"]


def test_helper_events_reach_audit_and_last_result_shows(cfg, tmp_path, web, svc):
    web.enable()
    S = H.State(web.state)
    S.event("start", version=web.nxt); S.event("failure", version=web.nxt, error="health check failed"); S.event("rollback", version=web.nxt)
    st = S.status(); st["last"] = {"version": web.nxt, "status": "rolled back", "finished": int(time.time()), "error": "health check failed", "backup": "/x/backup"}
    S.save_status(st)
    c = _client(cfg, tmp_path)
    t = c.get("/about").text
    assert "Last GUI install" in t and "rolled back" in t and "health check failed" in t
    c.get("/about")  # second view: no duplicates
    acts = [a["action"] for a in svc.db.q("SELECT action, actor FROM audit WHERE actor='acr-update-helper' ORDER BY id")]
    assert acts == ["update.install.start", "update.install.failure", "update.install.rollback"]
    assert audit.verify(svc.db)["ok"]


def test_non_admin_cannot_install(cfg, tmp_path, web, svc):
    web.enable()
    from app.web import create_app
    svc.add_user("vic", "Viewer-password-123456!", "viewer")
    svc.db.ex("INSERT INTO settings_kv(k,v) VALUES('rbac','on') ON CONFLICT(k) DO UPDATE SET v='on'")
    c = TestClient(create_app(cfg, start_scheduler=False))
    c.post("/login", data={"username": "vic", "password": "Viewer-password-123456!"}, follow_redirects=False)
    page = c.get("/about")
    assert page.status_code == 200 and "Install now" not in page.text
    tok = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
    for data in ({"ack": "yes", "version": web.nxt}, {"action": "cancel"}):
        assert c.post("/about/install", data={"csrf": tok, **data}).status_code == 403
    assert not (tmp_path / "update-requests" / "install.json").exists()
