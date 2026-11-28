# SPDX-License-Identifier: Apache-2.0
"""Change control for URL filter pushes, EDL object pushes and OS-upgrade steps: locks and change windows. Fakes only."""
from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_edl as te  # noqa: E402
import test_urlfilter as tu  # noqa: E402
from test_edl import env as edl_env  # noqa: E402,F401
from test_upgrade import fwtest  # noqa: E402,F401
from test_urlfilter import env as uf_env  # noqa: E402,F401
from test_urlfilter import env, web  # noqa: E402,F401

from panlab import changecontrol as cc  # noqa: E402
from panlab import edl, pusher  # noqa: E402
from panlab import urlfilter as uf  # noqa: E402
from panlab.upgrade import planner, runner  # noqa: E402

CT = ZoneInfo("America/Chicago")
SN = "007900000962556"


def closed_windows(mode="block"):
    """A change window that is open for an hour, starting two hours from now: so it is closed now."""
    t = datetime.now(CT) + timedelta(hours=2)
    return cc.parse_windows({"mode": mode, "windows": [{"days": list(cc.DAYS), "start": t.strftime("%H:%M"),
                                                        "end": (t + timedelta(hours=1)).strftime("%H:%M")}]})


class LockMixin:
    """Config / commit locks as PAN-OS keeps them: a commit releases the committer's locks."""

    def init_locks(self):
        self.held = {"config": [], "commit": []}
        self.member_locks: dict[str, list[dict]] = {}
        self.members = [SN]
        self.at_push: list[str] = []

    def other(self, kind, admin="someone-else", comment="maintenance"):
        self.held[kind].append({"admin": admin, "comment": comment})

    def locks(self):
        return [{"kind": k, "admin": h["admin"], "scope": "shared", "created": "2026/11/28 14:00:00", "comment": h["comment"],
                 "where": ""} for k in ("config", "commit") for h in self.held[k]]

    def locks_on(self, serial):
        return [{"kind": "commit", "admin": h["admin"], "scope": "shared", "created": "", "comment": h["comment"], "where": serial}
                for h in self.member_locks.get(serial, [])]

    def take_lock(self, kind, comment):
        busy = [h for h in self.held[kind] if h["admin"] != "panlab-api"]
        if busy:
            raise RuntimeError(f"{kind} locked by {busy[0]['admin']}")
        if not any(h["admin"] == "panlab-api" for h in self.held[kind]):
            self.held[kind].append({"admin": "panlab-api", "comment": comment})

    def release_lock(self, kind):
        if not any(h["admin"] == "panlab-api" for h in self.held[kind]):
            raise RuntimeError(f"{kind} lock is not currently held")
        self.held[kind] = [h for h in self.held[kind] if h["admin"] != "panlab-api"]

    def device_group_members(self, dg):
        return list(self.members)

    def mine(self):
        return sorted(k for k in self.held if any(h["admin"] == "panlab-api" for h in self.held[k]))

    def commit(self, description):
        out = super().commit(description)
        for k in self.held:  # PAN-OS drops the committer's locks when its commit finishes
            self.held[k] = [h for h in self.held[k] if h["admin"] != "panlab-api"]
        return out

    def commit_all(self, cmd):
        self.at_push = self.mine()
        return super().commit_all(cmd)


class UrlDev(LockMixin, tu.FakeUrlDevice):
    def __init__(self):
        super().__init__()
        self.init_locks()


class EdlDev(LockMixin, te.FakeDev):
    def __init__(self):
        super().__init__()
        self.init_locks()


def audits(prof, *names):
    return [a for a in pusher.read_audit(prof) if a["action"] in names]


# ---------------------------------------------------------------- URL filter

def _uf_request(prof, cfg, dev, cr="CHG0001234"):
    r = uf.create_request(prof, cfg, uf.read_live(dev, cfg), actor="req1", desired={"gambling": "block"})
    uf.approve(prof, cfg, r, dev, actor="appr", cr=cr)
    return r


def test_url_filter_push_holds_locks_retakes_them_for_the_push_and_releases(uf_env):
    prof, cfg = tu._ctx()
    dev = UrlDev()
    r = _uf_request(prof, cfg, dev)
    uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano")
    assert r["status"] == "pushed", r.get("result")
    assert dev.at_push == ["commit", "config"]  # taken again after the commit, before the push to the device group
    assert dev.mine() == [] and cc.paat_lock(prof, "pano") is None
    assert {"lock-take", "lock-retake", "lock-release"} <= {a["action"] for a in audits(prof, "lock-take", "lock-retake", "lock-release")}
    uf.rollback(prof, cfg, r, dev, actor="appr", confirm_target="pano")
    assert r["status"] == "rolled-back" and dev.at_push == ["commit", "config"] and dev.mine() == []


def test_url_filter_push_refuses_another_admins_lock_and_writes_nothing(uf_env):
    prof, cfg = tu._ctx()
    dev = UrlDev()
    r = _uf_request(prof, cfg, dev)
    dev.other("config", "jdoe", "patching")
    with pytest.raises(uf.UrlFilterError, match="another administrator holds a lock.*config lock held by jdoe.*patching"):
        uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano")
    assert r["status"] == "approved" and not dev.writes and not dev.commits and cc.paat_lock(prof, "pano") is None
    dev.held["config"] = []
    dev.member_locks[SN] = [{"admin": "fw-admin", "comment": "on the firewall"}]  # a commit lock on a device-group member
    with pytest.raises(uf.UrlFilterError, match=f"commit lock on firewall {SN}"):
        uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano")
    assert not dev.writes and dev.mine() == []
    assert audits(prof, "urlfilter_push")[-1]["result"] == "refused"


def test_url_filter_change_window_blocks_push_not_rollback(uf_env):
    prof, cfg = tu._ctx()
    dev = UrlDev()
    r = _uf_request(prof, cfg, dev)
    prof.change_windows = closed_windows()
    with pytest.raises(uf.UrlFilterError, match="outside the change window"):
        uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano", window_reason="please", window_admin=False)
    with pytest.raises(uf.UrlFilterError, match="needs a reason"):
        uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano", window_admin=True)
    assert r["status"] == "approved" and not dev.writes
    uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano", window_reason="outage fix CHG0001234", window_admin=True)
    assert r["status"] == "pushed" and r["push_window"]["outside"] == "override"
    uf.rollback(prof, cfg, r, dev, actor="appr", confirm_target="pano")  # never blocked
    assert r["status"] == "rolled-back" and r["rollback_window"]["outside"] == "rollback is always allowed"
    assert {a["action"] for a in audits(prof, "window-override", "window-outside")} == {"window-override", "window-outside"}


def test_url_filter_warn_mode_records_the_reason(uf_env):
    prof, cfg = tu._ctx()
    dev = UrlDev()
    r = _uf_request(prof, cfg, dev)
    prof.change_windows = closed_windows("warn")
    r = uf.push(prof, cfg, r, dev, actor="appr", confirm_target="pano", window_reason="warned and recorded")
    assert r["status"] == "pushed" and r["push_window"]["outside"] == "warn" and r["push_window"]["reason"] == "warned and recorded"


def test_url_filter_page_shows_window_reason_to_admins_and_refuses_others(web, env):
    client, devs = web
    (env / "none").mkdir(exist_ok=True)
    t = datetime.now(CT) + timedelta(hours=2)
    (env / "none" / "acme.yaml").write_text(
        "change_windows:\n  mode: block\n  windows:\n    - {days: [mon, tue, wed, thu, fri, sat, sun], "
        f"start: '{t:%H:%M}', end: '{t + timedelta(hours=1):%H:%M}'}}\n")
    rq = client("req-acme", "pw-req-1234567")
    rid = rq.post("/urlfilter/acme/new", data={"cat__gambling": "block"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1]
    boss = client("boss", "pw-boss-123456")
    boss.post(f"/urlfilter/acme/{rid}/approve", data={"cr": "CHG0001234"})
    page = boss.get(f"/urlfilter/acme/{rid}").text
    assert "Outside the change window" in page and "name='window_reason'" in page and "Platform admin override" in page
    appr = client("appr-acme", "pw-app-1234567")
    assert "Only a platform admin can override" in appr.get(f"/urlfilter/acme/{rid}").text
    r = appr.post(f"/urlfilter/acme/{rid}/push", data={"confirm_target": "pano"}, follow_redirects=False)
    assert "outside" in r.headers["location"].lower() and not devs["pano"].commits
    boss.post(f"/urlfilter/acme/{rid}/push", data={"confirm_target": "pano", "window_reason": "customer outage, CHG0001234"})
    v = boss.get(f"/urlfilter/acme/{rid}").text
    assert ">pushed<" in v and devs["pano"].commit_alls
    assert "Rolling back is always allowed" in v


# ---------------------------------------------------------------- EDL objects

def _edl_object(prof, dev):
    meta = te._list(prof)
    r = edl.create_object_request(prof, "blk-ip", actor="admin1", name="EDL-TEST-IP", where="",
                                  url=edl.hosted_url(prof, meta, "http://paat.example.net"))
    edl.approve_object(prof, r["id"], dev, actor="isso1", cr="CHG0001")
    return r


def test_edl_object_push_and_rollback_hold_locks_and_retake_for_the_push(edl_env):
    prof = te._prof()
    dev = EdlDev()
    r = _edl_object(prof, dev)
    p = edl.push_object(prof, r["id"], dev, actor="op1", confirm_target="pano")
    assert p["status"] == "pushed" and dev.at_push == ["commit", "config"] and dev.mine() == []
    assert cc.paat_lock(prof, "pano") is None
    rb = edl.rollback_object(prof, r["id"], dev, actor="op1", confirm_target="pano")
    assert rb["status"] == "rolled-back" and dev.at_push == ["commit", "config"] and dev.mine() == []


def test_edl_object_push_refuses_a_foreign_lock_and_the_window(edl_env):
    prof = te._prof()
    dev = EdlDev()
    r = _edl_object(prof, dev)
    dev.other("commit", "jdoe", "commit in progress")
    with pytest.raises(edl.EdlError, match="commit lock held by jdoe"):
        edl.push_object(prof, r["id"], dev, actor="op1", confirm_target="pano")
    assert not dev.commits and dev.backups == 0 and edl.load_object_request(prof, r["id"])["status"] == "approved"
    dev.held["commit"] = []
    prof.change_windows = closed_windows()
    with pytest.raises(edl.EdlError, match="outside the change window"):
        edl.push_object(prof, r["id"], dev, actor="op1", confirm_target="pano")
    assert not dev.commits and dev.backups == 0
    p = edl.push_object(prof, r["id"], dev, actor="op1", confirm_target="pano", window_reason="emergency CHG0001", window_admin=True)
    assert p["status"] == "pushed" and p["push_window"]["outside"] == "override"
    rb = edl.rollback_object(prof, r["id"], dev, actor="op1", confirm_target="pano")
    assert rb["status"] == "rolled-back"


# ---------------------------------------------------------------- OS upgrade steps

def _armed(fwtest, monkeypatch, sel):
    prof, pano, fw, fac = fwtest
    monkeypatch.setenv("PANLAB_UPGRADE_EXECUTE", "1")
    plan = planner.build_plan(prof, planner.discover_customer(prof), sel)
    return prof, pano, fw, fac, runner.arm(prof, plan, actor="e", cr="CHG1", approved=True, ack_yellow=True)


def _until(prof, plan, fac, action, device=None, **kw):
    """Run steps until the next one is ``action`` (on ``device`` when given)."""
    while True:
        s = runner.next_step(plan)
        if s["action"] == action and (device is None or s["device_name"] == device):
            return plan
        plan = (runner.poll(prof, plan, fac) if s["status"] == "running"
                else runner.start_step(prof, plan, actor="e", confirm=s["hostname"], factory=fac, **kw))
        assert plan["status"] != "stopped"


def test_install_holds_config_and_commit_locks_until_the_job_ends(fwtest, monkeypatch):
    prof, pano, fw, fac, plan = _armed(fwtest, monkeypatch, {"t:pano": "11.1.13-h9"})
    plan = _until(prof, plan, fac, "install")
    assert pano.locks == {"config": [], "commit": []}
    plan = runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    step = next(s for s in plan["steps"] if s["action"] == "install")
    assert step["status"] == "running" and step["locks"]["device"] == ["config", "commit"]
    assert [lk["admin"] for lk in pano.locks["config"] + pano.locks["commit"]] == ["panlab-api", "panlab-api"]
    assert cc.paat_lock(prof, "pano")["session"].endswith(f"step{step['n']}")
    plan = runner.poll(prof, plan, fac)
    while next(s for s in plan["steps"] if s["action"] == "install")["status"] == "running":
        plan = runner.poll(prof, plan, fac)
    assert pano.locks == {"config": [], "commit": []} and cc.paat_lock(prof, "pano") is None
    step = next(s for s in plan["steps"] if s["action"] == "install")
    assert step["status"] == "ok" and step["locks"]["done"] and step["locks"]["released"] == ["commit", "config"]
    assert {"lock-take", "lock-release"} <= {a["action"] for a in pusher.read_audit(prof)}


def test_failed_install_job_still_releases_the_locks(fwtest, monkeypatch):
    prof, pano, fw, fac, plan = _armed(fwtest, monkeypatch, {"t:pano": "11.1.13-h9"})
    orig = pano._job
    pano._job = lambda kind, ok=True, details="": orig(kind, ok=kind != "SWInstall", details="disk full")
    plan = _until(prof, plan, fac, "install")
    plan = runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    assert pano.locks["config"]
    while plan["status"] != "stopped":
        plan = runner.poll(prof, plan, fac)
    assert pano.locks == {"config": [], "commit": []} and cc.paat_lock(prof, "pano") is None


def test_install_and_reboot_refuse_while_another_admin_holds_a_lock(fwtest, monkeypatch):
    prof, pano, fw, fac, plan = _armed(fwtest, monkeypatch, {"t:pano": "11.1.13-h9"})
    plan = _until(prof, plan, fac, "install")
    pano.locks["commit"].append({"admin": "jdoe", "comment": "committing"})
    with pytest.raises(runner.UpgradeRefused, match="another administrator holds a lock.*commit lock held by jdoe"):
        runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    assert next(s for s in plan["steps"] if s["action"] == "install")["status"] == "pending"
    assert not any("<software><install>" in w for w in pano.writes) and pano.locks["config"] == []
    pano.locks["commit"] = []
    plan = runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    while runner.next_step(plan)["action"] != "reboot":
        plan = runner.poll(prof, plan, fac)
    pano.locks["config"].append({"admin": "jdoe", "comment": "editing"})
    with pytest.raises(runner.UpgradeRefused, match="config lock held by jdoe"):
        runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    assert not any("<restart>" in w for w in pano.writes)
    pano.locks["config"] = []
    plan = runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    assert runner.next_step(plan)["action"] == "wait"


def test_upgrade_change_window_gates_install_and_reboot_but_not_staging(fwtest, monkeypatch):
    prof, pano, fw, fac, plan = _armed(fwtest, monkeypatch, {"t:pano": "11.1.13-h9"})
    prof.change_windows = closed_windows()
    plan = _until(prof, plan, fac, "install")  # backup, content and download are staging: not gated
    assert any(s["action"] == "download" and s["status"] == "ok" for s in plan["steps"])
    with pytest.raises(runner.UpgradeRefused, match="Upgrade install refused: outside the change window"):
        runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac, window_reason="need it", window_admin=False)
    with pytest.raises(runner.UpgradeRefused, match="needs a reason"):
        runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac, window_admin=True)
    assert pano.locks == {"config": [], "commit": []} and cc.paat_lock(prof, "pano") is None
    plan = runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac, window_reason="emergency patch CHG1", window_admin=True)
    step = next(s for s in plan["steps"] if s["action"] == "install")
    assert step["status"] == "running" and step["window"]["outside"] == "override" and step["window"]["reason"] == "emergency patch CHG1"
    while runner.next_step(plan)["action"] != "reboot":
        plan = runner.poll(prof, plan, fac)
    with pytest.raises(runner.UpgradeRefused, match="Upgrade reboot refused"):
        runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac)
    assert {"window-override", "window-outside"} <= {a["action"] for a in pusher.read_audit(prof)}
    prof.change_windows = closed_windows("warn")
    plan = runner.start_step(prof, plan, actor="e", confirm="PANO", factory=fac, window_reason="warned")
    assert next(s for s in plan["steps"] if s["action"] == "reboot")["window"]["outside"] == "warn"


def test_managed_firewall_locks_go_to_the_firewall_through_panorama(fwtest, monkeypatch):
    prof, pano, fw, fac, plan = _armed(fwtest, monkeypatch, {"t:pano": "11.1.13-h9", "t:palo": "11.1.13-h9"})
    plan = _until(prof, plan, fac, "install", device="palo")
    plan = runner.start_step(prof, plan, actor="e", confirm="FW", factory=fac)
    assert [lk["admin"] for lk in fw.locks["config"]] == ["panlab-api"] and pano.locks == {"config": [], "commit": []}
    assert cc.paat_lock(prof, "pano:F1") is not None and cc.paat_lock(prof, "pano") is None
    while next(s for s in plan["steps"] if s["action"] == "install" and s["device_name"] == "palo")["status"] == "running":
        plan = runner.poll(prof, plan, fac)
    assert fw.locks == {"config": [], "commit": []} and cc.paat_lock(prof, "pano:F1") is None


def test_upgrade_run_page_asks_admins_for_the_window_reason_on_install_only(fwtest, tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from panlab.web import auth
    from panlab.web.app import app

    prof, pano, fw, fac, plan = _armed(fwtest, monkeypatch, {"t:pano": "11.1.13-h9"})
    od = tmp_path / "ovr"
    od.mkdir()
    t = datetime.now(CT) + timedelta(hours=2)
    (od / "vlab.yaml").write_text("change_windows:\n  mode: block\n  windows:\n    - {days: [mon, tue, wed, thu, fri, sat, sun], "
                                  f"start: '{t:%H:%M}', end: '{t + timedelta(hours=1):%H:%M}'}}\n")
    monkeypatch.setenv("PANLAB_CUSTOMER_OVERRIDE_DIR", str(od))
    uf = tmp_path / "users.yaml"
    monkeypatch.setenv("PANLAB_USERS_FILE", str(uf))
    auth.add_user("boss", "admin", "pw-boss-123456", uf)
    auth.add_user("eng1", "engineer", "pw-eng", uf)
    prof = __import__("panlab.customers", fromlist=["x"]).load_profile("vlab")
    plan = _until(prof, plan, fac, "download")
    run = f"/upgrade/vlab/run/{plan['id']}"
    c = TestClient(app)
    c.post("/login", data={"username": "boss", "password": "pw-boss-123456"})
    assert "window_reason" not in c.get(run).text  # a download only stages the image: no gate, no reason field
    plan = _until(prof, plan, fac, "install")
    page = c.get(run).text
    assert "Outside the change window" in page and "name='window_reason'" in page
    c.post("/login", data={"username": "eng1", "password": "pw-eng"})
    assert "Only a platform admin can override" in c.get(run).text
    r = c.post(run + "/next", data={"confirm": "PANO", "window_reason": "nope"})
    assert "Refused" in r.text and "outside the change window" in r.text
    c.post("/login", data={"username": "boss", "password": "pw-boss-123456"})
    r = c.post(run + "/next", data={"confirm": "PANO", "window_reason": "customer outage CHG1"})
    assert "Refused" not in r.text and pano.locks["config"]
