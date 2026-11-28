# SPDX-License-Identifier: Apache-2.0
"""Change control phase 2: commit / config locks around apply and rollback, and a PAAT per-target lock."""
from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_panorama_live_push import LivePanorama, live_setup  # noqa: E402,F401
from test_push import FakeDevice, FWXML, fwtest  # noqa: E402,F401

from panlab import changecontrol, pusher  # noqa: E402


class LockingMixin:
    """PAN-OS-like lock table: the API admin is panlab-auto; other admins' locks can be pre-loaded."""

    def init_locks(self, others=None, fw_locks=None):
        self.lock_table = list(others or [])
        self.fw_locks = dict(fw_locks or {})
        self.lock_calls: list = []

    def locks(self):
        return [dict(lk) for lk in self.lock_table]

    def locks_on(self, serial):
        return [dict(lk, where=serial) for lk in self.fw_locks.get(serial, [])]

    def take_lock(self, kind, comment):
        if any(lk["kind"] == kind and lk["admin"] != "panlab-auto" for lk in self.lock_table):
            raise RuntimeError(f"{kind} lock is already held")
        self.lock_calls.append(("take", kind, comment))
        self.lock_table.append({"kind": kind, "admin": "panlab-auto", "scope": "shared", "created": "now", "comment": comment})

    def release_lock(self, kind):
        self.lock_calls.append(("release", kind))
        if not any(lk["kind"] == kind and lk["admin"] == "panlab-auto" for lk in self.lock_table):
            raise RuntimeError(f"{kind.capitalize()} lock is not currently held by panlab-auto")
        self.lock_table = [lk for lk in self.lock_table if not (lk["kind"] == kind and lk["admin"] == "panlab-auto")]

    def commit(self, description):
        # Like PAN-OS: a commit releases the committer's config and commit locks.
        self.lock_table = [lk for lk in self.lock_table if lk["admin"] != "panlab-auto"]
        return super().commit(description)

    def commit_all(self, cmd):
        self.locks_at_commit_all = sorted(lk["kind"] for lk in self.lock_table if lk["admin"] == "panlab-auto")
        return super().commit_all(cmd)


class LockingFirewall(LockingMixin, FakeDevice):
    def __init__(self, xml, **kw):
        super().__init__(xml, **kw)
        self.init_locks()


class LockingPanorama(LockingMixin, LivePanorama):
    def __init__(self, xml):
        super().__init__(xml)
        self.init_locks()


def _other(kind="commit", admin="alice", comment="maintenance"):
    return {"kind": kind, "admin": admin, "scope": "shared", "created": "2026/11/28 10:00:00", "comment": comment}


@pytest.fixture
def fw(fwtest):
    prof, cs, _ = fwtest
    return prof, cs, LockingFirewall(FWXML.read_text())


def _prep(prof, cs, dev):
    return pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev)


def test_apply_takes_and_releases_config_and_commit_locks(fw):
    prof, cs, dev = fw
    s = _prep(prof, cs, dev)
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert s["status"] == "committed"
    takes = [c for c in dev.lock_calls if c[0] == "take"]
    assert [c[1] for c in takes] == ["config", "commit"]
    assert all(c[2].startswith(f"panlab:{s['id']} CHG0001234 eng") for c in takes)
    assert [c for c in dev.lock_calls if c[0] == "release"] == [("release", "commit"), ("release", "config")]
    assert dev.lock_table == [] and changecontrol.paat_lock(prof, "fw-1") is None
    assert s["locks"][-1] == {"action": "apply", "device": ["config", "commit"], "released": ["commit", "config"]}
    acts = [a["action"] for a in pusher.read_audit(prof)]
    assert acts.index("lock-take") < acts.index("apply") < acts.index("lock-release")


def test_other_admins_lock_refuses_apply_and_keeps_session_prepared(fw):
    prof, cs, dev = fw
    s = _prep(prof, cs, dev)
    dev.lock_table.append(_other("config", "alice", "editing NAT"))
    with pytest.raises(pusher.PushError, match="config lock held by alice .*editing NAT"):
        pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert pusher.load_session(prof, s["id"])["status"] == "prepared"  # retry once alice is done
    assert not dev.dirty and dev.jobs == 0 and not [c for c in dev.lock_calls if c[0] == "take"]
    assert changecontrol.paat_lock(prof, "fw-1") is None
    refused = [a for a in pusher.read_audit(prof) if a["action"] == "apply"]
    assert refused[-1]["result"] == "refused" and "alice" in refused[-1]["detail"]
    dev.lock_table.clear()
    assert pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)["status"] == "committed"


def test_prepare_warns_about_other_admins_locks(fw):
    prof, cs, dev = fw
    dev.lock_table.append(_other("commit", "bob", ""))
    s = _prep(prof, cs, dev)
    assert s["status"] == "prepared" and s["locks_seen"][0]["admin"] == "bob"
    assert any("commit lock held by bob" in w for w in s["warnings"])
    assert dev.lock_calls == []  # prepare never takes a lock


def test_leftover_paat_device_lock_is_released_first(fw):
    prof, cs, dev = fw
    s = _prep(prof, cs, dev)
    dev.lock_table.append(_other("commit", "panlab-auto", "panlab:push-20261128-090000-abcdef CHG1 eng"))
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert s["status"] == "committed" and dev.lock_calls[0] == ("release", "commit")
    assert any(a["action"] == "lock-stale-released" for a in pusher.read_audit(prof))


def test_paat_lock_blocks_a_second_push_and_expires(fw, monkeypatch):
    prof, cs, dev = fw
    s = _prep(prof, cs, dev)
    lock = changecontrol._lock_path(prof, "fw-1")
    lock.write_text(json.dumps({"session": "push-other", "actor": "carol", "action": "apply",
                                "since": pusher.now().isoformat(timespec="seconds")}))
    with pytest.raises(pusher.PushError, match="PAAT lock on fw-1 is held by carol"):
        pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert lock.is_file() and not dev.dirty  # someone else's lock is never removed
    old = (pusher.now() - changecontrol.LOCK_TTL - timedelta(minutes=1)).isoformat(timespec="seconds")
    lock.write_text(json.dumps({"session": "push-other", "actor": "carol", "action": "apply", "since": old}))
    assert pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)["status"] == "committed"
    assert not lock.exists() and any(a["action"] == "lock-expired" for a in pusher.read_audit(prof))


def test_locks_released_when_the_write_fails(fw):
    prof, cs, dev = fw
    s = _prep(prof, cs, dev)

    def boom(*a, **k):
        raise RuntimeError("device went away")
    dev.set = boom
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert s["status"] == "failed" and dev.lock_table == []
    assert changecontrol.paat_lock(prof, "fw-1") is None


def test_rollback_also_holds_locks_and_refuses_on_foreign_lock(fw):
    prof, cs, dev = fw
    s = _prep(prof, cs, dev)
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    dev.lock_table.append(_other("commit", "dave", ""))
    with pytest.raises(pusher.PushError, match="dave"):
        pusher.rollback(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert pusher.load_session(prof, s["id"])["status"] == "committed"
    dev.lock_table.clear()
    dev.lock_calls.clear()
    s = pusher.rollback(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert s["status"] == "rolled-back" and [c[:2] for c in dev.lock_calls] == [
        ("take", "config"), ("take", "commit"), ("release", "commit"), ("release", "config")]


def test_panorama_push_checks_commit_locks_on_target_firewalls(live_setup):
    prof, cs, plain = live_setup
    dev = LockingPanorama(plain.xml)
    s = pusher.prepare(prof, cs, "cs-live", actor="eng", cr="CHG0001234", dev=dev)
    serials = changecontrol.push_serials(s)
    assert serials, "the Panorama push plan names target serials"
    dev.fw_locks[serials[0]] = [_other("commit", "local-admin", "fw maintenance")]
    with pytest.raises(pusher.PushError, match=f"commit lock on firewall {serials[0]} held by local-admin"):
        pusher.apply(prof, cs, s["id"], actor="eng", confirm_target=s["target"], dev=dev)
    assert not any(isinstance(c, tuple) and c[0] in ("set", "commit") for c in dev.calls)
    dev.fw_locks.clear()
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target=s["target"], dev=dev)
    assert s["status"] == "committed" and dev.lock_table == []
    assert dev.locks_at_commit_all == ["commit", "config"]  # re-taken after the Panorama commit released them
    assert any(a["action"] == "lock-retake" for a in pusher.read_audit(prof))
    assert not any(a["action"] == "lock-release-failed" for a in pusher.read_audit(prof))


def test_push_to_all_members_reads_device_group_members_from_the_backup(tmp_path):
    backup = tmp_path / "pano.xml"
    backup.write_text("<config><devices><entry name='localhost.localdomain'><device-group>"
                      "<entry name='Branches'><devices><entry name='0079000000001'/><entry name='0079000000002'/></devices></entry>"
                      "<entry name='DG-B'><devices><entry name='0079000000003'/></devices></entry>"
                      "</device-group></entry></devices></config>")
    A = "type=commit&action=all"
    cmd = ('<commit-all><shared-policy><device-group><entry name="Branches"></entry></device-group>'
           "<include-template>no</include-template></shared-policy></commit-all>")
    selfclosing = cmd.replace('<entry name="Branches"></entry>', '<entry name="Branches"/>')
    plan = [{"step": "commit to Panorama", "api": "type=commit", "cmd": "<commit/>"}]
    # "Branches" is a plain word of 8 letters: it must not be mistaken for a serial number
    for c in (cmd, selfclosing):
        assert changecontrol.push_serials({"backup": str(backup), "push_plan": plan + [{"api": A, "cmd": c}]}) == [
            "0079000000001", "0079000000002"]
    limited = cmd.replace('<entry name="Branches"></entry>', '<entry name="Branches"><devices><entry name="0079000000009"/></devices></entry>')
    assert changecontrol.push_serials({"backup": str(backup), "push_plan": [{"api": A, "cmd": limited}]}) == ["0079000000009"]
    assert changecontrol.dg_members(backup) == ["0079000000001", "0079000000002", "0079000000003"]
    assert changecontrol.dg_members(backup, ["DG-B"]) == ["0079000000003"]


class FakeXapi:
    def __init__(self, needs_vsys):
        self.needs_vsys, self.cmds, self.element_result = needs_vsys, [], None

    clock = None  # text for <show><clock/>; None = the device does not answer

    def op(self, cmd, extra_qs=None):
        self.cmds.append((cmd, extra_qs))
        if "<clock>" in cmd:
            if self.clock is None:
                raise RuntimeError("no clock")
            self.element_result = ET.fromstring(f"<result>{self.clock}\n</result>")
            return
        if self.needs_vsys and "<vsys>" not in cmd and "locks" in cmd:
            raise RuntimeError("Failed to list config locks. vsys not provided")
        kind = "config" if "config-locks" in cmd else "commit"
        self.element_result = ET.fromstring(
            f"<result><{kind}-locks><entry name='alice'><type>shared</type><name>shared</name>"
            f"<created>2026/11/28 21:45:26</created><comment><![CDATA[hands off]]></comment></entry></{kind}-locks></result>")


class _Fw:
    def __init__(self, needs_vsys):
        self.xapi = FakeXapi(needs_vsys)


@pytest.mark.parametrize("needs_vsys", [True, False])
def test_xapi_lock_listing_parses_both_shapes(needs_vsys):
    d = pusher.XapiDevice(_Fw(needs_vsys))
    locks = d.locks()
    assert [(lk["kind"], lk["admin"], lk["comment"]) for lk in locks] == [("config", "alice", "hands off"), ("commit", "alice", "hands off")]
    assert any("<vsys>all</vsys>" in c for c, _ in d.fw.xapi.cmds) == needs_vsys
    on = d.locks_on("007900000000001")
    assert [lk["kind"] for lk in on] == ["commit"] and on[0]["where"] == "007900000000001"
    d.take_lock("commit", "panlab:x <CR>")
    assert d.fw.xapi.cmds[-1][0] == "<request><commit-lock><add><comment>panlab:x &lt;CR&gt;</comment></add></commit-lock></request>"
    d.release_lock("config")
    assert d.fw.xapi.cmds[-1][0] == "<request><config-lock><remove></remove></config-lock></request>"


def test_gui_shows_lock_warning_refusal_and_lock_history(tmp_path, monkeypatch, fw):
    import re

    import panlab.web.app as web
    from test_push import _client, _login
    prof, cs, dev = fw
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(web, "device_factory", lambda p, t: dev)
    _login(c, "eng1", "pw-eng")
    dev.lock_table.append(_other("config", "alice", "editing NAT"))
    r = c.post("/push/fwtest/cs-test/prepare", data={"cr": "CHG0009999", "approved": "yes", "target": "fw-1"})
    assert "takes the device&#x27;s config and commit locks" in r.text or "config and commit locks" in r.text
    assert "Held by someone else at prepare" in r.text and "alice" in r.text
    sid = re.search(r"push-\d{8}-\d{6}-[0-9a-f]{6}", r.text).group(0)
    r = c.post(f"/push/fwtest/session/{sid}/apply", data={"confirm_target": "fw-1"})
    assert "Refused: another administrator holds a lock" in r.text and "prepared" in r.text
    dev.lock_table.clear()
    r = c.post(f"/push/fwtest/session/{sid}/apply", data={"confirm_target": "fw-1"})
    assert "committed" in r.text and "apply: PAAT lock + device config, commit locks; released commit, config" in r.text
    assert "lock-take" in c.get("/audit/fwtest").text


from datetime import datetime, timedelta, timezone  # noqa: E402


def test_clock_offset_reads_the_device_clock_and_rounds_to_a_quarter_hour():
    utc = datetime(2026, 11, 28, 22, 49, 20, tzinfo=timezone.utc)
    assert changecontrol.clock_offset("Sat Nov 28 14:49:29 PST 2026\n", utc) == (timedelta(hours=-8), "PST")
    assert changecontrol.clock_offset("Sat Nov 28 16:49:27 CST 2026", utc) == (timedelta(hours=-6), "CST")
    assert changecontrol.clock_offset("Sat Nov 28 22:49:25 UTC 2026", utc) == (timedelta(0), "UTC")
    assert changecontrol.clock_offset("Sun Nov 29 04:19:25 IST 2026", utc) == (timedelta(hours=5, minutes=30), "IST")
    assert changecontrol.clock_offset("garbage", utc) is None


def test_lock_time_shown_in_chicago_with_zone_label_for_any_device_zone():
    # The same instant, 2026-11-28 22:08:13 UTC, as three devices print it.
    for created, off, label in [("2026/11/28 14:08:13", timedelta(hours=-8), "PST"),
                                ("2026/11/28 16:08:13", timedelta(hours=-6), "CST"),
                                ("2026/11/28 22:08:13", timedelta(0), "UTC")]:
        d = changecontrol.to_chicago(created, off, label)
        assert d["created_utc"] == "2026-11-28T22:08:13+00:00" and d["created_ct"] == "2026-11-28 16:08:13 CST"
        assert d["device_zone"] == label and d["created"] == created
    summer = changecontrol.to_chicago("2026/07/01 12:00:00", timedelta(0), "UTC")
    assert summer["created_ct"] == "2026-07-01 07:00:00 CDT"  # daylight time gets its own label


def test_describe_uses_chicago_time_or_says_the_zone_is_unknown():
    lk = {"kind": "config", "admin": "alice", "comment": "x", "where": "", **changecontrol.to_chicago(
        "2026/11/28 14:08:13", timedelta(hours=-8), "PST")}
    assert changecontrol.describe(lk) == "config lock held by alice since 2026-11-28 16:08:13 CST (x)"
    bare = {"kind": "commit", "admin": "bob", "created": "2026/11/28 14:08:13", "comment": "", "where": "007"}
    assert changecontrol.describe(bare) == ("commit lock on firewall 007 held by bob since 2026/11/28 14:08:13 "
                                            "(device clock, zone unknown)")


def test_xapi_locks_carry_chicago_time_from_the_device_clock(monkeypatch):
    now_utc = datetime.now(timezone.utc)
    dev_local = (now_utc - timedelta(hours=8)).strftime("%a %b %d %H:%M:%S")
    fw = _Fw(False)
    fw.xapi.clock = f"{dev_local} PST {now_utc.year}"
    d = pusher.XapiDevice(fw)
    locks = d.locks()
    assert locks[0]["created"] == "2026/11/28 21:45:26"  # the device's own string is kept
    assert locks[0]["created_ct"].endswith(("CST", "CDT")) and locks[0]["device_zone"] == "PST"
    assert d.locks_on("0079")[0]["device_zone"] == "PST"
    assert ("<show><clock></clock></show>", {"target": "0079"}) in fw.xapi.cmds  # a managed firewall's own clock
    fw.xapi.clock = None  # clock unreadable: no guess
    assert "created_ct" not in pusher.XapiDevice(fw).locks()[0]
