# SPDX-License-Identifier: Apache-2.0
"""Change control phase 2: rollback point after a live push, one-click Roll back, verification against the snapshot."""
from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_panorama_live_push import live_setup  # noqa: E402,F401
from test_push import _client, _login, fwtest  # noqa: E402,F401

from panlab import changecontrol, pusher  # noqa: E402


def _push(prof, cs, dev, target="fw-1", stem="cs-test"):
    s = pusher.prepare(prof, cs, stem, actor="eng", cr="CHG0001234", dev=dev)
    return pusher.apply(prof, cs, s["id"], actor="eng", confirm_target=target, dev=dev)


def test_commit_records_rollback_point_with_pre_push_snapshot(fwtest):
    prof, cs, dev = fwtest
    before = dev.export_running()
    s = _push(prof, cs, dev)
    rp = s["rollback_point"]
    assert s["status"] == "committed" and rp["by"] == "eng" and rp["commit_job"] == "1"
    assert rp["items"] == len(s["rollback_ops"]) > 0
    snap = Path(rp["snapshot"])
    assert snap.is_file() and "pre-apply" in snap.name and snap.read_text() == before
    assert [a for a in pusher.read_audit(prof) if a["action"] == "rollback-point"][0]["result"] == "recorded"


def test_rollback_verifies_against_the_snapshot(fwtest):
    prof, cs, dev = fwtest
    s = _push(prof, cs, dev)
    s = pusher.rollback(prof, cs, s["id"], actor="eng2", confirm_target="fw-1", dev=dev)
    snap = [v for v in s["rollback_verify"] if v["check"].startswith("matches the pre-push snapshot")]
    assert s["status"] == "rolled-back" and snap and snap[0]["ok"]
    assert ET.tostring(dev.running) is not None


def test_rollback_flags_an_item_that_existed_before_the_push(fwtest):
    prof, cs, dev = fwtest
    s = _push(prof, cs, dev)
    # Tamper: pretend the snapshot already had the new rule, so the rollback would remove something it did not create.
    snap = Path(s["rollback_point"]["snapshot"])
    root = ET.fromstring(snap.read_text())
    rule_op = next(o for o in s["rollback_ops"] if o["kind"] == "rule")
    parent = changecontrol.find_node(root, rule_op["xpath"].rsplit("/", 1)[0])
    ET.SubElement(parent, "entry", {"name": rule_op["name"]})
    snap.write_text(ET.tostring(root, encoding="unicode"))
    s = pusher.rollback(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    bad = [v for v in s["rollback_verify"] if not v["ok"]]
    assert s["status"] == "rollback-failed" and "existed before the push: rule " + rule_op["name"] in bad[0]["detail"]


def test_find_node_handles_names_and_members():
    root = ET.fromstring("<config><devices><entry name='a'><vsys><entry name='vsys1'><tag><member>x</member>"
                         "<member>y</member></tag></entry></vsys></entry></devices></config>")
    assert changecontrol.find_node(root, "/config/devices/entry[@name='a']/vsys/entry[@name='vsys1']").get("name") == "vsys1"
    assert changecontrol.find_node(root, "/config/devices/entry[@name='a']/vsys/entry[@name='vsys1']/tag/member[text()='y']").text == "y"
    assert changecontrol.find_node(root, "/config/devices/entry[@name='b']") is None
    assert changecontrol.find_node(root, "/shared/x") is None


def test_panorama_rollback_checks_firewalls_no_longer_match(live_setup):
    prof, cs, dev = live_setup
    hits = {"phase": "applied"}
    target = next(t for t in prof.targets if t.type == "panorama")
    by_query = {(sn, q["from"], q["to"], q["source"]): name
                for name, q, sns in pusher._match_queries_with_targets(cs, target, "panorama") for sn in sns}
    assert by_query, "the synthetic Panorama change set targets firewalls by serial"

    def policy_match_on(serial, q):
        return by_query.get((serial, q["from"], q["to"], q["source"])) if hits["phase"] == "applied" else "deny-all"
    dev.policy_match_on = policy_match_on
    s = pusher.prepare(prof, cs, "cs-live", actor="eng", cr="CHG0001234", dev=dev)
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="pano-synth", dev=dev)
    assert s["status"] == "committed" and s["rollback_point"], [v for v in s["verify"] if not v["ok"]]
    hits["phase"] = "rolled"
    s = pusher.rollback(prof, cs, s["id"], actor="eng", confirm_target="pano-synth", dev=dev)
    fw = [v for v in s["rollback_verify"] if v["check"].startswith("firewall ")]
    assert s["status"] == "rolled-back" and fw and all(v["ok"] and "no longer matches" in v["check"] for v in fw)


def test_rollback_check_reads_device_group_members_when_the_plan_names_no_serials(live_setup, tmp_path):
    prof, cs, dev = live_setup
    target = next(t for t in prof.targets if t.type == "panorama")
    named = {sn for _n, _q, sns in pusher._match_queries_with_targets(cs, target, "panorama") for sn in sns}
    assert named
    for g in cs["groups"]:
        for r in g["rules"]:
            r["target_devices"] = []
    group = next(g["device_group"] for g in cs["groups"] if g.get("device_group"))
    backup = tmp_path / "pano.xml"
    backup.write_text("<config><devices><entry name='localhost.localdomain'><device-group>"
                      f"<entry name='{group}'><devices>" + "".join(f"<entry name='{sn}'/>" for sn in sorted(named)) +
                      "</devices></entry></device-group></entry></devices></config>")
    seen = []
    dev.policy_match_on = lambda sn, q: seen.append(sn) or "deny-all"
    out = pusher.firewall_rollback_checks(dev, cs, target, backup)
    assert out and all(v["ok"] and "member of device group" in v["check"] for v in out) and set(seen) == named
    # the backup is unreadable and no serials are named: say so, do not pass silently
    out = pusher.firewall_rollback_checks(dev, cs, target, tmp_path / "missing.xml")
    assert out and all("not run" in v["check"] for v in out)


def test_one_click_rollback_from_history_and_push_page(tmp_path, monkeypatch, fwtest):
    import panlab.web.app as web
    prof, cs, dev = fwtest
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(web, "device_factory", lambda p, t: dev)
    _login(c, "eng1", "pw-eng")
    r = c.post("/push/fwtest/cs-test/prepare", data={"cr": "CHG0009999", "approved": "yes", "target": "fw-1"})
    sid = re.search(r"push-\d{8}-\d{6}-[0-9a-f]{6}", r.text).group(0)
    r = c.post(f"/push/fwtest/session/{sid}/apply", data={"confirm_target": "fw-1"})
    assert "Rollback point (CR CHG0009999)" in r.text and "pre-apply" in r.text and "Roll back this push" in r.text
    page = c.get("/push/fwtest/cs-test").text
    assert "Pushes of this change set" in page and sid in page and f"/push/fwtest/session/{sid}/rollback" in page
    hist = c.get("/push/fwtest/history").text
    assert "Recent pushes" in hist and sid in hist and "cs-test" in hist and "type fw-1" in hist
    r = c.post(f"/push/fwtest/session/{sid}/rollback", data={"confirm_target": "fw-1"})
    assert "rolled-back" in r.text and "matches the pre-push snapshot" in r.text
    hist = c.get("/push/fwtest/history").text
    assert "rolled-back" in hist and f"/push/fwtest/session/{sid}/rollback" not in hist
