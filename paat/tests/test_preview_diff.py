# SPDX-License-Identifier: Apache-2.0
"""Change control phase 2: side-by-side preview (running at prepare vs candidate after the change)."""
from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_push import FWXML, _client, _login, fwtest  # noqa: E402,F401

from panlab import changecontrol, pusher  # noqa: E402

VSYS = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"
RULES = VSYS + "/rulebase/security/rules"


def root():
    return ET.fromstring(FWXML.read_text())


def kinds(p):
    return [k for _, _, k in changecontrol.side_by_side(p["running"], p["candidate"])]


def test_new_rule_shows_absent_vs_full_entry():
    op = {"op": "set", "xpath": RULES, "kind": "rule", "name": "NEW-1",
          "element": "<entry name='NEW-1'><from><member>LAN</member></from><action>allow</action></entry>"}
    p = changecontrol.preview_op(root(), op)
    assert p["running"].startswith("(new") and '<entry name="NEW-1">' in p["candidate"] and p["where"] == "vsys1"
    assert "add" in kinds(p)


def test_member_added_to_existing_rule_shows_the_list_before_and_after():
    op = {"op": "set", "xpath": RULES + "/entry[@name='LAN-to-internet']/source", "kind": "rule-member",
          "name": "LAN-to-internet:source:10.9.9.9", "element": "<member>10.9.9.9</member>"}
    p = changecontrol.preview_op(root(), op)
    assert "<member>any</member>" in p["running"] and "10.9.9.9" not in p["running"]
    assert "<member>any</member>" in p["candidate"] and "<member>10.9.9.9</member>" in p["candidate"]
    rows = changecontrol.side_by_side(p["running"], p["candidate"])
    assert any(k in ("add", "chg") and "10.9.9.9" in right for _, right, k in rows)


def test_existing_object_edit_merges_like_pan_os_set():
    op = {"op": "set", "xpath": VSYS + "/address", "kind": "address", "name": "LAN-PRINTER",
          "element": "<entry name='LAN-PRINTER'><description>moved</description></entry>"}
    p = changecontrol.preview_op(root(), op)
    assert "<description>moved</description>" in p["candidate"] and "moved" not in p["running"]
    assert p["running"].splitlines()[0] == p["candidate"].splitlines()[0]  # same object, merged


def test_delete_and_move():
    p = changecontrol.preview_op(root(), {"op": "delete", "xpath": RULES + "/entry[@name='LAN-to-internet']",
                                          "kind": "rule", "name": "LAN-to-internet"})
    assert '<entry name="LAN-to-internet">' in p["running"] and p["candidate"] == "(deleted)"
    p = changecontrol.preview_op(root(), {"op": "move", "xpath": RULES + "/entry[@name='LAN-to-internet']",
                                          "where": "before", "dst": "X", "kind": "rule", "name": "LAN-to-internet"})
    assert p["running"] == "rule LAN-to-internet: position 1 of 1" and p["candidate"] == "rule LAN-to-internet: moved before X"


def test_prepare_stores_preview_and_session_page_shows_two_columns(tmp_path, monkeypatch, fwtest):
    import panlab.web.app as web
    prof, cs, dev = fwtest
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(web, "device_factory", lambda p, t: dev)
    _login(c, "eng1", "pw-eng")
    r = c.post("/push/fwtest/cs-test/prepare", data={"cr": "CHG0009999", "approved": "yes", "target": "fw-1"})
    sid = re.search(r"push-\d{8}-\d{6}-[0-9a-f]{6}", r.text).group(0)
    s = pusher.load_session(prof, sid)
    assert len(s["preview"]) == len(s["ops"]) and all(it["rows"] for it in s["preview"])
    rule = next(o["name"] for o in s["ops"] if o["kind"] == "rule")
    assert "Preview: running vs candidate" in r.text and "Candidate after this change" in r.text and rule in r.text
    assert r.text.index("Preview: running vs candidate") < r.text.index("Dry-run diff")
    assert not dev.dirty  # still nothing written


def test_reviewer_preview_page_before_and_after_a_backup(tmp_path, monkeypatch, fwtest):
    import panlab.web.app as web
    prof, cs, dev = fwtest
    c = _client(tmp_path, monkeypatch)
    monkeypatch.setattr(web, "device_factory", lambda p, t: dev)
    _login(c, "viewer1", "pw-viewer")
    page = c.get("/changesets/fwtest/cs-test/preview").text
    assert "No backup of this device yet" in page and "Approval" in page
    pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev)  # leaves a pre-push backup
    page = c.get("/changesets/fwtest/cs-test/preview").text
    assert "Against the newest backup" in page and "fw-1-pre-push-" in page
    assert "Plan (plain language)" in page and "Running now (backup at prepare)" in page and "+ rule " in page
    assert "Side-by-side preview" in c.get("/changesets/fwtest/cs-test/changeplan").text


def test_reviewer_preview_ignores_pre_rollback_backups(fwtest):
    prof, cs, dev = fwtest
    s = pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev)
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    pusher.rollback(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    p = pusher.offline_preview(prof, cs)[0]
    assert "-pre-rollback-" not in p["backup"] and not p["errors"] and p["preview"]
