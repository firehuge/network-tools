# SPDX-License-Identifier: Apache-2.0
"""Change control phase 2: optional per-customer change windows (block or warn) with an audited admin override."""
from __future__ import annotations

import re
import sys
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_push import FakeDevice, FWXML, _client, _login, fwtest  # noqa: E402,F401

from panlab import changecontrol, pusher  # noqa: E402
from panlab.customers import load_profile  # noqa: E402
from panlab.web import auth  # noqa: E402

CT = ZoneInfo("America/Chicago")
NIGHTS = {"mode": "block", "windows": [{"days": ["mon", "tue", "wed", "thu"], "start": "22:00", "end": "05:00"}]}


def at(monkeypatch, y, m, d, hh, mm=0):
    when = datetime(y, m, d, hh, mm, tzinfo=CT)
    monkeypatch.setattr(changecontrol, "_now", lambda: when)
    return when


class P:
    def __init__(self, raw):
        self.change_windows = changecontrol.parse_windows(raw)


# 2026-11-30 is a Monday.
@pytest.mark.parametrize("day,hh,mm,inside", [
    (30, 21, 59, False),   # Mon before the window
    (30, 22, 0, True),     # Mon 22:00 opens
    (1, 3, 0, True),       # Tue 03:00, still Monday night's window
    (1, 5, 0, False),      # Tue 05:00 closed (end is exclusive)
    (4, 3, 0, True),       # Fri 03:00, Thursday night's window
    (4, 22, 30, False),    # Fri night: no window
    (5, 3, 0, False),      # Sat 03:00: Friday has no window
])
def test_window_math_overnight(monkeypatch, day, hh, mm, inside):
    month = 11 if day == 30 else 12
    at(monkeypatch, 2026, month, day, hh, mm)
    st = changecontrol.window_status(P(NIGHTS))
    assert st["configured"] and st["inside"] is inside


def test_next_window_and_summary(monkeypatch):
    at(monkeypatch, 2026, 12, 4, 12)  # Friday noon
    st = changecontrol.window_status(P(NIGHTS))
    assert st["next"] == "2026-12-07T22:00-06:00"  # Monday night
    assert st["summary"] == "Mon, Tue, Wed, Thu 22:00-05:00 (CT)"


def test_no_windows_means_no_restriction(monkeypatch):
    st = changecontrol.window_status(P(None))
    assert st == {"configured": False, "inside": True, "mode": "block", "summary": "no change windows set"}


@pytest.mark.parametrize("raw,msg", [
    ({"mode": "maybe"}, "block or warn"),
    ({"windows": [{"days": ["funday"], "start": "22:00", "end": "05:00"}]}, "not one of"),
    ({"windows": [{"start": "25:00", "end": "05:00"}]}, "HH:MM"),
    ({"timezone": "Mars/Base", "windows": []}, None),
])
def test_bad_window_config_is_rejected(raw, msg):
    with pytest.raises(Exception, match=msg):
        changecontrol.parse_windows(raw)


def test_server_override_file_sets_windows(tmp_path, monkeypatch):
    od = tmp_path / "etc"
    od.mkdir()
    (od / "fwtest.yaml").write_text("change_windows:\n  mode: warn\n  windows:\n    - {days: [sat], start: '01:00', end: '04:00'}\n")
    monkeypatch.setenv("PANLAB_CUSTOMER_OVERRIDE_DIR", str(od))
    cw = load_profile("fwtest").change_windows
    assert cw["mode"] == "warn" and cw["windows"] == [{"days": ["sat"], "start": "01:00", "end": "04:00"}]


@pytest.fixture
def nights(fwtest, monkeypatch):
    prof, cs, dev = fwtest
    prof.change_windows = changecontrol.parse_windows(NIGHTS)
    return prof, cs, dev


def _audit(prof, action):
    return [a for a in pusher.read_audit(prof) if a["action"] == action]


def test_prepare_blocked_outside_window_without_touching_the_device(nights, monkeypatch):
    prof, cs, dev = nights
    at(monkeypatch, 2026, 12, 4, 14)
    calls = []
    dev.export_running = lambda: calls.append("export") or ""
    with pytest.raises(pusher.PushError, match="outside the change window .*Only a platform admin can override"):
        pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev)
    assert calls == [] and _audit(prof, "window-outside")[-1]["result"] == "refused"
    with pytest.raises(pusher.PushError, match="needs a reason"):
        pusher.prepare(prof, cs, "cs-test", actor="boss", cr="CHG0001234", dev=dev, window_admin=True, window_reason="")


def test_admin_override_with_reason_is_recorded(nights, monkeypatch):
    prof, cs, dev = nights
    at(monkeypatch, 2026, 12, 4, 14)
    s = pusher.prepare(prof, cs, "cs-test", actor="boss", cr="CHG0001234", dev=dev, window_admin=True,
                       window_reason="P1 outage INC0042")
    assert s["status"] == "prepared" and s["window"]["outside"] == "override" and s["window"]["override_by"] == "boss"
    s = pusher.apply(prof, cs, s["id"], actor="boss", confirm_target="fw-1", dev=dev, window_admin=True,
                     window_reason="P1 outage INC0042")
    assert s["status"] == "committed" and s["apply_window"]["reason"] == "P1 outage INC0042"
    ov = _audit(prof, "window-override")
    assert [a["detail"].split(" ")[0] for a in ov] == ["prepare", "apply"] and "INC0042" in ov[-1]["detail"]


def test_apply_refused_when_window_closed_after_prepare(nights, monkeypatch):
    prof, cs, dev = nights
    at(monkeypatch, 2026, 12, 3, 4, 50)  # Thu 04:50, inside Wednesday night's window
    s = pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev)
    assert s["window"]["inside"]
    at(monkeypatch, 2026, 12, 3, 5, 5)  # 05:05, closed
    with pytest.raises(pusher.PushError, match="Apply refused"):
        pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert pusher.load_session(prof, s["id"])["status"] == "prepared" and not dev.dirty and dev.jobs == 0


def test_warn_mode_goes_ahead_and_records_it(fwtest, monkeypatch):
    prof, cs, dev = fwtest
    prof.change_windows = changecontrol.parse_windows({**NIGHTS, "mode": "warn"})
    at(monkeypatch, 2026, 12, 4, 14)
    s = pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev, window_reason="vendor on site")
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert s["status"] == "committed" and s["window"]["outside"] == "warn"
    assert [a["result"] for a in _audit(prof, "window-outside")] == ["warned", "warned"]
    assert "vendor on site" in _audit(prof, "window-outside")[0]["detail"]


def test_rollback_is_never_blocked_by_the_window(nights, monkeypatch):
    prof, cs, dev = nights
    at(monkeypatch, 2026, 12, 1, 23)
    s = pusher.prepare(prof, cs, "cs-test", actor="eng", cr="CHG0001234", dev=dev)
    s = pusher.apply(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    at(monkeypatch, 2026, 12, 2, 9)  # Wednesday morning, outside
    s = pusher.rollback(prof, cs, s["id"], actor="eng", confirm_target="fw-1", dev=dev)
    assert s["status"] == "rolled-back" and s["rollback_window"]["outside"] == "rollback is always allowed"
    assert _audit(prof, "window-outside")[-1]["result"] == "allowed"


def test_gui_banner_and_admin_override_field(tmp_path, monkeypatch, nights):
    import panlab.web.app as web
    prof, cs, dev = nights
    monkeypatch.setattr(web, "load_profile", lambda name: prof)
    monkeypatch.setattr(web, "device_factory", lambda p, t: dev)
    at(monkeypatch, 2026, 12, 4, 14)
    c = _client(tmp_path, monkeypatch)
    _login(c, "eng1", "pw-eng")
    page = c.get("/push/fwtest/cs-test").text
    assert "Outside the change window" in page and "Only a platform admin can override" in page
    assert "window_reason" not in page
    r = c.post("/push/fwtest/cs-test/prepare", data={"cr": "CHG0009999", "approved": "yes", "target": "fw-1"})
    assert r.status_code == 400 and "outside the change window" in r.text
    auth.add_user("boss1", "admin", "pw-boss", Path(tmp_path / "users.yaml"))
    c.get("/logout")
    _login(c, "boss1", "pw-boss")
    page = c.get("/push/fwtest/cs-test").text
    assert "Platform admin override" in page and "name='window_reason'" in page
    r = c.post("/push/fwtest/cs-test/prepare", data={"cr": "CHG0009999", "approved": "yes", "target": "fw-1",
                                                   "window_reason": "P1 outage INC0042"})
    assert r.status_code == 200 and "outside, overridden by boss1: P1 outage INC0042" in r.text
    sid = re.search(r"push-\d{8}-\d{6}-[0-9a-f]{6}", r.text).group(0)
    r = c.post(f"/push/fwtest/session/{sid}/apply", data={"confirm_target": "fw-1"})
    assert "Refused: Apply refused" in r.text and "needs a reason" in r.text
    r = c.post(f"/push/fwtest/session/{sid}/apply", data={"confirm_target": "fw-1", "window_reason": "P1 outage INC0042"})
    assert "committed" in r.text and "apply at" in r.text
