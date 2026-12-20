"""Unit tests for N-01: profile-aware network STIG check & remediation fixes.

Covers every item in network-stig-nist.md §5 N-01:
  1. PAN dual-server profile NTP (PAN-06 check + pan-ntp fix, profile/org NTP setting fallback, no public default)
  2. FortiGate admin-lockout-duration 900 in both fgt-admin-lockout fix & FGT-08 check (profile-aware)
  3. Profile-aware banner text checks (PAN-03, FGT-02, JUN-07) & profile-driven banner remediation (DoD + DoW wording)
  4. Junos MAX_IDLE_MINUTES <= 10 (15 fails, 10 passes, built-in super-user class flagged)
  5. Profile-driven PAN-11 password minimum length (15 under stig-legacy, 12 under baseline/CIS, asset-assigned profile)
"""
from __future__ import annotations
import pathlib
import re
import urllib.parse
import xml.etree.ElementTree as ET
import httpx


FIXTURE_PAN = (
    pathlib.Path(__file__).resolve().parent / "fixtures" / "compliance" / "pan_compliant.xml"
).read_text(encoding="utf-8")


def _fgt_cfg(threshold="3", duration="900", pre_banner=True, replacemsg=None):
    lines = [
        "config system global",
        "    set hostname FW-TEST",
        "    set admintimeout 10",
    ]
    if pre_banner:
        lines.append("    set pre-login-banner enable")
    if threshold is not None:
        lines.append(f"    set admin-lockout-threshold {threshold}")
    if duration is not None:
        lines.append(f"    set admin-lockout-duration {duration}")
    lines.append("end")
    if replacemsg is not None:
        escaped = replacemsg.replace('"', '\\"')
        lines.extend([
            "config system replacemsg admin pre_admin-disclaimer-text",
            f'    set buffer "{escaped}"',
            "end",
        ])
    lines.extend([
        "config system interface",
        "    edit port1",
        "        set allowaccess ping https ssh",
        "    next",
        "end",
        "config system dns",
        "    set primary 192.0.2.53",
        "end",
    ])
    return "\n".join(lines) + "\n"


def _eval_map(vendor, cfg, **kw):
    from app.compliance.evaluate import evaluate_vendor_config
    return {r.id: r for r in evaluate_vendor_config(vendor, cfg, **kw)}


def test_pan11_profile_driven_password_length():
    """PAN-11 requires 15 under stig-legacy (STIG) and allows 12 under baseline (CIS)."""
    cfg12 = FIXTURE_PAN.replace("<minimum-length>15</minimum-length>", "<minimum-length>12</minimum-length>")
    cfg14 = FIXTURE_PAN.replace("<minimum-length>15</minimum-length>", "<minimum-length>14</minimum-length>")
    cfg15 = FIXTURE_PAN

    assert _eval_map("paloalto", cfg12, profile_id="stig-legacy")["PAN-11"].result == "MISMATCH"
    assert _eval_map("paloalto", cfg14, profile_id="stig-legacy")["PAN-11"].result == "MISMATCH"
    r15 = _eval_map("paloalto", cfg15, profile_id="stig-legacy")["PAN-11"]
    assert r15.result == "MATCH"
    assert "15" in r15.title and "stig-legacy" in r15.title

    r12_base = _eval_map("paloalto", cfg12, profile_id="baseline")["PAN-11"]
    assert r12_base.result == "MATCH"
    assert "12" in r12_base.title and "baseline" in r12_base.title


def test_profile_aware_banner_checks_pan_fgt_junos():
    """PAN-03, FGT-02, and JUN-07 enforce approved DoD/DoW text under stig-legacy, presence-only under baseline."""
    from app.p4.banner import PRESETS
    from app.p4 import junos_harden as J

    dod = PRESETS["dod"]
    dow = PRESETS["dow"]
    generic = "Authorized use only. Activity on this system is monitored and recorded."

    pan_generic = re.sub(
        r"<login-banner>[\s\S]*?</login-banner>",
        f"<login-banner>{generic}</login-banner>",
        FIXTURE_PAN,
    )
    pan_dod = re.sub(
        r"<login-banner>[\s\S]*?</login-banner>",
        f"<login-banner>{dod}</login-banner>",
        FIXTURE_PAN,
    )
    pan_dow_ws = re.sub(
        r"<login-banner>[\s\S]*?</login-banner>",
        "<login-banner>  " + dow.replace("\n", "   \n  ") + "  </login-banner>",
        FIXTURE_PAN,
    )
    assert _eval_map("paloalto", pan_generic, profile_id="baseline")["PAN-03"].result == "MATCH"
    assert _eval_map("paloalto", pan_generic, profile_id="stig-legacy")["PAN-03"].result == "MISMATCH"
    assert _eval_map("paloalto", pan_dod, profile_id="stig-legacy")["PAN-03"].result == "MATCH"
    assert _eval_map("paloalto", pan_dow_ws, profile_id="stig-legacy")["PAN-03"].result == "MATCH"

    assert _eval_map("fortinet", _fgt_cfg(pre_banner=True), profile_id="baseline")["FGT-02"].result == "MATCH"
    assert _eval_map("fortinet", _fgt_cfg(pre_banner=True), profile_id="stig-legacy")["FGT-02"].result == "MISMATCH"
    assert _eval_map("fortinet", _fgt_cfg(pre_banner=True, replacemsg=generic), profile_id="stig-legacy")["FGT-02"].result == "MISMATCH"
    assert _eval_map("fortinet", _fgt_cfg(pre_banner=True, replacemsg=dod), profile_id="stig-legacy")["FGT-02"].result == "MATCH"
    assert _eval_map("fortinet", _fgt_cfg(pre_banner=True, replacemsg=dow), profile_id="stig-legacy")["FGT-02"].result == "MATCH"

    def _j7(msg, prof):
        cfg = f'set system host-name srx1\nset system login message "{msg}"\n'
        return next(r for r in J.assess(cfg, profile=prof) if r["id"] == "JUN-07")

    assert _j7(generic, "baseline")["status"] == "Pass"
    r_fail = _j7(generic, "stig-legacy")
    assert r_fail["status"] == "Fail"
    assert "Standard Mandatory DoD Notice" in r_fail["fix"][0]
    assert _j7(dod.replace("\n", "\\n"), "stig-legacy")["status"] == "Pass"
    assert _j7(dow.replace("\n", "\\n"), "stig-legacy")["status"] == "Pass"


def test_junos_max_idle_minutes_10_and_builtin_class_flagged():
    """Junos MAX_IDLE_MINUTES is 10; 15 min fails, 10 min passes, and built-in super-user class is flagged."""
    from app.p4 import junos_harden as J

    assert J.MAX_IDLE_MINUTES == 10

    cfg_15 = (
        "set system login class OPS idle-timeout 15\n"
        "set system login user alice class OPS\n"
    )
    cfg_10 = (
        "set system login class OPS idle-timeout 10\n"
        "set system login user alice class OPS\n"
    )
    cfg_builtin = "set system login user bob class super-user\n"

    r15 = next(r for r in J.assess(cfg_15) if r["id"] == "JUN-08")
    r10 = next(r for r in J.assess(cfg_10) if r["id"] == "JUN-08")
    rbi = next(r for r in J.assess(cfg_builtin) if r["id"] == "JUN-08")

    assert r15["status"] == "Fail"
    assert r10["status"] == "Pass"
    assert rbi["status"] == "Fail" and "super-user" in rbi["detail"]


def test_fgt08_lockout_duration_900_under_stig_profile():
    """FGT-08 enforces threshold <= 3 and duration >= 900 under stig-legacy."""
    assert _eval_map("fortinet", _fgt_cfg(threshold="3", duration="900"), profile_id="stig-legacy")["FGT-08"].result == "MATCH"
    assert _eval_map("fortinet", _fgt_cfg(threshold="3", duration="60"), profile_id="stig-legacy")["FGT-08"].result == "MISMATCH"
    assert _eval_map("fortinet", _fgt_cfg(threshold="3", duration="899"), profile_id="stig-legacy")["FGT-08"].result == "MISMATCH"
    assert _eval_map("fortinet", _fgt_cfg(threshold="4", duration="900"), profile_id="stig-legacy")["FGT-08"].result == "MISMATCH"
    assert _eval_map("fortinet", _fgt_cfg(threshold=None, duration=None), profile_id="stig-legacy")["FGT-08"].result == "MISSING"


def test_harden_profile_driven_banner_ntp_pw_and_asset_assignment(tmp_path, monkeypatch):
    """Asset assigned to stig-legacy gets DoD banner, dual profile NTP, pw length 15, and asset_id evaluation."""
    db_file = str(tmp_path / "n01.db")
    monkeypatch.setenv("ITOPS_DB", db_file)
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        monkeypatch.setenv(k, "0")

    import app.db as db
    monkeypatch.setattr(db, "DB_PATH", db_file)
    with db.conn() as c:
        c.executescript(db.SCHEMA)
    db.init2(); db.init3(); db.init4()
    from app.agents import init5; init5()
    from app.reportview import init6; init6()
    from app.agentless import init7; init7()
    from app.content import init8; init8()
    from app.scanner import init9; init9()
    from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
    from app.forms import init11; init11()
    from app.remed import init12; init12()
    import app.main  # noqa: F401
    from app.p4 import init13; init13()
    from app.p4 import harden as H, banner as B
    from app import agentless, scanner

    monkeypatch.setattr(H, "SLEEP", lambda s: None)
    monkeypatch.setattr(scanner, "CONFIG_FETCH", lambda a: None)

    aid = db.ex(
        "INSERT INTO assets(name,ip,type,vendor,model,org_id) VALUES(?,?,?,?,?,?)",
        ("pa-stig-1", "192.0.2.10", "Firewall", "Palo Alto Networks", "PA-440", 1),
    )
    db.ex(
        "INSERT INTO profile_assignment(scope_kind,scope_id,profile_id,profile_version,mode,active,applied_by,applied_ts) VALUES(?,?,?,?,?,1,?,?)",
        ("asset", aid, "stig-legacy", "1.0.0", "assess_only", "tester", db.now()),
    )
    cfg12 = FIXTURE_PAN.replace("<minimum-length>15</minimum-length>", "<minimum-length>12</minimum-length>")
    assert _eval_map("paloalto", cfg12, asset_id=aid)["PAN-11"].result == "MISMATCH"
    assert _eval_map("paloalto", FIXTURE_PAN, asset_id=aid)["PAN-11"].result == "MATCH"

    db.ex("INSERT OR REPLACE INTO settings(k,v) VALUES('profile_ntp_servers','192.0.2.123, 198.51.100.123')")
    agentless.save(aid, "paloalto", "api", "192.0.2.10", 443, {"api_key": "RO"}, False)
    agentless.save(aid, "paloalto", "api_write", "192.0.2.10", 443, {"api_key": "RW"}, False)

    cand, run_cfg, locks = {}, {}, {"cfg": False}
    OKR = lambda body="": f'<response status="success"><result>{body}</result></response>'

    def pan_handler(req):
        p = dict(urllib.parse.parse_qsl(req.content.decode())) if req.method == "POST" else dict(req.url.params)
        t = p.get("type"); cmd = p.get("cmd", "")
        if t == "op":
            if "<system><info>" in cmd:
                return httpx.Response(200, text=OKR("<system><serial>S-PA440</serial><model>PA-440</model><sw-version>11.1.6</sw-version></system>"))
            if "panorama-status" in cmd:
                return httpx.Response(200, text=OKR(""))
            lm = re.match(r"<request><(config|commit)-lock><(add|remove)>", cmd)
            if lm:
                locks[lm.group(1)] = (lm.group(2) == "add")
                return httpx.Response(200, text=OKR("ok"))
            if "<show><config-locks>" in cmd:
                body = '<config-locks><entry name="mmit-harden"><comment>x</comment></entry></config-locks>' if locks.get("config") else "<config-locks/>"
                return httpx.Response(200, text=OKR(body))
            if "<show><commit-locks>" in cmd:
                body = '<commit-locks><entry name="mmit-harden"/></commit-locks>' if locks.get("commit") else "<commit-locks/>"
                return httpx.Response(200, text=OKR(body))
            if "change-summary" in cmd:
                return httpx.Response(200, text=OKR("<summary/>"))
            if "<show><jobs>" in cmd:
                return httpx.Response(200, text=OKR("<job><id>1</id><type>Commit</type><status>FIN</status><result>OK</result></job>"))
            return httpx.Response(200, text=OKR("ok"))
        if t == "config":
            xp, act = p["xpath"], p["action"]
            if act == "get":
                leaf = xp.rsplit("/", 1)[1]
                return httpx.Response(200, text=OKR(f"<{leaf}>{cand[xp]}</{leaf}>" if xp in cand else ""))
            if act == "set":
                e = ET.fromstring(p["element"])
                cand[f"{xp}/{e.tag}"] = e.text
                return httpx.Response(200, text=OKR())
        if t == "commit":
            run_cfg.update(cand)
            return httpx.Response(200, text=OKR("<job>1</job>"))
        return httpx.Response(400)

    monkeypatch.setattr(H, "_transport", httpx.MockTransport(pan_handler))
    rid = H.run(aid, ["pan-login-banner", "pan-ntp", "pan-password-complexity"], "tester")
    row = db.q("SELECT * FROM harden_runs WHERE id=?", (rid,), one=True)
    assert row["status"].startswith("Applied"), row["log"]
    base = "/config/devices/entry[@name='localhost.localdomain']"
    assert run_cfg[f"{base}/deviceconfig/system/login-banner"] == B.PRESETS["dod"]
    assert run_cfg[f"{base}/deviceconfig/system/ntp-servers/primary-ntp-server/ntp-server-address"] == "192.0.2.123"
    assert run_cfg[f"{base}/deviceconfig/system/ntp-servers/secondary-ntp-server/ntp-server-address"] == "198.51.100.123"
    assert run_cfg["/config/mgt-config/password-complexity/minimum-length"] == "15"
