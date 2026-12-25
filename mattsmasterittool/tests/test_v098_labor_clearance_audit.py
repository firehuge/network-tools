"""Tests for v0.98 FAR 52.222-41 SCA Wage Determination, NISPOM/DCSA Security Clearance (FCL/PCL) & Key Personnel Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v98_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/labor-clearance-audit"


def _day(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _contract(c, name, no):
    return c.execute(
        "INSERT INTO fin_customer_contracts(org_id, name, kind, contract_no, value, ceiling, status) VALUES(1, ?, 'FFP', ?, 1000000, 1000000, 'Active')",
        (name, no),
    ).lastrowid


def _slot(c, cid, lcat, **kw):
    row = dict(
        org_id=1, contract_id=cid, lcat_name=lcat, role_label="", is_key_personnel=0, slot_status="filled",
        required_clearance="none", held_clearance="none", clearance_expiry_ts="", sca_applicable=0, wd_number="",
        wd_min_hourly_rate=0.0, actual_hourly_rate=0.0, wd_min_hw_fringe=0.0, actual_hw_fringe=0.0,
        annual_hours=1920.0, billable_hourly_rate=0.0,
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_labor_clearance_roster({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _reset(c):
    kcontracts.ensure_labor_clearance_table()
    c.execute("DELETE FROM k_labor_clearance_roster")


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def _seed_mixed(c):
    a = _contract(c, "Labor Key Personnel Program", "DEMO-LC-1")
    b = _contract(c, "Labor Clearance Program", "DEMO-LC-2")
    e = _contract(c, "Labor SCA Program", "DEMO-LC-3")
    _slot(c, a, "Program Manager", is_key_personnel=1, required_clearance="ts_sci", held_clearance="ts_sci", clearance_expiry_ts=_day(540), billable_hourly_rate=210)
    vacant = _slot(c, a, "Chief Architect", is_key_personnel=1, slot_status="vacant", required_clearance="top_secret", billable_hourly_rate=195)
    _slot(c, a, "ISSO", is_key_personnel=1, slot_status="unapproved_sub", required_clearance="secret", held_clearance="secret", clearance_expiry_ts=_day(420))
    _slot(c, b, "Cloud Engineer", required_clearance="top_secret", held_clearance="secret", clearance_expiry_ts=_day(300))
    _slot(c, b, "Network Lead", required_clearance="secret", held_clearance="secret", clearance_expiry_ts=_day(35))
    _slot(c, b, "Systems Engineer", slot_status="onboarding", required_clearance="secret", held_clearance="pending", billable_hourly_rate=125)
    _slot(c, b, "Security Analyst", required_clearance="secret", held_clearance="secret", clearance_expiry_ts=_day(-10))
    _slot(c, e, "Help Desk Specialist", required_clearance="public_trust", held_clearance="public_trust", clearance_expiry_ts=_day(600),
          sca_applicable=1, wd_number="WD 2015-DEMO-0007", wd_min_hourly_rate=22.50, actual_hourly_rate=20.00, wd_min_hw_fringe=5.36, actual_hw_fringe=4.50)
    _slot(c, e, "Field Technician", required_clearance="public_trust", held_clearance="public_trust", clearance_expiry_ts=_day(600),
          sca_applicable=1, wd_number="WD 2015-DEMO-0007", wd_min_hourly_rate=26.10, actual_hourly_rate=27.25, wd_min_hw_fringe=5.36, actual_hw_fringe=5.36)
    return a, b, e


def test_all_finding_types_scores_exposures_filter_warn_days_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            a, b, e = _seed_mixed(c)

        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_contract", "roster", "findings", "remediation_plan", "references"):
            assert k in d
        codes = _codes(d)

        assert [f["lcat_name"] for f in codes["key_personnel_vacant"]] == ["Chief Architect"]
        assert codes["key_personnel_vacant"][0]["severity"] == "CRITICAL"
        assert [f["lcat_name"] for f in codes["key_personnel_unapproved_substitution"]] == ["ISSO"]
        assert codes["key_personnel_unapproved_substitution"][0]["severity"] == "HIGH"

        mm = codes["clearance_level_mismatch"]
        assert [f["lcat_name"] for f in mm] == ["Cloud Engineer"] and mm[0]["severity"] == "CRITICAL"
        ex = codes["clearance_expired"]
        assert [f["lcat_name"] for f in ex] == ["Security Analyst"] and ex[0]["severity"] == "CRITICAL"
        soon = codes["clearance_expiring_soon"]
        assert [f["lcat_name"] for f in soon] == ["Network Lead"] and soon[0]["severity"] == "HIGH"

        pipe = codes["clearance_pipeline_bottleneck"]
        assert [f["lcat_name"] for f in pipe] == ["Systems Engineer"] and pipe[0]["severity"] == "MEDIUM"
        assert pipe[0]["exposure_dollars"] == round(125 * (1920 / 12.0), 2) == 20000.0
        assert d["monthly_blocked_revenue_dollars"] == 20000.0

        wage = codes["sca_base_wage_underpayment"]
        assert [f["lcat_name"] for f in wage] == ["Help Desk Specialist"] and wage[0]["severity"] == "CRITICAL"
        assert wage[0]["exposure_dollars"] == round(2.5 * 1920, 2) == 4800.0
        hw = codes["sca_hw_fringe_underpayment"]
        assert [f["lcat_name"] for f in hw] == ["Help Desk Specialist"] and hw[0]["severity"] == "HIGH"
        assert hw[0]["exposure_dollars"] == round(0.86 * 1920, 2) == 1651.2
        assert d["dol_backpay_exposure_dollars"] == 6451.2

        flagged_lcats = {f["lcat_name"] for f in d["findings"]}
        assert "Program Manager" not in flagged_lcats and "Field Technician" not in flagged_lcats

        s = d["summary"]
        assert s["roster_slots"] == 9 and len(d["roster"]) == 9
        assert (s["critical_findings"], s["high_findings"], s["medium_findings"]) == (4, 3, 1)
        exp = max(0.0, 100 - 20 * 4 - 10 * 3 - 4 * 1)
        assert d["labor_compliance_score"] == exp == 0.0 or d["labor_compliance_score"] == exp
        assert d["labor_compliance_score"] == 0.0 and d["grade"] == "F"
        # key personnel: PM filled, Chief Architect vacant, ISSO unapproved -> 1/3
        assert s["key_personnel_slots"] == 3 and d["key_personnel_fill_rate_pct"] == 33.3
        # clearance required: all 9; ready: PM, ISSO (filled, secret ok), Field Tech, Help Desk (public trust ok) = 4
        assert s["clearance_required_slots"] == 9 and s["clearance_ready_slots"] == 4
        assert d["clearance_ready_pct"] == round(4 / 9 * 100, 1)

        cites = {x["citation"] for x in d["references"]}
        assert {"FAR 52.222-41", "29 CFR Part 4", "NISPOM 32 CFR Part 117", "DCSA FCL/PCL", "Contract Clause H Key Personnel"} <= cites
        assert d["remediation_plan"][0]["severity"] == "CRITICAL"
        assert {x["code"] for x in d["remediation_plan"]} == set(codes)
        bc = {x["contract_id"]: x for x in d["by_contract"]}
        assert bc[a]["contract_no"] == "DEMO-LC-1" and bc[a]["contract_name"] == "Labor Key Personnel Program"
        assert bc[e]["dol_backpay_exposure_dollars"] == 6451.2
        assert bc[b]["monthly_blocked_revenue_dollars"] == 20000.0
        assert all(f["contract_no"] for f in d["findings"])

        # contract_id filter
        f = cl.get(URL, params={"contract_id": e}).json()
        assert f["contract_id_filter"] == e
        assert f["summary"]["roster_slots"] == 2
        assert {x["contract_id"] for x in f["findings"]} == {e}
        assert f["dol_backpay_exposure_dollars"] == 6451.2 and f["monthly_blocked_revenue_dollars"] == 0.0
        assert f["labor_compliance_score"] == 100 - 20 - 10 and f["grade"] == "C"

        # clearance_warn_days: 35-day expiry is outside a 30-day window, inside a 40-day window
        w = cl.get(URL, params={"contract_id": b, "clearance_warn_days": 30}).json()
        assert w["clearance_warn_days"] == 30
        assert "clearance_expiring_soon" not in {x["code"] for x in w["findings"]}
        w2 = cl.get(URL, params={"contract_id": b, "clearance_warn_days": 40}).json()
        assert [x["lcat_name"] for x in w2["findings"] if x["code"] == "clearance_expiring_soon"] == ["Network Lead"]
        assert cl.get(URL, params={"clearance_warn_days": "abc"}).json()["clearance_warn_days"] == 90

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            body = m.text
            assert "Labor, Clearance & Key Personnel Compliance Report" in body
            assert "DOL Back-Pay Exposure" in body and "$6,451.20" in body
            assert "Monthly Blocked Revenue" in body and "$20,000.00" in body
            assert "## Contract Breakdown" in body and "## Labor Roster" in body and "## Findings" in body
            assert "## Remediation Checklist" in body and "## References" in body
            assert "sca_base_wage_underpayment" in body and "key_personnel_vacant" in body
            assert "FAR 52.222-41" in body and "NISPOM 32 CFR Part 117" in body


def test_clean_compliant_case(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            ok = _contract(c, "Labor Clean Program", "DEMO-LC-9")
            _slot(c, ok, "Program Manager", is_key_personnel=1, required_clearance="ts_sci", held_clearance="ts_sci", clearance_expiry_ts=_day(500))
            _slot(c, ok, "Field Technician", sca_applicable=1, wd_number="WD 2015-DEMO-0007", wd_min_hourly_rate=26.10,
                  actual_hourly_rate=27.25, wd_min_hw_fringe=5.36, actual_hw_fringe=5.50)
        d = cl.get(URL).json()
        assert d["findings"] == [] and d["remediation_plan"] == []
        assert d["labor_compliance_score"] == 100.0 and d["grade"] == "A"
        assert d["dol_backpay_exposure_dollars"] == 0.0 and d["monthly_blocked_revenue_dollars"] == 0.0
        assert d["key_personnel_fill_rate_pct"] == 100.0 and d["clearance_ready_pct"] == 100.0
        m = cl.get(URL, params={"format": "md"})
        assert "No findings" in m.text and "No remediation required" in m.text


def test_interim_secret_tier_ordering(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            k = _contract(c, "Labor Interim Program", "DEMO-LC-8")
            _slot(c, k, "Interim Analyst", required_clearance="secret", held_clearance="interim_secret")
            _slot(c, k, "Interim Clerk", required_clearance="public_trust", held_clearance="interim_secret")
        d = cl.get(URL).json()
        mm = [f["lcat_name"] for f in d["findings"] if f["code"] == "clearance_level_mismatch"]
        assert mm == ["Interim Analyst"]


def test_scope_is_compliance_read():
    import inspect
    src = inspect.getsource(kcontracts.api_contracts_labor_clearance_audit)
    assert 'authenticate(request, "compliance:read")' in src
    assert "contracts:read" not in src
    from app.p4 import apispec
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_requires_auth():
    with TestClient(fastapi_app) as cl:
        r = cl.get(URL)
        assert r.status_code in (401, 403)


def test_seed_098_idempotent_and_scrubbed():
    path = Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py"
    spec = importlib.util.spec_from_file_location("seed_full_demo_v98", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, status TEXT)")
    for i in range(3):
        db.execute("INSERT INTO fin_customer_contracts(org_id, contract_no, name, status) VALUES(1, ?, ?, 'Active')", (f"DEMO-C-{i}", f"Demo Contract {i}"))
    db.commit()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_098_labor_clearance_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster").fetchone()[0]
    mod.seed_098_labor_clearance_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster").fetchone()[0]
    assert n1 == 8 and n2 == 8
    assert db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster WHERE is_key_personnel=1 AND slot_status='vacant'").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster WHERE is_key_personnel=1 AND slot_status='unapproved_sub'").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster WHERE slot_status='onboarding' AND held_clearance='pending'").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster WHERE sca_applicable=1").fetchone()[0] == 2
    assert db.execute("SELECT COUNT(*) FROM k_labor_clearance_roster WHERE sca_applicable=1 AND actual_hourly_rate < wd_min_hourly_rate AND actual_hw_fringe < wd_min_hw_fringe").fetchone()[0] == 1
    text = " ".join(str(v) for row in db.execute("SELECT lcat_name, role_label, notes FROM k_labor_clearance_roster") for v in row).lower()
    for bad in ("c" + "ov", "gd" + "it", "boe" + "ing", "at" + "os", "cs" + "ra", "192." + "168."):
        assert bad not in text
    db.close()
