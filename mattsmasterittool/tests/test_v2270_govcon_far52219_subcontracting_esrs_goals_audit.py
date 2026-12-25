"""Tests for v22.70 Enterprise GovCon Small-Business Subcontracting Plan (FAR 52.219-9 / eSRS ISR & SSR), Socioeconomic Goal Attainment & Flow-Down Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2270_govcon_sub_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far52219-subcontracting-esrs-goals-audit"
TABLE = "k_govcon_subcontracting_plans"
COLUMNS = (
    "id", "org_id", "plan_code", "contract_number", "program_name", "agency_name", "total_subcontract_dollars_usd",
    "sb_goal_pct", "sb_actual_pct", "sdb_goal_pct", "sdb_actual_pct", "wosb_goal_pct", "wosb_actual_pct",
    "hubzone_goal_pct", "hubzone_actual_pct", "sdvosb_goal_pct", "sdvosb_actual_pct", "esrs_isr_due_date",
    "esrs_isr_submitted", "esrs_ssr_accepted", "good_faith_effort_documented", "flowdown_clauses_verified",
    "mentor_protege_active", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_plans", "compliant_plans", "at_risk_plans", "total_subcontract_dollars_usd",
    "at_risk_subcontract_dollars_usd", "overdue_isr_filings", "liquidated_damages_risk_plans",
    "missing_flowdown_plans", "mentor_protege_plans", "avg_sb_actual_pct", "critical_findings",
    "high_findings", "medium_findings", "total_findings", "subcontracting_readiness_score",
)
FRAMEWORKS = [
    "FAR 52.219-9 Small Business Subcontracting Plan",
    "FAR 52.219-16 Liquidated Damages \u2014 Subcontracting Plan",
    "eSRS Semi-Annual ISR & Annual SSR Reporting",
    "DoD/SBA Mentor-Protege & Mandatory FAR/DFARS Flow-Downs",
]
SEED_CODES = ["SUB-01", "SUB-02", "SUB-03", "SUB-04", "SUB-05", "SUB-06"]
SEV_RANK = {"critical": 0, "high": 1, "medium": 2}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_subcontracting_plans_table()
    c.execute("DELETE FROM k_govcon_subcontracting_plans")


def _plan(c, code, **kw):
    row = dict(
        org_id=1, plan_code=code, contract_number="DEMO-TEST-" + code, program_name="Generic Program " + code,
        agency_name="Generic Agency", total_subcontract_dollars_usd=1000000.0,
        sb_goal_pct=30.0, sb_actual_pct=31.0, sdb_goal_pct=5.0, sdb_actual_pct=5.5,
        wosb_goal_pct=5.0, wosb_actual_pct=5.0, hubzone_goal_pct=3.0, hubzone_actual_pct=3.2,
        sdvosb_goal_pct=3.0, sdvosb_actual_pct=3.1, esrs_isr_due_date=_shift(60), esrs_isr_submitted=1,
        esrs_ssr_accepted=1, good_faith_effort_documented=1, flowdown_clauses_verified=1,
        mentor_protege_active=0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["plans"] if p["plan_code"] == code)


def _codes(d, plan_code=None):
    return {f["code"] for f in d["findings"] if plan_code is None or f["plan_code"] == plan_code}


def _sev(d, code):
    return {f["severity"] for f in d["findings"] if f["code"] == code}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2270_govcon_sub", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_plans_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_govcon_subcontracting_plans_table()
        c.execute("DROP TABLE IF EXISTS k_govcon_subcontracting_plans")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["generated_at"] and d["org_id"] == 1
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_plans"] == 0 and s["compliant_plans"] == 0 and s["at_risk_plans"] == 0
    assert s["total_findings"] == 0 and s["total_subcontract_dollars_usd"] == 0
    assert s["avg_sb_actual_pct"] == 0
    assert s["subcontracting_readiness_score"] == 100
    assert d["plans"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_subcontracting_plans)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_govcon_subcontracting_plans_table()" in mig
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_compliant_plan_returns_no_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "OK-01", total_subcontract_dollars_usd=2500000.0, mentor_protege_active=1)
        _plan(c, "OK-02", esrs_isr_submitted=0, esrs_isr_due_date=_shift(31))
        _plan(c, "OK-03", esrs_isr_submitted=0, esrs_isr_due_date="not-a-date", sdb_goal_pct=0.0, sdb_actual_pct=0.0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_plans"] == 3 and s["compliant_plans"] == 3 and s["at_risk_plans"] == 0
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["mentor_protege_plans"] == 1
    assert s["subcontracting_readiness_score"] == 100
    p = _one(d, "OK-01")
    assert p["status"] == "compliant" and p["finding_count"] == 0
    assert p["sb_shortfall_pct"] == 0.0 and p["socioeconomic_goals_missed"] == 0
    assert set(COLUMNS) <= set(p)
    assert _one(d, "OK-03")["status"] == "compliant"


def test_overdue_esrs_isr_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "ISR-01", esrs_isr_submitted=0, esrs_isr_due_date=_shift(-1), total_subcontract_dollars_usd=4000000.0)
        _plan(c, "ISR-02", esrs_isr_submitted=1, esrs_isr_due_date=_shift(-10))
        _plan(c, "ISR-03", esrs_isr_submitted=0, esrs_isr_due_date=_shift(-5) + "T00:00:00")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "ISR-01") == {"ESRS_ISR_FILING_OVERDUE"}
    assert _sev(d, "ESRS_ISR_FILING_OVERDUE") == {"critical"}
    assert _codes(d, "ISR-02") == set() and _codes(d, "ISR-03") == set()
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "plan_code", "program_name", "message", "remediation"}
    assert f["program_name"] == "Generic Program ISR-01" and f["remediation"]
    s = d["summary"]
    assert s["overdue_isr_filings"] == 1 and s["critical_findings"] == 1
    assert s["at_risk_subcontract_dollars_usd"] == 4000000.0
    assert s["subcontracting_readiness_score"] == 82
    assert _one(d, "ISR-01")["status"] == "at_risk"


def test_missed_sb_goal_without_good_faith_is_liquidated_damages(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "LD-01", sb_goal_pct=30.0, sb_actual_pct=28.0, good_faith_effort_documented=0)
        _plan(c, "LD-02", sb_goal_pct=30.0, sb_actual_pct=28.0, good_faith_effort_documented=1)
        _plan(c, "LD-03", sb_goal_pct=30.0, sb_actual_pct=30.0, good_faith_effort_documented=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "LD-01") == {"LIQUIDATED_DAMAGES_EXPOSURE", "SMALL_BUSINESS_GOAL_SHORTFALL_MINOR"}
    assert _sev(d, "LIQUIDATED_DAMAGES_EXPOSURE") == {"critical"}
    assert _codes(d, "LD-02") == {"SMALL_BUSINESS_GOAL_SHORTFALL_MINOR"}
    assert _codes(d, "LD-03") == set()
    assert _one(d, "LD-01")["sb_shortfall_pct"] == 2.0
    s = d["summary"]
    assert s["liquidated_damages_risk_plans"] == 1 and s["critical_findings"] == 1 and s["medium_findings"] == 2
    assert s["subcontracting_readiness_score"] == 100 - 18 - 10


def test_missing_flowdown_clauses_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "FD-01", flowdown_clauses_verified=0)
        _plan(c, "FD-02", flowdown_clauses_verified=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "FD-01") == {"MANDATORY_FLOWDOWN_CLAUSES_MISSING"}
    assert _sev(d, "MANDATORY_FLOWDOWN_CLAUSES_MISSING") == {"critical"}
    assert _codes(d, "FD-02") == set()
    s = d["summary"]
    assert s["missing_flowdown_plans"] == 1 and s["critical_findings"] == 1
    assert s["subcontracting_readiness_score"] == 82


def test_severe_sb_shortfall_and_unaccepted_ssr_are_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "SV-01", sb_goal_pct=30.0, sb_actual_pct=25.0)
        _plan(c, "SV-02", sb_goal_pct=30.0, sb_actual_pct=24.99)
        _plan(c, "SSR-01", esrs_ssr_accepted=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SV-01") == {"SMALL_BUSINESS_GOAL_SHORTFALL_SEVERE"}
    assert _codes(d, "SV-02") == {"SMALL_BUSINESS_GOAL_SHORTFALL_SEVERE"}
    assert _codes(d, "SSR-01") == {"ESRS_SSR_UNACCEPTED"}
    assert _sev(d, "SMALL_BUSINESS_GOAL_SHORTFALL_SEVERE") == {"high"}
    assert _sev(d, "ESRS_SSR_UNACCEPTED") == {"high"}
    assert _one(d, "SV-01")["sb_shortfall_pct"] == 5.0
    s = d["summary"]
    assert s["high_findings"] == 3 and s["critical_findings"] == 0 and s["medium_findings"] == 0
    assert s["subcontracting_readiness_score"] == 70


def test_socioeconomic_multi_and_single_goal_misses(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "SE-01", sdb_actual_pct=4.0, wosb_actual_pct=3.0)
        _plan(c, "SE-02", hubzone_actual_pct=1.0, sdvosb_actual_pct=2.0, sdb_actual_pct=1.0)
        _plan(c, "SE-03", sdvosb_actual_pct=2.5)
        _plan(c, "SE-04", hubzone_goal_pct=0.0, hubzone_actual_pct=0.0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SE-01") == {"SOCIOECONOMIC_MULTI_GOAL_MISS"}
    assert _codes(d, "SE-02") == {"SOCIOECONOMIC_MULTI_GOAL_MISS"}
    assert _codes(d, "SE-03") == {"SOCIOECONOMIC_SINGLE_GOAL_MISS"}
    assert _codes(d, "SE-04") == set()
    assert _sev(d, "SOCIOECONOMIC_MULTI_GOAL_MISS") == {"high"}
    assert _sev(d, "SOCIOECONOMIC_SINGLE_GOAL_MISS") == {"medium"}
    assert _one(d, "SE-01")["socioeconomic_goals_missed"] == 2
    assert _one(d, "SE-02")["socioeconomic_goals_missed"] == 3
    assert _one(d, "SE-03")["socioeconomic_goals_missed"] == 1
    s = d["summary"]
    assert s["high_findings"] == 2 and s["medium_findings"] == 1
    assert s["subcontracting_readiness_score"] == 100 - 20 - 5


def test_minor_sb_shortfall_and_isr_due_soon_are_medium(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _plan(c, "MN-01", sb_goal_pct=30.0, sb_actual_pct=26.5)
        _plan(c, "DS-01", esrs_isr_submitted=0, esrs_isr_due_date=_shift(0))
        _plan(c, "DS-02", esrs_isr_submitted=0, esrs_isr_due_date=_shift(30))
        _plan(c, "DS-03", esrs_isr_submitted=0, esrs_isr_due_date=_shift(31))
        _plan(c, "DS-04", esrs_isr_submitted=1, esrs_isr_due_date=_shift(10))
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "MN-01") == {"SMALL_BUSINESS_GOAL_SHORTFALL_MINOR"}
    assert _one(d, "MN-01")["sb_shortfall_pct"] == 3.5
    assert _codes(d, "DS-01") == {"ESRS_ISR_DUE_SOON"}
    assert _codes(d, "DS-02") == {"ESRS_ISR_DUE_SOON"}
    assert _codes(d, "DS-03") == set() and _codes(d, "DS-04") == set()
    assert _sev(d, "SMALL_BUSINESS_GOAL_SHORTFALL_MINOR") == {"medium"}
    assert _sev(d, "ESRS_ISR_DUE_SOON") == {"medium"}
    s = d["summary"]
    assert s["medium_findings"] == 3 and s["total_findings"] == 3
    assert s["subcontracting_readiness_score"] == 85


def test_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "ORG1-01")
        _plan(c, "ORG2-01", org_id=2, flowdown_clauses_verified=0)
        _plan(c, "ORG2-02", org_id=2, esrs_ssr_accepted=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["plan_code"] for p in d1["plans"]] == ["ORG1-01"]
    assert d1["org_id"] == 1 and d1["findings"] == [] and d1["summary"]["total_plans"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["plan_code"] for p in d2["plans"]) == ["ORG2-01", "ORG2-02"]
    assert d2["org_id"] == 2 and all(p["org_id"] == 2 for p in d2["plans"])
    assert {f["plan_code"] for f in d2["findings"]} == {"ORG2-01", "ORG2-02"}
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["plans"] == [] and d3["summary"]["subcontracting_readiness_score"] == 100


def test_demo_seed_idempotent_and_live_api(monkeypatch):
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_2270_govcon_subcontracting_plans_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_govcon_subcontracting_plans").fetchone()[0]
        mod.seed_2270_govcon_subcontracting_plans_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_govcon_subcontracting_plans ORDER BY plan_code").fetchall()]
        s.db.close()
    assert first == 6 and len(rows) == 6
    assert [r["plan_code"] for r in rows] == SEED_CODES
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_plans"] == 6
    assert _codes(d, "SUB-01") == set() and _codes(d, "SUB-02") == set()
    assert _codes(d, "SUB-03") == {"ESRS_ISR_FILING_OVERDUE"}
    assert _codes(d, "SUB-04") == {"LIQUIDATED_DAMAGES_EXPOSURE", "SMALL_BUSINESS_GOAL_SHORTFALL_SEVERE"}
    assert _codes(d, "SUB-05") == {"MANDATORY_FLOWDOWN_CLAUSES_MISSING", "ESRS_SSR_UNACCEPTED", "SOCIOECONOMIC_MULTI_GOAL_MISS"}
    assert _codes(d, "SUB-06") == {"ESRS_ISR_DUE_SOON", "SOCIOECONOMIC_SINGLE_GOAL_MISS", "SMALL_BUSINESS_GOAL_SHORTFALL_MINOR"}
    assert sm["compliant_plans"] == 2 and sm["at_risk_plans"] == 4
    assert sm["total_subcontract_dollars_usd"] == 49300000.0
    assert sm["at_risk_subcontract_dollars_usd"] == 28600000.0
    assert sm["overdue_isr_filings"] == 1 and sm["liquidated_damages_risk_plans"] == 1
    assert sm["missing_flowdown_plans"] == 1 and sm["mentor_protege_plans"] == 2
    assert sm["critical_findings"] == 3 and sm["high_findings"] == 3 and sm["medium_findings"] == 3
    assert sm["total_findings"] == len(d["findings"]) == 9
    assert sm["subcontracting_readiness_score"] == 100 - 54 - 30 - 15
    keys = [(SEV_RANK[f["severity"]], f["plan_code"]) for f in d["findings"]]
    assert keys == sorted(keys)
    assert d["frameworks"] == FRAMEWORKS
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_2270_govcon_subcontracting_plans_demo(s, org, A)" in src
