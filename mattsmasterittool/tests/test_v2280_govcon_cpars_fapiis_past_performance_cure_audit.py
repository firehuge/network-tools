"""Tests for v22.80 Enterprise GovCon CPARS, FAPIIS Responsibility, Past-Performance Rating & Cure/Show-Cause Notice Risk Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2280_cpars_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-cpars-fapiis-past-performance-cure-audit"
TABLE = "k_govcon_cpars_evaluations"
COLUMNS = (
    "id", "org_id", "eval_code", "contract_number", "program_name", "agency_name", "contract_value_usd",
    "eval_status", "quality_rating", "schedule_rating", "cost_control_rating", "management_rating",
    "regulatory_rating", "would_recommend_again", "contractor_response_due_date", "contractor_response_submitted",
    "cure_notice_active", "show_cause_notice_active", "fapiis_adverse_entry", "remediation_plan_approved",
    "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_evaluations", "clean_evaluations", "at_risk_evaluations", "total_contract_value_usd",
    "at_risk_contract_value_usd", "show_cause_notices", "active_cure_notices", "fapiis_adverse_entries",
    "unsatisfactory_evaluations", "marginal_evaluations", "would_not_recommend_count", "critical_findings",
    "high_findings", "medium_findings", "total_findings", "past_performance_health_score",
)
FRAMEWORKS = [
    "FAR Subpart 42.15 Contractor Performance Information (CPARS)",
    "FAR 42.1503 14-Day Contractor Rebuttal & Reviewing Official Escalation",
    "FAR 9.104 / FAPIIS Responsibility & Integrity Reporting",
    "FAR Subpart 49.4 Cure Notice & Show-Cause Termination Prevention",
]
SEED_CODES = ["CPR-01", "CPR-02", "CPR-03", "CPR-04", "CPR-05", "CPR-06"]
SEV_RANK = {"critical": 0, "high": 1, "medium": 2}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_cpars_evaluations_table()
    c.execute("DELETE FROM k_govcon_cpars_evaluations")


def _ev(c, code, **kw):
    row = dict(
        org_id=1, eval_code=code, contract_number="DEMO-GEN-25-C-" + code, program_name="Generic Program " + code,
        agency_name="US Air Force", contract_value_usd=1000000.0, eval_status="finalized",
        quality_rating="exceptional", schedule_rating="very_good", cost_control_rating="satisfactory",
        management_rating="exceptional", regulatory_rating="very_good", would_recommend_again=1,
        contractor_response_due_date=_ago(60), contractor_response_submitted=1, cure_notice_active=0,
        show_cause_notice_active=0, fapiis_adverse_entry=0, remediation_plan_approved=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(e for e in d["evaluations"] if e["eval_code"] == code)


def _codes(d, eval_code=None):
    return {f["code"] for f in d["findings"] if eval_code is None or f["eval_code"] == eval_code}


def _sev(d, code):
    return {f["severity"] for f in d["findings"] if f["code"] == code}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2280_cpars", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_evaluations_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_govcon_cpars_evaluations_table()
        c.execute("DROP TABLE IF EXISTS k_govcon_cpars_evaluations")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["generated_at"] and d["org_id"] == 1
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_evaluations"] == 0 and s["total_findings"] == 0
    assert s["clean_evaluations"] == 0 and s["at_risk_evaluations"] == 0
    assert s["past_performance_health_score"] == 100
    assert d["evaluations"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_cpars_evaluations)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_govcon_cpars_evaluations_table()" in mig
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_clean_exceptional_very_good_evaluation(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "OK-01", contract_value_usd=2500000.0)
        _ev(c, "OK-02", quality_rating="Exceptional", schedule_rating="VERY_GOOD", eval_status="pending_agency",
            contractor_response_due_date=_ago(400), contractor_response_submitted=0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_evaluations"] == 2 and s["clean_evaluations"] == 2 and s["at_risk_evaluations"] == 0
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["total_contract_value_usd"] == 3500000.0 and s["at_risk_contract_value_usd"] == 0
    assert s["past_performance_health_score"] == 100
    e = _one(d, "OK-01")
    assert e["status"] == "clean" and e["finding_count"] == 0
    assert e["unsatisfactory_count"] == 0 and e["marginal_count"] == 0
    assert _one(d, "OK-02")["quality_rating"] == "exceptional"


def test_active_show_cause_notice_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "SC-01", show_cause_notice_active=1, contract_value_usd=4000000.0)
        _ev(c, "SC-02")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "SC-01") == {"SHOW_CAUSE_TERMINATION_RISK"}
    assert _codes(d, "SC-02") == set()
    assert _sev(d, "SHOW_CAUSE_TERMINATION_RISK") == {"critical"}
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "eval_code", "program_name", "message", "remediation"}
    assert f["program_name"] == "Generic Program SC-01" and f["remediation"]
    s = d["summary"]
    assert s["show_cause_notices"] == 1 and s["critical_findings"] == 1
    assert s["clean_evaluations"] == 1 and s["at_risk_evaluations"] == 1
    assert s["at_risk_contract_value_usd"] == 4000000.0
    assert s["past_performance_health_score"] == 82
    assert _one(d, "SC-01")["status"] == "at_risk"


def test_fapiis_adverse_entry_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "FP-01", fapiis_adverse_entry=1)
        _ev(c, "FP-02", fapiis_adverse_entry=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "FP-01") == {"FAPIIS_ADVERSE_RESPONSIBILITY_ENTRY"}
    assert _codes(d, "FP-02") == set()
    assert _sev(d, "FAPIIS_ADVERSE_RESPONSIBILITY_ENTRY") == {"critical"}
    s = d["summary"]
    assert s["fapiis_adverse_entries"] == 1 and s["critical_findings"] == 1
    assert s["past_performance_health_score"] == 82


def test_unsatisfactory_rating_is_critical_with_count(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "UN-01", quality_rating="unsatisfactory", management_rating="Unsatisfactory", schedule_rating="marginal")
        _ev(c, "UN-02", cost_control_rating="marginal")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "UN-01") == {"CPARS_UNSATISFACTORY_RATING", "CPARS_MARGINAL_RATING"}
    assert _sev(d, "CPARS_UNSATISFACTORY_RATING") == {"critical"}
    e = _one(d, "UN-01")
    assert e["unsatisfactory_count"] == 2 and e["marginal_count"] == 1 and e["finding_count"] == 2
    assert _one(d, "UN-02")["unsatisfactory_count"] == 0
    s = d["summary"]
    assert s["unsatisfactory_evaluations"] == 1 and s["marginal_evaluations"] == 2 and s["critical_findings"] == 1 and s["medium_findings"] == 2
    assert s["past_performance_health_score"] == 72


def test_high_findings_cure_overdue_not_recommend_and_remediation(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "CU-01", cure_notice_active=1)
        _ev(c, "OD-01", eval_status="draft_contractor_review", contractor_response_submitted=0,
            contractor_response_due_date=_ago(1))
        _ev(c, "OD-02", eval_status="draft_contractor_review", contractor_response_submitted=1,
            contractor_response_due_date=_ago(5))
        _ev(c, "OD-03", eval_status="draft_contractor_review", contractor_response_submitted=0,
            contractor_response_due_date="03/01/2025")
        _ev(c, "OD-04", eval_status="finalized", contractor_response_submitted=0,
            contractor_response_due_date=_ago(5))
        _ev(c, "NR-01", would_recommend_again=0)
        _ev(c, "RP-01", cure_notice_active=1, remediation_plan_approved=0)
        _ev(c, "RP-02", schedule_rating="marginal", remediation_plan_approved=0)
        _ev(c, "RP-03", remediation_plan_approved=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "CU-01") == {"CURE_NOTICE_ACTIVE"}
    assert _codes(d, "OD-01") == {"CPARS_14DAY_RESPONSE_OVERDUE"}
    assert _codes(d, "OD-02") == set() and _codes(d, "OD-03") == set() and _codes(d, "OD-04") == set()
    assert _codes(d, "NR-01") == {"WOULD_NOT_RECOMMEND_AGAIN"}
    assert _codes(d, "RP-01") == {"CURE_NOTICE_ACTIVE", "REMEDIATION_PLAN_UNAPPROVED"}
    assert _codes(d, "RP-02") == {"REMEDIATION_PLAN_UNAPPROVED", "CPARS_MARGINAL_RATING"}
    assert _codes(d, "RP-03") == set()
    for code in ("CURE_NOTICE_ACTIVE", "CPARS_14DAY_RESPONSE_OVERDUE", "WOULD_NOT_RECOMMEND_AGAIN",
                 "REMEDIATION_PLAN_UNAPPROVED"):
        assert _sev(d, code) == {"high"}, code
    s = d["summary"]
    assert s["active_cure_notices"] == 2 and s["would_not_recommend_count"] == 1
    assert s["critical_findings"] == 0 and s["high_findings"] == 6 and s["medium_findings"] == 1
    assert s["total_findings"] == 7
    assert s["past_performance_health_score"] == 100 - 60 - 5
    keys = [(SEV_RANK[f["severity"]], f["eval_code"]) for f in d["findings"]]
    assert keys == sorted(keys)


def test_marginal_rating_is_medium_with_count(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "MG-01", schedule_rating="marginal", regulatory_rating="Marginal", cost_control_rating="marginal")
        _ev(c, "MG-02")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "MG-01") == {"CPARS_MARGINAL_RATING"}
    assert _codes(d, "MG-02") == set()
    assert _sev(d, "CPARS_MARGINAL_RATING") == {"medium"}
    e = _one(d, "MG-01")
    assert e["marginal_count"] == 3 and e["unsatisfactory_count"] == 0 and e["status"] == "at_risk"
    s = d["summary"]
    assert s["marginal_evaluations"] == 1 and s["medium_findings"] == 1 and s["total_findings"] == 1
    assert s["past_performance_health_score"] == 95


def test_medium_response_due_soon_and_dispute_pending(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _ev(c, "DS-01", eval_status="draft_contractor_review", contractor_response_submitted=0,
            contractor_response_due_date=_ahead(3))
        _ev(c, "DS-02", eval_status="draft_contractor_review", contractor_response_submitted=0,
            contractor_response_due_date=dt.date.today().isoformat())
        _ev(c, "DS-03", eval_status="draft_contractor_review", contractor_response_submitted=0,
            contractor_response_due_date=_ahead(7))
        _ev(c, "DS-04", eval_status="draft_contractor_review", contractor_response_submitted=0,
            contractor_response_due_date=_ahead(8))
        _ev(c, "DS-05", eval_status="draft_contractor_review", contractor_response_submitted=1,
            contractor_response_due_date=_ahead(2))
        _ev(c, "DP-01", eval_status="disputed")
        _ev(c, "DP-02", eval_status="pending_agency")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "DS-01") == {"CPARS_RESPONSE_DUE_SOON"}
    assert _codes(d, "DS-02") == {"CPARS_RESPONSE_DUE_SOON"}
    assert _codes(d, "DS-03") == {"CPARS_RESPONSE_DUE_SOON"}
    assert _codes(d, "DS-04") == set() and _codes(d, "DS-05") == set()
    assert _codes(d, "DP-01") == {"CPARS_DISPUTE_PENDING"}
    assert _codes(d, "DP-02") == set()
    assert _sev(d, "CPARS_RESPONSE_DUE_SOON") == {"medium"}
    assert _sev(d, "CPARS_DISPUTE_PENDING") == {"medium"}
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["total_findings"] == 4
    assert s["at_risk_evaluations"] == 4 and s["clean_evaluations"] == 3
    assert s["past_performance_health_score"] == 80


def test_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _ev(c, "ORG1-01")
        _ev(c, "ORG2-01", org_id=2, show_cause_notice_active=1)
        _ev(c, "ORG2-02", org_id=2, fapiis_adverse_entry=1)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [e["eval_code"] for e in d1["evaluations"]] == ["ORG1-01"]
    assert d1["org_id"] == 1 and d1["findings"] == [] and d1["summary"]["total_evaluations"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(e["eval_code"] for e in d2["evaluations"]) == ["ORG2-01", "ORG2-02"]
    assert d2["org_id"] == 2 and all(e["org_id"] == 2 for e in d2["evaluations"])
    assert {f["eval_code"] for f in d2["findings"]} == {"ORG2-01", "ORG2-02"}
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["evaluations"] == [] and d3["summary"]["past_performance_health_score"] == 100


def test_demo_seed_idempotent_and_live_api(monkeypatch):
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "seed.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_2280_govcon_cpars_evaluations_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_govcon_cpars_evaluations").fetchone()[0]
        mod.seed_2280_govcon_cpars_evaluations_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_govcon_cpars_evaluations ORDER BY eval_code").fetchall()]
        s.db.close()
    assert first == 6 and len(rows) == 6
    assert [r["eval_code"] for r in rows] == SEED_CODES
    assert sorted({r["agency_name"] for r in rows}) == ["DHS", "GSA", "HHS", "US Air Force", "US Army", "US Navy"]
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_evaluations"] == 6
    assert _codes(d, "CPR-01") == set() and _codes(d, "CPR-02") == set()
    assert _codes(d, "CPR-03") == {"SHOW_CAUSE_TERMINATION_RISK", "FAPIIS_ADVERSE_RESPONSIBILITY_ENTRY",
                                   "CPARS_UNSATISFACTORY_RATING", "WOULD_NOT_RECOMMEND_AGAIN",
                                   "REMEDIATION_PLAN_UNAPPROVED", "CPARS_MARGINAL_RATING"}
    assert _codes(d, "CPR-04") == {"CURE_NOTICE_ACTIVE", "REMEDIATION_PLAN_UNAPPROVED", "CPARS_MARGINAL_RATING"}
    assert _codes(d, "CPR-05") == {"CPARS_14DAY_RESPONSE_OVERDUE"}
    assert _codes(d, "CPR-06") == {"CPARS_MARGINAL_RATING", "CPARS_DISPUTE_PENDING"}
    assert sm["clean_evaluations"] == 2 and sm["at_risk_evaluations"] == 4
    assert sm["show_cause_notices"] == 1 and sm["active_cure_notices"] == 1 and sm["fapiis_adverse_entries"] == 1
    assert sm["unsatisfactory_evaluations"] == 1 and sm["marginal_evaluations"] == 3
    assert sm["would_not_recommend_count"] == 1
    assert sm["critical_findings"] == 3 and sm["high_findings"] == 5 and sm["medium_findings"] == 4
    assert sm["total_findings"] == len(d["findings"]) == 12
    assert sm["past_performance_health_score"] == max(0, 100 - 54 - 50 - 20)
    assert sm["total_contract_value_usd"] == 207050000.0
    assert sm["at_risk_contract_value_usd"] == 135800000.0
    keys = [(SEV_RANK[f["severity"]], f["eval_code"]) for f in d["findings"]]
    assert keys == sorted(keys)
    assert d["frameworks"] == FRAMEWORKS
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_2280_govcon_cpars_evaluations_demo(s, org, A)" in src
