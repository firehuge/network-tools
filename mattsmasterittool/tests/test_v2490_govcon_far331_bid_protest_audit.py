"""Tests for v24.90 Enterprise GovCon Bid Protest, Debriefing & GAO/COFC CICA Stay (FAR Subpart 33.1 / FAR 15.505 / FAR 15.506) Readiness & Defense Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2490_protest_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far331-bid-protest-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_bid_protest_cases"
COLUMNS = (
    "id", "org_id", "case_code", "solicitation_number", "program_name", "protest_forum", "role_side",
    "contract_value_usd", "debrief_requested_timely", "cica_stay_deadline_date", "cica_stay_active",
    "protective_order_counsel_ready", "admin_record_preserved", "corrective_action_open", "case_closed",
    "capture_legal_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_cases", "compliant_count", "at_risk_count", "non_compliant_count", "gao_count", "cofc_count",
    "agency_count", "debrief_only_count", "active_cica_stay_count", "missed_debrief_count", "counsel_gap_count",
    "record_gap_count", "total_contract_value_usd", "at_risk_contract_value_usd", "overall_readiness_pct",
    "overall_status", "far_clauses",
)
SEED_CODES = ["PRO-01", "PRO-02", "PRO-03", "PRO-04", "PRO-05", "PRO-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_bid_protest_cases_table()
    c.execute("DELETE FROM k_govcon_bid_protest_cases")


def _case(c, code, **kw):
    row = dict(
        org_id=1, case_code=code, solicitation_number="DEMO-TEST-26-R-0001", program_name="Generic Test Program",
        protest_forum="GAO", role_side="PROTESTER", contract_value_usd=1000000.0, debrief_requested_timely=1,
        cica_stay_deadline_date=_ahead(30), cica_stay_active=0, protective_order_counsel_ready=1,
        admin_record_preserved=1, corrective_action_open=0, case_closed=0,
        capture_legal_owner="Generic Capture Legal Counsel", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["cases"] if p["case_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2490_protest", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_bid_protest_cases(s, 1, {})


def test_empty_org_returns_zero_cases(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_bid_protest_cases)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_bid_protest_cases)").fetchall()]
        assert "ux_k_govcon_bid_protest_cases_org_code" in idx
        _case(c, "UNIQ-01")
        try:
            _case(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _case(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["cases"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_cases"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_contract_value_usd"] == 0 and sm["at_risk_contract_value_usd"] == 0
    for k in ("gao_count", "cofc_count", "agency_count", "debrief_only_count", "active_cica_stay_count",
              "missed_debrief_count", "counsel_gap_count", "record_gap_count", "compliant_count",
              "at_risk_count", "non_compliant_count"):
        assert sm[k] == 0, k
    refs = " ".join(sm["far_clauses"])
    assert "FAR Subpart 33.1" in refs and "FAR 15.505" in refs and "FAR 15.506" in refs
    assert "31 U.S.C. 3553" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["case_code"] for p in d["cases"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_cases"] == 6
    p1, p2 = _one(d, "PRO-01"), _one(d, "PRO-02")
    assert _codes(p1) == set() and p1["protest_forum"] == "GAO" and p1["role_side"] == "INTERVENOR"
    assert p1["case_closed"] == 1 and p1["compliance_status"] == "compliant" and p1["risk_score"] == 0
    assert _codes(p2) == set() and p2["protest_forum"] == "DEBRIEF_ONLY"
    assert p2["compliance_status"] == "compliant" and p2["risk_score"] == 0
    p3 = _one(d, "PRO-03")
    assert _codes(p3) == {"cica_stay_window_expired", "protective_order_counsel_unready"}
    assert p3["days_until_cica_stay_deadline"] == -4 and p3["cica_stay_active"] == 0
    assert p3["risk_score"] == 65 and p3["compliance_status"] == "non_compliant"
    assert any(f["clause_ref"].startswith("31 U.S.C. 3553") for f in p3["findings"])
    p4 = _one(d, "PRO-04")
    assert _codes(p4) == {"admin_record_preservation_gap"} and p4["protest_forum"] == "COFC"
    assert p4["admin_record_preserved"] == 0
    assert p4["risk_score"] == 30 and p4["compliance_status"] == "non_compliant"
    p5 = _one(d, "PRO-05")
    assert _codes(p5) == {"debrief_request_window_missed"} and p5["protest_forum"] == "AGENCY"
    assert p5["debrief_requested_timely"] == 0
    assert p5["risk_score"] == 30 and p5["compliance_status"] == "non_compliant"
    assert p5["findings"][0]["clause_ref"].startswith("FAR 15.506")
    p6 = _one(d, "PRO-06")
    assert _codes(p6) == {"cica_stay_deadline_imminent"} and p6["days_until_cica_stay_deadline"] == 3
    assert p6["protest_forum"] == "GAO" and p6["cica_stay_active"] == 0
    assert p6["risk_score"] == 10 and p6["compliance_status"] == "at_risk"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["gao_count"] == 3 and sm["cofc_count"] == 1
    assert sm["agency_count"] == 1 and sm["debrief_only_count"] == 1
    assert sm["active_cica_stay_count"] == 0
    assert sm["missed_debrief_count"] == 1 and sm["counsel_gap_count"] == 1 and sm["record_gap_count"] == 1
    assert sm["total_contract_value_usd"] == 99750000.00
    assert sm["at_risk_contract_value_usd"] == 75050000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 35 + 70 + 70 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 5
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_bid_protest_cases(s, org, A)\n" in src
    assert "        seed_govcon_ctip_compliance_plans(s, org, A)\n" in src


def test_protest_forum_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, protest_forum="gao")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-01", "PRO-03", "PRO-06"]
    assert d["filters"]["protest_forum"] == "GAO" and d["summary"]["gao_count"] == 3
    d = _get(client, protest_forum="cofc")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-04"]
    d = _get(client, protest_forum="AGENCY")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-05"]
    d = _get(client, protest_forum="debrief-only")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-02"]
    d = _get(client, status="non_compliant")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-03", "PRO-04", "PRO-05"]
    assert d["summary"]["total_cases"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-01", "PRO-02"]
    d = _get(client, protest_forum="GAO", status="at_risk")
    assert [p["case_code"] for p in d["cases"]] == ["PRO-06"]
    d = _get(client, protest_forum="bogus", status="bogus")
    assert d["summary"]["total_cases"] == 6 and d["filters"] == {"protest_forum": None, "status": None}


def test_missed_debrief_request_window(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "DEB-MISS", protest_forum="AGENCY", debrief_requested_timely=0)
        _case(c, "DEB-MISS-CLOSED", protest_forum="DEBRIEF_ONLY", debrief_requested_timely=0, case_closed=1)
        _case(c, "DEB-OK", protest_forum="AGENCY", debrief_requested_timely=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("DEB-MISS", "DEB-MISS-CLOSED"):
        x = _one(d, code)
        assert _codes(x) == {"debrief_request_window_missed"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30, code
    assert _codes(_one(d, "DEB-OK")) == set()
    assert d["summary"]["missed_debrief_count"] == 2 and d["summary"]["compliant_count"] == 1


def test_expired_vs_imminent_cica_stay_deadline(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "STAY-EXP", cica_stay_deadline_date=_ahead(-1))
        _case(c, "STAY-TODAY", cica_stay_deadline_date=_ahead(0))
        _case(c, "STAY-5D", cica_stay_deadline_date=_ahead(5))
        _case(c, "STAY-6D", cica_stay_deadline_date=_ahead(6))
        _case(c, "STAY-ACTIVE", cica_stay_deadline_date=_ahead(-10), cica_stay_active=1)
        _case(c, "STAY-COFC", protest_forum="COFC", cica_stay_deadline_date=_ahead(-10))
        _case(c, "STAY-NODATE", cica_stay_deadline_date=None)
        _case(c, "STAY-BADDATE", cica_stay_deadline_date="not-a-date")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "STAY-EXP")
    assert _codes(x) == {"cica_stay_window_expired"} and x["compliance_status"] == "non_compliant"
    assert x["risk_score"] == 35
    for code in ("STAY-TODAY", "STAY-5D"):
        y = _one(d, code)
        assert _codes(y) == {"cica_stay_deadline_imminent"}, code
        assert y["compliance_status"] == "at_risk" and y["risk_score"] == 10, code
    for code in ("STAY-6D", "STAY-ACTIVE", "STAY-COFC", "STAY-NODATE", "STAY-BADDATE"):
        assert _codes(_one(d, code)) == set(), code
    assert _one(d, "STAY-BADDATE")["days_until_cica_stay_deadline"] is None
    assert d["summary"]["active_cica_stay_count"] == 1
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 2


def test_protective_order_counsel_gap(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "PO-GAO", protest_forum="GAO", protective_order_counsel_ready=0)
        _case(c, "PO-COFC", protest_forum="COFC", protective_order_counsel_ready=0)
        _case(c, "PO-AGENCY", protest_forum="AGENCY", protective_order_counsel_ready=0)
        _case(c, "PO-CLOSED", protest_forum="GAO", protective_order_counsel_ready=0, case_closed=1)
        _case(c, "PO-OK", protest_forum="GAO", protective_order_counsel_ready=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("PO-GAO", "PO-COFC"):
        x = _one(d, code)
        assert _codes(x) == {"protective_order_counsel_unready"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30, code
    for code in ("PO-AGENCY", "PO-CLOSED", "PO-OK"):
        assert _codes(_one(d, code)) == set(), code
    assert d["summary"]["counsel_gap_count"] == 2


def test_admin_record_gap_and_open_corrective_action(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "REC-GAP", protest_forum="COFC", admin_record_preserved=0)
        _case(c, "REC-GAP-CLOSED", protest_forum="AGENCY", admin_record_preserved=0, case_closed=1)
        _case(c, "CA-OPEN", protest_forum="GAO", corrective_action_open=1)
        _case(c, "CA-OPEN-CLOSED", protest_forum="GAO", corrective_action_open=1, case_closed=1)
        _case(c, "REC-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("REC-GAP", "REC-GAP-CLOSED"):
        x = _one(d, code)
        assert _codes(x) == {"admin_record_preservation_gap"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30, code
    y = _one(d, "CA-OPEN")
    assert _codes(y) == {"corrective_action_unresolved"}
    assert y["compliance_status"] == "at_risk" and y["risk_score"] == 15
    assert _codes(_one(d, "CA-OPEN-CLOSED")) == set()
    assert _codes(_one(d, "REC-OK")) == set()
    assert d["summary"]["record_gap_count"] == 2
    assert d["summary"]["at_risk_count"] == 1 and d["summary"]["non_compliant_count"] == 2


def test_closed_case_behavior(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "CL-CLEAN", case_closed=1, cica_stay_deadline_date=_ahead(-30), cica_stay_active=0,
              protective_order_counsel_ready=0, corrective_action_open=1)
        _case(c, "CL-DEFECT", case_closed=1, cica_stay_deadline_date=_ahead(-30), admin_record_preserved=0,
              debrief_requested_timely=0)
        _case(c, "OP-SAME", case_closed=0, cica_stay_deadline_date=_ahead(-30), cica_stay_active=0,
              protective_order_counsel_ready=0, corrective_action_open=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    clean = _one(d, "CL-CLEAN")
    assert _codes(clean) == set() and clean["compliance_status"] == "compliant" and clean["risk_score"] == 0
    defect = _one(d, "CL-DEFECT")
    assert _codes(defect) == {"admin_record_preservation_gap", "debrief_request_window_missed"}
    assert defect["compliance_status"] == "non_compliant" and defect["risk_score"] == 60
    op = _one(d, "OP-SAME")
    assert _codes(op) == {"cica_stay_window_expired", "protective_order_counsel_unready", "corrective_action_unresolved"}
    assert op["risk_score"] == 80 and op["compliance_status"] == "non_compliant"


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "ORG1-01", contract_value_usd=100.0)
        _case(c, "ORG2-01", org_id=2, contract_value_usd=5000.0)
        _case(c, "ORG2-02", org_id=2, contract_value_usd=2500.0, cica_stay_deadline_date=_ahead(-10))
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["case_code"] for p in d1["cases"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_contract_value_usd"] == 100.0
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["case_code"] for p in d2["cases"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["cases"])
    assert d2["summary"]["total_contract_value_usd"] == 7500.0
    assert d2["summary"]["non_compliant_count"] == 1
    assert d2["summary"]["at_risk_contract_value_usd"] == 2500.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["cases"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["cases"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
