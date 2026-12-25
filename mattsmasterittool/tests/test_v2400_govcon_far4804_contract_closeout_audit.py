"""Tests for v24.00 Enterprise GovCon Contract Closeout (FAR 4.804), Quick-Closeout (FAR 42.708), Final Indirect-Rate Settlement & Release-of-Claims Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2400_closeout_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far4804-closeout-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_contract_closeout_cases"
COLUMNS = (
    "id", "org_id", "closeout_code", "contract_number", "program_name", "contract_type", "physical_completion_date",
    "final_rates_settled", "quick_closeout_eligible", "release_of_claims_signed", "patent_royalty_cleared",
    "property_and_gfp_cleared", "dd1594_filed", "unliquidated_funds_usd", "final_invoice_submitted",
    "closeout_specialist", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_cases", "compliant_count", "at_risk_count", "non_compliant_count", "ffp_count", "cost_reimb_count",
    "tm_lh_count", "overdue_window_count", "unsettled_rates_count", "quick_closeout_candidate_count",
    "release_gap_count", "dd1594_pending_count", "total_unliquidated_funds_usd", "overall_readiness_pct",
    "overall_status", "far_clauses",
)
SEED_CODES = ["CLS-01", "CLS-02", "CLS-03", "CLS-04", "CLS-05", "CLS-06"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_contract_closeout_cases_table()
    c.execute("DELETE FROM k_govcon_contract_closeout_cases")


def _case(c, code, **kw):
    row = dict(
        org_id=1, closeout_code=code, contract_number="DEMO-CTR-" + code, program_name="Generic Program " + code,
        contract_type="FFP", physical_completion_date=_ago(60), final_rates_settled=1, quick_closeout_eligible=0,
        release_of_claims_signed=1, patent_royalty_cleared=1, property_and_gfp_cleared=1, dd1594_filed=1,
        unliquidated_funds_usd=0.0, final_invoice_submitted=1, closeout_specialist="Generic Closeout Specialist",
        notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(c for c in d["cases"] if c["closeout_code"] == code)


def _codes(c):
    return {f["code"] for f in c["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2400_closeout", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_contract_closeout_cases(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_contract_closeout_cases)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_contract_closeout_cases)").fetchall()]
        assert "ux_k_govcon_contract_closeout_cases_org_code" in idx
        _case(c, "UNIQ-01")
        try:
            _case(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _case(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_cases(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["cases"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_cases"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_unliquidated_funds_usd"] == 0
    assert sm["ffp_count"] == 0 and sm["cost_reimb_count"] == 0 and sm["tm_lh_count"] == 0
    assert sm["overdue_window_count"] == 0 and sm["dd1594_pending_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 4.804 (Contract Closeout)" in refs and "FAR 42.708 (Quick-Closeout)" in refs and "FAR 52.216-7" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [c["closeout_code"] for c in d["cases"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_cases"] == 6
    assert _codes(_one(d, "CLS-01")) == set() and _codes(_one(d, "CLS-02")) == set()
    assert _one(d, "CLS-01")["contract_type"] == "FFP" and _one(d, "CLS-01")["sla_days"] == 180
    assert _one(d, "CLS-02")["contract_type"] == "COST_REIMB" and _one(d, "CLS-02")["sla_days"] == 1095
    c3 = _one(d, "CLS-03")
    assert _codes(c3) == {"far4804_window_exceeded", "dd1594_unfiled", "unliquidated_funds_remaining"}
    assert c3["days_since_completion"] == 240 and c3["unliquidated_funds_usd"] == 42500.00
    c4 = _one(d, "CLS-04")
    assert _codes(c4) == {"quick_closeout_action_needed", "final_invoice_unsubmitted", "dd1594_unfiled"}
    assert c4["final_rates_unsettled"] is False
    c5 = _one(d, "CLS-05")
    assert _codes(c5) == {"release_of_claims_missing", "patent_or_property_clearance_pending", "dd1594_unfiled"}
    assert c5["contract_type"] == "TM_LH" and c5["sla_days"] == 600
    c6 = _one(d, "CLS-06")
    assert _codes(c6) == {"far4804_window_exceeded", "final_rates_unsettled", "dd1594_unfiled",
                          "unliquidated_funds_remaining"}
    assert c6["days_since_completion"] == 1200 and c6["unliquidated_funds_usd"] == 318000.00
    assert _one(d, "CLS-01")["compliance_status"] == "compliant"
    assert _one(d, "CLS-02")["compliance_status"] == "compliant"
    assert c4["compliance_status"] == "at_risk"
    for code in ("CLS-03", "CLS-05", "CLS-06"):
        assert _one(d, code)["compliance_status"] == "non_compliant", code
    assert _one(d, "CLS-01")["risk_score"] == 0
    assert c3["risk_score"] == 70
    assert c4["risk_score"] == 50
    assert c5["risk_score"] == 75
    assert c6["risk_score"] == 100
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["ffp_count"] == 2 and sm["cost_reimb_count"] == 3 and sm["tm_lh_count"] == 1
    assert sm["overdue_window_count"] == 2 and sm["unsettled_rates_count"] == 1
    assert sm["quick_closeout_candidate_count"] == 1 and sm["release_gap_count"] == 1
    assert sm["dd1594_pending_count"] == 4
    assert sm["total_unliquidated_funds_usd"] == 360500.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 30 + 50 + 25 + 0) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 13
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_contract_closeout_cases(s, org, A)\n" in src
    assert "        seed_govcon_oci_mitigation_plans(s, org, A)\n" in src


def test_contract_type_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, contract_type="ffp")
    assert [c["closeout_code"] for c in d["cases"]] == ["CLS-01", "CLS-03"]
    assert d["filters"]["contract_type"] == "FFP" and d["summary"]["ffp_count"] == 2
    d = _get(client, contract_type="COST_REIMB")
    assert [c["closeout_code"] for c in d["cases"]] == ["CLS-02", "CLS-04", "CLS-06"]
    d = _get(client, contract_type="tm-lh")
    assert [c["closeout_code"] for c in d["cases"]] == ["CLS-05"]
    assert d["filters"]["contract_type"] == "TM_LH"
    d = _get(client, status="non_compliant")
    assert [c["closeout_code"] for c in d["cases"]] == ["CLS-03", "CLS-05", "CLS-06"]
    assert d["summary"]["total_cases"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [c["closeout_code"] for c in d["cases"]] == ["CLS-04"]
    d = _get(client, contract_type="FFP", status="compliant")
    assert [c["closeout_code"] for c in d["cases"]] == ["CLS-01"]
    d = _get(client, contract_type="bogus", status="bogus")
    assert d["summary"]["total_cases"] == 6 and d["filters"] == {"contract_type": None, "status": None}


def test_far4804_window_by_contract_type(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "FFP-181", contract_type="FFP", physical_completion_date=_ago(181), dd1594_filed=0)
        _case(c, "FFP-180", contract_type="FFP", physical_completion_date=_ago(180), dd1594_filed=0)
        _case(c, "FFP-OLD-FILED", contract_type="FFP", physical_completion_date=_ago(900), dd1594_filed=1)
        _case(c, "TM-601", contract_type="TM_LH", physical_completion_date=_ago(601), dd1594_filed=0)
        _case(c, "TM-600", contract_type="TM_LH", physical_completion_date=_ago(600), dd1594_filed=0)
        _case(c, "TM-400", contract_type="TM_LH", physical_completion_date=_ago(400), dd1594_filed=0)
        _case(c, "CR-1096", contract_type="COST_REIMB", physical_completion_date=_ago(1096), dd1594_filed=0)
        _case(c, "CR-1095", contract_type="COST_REIMB", physical_completion_date=_ago(1095), dd1594_filed=0)
        _case(c, "CR-700", contract_type="COST_REIMB", physical_completion_date=_ago(700), dd1594_filed=0)
        _case(c, "FFP-NODATE", contract_type="FFP", physical_completion_date=None, dd1594_filed=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    over = _one(d, "FFP-181")
    assert "far4804_window_exceeded" in _codes(over) and over["sla_days"] == 180
    assert over["days_since_completion"] == 181 and over["compliance_status"] == "non_compliant"
    assert "far4804_window_exceeded" not in _codes(_one(d, "FFP-180"))
    assert _codes(_one(d, "FFP-180")) == {"dd1594_unfiled"}
    assert _one(d, "FFP-180")["compliance_status"] == "at_risk"
    assert _codes(_one(d, "FFP-OLD-FILED")) == set()
    tm = _one(d, "TM-601")
    assert "far4804_window_exceeded" in _codes(tm) and tm["sla_days"] == 600
    assert "far4804_window_exceeded" not in _codes(_one(d, "TM-600"))
    assert "far4804_window_exceeded" not in _codes(_one(d, "TM-400"))
    cr = _one(d, "CR-1096")
    assert "far4804_window_exceeded" in _codes(cr) and cr["sla_days"] == 1095
    assert "far4804_window_exceeded" not in _codes(_one(d, "CR-1095"))
    assert "far4804_window_exceeded" not in _codes(_one(d, "CR-700"))
    nodate = _one(d, "FFP-NODATE")
    assert nodate["days_since_completion"] is None and "far4804_window_exceeded" not in _codes(nodate)
    assert d["summary"]["overdue_window_count"] == 3


def test_unsettled_rates_vs_quick_closeout(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "CR-UNSETTLED", contract_type="COST_REIMB", final_rates_settled=0, quick_closeout_eligible=0)
        _case(c, "TM-UNSETTLED", contract_type="TM_LH", final_rates_settled=0, quick_closeout_eligible=0)
        _case(c, "FFP-UNSETTLED", contract_type="FFP", final_rates_settled=0, quick_closeout_eligible=0)
        _case(c, "CR-QUICK", contract_type="COST_REIMB", final_rates_settled=0, quick_closeout_eligible=1)
        _case(c, "CR-QUICK-DONE", contract_type="COST_REIMB", final_rates_settled=1, quick_closeout_eligible=1)
        _case(c, "CR-SETTLED", contract_type="COST_REIMB")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("CR-UNSETTLED", "TM-UNSETTLED"):
        x = _one(d, code)
        assert _codes(x) == {"final_rates_unsettled"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35, code
    assert _codes(_one(d, "FFP-UNSETTLED")) == set()
    q = _one(d, "CR-QUICK")
    assert _codes(q) == {"quick_closeout_action_needed"}
    assert q["compliance_status"] == "at_risk" and q["risk_score"] == 15
    assert _codes(_one(d, "CR-QUICK-DONE")) == set()
    assert _codes(_one(d, "CR-SETTLED")) == set()
    sm = d["summary"]
    assert sm["unsettled_rates_count"] == 2 and sm["quick_closeout_candidate_count"] == 1


def test_release_of_claims_and_clearances(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "REL-MISSING", release_of_claims_signed=0)
        _case(c, "PAT-PENDING", patent_royalty_cleared=0)
        _case(c, "PROP-PENDING", property_and_gfp_cleared=0)
        _case(c, "BOTH-PENDING", patent_royalty_cleared=0, property_and_gfp_cleared=0)
        _case(c, "CLEAR-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    rel = _one(d, "REL-MISSING")
    assert _codes(rel) == {"release_of_claims_missing"}
    assert rel["compliance_status"] == "non_compliant" and rel["risk_score"] == 30
    for code in ("PAT-PENDING", "PROP-PENDING", "BOTH-PENDING"):
        x = _one(d, code)
        assert _codes(x) == {"patent_or_property_clearance_pending"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 25, code
    assert _codes(_one(d, "CLEAR-OK")) == set()
    assert d["summary"]["release_gap_count"] == 1


def test_final_invoice_and_unliquidated_funds(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "INV-OPEN", final_invoice_submitted=0)
        _case(c, "FUNDS-OPEN", unliquidated_funds_usd=1250.50)
        _case(c, "FUNDS-ZERO", unliquidated_funds_usd=0.0)
        _case(c, "DD-OPEN", dd1594_filed=0, physical_completion_date=_ago(10))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    inv = _one(d, "INV-OPEN")
    assert _codes(inv) == {"final_invoice_unsubmitted"}
    assert inv["compliance_status"] == "at_risk" and inv["risk_score"] == 15
    funds = _one(d, "FUNDS-OPEN")
    assert _codes(funds) == {"unliquidated_funds_remaining"}
    assert funds["compliance_status"] == "at_risk" and funds["risk_score"] == 10
    assert _codes(_one(d, "FUNDS-ZERO")) == set()
    dd = _one(d, "DD-OPEN")
    assert _codes(dd) == {"dd1594_unfiled"} and dd["compliance_status"] == "at_risk"
    sm = d["summary"]
    assert sm["total_unliquidated_funds_usd"] == 1250.50
    assert sm["dd1594_pending_count"] == 1
    assert sm["at_risk_count"] == 3 and sm["compliant_count"] == 1


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _case(c, "ORG1-01")
        _case(c, "ORG2-01", org_id=2, unliquidated_funds_usd=5000.0)
        _case(c, "ORG2-02", org_id=2, release_of_claims_signed=0, unliquidated_funds_usd=2500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [c["closeout_code"] for c in d1["cases"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(c["closeout_code"] for c in d2["cases"]) == ["ORG2-01", "ORG2-02"]
    assert all(c["org_id"] == 2 for c in d2["cases"])
    assert d2["summary"]["total_unliquidated_funds_usd"] == 7500.0
    assert d2["summary"]["release_gap_count"] == 1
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
