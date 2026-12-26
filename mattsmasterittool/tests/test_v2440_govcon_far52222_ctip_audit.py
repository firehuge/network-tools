"""Tests for v24.40 Enterprise GovCon Combating Trafficking in Persons (FAR 52.222-50), Anti-Trafficking Compliance Plan & Annual Certification Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2440_ctip_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far52222-ctip-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_ctip_compliance_plans"
COLUMNS = (
    "id", "org_id", "plan_code", "contract_number", "program_name", "performance_scope", "contract_value_usd",
    "compliance_plan_posted", "annual_cert_due_date", "zero_recruitment_fee_verified", "employee_rights_notice_posted",
    "housing_transport_compliant", "subcontractor_ctip_cert_ok", "credible_incident_unreported",
    "compliance_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_plans", "compliant_count", "at_risk_count", "non_compliant_count", "overseas_over_550k_count",
    "domestic_prime_count", "subcontract_flowdown_count", "cots_exempt_count", "plan_gap_count",
    "cert_overdue_count", "recruitment_fee_gap_count", "unreported_incident_count", "total_contract_value_usd",
    "at_risk_contract_value_usd", "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["CTP-01", "CTP-02", "CTP-03", "CTP-04", "CTP-05", "CTP-06"]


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
    kcontracts.ensure_govcon_ctip_compliance_plans_table()
    c.execute("DELETE FROM k_govcon_ctip_compliance_plans")


def _plan(c, code, **kw):
    row = dict(
        org_id=1, plan_code=code, contract_number="DEMO-CTR-" + code, program_name="Generic Program " + code,
        performance_scope="OVERSEAS_OVER_550K", contract_value_usd=1000000.0, compliance_plan_posted=1,
        annual_cert_due_date=_ahead(200), zero_recruitment_fee_verified=1, employee_rights_notice_posted=1,
        housing_transport_compliant=1, subcontractor_ctip_cert_ok=1, credible_incident_unreported=0,
        compliance_owner="Generic CTIP Compliance Lead", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["plans"] if p["plan_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2440_ctip", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_ctip_compliance_plans(s, 1, {})


def test_empty_org_returns_zero_plans(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_ctip_compliance_plans)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_ctip_compliance_plans)").fetchall()]
        assert "ux_k_govcon_ctip_compliance_plans_org_code" in idx
        _plan(c, "UNIQ-01")
        try:
            _plan(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _plan(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["plans"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_plans"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_contract_value_usd"] == 0 and sm["at_risk_contract_value_usd"] == 0
    assert sm["overseas_over_550k_count"] == 0 and sm["cots_exempt_count"] == 0
    assert sm["plan_gap_count"] == 0 and sm["cert_overdue_count"] == 0
    assert sm["recruitment_fee_gap_count"] == 0 and sm["unreported_incident_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 52.222-50" in refs and "FAR 52.222-56" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["plan_code"] for p in d["plans"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_plans"] == 6
    assert _codes(_one(d, "CTP-01")) == set() and _codes(_one(d, "CTP-02")) == set()
    assert _one(d, "CTP-01")["performance_scope"] == "DOMESTIC_PRIME"
    assert _one(d, "CTP-02")["performance_scope"] == "COTS_EXEMPT"
    c3 = _one(d, "CTP-03")
    assert _codes(c3) == {"compliance_plan_not_posted", "housing_transport_noncompliant"}
    assert c3["performance_scope"] == "OVERSEAS_OVER_550K"
    assert c3["risk_score"] == 65 and c3["compliance_status"] == "non_compliant"
    c4 = _one(d, "CTP-04")
    assert _codes(c4) == {"annual_cert_overdue", "subcontractor_ctip_cert_missing"}
    assert c4["days_until_annual_cert_due"] == -20
    assert c4["risk_score"] == 55 and c4["compliance_status"] == "non_compliant"
    c5 = _one(d, "CTP-05")
    assert _codes(c5) == {"recruitment_fee_violation_risk"} and c5["performance_scope"] == "SUBCONTRACT_FLOWDOWN"
    assert c5["risk_score"] == 35 and c5["compliance_status"] == "non_compliant"
    c6 = _one(d, "CTP-06")
    assert _codes(c6) == {"annual_cert_due_soon"} and c6["days_until_annual_cert_due"] == 30
    assert c6["risk_score"] == 10 and c6["compliance_status"] == "at_risk"
    assert _one(d, "CTP-01")["compliance_status"] == "compliant" and _one(d, "CTP-01")["risk_score"] == 0
    assert _one(d, "CTP-02")["compliance_status"] == "compliant"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["overseas_over_550k_count"] == 3 and sm["domestic_prime_count"] == 1
    assert sm["subcontract_flowdown_count"] == 1 and sm["cots_exempt_count"] == 1
    assert sm["plan_gap_count"] == 1 and sm["cert_overdue_count"] == 1
    assert sm["recruitment_fee_gap_count"] == 1 and sm["unreported_incident_count"] == 0
    assert sm["total_contract_value_usd"] == 31050000.00
    assert sm["at_risk_contract_value_usd"] == 26000000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 35 + 45 + 65 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_ctip_compliance_plans(s, org, A)\n" in src
    assert "        seed_govcon_ip_data_rights_assets(s, org, A)\n" in src


def test_performance_scope_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, performance_scope="overseas_over_550k")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-03", "CTP-04", "CTP-06"]
    assert d["filters"]["performance_scope"] == "OVERSEAS_OVER_550K" and d["summary"]["overseas_over_550k_count"] == 3
    d = _get(client, performance_scope="SUBCONTRACT_FLOWDOWN")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-05"]
    d = _get(client, performance_scope="domestic-prime")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-01"]
    d = _get(client, performance_scope="COTS_EXEMPT")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-02"]
    d = _get(client, status="non_compliant")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-03", "CTP-04", "CTP-05"]
    assert d["summary"]["total_plans"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, status="at-risk")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-01", "CTP-02"]
    d = _get(client, performance_scope="OVERSEAS_OVER_550K", status="non_compliant")
    assert [p["plan_code"] for p in d["plans"]] == ["CTP-03", "CTP-04"]
    d = _get(client, performance_scope="bogus", status="bogus")
    assert d["summary"]["total_plans"] == 6 and d["filters"] == {"performance_scope": None, "status": None}


def test_unposted_compliance_plan(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "PLAN-OVERSEAS", performance_scope="OVERSEAS_OVER_550K", compliance_plan_posted=0)
        _plan(c, "PLAN-SUB", performance_scope="SUBCONTRACT_FLOWDOWN", compliance_plan_posted=0)
        _plan(c, "PLAN-DOMESTIC", performance_scope="DOMESTIC_PRIME", compliance_plan_posted=0)
        _plan(c, "PLAN-COTS", performance_scope="COTS_EXEMPT", compliance_plan_posted=0)
        _plan(c, "PLAN-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("PLAN-OVERSEAS", "PLAN-SUB"):
        x = _one(d, code)
        assert _codes(x) == {"compliance_plan_not_posted"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35, code
        assert x["findings"][0]["clause_ref"].startswith("FAR 52.222-50")
    for code in ("PLAN-DOMESTIC", "PLAN-COTS", "PLAN-OK"):
        assert _codes(_one(d, code)) == set(), code
    assert d["summary"]["plan_gap_count"] == 2
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 3


def test_annual_cert_overdue_vs_due_soon(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "CERT-OVERDUE", annual_cert_due_date=_ahead(-1))
        _plan(c, "CERT-TODAY", annual_cert_due_date=_ahead(0))
        _plan(c, "CERT-45", annual_cert_due_date=_ahead(45))
        _plan(c, "CERT-46", annual_cert_due_date=_ahead(46))
        _plan(c, "CERT-COTS-OVERDUE", performance_scope="COTS_EXEMPT", annual_cert_due_date=_ahead(-90))
        _plan(c, "CERT-DOMESTIC-SOON", performance_scope="DOMESTIC_PRIME", annual_cert_due_date=_ahead(10))
        _plan(c, "CERT-NONE", annual_cert_due_date=None)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    o = _one(d, "CERT-OVERDUE")
    assert _codes(o) == {"annual_cert_overdue"} and o["compliance_status"] == "non_compliant" and o["risk_score"] == 30
    for code in ("CERT-TODAY", "CERT-45", "CERT-DOMESTIC-SOON"):
        x = _one(d, code)
        assert _codes(x) == {"annual_cert_due_soon"}, code
        assert x["compliance_status"] == "at_risk" and x["risk_score"] == 10, code
    for code in ("CERT-46", "CERT-COTS-OVERDUE", "CERT-NONE"):
        assert _codes(_one(d, code)) == set(), code
        assert _one(d, code)["compliance_status"] == "compliant", code
    assert d["summary"]["cert_overdue_count"] == 1
    assert d["summary"]["at_risk_count"] == 3 and d["summary"]["non_compliant_count"] == 1


def test_recruitment_fee_violation_risk(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "FEE-OVERSEAS", zero_recruitment_fee_verified=0)
        _plan(c, "FEE-COTS", performance_scope="COTS_EXEMPT", zero_recruitment_fee_verified=0)
        _plan(c, "FEE-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("FEE-OVERSEAS", "FEE-COTS"):
        x = _one(d, code)
        assert _codes(x) == {"recruitment_fee_violation_risk"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35, code
    assert _codes(_one(d, "FEE-OK")) == set()
    assert d["summary"]["recruitment_fee_gap_count"] == 2


def test_housing_transport_and_employee_notice_gaps(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "HOUSE-OVERSEAS", housing_transport_compliant=0)
        _plan(c, "HOUSE-DOMESTIC", performance_scope="DOMESTIC_PRIME", housing_transport_compliant=0)
        _plan(c, "NOTICE-DOMESTIC", performance_scope="DOMESTIC_PRIME", employee_rights_notice_posted=0)
        _plan(c, "NOTICE-SUB", performance_scope="SUBCONTRACT_FLOWDOWN", employee_rights_notice_posted=0)
        _plan(c, "NOTICE-COTS", performance_scope="COTS_EXEMPT", employee_rights_notice_posted=0)
        _plan(c, "NOTICE-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    h = _one(d, "HOUSE-OVERSEAS")
    assert _codes(h) == {"housing_transport_noncompliant"}
    assert h["compliance_status"] == "non_compliant" and h["risk_score"] == 30
    assert _codes(_one(d, "HOUSE-DOMESTIC")) == set()
    for code in ("NOTICE-DOMESTIC", "NOTICE-SUB"):
        x = _one(d, code)
        assert _codes(x) == {"employee_rights_notice_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 25, code
    assert _codes(_one(d, "NOTICE-COTS")) == set()
    assert _codes(_one(d, "NOTICE-OK")) == set()
    assert d["summary"]["non_compliant_count"] == 3 and d["summary"]["compliant_count"] == 3


def test_subcontractor_ctip_cert_gap_and_unreported_incident(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "SUBCERT-OVERSEAS", subcontractor_ctip_cert_ok=0)
        _plan(c, "SUBCERT-SUB", performance_scope="SUBCONTRACT_FLOWDOWN", subcontractor_ctip_cert_ok=0)
        _plan(c, "SUBCERT-DOMESTIC", performance_scope="DOMESTIC_PRIME", subcontractor_ctip_cert_ok=0)
        _plan(c, "SUBCERT-COTS", performance_scope="COTS_EXEMPT", subcontractor_ctip_cert_ok=0)
        _plan(c, "INCIDENT-OPEN", performance_scope="DOMESTIC_PRIME", credible_incident_unreported=1)
        _plan(c, "INCIDENT-COTS", performance_scope="COTS_EXEMPT", credible_incident_unreported=1)
        _plan(c, "INCIDENT-SOON", credible_incident_unreported=1, annual_cert_due_date=_ahead(20))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("SUBCERT-OVERSEAS", "SUBCERT-SUB"):
        x = _one(d, code)
        assert _codes(x) == {"subcontractor_ctip_cert_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 25, code
    for code in ("SUBCERT-DOMESTIC", "SUBCERT-COTS"):
        assert _codes(_one(d, code)) == set(), code
    for code in ("INCIDENT-OPEN", "INCIDENT-COTS"):
        x = _one(d, code)
        assert _codes(x) == {"credible_trafficking_incident_unreported"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 45, code
        assert x["findings"][0]["severity"] == "critical"
    both = _one(d, "INCIDENT-SOON")
    assert _codes(both) == {"credible_trafficking_incident_unreported", "annual_cert_due_soon"}
    assert both["compliance_status"] == "non_compliant" and both["risk_score"] == 55
    assert d["summary"]["unreported_incident_count"] == 3


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "ORG1-01", contract_value_usd=100.0)
        _plan(c, "ORG2-01", org_id=2, contract_value_usd=5000.0)
        _plan(c, "ORG2-02", org_id=2, contract_value_usd=2500.0, zero_recruitment_fee_verified=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["plan_code"] for p in d1["plans"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_contract_value_usd"] == 100.0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["plan_code"] for p in d2["plans"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["plans"])
    assert d2["summary"]["total_contract_value_usd"] == 7500.0
    assert d2["summary"]["at_risk_contract_value_usd"] == 2500.0
    assert d2["summary"]["recruitment_fee_gap_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["plans"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["plans"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
