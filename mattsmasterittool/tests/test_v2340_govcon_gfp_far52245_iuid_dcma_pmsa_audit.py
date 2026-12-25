"""Tests for v23.40 Enterprise GovCon Government-Furnished Property (GFP / FAR 52.245-1), IUID (DFARS 252.211-7003) & DCMA Property Management System (PMSA) Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2340_gfp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-gfp-iuid-pmsa-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_gfp_property_records"
COLUMNS = (
    "id", "org_id", "property_code", "contract_number", "item_description", "property_category",
    "acquisition_value_usd", "iuid_required", "iuid_registered_in_registry", "piee_receipt_logged",
    "last_physical_inventory_date", "inventory_reconciled", "dcma_pmsa_rating", "open_ltdd_cases",
    "ltdd_reported_within_sla", "disposition_closeout_pending", "property_custodian", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count", "total_acquisition_value_usd",
    "iuid_gap_count", "piee_gap_count", "inventory_overdue_count", "pmsa_inadequate_count", "open_ltdd_total",
    "disposition_pending_count", "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["GFP-01", "GFP-02", "GFP-03", "GFP-04", "GFP-05", "GFP-06"]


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
    kcontracts.ensure_govcon_gfp_property_records_table()
    c.execute("DELETE FROM k_govcon_gfp_property_records")


def _rec(c, code, **kw):
    row = dict(
        org_id=1, property_code=code, contract_number="DEMO-" + code, item_description="Generic Property " + code,
        property_category="GFE", acquisition_value_usd=10000.0, iuid_required=1, iuid_registered_in_registry=1,
        piee_receipt_logged=1, last_physical_inventory_date=_ago(100), inventory_reconciled=1,
        dcma_pmsa_rating="adequate", open_ltdd_cases=0, ltdd_reported_within_sla=1, disposition_closeout_pending=0,
        property_custodian="Generic Property Custodian", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["records"] if p["property_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2340_gfp", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_gfp_property_records(s, 1, {})


def test_empty_org_and_schema(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_gfp_property_records)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_gfp_property_records)").fetchall()]
        assert "ux_k_govcon_gfp_property_records_org_code" in idx
        _rec(c, "UNIQ-01")
        try:
            _rec(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _rec(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["records"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_records"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_acquisition_value_usd"] == 0
    assert sm["open_ltdd_total"] == 0 and sm["iuid_gap_count"] == 0
    clauses = " ".join(sm["far_clauses"])
    assert "FAR 52.245-1 (GFP)" in clauses and "DFARS 252.211-7003 (IUID)" in clauses
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"category": None, "status": None}


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["property_code"] for p in d["records"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_records"] == 6
    assert _one(d, "GFP-01")["property_category"] == "GFE" and _codes(_one(d, "GFP-01")) == set()
    assert _one(d, "GFP-02")["property_category"] == "STE" and _codes(_one(d, "GFP-02")) == set()
    assert _codes(_one(d, "GFP-03")) == {"piee_receipt_unlogged", "disposition_closeout_overdue"}
    assert _codes(_one(d, "GFP-04")) == {"iuid_missing_registration", "physical_inventory_overdue"}
    assert _one(d, "GFP-04")["acquisition_value_usd"] >= 5000
    assert _codes(_one(d, "GFP-05")) == {"dcma_pmsa_inadequate"}
    assert _codes(_one(d, "GFP-06")) == {"dcma_pmsa_pending", "ltdd_sla_breach", "open_ltdd_active"}
    assert _one(d, "GFP-01")["compliance_status"] == "compliant"
    assert _one(d, "GFP-02")["compliance_status"] == "compliant"
    for code in ("GFP-03", "GFP-04", "GFP-05", "GFP-06"):
        assert _one(d, code)["compliance_status"] == "non_compliant", code
    assert _one(d, "GFP-03")["risk_score"] == 35
    assert _one(d, "GFP-04")["risk_score"] == 50
    assert _one(d, "GFP-05")["risk_score"] == 35
    assert _one(d, "GFP-06")["risk_score"] == 45
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 0 and sm["non_compliant_count"] == 4
    assert sm["total_acquisition_value_usd"] == 553250.0
    assert sm["iuid_gap_count"] == 1 and sm["piee_gap_count"] == 1
    assert sm["inventory_overdue_count"] == 1 and sm["pmsa_inadequate_count"] == 1
    assert sm["open_ltdd_total"] == 2 and sm["disposition_pending_count"] == 1
    assert sm["overall_readiness_pct"] == round((100 + 100 + 65 + 50 + 65 + 55) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 8
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_gfp_property_records(s, org, A)" in src


def test_category_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "RISK-ST", property_category="ST", dcma_pmsa_rating="pending")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2340_gfp_f", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_gfp_property_records(s, 1, {})
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, category="gfe")
    assert [p["property_code"] for p in d["records"]] == ["GFP-01", "GFP-05"]
    assert d["filters"]["category"] == "GFE" and d["summary"]["total_records"] == 2
    d = _get(client, category="STE")
    assert [p["property_code"] for p in d["records"]] == ["GFP-02", "GFP-06"]
    d = _get(client, category="GFM")
    assert [p["property_code"] for p in d["records"]] == ["GFP-03"]
    d = _get(client, status="compliant")
    assert [p["property_code"] for p in d["records"]] == ["GFP-01", "GFP-02"]
    assert d["summary"]["overall_status"] == "compliant"
    d = _get(client, status="at-risk")
    assert [p["property_code"] for p in d["records"]] == ["RISK-ST"]
    assert d["filters"]["status"] == "at_risk" and d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="non_compliant")
    assert [p["property_code"] for p in d["records"]] == ["GFP-03", "GFP-04", "GFP-05", "GFP-06"]
    assert d["summary"]["non_compliant_count"] == 4
    d = _get(client, category="ST", status="non_compliant")
    assert [p["property_code"] for p in d["records"]] == ["GFP-04"]
    d = _get(client, category="bogus", status="bogus")
    assert d["summary"]["total_records"] == 7 and d["filters"] == {"category": None, "status": None}


def test_iuid_missing_registration(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "IUID-MISS", iuid_required=1, iuid_registered_in_registry=0, acquisition_value_usd=7500.0)
        _rec(c, "IUID-NOTREQ", iuid_required=0, iuid_registered_in_registry=0)
        _rec(c, "IUID-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "IUID-MISS")
    assert _codes(p) == {"iuid_missing_registration"} and p["iuid_missing_registration"] is True
    assert p["compliance_status"] == "non_compliant" and p["risk_score"] == 30
    assert _codes(_one(d, "IUID-NOTREQ")) == set()
    assert _codes(_one(d, "IUID-OK")) == set()
    assert d["summary"]["iuid_gap_count"] == 1


def test_piee_receipt_unlogged(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "PIEE-MISS", piee_receipt_logged=0)
        _rec(c, "PIEE-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "PIEE-MISS")
    assert _codes(p) == {"piee_receipt_unlogged"}
    assert p["compliance_status"] == "non_compliant" and p["risk_score"] == 20
    assert _codes(_one(d, "PIEE-OK")) == set()
    assert d["summary"]["piee_gap_count"] == 1


def test_physical_inventory_overdue(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "INV-OLD", last_physical_inventory_date=_ago(366))
        _rec(c, "INV-EDGE", last_physical_inventory_date=_ago(365))
        _rec(c, "INV-UNREC", inventory_reconciled=0)
        _rec(c, "INV-NODATE", last_physical_inventory_date=None)
        _rec(c, "INV-OK", last_physical_inventory_date=_ago(30))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("INV-OLD", "INV-UNREC", "INV-NODATE"):
        assert _codes(_one(d, code)) == {"physical_inventory_overdue"}, code
        assert _one(d, code)["compliance_status"] == "non_compliant"
        assert _one(d, code)["risk_score"] == 20
    assert _codes(_one(d, "INV-EDGE")) == set()
    assert _codes(_one(d, "INV-OK")) == set()
    assert _one(d, "INV-OLD")["days_since_physical_inventory"] == 366
    assert _one(d, "INV-NODATE")["days_since_physical_inventory"] is None
    assert d["summary"]["inventory_overdue_count"] == 3


def test_dcma_pmsa_inadequate_and_pending(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "PMSA-BAD", dcma_pmsa_rating="Inadequate")
        _rec(c, "PMSA-PEND", dcma_pmsa_rating="pending")
        _rec(c, "PMSA-OK", dcma_pmsa_rating="adequate")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    bad = _one(d, "PMSA-BAD")
    assert _codes(bad) == {"dcma_pmsa_inadequate"}
    assert bad["compliance_status"] == "non_compliant" and bad["risk_score"] == 35
    pend = _one(d, "PMSA-PEND")
    assert _codes(pend) == {"dcma_pmsa_pending"}
    assert pend["compliance_status"] == "at_risk" and pend["risk_score"] == 10
    assert _codes(_one(d, "PMSA-OK")) == set()
    sm = d["summary"]
    assert sm["pmsa_inadequate_count"] == 1 and sm["at_risk_count"] == 1
    assert sm["overall_status"] == "non_compliant"


def test_ltdd_sla_breach_and_open_cases(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "LTDD-BREACH", open_ltdd_cases=3, ltdd_reported_within_sla=0)
        _rec(c, "LTDD-OPEN", open_ltdd_cases=1, ltdd_reported_within_sla=1)
        _rec(c, "LTDD-NONE", open_ltdd_cases=0, ltdd_reported_within_sla=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    b = _one(d, "LTDD-BREACH")
    assert _codes(b) == {"ltdd_sla_breach", "open_ltdd_active"}
    assert b["compliance_status"] == "non_compliant" and b["risk_score"] == 35
    o = _one(d, "LTDD-OPEN")
    assert _codes(o) == {"open_ltdd_active"}
    assert o["compliance_status"] == "at_risk" and o["risk_score"] == 10
    assert _codes(_one(d, "LTDD-NONE")) == set()
    assert d["summary"]["open_ltdd_total"] == 4


def test_disposition_closeout_pending(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "DISP-PEND", disposition_closeout_pending=1)
        _rec(c, "DISP-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "DISP-PEND")
    assert _codes(p) == {"disposition_closeout_overdue"}
    assert p["compliance_status"] == "at_risk" and p["risk_score"] == 15
    assert _codes(_one(d, "DISP-OK")) == set()
    sm = d["summary"]
    assert sm["disposition_pending_count"] == 1 and sm["overall_status"] == "at_risk"
    assert sm["overall_readiness_pct"] == round((85 + 100) / 2, 1)


def test_org_isolation_and_api_spec_presence(monkeypatch):
    with conn() as c:
        _reset(c)
        _rec(c, "ORG1-01", org_id=1)
        _rec(c, "ORG2-01", org_id=2, dcma_pmsa_rating="inadequate")
        _rec(c, "ORG2-02", org_id=2, open_ltdd_cases=4)
    client = TestClient(fastapi_app)
    _auth(monkeypatch, org=1)
    d1 = _get(client)
    assert [p["property_code"] for p in d1["records"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(client)
    assert [p["property_code"] for p in d2["records"]] == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["records"])
    assert d2["summary"]["non_compliant_count"] == 1 and d2["summary"]["open_ltdd_total"] == 4
    _auth(monkeypatch, org=3)
    assert _get(client)["records"] == []
    _auth(monkeypatch, org=None)
    assert _get(client)["records"] == []

    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
