"""Tests for v23.70 Enterprise GovCon Organizational Conflict of Interest (OCI / FAR Subpart 9.5), Firewall Mitigation Plan & Recusal Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2370_oci_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-oci-far95-mitigation-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_oci_mitigation_plans"
COLUMNS = (
    "id", "org_id", "plan_code", "contract_or_rfp", "program_name", "oci_category", "co_disclosure_submitted",
    "co_plan_approved", "firewall_enclave_enforced", "nda_attestations_complete", "recusal_list_current",
    "subcontractor_oci_cleared", "last_audit_date", "open_protest_or_inquiry", "contract_value_usd",
    "ethics_officer", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_plans", "compliant_count", "at_risk_count", "non_compliant_count", "unequal_access_count",
    "biased_ground_rules_count", "impaired_objectivity_count", "disclosure_gap_count", "firewall_gap_count",
    "nda_gap_count", "subcontractor_gap_count", "active_protest_count", "total_contract_value_usd",
    "at_risk_value_usd", "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["OCI-01", "OCI-02", "OCI-03", "OCI-04", "OCI-05", "OCI-06"]
SEED_VALUES = {"OCI-01": 4200000.00, "OCI-02": 2750000.00, "OCI-03": 1600000.00, "OCI-04": 3300000.00,
               "OCI-05": 5100000.00, "OCI-06": 980000.00}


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
    kcontracts.ensure_govcon_oci_mitigation_plans_table()
    c.execute("DELETE FROM k_govcon_oci_mitigation_plans")


def _plan(c, code, **kw):
    row = dict(
        org_id=1, plan_code=code, contract_or_rfp="DEMO-CONTRACT-" + code, program_name="Generic Program " + code,
        oci_category="UNEQUAL_ACCESS", co_disclosure_submitted=1, co_plan_approved=1, firewall_enclave_enforced=1,
        nda_attestations_complete=1, recusal_list_current=1, subcontractor_oci_cleared=1, last_audit_date=_ago(30),
        open_protest_or_inquiry=0, contract_value_usd=100000.0, ethics_officer="Generic Ethics Officer",
        notes="", updated_at="2026-12-01 00:00:00",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2370_oci", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_oci_mitigation_plans(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_oci_mitigation_plans)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_oci_mitigation_plans)").fetchall()]
        assert "ux_k_govcon_oci_mitigation_plans_org_code" in idx
        _plan(c, "UNIQ-01")
        try:
            _plan(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _plan(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_plans(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["plans"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_plans"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_contract_value_usd"] == 0
    assert sm["at_risk_value_usd"] == 0 and sm["active_protest_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR Subpart 9.5 (OCI)" in refs and "FAR 9.505" in refs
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
    assert _codes(_one(d, "OCI-01")) == set() and _codes(_one(d, "OCI-02")) == set()
    assert _one(d, "OCI-01")["oci_category"] == "UNEQUAL_ACCESS"
    assert _one(d, "OCI-02")["oci_category"] == "IMPAIRED_OBJECTIVITY"
    assert _codes(_one(d, "OCI-03")) == {"co_approval_pending", "annual_oci_audit_overdue"}
    assert _codes(_one(d, "OCI-04")) == {"firewall_enclave_breach", "nda_attestations_incomplete"}
    assert _codes(_one(d, "OCI-05")) == {"co_disclosure_missing", "active_protest_or_inquiry"}
    assert _one(d, "OCI-05")["oci_category"] == "BIASED_GROUND_RULES"
    assert _codes(_one(d, "OCI-06")) == {"subcontractor_oci_uncleared", "recusal_list_stale"}
    assert _one(d, "OCI-01")["compliance_status"] == "compliant"
    assert _one(d, "OCI-02")["compliance_status"] == "compliant"
    assert _one(d, "OCI-03")["compliance_status"] == "at_risk"
    assert _one(d, "OCI-04")["compliance_status"] == "non_compliant"
    assert _one(d, "OCI-05")["compliance_status"] == "non_compliant"
    assert _one(d, "OCI-06")["compliance_status"] == "non_compliant"
    assert _one(d, "OCI-01")["risk_score"] == 0
    assert _one(d, "OCI-03")["risk_score"] == 30
    assert _one(d, "OCI-04")["risk_score"] == 55
    assert _one(d, "OCI-05")["risk_score"] == 75
    assert _one(d, "OCI-06")["risk_score"] == 40
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["unequal_access_count"] == 2 and sm["biased_ground_rules_count"] == 2
    assert sm["impaired_objectivity_count"] == 2
    assert sm["disclosure_gap_count"] == 2 and sm["firewall_gap_count"] == 1
    assert sm["nda_gap_count"] == 1 and sm["subcontractor_gap_count"] == 1 and sm["active_protest_count"] == 1
    total = round(sum(SEED_VALUES.values()), 2)
    assert sm["total_contract_value_usd"] == total
    assert sm["at_risk_value_usd"] == round(total - SEED_VALUES["OCI-01"] - SEED_VALUES["OCI-02"], 2)
    assert sm["overall_readiness_pct"] == round((100 + 100 + 70 + 45 + 25 + 60) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 8
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_oci_mitigation_plans(s, org, A)" in src


def test_category_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, category="unequal_access")
    assert [p["plan_code"] for p in d["plans"]] == ["OCI-01", "OCI-03"]
    assert d["filters"]["category"] == "UNEQUAL_ACCESS" and d["summary"]["unequal_access_count"] == 2
    d = _get(client, category="BIASED-GROUND-RULES")
    assert [p["plan_code"] for p in d["plans"]] == ["OCI-05", "OCI-06"]
    d = _get(client, category="IMPAIRED_OBJECTIVITY")
    assert [p["plan_code"] for p in d["plans"]] == ["OCI-02", "OCI-04"]
    d = _get(client, status="non_compliant")
    assert [p["plan_code"] for p in d["plans"]] == ["OCI-04", "OCI-05", "OCI-06"]
    assert d["summary"]["total_plans"] == 3 and d["summary"]["non_compliant_count"] == 3
    d = _get(client, category="UNEQUAL_ACCESS", status="compliant")
    assert [p["plan_code"] for p in d["plans"]] == ["OCI-01"]
    d = _get(client, status="at-risk")
    assert [p["plan_code"] for p in d["plans"]] == ["OCI-03"]
    d = _get(client, category="bogus", status="bogus")
    assert d["summary"]["total_plans"] == 6 and d["filters"] == {"category": None, "status": None}


def test_missing_co_disclosure_and_pending_approval(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "DISC-MISSING", co_disclosure_submitted=0, co_plan_approved=0)
        _plan(c, "DISC-PENDING", co_disclosure_submitted=1, co_plan_approved=0)
        _plan(c, "DISC-OK", co_disclosure_submitted=1, co_plan_approved=1)
        _plan(c, "DISC-OK-UNAPPROVED-NA", co_disclosure_submitted=1, co_plan_approved=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    miss = _one(d, "DISC-MISSING")
    assert _codes(miss) == {"co_disclosure_missing"}
    assert miss["compliance_status"] == "non_compliant" and miss["risk_score"] == 40
    pend = _one(d, "DISC-PENDING")
    assert _codes(pend) == {"co_approval_pending"}
    assert pend["compliance_status"] == "at_risk" and pend["risk_score"] == 15
    assert _codes(_one(d, "DISC-OK")) == set()
    assert d["summary"]["disclosure_gap_count"] == 2


def test_firewall_breach_and_incomplete_ndas(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "FW-BREACH", firewall_enclave_enforced=0)
        _plan(c, "NDA-GAP", nda_attestations_complete=0)
        _plan(c, "FW-NDA", firewall_enclave_enforced=0, nda_attestations_complete=0)
        _plan(c, "FW-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    fw = _one(d, "FW-BREACH")
    assert _codes(fw) == {"firewall_enclave_breach"}
    assert fw["compliance_status"] == "non_compliant" and fw["risk_score"] == 40
    nda = _one(d, "NDA-GAP")
    assert _codes(nda) == {"nda_attestations_incomplete"}
    assert nda["compliance_status"] == "at_risk" and nda["risk_score"] == 15
    both = _one(d, "FW-NDA")
    assert _codes(both) == {"firewall_enclave_breach", "nda_attestations_incomplete"}
    assert both["compliance_status"] == "non_compliant" and both["risk_score"] == 55
    assert _codes(_one(d, "FW-OK")) == set()
    assert d["summary"]["firewall_gap_count"] == 2 and d["summary"]["nda_gap_count"] == 2


def test_stale_recusal_and_uncleared_subcontractor(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "REC-STALE", recusal_list_current=0)
        _plan(c, "SUB-UNCLEARED", subcontractor_oci_cleared=0)
        _plan(c, "REC-SUB", recusal_list_current=0, subcontractor_oci_cleared=0)
        _plan(c, "REC-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    rec = _one(d, "REC-STALE")
    assert _codes(rec) == {"recusal_list_stale"}
    assert rec["compliance_status"] == "at_risk" and rec["risk_score"] == 10
    sub = _one(d, "SUB-UNCLEARED")
    assert _codes(sub) == {"subcontractor_oci_uncleared"}
    assert sub["compliance_status"] == "non_compliant" and sub["risk_score"] == 30
    both = _one(d, "REC-SUB")
    assert _codes(both) == {"recusal_list_stale", "subcontractor_oci_uncleared"}
    assert both["compliance_status"] == "non_compliant" and both["risk_score"] == 40
    assert _codes(_one(d, "REC-OK")) == set()
    assert d["summary"]["subcontractor_gap_count"] == 2


def test_overdue_annual_audit_and_active_protest(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "AUD-366", last_audit_date=_ago(366))
        _plan(c, "AUD-365", last_audit_date=_ago(365))
        _plan(c, "AUD-MISSING", last_audit_date=None)
        _plan(c, "AUD-INVALID", last_audit_date="not-a-date")
        _plan(c, "AUD-BADFMT", last_audit_date="2026-13-40")
        _plan(c, "PROTEST", open_protest_or_inquiry=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("AUD-366", "AUD-MISSING", "AUD-INVALID", "AUD-BADFMT"):
        p = _one(d, code)
        assert _codes(p) == {"annual_oci_audit_overdue"}, code
        assert p["compliance_status"] == "at_risk" and p["risk_score"] == 15, code
    assert _one(d, "AUD-366")["days_since_last_audit"] == 366
    assert _codes(_one(d, "AUD-365")) == set()
    assert _one(d, "AUD-365")["days_since_last_audit"] == 365
    pr = _one(d, "PROTEST")
    assert _codes(pr) == {"active_protest_or_inquiry"}
    assert pr["compliance_status"] == "non_compliant" and pr["risk_score"] == 35
    assert d["summary"]["active_protest_count"] == 1


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _plan(c, "ORG1-01")
        _plan(c, "ORG2-01", org_id=2, firewall_enclave_enforced=0, contract_value_usd=5000.0)
        _plan(c, "ORG2-02", org_id=2, open_protest_or_inquiry=1, contract_value_usd=2500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["plan_code"] for p in d1["plans"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["plan_code"] for p in d2["plans"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["plans"])
    assert d2["summary"]["non_compliant_count"] == 2 and d2["summary"]["at_risk_value_usd"] == 7500.0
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
