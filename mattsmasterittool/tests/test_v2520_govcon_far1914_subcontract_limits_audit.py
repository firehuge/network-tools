"""Tests for v25.20 Enterprise GovCon Small Business Teaming, Limitations on Subcontracting (FAR 52.219-14 / 13 CFR 125.6) & Ostensible Subcontractor Affiliation (13 CFR 121.103(h)) Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2520_los_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far1914-subcontract-limits-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_far1914_subcontract_limits"
COLUMNS = (
    "id", "org_id", "limit_code", "contract_number", "program_name", "work_category", "set_aside_type",
    "total_contract_paid_usd", "prime_and_sse_paid_usd", "non_sse_sub_paid_usd", "prime_performs_vital_work",
    "pm_employed_by_prime", "jv_mentor_protege_compliant", "annual_los_cert_due_date", "teaming_owner", "notes",
    "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_contracts", "compliant_count", "at_risk_count", "non_compliant_count", "services_count",
    "supplies_count", "gen_construction_count", "spec_construction_count", "cap_breach_count",
    "ostensible_risk_count", "jv_gap_count", "cert_overdue_count", "total_contract_paid_usd",
    "total_non_sse_paid_usd", "at_risk_contract_value_usd", "overall_readiness_pct", "overall_status",
    "far_clauses",
)
SEED_CODES = ["LOS-01", "LOS-02", "LOS-03", "LOS-04", "LOS-05", "LOS-06"]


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
    kcontracts.ensure_govcon_far1914_subcontract_limits_table()
    c.execute("DELETE FROM k_govcon_far1914_subcontract_limits")


def _row(c, code, **kw):
    # Default: services, 30% paid to non-similarly-situated subs, prime performs vital work, PM employed by
    # prime, JV compliant, cert far in the future -> compliant.
    row = dict(
        org_id=1, limit_code=code, contract_number="DEMO-TEST-26-C-0001", program_name="Generic Test Program",
        work_category="SERVICES", set_aside_type="SMALL_BIZ", total_contract_paid_usd=1000000.0,
        prime_and_sse_paid_usd=700000.0, non_sse_sub_paid_usd=300000.0, prime_performs_vital_work=1,
        pm_employed_by_prime=1, jv_mentor_protege_compliant=1, annual_los_cert_due_date=_ahead(180),
        teaming_owner="Generic Teaming Lead", notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(x for x in d["contracts"] if x["limit_code"] == code)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2520_los", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_far1914_subcontract_limits(s, 1, {})


def test_empty_org_returns_zero_contracts(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_far1914_subcontract_limits)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_far1914_subcontract_limits)").fetchall()]
        assert "ux_k_govcon_far1914_subcontract_limits_org_code" in idx
        _row(c, "UNIQ-01")
        try:
            _row(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _row(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["contracts"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_contracts"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    for k in SUMMARY_KEYS:
        if k.endswith("_count") or k.endswith("_usd"):
            assert sm[k] == 0, k
    refs = " ".join(sm["far_clauses"])
    assert "FAR 52.219-14" in refs and "13 CFR 125.6" in refs and "13 CFR 121.103(h)" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"work_category": None, "status": None}


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [x["limit_code"] for x in d["contracts"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_contracts"] == 6
    x1, x2 = _one(d, "LOS-01"), _one(d, "LOS-02")
    assert _codes(x1) == set() and x1["work_category"] == "SERVICES" and x1["set_aside_type"] == "SMALL_BIZ"
    assert x1["non_sse_share_pct"] == 30.0 and x1["max_non_sse_allowed_pct"] == 50.0
    assert x1["compliance_status"] == "compliant" and x1["risk_score"] == 0
    assert _codes(x2) == set() and x2["work_category"] == "GEN_CONSTRUCTION" and x2["set_aside_type"] == "SDVOSB"
    assert x2["non_sse_share_pct"] == 60.0 and x2["max_non_sse_allowed_pct"] == 85.0
    assert x2["compliance_status"] == "compliant" and x2["risk_score"] == 0
    x3 = _one(d, "LOS-03")
    assert _codes(x3) == {"far1914_subcontract_cap_breached"} and x3["set_aside_type"] == "8A"
    assert x3["non_sse_share_pct"] == 58.0 and x3["max_non_sse_allowed_pct"] == 50.0
    assert x3["risk_score"] == 40 and x3["compliance_status"] == "non_compliant"
    assert "FAR 52.219-14" in x3["findings"][0]["clause_ref"]
    x4 = _one(d, "LOS-04")
    assert _codes(x4) == {"ostensible_subcontractor_vital_work_risk", "ostensible_subcontractor_pm_risk"}
    assert x4["work_category"] == "SUPPLIES" and x4["set_aside_type"] == "HUBZONE"
    assert x4["non_sse_share_pct"] == 30.0 and x4["prime_performs_vital_work"] == 0 and x4["pm_employed_by_prime"] == 0
    assert x4["risk_score"] == 55 and x4["compliance_status"] == "non_compliant"
    assert all("121.103(h)" in f["clause_ref"] for f in x4["findings"])
    x5 = _one(d, "LOS-05")
    assert _codes(x5) == {"jv_mentor_protege_noncompliant", "annual_los_cert_overdue"}
    assert x5["work_category"] == "SPEC_CONSTRUCTION" and x5["set_aside_type"] == "WOSB"
    assert x5["non_sse_share_pct"] == 50.0 and x5["max_non_sse_allowed_pct"] == 75.0
    assert x5["days_until_cert_due"] == -10
    assert x5["risk_score"] == 50 and x5["compliance_status"] == "non_compliant"
    x6 = _one(d, "LOS-06")
    assert _codes(x6) == {"far1914_cap_margin_tight", "annual_los_cert_due_soon"}
    assert x6["non_sse_share_pct"] == 47.0 and x6["days_until_cert_due"] == 30
    assert x6["risk_score"] == 25 and x6["compliance_status"] == "at_risk"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["services_count"] == 3 and sm["supplies_count"] == 1
    assert sm["gen_construction_count"] == 1 and sm["spec_construction_count"] == 1
    assert sm["cap_breach_count"] == 1 and sm["ostensible_risk_count"] == 1
    assert sm["jv_gap_count"] == 1 and sm["cert_overdue_count"] == 1
    assert sm["total_contract_paid_usd"] == 12700000.00
    assert sm["total_non_sse_paid_usd"] == 6374000.00
    assert sm["at_risk_contract_value_usd"] == 7700000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 60 + 45 + 50 + 75) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 7
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_far1914_subcontract_limits(s, org, A)\n" in src


def test_work_category_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, work_category="services")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-01", "LOS-03", "LOS-06"]
    assert d["filters"]["work_category"] == "SERVICES" and d["summary"]["services_count"] == 3
    d = _get(client, work_category="general-construction")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-02"]
    d = _get(client, work_category="SUPPLIES")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-04"]
    d = _get(client, work_category="specialty_construction")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-05"]
    d = _get(client, status="non_compliant")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-03", "LOS-04", "LOS-05"]
    assert d["summary"]["total_contracts"] == 3
    d = _get(client, status="at-risk")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-01", "LOS-02"]
    d = _get(client, work_category="SERVICES", status="non_compliant")
    assert [x["limit_code"] for x in d["contracts"]] == ["LOS-03"]
    d = _get(client, work_category="bogus", status="bogus")
    assert d["summary"]["total_contracts"] == 6 and d["filters"] == {"work_category": None, "status": None}


def test_cap_thresholds_by_work_category(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "CAP-SVC-58", work_category="SERVICES", non_sse_sub_paid_usd=580000.0)
        _row(c, "CAP-SUP-51", work_category="SUPPLIES", non_sse_sub_paid_usd=510000.0)
        _row(c, "CAP-GEN-60", work_category="GEN_CONSTRUCTION", non_sse_sub_paid_usd=600000.0)
        _row(c, "CAP-GEN-86", work_category="GEN_CONSTRUCTION", non_sse_sub_paid_usd=860000.0)
        _row(c, "CAP-GEN-85", work_category="GEN_CONSTRUCTION", non_sse_sub_paid_usd=850000.0)
        _row(c, "CAP-SPEC-76", work_category="SPEC_CONSTRUCTION", non_sse_sub_paid_usd=760000.0)
        _row(c, "CAP-SPEC-75", work_category="SPEC_CONSTRUCTION", non_sse_sub_paid_usd=750000.0)
        _row(c, "CAP-SVC-50", work_category="SERVICES", non_sse_sub_paid_usd=500000.0)
        _row(c, "CAP-ZERO", total_contract_paid_usd=0.0, non_sse_sub_paid_usd=1000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("CAP-SVC-58", "CAP-SUP-51", "CAP-GEN-86", "CAP-SPEC-76"):
        x = _one(d, code)
        assert "far1914_subcontract_cap_breached" in _codes(x), code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 40, code
    g = _one(d, "CAP-GEN-60")
    assert _codes(g) == set() and g["max_non_sse_allowed_pct"] == 85.0 and g["compliance_status"] == "compliant"
    for code, allowed in (("CAP-GEN-85", 85.0), ("CAP-SPEC-75", 75.0), ("CAP-SVC-50", 50.0)):
        x = _one(d, code)
        assert _codes(x) == {"far1914_cap_margin_tight"}, code
        assert x["max_non_sse_allowed_pct"] == allowed and x["compliance_status"] == "at_risk", code
    z = _one(d, "CAP-ZERO")
    assert z["non_sse_share_pct"] == 0.0 and _codes(z) == set()
    assert d["summary"]["cap_breach_count"] == 4


def test_tight_margin_warning(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "TM-SVC-45", non_sse_sub_paid_usd=450000.0)
        _row(c, "TM-SVC-449", non_sse_sub_paid_usd=449000.0)
        _row(c, "TM-SVC-47", non_sse_sub_paid_usd=470000.0)
        _row(c, "TM-GEN-80", work_category="GEN_CONSTRUCTION", non_sse_sub_paid_usd=800000.0)
        _row(c, "TM-SPEC-70", work_category="SPEC_CONSTRUCTION", non_sse_sub_paid_usd=700000.0)
        _row(c, "TM-SPEC-69", work_category="SPEC_CONSTRUCTION", non_sse_sub_paid_usd=690000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("TM-SVC-45", "TM-SVC-47", "TM-GEN-80", "TM-SPEC-70"):
        x = _one(d, code)
        assert _codes(x) == {"far1914_cap_margin_tight"}, code
        assert x["risk_score"] == 15 and x["compliance_status"] == "at_risk", code
    assert _one(d, "TM-SVC-47")["cap_margin_pct"] == 3.0
    for code in ("TM-SVC-449", "TM-SPEC-69"):
        assert _codes(_one(d, code)) == set(), code
    assert d["summary"]["at_risk_count"] == 4 and d["summary"]["overall_status"] == "at_risk"


def test_ostensible_subcontractor_risks(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "OST-VITAL", prime_performs_vital_work=0)
        _row(c, "OST-PM", pm_employed_by_prime=0)
        _row(c, "OST-BOTH", prime_performs_vital_work=0, pm_employed_by_prime=0)
        _row(c, "OST-OK")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    a = _one(d, "OST-VITAL")
    assert _codes(a) == {"ostensible_subcontractor_vital_work_risk"}
    assert a["risk_score"] == 30 and a["compliance_status"] == "non_compliant"
    b = _one(d, "OST-PM")
    assert _codes(b) == {"ostensible_subcontractor_pm_risk"}
    assert b["risk_score"] == 25 and b["compliance_status"] == "non_compliant"
    c2 = _one(d, "OST-BOTH")
    assert _codes(c2) == {"ostensible_subcontractor_vital_work_risk", "ostensible_subcontractor_pm_risk"}
    assert c2["risk_score"] == 55
    assert _codes(_one(d, "OST-OK")) == set()
    assert d["summary"]["ostensible_risk_count"] == 3 and d["summary"]["non_compliant_count"] == 3


def test_jv_mentor_protege_noncompliance(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "JV-BAD", jv_mentor_protege_compliant=0, set_aside_type="WOSB")
        _row(c, "JV-OK", jv_mentor_protege_compliant=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "JV-BAD")
    assert _codes(x) == {"jv_mentor_protege_noncompliant"} and x["jv_mentor_protege_compliant"] == 0
    assert x["risk_score"] == 30 and x["compliance_status"] == "non_compliant"
    assert _codes(_one(d, "JV-OK")) == set()
    assert d["summary"]["jv_gap_count"] == 1


def test_annual_cert_overdue_vs_due_soon(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "CERT-OVERDUE", annual_los_cert_due_date=_ahead(-1))
        _row(c, "CERT-TODAY", annual_los_cert_due_date=_ahead(0))
        _row(c, "CERT-45", annual_los_cert_due_date=_ahead(45))
        _row(c, "CERT-46", annual_los_cert_due_date=_ahead(46))
        _row(c, "CERT-NONE", annual_los_cert_due_date=None)
        _row(c, "CERT-BAD", annual_los_cert_due_date="not-a-date")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "CERT-OVERDUE")
    assert _codes(x) == {"annual_los_cert_overdue"} and x["days_until_cert_due"] == -1
    assert x["risk_score"] == 20 and x["compliance_status"] == "non_compliant"
    for code, days in (("CERT-TODAY", 0), ("CERT-45", 45)):
        y = _one(d, code)
        assert _codes(y) == {"annual_los_cert_due_soon"} and y["days_until_cert_due"] == days, code
        assert y["risk_score"] == 10 and y["compliance_status"] == "at_risk", code
    for code in ("CERT-46", "CERT-NONE", "CERT-BAD"):
        assert _codes(_one(d, code)) == set(), code
    assert _one(d, "CERT-BAD")["days_until_cert_due"] is None
    assert d["summary"]["cert_overdue_count"] == 1


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORG1-01")
        _row(c, "ORG2-01", org_id=2, total_contract_paid_usd=5000.0, non_sse_sub_paid_usd=1000.0)
        _row(c, "ORG2-02", org_id=2, total_contract_paid_usd=2500.0, non_sse_sub_paid_usd=2000.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [x["limit_code"] for x in d1["contracts"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_contract_paid_usd"] == 1000000.0
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(x["limit_code"] for x in d2["contracts"]) == ["ORG2-01", "ORG2-02"]
    assert all(x["org_id"] == 2 for x in d2["contracts"])
    assert d2["summary"]["total_contract_paid_usd"] == 7500.0
    assert d2["summary"]["total_non_sse_paid_usd"] == 3000.0
    assert d2["summary"]["non_compliant_count"] == 1
    assert d2["summary"]["at_risk_contract_value_usd"] == 2500.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["contracts"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["contracts"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
