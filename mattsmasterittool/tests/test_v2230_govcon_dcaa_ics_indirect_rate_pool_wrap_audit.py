"""Tests for v22.30 Enterprise GovCon DCAA Incurred-Cost Submission (ICS / ICE), Provisional Billing Rate, Indirect-Rate Pool & Wrap-Rate Variance Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2230_dcaa_ics_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-dcaa-ics-indirect-rate-pool-wrap-audit"
TABLE = "k_govcon_dcaa_indirect_rate_pools"
COLUMNS = (
    "id", "org_id", "pool_code", "pool_name", "fiscal_year", "business_unit", "pool_type", "cas_tier",
    "provisional_rate_pct", "actual_ytd_rate_pct", "ceiling_wrap_rate", "actual_wrap_rate",
    "direct_cost_base_usd", "unbilled_variance_usd", "ics_due_date", "ics_submitted", "dcaa_adequacy_passed",
    "provisional_rate_approved", "unallowable_segregation_ok", "floor_check_current",
    "cost_reimbursable_contracts", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_pools", "compliant_pools", "noncompliant_pools", "total_direct_cost_base_usd",
    "total_unbilled_variance_usd", "overdue_ics_filings", "wrap_ceiling_breaches", "cas405_segregation_failures",
    "unapproved_provisional_pools", "high_variance_pools", "avg_actual_wrap_rate", "critical_findings",
    "high_findings", "medium_findings", "total_findings", "audit_readiness_score",
)
FRAMEWORKS = [
    "FAR 52.216-7 Allowable Cost & Payment",
    "FAR Part 31.205 Cost Principles",
    "CAS 401/402/405 Cost Accounting Standards",
    "DCAA Incurred Cost Electronic (ICE) Adequacy Checklist",
]
SEED_CODES = ["ICS-01", "ICS-02", "ICS-03", "ICS-04", "ICS-05", "ICS-06"]
SEV_RANK = {"critical": 0, "high": 1, "medium": 2}


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_dcaa_indirect_rate_pools_table()
    c.execute("DELETE FROM k_govcon_dcaa_indirect_rate_pools")


def _pool(c, code, **kw):
    row = dict(
        org_id=1, pool_code=code, pool_name="Generic Pool " + code, fiscal_year=2025,
        business_unit="Generic Business Unit", pool_type="overhead", cas_tier="full_cas",
        provisional_rate_pct=50.0, actual_ytd_rate_pct=50.5, ceiling_wrap_rate=2.0, actual_wrap_rate=1.9,
        direct_cost_base_usd=1000000.0, unbilled_variance_usd=1000.0, ics_due_date=_ago(30),
        ics_submitted=1, dcaa_adequacy_passed=1, provisional_rate_approved=1,
        unallowable_segregation_ok=1, floor_check_current=1, cost_reimbursable_contracts=2, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["pools"] if p["pool_code"] == code)


def _codes(d, pool_code=None):
    return {f["code"] for f in d["findings"] if pool_code is None or f["pool_code"] == pool_code}


def _sev(d, code):
    return {f["severity"] for f in d["findings"] if f["code"] == code}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2230_dcaa_ics", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_pools_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_govcon_dcaa_indirect_rate_pools_table()
        c.execute("DROP TABLE IF EXISTS k_govcon_dcaa_indirect_rate_pools")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_pools"] == 0 and s["total_findings"] == 0
    assert s["compliant_pools"] == 0 and s["noncompliant_pools"] == 0
    assert s["audit_readiness_score"] == 100
    assert d["pools"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_dcaa_indirect_rate_pools)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_govcon_dcaa_indirect_rate_pools_table()" in mig
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_compliant_pool_has_no_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "OK-01")
        _pool(c, "OK-02", ics_submitted=0, ics_due_date=_ahead(90), dcaa_adequacy_passed=0)
        _pool(c, "OK-03", ics_submitted=0, ics_due_date="not-a-date", ceiling_wrap_rate=0.0, actual_wrap_rate=3.0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_pools"] == 3 and s["compliant_pools"] == 3 and s["noncompliant_pools"] == 0
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["audit_readiness_score"] == 100
    p = _one(d, "OK-01")
    assert p["status"] == "compliant" and p["finding_count"] == 0
    assert p["rate_variance_bps"] == 50.0 and p["wrap_breach"] is False
    assert _one(d, "OK-03")["wrap_breach"] is False


def test_overdue_ics_filing_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "LATE-01", ics_submitted=0, dcaa_adequacy_passed=0, ics_due_date=_ago(1))
        _pool(c, "LATE-02", ics_submitted=1, ics_due_date=_ago(10))
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "LATE-01") == {"ICS_FILING_OVERDUE"}
    assert _sev(d, "ICS_FILING_OVERDUE") == {"critical"}
    assert _codes(d, "LATE-02") == set()
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "pool_code", "pool_name", "message", "remediation"}
    assert f["pool_name"] == "Generic Pool LATE-01" and f["remediation"]
    s = d["summary"]
    assert s["overdue_ics_filings"] == 1 and s["critical_findings"] == 1
    assert s["audit_readiness_score"] == 82
    assert _one(d, "LATE-01")["status"] == "at_risk"


def test_cas405_unallowable_segregation_failure_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "CAS-01", unallowable_segregation_ok=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d) == {"CAS405_UNALLOWABLE_SEGREGATION_FAILURE"}
    assert _sev(d, "CAS405_UNALLOWABLE_SEGREGATION_FAILURE") == {"critical"}
    assert d["summary"]["cas405_segregation_failures"] == 1
    assert d["summary"]["audit_readiness_score"] == 82


def test_wrap_rate_ceiling_breach_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "WRAP-01", pool_type="material_handling", ceiling_wrap_rate=1.85, actual_wrap_rate=1.93)
        _pool(c, "WRAP-02", ceiling_wrap_rate=1.85, actual_wrap_rate=1.85)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "WRAP-01") == {"WRAP_RATE_CEILING_BREACH"}
    assert _sev(d, "WRAP_RATE_CEILING_BREACH") == {"critical"}
    assert _one(d, "WRAP-01")["wrap_breach"] is True
    assert _one(d, "WRAP-02")["wrap_breach"] is False and _codes(d, "WRAP-02") == set()
    assert d["summary"]["wrap_ceiling_breaches"] == 1


def test_unapproved_provisional_rate_and_failed_adequacy_are_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "PBR-01", provisional_rate_approved=0, cost_reimbursable_contracts=3)
        _pool(c, "PBR-02", provisional_rate_approved=0, cost_reimbursable_contracts=0)
        _pool(c, "ADQ-01", ics_submitted=1, dcaa_adequacy_passed=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "PBR-01") == {"PROVISIONAL_BILLING_RATE_UNAPPROVED"}
    assert _codes(d, "PBR-02") == set()
    assert _codes(d, "ADQ-01") == {"DCAA_ADEQUACY_CHECKLIST_FAILED"}
    assert _sev(d, "PROVISIONAL_BILLING_RATE_UNAPPROVED") == {"high"}
    assert _sev(d, "DCAA_ADEQUACY_CHECKLIST_FAILED") == {"high"}
    s = d["summary"]
    assert s["unapproved_provisional_pools"] == 1 and s["high_findings"] == 2
    assert s["audit_readiness_score"] == 80


def test_indirect_rate_variance_high_and_bps(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "VAR-01", provisional_rate_pct=40.0, actual_ytd_rate_pct=43.25)
        _pool(c, "VAR-02", provisional_rate_pct=40.0, actual_ytd_rate_pct=37.5)
        _pool(c, "VAR-03", provisional_rate_pct=40.0, actual_ytd_rate_pct=42.4)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "VAR-01") == {"INDIRECT_RATE_VARIANCE_HIGH"}
    assert _codes(d, "VAR-02") == {"INDIRECT_RATE_VARIANCE_HIGH"}
    assert _codes(d, "VAR-03") == set()
    assert _sev(d, "INDIRECT_RATE_VARIANCE_HIGH") == {"high"}
    assert _one(d, "VAR-01")["rate_variance_bps"] == 325.0
    assert _one(d, "VAR-02")["rate_variance_bps"] == -250.0
    assert _one(d, "VAR-03")["rate_variance_bps"] == 240.0
    assert d["summary"]["high_variance_pools"] == 2


def test_medium_findings_floor_check_unbilled_and_due_soon(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _pool(c, "MED-01", floor_check_current=0)
        _pool(c, "MED-02", unbilled_variance_usd=-250000.0)
        _pool(c, "MED-03", ics_submitted=0, dcaa_adequacy_passed=0, ics_due_date=_ahead(45))
        _pool(c, "MED-04", ics_submitted=0, dcaa_adequacy_passed=0, ics_due_date=dt.date.today().isoformat())
        _pool(c, "MED-05", ics_submitted=0, dcaa_adequacy_passed=0, ics_due_date=_ahead(46))
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "MED-01") == {"DCAA_TIMEKEEPING_FLOOR_CHECK_OVERDUE"}
    assert _codes(d, "MED-02") == {"UNBILLED_RATE_VARIANCE_MATERIAL"}
    assert _codes(d, "MED-03") == {"ICS_FILING_DUE_SOON"}
    assert _codes(d, "MED-04") == {"ICS_FILING_DUE_SOON"}
    assert _codes(d, "MED-05") == set()
    for code in ("DCAA_TIMEKEEPING_FLOOR_CHECK_OVERDUE", "UNBILLED_RATE_VARIANCE_MATERIAL", "ICS_FILING_DUE_SOON"):
        assert _sev(d, code) == {"medium"}, code
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["total_findings"] == 4
    assert s["audit_readiness_score"] == 80
    assert s["total_unbilled_variance_usd"] == -246000.0


def test_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "ORG1-01")
        _pool(c, "ORG2-01", org_id=2, unallowable_segregation_ok=0, ics_submitted=0, ics_due_date=_ago(5))
        _pool(c, "ORG2-02", org_id=2, floor_check_current=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["pool_code"] for p in d1["pools"]] == ["ORG1-01"]
    assert d1["findings"] == [] and d1["summary"]["total_pools"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["pool_code"] for p in d2["pools"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["pools"])
    assert {f["pool_code"] for f in d2["findings"]} == {"ORG2-01", "ORG2-02"}
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["pools"] == [] and d3["summary"]["audit_readiness_score"] == 100


def test_demo_seed_idempotent_and_live_api(monkeypatch):
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_2230_govcon_dcaa_indirect_rate_pools_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_govcon_dcaa_indirect_rate_pools").fetchone()[0]
        mod.seed_2230_govcon_dcaa_indirect_rate_pools_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_govcon_dcaa_indirect_rate_pools ORDER BY pool_code").fetchall()]
        s.db.close()
    assert first == 6 and len(rows) == 6
    assert [r["pool_code"] for r in rows] == SEED_CODES
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_pools"] == 6
    assert _codes(d, "ICS-01") == set() and _codes(d, "ICS-02") == set()
    assert "ICS_FILING_OVERDUE" in _codes(d, "ICS-03")
    assert "CAS405_UNALLOWABLE_SEGREGATION_FAILURE" in _codes(d, "ICS-04")
    assert "WRAP_RATE_CEILING_BREACH" in _codes(d, "ICS-05")
    assert {"DCAA_TIMEKEEPING_FLOOR_CHECK_OVERDUE", "ICS_FILING_DUE_SOON"} <= _codes(d, "ICS-06")
    assert sm["compliant_pools"] == 2 and sm["noncompliant_pools"] == 4
    assert sm["critical_findings"] >= 3 and sm["high_findings"] >= 1 and sm["medium_findings"] >= 2
    assert sm["total_findings"] == len(d["findings"])
    keys = [(SEV_RANK[f["severity"]], f["pool_code"]) for f in d["findings"]]
    assert keys == sorted(keys)
    assert d["frameworks"] == FRAMEWORKS
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_2230_govcon_dcaa_indirect_rate_pools_demo(s, org, A)" in src
