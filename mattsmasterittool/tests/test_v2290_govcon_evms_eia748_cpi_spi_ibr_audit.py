"""Tests for v22.90 Enterprise GovCon Earned Value Management System (EVMS / EIA-748 / DFARS 252.234-7002), Integrated Baseline Review (IBR), CPI/SPI Variance & Over-Target Baseline (OTB) Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2290_evms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-evms-eia748-cpi-spi-ibr-audit"
TABLE = "k_govcon_evms_programs"
COLUMNS = (
    "id", "org_id", "program_code", "contract_number", "program_name", "agency_name", "bac_usd", "bcws_usd",
    "bcwp_usd", "acwp_usd", "eac_usd", "mgmt_reserve_usd", "dcma_evms_validated", "ibr_completed", "ibr_due_date",
    "ipmdar_current", "var_submitted", "otb_unapproved", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_programs", "healthy_programs", "at_risk_programs", "total_bac_usd", "total_eac_usd", "total_vac_usd",
    "unapproved_otb_programs", "unvalidated_50m_programs", "critical_cpi_programs", "overdue_ibr_programs",
    "avg_cpi", "avg_spi", "critical_findings", "high_findings", "medium_findings", "total_findings",
    "evms_health_score",
)
FRAMEWORKS = [
    "ANSI/EIA-748-D Earned Value Management System (32 Guidelines)",
    "DFARS 252.234-7002 Earned Value Management System",
    "DCMA EVMS Compliance & Integrated Baseline Review (IBR)",
    "DoD IPMDAR / IPMR Monthly Cost & Schedule Reporting",
]
SEED_CODES = ["EVM-01", "EVM-02", "EVM-03", "EVM-04", "EVM-05", "EVM-06"]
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
    kcontracts.ensure_govcon_evms_programs_table()
    c.execute("DELETE FROM k_govcon_evms_programs")


def _prog(c, code, **kw):
    row = dict(
        org_id=1, program_code=code, contract_number="DEMO-TEST-" + code, program_name="Generic EVMS Program " + code,
        agency_name="Generic Federal Agency", bac_usd=10000000.0, bcws_usd=5000000.0, bcwp_usd=5100000.0,
        acwp_usd=5000000.0, eac_usd=9900000.0, mgmt_reserve_usd=500000.0, dcma_evms_validated=1, ibr_completed=1,
        ibr_due_date=_ago(100), ipmdar_current=1, var_submitted=1, otb_unapproved=0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["programs"] if p["program_code"] == code)


def _codes(d, program_code=None):
    return {f["code"] for f in d["findings"] if program_code is None or f["program_code"] == program_code}


def _sev(d, code):
    return {f["severity"] for f in d["findings"] if f["code"] == code}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2290_evms", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_programs_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_govcon_evms_programs_table()
        c.execute("DROP TABLE IF EXISTS k_govcon_evms_programs")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["generated_at"] and d["org_id"] == 1
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_programs"] == 0 and s["healthy_programs"] == 0 and s["at_risk_programs"] == 0
    assert s["total_findings"] == 0 and s["total_bac_usd"] == 0
    assert s["evms_health_score"] == 100
    assert d["programs"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_evms_programs)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_govcon_evms_programs_table()" in mig
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_healthy_program_has_no_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "OK-01", bac_usd=60000000.0, bcws_usd=30000000.0, bcwp_usd=30600000.0, acwp_usd=30000000.0,
              eac_usd=59500000.0, mgmt_reserve_usd=2000000.0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_programs"] == 1 and s["healthy_programs"] == 1 and s["at_risk_programs"] == 0
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["evms_health_score"] == 100
    p = _one(d, "OK-01")
    assert p["status"] == "healthy" and p["finding_count"] == 0
    assert p["cpi"] == 1.02 and p["spi"] == 1.02
    assert p["vac_usd"] == 500000.0 and p["overrun_pct"] == 0.0
    assert s["total_bac_usd"] == 60000000.0 and s["total_eac_usd"] == 59500000.0 and s["total_vac_usd"] == 500000.0
    assert s["avg_cpi"] == 1.02 and s["avg_spi"] == 1.02


def test_unapproved_otb_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "OTB-01", otb_unapproved=1)
        _prog(c, "OTB-02")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "OTB-01") == {"EVMS_UNAPPROVED_OTB"}
    assert _codes(d, "OTB-02") == set()
    assert _sev(d, "EVMS_UNAPPROVED_OTB") == {"critical"}
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "program_code", "program_name", "message", "remediation"}
    assert f["program_name"] == "Generic EVMS Program OTB-01" and f["remediation"]
    s = d["summary"]
    assert s["unapproved_otb_programs"] == 1 and s["critical_findings"] == 1
    assert s["healthy_programs"] == 1 and s["at_risk_programs"] == 1
    assert s["evms_health_score"] == 82
    assert _one(d, "OTB-01")["status"] == "at_risk"


def test_missing_dcma_validation_on_50m_program_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "DCMA-01", bac_usd=50000000.0, eac_usd=50000000.0, dcma_evms_validated=0)
        _prog(c, "DCMA-02", bac_usd=49999999.0, eac_usd=49000000.0, dcma_evms_validated=0)
        _prog(c, "DCMA-03", bac_usd=90000000.0, eac_usd=90000000.0, dcma_evms_validated=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "DCMA-01") == {"DCMA_EVMS_VALIDATION_MISSING"}
    assert _codes(d, "DCMA-02") == set()
    assert _codes(d, "DCMA-03") == set()
    assert _sev(d, "DCMA_EVMS_VALIDATION_MISSING") == {"critical"}
    s = d["summary"]
    assert s["unvalidated_50m_programs"] == 1 and s["critical_findings"] == 1
    assert s["evms_health_score"] == 82


def test_critical_cpi_cost_overrun(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "CPI-01", bcwp_usd=4000000.0, acwp_usd=5000000.0)
        _prog(c, "CPI-02", bcwp_usd=0.0, acwp_usd=0.0, bcws_usd=0.0)
    d = _get(TestClient(fastapi_app))
    p = _one(d, "CPI-01")
    assert p["cpi"] == 0.8 and p["spi"] == 0.8
    assert "CPI_CRITICAL_COST_OVERRUN" in _codes(d, "CPI-01")
    assert _sev(d, "CPI_CRITICAL_COST_OVERRUN") == {"critical"}
    assert _codes(d, "CPI-02") == set()
    assert _one(d, "CPI-02")["cpi"] == 1.0 and _one(d, "CPI-02")["spi"] == 1.0
    s = d["summary"]
    assert s["critical_cpi_programs"] == 1 and s["critical_findings"] == 1


def test_high_findings_spi_ibr_eac_and_var(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "SPI-01", bcws_usd=5000000.0, bcwp_usd=4000000.0, acwp_usd=4000000.0)
        _prog(c, "IBR-01", ibr_completed=0, ibr_due_date=_ago(1))
        _prog(c, "IBR-02", ibr_completed=0, ibr_due_date=_ahead(10))
        _prog(c, "IBR-03", ibr_completed=0, ibr_due_date="12/01/2025")
        _prog(c, "IBR-04", ibr_completed=1, ibr_due_date=_ago(30))
        _prog(c, "EAC-01", bac_usd=10000000.0, eac_usd=11000000.0)
        _prog(c, "EAC-02", bac_usd=10000000.0, eac_usd=10900000.0)
        _prog(c, "VAR-01", bcwp_usd=4400000.0, acwp_usd=5000000.0, var_submitted=0)
        _prog(c, "VAR-02", bcwp_usd=4400000.0, acwp_usd=5000000.0, var_submitted=1)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "SPI-01")["spi"] == 0.8
    assert "SPI_SEVERE_SCHEDULE_SLIP" in _codes(d, "SPI-01")
    assert _codes(d, "IBR-01") == {"IBR_STATUTORY_DEADLINE_OVERDUE"}
    assert _codes(d, "IBR-02") == set() and _codes(d, "IBR-03") == set() and _codes(d, "IBR-04") == set()
    assert _codes(d, "EAC-01") == {"EAC_EXCEEDS_BAC_MATERIAL"}
    assert _one(d, "EAC-01")["overrun_pct"] == 10.0 and _one(d, "EAC-01")["vac_usd"] == -1000000.0
    assert _codes(d, "EAC-02") == set()
    assert _one(d, "VAR-01")["cpi"] == 0.88
    assert "VAR_REPORT_MISSING" in _codes(d, "VAR-01")
    assert "VAR_REPORT_MISSING" not in _codes(d, "VAR-02")
    for code in ("SPI_SEVERE_SCHEDULE_SLIP", "IBR_STATUTORY_DEADLINE_OVERDUE", "EAC_EXCEEDS_BAC_MATERIAL",
                 "VAR_REPORT_MISSING"):
        assert _sev(d, code) == {"high"}, code
    s = d["summary"]
    assert s["overdue_ibr_programs"] == 1
    assert s["high_findings"] >= 4 and s["critical_findings"] == 0


def test_medium_ipmdar_and_management_reserve(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "IPM-01", ipmdar_current=0)
        _prog(c, "MR-01", bac_usd=20000000.0, eac_usd=20000000.0, mgmt_reserve_usd=0.0)
        _prog(c, "MR-02", bac_usd=19999999.0, eac_usd=19000000.0, mgmt_reserve_usd=0.0)
        _prog(c, "MR-03", bac_usd=25000000.0, eac_usd=25000000.0, mgmt_reserve_usd=100.0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "IPM-01") == {"IPMDAR_SUBMISSION_DELINQUENT"}
    assert _codes(d, "MR-01") == {"MGMT_RESERVE_DEPLETED"}
    assert _codes(d, "MR-02") == set() and _codes(d, "MR-03") == set()
    assert _sev(d, "IPMDAR_SUBMISSION_DELINQUENT") == {"medium"}
    assert _sev(d, "MGMT_RESERVE_DEPLETED") == {"medium"}
    s = d["summary"]
    assert s["medium_findings"] == 2 and s["total_findings"] == 2
    assert s["evms_health_score"] == 90


def test_cpi_or_spi_watchlist_is_medium(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _prog(c, "WL-01", bcwp_usd=4400000.0, acwp_usd=5000000.0)
        _prog(c, "WL-02", bcws_usd=5000000.0, bcwp_usd=4550000.0, acwp_usd=4500000.0)
        _prog(c, "WL-03", bcwp_usd=4250000.0, acwp_usd=5000000.0)
        _prog(c, "WL-04", bcwp_usd=4600000.0, acwp_usd=5000000.0)
        _prog(c, "WL-05", bcwp_usd=4600000.0, acwp_usd=5000000.0)
    d = _get(TestClient(fastapi_app))
    assert _one(d, "WL-01")["cpi"] == 0.88
    assert _codes(d, "WL-01") == {"CPI_OR_SPI_WATCHLIST"}
    assert _one(d, "WL-02")["spi"] == 0.91
    assert _codes(d, "WL-02") == {"CPI_OR_SPI_WATCHLIST"}
    assert _one(d, "WL-03")["cpi"] == 0.85
    assert "CPI_OR_SPI_WATCHLIST" in _codes(d, "WL-03")
    assert _one(d, "WL-04")["cpi"] == 0.92
    assert _codes(d, "WL-04") == set()
    assert _sev(d, "CPI_OR_SPI_WATCHLIST") == {"medium"}


def test_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _prog(c, "ORG1-01")
        _prog(c, "ORG2-01", org_id=2, otb_unapproved=1)
        _prog(c, "ORG2-02", org_id=2, ipmdar_current=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["program_code"] for p in d1["programs"]] == ["ORG1-01"]
    assert d1["org_id"] == 1 and d1["findings"] == [] and d1["summary"]["total_programs"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["program_code"] for p in d2["programs"]) == ["ORG2-01", "ORG2-02"]
    assert d2["org_id"] == 2 and all(p["org_id"] == 2 for p in d2["programs"])
    assert {f["program_code"] for f in d2["findings"]} == {"ORG2-01", "ORG2-02"}
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["programs"] == [] and d3["summary"]["evms_health_score"] == 100


def test_demo_seed_idempotent_and_live_api(monkeypatch):
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_2290_govcon_evms_programs_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_govcon_evms_programs").fetchone()[0]
        mod.seed_2290_govcon_evms_programs_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_govcon_evms_programs ORDER BY program_code").fetchall()]
        s.db.close()
    assert first == 6 and len(rows) == 6
    assert [r["program_code"] for r in rows] == SEED_CODES
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_programs"] == 6
    assert _codes(d, "EVM-01") == set() and _codes(d, "EVM-02") == set()
    assert _codes(d, "EVM-03") == {"EVMS_UNAPPROVED_OTB"}
    assert _codes(d, "EVM-04") == {"CPI_CRITICAL_COST_OVERRUN", "DCMA_EVMS_VALIDATION_MISSING",
                                   "SPI_SEVERE_SCHEDULE_SLIP", "EAC_EXCEEDS_BAC_MATERIAL"}
    assert _codes(d, "EVM-05") == {"SPI_SEVERE_SCHEDULE_SLIP", "IBR_STATUTORY_DEADLINE_OVERDUE", "VAR_REPORT_MISSING"}
    assert _codes(d, "EVM-06") == {"IPMDAR_SUBMISSION_DELINQUENT", "MGMT_RESERVE_DEPLETED", "CPI_OR_SPI_WATCHLIST"}
    assert sm["healthy_programs"] == 2 and sm["at_risk_programs"] == 4
    assert sm["unapproved_otb_programs"] == 1 and sm["unvalidated_50m_programs"] == 1
    assert sm["critical_cpi_programs"] == 1 and sm["overdue_ibr_programs"] == 1
    assert sm["critical_findings"] == 3 and sm["high_findings"] == 5 and sm["medium_findings"] == 3
    assert sm["total_findings"] == len(d["findings"]) == 11
    assert sm["evms_health_score"] == max(0, 100 - 54 - 50 - 15)
    keys = [(SEV_RANK[f["severity"]], f["program_code"]) for f in d["findings"]]
    assert keys == sorted(keys)
    assert d["frameworks"] == FRAMEWORKS
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_2290_govcon_evms_programs_demo(s, org, A)" in src
