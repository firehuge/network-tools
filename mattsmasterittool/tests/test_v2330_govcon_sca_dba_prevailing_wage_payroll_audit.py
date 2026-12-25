"""Tests for v23.30 Enterprise GovCon Service Contract Act (SCA / FAR 52.222-41) & Davis-Bacon Act (DBA / FAR 52.222-6) Prevailing-Wage, Fringe-Benefit & Certified-Payroll Compliance Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2330_wage_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-sca-dba-prevailing-wage-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_prevailing_wage_contracts"
COLUMNS = (
    "id", "org_id", "contract_code", "contract_title", "statute", "wage_determination_no", "wd_effective_date",
    "wd_revision_current", "labor_category", "wd_min_base_rate_usd", "actual_base_rate_usd", "wd_min_fringe_rate_usd",
    "actual_fringe_rate_usd", "certified_payroll_current", "last_payroll_filing_date", "dol_poster_verified",
    "subcontractor_flowdown_verified", "open_whd_findings", "estimated_back_wage_usd", "compliance_owner", "notes",
    "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_contracts", "compliant_count", "at_risk_count", "non_compliant_count", "sca_count", "dba_count",
    "dual_count", "wage_underpayment_count", "fringe_shortfall_count", "wd_outdated_count", "payroll_overdue_count",
    "flowdown_gap_count", "open_whd_findings_total", "total_estimated_back_wage_usd", "overall_readiness_pct",
    "overall_status", "far_clauses",
)
SEED_CODES = ["WAG-01", "WAG-02", "WAG-03", "WAG-04", "WAG-05", "WAG-06"]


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
    kcontracts.ensure_govcon_prevailing_wage_contracts_table()
    c.execute("DELETE FROM k_govcon_prevailing_wage_contracts")


def _con(c, code, **kw):
    row = dict(
        org_id=1, contract_code=code, contract_title="Generic Contract " + code, statute="SCA",
        wage_determination_no="WD-2015-4281-Rev28", wd_effective_date=_ago(100), wd_revision_current=1,
        labor_category="Janitor", wd_min_base_rate_usd=17.42, actual_base_rate_usd=18.00,
        wd_min_fringe_rate_usd=4.98, actual_fringe_rate_usd=5.10, certified_payroll_current=1,
        last_payroll_filing_date=_ago(7), dol_poster_verified=1, subcontractor_flowdown_verified=1,
        open_whd_findings=0, estimated_back_wage_usd=0.0, compliance_owner="Generic Labor Compliance Officer",
        notes="", updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["contracts"] if p["contract_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2330_wage", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_prevailing_wage_contracts(s, 1, {})


def test_table_schema_and_unique_index():
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_prevailing_wage_contracts)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_prevailing_wage_contracts)").fetchall()]
        assert "ux_k_govcon_prevailing_wage_contracts_org_code" in idx
        _con(c, "UNIQ-01")
        try:
            _con(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _con(c, "UNIQ-01", org_id=2)


def test_empty_org_returns_zero_contracts(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["contracts"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_contracts"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant" and sm["total_estimated_back_wage_usd"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 52.222-41 (SCA)" in refs and "FAR 52.222-6 (DBA)" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["contract_code"] for p in d["contracts"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_contracts"] == 6
    assert _codes(_one(d, "WAG-01")) == set() and _codes(_one(d, "WAG-02")) == set()
    assert _codes(_one(d, "WAG-03")) == {"base_wage_underpayment", "open_whd_inquiry"}
    assert _codes(_one(d, "WAG-04")) == {"fringe_shortfall", "wd_revision_outdated"}
    assert _codes(_one(d, "WAG-05")) == {"certified_payroll_overdue"}
    assert _codes(_one(d, "WAG-06")) == {"subcontractor_flowdown_missing", "dol_poster_missing"}
    assert _one(d, "WAG-01")["compliance_status"] == "compliant"
    assert _one(d, "WAG-02")["compliance_status"] == "compliant"
    assert _one(d, "WAG-03")["compliance_status"] == "non_compliant"
    assert _one(d, "WAG-04")["compliance_status"] == "non_compliant"
    assert _one(d, "WAG-05")["compliance_status"] == "at_risk"
    assert _one(d, "WAG-06")["compliance_status"] == "at_risk"
    assert _one(d, "WAG-03")["risk_score"] == 50
    assert _one(d, "WAG-04")["risk_score"] == 40
    assert _one(d, "WAG-05")["risk_score"] == 20
    assert _one(d, "WAG-06")["risk_score"] == 25
    assert _one(d, "WAG-03")["base_rate_delta_usd"] == -1.55
    assert _one(d, "WAG-04")["fringe_rate_delta_usd"] == -1.23
    assert _one(d, "WAG-01")["base_rate_delta_usd"] == 0.68
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 2 and sm["non_compliant_count"] == 2
    assert sm["sca_count"] == 3 and sm["dba_count"] == 2 and sm["dual_count"] == 1
    assert sm["wage_underpayment_count"] == 1 and sm["fringe_shortfall_count"] == 1
    assert sm["wd_outdated_count"] == 1 and sm["payroll_overdue_count"] == 1 and sm["flowdown_gap_count"] == 1
    assert sm["open_whd_findings_total"] == 2
    assert sm["total_estimated_back_wage_usd"] == 18450.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 50 + 60 + 80 + 75) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 7
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_prevailing_wage_contracts(s, org, A)" in src


def test_statute_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, statute="dba")
    assert [p["contract_code"] for p in d["contracts"]] == ["WAG-02", "WAG-05"]
    assert d["filters"]["statute"] == "DBA" and d["summary"]["dba_count"] == 2
    d = _get(client, statute="DUAL")
    assert [p["contract_code"] for p in d["contracts"]] == ["WAG-06"]
    d = _get(client, status="non_compliant")
    assert [p["contract_code"] for p in d["contracts"]] == ["WAG-03", "WAG-04"]
    assert d["summary"]["total_contracts"] == 2 and d["summary"]["non_compliant_count"] == 2
    d = _get(client, statute="SCA", status="compliant")
    assert [p["contract_code"] for p in d["contracts"]] == ["WAG-01"]
    d = _get(client, statute="bogus", status="bogus")
    assert d["summary"]["total_contracts"] == 6 and d["filters"] == {"statute": None, "status": None}


def test_base_wage_underpayment_and_fringe_shortfall(monkeypatch):
    with conn() as c:
        _reset(c)
        _con(c, "BASE-LOW", actual_base_rate_usd=16.00)
        _con(c, "BASE-EQ", actual_base_rate_usd=17.42)
        _con(c, "FRINGE-LOW", actual_fringe_rate_usd=4.00)
        _con(c, "FRINGE-EQ", actual_fringe_rate_usd=4.98)
        _con(c, "BOTH-LOW", actual_base_rate_usd=10.00, actual_fringe_rate_usd=0.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    low = _one(d, "BASE-LOW")
    assert _codes(low) == {"base_wage_underpayment"} and low["base_rate_delta_usd"] == -1.42
    assert low["compliance_status"] == "non_compliant" and low["risk_score"] == 30
    assert _codes(_one(d, "BASE-EQ")) == set()
    fr = _one(d, "FRINGE-LOW")
    assert _codes(fr) == {"fringe_shortfall"} and fr["fringe_rate_delta_usd"] == -0.98
    assert fr["compliance_status"] == "non_compliant" and fr["risk_score"] == 25
    assert _codes(_one(d, "FRINGE-EQ")) == set()
    both = _one(d, "BOTH-LOW")
    assert _codes(both) == {"base_wage_underpayment", "fringe_shortfall"} and both["risk_score"] == 55
    sm = d["summary"]
    assert sm["wage_underpayment_count"] == 2 and sm["fringe_shortfall_count"] == 2


def test_outdated_wd_revision(monkeypatch):
    with conn() as c:
        _reset(c)
        _con(c, "WD-OLD", wd_revision_current=0)
        _con(c, "WD-CUR", wd_revision_current=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    old = _one(d, "WD-OLD")
    assert _codes(old) == {"wd_revision_outdated"}
    assert old["compliance_status"] == "at_risk" and old["risk_score"] == 15
    assert _codes(_one(d, "WD-CUR")) == set()
    assert d["summary"]["wd_outdated_count"] == 1


def test_overdue_certified_payroll_dba_vs_sca(monkeypatch):
    with conn() as c:
        _reset(c)
        _con(c, "PAY-DBA-15", statute="DBA", last_payroll_filing_date=_ago(15))
        _con(c, "PAY-DBA-14", statute="DBA", last_payroll_filing_date=_ago(14))
        _con(c, "PAY-SCA-15", statute="SCA", last_payroll_filing_date=_ago(15))
        _con(c, "PAY-SCA-31", statute="SCA", last_payroll_filing_date=_ago(31))
        _con(c, "PAY-SCA-30", statute="SCA", last_payroll_filing_date=_ago(30))
        _con(c, "PAY-DUAL-20", statute="DUAL", last_payroll_filing_date=_ago(20))
        _con(c, "PAY-DUAL-31", statute="DUAL", last_payroll_filing_date=_ago(31))
        _con(c, "PAY-FLAG", statute="DBA", certified_payroll_current=0, last_payroll_filing_date=_ago(2))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("PAY-DBA-15", "PAY-SCA-31", "PAY-DUAL-31", "PAY-FLAG"):
        assert _codes(_one(d, code)) == {"certified_payroll_overdue"}, code
        assert _one(d, code)["compliance_status"] == "at_risk" and _one(d, code)["risk_score"] == 20
    for code in ("PAY-DBA-14", "PAY-SCA-15", "PAY-SCA-30", "PAY-DUAL-20"):
        assert _codes(_one(d, code)) == set(), code
    assert _one(d, "PAY-DBA-15")["payroll_overdue_after_days"] == 14
    assert _one(d, "PAY-SCA-31")["payroll_overdue_after_days"] == 30
    assert _one(d, "PAY-DBA-15")["days_since_payroll_filing"] == 15
    assert d["summary"]["payroll_overdue_count"] == 4


def test_flowdown_poster_gaps_and_open_whd(monkeypatch):
    with conn() as c:
        _reset(c)
        _con(c, "FLOW-MISS", subcontractor_flowdown_verified=0)
        _con(c, "POSTER-MISS", dol_poster_verified=0)
        _con(c, "WHD-OPEN", open_whd_findings=3, estimated_back_wage_usd=7250.50)
        _con(c, "WHD-BACK", estimated_back_wage_usd=1000.25)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(_one(d, "FLOW-MISS")) == {"subcontractor_flowdown_missing"}
    assert _one(d, "FLOW-MISS")["compliance_status"] == "at_risk"
    assert _codes(_one(d, "POSTER-MISS")) == {"dol_poster_missing"}
    assert _one(d, "POSTER-MISS")["compliance_status"] == "at_risk" and _one(d, "POSTER-MISS")["risk_score"] == 10
    whd = _one(d, "WHD-OPEN")
    assert _codes(whd) == {"open_whd_inquiry"} and whd["compliance_status"] == "non_compliant"
    assert whd["risk_score"] == 20
    sm = d["summary"]
    assert sm["flowdown_gap_count"] == 1 and sm["open_whd_findings_total"] == 3
    assert sm["total_estimated_back_wage_usd"] == 8250.75


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _con(c, "ORG1-01")
        _con(c, "ORG2-01", org_id=2, actual_base_rate_usd=1.0)
        _con(c, "ORG2-02", org_id=2, open_whd_findings=4, estimated_back_wage_usd=500.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["contract_code"] for p in d1["contracts"]] == ["ORG1-01"] and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["contract_code"] for p in d2["contracts"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["contracts"])
    assert d2["summary"]["non_compliant_count"] == 2 and d2["summary"]["open_whd_findings_total"] == 4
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
    assert "/api/v1/contracts/govcon-sca-dba-prevailing-wage-audit" in spec
