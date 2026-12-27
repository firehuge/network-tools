"""Tests for v26.50 Enterprise GovCon Service Contract Act (SCA / FAR 52.222-41 / 29 CFR Part 4) & Davis-Bacon Act (DBA / FAR 52.222-6) Wage Determination, Health & Welfare (H&W) Fringe Benefit, SF 1444 Conformance, WH-347 Certified Payroll & FAR 52.222-43 Price-Adjustment Compliance Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2650_sca_dba_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-sca-dba-wage-determination-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sca_dba_wage_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "wd_audit_ref", "program_name", "wage_regime", "wd_number",
    "labor_headcount", "annual_labor_value_usd", "base_rate_underpaid_count", "hw_fringe_required_usd",
    "hw_fringe_paid_usd", "unconformed_lcat_count", "wh347_overdue_weeks", "far52222_43_claim_due",
    "far52222_43_claim_submitted", "estimated_back_wage_liability_usd", "unclaimed_price_adj_usd", "notes",
    "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_sca_dba_wage_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_contracts", "compliant_count", "at_risk_count", "non_compliant_count", "total_labor_headcount",
    "base_rate_underpaid_total", "hw_shortfall_contracts", "unconformed_lcat_total", "wh347_overdue_weeks_total",
    "total_annual_labor_value_usd", "total_back_wage_liability_usd", "total_unclaimed_price_adj_usd",
    "sca_dba_readiness_pct",
)
CLAUSE_REFS = ["FAR 52.222-41", "FAR 52.222-43", "FAR 52.222-6", "29 CFR Part 4", "29 CFR Part 5"]
SEED_REFS = ["SCA-01", "SCA-02", "SCA-03", "SCA-04", "SCA-05", "SCA-06"]
SEVERITY_SORTED = ["SCA-04", "SCA-05", "SCA-06", "SCA-03", "SCA-01", "SCA-02"]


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
    kcontracts.ensure_govcon_sca_dba_wage_audits_table()
    c.execute("DELETE FROM k_govcon_sca_dba_wage_audits")


def _row(c, ref, **kw):
    # Default: SCA regime, H&W fringe paid in full, no underpaid employees, no unlisted labor categories,
    # no WH-347 weeks overdue and no pending FAR 52.222-43 price-adjustment claim.
    row = dict(
        org_id=1, contract_id=None, wd_audit_ref=ref, program_name="Test Wage Program", wage_regime="sca",
        wd_number="WD-2015-0001-Rev1", labor_headcount=10, annual_labor_value_usd=100000.0,
        base_rate_underpaid_count=0, hw_fringe_required_usd=5.36, hw_fringe_paid_usd=5.36,
        unconformed_lcat_count=0, wh347_overdue_weeks=0, far52222_43_claim_due=None,
        far52222_43_claim_submitted=1, estimated_back_wage_liability_usd=0.0, unclaimed_price_adj_usd=0.0,
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["audits"] if x["wd_audit_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["wd_audit_ref"] for x in d["audits"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2650_sca_dba", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_sca_dba_wage_audits(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_sca_dba_wage_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_sca_dba_wage_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_sca_dba_wage_audits_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "sca" in str(defaults["wage_regime"])
        assert str(defaults["hw_fringe_required_usd"]) == "5.36"
        assert str(defaults["hw_fringe_paid_usd"]) == "5.36"
        assert str(defaults["far52222_43_claim_submitted"]) == "1"
        assert str(defaults["base_rate_underpaid_count"]) == "0"
        assert str(defaults["wh347_overdue_weeks"]) == "0"
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["audits"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_contracts"] == 0 and sm["total_labor_headcount"] == 0
    assert sm["total_annual_labor_value_usd"] == 0.0
    assert sm["total_back_wage_liability_usd"] == 0.0 and sm["total_unclaimed_price_adj_usd"] == 0.0
    assert sm["sca_dba_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"wage_regime": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "audits", "findings", "clause_refs"):
        assert k in d, k


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_sca_dba_wage_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sca_dba_wage_audits")
    kcontracts.ensure_govcon_sca_dba_wage_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_unique_index_blocks_duplicate_ref_per_org():
    import sqlite3
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        try:
            _row(c, "DUP-01")
            raised = False
        except sqlite3.IntegrityError:
            raised = True
        assert raised


def test_seed_idempotent_six_contracts():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT wd_audit_ref, wage_regime, wd_number FROM "
                         "k_govcon_sca_dba_wage_audits WHERE org_id=1 ORDER BY wd_audit_ref").fetchall()
        total = c.execute("SELECT COUNT(*) FROM k_govcon_sca_dba_wage_audits").fetchone()[0]
    assert [r[0] for r in rows] == SEED_REFS
    assert total == 6
    assert [r[1] for r in rows] == ["sca", "dba", "sca", "sca", "sca", "dba"]
    assert rows[0][2] == "WD-2015-4281-Rev28" and rows[1][2] == "WD-TX20260114-Mod4"


def test_seeded_summary_rollup_headcount_and_value_math(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    sm = d["summary"]
    assert _refs(d) == SEVERITY_SORTED
    assert sm["total_contracts"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["non_compliant_count"] == 3
    assert sm["total_labor_headcount"] == 328
    assert sm["base_rate_underpaid_total"] == 8
    assert sm["hw_shortfall_contracts"] == 1
    assert sm["unconformed_lcat_total"] == 3
    assert sm["wh347_overdue_weeks_total"] == 3
    assert sm["total_annual_labor_value_usd"] == 40700000.0
    assert sm["total_back_wage_liability_usd"] == 480000.0
    assert sm["total_unclaimed_price_adj_usd"] == 295000.0
    assert sm["sca_dba_readiness_pct"] == 33.3
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["audits"])
    assert d["clause_refs"] == CLAUSE_REFS


def test_compliant_sca_and_dba_contracts_have_no_findings(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    a = _one(d, "SCA-01")
    b = _one(d, "SCA-02")
    for x in (a, b):
        assert x["status"] == "compliant" and x["findings"] == []
        assert x["hw_fringe_paid_usd"] == 5.36 and x["hw_fringe_required_usd"] == 5.36
        assert x["hw_fringe_shortfall_usd"] == 0.0
        assert x["base_rate_underpaid_count"] == 0
    assert a["wage_regime"] == "sca" and a["labor_headcount"] == 72 and a["annual_labor_value_usd"] == 8400000.0
    assert b["wage_regime"] == "dba" and b["labor_headcount"] == 38 and b["wh347_overdue_weeks"] == 0


def test_at_risk_far52222_43_claim_due_soon(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SCA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"far52222_43_claim_due_soon"}
    assert x["far52222_43_claim_submitted"] == 0
    assert x["far52222_43_claim_due"] == _ahead(10)
    assert x["days_to_far52222_43_claim_due"] == 10
    assert x["unclaimed_price_adj_usd"] == 185000.0
    assert x["findings"][0]["severity"] == "low"


def test_non_compliant_base_rate_underpayment_and_hw_shortfall(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SCA-04")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"wd_base_rate_underpayment", "hw_fringe_rate_shortfall"}
    assert x["base_rate_underpaid_count"] == 6
    assert x["hw_fringe_paid_usd"] == 4.93 and x["hw_fringe_required_usd"] == 5.36
    assert x["hw_fringe_shortfall_usd"] == 0.43
    assert x["estimated_back_wage_liability_usd"] == 240000.0


def test_non_compliant_missing_sf1444_and_missed_claim_window(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SCA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_sf1444_conformance", "far52222_43_claim_window_missed"}
    assert x["unconformed_lcat_count"] == 3
    assert x["far52222_43_claim_due"] == _ahead(-8)
    assert x["days_to_far52222_43_claim_due"] == -8
    assert x["estimated_back_wage_liability_usd"] == 95000.0
    assert x["unclaimed_price_adj_usd"] == 110000.0


def test_non_compliant_dba_wh347_overdue_and_underpayment(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "SCA-06")
    assert x["status"] == "non_compliant"
    assert x["wage_regime"] == "dba"
    assert _codes(x) == {"dba_wh347_payroll_overdue", "wd_base_rate_underpayment"}
    assert x["wh347_overdue_weeks"] == 3 and x["base_rate_underpaid_count"] == 2
    assert x["estimated_back_wage_liability_usd"] == 145000.0


def test_wh347_rule_only_fires_for_dba_regime(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "WH-SCA", wage_regime="sca", wh347_overdue_weeks=4)
        _row(c, "WH-DBA", wage_regime="DBA", wh347_overdue_weeks=4)
        _row(c, "WH-DBA0", wage_regime="dba", wh347_overdue_weeks=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sca = _one(d, "WH-SCA")
    assert sca["status"] == "compliant" and "dba_wh347_payroll_overdue" not in _codes(sca)
    dba = _one(d, "WH-DBA")
    assert dba["wage_regime"] == "dba"
    assert dba["status"] == "non_compliant" and _codes(dba) == {"dba_wh347_payroll_overdue"}
    assert _one(d, "WH-DBA0")["status"] == "compliant"
    assert d["summary"]["wh347_overdue_weeks_total"] == 4


def test_claim_window_boundaries_and_submitted_claims(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "CLM-01", far52222_43_claim_submitted=0, far52222_43_claim_due=_ahead(0))
        _row(c, "CLM-02", far52222_43_claim_submitted=0, far52222_43_claim_due=_ahead(15))
        _row(c, "CLM-03", far52222_43_claim_submitted=0, far52222_43_claim_due=_ahead(16))
        _row(c, "CLM-04", far52222_43_claim_submitted=0, far52222_43_claim_due=_ahead(-1))
        _row(c, "CLM-05", far52222_43_claim_submitted=1, far52222_43_claim_due=_ahead(-30))
        _row(c, "CLM-06", far52222_43_claim_submitted=0, far52222_43_claim_due=None)
        _row(c, "CLM-07", far52222_43_claim_submitted=0, far52222_43_claim_due="not-a-date")
        _row(c, "CLM-08", hw_fringe_paid_usd=5.37)
        _row(c, "CLM-09", hw_fringe_paid_usd=5.35)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for ref in ("CLM-01", "CLM-02"):
        x = _one(d, ref)
        assert x["status"] == "at_risk" and _codes(x) == {"far52222_43_claim_due_soon"}, ref
    for ref in ("CLM-03", "CLM-05", "CLM-06", "CLM-07", "CLM-08"):
        x = _one(d, ref)
        assert x["status"] == "compliant" and x["findings"] == [], ref
    x = _one(d, "CLM-04")
    assert x["status"] == "at_risk" and _codes(x) == {"far52222_43_claim_window_missed"}
    x = _one(d, "CLM-09")
    assert x["status"] == "non_compliant" and _codes(x) == {"hw_fringe_rate_shortfall"}


def test_filter_wage_regime(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, wage_regime="dba")
    assert _refs(d) == ["SCA-06", "SCA-02"] and d["filters"]["wage_regime"] == "dba"
    assert d["summary"]["total_contracts"] == 2 and d["summary"]["total_labor_headcount"] == 83
    assert _refs(_get(client, wage_regime="SCA")) == ["SCA-04", "SCA-05", "SCA-03", "SCA-01"]
    assert _get(client, wage_regime="bogus")["filters"]["wage_regime"] is None
    assert _get(client, wage_regime="bogus")["summary"]["total_contracts"] == 6


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, status="compliant")) == ["SCA-01", "SCA-02"]
    assert _refs(_get(client, status="at_risk")) == ["SCA-03"]
    d = _get(client, status="non-compliant")
    assert _refs(d) == ["SCA-04", "SCA-05", "SCA-06"] and d["filters"]["status"] == "non_compliant"
    assert d["summary"]["total_back_wage_liability_usd"] == 480000.0
    assert d["summary"]["sca_dba_readiness_pct"] == 0.0
    d = _get(client, wage_regime="sca", status="non_compliant")
    assert _refs(d) == ["SCA-04", "SCA-05"]
    assert _get(client, status="bogus")["filters"]["status"] is None


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, annual_labor_value_usd=500000.0, labor_headcount=5,
             base_rate_underpaid_count=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_annual_labor_value_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["audits"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["audits"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import time

    client = TestClient(fastapi_app)
    r = client.get(URL)
    assert r.status_code == 401, r.text
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(b"v2650-sca-wrong-scope").hexdigest(), "v2650-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2650-sca-wrong-scope"})
    assert r.status_code == 403, r.text


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    assert len(d["findings"]) == 7
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "wd_audit_ref", "program_name", "message", "clause_ref"}
        assert f["wd_audit_ref"] in SEED_REFS
    assert [f["wd_audit_ref"] for f in d["findings"]][:2] == ["SCA-04", "SCA-04"]
