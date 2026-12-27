"""Tests for v25.50 Enterprise GovCon GSA MAS / Schedules Price Reductions Clause (GSAR 552.238-81), Industrial Funding Fee (IFF 0.75%) & Transactional Data Reporting (TDR / GSAR 552.238-80) Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2550_gsa_mas_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-gsa-mas-prc-iff-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_gsa_mas_prc_iff_records"
COLUMNS = (
    "id", "org_id", "contract_id", "mas_ref", "schedule_contract_no", "sin_code", "reporting_regime",
    "boa_customer_group", "agreed_discount_ratio", "actual_discount_ratio", "prc_notice_sent_within_15d",
    "quarterly_mas_sales_usd", "iff_rate_pct", "iff_remitted_usd", "iff_due_date", "sales_report_filed",
    "gsa_advantage_catalog_current", "min_sales_threshold_met", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_schedules", "compliant_count", "at_risk_count", "non_compliant_count", "prc_breach_count",
    "unfiled_reports_count", "stale_catalog_count", "min_sales_risk_count", "total_quarterly_mas_sales_usd",
    "at_risk_mas_sales_usd", "total_expected_iff_usd", "total_iff_remitted_usd", "total_iff_shortfall_usd",
    "mas_compliance_readiness_pct",
)
CLAUSE_REFS = ["GSAR 552.238-81", "GSAR 552.238-80", "GSAR 552.238-74", "GSAR I-FSS-639"]
SEED_REFS = ["GSA-01", "GSA-02", "GSA-03", "GSA-04", "GSA-05", "GSA-06"]
SEVERITY_SORTED = ["GSA-04", "GSA-05", "GSA-06", "GSA-03", "GSA-01", "GSA-02"]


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
    kcontracts.ensure_govcon_gsa_mas_prc_iff_records_table()
    c.execute("DELETE FROM k_govcon_gsa_mas_prc_iff_records")


def _row(c, ref, **kw):
    # Default: price reductions clause regime, ratios intact, notice sent, fee fully remitted on 100,000 sales,
    # report filed, catalog current, minimum sales met, fee due far ahead.
    row = dict(
        org_id=1, contract_id=None, mas_ref=ref, schedule_contract_no="DEMO-MAS-TEST", sin_code="54151S",
        reporting_regime="prc", boa_customer_group="Commercial Test Buyers", agreed_discount_ratio=0.95,
        actual_discount_ratio=0.93, prc_notice_sent_within_15d=1, quarterly_mas_sales_usd=100000.0,
        iff_rate_pct=0.75, iff_remitted_usd=750.0, iff_due_date=_ahead(60), sales_report_filed=1,
        gsa_advantage_catalog_current=1, min_sales_threshold_met=1, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["schedules"] if x["mas_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["mas_ref"] for x in d["schedules"]]


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2550_gsa_mas", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_gsa_mas_prc_iff_records(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_gsa_mas_prc_iff_records)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_gsa_mas_prc_iff_records)").fetchall() if r[2]]
        assert "ux_k_govcon_gsa_mas_prc_iff_records_org_mas" in idx
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["schedules"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_schedules"] == 0 and sm["total_expected_iff_usd"] == 0.0
    assert sm["mas_compliance_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seed_idempotent_six_schedules(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(_refs(d)) == SEED_REFS
    assert d["summary"]["total_schedules"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_gsa_mas_prc_iff_records WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "def seed_govcon_gsa_mas_prc_iff_records(s, org, A):" in src
    assert "        seed_govcon_gsa_mas_prc_iff_records(s, org, A)" in src


def test_seeded_summary_rollup_and_iff_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_schedules"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["prc_breach_count"] == 1
    assert sm["unfiled_reports_count"] == 1
    assert sm["stale_catalog_count"] == 1
    assert sm["min_sales_risk_count"] == 1
    assert sm["total_quarterly_mas_sales_usd"] == 9520000.0
    assert sm["at_risk_mas_sales_usd"] == 5520000.0
    assert sm["total_expected_iff_usd"] == 71400.0
    assert sm["total_iff_remitted_usd"] == 66900.0
    assert sm["total_iff_shortfall_usd"] == 4500.0
    assert sm["mas_compliance_readiness_pct"] == 33.3
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["schedules"])
    assert {f["code"] for f in d["findings"]} == {
        "gsa_catalog_stale", "iff_payment_due_soon", "prc_boa_ratio_breach", "prc_15day_notice_missed",
        "iff_remittance_shortfall", "iff_payment_overdue", "sales_report_unfiled", "min_sales_threshold_unmet",
    }
    for x in d["schedules"]:
        assert x["expected_iff_usd"] == round(x["quarterly_mas_sales_usd"] * x["iff_rate_pct"] / 100.0, 2)


def test_compliant_schedules_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "GSA-01"), _one(d, "GSA-02")
    assert _codes(x1) == set() and x1["status"] == "compliant"
    assert x1["reporting_regime"] == "prc" and x1["sin_code"] == "54151S"
    assert x1["quarterly_mas_sales_usd"] == 2400000.0
    assert x1["agreed_discount_ratio"] == 0.94 and x1["actual_discount_ratio"] == 0.92
    assert x1["expected_iff_usd"] == 18000.0 and x1["iff_shortfall_usd"] == 0.0
    assert x1["days_until_iff_due"] == 45
    assert _codes(x2) == set() and x2["status"] == "compliant"
    assert x2["reporting_regime"] == "tdr" and x2["sin_code"] == "518210C"
    assert x2["boa_customer_group"] == "N/A (TDR)"
    assert x2["expected_iff_usd"] == 12000.0 and x2["iff_remitted_usd"] == 12000.0


def test_at_risk_stale_catalog_and_due_soon(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "GSA-03")
    assert _codes(x) == {"gsa_catalog_stale", "iff_payment_due_soon"}
    assert x["status"] == "at_risk"
    assert x["reporting_regime"] == "tdr" and x["sin_code"] == "541611"
    assert x["gsa_advantage_catalog_current"] == 0
    assert x["days_until_iff_due"] == 10
    assert x["expected_iff_usd"] == 3000.0 and x["iff_shortfall_usd"] == 0.0


def test_non_compliant_prc_breach_and_missed_notice(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "GSA-04")
    assert _codes(x) == {"prc_boa_ratio_breach", "prc_15day_notice_missed"}
    assert x["status"] == "non_compliant"
    assert x["reporting_regime"] == "prc" and x["sin_code"] == "54151HACS"
    assert x["agreed_discount_ratio"] == 0.92 and x["actual_discount_ratio"] == 0.97
    assert x["prc_notice_sent_within_15d"] == 0
    assert x["iff_shortfall_usd"] == 0.0


def test_non_compliant_iff_shortfall_and_overdue(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "GSA-05")
    assert _codes(x) == {"iff_remittance_shortfall", "iff_payment_overdue"}
    assert x["status"] == "non_compliant"
    assert x["quarterly_mas_sales_usd"] == 1800000.0
    assert x["expected_iff_usd"] == 13500.0 and x["iff_remitted_usd"] == 9000.0
    assert x["iff_shortfall_usd"] == 4500.0
    assert x["days_until_iff_due"] == -12


def test_non_compliant_unfiled_report_overdue_and_min_sales(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "GSA-06")
    assert _codes(x) == {"sales_report_unfiled", "iff_payment_overdue", "min_sales_threshold_unmet"}
    assert x["status"] == "non_compliant"
    assert x["reporting_regime"] == "tdr"
    assert x["sales_report_filed"] == 0 and x["min_sales_threshold_met"] == 0
    assert x["expected_iff_usd"] == 900.0 and x["iff_shortfall_usd"] == 0.0
    assert x["days_until_iff_due"] == -5


def test_finding_rules_and_due_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "T-TDR-RATIO", reporting_regime="tdr", agreed_discount_ratio=0.90, actual_discount_ratio=0.99,
             prc_notice_sent_within_15d=0)
        _row(c, "T-PRC-BREACH-NOTICED", agreed_discount_ratio=0.90, actual_discount_ratio=0.95)
        _row(c, "T-PRC-EQUAL", agreed_discount_ratio=0.95, actual_discount_ratio=0.95)
        _row(c, "T-DUE-TODAY", iff_due_date=_ahead(0))
        _row(c, "T-DUE-15", iff_due_date=_ahead(15))
        _row(c, "T-DUE-16", iff_due_date=_ahead(16))
        _row(c, "T-DUE-NONE", iff_due_date=None)
        _row(c, "T-PAST-SETTLED", iff_due_date=_ahead(-3))
        _row(c, "T-PAST-SHORT", iff_due_date=_ahead(-3), iff_remitted_usd=700.0)
        _row(c, "T-TOLERANCE", iff_remitted_usd=749.995)
        _row(c, "T-MIN-SALES", min_sales_threshold_met=0)
        _row(c, "T-OVERPAID", iff_remitted_usd=900.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "T-TDR-RATIO")
    assert _codes(x) == set() and x["status"] == "compliant"
    x = _one(d, "T-PRC-BREACH-NOTICED")
    assert _codes(x) == {"prc_boa_ratio_breach"} and x["status"] == "non_compliant"
    assert _codes(_one(d, "T-PRC-EQUAL")) == set()
    for ref in ("T-DUE-TODAY", "T-DUE-15"):
        assert _codes(_one(d, ref)) == {"iff_payment_due_soon"} and _one(d, ref)["status"] == "at_risk", ref
    for ref in ("T-DUE-16", "T-DUE-NONE", "T-PAST-SETTLED", "T-TOLERANCE", "T-OVERPAID"):
        assert _codes(_one(d, ref)) == set() and _one(d, ref)["status"] == "compliant", ref
    assert _one(d, "T-DUE-NONE")["days_until_iff_due"] is None
    assert _one(d, "T-OVERPAID")["iff_shortfall_usd"] == 0.0
    x = _one(d, "T-PAST-SHORT")
    assert _codes(x) == {"iff_remittance_shortfall", "iff_payment_overdue"} and x["status"] == "non_compliant"
    assert x["iff_shortfall_usd"] == 50.0
    x = _one(d, "T-MIN-SALES")
    assert _codes(x) == {"min_sales_threshold_unmet"} and x["status"] == "at_risk"


def test_query_filters(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, reporting_regime="prc")) == ["GSA-04", "GSA-05", "GSA-01"]
    assert _refs(_get(client, reporting_regime="TDR")) == ["GSA-06", "GSA-03", "GSA-02"]
    assert _refs(_get(client, sin_code="54151S")) == ["GSA-05", "GSA-01"]
    assert _refs(_get(client, sin_code="518210c")) == ["GSA-06", "GSA-02"]
    assert _refs(_get(client, sin_code="54151HACS")) == ["GSA-04"]
    assert _refs(_get(client, status="compliant")) == ["GSA-01", "GSA-02"]
    assert _refs(_get(client, status="at_risk")) == ["GSA-03"]
    assert _refs(_get(client, status="non-compliant")) == ["GSA-04", "GSA-05", "GSA-06"]
    d = _get(client, reporting_regime="tdr", status="non_compliant")
    assert _refs(d) == ["GSA-06"] and d["summary"]["total_schedules"] == 1
    assert d["filters"] == {"reporting_regime": "tdr", "sin_code": None, "status": "non_compliant"}
    d = _get(client, sin_code="518210C", reporting_regime="prc")
    assert d["schedules"] == [] and d["summary"]["mas_compliance_readiness_pct"] == 100.0
    # unknown filter values are ignored
    assert _get(client, status="bogus", reporting_regime="nope")["summary"]["total_schedules"] == 6


def test_org_isolation_and_empty_org_readiness(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", quarterly_mas_sales_usd=1000.0, iff_remitted_usd=7.5)
        _row(c, "ORGB-01", org_id=2, quarterly_mas_sales_usd=2000.0, iff_remitted_usd=5.0)
        _row(c, "ORGB-02", org_id=2, quarterly_mas_sales_usd=4000.0, iff_remitted_usd=30.0)
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(_refs(d2)) == ["ORGB-01", "ORGB-02"]
    assert all(x["org_id"] == 2 for x in d2["schedules"]) and d2["org_id"] == 2
    assert d2["summary"]["total_quarterly_mas_sales_usd"] == 6000.0
    assert d2["summary"]["total_expected_iff_usd"] == 45.0
    assert d2["summary"]["total_iff_shortfall_usd"] == 10.0
    assert d2["summary"]["mas_compliance_readiness_pct"] == 50.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _refs(d1) == ["ORGA-01"]
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["schedules"] == [] and d3["summary"]["total_schedules"] == 0
    assert d3["summary"]["mas_compliance_readiness_pct"] == 100.0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["schedules"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import hashlib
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
        for raw, scopes in (("v2550-gsa-mas-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2550-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2550-gsa-mas-wrong-scope"})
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
