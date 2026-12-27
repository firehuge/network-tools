"""Tests for v25.40 Enterprise GovCon Cost Estimating System (DFARS 252.215-7002 / FAR 15.407-5 / DFARS 252.242-7005) & Proposal Basis-of-Estimate (BOE) Readiness Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2540_estimating_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-dfars215-estimating-system-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_dfars215_estimating_boes"
COLUMNS = (
    "id", "org_id", "contract_id", "boe_ref", "proposal_name", "wbs_element", "estimating_method",
    "proposed_value_usd", "dfars_criteria_checklist_complete", "historical_cost_data_traced",
    "fpra_fprp_rates_current", "subcontractor_cost_analysis_done", "management_review_signed",
    "tina_threshold_triggered", "cost_pricing_data_current", "open_dcaa_deficiency_count", "withhold_risk_pct",
    "last_estimating_audit_date", "next_system_review_due", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_boes", "compliant_count", "at_risk_count", "non_compliant_count", "stale_rates_count",
    "missing_traceability_count", "stale_tina_data_count", "open_deficiency_total",
    "total_proposed_value_usd", "at_risk_proposed_value_usd", "dfars242_withhold_exposure_usd",
    "estimating_system_readiness_pct",
)
CLAUSE_REFS = ["DFARS 252.215-7002", "FAR 15.407-5", "FAR 15.404-3", "DFARS 252.242-7005"]
SEED_REFS = ["EST-01", "EST-02", "EST-03", "EST-04", "EST-05", "EST-06"]
SEVERITY_SORTED = ["EST-04", "EST-05", "EST-06", "EST-03", "EST-01", "EST-02"]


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
    kcontracts.ensure_govcon_dfars215_estimating_boes_table()
    c.execute("DELETE FROM k_govcon_dfars215_estimating_boes")


def _row(c, boe, **kw):
    # Default: parametric, every check passing, threshold not triggered, no open deficiencies, review far ahead.
    row = dict(
        org_id=1, contract_id=None, boe_ref=boe, proposal_name="Generic Test Proposal",
        wbs_element="WBS 1.0", estimating_method="parametric", proposed_value_usd=100000.0,
        dfars_criteria_checklist_complete=1, historical_cost_data_traced=1, fpra_fprp_rates_current=1,
        subcontractor_cost_analysis_done=1, management_review_signed=1, tina_threshold_triggered=0,
        cost_pricing_data_current=1, open_dcaa_deficiency_count=0, withhold_risk_pct=0.0,
        last_estimating_audit_date=_ahead(-10), next_system_review_due=_ahead(180), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, boe):
    return next(x for x in d["boes"] if x["boe_ref"] == boe)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2540_estimating", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_dfars215_estimating_boes(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_dfars215_estimating_boes)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_dfars215_estimating_boes)").fetchall() if r[2]]
        assert "ux_k_govcon_dfars215_estimating_boes_org_boe" in idx
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["boes"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_boes"] == 0 and sm["dfars242_withhold_exposure_usd"] == 0.0
    assert sm["estimating_system_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seed_idempotent_six_boes(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(x["boe_ref"] for x in d["boes"]) == SEED_REFS
    assert d["summary"]["total_boes"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_dfars215_estimating_boes WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "def seed_govcon_dfars215_estimating_boes(s, org, A):" in src
    assert "        seed_govcon_dfars215_estimating_boes(s, org, A)" in src


def test_seeded_summary_rollup_and_withhold_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert [x["boe_ref"] for x in d["boes"]] == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_boes"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["stale_rates_count"] == 1
    assert sm["missing_traceability_count"] == 1
    assert sm["stale_tina_data_count"] == 1
    assert sm["open_deficiency_total"] == 3
    assert sm["total_proposed_value_usd"] == 19700000.0
    assert sm["at_risk_proposed_value_usd"] == 13850000.0
    # 6,400,000 * 5% + 3,100,000 * 5% + 2,500,000 * 5%
    assert sm["dfars242_withhold_exposure_usd"] == 600000.0
    assert sm["estimating_system_readiness_pct"] == 33.3
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["boes"])
    assert {f["code"] for f in d["findings"]} == {
        "missing_historical_traceability", "missing_management_review", "estimating_review_due_soon",
        "stale_fpra_fprp_rates", "stale_certified_cost_pricing_data", "open_dcaa_deficiency",
        "incomplete_dfars_criteria", "missing_subcontractor_cost_analysis", "estimating_review_overdue",
    }


def test_compliant_boes_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "EST-01"), _one(d, "EST-02")
    assert _codes(x1) == set() and x1["compliance_status"] == "compliant"
    assert x1["estimating_method"] == "engineering_buildup"
    assert x1["proposed_value_usd"] == 4200000.0
    assert x1["tina_threshold_triggered"] == 1 and x1["cost_pricing_data_current"] == 1
    assert x1["days_until_review_due"] == 160 and x1["withhold_exposure_usd"] == 0.0
    assert _codes(x2) == set() and x2["compliance_status"] == "compliant"
    assert x2["estimating_method"] == "parametric" and x2["tina_threshold_triggered"] == 0
    assert x2["proposed_value_usd"] == 1650000.0


def test_at_risk_traceability_management_review_and_due_soon(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EST-03")
    assert _codes(x) == {"missing_historical_traceability", "missing_management_review", "estimating_review_due_soon"}
    assert x["compliance_status"] == "at_risk"
    assert x["estimating_method"] == "analogy"
    assert x["historical_cost_data_traced"] == 0 and x["management_review_signed"] == 0
    assert x["days_until_review_due"] == 14
    assert x["withhold_exposure_usd"] == 0.0


def test_non_compliant_stale_rates_stale_pricing_data_and_deficiency(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EST-04")
    assert _codes(x) == {"stale_fpra_fprp_rates", "stale_certified_cost_pricing_data", "open_dcaa_deficiency"}
    assert x["compliance_status"] == "non_compliant"
    assert x["estimating_method"] == "engineering_buildup"
    assert x["tina_threshold_triggered"] == 1 and x["cost_pricing_data_current"] == 0
    assert x["open_dcaa_deficiency_count"] == 1
    assert x["withhold_risk_pct"] == 5.0 and x["withhold_exposure_usd"] == 320000.0


def test_non_compliant_incomplete_criteria_and_subcontractor_analysis(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EST-05")
    assert _codes(x) == {"incomplete_dfars_criteria", "missing_subcontractor_cost_analysis", "open_dcaa_deficiency"}
    assert x["compliance_status"] == "non_compliant"
    assert x["estimating_method"] == "historical_actuals"
    assert x["open_dcaa_deficiency_count"] == 2
    assert x["withhold_exposure_usd"] == 155000.0


def test_non_compliant_overdue_review(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EST-06")
    assert _codes(x) == {"estimating_review_overdue"}
    assert x["compliance_status"] == "non_compliant"
    assert x["estimating_method"] == "parametric" and x["tina_threshold_triggered"] == 1
    assert x["days_until_review_due"] == -20
    assert x["withhold_exposure_usd"] == 125000.0


def test_finding_rules_and_review_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "E-STALE-NO-TINA", tina_threshold_triggered=0, cost_pricing_data_current=0)
        _row(c, "E-STALE-TINA", tina_threshold_triggered=1, cost_pricing_data_current=0)
        _row(c, "E-DUE-TODAY", next_system_review_due=_ahead(0))
        _row(c, "E-DUE-30", next_system_review_due=_ahead(30))
        _row(c, "E-DUE-31", next_system_review_due=_ahead(31))
        _row(c, "E-DUE-NONE", next_system_review_due=None)
        _row(c, "E-SUB-ONLY", subcontractor_cost_analysis_done=0)
        _row(c, "E-DEF-COMPLIANT-PCT", open_dcaa_deficiency_count=1, withhold_risk_pct=5.0, proposed_value_usd=200000.0)
        _row(c, "E-CRITERIA", dfars_criteria_checklist_complete=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "E-STALE-NO-TINA")
    assert _codes(x) == set() and x["compliance_status"] == "compliant"
    x = _one(d, "E-STALE-TINA")
    assert _codes(x) == {"stale_certified_cost_pricing_data"} and x["compliance_status"] == "non_compliant"
    for boe in ("E-DUE-31", "E-DUE-NONE"):
        assert _codes(_one(d, boe)) == set() and _one(d, boe)["compliance_status"] == "compliant", boe
    for boe in ("E-DUE-TODAY", "E-DUE-30"):
        assert _codes(_one(d, boe)) == {"estimating_review_due_soon"} and _one(d, boe)["compliance_status"] == "at_risk", boe
    assert _one(d, "E-SUB-ONLY")["compliance_status"] == "at_risk"
    assert _one(d, "E-DUE-NONE")["days_until_review_due"] is None
    x = _one(d, "E-DEF-COMPLIANT-PCT")
    assert x["compliance_status"] == "non_compliant" and x["withhold_exposure_usd"] == 10000.0
    assert _one(d, "E-CRITERIA")["compliance_status"] == "non_compliant"


def test_query_filters(monkeypatch):
    client = _seeded(monkeypatch)
    assert [x["boe_ref"] for x in _get(client, estimating_method="engineering_buildup")["boes"]] == ["EST-04", "EST-01"]
    assert [x["boe_ref"] for x in _get(client, estimating_method="PARAMETRIC")["boes"]] == ["EST-06", "EST-02"]
    assert [x["boe_ref"] for x in _get(client, estimating_method="engineering-buildup")["boes"]] == ["EST-04", "EST-01"]
    assert [x["boe_ref"] for x in _get(client, estimating_method="analogy")["boes"]] == ["EST-03"]
    assert [x["boe_ref"] for x in _get(client, estimating_method="historical_actuals")["boes"]] == ["EST-05"]
    assert [x["boe_ref"] for x in _get(client, status="compliant")["boes"]] == ["EST-01", "EST-02"]
    assert [x["boe_ref"] for x in _get(client, status="at_risk")["boes"]] == ["EST-03"]
    assert [x["boe_ref"] for x in _get(client, status="non-compliant")["boes"]] == ["EST-04", "EST-05", "EST-06"]
    for v in ("true", "1"):
        d = _get(client, tina_threshold_triggered=v)
        assert "EST-02" not in [x["boe_ref"] for x in d["boes"]] and "EST-03" not in [x["boe_ref"] for x in d["boes"]], v
        assert all(x["tina_threshold_triggered"] == 1 for x in d["boes"]), v
        assert d["filters"]["tina_threshold_triggered"] is True
    for v in ("false", "0"):
        d = _get(client, tina_threshold_triggered=v)
        assert all(x["tina_threshold_triggered"] == 0 for x in d["boes"]), v
        assert "EST-02" in [x["boe_ref"] for x in d["boes"]]
        assert d["filters"]["tina_threshold_triggered"] is False
    d = _get(client, estimating_method="engineering_buildup", tina_threshold_triggered="true", status="non_compliant")
    assert [x["boe_ref"] for x in d["boes"]] == ["EST-04"]
    assert d["summary"]["total_boes"] == 1 and d["summary"]["dfars242_withhold_exposure_usd"] == 320000.0
    # unknown filter values are ignored
    assert _get(client, status="bogus", estimating_method="nope", tina_threshold_triggered="maybe")["summary"]["total_boes"] == 6


def test_org_isolation_and_empty_org_readiness(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", proposed_value_usd=1000.0)
        _row(c, "ORGB-01", org_id=2, proposed_value_usd=5000.0, open_dcaa_deficiency_count=1, withhold_risk_pct=5.0)
        _row(c, "ORGB-02", org_id=2, proposed_value_usd=2500.0)
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(x["boe_ref"] for x in d2["boes"]) == ["ORGB-01", "ORGB-02"]
    assert all(x["org_id"] == 2 for x in d2["boes"]) and d2["org_id"] == 2
    assert d2["summary"]["total_proposed_value_usd"] == 7500.0
    assert d2["summary"]["dfars242_withhold_exposure_usd"] == 250.0
    assert d2["summary"]["estimating_system_readiness_pct"] == 50.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [x["boe_ref"] for x in d1["boes"]] == ["ORGA-01"]
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["boes"] == [] and d3["summary"]["total_boes"] == 0
    assert d3["summary"]["estimating_system_readiness_pct"] == 100.0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["boes"] == []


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
        for raw, scopes in (("v2540-estimating-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2540-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2540-estimating-wrong-scope"})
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
