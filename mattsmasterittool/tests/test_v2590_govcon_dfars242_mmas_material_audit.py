"""Tests for v25.90 Enterprise GovCon Material Management and Accounting System (MMAS / DFARS 252.242-7004 / DFARS 252.242-7005) 10-Standards Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2590_mmas_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-dfars242-mmas-material-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_dfars242_mmas_sites"
COLUMNS = (
    "id", "org_id", "contract_id", "mmas_ref", "plant_name", "program_name", "erp_platform",
    "annual_material_spend_usd", "bom_accuracy_pct", "inventory_accuracy_pct", "cost_transfer_documented",
    "commingled_inventory_fair", "residual_material_credited", "loan_payback_policy_compliant",
    "internal_mmas_audit_current", "open_dcaa_deficiency_count", "withhold_risk_pct",
    "last_mmas_audit_date", "next_mmas_audit_due", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_sites", "compliant_count", "at_risk_count", "non_compliant_count",
    "bom_breach_count", "inventory_breach_count", "commingled_issue_count", "open_deficiency_total",
    "avg_bom_accuracy_pct", "avg_inventory_accuracy_pct", "total_material_spend_usd",
    "at_risk_material_spend_usd", "dfars242_withhold_exposure_usd", "mmas_readiness_pct",
)
CLAUSE_REFS = ["DFARS 252.242-7004", "DFARS 252.242-7005", "FAR 42.302"]
SEED_REFS = ["MMA-01", "MMA-02", "MMA-03", "MMA-04", "MMA-05", "MMA-06"]
SEVERITY_SORTED = ["MMA-04", "MMA-05", "MMA-06", "MMA-03", "MMA-01", "MMA-02"]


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
    kcontracts.ensure_govcon_dfars242_mmas_sites_table()
    c.execute("DELETE FROM k_govcon_dfars242_mmas_sites")


def _row(c, ref, **kw):
    # Default: sap_s4 plant, clean checks, audit far ahead.
    row = dict(
        org_id=1, contract_id=None, mmas_ref=ref, plant_name="Test Manufacturing Plant",
        program_name="Test Production Program", erp_platform="sap_s4", annual_material_spend_usd=100000.0,
        bom_accuracy_pct=99.0, inventory_accuracy_pct=97.5, cost_transfer_documented=1,
        commingled_inventory_fair=1, residual_material_credited=1, loan_payback_policy_compliant=1,
        internal_mmas_audit_current=1, open_dcaa_deficiency_count=0, withhold_risk_pct=0.0,
        last_mmas_audit_date=_ahead(-60), next_mmas_audit_due=_ahead(90), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["sites"] if x["mmas_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["mmas_ref"] for x in d["sites"]]


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2590_mmas", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_dfars242_mmas_sites(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_dfars242_mmas_sites)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_dfars242_mmas_sites)").fetchall() if r[2]]
        assert "ux_k_govcon_dfars242_mmas_sites_org_ref" in idx
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["sites"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_sites"] == 0 and sm["total_material_spend_usd"] == 0.0
    assert sm["dfars242_withhold_exposure_usd"] == 0.0
    assert sm["avg_bom_accuracy_pct"] == 100.0 and sm["avg_inventory_accuracy_pct"] == 100.0
    assert sm["mmas_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"erp_platform": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "sites", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_sites(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(_refs(d)) == SEED_REFS
    assert d["summary"]["total_sites"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_dfars242_mmas_sites WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "def seed_govcon_dfars242_mmas_sites(s, org, A):" in src
    assert "        seed_govcon_dfars242_mmas_sites(s, org, A)" in src


def test_seeded_summary_rollup_averages_and_withhold_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_sites"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["bom_breach_count"] == 1
    assert sm["inventory_breach_count"] == 1
    assert sm["commingled_issue_count"] == 1
    assert sm["open_deficiency_total"] == 3
    assert sm["avg_bom_accuracy_pct"] == 98.48
    assert sm["avg_inventory_accuracy_pct"] == 96.43
    assert sm["total_material_spend_usd"] == 36200000.0
    assert sm["at_risk_material_spend_usd"] == 23500000.0
    # 11,200,000 * 5% + 5,800,000 * 5% + 2,900,000 * 5% = 560,000 + 290,000 + 145,000
    assert sm["dfars242_withhold_exposure_usd"] == 995000.0
    assert sm["mmas_readiness_pct"] == 33.3
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["sites"])
    assert {f["code"] for f in d["findings"]} == {
        "bom_accuracy_tight_margin", "inventory_accuracy_tight_margin", "loan_payback_policy_gap",
        "mmas_audit_due_soon", "bom_accuracy_below_98pct", "commingled_inventory_unapproved",
        "open_dcaa_deficiency", "inventory_accuracy_below_95pct", "uncredited_residual_material",
        "undocumented_cost_transfer", "mmas_audit_overdue",
    }
    for f in d["findings"]:
        assert f["clause_ref"].startswith(("DFARS 252.242-700", "DFARS 252.242-7004; FAR 42.302"))
        assert f["severity"] in ("critical", "high", "medium", "low")


def test_compliant_sites_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "MMA-01"), _one(d, "MMA-02")
    assert _codes(x1) == set() and x1["status"] == "compliant"
    assert x1["erp_platform"] == "sap_s4" and x1["annual_material_spend_usd"] == 8500000.0
    assert x1["bom_accuracy_pct"] == 99.4 and x1["inventory_accuracy_pct"] == 98.2
    assert x1["days_until_mmas_audit"] == 120
    assert _codes(x2) == set() and x2["status"] == "compliant"
    assert x2["erp_platform"] == "deltek_costpoint" and x2["annual_material_spend_usd"] == 4200000.0
    assert x2["bom_accuracy_pct"] == 98.9 and x2["inventory_accuracy_pct"] == 97.1
    assert x2["days_until_mmas_audit"] == 95
    for x in (x1, x2):
        assert x["cost_transfer_documented"] == 1 and x["commingled_inventory_fair"] == 1
        assert x["residual_material_credited"] == 1 and x["loan_payback_policy_compliant"] == 1
        assert x["internal_mmas_audit_current"] == 1 and x["open_dcaa_deficiency_count"] == 0
        assert x["days_until_mmas_audit"] > 60


def test_at_risk_tight_margins_loan_gap_and_due_soon(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "MMA-03")
    assert _codes(x) == {"bom_accuracy_tight_margin", "inventory_accuracy_tight_margin",
                         "loan_payback_policy_gap", "mmas_audit_due_soon"}
    assert x["status"] == "at_risk"
    assert x["erp_platform"] == "oracle_erp" and x["annual_material_spend_usd"] == 3600000.0
    assert x["bom_accuracy_pct"] == 98.2 and x["inventory_accuracy_pct"] == 95.5
    assert x["loan_payback_policy_compliant"] == 0
    assert x["days_until_mmas_audit"] == 14


def test_non_compliant_bom_breach_commingled_and_deficiency(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "MMA-04")
    assert _codes(x) == {"bom_accuracy_below_98pct", "commingled_inventory_unapproved", "open_dcaa_deficiency"}
    assert x["status"] == "non_compliant"
    assert x["erp_platform"] == "sap_s4" and x["annual_material_spend_usd"] == 11200000.0
    assert x["bom_accuracy_pct"] == 96.4 and x["commingled_inventory_fair"] == 0
    assert x["open_dcaa_deficiency_count"] == 1 and x["withhold_risk_pct"] == 5.0


def test_non_compliant_inventory_breach_and_uncredited_residual(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "MMA-05")
    assert _codes(x) == {"inventory_accuracy_below_95pct", "uncredited_residual_material", "open_dcaa_deficiency"}
    assert x["status"] == "non_compliant"
    assert x["erp_platform"] == "infor_ln" and x["annual_material_spend_usd"] == 5800000.0
    assert x["inventory_accuracy_pct"] == 92.8 and x["residual_material_credited"] == 0
    assert x["open_dcaa_deficiency_count"] == 2 and x["withhold_risk_pct"] == 5.0


def test_non_compliant_undocumented_transfer_and_overdue_audit(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "MMA-06")
    assert _codes(x) == {"undocumented_cost_transfer", "mmas_audit_overdue"}
    assert x["status"] == "non_compliant"
    assert x["erp_platform"] == "deltek_costpoint" and x["annual_material_spend_usd"] == 2900000.0
    assert x["cost_transfer_documented"] == 0
    assert x["days_until_mmas_audit"] == -22 and x["withhold_risk_pct"] == 5.0


def test_finding_rules_accuracy_and_audit_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "T-BOM-9799", bom_accuracy_pct=97.99)
        _row(c, "T-BOM-9800", bom_accuracy_pct=98.0)
        _row(c, "T-BOM-9849", bom_accuracy_pct=98.49)
        _row(c, "T-BOM-9850", bom_accuracy_pct=98.5)
        _row(c, "T-INV-9499", inventory_accuracy_pct=94.99)
        _row(c, "T-INV-9500", inventory_accuracy_pct=95.0)
        _row(c, "T-INV-9599", inventory_accuracy_pct=95.99)
        _row(c, "T-INV-9600", inventory_accuracy_pct=96.0)
        _row(c, "T-INTERNAL-STALE", internal_mmas_audit_current=0)
        _row(c, "T-DUE-TODAY", next_mmas_audit_due=_ahead(0))
        _row(c, "T-DUE-30", next_mmas_audit_due=_ahead(30))
        _row(c, "T-DUE-31", next_mmas_audit_due=_ahead(31))
        _row(c, "T-DUE-NONE", next_mmas_audit_due=None)
        _row(c, "T-OVERDUE", next_mmas_audit_due=_ahead(-1))
        _row(c, "T-STALE-OVERDUE", internal_mmas_audit_current=0, next_mmas_audit_due=_ahead(-3))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "T-BOM-9799")
    assert _codes(x) == {"bom_accuracy_below_98pct"} and x["status"] == "non_compliant"
    for ref in ("T-BOM-9800", "T-BOM-9849"):
        assert _codes(_one(d, ref)) == {"bom_accuracy_tight_margin"} and _one(d, ref)["status"] == "at_risk", ref
    assert _codes(_one(d, "T-BOM-9850")) == set() and _one(d, "T-BOM-9850")["status"] == "compliant"
    x = _one(d, "T-INV-9499")
    assert _codes(x) == {"inventory_accuracy_below_95pct"} and x["status"] == "non_compliant"
    for ref in ("T-INV-9500", "T-INV-9599"):
        assert _codes(_one(d, ref)) == {"inventory_accuracy_tight_margin"} and _one(d, ref)["status"] == "at_risk", ref
    assert _codes(_one(d, "T-INV-9600")) == set() and _one(d, "T-INV-9600")["status"] == "compliant"
    x = _one(d, "T-INTERNAL-STALE")
    assert _codes(x) == {"internal_mmas_audit_stale"} and x["status"] == "at_risk"
    for ref in ("T-DUE-TODAY", "T-DUE-30"):
        assert _codes(_one(d, ref)) == {"mmas_audit_due_soon"} and _one(d, ref)["status"] == "at_risk", ref
    for ref in ("T-DUE-31", "T-DUE-NONE"):
        assert _codes(_one(d, ref)) == set() and _one(d, ref)["status"] == "compliant", ref
    assert _one(d, "T-DUE-NONE")["days_until_mmas_audit"] is None
    x = _one(d, "T-OVERDUE")
    assert _codes(x) == {"mmas_audit_overdue"} and x["status"] == "non_compliant"
    x = _one(d, "T-STALE-OVERDUE")
    assert _codes(x) == {"internal_mmas_audit_stale", "mmas_audit_overdue"} and x["status"] == "non_compliant"


def test_withhold_exposure_only_for_non_compliant_sites(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "W-COMPLIANT", annual_material_spend_usd=1000000.0, withhold_risk_pct=5.0)
        _row(c, "W-AT-RISK", annual_material_spend_usd=2000000.0, withhold_risk_pct=5.0,
             loan_payback_policy_compliant=0)
        _row(c, "W-NONCOMPLIANT", annual_material_spend_usd=3000000.0, withhold_risk_pct=5.0,
             cost_transfer_documented=0)
        _row(c, "W-NONCOMPLIANT-10", annual_material_spend_usd=1000000.0, withhold_risk_pct=10.0,
             open_dcaa_deficiency_count=1)
    _auth(monkeypatch, org=1)
    sm = _get(TestClient(fastapi_app))["summary"]
    assert sm["dfars242_withhold_exposure_usd"] == 250000.0
    assert sm["at_risk_material_spend_usd"] == 6000000.0
    assert sm["total_material_spend_usd"] == 7000000.0
    assert sm["open_deficiency_total"] == 1


def test_query_filters_erp_platform_and_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, erp_platform="sap_s4")) == ["MMA-04", "MMA-01"]
    assert _refs(_get(client, erp_platform="deltek_costpoint")) == ["MMA-06", "MMA-02"]
    assert _refs(_get(client, erp_platform="ORACLE-ERP")) == ["MMA-03"]
    assert _refs(_get(client, erp_platform="infor ln")) == ["MMA-05"]
    assert _refs(_get(client, status="compliant")) == ["MMA-01", "MMA-02"]
    assert _refs(_get(client, status="at_risk")) == ["MMA-03"]
    assert _refs(_get(client, status="non-compliant")) == ["MMA-04", "MMA-05", "MMA-06"]
    d = _get(client, erp_platform="deltek_costpoint", status="non_compliant")
    assert _refs(d) == ["MMA-06"] and d["summary"]["total_sites"] == 1
    assert d["summary"]["dfars242_withhold_exposure_usd"] == 145000.0
    assert d["filters"] == {"erp_platform": "deltek_costpoint", "status": "non_compliant"}
    d = _get(client, erp_platform="oracle_erp", status="compliant")
    assert d["sites"] == [] and d["summary"]["mmas_readiness_pct"] == 100.0
    assert d["summary"]["avg_bom_accuracy_pct"] == 100.0
    # unknown filter values are ignored
    assert _get(client, status="bogus", erp_platform="nope")["summary"]["total_sites"] == 6


def test_org_isolation_and_empty_org_readiness(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", annual_material_spend_usd=1000.0)
        _row(c, "ORGB-01", org_id=2, annual_material_spend_usd=2000.0)
        _row(c, "ORGB-02", org_id=2, annual_material_spend_usd=4000.0, bom_accuracy_pct=90.0,
             withhold_risk_pct=5.0)
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(_refs(d2)) == ["ORGB-01", "ORGB-02"]
    assert all(x["org_id"] == 2 for x in d2["sites"]) and d2["org_id"] == 2
    assert d2["summary"]["total_material_spend_usd"] == 6000.0
    assert d2["summary"]["at_risk_material_spend_usd"] == 4000.0
    assert d2["summary"]["dfars242_withhold_exposure_usd"] == 200.0
    assert d2["summary"]["mmas_readiness_pct"] == 50.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _refs(d1) == ["ORGA-01"]
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["sites"] == [] and d3["summary"]["total_sites"] == 0
    assert d3["summary"]["mmas_readiness_pct"] == 100.0
    assert d3["summary"]["avg_bom_accuracy_pct"] == 100.0 and d3["summary"]["avg_inventory_accuracy_pct"] == 100.0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["sites"] == []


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
        for raw, scopes in (("v2590-mmas-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2590-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2590-mmas-wrong-scope"})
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
