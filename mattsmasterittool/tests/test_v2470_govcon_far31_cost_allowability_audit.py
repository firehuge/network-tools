"""Tests for v24.70 Enterprise GovCon Cost Allowability (FAR Part 31 / FAR 31.201-6 / FAR 31.205 / CAS 405) Unallowable Cost Segregation & DCAA Penalty Exposure (FAR 42.709) Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2470_far31_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-far31-cost-allowability-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_far31_cost_allowability"
COLUMNS = (
    "id", "org_id", "pool_code", "cost_pool_name", "gl_account_code", "cost_category", "pool_total_usd",
    "unallowable_amount_usd", "expressly_unallowable_usd", "segregated_gl_verified", "exec_comp_cap_compliant",
    "lobbying_alcohol_scrubbed", "dcaa_penalty_waiver_on_file", "monthly_scrub_due_date",
    "controller_owner", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_pools", "compliant_count", "at_risk_count", "non_compliant_count", "fringe_count", "overhead_count",
    "ga_pool_count", "direct_other_count", "segregation_gap_count", "exec_comp_gap_count", "scrub_overdue_count",
    "total_pool_usd", "total_unallowable_usd", "total_expressly_unallowable_usd", "estimated_dcaa_penalty_usd",
    "overall_readiness_pct", "overall_status", "far_clauses",
)
SEED_CODES = ["FCA-01", "FCA-02", "FCA-03", "FCA-04", "FCA-05", "FCA-06"]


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
    kcontracts.ensure_govcon_far31_cost_allowability_table()
    c.execute("DELETE FROM k_govcon_far31_cost_allowability")


def _pool(c, code, **kw):
    row = dict(
        org_id=1, pool_code=code, cost_pool_name="Generic Cost Pool " + code, gl_account_code="GL-9000",
        cost_category="OVERHEAD", pool_total_usd=1000000.0, unallowable_amount_usd=0.0, expressly_unallowable_usd=0.0,
        segregated_gl_verified=1, exec_comp_cap_compliant=1, lobbying_alcohol_scrubbed=1, dcaa_penalty_waiver_on_file=0,
        monthly_scrub_due_date=_ahead(90), controller_owner="Generic Cost Accounting Controller", notes="",
        updated_at="2026-12-01 00:00:00",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(p for p in d["pools"] if p["pool_code"] == code)


def _codes(p):
    return {f["code"] for f in p["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2470_far31", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_far31_cost_allowability(s, 1, {})


def test_empty_org_returns_zero_pools(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_far31_cost_allowability)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_far31_cost_allowability)").fetchall()]
        assert "ux_k_govcon_far31_cost_allowability_org_code" in idx
        _pool(c, "UNIQ-01")
        try:
            _pool(c, "UNIQ-01")
            dup = False
        except Exception:
            dup = True
        assert dup
        _pool(c, "UNIQ-01", org_id=2)
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]
    assert d["pools"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    assert sm["total_pools"] == 0 and sm["overall_readiness_pct"] == 100.0
    assert sm["overall_status"] == "compliant"
    assert sm["total_pool_usd"] == 0 and sm["total_unallowable_usd"] == 0
    assert sm["total_expressly_unallowable_usd"] == 0 and sm["estimated_dcaa_penalty_usd"] == 0
    assert sm["fringe_count"] == 0 and sm["overhead_count"] == 0
    assert sm["ga_pool_count"] == 0 and sm["direct_other_count"] == 0
    assert sm["segregation_gap_count"] == 0 and sm["exec_comp_gap_count"] == 0 and sm["scrub_overdue_count"] == 0
    refs = " ".join(sm["far_clauses"])
    assert "FAR 31.201-6" in refs and "FAR 31.205" in refs
    assert "CAS 405" in refs and "FAR 42.709" in refs
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seeded_demo_rollup_math_and_penalty(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()  # idempotent
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert [p["pool_code"] for p in d["pools"]] == SEED_CODES
    sm = d["summary"]
    assert sm["total_pools"] == 6
    p1, p2 = _one(d, "FCA-01"), _one(d, "FCA-02")
    assert _codes(p1) == set() and p1["cost_category"] == "FRINGE"
    assert _codes(p2) == set() and p2["cost_category"] == "DIRECT_OTHER"
    assert p2["unallowable_amount_usd"] == 12500.0 and p2["segregated_gl_verified"] == 1
    assert p1["compliance_status"] == "compliant" and p2["compliance_status"] == "compliant"
    assert p1["risk_score"] == 0 and p1["estimated_penalty_usd"] == 0
    p3 = _one(d, "FCA-03")
    assert p3["cost_category"] == "GA_POOL"
    assert _codes(p3) == {"expressly_unallowable_in_billable_pool", "unallowable_gl_segregation_missing",
                          "dcaa_far42709_penalty_exposure"}
    assert p3["expressly_unallowable_usd"] == 42000.0 and p3["segregated_gl_verified"] == 0
    assert p3["dcaa_penalty_waiver_on_file"] == 0
    assert p3["estimated_penalty_usd"] == 42000.0
    assert p3["risk_score"] == 95 and p3["compliance_status"] == "non_compliant"
    assert any(f["clause_ref"].startswith("FAR 42.709") for f in p3["findings"])
    p4 = _one(d, "FCA-04")
    assert _codes(p4) == {"exec_comp_cap_exceeded"} and p4["cost_category"] == "OVERHEAD"
    assert p4["exec_comp_cap_compliant"] == 0 and p4["estimated_penalty_usd"] == 0
    assert p4["risk_score"] == 35 and p4["compliance_status"] == "non_compliant"
    p5 = _one(d, "FCA-05")
    assert _codes(p5) == {"monthly_cost_scrub_overdue", "lobbying_alcohol_scrub_missing"}
    assert p5["cost_category"] == "GA_POOL" and p5["days_until_monthly_scrub_due"] == -10
    assert p5["risk_score"] == 55 and p5["compliance_status"] == "non_compliant"
    p6 = _one(d, "FCA-06")
    assert _codes(p6) == {"monthly_cost_scrub_due_soon"} and p6["days_until_monthly_scrub_due"] == 15
    assert p6["cost_category"] == "OVERHEAD"
    assert p6["risk_score"] == 10 and p6["compliance_status"] == "at_risk"
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["fringe_count"] == 1 and sm["overhead_count"] == 2
    assert sm["ga_pool_count"] == 2 and sm["direct_other_count"] == 1
    assert sm["segregation_gap_count"] == 1 and sm["exec_comp_gap_count"] == 1 and sm["scrub_overdue_count"] == 1
    assert sm["total_pool_usd"] == 10720000.00
    assert sm["total_unallowable_usd"] == 161500.00
    assert sm["total_expressly_unallowable_usd"] == 106000.00
    assert sm["estimated_dcaa_penalty_usd"] == 42000.00
    assert sm["overall_readiness_pct"] == round((100 + 100 + 5 + 65 + 45 + 90) / 6, 1)
    assert sm["overall_status"] == "non_compliant"
    assert len(d["findings"]) == 7
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "        seed_govcon_far31_cost_allowability(s, org, A)\n" in src
    assert "        seed_govcon_ctip_compliance_plans(s, org, A)\n" in src


def test_cost_category_and_status_filters(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    client = TestClient(fastapi_app)
    d = _get(client, cost_category="overhead")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-04", "FCA-06"]
    assert d["filters"]["cost_category"] == "OVERHEAD" and d["summary"]["overhead_count"] == 2
    d = _get(client, cost_category="ga-pool")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-03", "FCA-05"]
    d = _get(client, cost_category="GA")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-03", "FCA-05"]
    d = _get(client, cost_category="fringe")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-01"]
    d = _get(client, cost_category="DIRECT OTHER")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-02"]
    d = _get(client, status="non_compliant")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-03", "FCA-04", "FCA-05"]
    assert d["summary"]["total_pools"] == 3 and d["summary"]["non_compliant_count"] == 3
    assert d["summary"]["estimated_dcaa_penalty_usd"] == 42000.00
    d = _get(client, status="at-risk")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-06"]
    assert d["summary"]["overall_status"] == "at_risk"
    d = _get(client, status="compliant")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-01", "FCA-02"]
    d = _get(client, cost_category="OVERHEAD", status="at_risk")
    assert [p["pool_code"] for p in d["pools"]] == ["FCA-06"]
    d = _get(client, cost_category="bogus", status="bogus")
    assert d["summary"]["total_pools"] == 6 and d["filters"] == {"cost_category": None, "status": None}


def test_unsegregated_expressly_unallowable_and_penalty_waiver(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "EXP-OPEN", cost_category="GA_POOL", unallowable_amount_usd=50000.0,
              expressly_unallowable_usd=30000.0, segregated_gl_verified=0, dcaa_penalty_waiver_on_file=0)
        _pool(c, "EXP-WAIVED", cost_category="GA_POOL", unallowable_amount_usd=20000.0,
              expressly_unallowable_usd=20000.0, segregated_gl_verified=0, dcaa_penalty_waiver_on_file=1)
        _pool(c, "EXP-SEGREGATED", unallowable_amount_usd=40000.0, expressly_unallowable_usd=40000.0,
              segregated_gl_verified=1, dcaa_penalty_waiver_on_file=0)
        _pool(c, "UNALLOW-ONLY", unallowable_amount_usd=9000.0, expressly_unallowable_usd=0.0,
              segregated_gl_verified=0)
        _pool(c, "CLEAN", unallowable_amount_usd=0.0, segregated_gl_verified=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "EXP-OPEN")
    assert _codes(x) == {"expressly_unallowable_in_billable_pool", "unallowable_gl_segregation_missing",
                         "dcaa_far42709_penalty_exposure"}
    assert x["estimated_penalty_usd"] == 30000.0 and x["risk_score"] == 95
    assert x["compliance_status"] == "non_compliant"
    w = _one(d, "EXP-WAIVED")
    assert _codes(w) == {"expressly_unallowable_in_billable_pool", "unallowable_gl_segregation_missing"}
    assert w["estimated_penalty_usd"] == 0 and w["risk_score"] == 70
    assert w["compliance_status"] == "non_compliant" and w["dcaa_penalty_waiver_on_file"] == 1
    s = _one(d, "EXP-SEGREGATED")
    assert _codes(s) == set() and s["compliance_status"] == "compliant" and s["estimated_penalty_usd"] == 0
    u = _one(d, "UNALLOW-ONLY")
    assert _codes(u) == {"unallowable_gl_segregation_missing"} and u["risk_score"] == 30
    assert u["compliance_status"] == "non_compliant" and u["estimated_penalty_usd"] == 0
    assert u["findings"][0]["clause_ref"].startswith("CAS 405")
    assert _codes(_one(d, "CLEAN")) == set()
    sm = d["summary"]
    assert sm["segregation_gap_count"] == 3
    assert sm["estimated_dcaa_penalty_usd"] == 30000.0
    assert sm["total_expressly_unallowable_usd"] == 90000.0
    assert sm["total_unallowable_usd"] == 119000.0
    assert sm["non_compliant_count"] == 3 and sm["compliant_count"] == 2


def test_exec_comp_cap_breach(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "EXEC-OH", cost_category="OVERHEAD", exec_comp_cap_compliant=0)
        _pool(c, "EXEC-GA", cost_category="GA_POOL", exec_comp_cap_compliant=0)
        _pool(c, "EXEC-OK", exec_comp_cap_compliant=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("EXEC-OH", "EXEC-GA"):
        x = _one(d, code)
        assert _codes(x) == {"exec_comp_cap_exceeded"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 35, code
        assert x["findings"][0]["clause_ref"].startswith("FAR 31.205-6")
    assert _codes(_one(d, "EXEC-OK")) == set()
    assert d["summary"]["exec_comp_gap_count"] == 2
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 1


def test_lobbying_alcohol_scrub_gap(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "LOBBY-GA", cost_category="GA_POOL", lobbying_alcohol_scrubbed=0)
        _pool(c, "LOBBY-FRINGE", cost_category="FRINGE", lobbying_alcohol_scrubbed=0)
        _pool(c, "LOBBY-OK", lobbying_alcohol_scrubbed=1)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    for code in ("LOBBY-GA", "LOBBY-FRINGE"):
        x = _one(d, code)
        assert _codes(x) == {"lobbying_alcohol_scrub_missing"}, code
        assert x["compliance_status"] == "non_compliant" and x["risk_score"] == 30, code
        assert x["findings"][0]["clause_ref"].startswith("FAR 31.205")
    assert _codes(_one(d, "LOBBY-OK")) == set()
    assert d["summary"]["non_compliant_count"] == 2 and d["summary"]["compliant_count"] == 1


def test_monthly_scrub_overdue_vs_due_soon(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "SCRUB-OVERDUE", monthly_scrub_due_date=_ahead(-1))
        _pool(c, "SCRUB-TODAY", monthly_scrub_due_date=_ahead(0))
        _pool(c, "SCRUB-30", monthly_scrub_due_date=_ahead(30))
        _pool(c, "SCRUB-31", monthly_scrub_due_date=_ahead(31))
        _pool(c, "SCRUB-NONE", monthly_scrub_due_date=None)
        _pool(c, "SCRUB-BAD", monthly_scrub_due_date="not-a-date")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    o = _one(d, "SCRUB-OVERDUE")
    assert _codes(o) == {"monthly_cost_scrub_overdue"} and o["days_until_monthly_scrub_due"] == -1
    assert o["compliance_status"] == "non_compliant" and o["risk_score"] == 25
    for code, days in (("SCRUB-TODAY", 0), ("SCRUB-30", 30)):
        x = _one(d, code)
        assert _codes(x) == {"monthly_cost_scrub_due_soon"}, code
        assert x["days_until_monthly_scrub_due"] == days
        assert x["compliance_status"] == "at_risk" and x["risk_score"] == 10, code
    for code in ("SCRUB-31", "SCRUB-NONE", "SCRUB-BAD"):
        x = _one(d, code)
        assert _codes(x) == set() and x["compliance_status"] == "compliant", code
    assert _one(d, "SCRUB-NONE")["monthly_scrub_due_date"] is None
    assert d["summary"]["scrub_overdue_count"] == 1
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 2
    assert d["summary"]["compliant_count"] == 3
    assert d["summary"]["overall_status"] == "non_compliant"


def test_combined_findings_risk_score_capped_at_100(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "ALL-GAPS", cost_category="GA_POOL", pool_total_usd=500000.0, unallowable_amount_usd=75000.0,
              expressly_unallowable_usd=25000.0, segregated_gl_verified=0, exec_comp_cap_compliant=0,
              lobbying_alcohol_scrubbed=0, dcaa_penalty_waiver_on_file=0, monthly_scrub_due_date=_ahead(-5))
        _pool(c, "SOON-EXEC", exec_comp_cap_compliant=0, monthly_scrub_due_date=_ahead(20))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "ALL-GAPS")
    assert _codes(x) == {"expressly_unallowable_in_billable_pool", "unallowable_gl_segregation_missing",
                         "exec_comp_cap_exceeded", "lobbying_alcohol_scrub_missing", "monthly_cost_scrub_overdue",
                         "dcaa_far42709_penalty_exposure"}
    assert x["finding_count"] == 6 and sum(f["penalty"] for f in x["findings"]) == 185
    assert x["risk_score"] == 100 and x["compliance_status"] == "non_compliant"
    assert x["estimated_penalty_usd"] == 25000.0
    y = _one(d, "SOON-EXEC")
    assert _codes(y) == {"exec_comp_cap_exceeded", "monthly_cost_scrub_due_soon"}
    assert y["risk_score"] == 45 and y["compliance_status"] == "non_compliant"
    sm = d["summary"]
    assert sm["total_pools"] == 2 and sm["non_compliant_count"] == 2
    assert sm["segregation_gap_count"] == 1 and sm["exec_comp_gap_count"] == 2 and sm["scrub_overdue_count"] == 1
    assert sm["estimated_dcaa_penalty_usd"] == 25000.0
    assert sm["overall_readiness_pct"] == round((0 + 55) / 2, 1)
    assert len(d["findings"]) == 8


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _pool(c, "ORG1-01", pool_total_usd=100.0)
        _pool(c, "ORG2-01", org_id=2, pool_total_usd=5000.0)
        _pool(c, "ORG2-02", org_id=2, pool_total_usd=2500.0, unallowable_amount_usd=800.0,
              expressly_unallowable_usd=600.0, segregated_gl_verified=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [p["pool_code"] for p in d1["pools"]] == ["ORG1-01"] and d1["org_id"] == 1
    assert d1["summary"]["total_pool_usd"] == 100.0
    assert d1["summary"]["estimated_dcaa_penalty_usd"] == 0
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(p["pool_code"] for p in d2["pools"]) == ["ORG2-01", "ORG2-02"]
    assert all(p["org_id"] == 2 for p in d2["pools"])
    assert d2["summary"]["total_pool_usd"] == 7500.0
    assert d2["summary"]["total_unallowable_usd"] == 800.0
    assert d2["summary"]["estimated_dcaa_penalty_usd"] == 600.0
    assert d2["summary"]["segregation_gap_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["pools"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["pools"] == []


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
