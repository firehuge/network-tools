"""Tests for v0.97 FAR Part 19 / SBA Small Business Subcontracting Plan (ISR/SSR) & Socioeconomic Goal Compliance Auditor."""
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v97_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/small-business-plan-audit"


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _contract(c, name, no):
    return c.execute(
        "INSERT INTO fin_customer_contracts(org_id, name, kind, contract_no, value, ceiling, status) VALUES(1, ?, 'FFP', ?, 1000000, 1000000, 'Active')",
        (name, no),
    ).lastrowid


def _plan(c, cid, **kw):
    row = dict(
        org_id=1, contract_id=cid, plan_type="individual", reporting_period="FY2026-H2",
        total_subcontract_dollars=1000000.0,
        sb_goal_pct=23.0, sb_actual_dollars=300000.0,
        sdb_goal_pct=5.0, sdb_actual_dollars=60000.0,
        wosb_goal_pct=5.0, wosb_actual_dollars=60000.0,
        hubzone_goal_pct=3.0, hubzone_actual_dollars=40000.0,
        sdvosb_goal_pct=3.0, sdvosb_actual_dollars=40000.0,
        esrs_isr_status="submitted", esrs_ssr_status="submitted",
        good_faith_effort_documented=1, sblo_name="Small Business Liaison",
    )
    row.update(kw)
    cols = ", ".join(row)
    c.execute(f"INSERT INTO k_sb_subcontracting_plans({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))


def _codes(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["code"], []).append(f)
    return out


def test_all_finding_types_weighted_portfolio_filter_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            kcontracts.ensure_sb_plan_table()
            c.execute("DELETE FROM k_sb_subcontracting_plans")
            ok = _contract(c, "SB Compliant Program", "DEMO-SB-1")
            gfe = _contract(c, "SB Outreach Program", "DEMO-SB-2")
            ld = _contract(c, "SB Damages Program", "DEMO-SB-3")
            adm = _contract(c, "SB Admin Program", "DEMO-SB-4")
            watch = _contract(c, "SB Watch Program", "DEMO-SB-5")
            _plan(c, ok)
            # SDB 2% vs 5%, HUBZone 0.75% vs 3%, good faith documented -> HIGH
            _plan(c, gfe, total_subcontract_dollars=800000.0, sb_actual_dollars=200000.0, sdb_actual_dollars=16000.0,
                  wosb_actual_dollars=44000.0, hubzone_actual_dollars=6000.0, sdvosb_actual_dollars=28000.0)
            # SB 15% vs 23%, SDVOSB 0.5% vs 3%, no good faith, ISR overdue -> CRITICAL + HIGH
            _plan(c, ld, total_subcontract_dollars=1200000.0, sb_actual_dollars=180000.0, sdb_actual_dollars=66000.0,
                  wosb_actual_dollars=72000.0, hubzone_actual_dollars=42000.0, sdvosb_actual_dollars=6000.0,
                  esrs_isr_status="overdue", good_faith_effort_documented=0)
            # goals met, SSR draft, no SBLO -> MEDIUM x2
            _plan(c, adm, total_subcontract_dollars=500000.0, sb_actual_dollars=140000.0, sdb_actual_dollars=30000.0,
                  wosb_actual_dollars=28000.0, hubzone_actual_dollars=18000.0, sdvosb_actual_dollars=20000.0,
                  esrs_ssr_status="draft", sblo_name="")
            # WOSB 4% vs 5% (1 pt below, within 2 pt tolerance) -> MEDIUM watch; SSR rejected -> HIGH
            _plan(c, watch, wosb_actual_dollars=40000.0, esrs_ssr_status="rejected")

        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_contract", "findings", "remediation_plan", "references"):
            assert k in d
        codes = _codes(d)

        crit = codes["far_52_219_16_liquidated_damages_risk"]
        assert {f["category"] for f in crit} == {"SB", "SDVOSB"}
        assert all(f["severity"] == "CRITICAL" and f["contract_id"] == ld for f in crit)

        short = codes["socioeconomic_goal_shortfall"]
        assert {f["category"] for f in short} == {"SDB", "HUBZone"}
        assert all(f["severity"] == "HIGH" and f["contract_id"] == gfe for f in short)

        w = codes["socioeconomic_goal_watch"]
        assert [(f["category"], f["contract_id"]) for f in w] == [("WOSB", watch)]
        assert w[0]["severity"] == "MEDIUM"

        delinq = codes["esrs_filing_delinquent"]
        assert {f["contract_id"] for f in delinq} == {ld, watch}
        assert all(f["severity"] == "HIGH" for f in delinq)
        pend = codes["esrs_filing_pending"]
        assert [f["contract_id"] for f in pend] == [adm] and pend[0]["severity"] == "MEDIUM"
        sblo = codes["missing_sblo_assignment"]
        assert [f["contract_id"] for f in sblo] == [adm] and sblo[0]["severity"] == "MEDIUM"

        assert not [f for f in d["findings"] if f["contract_id"] == ok]

        s = d["summary"]
        assert s["plans_audited"] == 5
        total = 1000000.0 + 800000.0 + 1200000.0 + 500000.0 + 1000000.0
        assert s["total_subcontract_dollars"] == total
        sb_actual = 300000.0 + 200000.0 + 180000.0 + 140000.0 + 300000.0
        assert s["categories"]["SB"]["actual_dollars"] == sb_actual
        assert s["portfolio_sb_actual_pct"] == round(sb_actual / total * 100, 2)
        assert s["portfolio_sb_goal_pct"] == 23.0
        sdb_actual = 60000.0 + 16000.0 + 66000.0 + 30000.0 + 60000.0
        assert s["categories"]["SDB"]["weighted_actual_pct"] == round(sdb_actual / total * 100, 2)

        # LD exposure: plan with gfe=0 shortfalls: SB (0.23*1.2M - 180k = 96k) + SDVOSB (0.03*1.2M - 6k = 30k)
        assert d["liquidated_damages_exposure_dollars"] == 126000.0
        assert s["liquidated_damages_exposure_dollars"] == 126000.0

        crit_n, high_n, med_n = s["critical_findings"], s["high_findings"], s["medium_findings"]
        assert (crit_n, high_n, med_n) == (2, 4, 3)
        exp = max(0.0, 100 - 20 * crit_n - 10 * high_n - 4 * med_n)
        assert d["sb_compliance_score"] == exp == 8.0
        assert d["grade"] == "F" and d["cpars_sb_rating_forecast"] == "Unsatisfactory"

        cites = {x["citation"] for x in d["references"]}
        assert {"FAR Part 19", "FAR 52.219-9", "FAR 52.219-16", "13 CFR 125.3", "eSRS ISR/SSR"} <= cites
        assert d["remediation_plan"][0]["code"] == "far_52_219_16_liquidated_damages_risk"
        bc = {b["contract_id"]: b for b in d["by_contract"]}
        assert bc[ld]["contract_no"] == "DEMO-SB-3" and bc[ld]["contract_ceiling"] == 1000000.0
        assert bc[ld]["liquidated_damages_exposure_dollars"] == 126000.0

        # contract_id filter
        f = cl.get(URL, params={"contract_id": gfe}).json()
        assert f["contract_id_filter"] == gfe
        assert f["summary"]["plans_audited"] == 1
        assert {x["contract_id"] for x in f["findings"]} == {gfe}
        assert f["liquidated_damages_exposure_dollars"] == 0.0

        # tolerance widens: SDB 3 pts below becomes watch when tolerance is 3
        t = cl.get(URL, params={"contract_id": gfe, "shortfall_warn_pct": 3.0}).json()
        assert {x["code"] for x in t["findings"]} == {"socioeconomic_goal_watch"}

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            body = m.text
            assert "SBA Small Business Subcontracting & CPARS Readiness Report" in body
            assert "## Portfolio Socioeconomic Goals" in body
            assert "Liquidated Damages Exposure" in body and "$126,000.00" in body
            assert "## Contract Breakdown" in body and "## Findings" in body and "## Remediation Checklist" in body
            assert "far_52_219_16_liquidated_damages_risk" in body


def test_clean_compliant_case(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            kcontracts.ensure_sb_plan_table()
            c.execute("DELETE FROM k_sb_subcontracting_plans")
            ok = _contract(c, "SB Clean Program", "DEMO-SB-9")
            _plan(c, ok, sb_actual_dollars=310000.0, sdb_actual_dollars=80000.0, wosb_actual_dollars=70000.0,
                  hubzone_actual_dollars=45000.0, sdvosb_actual_dollars=50000.0)
        d = cl.get(URL).json()
        assert d["findings"] == [] and d["remediation_plan"] == []
        assert d["sb_compliance_score"] == 100.0 and d["grade"] == "A"
        assert d["cpars_sb_rating_forecast"] == "Exceptional"
        assert d["liquidated_damages_exposure_dollars"] == 0.0
        m = cl.get(URL, params={"format": "md"})
        assert "No findings" in m.text and "No remediation required" in m.text


def test_scope_is_compliance_read():
    import inspect
    src = inspect.getsource(kcontracts.api_contracts_small_business_plan_audit)
    assert 'authenticate(request, "compliance:read")' in src
    assert "contracts:read" not in src
    from app.p4 import apispec
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_requires_auth():
    with TestClient(fastapi_app) as cl:
        r = cl.get(URL)
        assert r.status_code in (401, 403)


def test_seed_097_idempotent():
    path = Path(__file__).resolve().parents[1] / "scripts" / "seed_full_demo.py"
    spec = importlib.util.spec_from_file_location("seed_full_demo_v97", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, kind TEXT, contract_type TEXT, start TEXT, end_date TEXT, pop_start TEXT, pop_end TEXT, value REAL, ceiling REAL, status TEXT, pm_owner TEXT, agency_path TEXT, prime_or_sub TEXT, notes TEXT)")
    for i in range(4):
        db.execute("INSERT INTO fin_customer_contracts(org_id, contract_no, name, status) VALUES(1, ?, ?, 'Active')", (f"DEMO-C-{i}", f"Demo Contract {i}"))
    db.commit()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_097_sb_subcontracting_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_sb_subcontracting_plans").fetchone()[0]
    mod.seed_097_sb_subcontracting_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_sb_subcontracting_plans").fetchone()[0]
    assert n1 == 4 and n2 == 4
    assert db.execute("SELECT COUNT(DISTINCT contract_id) FROM k_sb_subcontracting_plans").fetchone()[0] == 4
    assert db.execute("SELECT COUNT(*) FROM k_sb_subcontracting_plans WHERE good_faith_effort_documented=0 AND esrs_isr_status='overdue'").fetchone()[0] == 1
    assert db.execute("SELECT COUNT(*) FROM k_sb_subcontracting_plans WHERE esrs_ssr_status='draft' AND COALESCE(sblo_name,'')=''").fetchone()[0] == 1
    db.close()
