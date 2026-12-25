"""Tests for v3.90 Enterprise & GovCon Business Continuity, COOP, Tabletop Exercise & Mission-Essential Function (MEF) Resilience Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v390_bcp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/bcp-coop-resilience-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "tier1_mef_rto_breach", "tier1_mef_exercise_missing_or_failed", "tier1_mef_alternate_site_not_ready",
    "rto_breach", "rpo_breach", "exercise_overdue", "bia_missing_or_overdue", "succession_order_missing",
    "vendor_sla_unaligned", "comms_tree_untested", "alternate_site_not_ready_non_tier1", "tier1_mef_tabletop_only",
}


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _shift(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_bcp_coop_table()
    c.execute("DELETE FROM k_bcp_coop_plans")


def _plan(c, code, name, **kw):
    row = dict(
        org_id=1, contract_id=None, plan_code=code, plan_name=name, business_unit="Demo Unit", contract_ref="",
        framework_tier="ENTERPRISE_STD", mef_tier="TIER_2_CRITICAL", bia_current=1, bia_review_due=_shift(120),
        target_rto_hours=8.0, tested_rto_hours=6.0, target_rpo_hours=2.0, tested_rpo_hours=1.0,
        last_exercise_date=_shift(-90), exercise_type="full_failover", exercise_passed=1, alternate_site_ready=1,
        succession_order_defined=1, comms_tree_tested=1, vendor_sla_aligned=1, crisis_owner="Continuity Lead", notes="",
        updated_ts=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute("INSERT INTO k_bcp_coop_plans(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
              tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _plan(c, "BC-01", "Clean Tier-1 MEF", framework_tier="FEMA_COOP_MEF", mef_tier="TIER_1_MEF")
    _plan(c, "BC-02", "Tier-1 RTO Breach", mef_tier="TIER_1_MEF", tested_rto_hours=12.0)
    _plan(c, "BC-03", "Tier-1 No Exercise", mef_tier="TIER_1_MEF", exercise_type="none", last_exercise_date=None, exercise_passed=0)
    _plan(c, "BC-04", "Tier-1 Failed Exercise", mef_tier="TIER_1_MEF", exercise_passed=0)
    _plan(c, "BC-05", "Tier-1 No Alternate Site", mef_tier="TIER_1_MEF", alternate_site_ready=0)
    _plan(c, "BC-06", "Tier-2 RTO Breach", tested_rto_hours=9.0)
    _plan(c, "BC-07", "Tier-3 RPO Breach", mef_tier="TIER_3_SUPPORT", tested_rpo_hours=3.0)
    _plan(c, "BC-08", "Stale Exercise", last_exercise_date=_shift(-366))
    _plan(c, "BC-09", "Exercise Exactly 365 Days", last_exercise_date=_shift(-365))
    _plan(c, "BC-10", "BIA Not Current", bia_current=0)
    _plan(c, "BC-11", "BIA Review Overdue", bia_review_due=_shift(-1))
    _plan(c, "BC-12", "BIA Due Today", bia_review_due=_shift(0))
    _plan(c, "BC-13", "Tier-2 No Succession", succession_order_defined=0)
    _plan(c, "BC-14", "Tier-3 No Succession", mef_tier="TIER_3_SUPPORT", succession_order_defined=0)
    _plan(c, "BC-15", "Vendor SLA Unaligned", vendor_sla_aligned=0)
    _plan(c, "BC-16", "Comms Tree Untested", comms_tree_tested=0)
    _plan(c, "BC-17", "Tier-3 No Alternate Site", mef_tier="TIER_3_SUPPORT", alternate_site_ready=0)
    _plan(c, "BC-18", "Tier-1 Tabletop Only", framework_tier="ISO_22301", mef_tier="TIER_1_MEF", exercise_type="tabletop")
    _plan(c, "BC-19", "DORA Clean", framework_tier="DORA_CRITICAL", contract_id=4242)


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _codes(d, code):
    return {f["code"]: f["severity"] for f in d["findings"] if f["plan_code"] == code}


def test_json_structure_scoring_and_scope(monkeypatch):
    seen = _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client)
    assert seen and seen[-1] == "compliance:read"
    for k in ("generated_at", "as_of_date", "contract_id_filter", "framework_tier_filter", "mef_tier_filter", "status_filter",
              "sla_breach_only_filter", "summary", "by_framework_tier", "by_mef_tier", "plans", "findings", "remediation_plan", "references"):
        assert k in d, k
    assert d["as_of_date"] == dt.date.today().isoformat()
    s = d["summary"]
    assert s["total_plans"] == 19
    assert s["tier1_mef_plans"] == 6
    assert s["rto_breaches"] == 2 and s["rpo_breaches"] == 1
    assert s["bia_gaps"] == 2
    assert s["alternate_site_gaps"] == 2
    assert s["vendor_sla_gaps"] == 1
    assert s["overdue_or_failed_exercises"] == 3
    plans = {p["plan_code"]: p for p in d["plans"]}
    assert plans["BC-01"]["compliance_score"] == 100.0 and plans["BC-01"]["risk_grade"] == "PASS"
    assert plans["BC-19"]["risk_grade"] == "PASS"
    assert plans["BC-02"]["risk_grade"] == "FAIL"
    assert plans["BC-06"]["compliance_score"] == 88.0 and plans["BC-06"]["risk_grade"] == "WARN"
    assert plans["BC-16"]["compliance_score"] == 95.0 and plans["BC-16"]["risk_grade"] == "WARN"
    assert all(0.0 <= p["compliance_score"] <= 100.0 for p in d["plans"])
    assert s["overall_portfolio_resilience_score"] == round(sum(p["compliance_score"] for p in d["plans"]) / 19, 1)
    assert s["plans_passing"] + s["plans_warning"] + s["plans_failing"] == 19
    assert s["risk_grade"] == "FAIL"
    assert {f["code"] for f in d["findings"]} <= ALL_CODES
    assert d["remediation_plan"] and d["remediation_plan"][0]["severity"] == "CRITICAL"
    assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
    cites = " ".join(x["citation"] for x in d["references"])
    for want in ("ISO 22301", "NIST SP 800-34", "FCD-1", "DORA"):
        assert want in cites
    assert {g["mef_tier"] for g in d["by_mef_tier"]} == {"TIER_1_MEF", "TIER_2_CRITICAL", "TIER_3_SUPPORT"}


def test_critical_high_medium_findings(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "BC-01") == {}
    assert _codes(d, "BC-02") == {"tier1_mef_rto_breach": "CRITICAL"}
    assert _codes(d, "BC-03") == {"tier1_mef_exercise_missing_or_failed": "CRITICAL"}
    assert _codes(d, "BC-04") == {"tier1_mef_exercise_missing_or_failed": "CRITICAL"}
    assert _codes(d, "BC-05") == {"tier1_mef_alternate_site_not_ready": "CRITICAL"}
    assert _codes(d, "BC-06") == {"rto_breach": "HIGH"}
    assert _codes(d, "BC-07") == {"rpo_breach": "HIGH"}
    assert _codes(d, "BC-08") == {"exercise_overdue": "HIGH"}
    assert _codes(d, "BC-09") == {}
    assert _codes(d, "BC-10") == {"bia_missing_or_overdue": "HIGH"}
    assert _codes(d, "BC-11") == {"bia_missing_or_overdue": "HIGH"}
    assert _codes(d, "BC-12") == {}
    assert _codes(d, "BC-13") == {"succession_order_missing": "HIGH"}
    assert _codes(d, "BC-14") == {}
    assert _codes(d, "BC-15") == {"vendor_sla_unaligned": "HIGH"}
    assert _codes(d, "BC-16") == {"comms_tree_untested": "MEDIUM"}
    assert _codes(d, "BC-17") == {"alternate_site_not_ready_non_tier1": "MEDIUM"}
    assert _codes(d, "BC-18") == {"tier1_mef_tabletop_only": "MEDIUM"}
    sev = [f["severity"] for f in d["findings"]]
    assert sev == sorted(sev, key={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get)


def test_query_filters(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    d = _get(client, framework_tier="dora_critical")
    assert d["framework_tier_filter"] == "DORA_CRITICAL"
    assert [p["plan_code"] for p in d["plans"]] == ["BC-19"]
    d = _get(client, mef_tier="TIER_1_MEF")
    assert d["summary"]["total_plans"] == 6 and all(p["mef_tier"] == "TIER_1_MEF" for p in d["plans"])
    d = _get(client, status="fail")
    assert d["status_filter"] == "FAIL" and d["plans"]
    assert all(p["risk_grade"] == "FAIL" for p in d["plans"])
    assert {f["plan_code"] for f in d["findings"]} <= {p["plan_code"] for p in d["plans"]}
    d = _get(client, status="PASS")
    assert all(p["risk_grade"] == "PASS" for p in d["plans"]) and d["findings"] == []
    d = _get(client, sla_breach_only="1")
    assert d["sla_breach_only_filter"] is True
    assert sorted(p["plan_code"] for p in d["plans"]) == ["BC-02", "BC-06", "BC-07"]
    d = _get(client, sla_breach_only="0")
    assert d["summary"]["total_plans"] == 19
    d = _get(client, contract_id=4242)
    assert [p["plan_code"] for p in d["plans"]] == ["BC-19"]
    d = _get(client, framework_tier="bogus", mef_tier="bogus", status="bogus")
    assert d["summary"]["total_plans"] == 19


def test_markdown_output(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _seed_portfolio(c)
    client = TestClient(fastapi_app)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        body = r.text
        assert body.startswith("# Executive Business Continuity")
        for h in ("## Summary", "## By Framework Tier", "## By MEF Tier", "## Continuity Plans", "## Findings", "## Remediation Checklist", "## References"):
            assert h in body
        assert "BC-02" in body and "tier1_mef_rto_breach" in body
        assert BANNED not in body.lower()
    r = client.get(URL, params={"format": "md", "status": "PASS"})
    assert "tier1_mef_rto_breach" not in r.text


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v390", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_demo_seed_idempotent_and_scrubbed(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed()
    assert "seed_390_bcp_coop_resilience_demo(s, org, A)" in inspect.getsource(mod.main)
    src = inspect.getsource(mod.seed_390_bcp_coop_resilience_demo)
    assert BANNED not in src.lower()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE fin_customer_contracts (id INTEGER PRIMARY KEY, name TEXT)")
        c.executemany("INSERT INTO fin_customer_contracts(id, name) VALUES(?, ?)", [(1, "Demo A"), (2, "Demo B")])
        c.commit()
        c.close()
        s = mod.Seeder(db)
        mod.seed_390_bcp_coop_resilience_demo(s, 1, {})
        mod.seed_390_bcp_coop_resilience_demo(s, 1, {})
        s.db.commit()
        rows = s.db.execute("SELECT plan_code, plan_name, notes FROM k_bcp_coop_plans ORDER BY plan_code").fetchall()
        assert len(rows) == 6
        names = {r[1] for r in rows}
        assert names == {
            "Federal Emergency Dispatch MEF COOP Plan", "Defense Logistics ERP Continuity Plan",
            "Enterprise Payment Clearing DORA Plan", "Cloud Identity & SSO Failover Plan",
            "Corporate Payroll & Finance Continuity Plan", "Regional Field Operations Plan",
        }
        for r in rows:
            assert BANNED not in " ".join(str(x) for x in r).lower()
        s.db.close()


def test_registered_in_apispec_and_sources_scrubbed():
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert key in apispec.SINGLE_OBJECTS
    for rel in ("app/p4/kcontracts.py", "tests/test_v390_bcp_coop_resilience_audit.py"):
        txt = (ROOT / rel).read_text()
        if rel.endswith("kcontracts.py"):
            start = txt.index("BCP_COOP_SCHEMA = ")
            txt = txt[start:]
        assert BANNED not in txt.lower(), rel
