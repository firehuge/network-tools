"""Tests for v3.30 FinOps FOCUS 1.0 Cloud-Cost Allocation, Tagging Hygiene, Commitment Utilization (RI/SP/CUD), Idle-Waste Savings & GovCon CLIN Chargeback Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v330_finops_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, kcontracts

URL = "/api/v1/contracts/finops-cloud-cost-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
TITLE = "# Executive FinOps FOCUS Cloud-Cost, Commitment & CLIN Chargeback Audit"


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_finops_cloud_cost_table()
    c.execute("DELETE FROM k_finops_cloud_budgets")
    c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
    if "contract_no" not in cols:
        c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
    for cid, no, name in ((901, "DEMO-C-901", "Demo Data Center Refresh"), (902, "DEMO-C-902", "Demo Edge Network Upgrade"), (903, "DEMO-C-903", "Demo Facility Security")):
        c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))


def _acct(c, code, name, cid=901, provider="AWS", environment="PROD", **kw):
    row = dict(
        org_id=1, contract_id=cid, account_code=code, account_name=name, provider=provider, environment=environment,
        billing_period="2026-12", monthly_budget_usd=10000.0, actual_spend_usd=9000.0, forecast_eom_usd=9500.0,
        untagged_spend_pct=1.0, commitment_utilization_pct=95.0, idle_waste_usd=100.0, rightsizing_savings_usd=200.0,
        anomaly_spike_pct=2.0, focus_schema_compliant=1, clin_chargeback_reconciled=1, notes="",
        created_at=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute(f"INSERT INTO k_finops_cloud_budgets({', '.join(cols)}) VALUES({', '.join('?' for _ in cols)})", tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _acct(c, "FA-01", "Clean GovCloud Enclave", 901, "AWS", "GOVCLOUD")
    _acct(c, "FA-02", "Overrun Portal", 902, "AZURE", "PROD", monthly_budget_usd=10000.0, actual_spend_usd=12000.0, forecast_eom_usd=12500.0)
    _acct(c, "FA-03", "Forecast Breach Warehouse", 903, "GCP", "PROD", monthly_budget_usd=10000.0, actual_spend_usd=9800.0, forecast_eom_usd=10500.0)
    _acct(c, "FA-04", "Untagged Analytics", 901, "GCP", "STAGING", untagged_spend_pct=7.5)
    _acct(c, "FA-05", "Underused Commitments", 902, "AWS", "PROD", commitment_utilization_pct=70.0)
    _acct(c, "FA-06", "Idle Sandbox", None, "AWS", "DEV", idle_waste_usd=2600.0)
    _acct(c, "FA-07", "Idle Ratio Lab", None, "OCI", "DEV", monthly_budget_usd=5000.0, actual_spend_usd=4000.0, forecast_eom_usd=4500.0, idle_waste_usd=500.0)
    _acct(c, "FA-08", "Unreconciled ERP", 903, "OCI", "STAGING", clin_chargeback_reconciled=0)
    _acct(c, "FA-09", "Shared Unreconciled", None, "MULTI_CLOUD", "PROD", clin_chargeback_reconciled=0)
    _acct(c, "FA-10", "Anomaly Spike", 901, "AZURE", "PROD", anomaly_spike_pct=30.0)
    _acct(c, "FA-11", "Rightsizing Candidate", 902, "AWS", "PROD", rightsizing_savings_usd=1800.0)
    _acct(c, "FA-12", "No FOCUS Export", 903, "MULTI_CLOUD", "PROD", focus_schema_compliant=0)
    _acct(c, "FA-13", "Clean Shared Core", None, "MULTI_CLOUD", "PROD")


def _by_acct(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["account_code"], set()).add(f["code"])
    return out


def test_all_eight_finding_types_summary_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen[-1] == "compliance:read"
        d = r.json()
        for k in ("summary", "by_provider", "by_contract", "accounts", "findings", "remediation_plan", "references"):
            assert k in d
        s = d["summary"]
        for k in ("total_accounts", "total_monthly_budget_usd", "total_actual_spend_usd", "total_forecast_eom_usd", "budget_variance_usd",
                  "total_idle_waste_usd", "total_rightsizing_savings_usd", "total_reclaimable_savings_usd", "reclaimable_savings_pct",
                  "avg_untagged_spend_pct", "avg_commitment_utilization_pct", "critical_findings", "high_findings", "medium_findings",
                  "low_findings", "score", "grade", "risk_level"):
            assert k in s
        assert s["total_accounts"] == 13
        bv = _by_acct(d)
        assert bv["FA-02"] == {"budget_overrun_critical"}
        assert bv["FA-03"] == {"budget_forecast_breach"}
        assert bv["FA-04"] == {"focus_allocation_tagging_gap"}
        assert bv["FA-05"] == {"commitment_utilization_under_target"}
        assert bv["FA-06"] == {"idle_unattached_waste_high"}
        assert bv["FA-07"] == {"idle_unattached_waste_high"}
        assert bv["FA-08"] == {"clin_chargeback_unreconciled"}
        assert bv["FA-10"] == {"unit_cost_anomaly_spike"}
        assert bv["FA-11"] == {"rightsizing_or_focus_schema_gap"}
        assert bv["FA-12"] == {"rightsizing_or_focus_schema_gap"}
        for clean in ("FA-01", "FA-09", "FA-13"):
            assert clean not in bv, clean
        sev = {f["code"]: f["severity"] for f in d["findings"]}
        assert sev == {
            "budget_overrun_critical": "CRITICAL",
            "budget_forecast_breach": "HIGH",
            "focus_allocation_tagging_gap": "HIGH",
            "commitment_utilization_under_target": "HIGH",
            "idle_unattached_waste_high": "HIGH",
            "clin_chargeback_unreconciled": "HIGH",
            "unit_cost_anomaly_spike": "MEDIUM",
            "rightsizing_or_focus_schema_gap": "MEDIUM",
        }
        assert len(sev) == 8
        assert s["critical_findings"] == 1 and s["high_findings"] == 6 and s["medium_findings"] == 3 and s["low_findings"] == 0
        assert s["score"] == 8.0 and s["grade"] == "F"
        assert s["risk_level"].startswith("Critical")
        assert [g["provider"] for g in d["by_provider"]] == ["AWS", "AZURE", "GCP", "OCI", "MULTI_CLOUD"]
        cites = " ".join(x["citation"] for x in d["references"])
        for ref in ("FinOps Foundation Framework v2", "FOCUS 1.0", "OMB Cloud Smart / FITARA", "FAR 31.201-2"):
            assert ref in cites
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, 9))
        shared = [a for a in d["accounts"] if a["account_code"] == "FA-06"][0]
        assert shared["contract_id"] is None

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            assert m.text.startswith(TITLE)
            assert "clin_chargeback_unreconciled" in m.text
            assert BANNED not in m.text.lower()
        assert BANNED not in r.text.lower()


def test_savings_variance_and_average_math(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL).json()
        s = d["summary"]
        acc = d["accounts"]
        budget = sum(a["monthly_budget_usd"] for a in acc)
        actual = sum(a["actual_spend_usd"] for a in acc)
        idle = sum(a["idle_waste_usd"] for a in acc)
        right = sum(a["rightsizing_savings_usd"] for a in acc)
        assert s["total_monthly_budget_usd"] == round(budget, 2)
        assert s["total_actual_spend_usd"] == round(actual, 2)
        assert s["total_forecast_eom_usd"] == round(sum(a["forecast_eom_usd"] for a in acc), 2)
        assert s["budget_variance_usd"] == round(actual - budget, 2)
        assert s["total_idle_waste_usd"] == round(idle, 2)
        assert s["total_rightsizing_savings_usd"] == round(right, 2)
        assert s["total_reclaimable_savings_usd"] == round(idle + right, 2)
        assert s["reclaimable_savings_pct"] == round(100.0 * (idle + right) / actual, 1)
        assert s["avg_untagged_spend_pct"] == round(sum(a["untagged_spend_pct"] for a in acc) / len(acc), 1)
        assert s["avg_commitment_utilization_pct"] == round(sum(a["commitment_utilization_pct"] for a in acc) / len(acc), 1)
        a2 = [a for a in acc if a["account_code"] == "FA-02"][0]
        assert a2["budget_variance_usd"] == 2000.0
        assert round(sum(g["actual_spend_usd"] for g in d["by_provider"]), 2) == round(actual, 2)
        assert round(sum(g["reclaimable_savings_usd"] for g in d["by_contract"]), 2) == round(idle + right, 2)
        assert round(sum(g["budget_variance_usd"] for g in d["by_provider"]), 2) == s["budget_variance_usd"]


def test_filters(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL, params={"contract_id": 902}).json()
        assert d["contract_id_filter"] == 902
        assert {a["account_code"] for a in d["accounts"]} == {"FA-02", "FA-05", "FA-11"}
        d = cl.get(URL, params={"provider": "aws"}).json()
        assert d["provider_filter"] == "AWS"
        assert {a["account_code"] for a in d["accounts"]} == {"FA-01", "FA-05", "FA-06", "FA-11"}
        d = cl.get(URL, params={"provider": "multi-cloud"}).json()
        assert d["provider_filter"] == "MULTI_CLOUD"
        assert {a["account_code"] for a in d["accounts"]} == {"FA-09", "FA-12", "FA-13"}
        d = cl.get(URL, params={"environment": "dev"}).json()
        assert d["environment_filter"] == "DEV"
        assert {a["account_code"] for a in d["accounts"]} == {"FA-06", "FA-07"}
        d = cl.get(URL, params={"environment": "GovCloud", "provider": "AWS"}).json()
        assert d["summary"]["total_accounts"] == 1 and d["findings"] == []
        assert d["summary"]["score"] == 100.0 and d["summary"]["grade"] == "A" and d["summary"]["risk_level"] == "Low"
        d = cl.get(URL, params={"contract_id": "abc", "provider": "nope", "environment": "qa"}).json()
        assert d["summary"]["total_accounts"] == 13
        assert d["contract_id_filter"] is None and d["provider_filter"] is None and d["environment_filter"] is None


def test_boundary_rules(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _acct(c, "B-01", "Exactly 110 percent", actual_spend_usd=11000.0, forecast_eom_usd=10000.0)
            _acct(c, "B-02", "Just over 110 percent", actual_spend_usd=11000.01, forecast_eom_usd=11000.01)
            _acct(c, "B-03", "Forecast equals budget", forecast_eom_usd=10000.0)
            _acct(c, "B-04", "Untagged exactly 5", untagged_spend_pct=5.0)
            _acct(c, "B-05", "Commitment exactly 80", commitment_utilization_pct=80.0)
            _acct(c, "B-06", "Idle exactly 2500 of large spend", monthly_budget_usd=100000.0, actual_spend_usd=90000.0, forecast_eom_usd=95000.0, idle_waste_usd=2500.0)
            _acct(c, "B-07", "Idle ratio just under 10", idle_waste_usd=899.0)
            _acct(c, "B-08", "Anomaly exactly 25", anomaly_spike_pct=25.0)
            _acct(c, "B-09", "Rightsizing exactly 1500", rightsizing_savings_usd=1500.0)
            _acct(c, "B-10", "Zero budget overspend ignored", monthly_budget_usd=0.0, actual_spend_usd=5000.0, forecast_eom_usd=6000.0)
        bv = _by_acct(cl.get(URL).json())
        assert "B-01" not in bv
        assert bv["B-02"] == {"budget_overrun_critical"}
        assert "B-03" not in bv
        assert "B-04" not in bv
        assert "B-05" not in bv
        assert bv["B-06"] == {"idle_unattached_waste_high"}
        assert "B-07" not in bv
        assert bv["B-08"] == {"unit_cost_anomaly_spike"}
        assert bv["B-09"] == {"rightsizing_or_focus_schema_gap"}
        assert "B-10" not in bv


def test_zero_account_clean_state_and_lazy_table(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("DROP TABLE IF EXISTS k_finops_cloud_budgets")
        r = cl.get(URL)
        assert r.status_code == 200
        s = r.json()["summary"]
        assert s["total_accounts"] == 0 and s["total_actual_spend_usd"] == 0.0 and s["reclaimable_savings_pct"] == 0.0
        assert s["score"] == 100.0 and s["grade"] == "A" and s["risk_level"] == "Low"
        d = r.json()
        assert d["findings"] == [] and d["accounts"] == [] and d["remediation_plan"] == []
        with conn() as c:
            assert c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k_finops_cloud_budgets'").fetchone()
        m = cl.get(URL, params={"format": "md"})
        assert m.status_code == 200 and "No findings." in m.text and m.text.startswith(TITLE)
        assert BANNED not in m.text.lower()
    assert "FINOPS_CLOUD_COST_SCHEMA" in inspect.getsource(kcontracts.migrate)
    for col in ("id INTEGER PRIMARY KEY AUTOINCREMENT", "org_id INTEGER NOT NULL", "contract_id INTEGER", "account_code TEXT NOT NULL",
                "account_name TEXT NOT NULL", "provider TEXT NOT NULL", "environment TEXT NOT NULL", "billing_period TEXT NOT NULL",
                "monthly_budget_usd REAL NOT NULL DEFAULT 0.0", "actual_spend_usd REAL NOT NULL DEFAULT 0.0",
                "forecast_eom_usd REAL NOT NULL DEFAULT 0.0", "untagged_spend_pct REAL NOT NULL DEFAULT 0.0",
                "commitment_utilization_pct REAL NOT NULL DEFAULT 100.0", "idle_waste_usd REAL NOT NULL DEFAULT 0.0",
                "rightsizing_savings_usd REAL NOT NULL DEFAULT 0.0", "anomaly_spike_pct REAL NOT NULL DEFAULT 0.0",
                "focus_schema_compliant INTEGER NOT NULL DEFAULT 1", "clin_chargeback_reconciled INTEGER NOT NULL DEFAULT 1",
                "notes TEXT", "created_at TEXT"):
        assert col in kcontracts.FINOPS_CLOUD_COST_SCHEMA
    assert "CREATE TABLE IF NOT EXISTS k_finops_cloud_budgets" in kcontracts.FINOPS_CLOUD_COST_SCHEMA


def _load_seed(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _S:
    def __init__(self, d):
        self.db = d

    def has_table(self, t):
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None


def test_seed_330_finops_cloud_cost_demo_idempotent():
    mod = _load_seed("seed_full_demo_v330")
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, status TEXT)")
    for i in range(1, 6):
        db.execute("INSERT INTO fin_customer_contracts(id, org_id, contract_no, name, status) VALUES(?, 1, ?, ?, 'Active')", (i, f"DEMO-C-{i}", f"Demo Contract {i}"))
    db.commit()
    s = _S(db)
    mod.seed_330_finops_cloud_cost_demo(s, 1, {})
    mod.seed_330_finops_cloud_cost_demo(s, 1, {})
    rows = {r[0]: r for r in db.execute("SELECT account_code, contract_id, provider, environment, monthly_budget_usd, actual_spend_usd, forecast_eom_usd, untagged_spend_pct, commitment_utilization_pct, idle_waste_usd, rightsizing_savings_usd, anomaly_spike_pct, focus_schema_compliant, clin_chargeback_reconciled FROM k_finops_cloud_budgets").fetchall()}
    assert len(rows) == 6
    assert sum(1 for r in rows.values() if r[1] is None) == 2
    assert rows["FINOPS-AWS-GOV-01"][4:7] == (48000.0, 44200.0, 46800.0)
    assert rows["FINOPS-AZURE-PROD-02"][5] == 42800.0 and rows["FINOPS-AZURE-PROD-02"][13] == 0
    assert rows["FINOPS-GCP-PROD-03"][8] == 61.0 and rows["FINOPS-GCP-PROD-03"][12] == 0
    assert rows["FINOPS-AWS-DEV-04"][9] == 3850.0
    assert rows["FINOPS-OCI-STG-05"][1] is not None and rows["FINOPS-OCI-STG-05"][13] == 0
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_finops_cloud_budgets").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob and BANNED not in blob
    db.close()
    src = inspect.getsource(mod.main)
    assert "seed_330_finops_cloud_cost_demo(s, org, A)" in src
    assert src.index("seed_260_vendor_tprm_soc2_demo(s, org, A)") < src.index("seed_330_finops_cloud_cost_demo(s, org, A)")


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed("seed_full_demo_v330b")
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            mod.seed_330_finops_cloud_cost_demo(_S(c), 1, {})
        d = cl.get(URL).json()
        bv = _by_acct(d)
        assert d["summary"]["total_accounts"] == 6
        assert "FINOPS-AWS-GOV-01" not in bv
        assert bv["FINOPS-AZURE-PROD-02"] == {"budget_overrun_critical", "focus_allocation_tagging_gap", "idle_unattached_waste_high",
                                              "clin_chargeback_unreconciled", "unit_cost_anomaly_spike", "rightsizing_or_focus_schema_gap"}
        assert bv["FINOPS-GCP-PROD-03"] == {"budget_forecast_breach", "commitment_utilization_under_target", "rightsizing_or_focus_schema_gap"}
        assert bv["FINOPS-AWS-DEV-04"] == {"focus_allocation_tagging_gap", "idle_unattached_waste_high", "rightsizing_or_focus_schema_gap"}
        assert bv["FINOPS-OCI-STG-05"] == {"clin_chargeback_unreconciled", "unit_cost_anomaly_spike"}
        assert "FINOPS-MULTI-CORE-06" not in bv
        s = d["summary"]
        assert s["total_monthly_budget_usd"] == 163000.0
        assert s["total_actual_spend_usd"] == 160700.0
        assert s["budget_variance_usd"] == -2300.0
        assert s["total_idle_waste_usd"] == 10610.0
        assert s["total_rightsizing_savings_usd"] == 7100.0
        assert s["total_reclaimable_savings_usd"] == 17710.0
