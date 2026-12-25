"""Tests for v21.90 Enterprise Cloud FinOps FOCUS v1.1 / Unit-Economics, Idle-Resource Waste, Commitment Utilization (RI/SP) & Multi-Cloud Cost-Anomaly Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2190_finops_focus_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
from public_scrub import find_terms  # noqa: E402

URL = "/api/v1/contracts/finops-focus-v11-commitment-waste-anomaly-audit"
TABLE = "k_finops_focus_v11_governance"
BANNED = "c" + "ov"
MARKER = "# ---------------- v21.90 enterprise cloud FinOps FOCUS v1.1"
COLUMNS = (
    "id", "org_id", "finops_code", "account_name", "cloud_provider", "focus_schema_version",
    "monthly_billed_usd", "monthly_budget_usd", "monthly_effective_cost_usd", "idle_waste_usd",
    "untagged_spend_pct", "commitment_utilization_pct", "commitment_ratio_pct", "open_cost_anomalies",
    "anomaly_alerting_enabled", "chargeback_showback_active", "unit_economics_kpi_defined",
    "last_rightsizing_date", "notes", "created_at",
)
SUMMARY_KEYS = (
    "total_accounts", "critical_findings", "high_findings", "medium_findings", "compliant_accounts",
    "total_monthly_billed_usd", "total_monthly_budget_usd", "total_idle_waste_usd",
    "budget_overrun_accounts", "high_waste_accounts", "untagged_spend_breaches",
    "low_commitment_utilization_accounts", "open_anomaly_accounts", "estimated_annual_savings_usd",
    "finops_maturity_score_pct", "overall_status",
)
FRAMEWORK_REFS = [
    "FinOps Foundation FOCUS v1.1 Specification",
    "FinOps Framework 2024 (Inform / Optimize / Operate)",
    "OMB TBM (Technology Business Management) Taxonomy",
    "Cloud Unit Economics & Commitment-Based Discounts (RI/SP/CUD)",
]
SEED_CODES = ["FIN-01", "FIN-02", "FIN-03", "FIN-04", "FIN-05", "FIN-06"]
INSERT_COLS = (
    "org_id", "finops_code", "account_name", "cloud_provider", "focus_schema_version",
    "monthly_billed_usd", "monthly_budget_usd", "monthly_effective_cost_usd", "idle_waste_usd",
    "untagged_spend_pct", "commitment_utilization_pct", "commitment_ratio_pct", "open_cost_anomalies",
    "anomaly_alerting_enabled", "chargeback_showback_active", "unit_economics_kpi_defined",
    "last_rightsizing_date", "notes",
)
INSERT_SQL = (
    "INSERT INTO k_finops_focus_v11_governance(" + ", ".join(INSERT_COLS) + ") VALUES("
    + ",".join("?" for _ in INSERT_COLS) + ")"
)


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
    kcontracts.ensure_finops_focus_v11_governance_table()
    c.execute("DELETE FROM k_finops_focus_v11_governance")


def _acct(c, code, name="Generic Cloud Account", **kw):
    row = dict(
        org_id=1, finops_code=code, account_name=name, cloud_provider="aws", focus_schema_version="1.1",
        monthly_billed_usd=10000.0, monthly_budget_usd=12000.0, monthly_effective_cost_usd=8000.0,
        idle_waste_usd=200.0, untagged_spend_pct=3.0, commitment_utilization_pct=95.0,
        commitment_ratio_pct=70.0, open_cost_anomalies=0, anomaly_alerting_enabled=1,
        chargeback_showback_active=1, unit_economics_kpi_defined=1, last_rightsizing_date=_ago(10), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(a for a in d["accounts"] if a["finops_code"] == code)


def _rules(a):
    return {f["rule_id"] for f in a["findings"]}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2190_finops", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows(runs=2):
    mod = _load_seed()
    td = tempfile.TemporaryDirectory()
    db = os.path.join(td.name, "demo.db")
    sqlite3.connect(db).close()
    s = mod.Seeder(db)
    for _ in range(runs):
        mod.seed_2190_finops_focus_v11_governance_demo(s, 1, {})
    s.db.commit()
    rows = [dict(r) for r in s.db.execute("SELECT * FROM k_finops_focus_v11_governance ORDER BY finops_code").fetchall()]
    s.db.close()
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    return mod, rows, td


def test_empty_org_baseline(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_finops_focus_v11_governance_table()
        c.execute("DROP TABLE IF EXISTS k_finops_focus_v11_governance")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_accounts"] == 0 and s["overall_status"] == "pass"
    assert s["finops_maturity_score_pct"] == 0.0 and s["estimated_annual_savings_usd"] == 0
    assert all(s[k] == 0 for k in SUMMARY_KEYS if k != "overall_status")
    assert d["accounts"] == [] and d["findings"] == []
    assert d["framework_refs"] == FRAMEWORK_REFS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_finops_focus_v11_governance)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\n# ")]
    assert "ensure_finops_focus_v11_governance_table()" in mig
    block = src[src.index(MARKER):]
    assert 'f"SELECT' not in block and 'f"INSERT' not in block and 'f"CREATE' not in block
    assert "WHERE org_id = ?" in block
    assert "date.today()" in block and "utcnow" not in block


def test_compliant_focus_v11_account(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "OK-AWS")
        _acct(c, "OK-GCP", cloud_provider="gcp", commitment_utilization_pct=98.0, commitment_ratio_pct=85.0)
        _acct(c, "OK-EDGE", last_rightsizing_date=_ago(90), monthly_billed_usd=12000.0)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_accounts"] == 3 and s["compliant_accounts"] == 3
    assert s["critical_findings"] == 0 and s["high_findings"] == 0 and s["medium_findings"] == 0
    assert s["overall_status"] == "pass" and d["findings"] == []
    assert s["finops_maturity_score_pct"] == 100.0
    for code in ("OK-AWS", "OK-GCP", "OK-EDGE"):
        a = _one(d, code)
        assert a["status"] == "pass" and a["severity"] == "none" and a["findings"] == []
    assert _one(d, "OK-EDGE")["stale_rightsizing"] is False
    assert _one(d, "OK-EDGE")["budget_variance_pct"] == 0.0
    assert _one(d, "OK-AWS")["budget_variance_pct"] == round(-2000.0 / 12000.0 * 100.0, 2)
    assert _one(d, "OK-AWS")["idle_waste_pct"] == 2.0


def test_budget_overrun_and_idle_waste_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "OVER", monthly_billed_usd=13000.0, monthly_budget_usd=10000.0)
        _acct(c, "WASTE", monthly_billed_usd=10000.0, idle_waste_usd=2000.0)
        _acct(c, "MILD", monthly_billed_usd=11000.0, monthly_budget_usd=10000.0)
        _acct(c, "EDGE15", monthly_billed_usd=11500.0, monthly_budget_usd=10000.0)
    d = _get(TestClient(fastapi_app))
    o = _one(d, "OVER")
    assert o["status"] == "fail" and o["severity"] == "critical"
    assert "FINOPS-CRIT-BUDGET-OVERRUN" in _rules(o)
    assert "FINOPS-HIGH-OVER-BUDGET" not in _rules(o)
    assert o["budget_variance_pct"] == 30.0
    w = _one(d, "WASTE")
    assert w["status"] == "fail" and "FINOPS-CRIT-IDLE-WASTE" in _rules(w)
    assert w["idle_waste_pct"] == 20.0 and w["high_idle_waste"] is True
    m = _one(d, "MILD")
    assert _rules(m) == {"FINOPS-HIGH-OVER-BUDGET"} and m["severity"] == "high" and m["status"] == "warn"
    e = _one(d, "EDGE15")
    assert _rules(e) == {"FINOPS-HIGH-OVER-BUDGET"}
    s = d["summary"]
    assert s["overall_status"] == "fail"
    assert s["budget_overrun_accounts"] == 3 and s["high_waste_accounts"] == 1
    assert s["critical_findings"] == 2 and s["high_findings"] == 2
    for f in d["findings"]:
        assert set(f) == {"finops_code", "rule_id", "severity", "message", "framework_ref"}
        assert f["framework_ref"] in FRAMEWORK_REFS


def test_open_anomaly_alerting_disabled_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "NOALERT", open_cost_anomalies=3, anomaly_alerting_enabled=0)
        _acct(c, "ALERTED", open_cost_anomalies=2, anomaly_alerting_enabled=1)
    d = _get(TestClient(fastapi_app))
    n = _one(d, "NOALERT")
    assert n["status"] == "fail" and n["severity"] == "critical"
    assert _rules(n) == {"FINOPS-CRIT-ANOMALY-ALERTING-OFF"}
    a = _one(d, "ALERTED")
    assert _rules(a) == {"FINOPS-MED-OPEN-ANOMALIES"} and a["severity"] == "medium" and a["status"] == "warn"
    s = d["summary"]
    assert s["open_anomaly_accounts"] == 2 and s["overall_status"] == "fail"


def test_untagged_low_utilization_and_legacy_schema_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "UNTAG", untagged_spend_pct=25.5)
        _acct(c, "LOWUTIL", commitment_utilization_pct=68.0)
        _acct(c, "LEGACY", focus_schema_version="1.0", cloud_provider="on_prem_private")
        _acct(c, "BOUND", untagged_spend_pct=15.0, commitment_utilization_pct=80.0)
    d = _get(TestClient(fastapi_app))
    assert _rules(_one(d, "UNTAG")) == {"FINOPS-HIGH-UNTAGGED-SPEND"}
    assert _rules(_one(d, "LOWUTIL")) == {"FINOPS-HIGH-LOW-COMMITMENT-UTILIZATION"}
    lg = _one(d, "LEGACY")
    assert _rules(lg) == {"FINOPS-HIGH-STALE-FOCUS-SCHEMA"} and lg["severity"] == "high" and lg["status"] == "warn"
    assert _one(d, "BOUND")["status"] == "pass"
    s = d["summary"]
    assert s["untagged_spend_breaches"] == 1 and s["low_commitment_utilization_accounts"] == 1
    assert s["high_findings"] == 3 and s["overall_status"] == "warn"


def test_showback_unit_economics_and_stale_rightsizing_medium(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "NOSHOW", chargeback_showback_active=0)
        _acct(c, "NOKPI", unit_economics_kpi_defined=0)
        _acct(c, "STALE", last_rightsizing_date=_ago(91))
        _acct(c, "EMPTY", last_rightsizing_date="")
    d = _get(TestClient(fastapi_app))
    assert _rules(_one(d, "NOSHOW")) == {"FINOPS-MED-NO-CHARGEBACK-SHOWBACK"}
    assert _rules(_one(d, "NOKPI")) == {"FINOPS-MED-NO-UNIT-ECONOMICS-KPI"}
    st = _one(d, "STALE")
    assert _rules(st) == {"FINOPS-MED-STALE-RIGHTSIZING"} and st["rightsizing_age_days"] == 91
    assert st["severity"] == "medium" and st["status"] == "warn"
    assert _rules(_one(d, "EMPTY")) == {"FINOPS-MED-STALE-RIGHTSIZING"}
    s = d["summary"]
    assert s["medium_findings"] == 4 and s["compliant_accounts"] == 0
    assert s["overall_status"] == "warn"


def test_annual_savings_and_total_spend_rollup_math(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _acct(c, "A", monthly_billed_usd=1000.50, monthly_budget_usd=2000.0, idle_waste_usd=100.25)
        _acct(c, "B", monthly_billed_usd=2500.25, monthly_budget_usd=3000.0, idle_waste_usd=50.00)
        _acct(c, "C", monthly_billed_usd=4000.00, monthly_budget_usd=3500.0, idle_waste_usd=1200.00)
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_monthly_billed_usd"] == 7500.75
    assert s["total_monthly_budget_usd"] == 8500.0
    assert s["total_idle_waste_usd"] == 1350.25
    assert s["estimated_annual_savings_usd"] == round(1350.25 * 12, 2)
    assert s["high_waste_accounts"] == 1 and s["budget_overrun_accounts"] == 1
    assert s["compliant_accounts"] == 2
    assert s["finops_maturity_score_pct"] == round(2 / 3 * 100.0, 2)
    assert _one(d, "C")["idle_waste_pct"] == 30.0


def test_strict_org_id_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _acct(c, "ORG1")
        _acct(c, "ORG2-A", org_id=2, open_cost_anomalies=1, anomaly_alerting_enabled=0)
        _acct(c, "ORG2-B", org_id=2, untagged_spend_pct=40.0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [a["finops_code"] for a in d1["accounts"]] == ["ORG1"]
    assert d1["summary"]["overall_status"] == "pass" and d1["org_id"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert [a["finops_code"] for a in d2["accounts"]] == ["ORG2-A", "ORG2-B"]
    assert all(a["org_id"] == 2 for a in d2["accounts"])
    assert d2["summary"]["overall_status"] == "fail"
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["accounts"] == [] and d3["summary"]["total_accounts"] == 0
    assert kcontracts.build_finops_focus_v11_commitment_waste_anomaly_audit(org_id=None)["accounts"] == []
    assert kcontracts.build_finops_focus_v11_commitment_waste_anomaly_audit(org_id="2")["summary"]["total_accounts"] == 2


def test_demo_seeder_idempotent_and_findings_mix(monkeypatch):
    _auth(monkeypatch)
    mod, rows, td = _seed_demo_rows(runs=3)
    with td:
        assert [r["finops_code"] for r in rows] == SEED_CODES
        main_src = inspect.getsource(mod.main)
        assert "seed_2190_finops_focus_v11_governance_demo(s, org, A)" in main_src
    d = _get(TestClient(fastapi_app))
    assert [a["finops_code"] for a in d["accounts"]] == SEED_CODES
    assert _one(d, "FIN-01")["status"] == "pass" and _one(d, "FIN-01")["cloud_provider"] == "aws"
    assert _one(d, "FIN-02")["status"] == "pass" and _one(d, "FIN-02")["cloud_provider"] == "gcp"
    f3 = _one(d, "FIN-03")
    assert f3["status"] == "fail"
    assert {"FINOPS-CRIT-BUDGET-OVERRUN", "FINOPS-CRIT-IDLE-WASTE"} <= _rules(f3)
    assert f3["budget_variance_pct"] == 30.0 and f3["idle_waste_pct"] == 25.0
    f4 = _one(d, "FIN-04")
    assert f4["status"] == "fail" and _rules(f4) == {"FINOPS-CRIT-ANOMALY-ALERTING-OFF"}
    f5 = _one(d, "FIN-05")
    assert f5["severity"] == "high"
    assert _rules(f5) == {"FINOPS-HIGH-UNTAGGED-SPEND", "FINOPS-HIGH-LOW-COMMITMENT-UTILIZATION", "FINOPS-HIGH-STALE-FOCUS-SCHEMA"}
    assert f5["untagged_spend_pct"] > 25.0 and f5["commitment_utilization_pct"] == 68.0
    f6 = _one(d, "FIN-06")
    assert f6["severity"] == "medium"
    assert _rules(f6) == {"FINOPS-MED-NO-UNIT-ECONOMICS-KPI", "FINOPS-MED-STALE-RIGHTSIZING"}
    assert f6["rightsizing_age_days"] == 130
    s = d["summary"]
    assert s["total_accounts"] == 6 and s["compliant_accounts"] == 2
    assert s["critical_findings"] == 3 and s["high_findings"] == 3 and s["medium_findings"] == 2
    assert s["overall_status"] == "fail"
    assert s["budget_overrun_accounts"] == 1 and s["high_waste_accounts"] == 1
    assert s["untagged_spend_breaches"] == 1 and s["low_commitment_utilization_accounts"] == 1
    assert s["open_anomaly_accounts"] == 1
    idle = 1800.0 + 900.0 + 39000.0 + 1200.0 + 3500.0 + 1400.0
    assert s["total_idle_waste_usd"] == idle
    assert s["estimated_annual_savings_usd"] == round(idle * 12, 2)
    assert s["total_monthly_billed_usd"] == 82000.0 + 46500.0 + 156000.0 + 31000.0 + 54000.0 + 18500.0
    assert s["finops_maturity_score_pct"] == round(2 / 6 * 100.0, 2)


def test_apispec_and_openapi_registration(monkeypatch):
    _auth(monkeypatch)
    d = _get(TestClient(fastapi_app))
    assert d["framework_refs"] == FRAMEWORK_REFS
    key = ("GET", URL)
    assert key in apispec.PUBLIC
    assert apispec.PUBLIC[key]["scope"] == "compliance:read"
    assert apispec.PUBLIC[key]["kind"] == "object"
    assert key in apispec.SINGLE_OBJECTS
    assert key in apispec._EXTRA_TREES
    spec_src = (ROOT / "app/p4/apispec.py").read_text()
    assert spec_src.count("SINGLE_OBJECTS = ") == 1
    assert "finops-focus-v11-commitment-waste-anomaly-audit" in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert "finops-focus-v11-commitment-waste-anomaly-audit" in (ROOT / "docs/api/README.md").read_text()
    txt = (ROOT / "app/p4/kcontracts.py").read_text()
    txt = txt[txt.index(MARKER):]
    seed_src = (ROOT / "scripts/seed_full_demo.py").read_text()
    seed_src = seed_src[seed_src.index("def seed_2190_finops_focus_v11_governance_demo"):seed_src.index("\ndef main(argv=None):")]
    spec_lines = "\n".join(l for l in spec_src.splitlines()
                            if "contracts/finops-focus-v11-commitment-waste-anomaly-audit" in l and not l.startswith("SINGLE_OBJECTS"))
    test_src = Path(__file__).read_text()
    for blob in (txt, seed_src, spec_lines, test_src):
        assert not find_terms(blob), find_terms(blob)
        assert BANNED not in blob.lower()
