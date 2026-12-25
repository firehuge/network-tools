"""Tests for v3.50 Enterprise & GovCon AI Governance, NIST AI RMF 1.0, OMB M-24-10 Impact Assessment, ISO/IEC 42001, CUI Zero-Data-Retention, Red-Team & Shadow-AI Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v350_ai_gov_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

URL = "/api/v1/contracts/ai-governance-rmf-audit"
ROOT = Path(__file__).resolve().parent.parent
BANNED = "c" + "ov"
ALL_CODES = {
    "cui_pii_training_exposure_critical", "shadow_ai_unapproved_deployment", "omb_m24_10_ai_impact_assessment_missing",
    "human_oversight_override_missing", "red_team_adversarial_test_overdue", "bias_drift_evaluation_failed",
    "model_card_aibom_missing", "omb_ai_inventory_unregistered",
}


def _auth(monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _days_ago(n):
    return (dt.date.today() - dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_ai_governance_table()
    c.execute("DELETE FROM k_ai_governance_systems")
    c.execute("CREATE TABLE IF NOT EXISTS fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT, kind TEXT, start TEXT, end_date TEXT, value REAL, status TEXT DEFAULT 'Active', notes TEXT, created TEXT)")
    cols = {r[1] for r in c.execute("PRAGMA table_info(fin_customer_contracts)").fetchall()}
    if "contract_no" not in cols:
        c.execute("ALTER TABLE fin_customer_contracts ADD COLUMN contract_no TEXT")
    for cid, no, name in ((901, "DEMO-C-901", "Demo Data Center Refresh"), (902, "DEMO-C-902", "Demo Edge Network Upgrade"), (903, "DEMO-C-903", "Demo Facility Security")):
        c.execute("INSERT OR REPLACE INTO fin_customer_contracts(id, org_id, name, contract_no, status) VALUES(?, 1, ?, ?, 'Active')", (cid, name, no))


def _system(c, code, name, cid=901, **kw):
    row = dict(
        org_id=1, contract_id=cid, system_code=code, system_name=name, model_provider="SELF_HOSTED_LLM",
        risk_tier="LIMITED", approval_status="APPROVED", processes_cui_or_pii=0, zero_data_retention_enforced=1,
        ai_impact_assessment_done=1, human_oversight_enabled=1, bias_drift_eval_passed=1, last_red_team_date=_days_ago(30),
        model_card_published=1, omb_inventory_registered=1, annual_spend_usd=10000.0, notes="",
        created_at=dt.datetime.now().replace(microsecond=0).isoformat(),
    )
    row.update(kw)
    cols = list(row)
    c.execute(f"INSERT INTO k_ai_governance_systems({', '.join(cols)}) VALUES({', '.join('?' for _ in cols)})", tuple(row[k] for k in cols))


def _seed_portfolio(c):
    _reset(c)
    _system(c, "AG-01", "Clean High Impact Copilot", 901, risk_tier="HIGH_IMPACT", processes_cui_or_pii=1, annual_spend_usd=100000.0)
    _system(c, "AG-02", "CUI Without Retention", 901, processes_cui_or_pii=1, zero_data_retention_enforced=0, annual_spend_usd=20000.0)
    _system(c, "AG-03", "Shadow Web Assistant", 902, approval_status="SHADOW_UNAPPROVED", annual_spend_usd=3000.0)
    _system(c, "AG-04", "High Impact No Assessment", 902, risk_tier="HIGH_IMPACT", ai_impact_assessment_done=0, annual_spend_usd=40000.0)
    _system(c, "AG-05", "Rights Classifier No Oversight", 903, risk_tier="RIGHTS_IMPACTING", human_oversight_enabled=0, annual_spend_usd=50000.0)
    _system(c, "AG-06", "Safety Model Stale Red Team", 903, risk_tier="SAFETY_IMPACTING", last_red_team_date=_days_ago(181), annual_spend_usd=60000.0)
    _system(c, "AG-07", "High Impact Missing Red Team", None, risk_tier="HIGH_IMPACT", last_red_team_date=None, annual_spend_usd=7000.0)
    _system(c, "AG-08", "Failed Bias Evaluation", None, bias_drift_eval_passed=0, annual_spend_usd=8000.0)
    _system(c, "AG-09", "No Model Card", 901, model_card_published=0, annual_spend_usd=9000.0)
    _system(c, "AG-10", "Contract Not In Inventory", 902, omb_inventory_registered=0, annual_spend_usd=11000.0)
    _system(c, "AG-11", "Enterprise Not In Inventory", None, omb_inventory_registered=0, annual_spend_usd=12000.0)
    _system(c, "AG-12", "Retired Broken Legacy Model", 903, risk_tier="SAFETY_IMPACTING", approval_status="RETIRED",
            processes_cui_or_pii=1, zero_data_retention_enforced=0, ai_impact_assessment_done=0, human_oversight_enabled=0,
            bias_drift_eval_passed=0, last_red_team_date=None, model_card_published=0, omb_inventory_registered=0, annual_spend_usd=5000.0)
    _system(c, "AG-13", "Red Team Exactly 180 Days", 901, risk_tier="HIGH_IMPACT", last_red_team_date=_days_ago(180), annual_spend_usd=13000.0)
    _system(c, "AG-14", "Limited Missing Assessment", None, risk_tier="LIMITED", ai_impact_assessment_done=0, last_red_team_date=None,
            human_oversight_enabled=0, annual_spend_usd=1000.0)


def _by_system(d):
    out = {}
    for f in d["findings"]:
        out.setdefault(f["system_code"], set()).add(f["code"])
    return out


def test_all_eight_finding_types_summary_and_markdown(monkeypatch):
    seen = _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        r = cl.get(URL)
        assert r.status_code == 200
        assert seen and seen[-1] == "compliance:read"
        d = r.json()
        for key in ("summary", "by_risk_tier", "by_contract", "systems", "findings", "remediation_plan", "references"):
            assert key in d
        bs = _by_system(d)
        assert {f["code"] for f in d["findings"]} == ALL_CODES
        assert "AG-01" not in bs
        assert bs["AG-02"] == {"cui_pii_training_exposure_critical"}
        assert bs["AG-03"] == {"shadow_ai_unapproved_deployment"}
        assert bs["AG-04"] == {"omb_m24_10_ai_impact_assessment_missing"}
        assert bs["AG-05"] == {"human_oversight_override_missing"}
        assert bs["AG-06"] == {"red_team_adversarial_test_overdue"}
        assert bs["AG-07"] == {"red_team_adversarial_test_overdue"}
        assert bs["AG-08"] == {"bias_drift_evaluation_failed"}
        assert bs["AG-09"] == {"model_card_aibom_missing"}
        assert bs["AG-10"] == {"omb_ai_inventory_unregistered"}
        assert "AG-11" not in bs  # enterprise-wide systems are not required in the contract AI inventory
        assert "AG-12" not in bs  # retired systems are skipped
        assert "AG-13" not in bs  # exactly 180 days is not overdue
        assert "AG-14" not in bs  # limited tier: no AIA or red-team requirement; oversight only for safety/rights
        sev = {f["code"]: f["severity"] for f in d["findings"]}
        assert sev["cui_pii_training_exposure_critical"] == sev["shadow_ai_unapproved_deployment"] == sev["omb_m24_10_ai_impact_assessment_missing"] == "CRITICAL"
        assert sev["human_oversight_override_missing"] == sev["red_team_adversarial_test_overdue"] == sev["bias_drift_evaluation_failed"] == "HIGH"
        assert sev["model_card_aibom_missing"] == sev["omb_ai_inventory_unregistered"] == "MEDIUM"
        s = d["summary"]
        assert s["critical_findings"] == 3 and s["high_findings"] == 4 and s["medium_findings"] == 2 and s["low_findings"] == 0
        assert s["score"] == max(0.0, round(100 - 20 * 3 - 10 * 4 - 4 * 2, 1)) == 0.0 and s["risk_level"].startswith("Critical")
        assert s["total_systems"] == 14 and s["active_systems"] == 13 and s["retired_systems"] == 1
        assert s["shadow_ai_count"] == 1
        assert s["high_risk_systems"] == 6
        cites = " ".join(x["citation"] + " " + x["title"] for x in d["references"])
        for want in ("NIST AI RMF 1.0", "AI 100-1", "M-24-10", "ISO/IEC 42001", "DoD Responsible AI"):
            assert want in cites
        assert [x["priority"] for x in d["remediation_plan"]] == list(range(1, len(d["remediation_plan"]) + 1))
        assert {x["code"] for x in d["remediation_plan"]} == ALL_CODES
        tiers = [g["risk_tier"] for g in d["by_risk_tier"]]
        assert tiers == sorted(tiers, key=lambda t: ["SAFETY_IMPACTING", "RIGHTS_IMPACTING", "HIGH_IMPACT", "LIMITED", "MINIMAL"].index(t))
        retired = [x for x in d["systems"] if x["system_code"] == "AG-12"][0]
        assert retired["retired"] is True and retired["finding_codes"] == []

        for fmt in ("md", "markdown"):
            m = cl.get(URL, params={"format": fmt})
            assert m.status_code == 200
            assert m.headers["content-type"].startswith("text/markdown")
            assert m.text.startswith("# Executive AI Governance, NIST AI RMF & OMB M-24-10 Compliance Audit")
            for code in ALL_CODES:
                assert code in m.text
            assert "AG-12" in m.text
            assert BANNED not in m.text.lower()
        assert BANNED not in r.text.lower()


def test_retired_exclusion_and_counts(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _system(c, "RT-01", "Retired Shadow", None, approval_status="RETIRED", risk_tier="HIGH_IMPACT", processes_cui_or_pii=1,
                    zero_data_retention_enforced=0, ai_impact_assessment_done=0, bias_drift_eval_passed=0, model_card_published=0)
        d = cl.get(URL).json()
        s = d["summary"]
        assert d["findings"] == [] and d["remediation_plan"] == []
        assert s["total_systems"] == 1 and s["active_systems"] == 0 and s["retired_systems"] == 1
        assert s["shadow_ai_count"] == 0 and s["high_risk_systems"] == 0 and s["cui_pii_systems"] == 0
        assert s["aia_compliant_pct"] == 100.0 and s["score"] == 100.0 and s["grade"] == "A" and s["risk_level"] == "Low"


def test_aia_pct_and_spend_math(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            _system(c, "M-01", "Assessed", 901, annual_spend_usd=1000.50)
            _system(c, "M-02", "Assessed Two", 902, annual_spend_usd=2000.25)
            _system(c, "M-03", "Not Assessed", None, risk_tier="HIGH_IMPACT", ai_impact_assessment_done=0, annual_spend_usd=3000.00)
            _system(c, "M-04", "Retired Not Assessed", None, approval_status="retired", ai_impact_assessment_done=0, annual_spend_usd=500.00)
        s = cl.get(URL).json()["summary"]
        assert s["total_systems"] == 4 and s["active_systems"] == 3 and s["retired_systems"] == 1
        assert s["aia_compliant_pct"] == round(100.0 * 2 / 3, 1)
        assert s["total_annual_spend_usd"] == 6500.75
        d = cl.get(URL, params={"contract_id": 901}).json()
        assert d["summary"]["total_annual_spend_usd"] == 1000.50


def test_filters(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _seed_portfolio(c)
        d = cl.get(URL, params={"contract_id": 901}).json()
        assert d["contract_id_filter"] == 901
        assert {x["system_code"] for x in d["systems"]} == {"AG-01", "AG-02", "AG-09", "AG-13"}
        d = cl.get(URL, params={"risk_tier": "safety_impacting"}).json()
        assert d["risk_tier_filter"] == "SAFETY_IMPACTING"
        assert {x["system_code"] for x in d["systems"]} == {"AG-06", "AG-12"}
        d = cl.get(URL, params={"risk_tier": "Rights_Impacting"}).json()
        assert {x["system_code"] for x in d["systems"]} == {"AG-05"}
        d = cl.get(URL, params={"approval_status": "retired"}).json()
        assert d["approval_status_filter"] == "RETIRED"
        assert {x["system_code"] for x in d["systems"]} == {"AG-12"} and d["findings"] == []
        d = cl.get(URL, params={"approval_status": "shadow_unapproved"}).json()
        assert {x["system_code"] for x in d["systems"]} == {"AG-03"}
        d = cl.get(URL, params={"approval_status": "conditional"}).json()
        assert d["systems"] == []
        d = cl.get(URL, params={"risk_tier": "bogus", "approval_status": "nope", "contract_id": "abc"}).json()
        assert d["summary"]["total_systems"] == 14
        assert d["risk_tier_filter"] is None and d["approval_status_filter"] is None and d["contract_id_filter"] is None
        d = cl.get(URL, params={"contract_id": 902, "risk_tier": "limited"}).json()
        assert {x["system_code"] for x in d["systems"]} == {"AG-03", "AG-10"}


def test_zero_system_clean_state_and_lazy_table(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)
            c.execute("DROP TABLE IF EXISTS k_ai_governance_systems")
        r = cl.get(URL)
        assert r.status_code == 200
        d = r.json()
        s = d["summary"]
        assert s["total_systems"] == 0 and s["active_systems"] == 0 and s["aia_compliant_pct"] == 100.0
        assert s["total_annual_spend_usd"] == 0.0 and s["shadow_ai_count"] == 0
        assert s["score"] == 100.0 and s["grade"] == "A" and s["risk_level"] == "Low"
        assert d["findings"] == [] and d["systems"] == [] and d["remediation_plan"] == []
        assert d["by_risk_tier"] == [] and d["by_contract"] == []
        with conn() as c:
            cols = {r[1] for r in c.execute("PRAGMA table_info(k_ai_governance_systems)").fetchall()}
        assert {"id", "org_id", "contract_id", "system_code", "system_name", "model_provider", "risk_tier", "approval_status",
                "processes_cui_or_pii", "zero_data_retention_enforced", "ai_impact_assessment_done", "human_oversight_enabled",
                "bias_drift_eval_passed", "last_red_team_date", "model_card_published", "omb_inventory_registered",
                "annual_spend_usd", "notes", "created_at"} <= cols
        m = cl.get(URL, params={"format": "md"})
        assert m.status_code == 200 and "No findings." in m.text
        assert m.text.startswith("# Executive AI Governance, NIST AI RMF & OMB M-24-10 Compliance Audit")
    src = inspect.getsource(kcontracts.migrate)
    assert "AI_GOVERNANCE_SCHEMA" in src
    assert "CREATE TABLE IF NOT EXISTS k_ai_governance_systems" in kcontracts.AI_GOVERNANCE_SCHEMA
    for col in ("id INTEGER PRIMARY KEY AUTOINCREMENT", "org_id INTEGER NOT NULL", "contract_id INTEGER", "system_code TEXT NOT NULL",
                "system_name TEXT NOT NULL", "model_provider TEXT NOT NULL", "risk_tier TEXT NOT NULL",
                "approval_status TEXT NOT NULL DEFAULT 'APPROVED'", "processes_cui_or_pii INTEGER NOT NULL DEFAULT 0",
                "zero_data_retention_enforced INTEGER NOT NULL DEFAULT 1", "ai_impact_assessment_done INTEGER NOT NULL DEFAULT 1",
                "human_oversight_enabled INTEGER NOT NULL DEFAULT 1", "bias_drift_eval_passed INTEGER NOT NULL DEFAULT 1",
                "last_red_team_date TEXT", "model_card_published INTEGER NOT NULL DEFAULT 1",
                "omb_inventory_registered INTEGER NOT NULL DEFAULT 1", "annual_spend_usd REAL NOT NULL DEFAULT 0.0",
                "notes TEXT", "created_at TEXT"):
        assert col in kcontracts.AI_GOVERNANCE_SCHEMA
    spec = apispec.PUBLIC[("GET", URL)]
    assert spec["scope"] == "compliance:read" and spec["kind"] == "object"
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def _load_seed(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_seed_350_ai_governance_rmf_demo_idempotent():
    mod = _load_seed("seed_full_demo_v350")
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE fin_customer_contracts(id INTEGER PRIMARY KEY, org_id INTEGER, contract_no TEXT, name TEXT, status TEXT)")
    for i in range(1, 6):
        db.execute("INSERT INTO fin_customer_contracts(id, org_id, contract_no, name, status) VALUES(?, 1, ?, ?, 'Active')", (i, f"DEMO-C-{i}", f"Demo Contract {i}"))
    db.commit()

    class S:
        def __init__(self, d):
            self.db = d

        def has_table(self, t):
            return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

    s = S(db)
    mod.seed_350_ai_governance_rmf_demo(s, 1, {})
    n1 = db.execute("SELECT COUNT(*) FROM k_ai_governance_systems").fetchone()[0]
    mod.seed_350_ai_governance_rmf_demo(s, 1, {})
    n2 = db.execute("SELECT COUNT(*) FROM k_ai_governance_systems").fetchone()[0]
    assert n1 == 6 and n2 == 6
    rows = {r[0]: r for r in db.execute("SELECT system_code, contract_id, risk_tier, approval_status, model_provider FROM k_ai_governance_systems")}
    assert len({r[1] for r in rows.values() if r[1] is not None}) == 4
    assert sum(1 for r in rows.values() if r[1] is None) == 2
    assert rows["AI-SYS-002"][3] == "SHADOW_UNAPPROVED" and rows["AI-SYS-002"][4] == "UNSANCTIONED_WEB_AI"
    assert rows["AI-SYS-006"][3] == "RETIRED"
    blob = " ".join(str(v) for row in db.execute("SELECT * FROM k_ai_governance_systems").fetchall() for v in tuple(row)).lower()
    assert "192.168." not in blob and BANNED not in blob
    db.close()

    src = inspect.getsource(mod.main)
    assert "seed_350_ai_governance_rmf_demo(s, org, A)" in src
    prior = "seed_330_finops_cloud_cost_demo(s, org, A)" if "seed_330_finops_cloud_cost_demo(s, org, A)" in src else "seed_260_vendor_tprm_soc2_demo(s, org, A)"
    assert src.index(prior) < src.index("seed_350_ai_governance_rmf_demo(s, org, A)")


def test_seeded_demo_findings(monkeypatch):
    _auth(monkeypatch)
    mod = _load_seed("seed_full_demo_v350b")
    with TestClient(fastapi_app) as cl:
        with conn() as c:
            _reset(c)

            class S:
                db = c

                def has_table(self, t):
                    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone() is not None

            mod.seed_350_ai_governance_rmf_demo(S(), 1, {})
        d = cl.get(URL).json()
        bs = _by_system(d)
        assert d["summary"]["total_systems"] == 6 and d["summary"]["active_systems"] == 5
        assert "AI-SYS-001" not in bs
        assert bs["AI-SYS-002"] == {"cui_pii_training_exposure_critical", "shadow_ai_unapproved_deployment",
                                    "omb_m24_10_ai_impact_assessment_missing", "red_team_adversarial_test_overdue",
                                    "model_card_aibom_missing", "omb_ai_inventory_unregistered"}
        assert bs["AI-SYS-003"] == {"human_oversight_override_missing", "bias_drift_evaluation_failed", "red_team_adversarial_test_overdue"}
        assert bs["AI-SYS-004"] == {"omb_m24_10_ai_impact_assessment_missing", "red_team_adversarial_test_overdue", "omb_ai_inventory_unregistered"}
        assert "AI-SYS-005" not in bs and "AI-SYS-006" not in bs
        s = d["summary"]
        assert s["shadow_ai_count"] == 1 and s["high_risk_systems"] == 4 and s["cui_pii_systems"] == 3
        assert s["aia_compliant_pct"] == 60.0
        assert s["total_annual_spend_usd"] == 461400.0
