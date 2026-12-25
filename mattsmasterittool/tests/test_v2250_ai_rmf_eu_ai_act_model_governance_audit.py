"""Tests for v22.50 Enterprise AI Governance, NIST AI RMF 1.0, EU AI Act High-Risk Registry, OMB M-24-10 & Model-Card Red-Team Evaluation Auditor."""
import datetime as dt
import importlib.util
import os
import sqlite3
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2250_ai_rmf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/ai-rmf-eu-ai-act-model-governance-audit"
TABLE = "k_ai_rmf_eu_ai_act_systems"
COLUMNS = (
    "id", "org_id", "system_code", "system_name", "business_owner", "risk_tier", "deployment_env",
    "model_provider", "omb_m2410_safety_impacting", "model_card_published", "human_oversight_enabled",
    "red_team_eval_date", "red_team_passed", "training_data_provenance_ok", "bias_fairness_tested",
    "incident_kill_switch_tested", "eu_ai_act_registered", "monthly_inference_calls", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_systems", "active_systems", "compliant_systems", "noncompliant_systems", "prohibited_active_systems",
    "high_risk_production_systems", "omb_m2410_safety_systems", "total_monthly_inference_calls",
    "critical_findings", "high_findings", "medium_findings", "total_findings", "governance_readiness_score",
)
FRAMEWORKS = [
    "NIST AI RMF 1.0 (AI 100-1)",
    "EU AI Act (Regulation 2024/1689) Art. 5 & Annex III",
    "OMB Memorandum M-24-10 Federal AI Governance",
    "ISO/IEC 42001:2023 AI Management System",
]
SEED_CODES = ["AIS-01", "AIS-02", "AIS-03", "AIS-04", "AIS-05", "AIS-06"]
SEV_RANK = {"critical": 0, "high": 1, "medium": 2}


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
    kcontracts.ensure_ai_rmf_eu_ai_act_systems_table()
    c.execute("DELETE FROM k_ai_rmf_eu_ai_act_systems")


def _sys(c, code, **kw):
    row = dict(
        org_id=1, system_code=code, system_name="Generic AI System " + code, business_owner="Generic Owner",
        risk_tier="high_risk", deployment_env="production", model_provider="Generic Model Provider",
        omb_m2410_safety_impacting=0, model_card_published=1, human_oversight_enabled=1,
        red_team_eval_date=_ago(30), red_team_passed=1, training_data_provenance_ok=1, bias_fairness_tested=1,
        incident_kill_switch_tested=1, eu_ai_act_registered=1, monthly_inference_calls=1000, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, code):
    return next(s for s in d["systems"] if s["system_code"] == code)


def _codes(d, system_code=None):
    return {f["code"] for f in d["findings"] if system_code is None or f["system_code"] == system_code}


def _sev(d, code):
    return {f["severity"] for f in d["findings"] if f["code"] == code}


def _load_seed():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2250_ai_rmf", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_empty_org_returns_zero_systems_and_score_100(monkeypatch):
    assert TestClient(fastapi_app).get(URL).status_code in (401, 403)
    seen = _auth(monkeypatch)
    with conn() as c:
        kcontracts.ensure_ai_rmf_eu_ai_act_systems_table()
        c.execute("DROP TABLE IF EXISTS k_ai_rmf_eu_ai_act_systems")
    d = _get(TestClient(fastapi_app))
    assert seen and seen[-1] == "compliance:read"
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["generated_at"] and d["org_id"] == 1
    s = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in s, k
    assert s["total_systems"] == 0 and s["active_systems"] == 0 and s["total_findings"] == 0
    assert s["compliant_systems"] == 0 and s["noncompliant_systems"] == 0
    assert s["governance_readiness_score"] == 100
    assert d["systems"] == [] and d["findings"] == []
    assert d["frameworks"] == FRAMEWORKS
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_ai_rmf_eu_ai_act_systems)").fetchall())
    assert cols == COLUMNS
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    mig = src[src.index("def migrate():"):]
    mig = mig[:mig.index("\ndef ")]
    assert "ensure_ai_rmf_eu_ai_act_systems_table()" in mig
    assert ("GET", URL) in apispec.SINGLE_OBJECTS


def test_compliant_production_high_risk_system(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "OK-01", monthly_inference_calls=5000)
        _sys(c, "OK-02", risk_tier="prohibited", deployment_env="retired", red_team_passed=0,
             model_card_published=0, training_data_provenance_ok=0)
        _sys(c, "OK-03", risk_tier="minimal_risk", deployment_env="staging", bias_fairness_tested=0,
             eu_ai_act_registered=0, red_team_passed=0, red_team_eval_date="")
    d = _get(TestClient(fastapi_app))
    s = d["summary"]
    assert s["total_systems"] == 3 and s["active_systems"] == 2
    assert s["compliant_systems"] == 3 and s["noncompliant_systems"] == 0
    assert s["total_findings"] == 0 and d["findings"] == []
    assert s["high_risk_production_systems"] == 1 and s["prohibited_active_systems"] == 0
    assert s["total_monthly_inference_calls"] == 7000
    assert s["governance_readiness_score"] == 100
    p = _one(d, "OK-01")
    assert p["status"] == "compliant" and p["finding_count"] == 0
    assert _one(d, "OK-02")["status"] == "compliant"


def test_active_prohibited_practice_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "PRO-01", risk_tier="prohibited", deployment_env="pilot", eu_ai_act_registered=0)
        _sys(c, "PRO-02", risk_tier="prohibited", deployment_env="retired")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "PRO-01") == {"EU_AI_ACT_PROHIBITED_PRACTICE_ACTIVE"}
    assert _sev(d, "EU_AI_ACT_PROHIBITED_PRACTICE_ACTIVE") == {"critical"}
    assert _codes(d, "PRO-02") == set()
    f = d["findings"][0]
    assert set(f) == {"code", "severity", "system_code", "system_name", "message", "remediation"}
    assert f["system_name"] == "Generic AI System PRO-01" and f["remediation"]
    s = d["summary"]
    assert s["prohibited_active_systems"] == 1 and s["critical_findings"] == 1
    assert s["governance_readiness_score"] == 82
    assert _one(d, "PRO-01")["status"] == "at_risk"


def test_missing_human_oversight_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "HO-01", human_oversight_enabled=0)
        _sys(c, "HO-02", risk_tier="limited_risk", omb_m2410_safety_impacting=1, human_oversight_enabled=0,
             eu_ai_act_registered=0)
        _sys(c, "HO-03", human_oversight_enabled=0, deployment_env="staging")
        _sys(c, "HO-04", risk_tier="limited_risk", human_oversight_enabled=0, eu_ai_act_registered=0)
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "HO-01") == {"HIGH_RISK_HUMAN_OVERSIGHT_MISSING"}
    assert _codes(d, "HO-02") == {"HIGH_RISK_HUMAN_OVERSIGHT_MISSING"}
    assert _codes(d, "HO-03") == set() and _codes(d, "HO-04") == set()
    assert _sev(d, "HIGH_RISK_HUMAN_OVERSIGHT_MISSING") == {"critical"}
    s = d["summary"]
    assert s["critical_findings"] == 2 and s["omb_m2410_safety_systems"] == 1
    assert s["governance_readiness_score"] == 64


def test_failed_red_team_eval_is_critical(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "RT-01", red_team_passed=0)
        _sys(c, "RT-02", risk_tier="minimal_risk", omb_m2410_safety_impacting=1, red_team_passed=0,
             eu_ai_act_registered=0)
        _sys(c, "RT-03", red_team_passed=0, deployment_env="pilot")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "RT-01") == {"RED_TEAM_SAFETY_EVAL_FAILED"}
    assert _codes(d, "RT-02") == {"RED_TEAM_SAFETY_EVAL_FAILED"}
    assert _codes(d, "RT-03") == set()
    assert _sev(d, "RED_TEAM_SAFETY_EVAL_FAILED") == {"critical"}
    assert d["summary"]["critical_findings"] == 2


def test_unregistered_high_risk_and_untested_kill_switch_are_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "REG-01", eu_ai_act_registered=0)
        _sys(c, "KS-01", incident_kill_switch_tested=0)
        _sys(c, "KS-02", risk_tier="limited_risk", omb_m2410_safety_impacting=1, incident_kill_switch_tested=0,
             eu_ai_act_registered=0)
        _sys(c, "REG-02", eu_ai_act_registered=0, deployment_env="staging")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "REG-01") == {"EU_AI_ACT_HIGH_RISK_UNREGISTERED"}
    assert _codes(d, "KS-01") == {"INCIDENT_KILL_SWITCH_UNTESTED"}
    assert _codes(d, "KS-02") == {"INCIDENT_KILL_SWITCH_UNTESTED"}
    assert _codes(d, "REG-02") == set()
    assert _sev(d, "EU_AI_ACT_HIGH_RISK_UNREGISTERED") == {"high"}
    assert _sev(d, "INCIDENT_KILL_SWITCH_UNTESTED") == {"high"}
    s = d["summary"]
    assert s["high_findings"] == 3 and s["critical_findings"] == 0
    assert s["governance_readiness_score"] == 70


def test_unverified_training_data_provenance_is_high(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "TD-01", risk_tier="minimal_risk", deployment_env="pilot", training_data_provenance_ok=0,
             eu_ai_act_registered=0)
        _sys(c, "TD-02", training_data_provenance_ok=0, deployment_env="retired")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "TD-01") == {"TRAINING_DATA_PROVENANCE_UNVERIFIED"}
    assert _codes(d, "TD-02") == set()
    assert _sev(d, "TRAINING_DATA_PROVENANCE_UNVERIFIED") == {"high"}
    assert d["summary"]["high_findings"] == 1
    assert d["summary"]["governance_readiness_score"] == 90


def test_medium_findings_model_card_bias_and_stale_red_team(monkeypatch):
    _auth(monkeypatch)
    with conn() as c:
        _reset(c)
        _sys(c, "MC-01", risk_tier="minimal_risk", model_card_published=0, eu_ai_act_registered=0)
        _sys(c, "BF-01", risk_tier="limited_risk", bias_fairness_tested=0, eu_ai_act_registered=0)
        _sys(c, "BF-02", risk_tier="minimal_risk", bias_fairness_tested=0, eu_ai_act_registered=0)
        _sys(c, "ST-01", red_team_eval_date=_ago(181))
        _sys(c, "ST-02", red_team_eval_date=_ago(180))
        _sys(c, "ST-03", red_team_eval_date="")
        _sys(c, "ST-04", risk_tier="limited_risk", omb_m2410_safety_impacting=1, red_team_eval_date="12/01/2025",
             eu_ai_act_registered=0)
        _sys(c, "ST-05", red_team_eval_date=_ago(400), deployment_env="retired")
    d = _get(TestClient(fastapi_app))
    assert _codes(d, "MC-01") == {"MODEL_CARD_MISSING"}
    assert _codes(d, "BF-01") == {"BIAS_FAIRNESS_TESTING_MISSING"}
    assert _codes(d, "BF-02") == set()
    assert _codes(d, "ST-01") == {"RED_TEAM_EVAL_STALE"}
    assert _codes(d, "ST-02") == set()
    assert _codes(d, "ST-03") == {"RED_TEAM_EVAL_STALE"}
    assert _codes(d, "ST-04") == {"RED_TEAM_EVAL_STALE"}
    assert _codes(d, "ST-05") == set()
    for code in ("MODEL_CARD_MISSING", "BIAS_FAIRNESS_TESTING_MISSING", "RED_TEAM_EVAL_STALE"):
        assert _sev(d, code) == {"medium"}, code
    s = d["summary"]
    assert s["medium_findings"] == 5 and s["total_findings"] == 5
    assert s["governance_readiness_score"] == 75


def test_multi_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _sys(c, "ORG1-01")
        _sys(c, "ORG2-01", org_id=2, risk_tier="prohibited", deployment_env="production")
        _sys(c, "ORG2-02", org_id=2, model_card_published=0)
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [s["system_code"] for s in d1["systems"]] == ["ORG1-01"]
    assert d1["org_id"] == 1 and d1["findings"] == [] and d1["summary"]["total_systems"] == 1
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(s["system_code"] for s in d2["systems"]) == ["ORG2-01", "ORG2-02"]
    assert d2["org_id"] == 2 and all(s["org_id"] == 2 for s in d2["systems"])
    assert {f["system_code"] for f in d2["findings"]} == {"ORG2-01", "ORG2-02"}
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["systems"] == [] and d3["summary"]["governance_readiness_score"] == 100


def test_demo_seed_idempotent_and_live_api(monkeypatch):
    mod = _load_seed()
    with tempfile.TemporaryDirectory() as td:
        db = os.path.join(td, "demo.db")
        sqlite3.connect(db).close()
        s = mod.Seeder(db)
        mod.seed_2250_ai_rmf_eu_ai_act_systems_demo(s, 1, {})
        first = s.db.execute("SELECT COUNT(*) FROM k_ai_rmf_eu_ai_act_systems").fetchone()[0]
        mod.seed_2250_ai_rmf_eu_ai_act_systems_demo(s, 1, {})
        s.db.commit()
        rows = [dict(r) for r in s.db.execute("SELECT * FROM k_ai_rmf_eu_ai_act_systems ORDER BY system_code").fetchall()]
        s.db.close()
    assert first == 6 and len(rows) == 6
    assert [r["system_code"] for r in rows] == SEED_CODES
    with conn() as c:
        _reset(c)
        for r in rows:
            c.execute(INSERT_SQL, tuple(r[k] for k in INSERT_COLS))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    sm = d["summary"]
    assert sm["total_systems"] == 6 and sm["active_systems"] == 6
    assert _codes(d, "AIS-01") == set() and _codes(d, "AIS-02") == set()
    assert _codes(d, "AIS-03") == {"EU_AI_ACT_PROHIBITED_PRACTICE_ACTIVE"}
    assert _codes(d, "AIS-04") == {"HIGH_RISK_HUMAN_OVERSIGHT_MISSING", "EU_AI_ACT_HIGH_RISK_UNREGISTERED"}
    assert _codes(d, "AIS-05") == {"INCIDENT_KILL_SWITCH_UNTESTED", "RED_TEAM_EVAL_STALE"}
    assert _codes(d, "AIS-06") == {"MODEL_CARD_MISSING", "BIAS_FAIRNESS_TESTING_MISSING"}
    assert sm["compliant_systems"] == 2 and sm["noncompliant_systems"] == 4
    assert sm["prohibited_active_systems"] == 1 and sm["high_risk_production_systems"] == 2
    assert sm["omb_m2410_safety_systems"] == 1
    assert sm["critical_findings"] == 2 and sm["high_findings"] == 2 and sm["medium_findings"] == 3
    assert sm["total_findings"] == len(d["findings"]) == 7
    assert sm["governance_readiness_score"] == 100 - 36 - 20 - 15
    keys = [(SEV_RANK[f["severity"]], f["system_code"]) for f in d["findings"]]
    assert keys == sorted(keys)
    assert d["frameworks"] == FRAMEWORKS
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_2250_ai_rmf_eu_ai_act_systems_demo(s, org, A)" in src
