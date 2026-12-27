"""Tests for v29.50 GovCon NIST AI RMF 1.0 (AI 100-1) & OMB M-24-10 Federal & Enterprise AI Governance & High-Impact System Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2950_aig_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist_ai_rmf_omb_m2410_audits"

URL = "/api/v1/contracts/govcon-nist-ai-rmf-omb-m2410-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist_ai_rmf_omb_m2410_audits"
COLUMNS = (
    "id", "org_id", "system_key", "contract_id", "system_name", "impact_class",
    "ai_impact_assessment_complete", "independent_red_team_eval", "human_oversight_fallback",
    "model_card_and_inventory_listed", "last_bias_drift_review_date", "last_rmf_govern_review_date",
    "unmitigated_high_ai_risks", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist_ai_rmf_omb_m2410_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_systems", "compliant", "at_risk", "non_compliant", "missing_impact_assessment_count",
    "missing_red_team_eval_count", "missing_human_oversight_count", "missing_inventory_count",
    "stale_bias_drift_review_count", "stale_rmf_govern_review_count", "total_unmitigated_high_ai_risks",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
S = "\u00a7"
REF_AIA = "OMB M-24-10 " + S + "5(c)(iv)(A)"
REF_RT = "OMB M-24-10 " + S + "5(c)(iv)(B)"
REF_HITL = "OMB M-24-10 " + S + "5(c)(v)(E)"
REF_INV = "OMB M-24-10 " + S + "3(a)(iv)"
REF_DRIFT = "NIST AI RMF MEASURE 2.11"
REF_GOV = "NIST AI RMF GOVERN 1.5"
REF_RISK = "NIST AI RMF MANAGE 2.4"
CLAUSE_REFS = [REF_AIA, REF_RT, REF_HITL, REF_INV, REF_DRIFT, REF_GOV, REF_RISK]
CLASSES = ["rights_impacting", "safety_impacting", "mission_support", "genai_assistant", "enterprise_analytics"]
SEED_KEYS = ["AIG-01", "AIG-02", "AIG-03", "AIG-04", "AIG-05", "AIG-06"]
SEVERITY_SORTED = ["AIG-05", "AIG-06", "AIG-03", "AIG-04", "AIG-01", "AIG-02"]
TODAY = dt.date.today()


def _ago(days):
    return (TODAY - dt.timedelta(days=days)).isoformat()


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_nist_ai_rmf_omb_m2410_audits_table()
    c.execute("DELETE FROM k_govcon_nist_ai_rmf_omb_m2410_audits")


def _row(c, key, **kw):
    # Default: healthy rights-impacting AI system, AI impact assessment complete, independent red-team testing
    # done, human oversight fallback in place, model card and inventory listed, bias and drift review 30 days
    # ago, governance review 60 days ago, no unmitigated high AI risks, 1,000,000 USD.
    row = dict(
        org_id=1, system_key=key, contract_id=None, system_name="Test Federal AI System",
        impact_class="rights_impacting", ai_impact_assessment_complete=1, independent_red_team_eval=1,
        human_oversight_fallback=1, model_card_and_inventory_listed=1, last_bias_drift_review_date=_ago(30),
        last_rmf_govern_review_date=_ago(60), unmitigated_high_ai_risks=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["systems"] if x["system_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["system_key"] for x in d["systems"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2950_aig", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo_rows():
    mod = _load_seed()

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        getattr(mod, SEED_FN)(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _custom(monkeypatch, rows, org=1):
    with conn() as c:
        _reset(c)
        for key, kw in rows:
            _row(c, key, **kw)
    _auth(monkeypatch, org=org)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_defaults():
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_nist_ai_rmf_omb_m2410_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist_ai_rmf_omb_m2410_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist_ai_rmf_omb_m2410_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("ai_impact_assessment_complete", "independent_red_team_eval", "human_oversight_fallback",
                    "model_card_and_inventory_listed"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unmitigated_high_ai_risks"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "system_key", "system_name", "impact_class"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist_ai_rmf_omb_m2410_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist_ai_rmf_omb_m2410_audits")
    kcontracts.ensure_govcon_nist_ai_rmf_omb_m2410_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist_ai_rmf_omb_m2410_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist_ai_rmf_omb_m2410_audits_table()


def test_unique_index_blocks_duplicate_key_per_org():
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        with pytest.raises(sqlite3.IntegrityError):
            _row(c, "DUP-01")


def test_empty_org_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"impact_class": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "systems", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT system_key, impact_class, contract_value_usd "
                         "FROM k_govcon_nist_ai_rmf_omb_m2410_audits WHERE org_id=1 ORDER BY system_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["rights_impacting", "safety_impacting", "genai_assistant", "mission_support",
                                    "rights_impacting", "safety_impacting"]
    assert sum(r[2] for r in rows) == 750000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_systems"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_impact_assessment_count"] == 1
    assert sm["missing_red_team_eval_count"] == 1
    assert sm["missing_human_oversight_count"] == 1
    assert sm["missing_inventory_count"] == 1
    assert sm["stale_bias_drift_review_count"] == 1
    assert sm["stale_rmf_govern_review_count"] == 1
    assert sm["total_unmitigated_high_ai_risks"] == 3
    assert sm["total_contract_value_usd"] == 750000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 445000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_aig01_benefits_triage_and_aig02_airspace_anomaly(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "AIG-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["impact_class"] == "rights_impacting" and a["ai_impact_assessment_complete"] == 1
    assert a["bias_drift_review_age_days"] == 60 and a["rmf_govern_review_age_days"] == 110
    assert a["contract_value_usd"] == 160000000.0
    assert "Federal Benefits Eligibility Triage AI" in a["system_name"]
    b = _one(d, "AIG-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["impact_class"] == "safety_impacting"
    assert b["bias_drift_review_age_days"] == 85 and b["rmf_govern_review_age_days"] == 140
    assert b["independent_red_team_eval"] == 1 and b["contract_value_usd"] == 145000000.0
    assert "Airspace Traffic Anomaly Detection ML" in b["system_name"]


def test_seeded_at_risk_aig03_stale_bias_drift_review_genai(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIG-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_bias_drift_review"}
    assert x["findings"][0]["clause_ref"] == REF_DRIFT
    assert x["findings"][0]["severity"] == "medium"
    assert "215 days ago" in x["findings"][0]["message"]
    assert x["impact_class"] == "genai_assistant"
    assert x["bias_drift_review_age_days"] == 215 and x["stale_bias_drift_review"] is True
    assert x["stale_rmf_govern_review"] is False
    assert "Contract Clause Search GenAI" in x["system_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_at_risk_aig04_stale_govern_review_demand_forecast(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIG-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_rmf_govern_review"}
    assert x["findings"][0]["clause_ref"] == REF_GOV
    assert x["impact_class"] == "mission_support"
    assert x["rmf_govern_review_age_days"] == 395 and x["stale_rmf_govern_review"] is True
    assert x["stale_bias_drift_review"] is False
    assert "Demand Forecast Engine" in x["system_name"]
    assert x["contract_value_usd"] == 100000000.0


def test_seeded_non_compliant_aig05_missing_impact_assessment_and_red_team(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIG-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_impact_assessment", "missing_red_team_eval"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_AIA, REF_RT}
    assert x["ai_impact_assessment_complete"] == 0 and x["independent_red_team_eval"] == 0
    assert x["human_oversight_fallback"] == 1 and x["model_card_and_inventory_listed"] == 1
    assert x["impact_class"] == "rights_impacting"
    assert x["rmf_govern_review_age_days"] == 100 and x["contract_value_usd"] == 120000000.0
    assert "Fraud Scoring & Audit Selection Model" in x["system_name"]


def test_seeded_non_compliant_aig06_oversight_inventory_and_open_risks(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIG-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_human_oversight", "missing_inventory", "unmitigated_high_ai_risks"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_HITL, REF_INV, REF_RISK}
    assert x["human_oversight_fallback"] == 0 and x["model_card_and_inventory_listed"] == 0
    assert x["unmitigated_high_ai_risks"] == 3 and x["ai_impact_assessment_complete"] == 1
    assert x["impact_class"] == "safety_impacting"
    assert x["bias_drift_review_age_days"] == 50 and x["contract_value_usd"] == 130000000.0
    assert "Grid Fault Dispatch AI" in x["system_name"]


def test_missing_impact_assessment_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("AIA-BAD", {"ai_impact_assessment_complete": 0}), ("AIA-OK", {})]))
    x = _one(d, "AIA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_impact_assessment"}
    assert x["findings"][0]["clause_ref"] == REF_AIA
    assert x["findings"][0]["severity"] == "high"
    assert "impact assessment" in x["findings"][0]["message"]
    assert _one(d, "AIA-OK")["status"] == "compliant"
    assert d["summary"]["missing_impact_assessment_count"] == 1


def test_missing_red_team_eval_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("RT-BAD", {"independent_red_team_eval": 0, "impact_class": "safety_impacting"}),
                                   ("RT-OK", {})]))
    x = _one(d, "RT-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_red_team_eval"}
    assert x["findings"][0]["clause_ref"] == REF_RT
    assert "red-team" in x["findings"][0]["message"]
    assert _one(d, "RT-OK")["status"] == "compliant"
    assert d["summary"]["missing_red_team_eval_count"] == 1


def test_missing_human_oversight_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("HITL-BAD", {"human_oversight_fallback": 0}), ("HITL-OK", {})]))
    x = _one(d, "HITL-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_human_oversight"}
    assert x["findings"][0]["clause_ref"] == REF_HITL
    assert "human-in-the-loop" in x["findings"][0]["message"]
    assert _one(d, "HITL-OK")["status"] == "compliant"
    assert d["summary"]["missing_human_oversight_count"] == 1


def test_missing_inventory_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("INV-BAD", {"model_card_and_inventory_listed": 0, "impact_class": "genai_assistant"}),
                                   ("INV-OK", {})]))
    x = _one(d, "INV-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_inventory"}
    assert x["findings"][0]["clause_ref"] == REF_INV
    assert "inventory" in x["findings"][0]["message"]
    assert _one(d, "INV-OK")["status"] == "compliant"
    assert d["summary"]["missing_inventory_count"] == 1


def test_unmitigated_high_ai_risks_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("RISK-1", {"unmitigated_high_ai_risks": 1}),
        ("RISK-3", {"unmitigated_high_ai_risks": 3, "impact_class": "mission_support"}),
        ("RISK-0", {}),
    ]))
    x = _one(d, "RISK-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unmitigated_high_ai_risks"}
    assert "1 unmitigated high or critical AI risk(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_RISK
    y = _one(d, "RISK-3")
    assert y["status"] == "non_compliant" and y["unmitigated_high_ai_risks"] == 3
    assert _one(d, "RISK-0")["status"] == "compliant"
    assert d["summary"]["total_unmitigated_high_ai_risks"] == 4


def test_govern_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("G365", {"last_rmf_govern_review_date": _ago(365)}),
        ("G366", {"last_rmf_govern_review_date": _ago(366)}),
        ("MISSING", {"last_rmf_govern_review_date": None}),
        ("BAD", {"last_rmf_govern_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "G365")["status"] == "compliant" and _one(d, "G365")["stale_rmf_govern_review"] is False
    for k in ("G366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_rmf_govern_review"}, k
        assert x["findings"][0]["clause_ref"] == REF_GOV
    assert _one(d, "MISSING")["rmf_govern_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "G366")["rmf_govern_review_age_days"] == 366
    assert d["summary"]["stale_rmf_govern_review_count"] == 3


def test_bias_drift_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_bias_drift_review_date": _ago(180)}),
        ("D181", {"last_bias_drift_review_date": _ago(181)}),
        ("MISSING", {"last_bias_drift_review_date": None}),
        ("BAD", {"last_bias_drift_review_date": "not-a-date"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_bias_drift_review"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_bias_drift_review"}, k
        assert x["findings"][0]["clause_ref"] == REF_DRIFT
    assert _one(d, "MISSING")["bias_drift_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["bias_drift_review_age_days"] == 181
    assert d["summary"]["stale_bias_drift_review_count"] == 3


def test_invalid_impact_class_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("CLS-BAD", {"impact_class": "shadow_unknown"}), ("CLS-OK", {})]))
    x = _one(d, "CLS-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_impact_class"}
    assert _one(d, "CLS-OK")["status"] == "compliant"


def test_all_recognized_impact_classes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"CLS-{i}", {"impact_class": m}) for i, m in enumerate(CLASSES)]
                     + [("CLS-ALT", {"impact_class": "Rights-Impacting"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_systems"] == 6
    assert _one(d, "CLS-ALT")["impact_class"] == "rights_impacting"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"ai_impact_assessment_complete": 0, "last_rmf_govern_review_date": None,
                   "last_bias_drift_review_date": None, "impact_class": "class_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_impact_assessment", "stale_rmf_govern_review", "stale_bias_drift_review",
                         "invalid_impact_class"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"ai_impact_assessment_complete": None, "independent_red_team_eval": None,
                   "human_oversight_fallback": None, "model_card_and_inventory_listed": None,
                   "unmitigated_high_ai_risks": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["ai_impact_assessment_complete"] == 1 and x["independent_red_team_eval"] == 1
    assert x["human_oversight_fallback"] == 1 and x["model_card_and_inventory_listed"] == 1
    assert x["unmitigated_high_ai_risks"] == 0


def test_impact_class_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, impact_class="rights_impacting")
    assert _keys(d) == ["AIG-05", "AIG-01"] and d["filters"]["impact_class"] == "rights_impacting"
    assert d["summary"]["total_contract_value_usd"] == 280000000.0
    assert _keys(_get(client, impact_class="SAFETY-IMPACTING")) == ["AIG-06", "AIG-02"]
    assert _keys(_get(client, impact_class="genai_assistant")) == ["AIG-03"]
    assert _keys(_get(client, impact_class="mission_support")) == ["AIG-04"]
    assert _get(client, impact_class="enterprise_analytics")["summary"]["total_systems"] == 0


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["AIG-05", "AIG-06"]
    assert _keys(_get(client, status="at_risk")) == ["AIG-03", "AIG-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["AIG-01", "AIG-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", impact_class="safety_impacting")["summary"]["total_systems"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", impact_class="class_9")
    assert d["summary"]["total_systems"] == 6
    assert d["filters"] == {"impact_class": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, ai_impact_assessment_complete=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_systems"] == 0


def test_missing_org_claim_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"client_id": "test", "scopes": [scope]})
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["summary"]["total_systems"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_api_spec_presence_and_single_objects_once():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    assert URL in (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert d["findings"]
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "system_key", "system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["system_key"] for f in d["findings"]} == {"AIG-03", "AIG-04", "AIG-05", "AIG-06"}
    assert d["findings"][0]["system_key"] == "AIG-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2950_govcon_nist_ai_rmf_omb_m2410_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist_ai_rmf_omb_m2410_audit)
    assert "FROM k_govcon_nist_ai_rmf_omb_m2410_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist_ai_rmf_omb_m2410_audits_table()" not in src
