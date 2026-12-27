"""Tests for v33.30 ISO/IEC 42001 AIMS & EU AI Act High-Risk AI Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3330_aims_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_iso42001_aims_eu_ai_act_audits"

URL = "/api/v1/contracts/govcon-iso42001-aims-eu-ai-act-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_iso42001_aims_eu_ai_act_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "system_name", "business_unit", "ai_tier",
    "ai_governance_lead", "contract_value_usd", "aims_scope_and_leadership_active",
    "ai_impact_assessment_complete", "human_oversight_and_killswitch_active",
    "training_data_lineage_and_bias_tested", "overdue_serious_incident_reports",
    "last_aims_internal_audit_date", "last_post_market_drift_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_iso42001_aims_eu_ai_act_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "aims_scope_and_leadership_active", "ai_impact_assessment_complete",
    "human_oversight_and_killswitch_active", "training_data_lineage_and_bias_tested",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_CLAUSE_REFS)
CONTROLS = ["AIMS-01", "AIMS-02", "AIMS-03", "AIMS-04", "AIMS-05", "AIMS-06"]
TIERS = ["high_risk_annex_iii", "gpai_systemic_risk", "limited_risk_transparency",
         "biometric_critical_infra", "defense_decision_support"]
SEED_KEYS = ["AIA-01", "AIA-02", "AIA-03", "AIA-04", "AIA-05", "AIA-06"]
SEVERITY_SORTED = ["AIA-05", "AIA-06", "AIA-03", "AIA-04", "AIA-01", "AIA-02"]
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
    kcontracts.ensure_govcon_iso42001_aims_eu_ai_act_audits_table()
    c.execute("DELETE FROM k_govcon_iso42001_aims_eu_ai_act_audits")


def _row(c, key, **kw):
    # Default: healthy high-risk Annex III AI system, AIMS scope and leadership active,
    # impact assessment complete, human oversight and kill-switch active, training data
    # lineage and bias tested, no overdue serious incident reports, AIMS internal audit
    # 40 days ago, post-market drift review 30 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, system_name="Test High-Risk Annex III AI System",
        business_unit="Test Enterprise AI Governance Unit", ai_tier="high_risk_annex_iii",
        ai_governance_lead="Test AI Governance Lead", contract_value_usd=1000000.0,
        aims_scope_and_leadership_active=1, ai_impact_assessment_complete=1,
        human_oversight_and_killswitch_active=1, training_data_lineage_and_bias_tested=1,
        overdue_serious_incident_reports=0,
        last_aims_internal_audit_date=_ago(40), last_post_market_drift_review_date=_ago(30),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["record_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["record_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3330_aims", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_iso42001_aims_eu_ai_act_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_iso42001_aims_eu_ai_act_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_iso42001_aims_eu_ai_act_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_iso42001_aims_eu_ai_act_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_serious_incident_reports", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "overdue_serious_incident_reports"):
            assert notnull[col] == 1, col
        for col in ("record_code", "system_name", "ai_tier", "last_aims_internal_audit_date",
                    "last_post_market_drift_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_iso42001_aims_eu_ai_act_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso42001_aims_eu_ai_act_audits")
    kcontracts.ensure_govcon_iso42001_aims_eu_ai_act_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso42001_aims_eu_ai_act_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_iso42001_aims_eu_ai_act_audits_table()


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
    assert d["records"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert sm["overall_status"] == "green"
    assert [c["control"] for c in sm["control_rollup"]] == CONTROLS
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"ai_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "AIMS Scope Definition" in controls[0][1]
    assert controls[0][2] == "ISO/IEC 42001 Clauses 4-5"
    assert "Impact Assessment" in controls[1][1] and "FRIA" in controls[1][1]
    assert controls[1][2] == "ISO/IEC 42001 Clause 6.1.4 / Annex A.5 / EU AI Act Art. 27"
    assert "Human Oversight" in controls[2][1] and "Kill-Switch" in controls[2][1]
    assert controls[2][2] == "EU AI Act Art. 14"
    assert "Training Data Lineage" in controls[3][1] and "Bias Testing" in controls[3][1]
    assert controls[3][2] == "EU AI Act Art. 10 / ISO/IEC 42001 Annex A.7"
    assert "Serious AI Incident Reporting" in controls[4][1] and "15-Day" in controls[4][1]
    assert controls[4][2] == "EU AI Act Art. 73"
    assert "AIMS Internal Audit" in controls[5][1] and "Drift Review" in controls[5][1]
    assert controls[5][2] == "ISO/IEC 42001 Clause 9.2 / EU AI Act Art. 72"
    assert tuple(kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_INTERNAL_AUDIT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_DRIFT_REVIEW_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, ai_tier, contract_value_usd "
                         "FROM k_govcon_iso42001_aims_eu_ai_act_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["high_risk_annex_iii", "defense_decision_support", "gpai_systemic_risk",
                                    "biometric_critical_infra", "high_risk_annex_iii", "limited_risk_transparency"]
    assert sum(r[2] for r in rows) == 930000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_records"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 2
    assert sm["non_compliant_count"] == 2
    assert sm["portfolio_value_usd"] == 930000000.0
    assert sm["at_risk_value_usd"] == 525000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 215000000.0]
    assert sorted(by["at_risk"]) == [130000000.0, 155000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 145000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 285000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["AIMS-06"]["failing_count"] == 0 and roll["AIMS-06"]["at_risk_count"] == 2
    assert roll["AIMS-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "AIA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["ai_tier"] == "high_risk_annex_iii"
    assert a["aims_internal_audit_age_days"] == 40 and a["post_market_drift_review_age_days"] == 30
    assert a["overdue_serious_incident_reports"] == 0
    assert a["contract_value_usd"] == 215000000.0
    assert "Annex III" in a["system_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "AIA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["ai_tier"] == "defense_decision_support"
    assert b["aims_internal_audit_age_days"] == 90 and b["post_market_drift_review_age_days"] == 60
    assert b["contract_value_usd"] == 190000000.0
    assert "Defense Decision Support" in b["system_name"]


def test_seeded_at_risk_stale_aims_internal_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_aims_internal_audit"}
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 42001 Clause 9.2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "AIMS-06"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["ai_tier"] == "gpai_systemic_risk"
    assert x["aims_internal_audit_age_days"] == 400 and x["stale_aims_internal_audit"] is True
    assert x["stale_post_market_drift_review"] is False
    assert x["control_results"]["AIMS-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 155000000.0


def test_seeded_at_risk_stale_post_market_drift_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_post_market_drift_review"}
    assert x["findings"][0]["clause_ref"] == "EU AI Act Art. 72"
    assert x["findings"][0]["control"] == "AIMS-06"
    assert "200 days ago" in x["findings"][0]["message"]
    assert x["ai_tier"] == "biometric_critical_infra"
    assert x["post_market_drift_review_age_days"] == 200 and x["stale_post_market_drift_review"] is True
    assert x["stale_aims_internal_audit"] is False
    assert x["control_results"]["AIMS-06"] == "at_risk"
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_missing_scope_impact_oversight(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"aims_scope_and_leadership_missing", "ai_impact_assessment_missing",
                         "human_oversight_and_killswitch_missing"}
    assert {f["control"] for f in x["findings"]} == {"AIMS-01", "AIMS-02", "AIMS-03"}
    assert x["ai_tier"] == "high_risk_annex_iii"
    assert x["control_results"]["AIMS-01"] == "fail"
    assert x["control_results"]["AIMS-02"] == "fail"
    assert x["control_results"]["AIMS-03"] == "fail"
    assert x["control_results"]["AIMS-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_lineage_and_overdue_incidents(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AIA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"training_data_lineage_and_bias_missing", "overdue_serious_incident_reports_present"}
    assert {f["control"] for f in x["findings"]} == {"AIMS-04", "AIMS-05"}
    assert x["overdue_serious_incident_reports"] == 3
    assert "3 serious AI incident" in next(
        f["message"] for f in x["findings"] if f["code"] == "overdue_serious_incident_reports_present")
    assert x["ai_tier"] == "limited_risk_transparency"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control", [
    ("aims_scope_and_leadership_active", "aims_scope_and_leadership_missing", "AIMS-01"),
    ("ai_impact_assessment_complete", "ai_impact_assessment_missing", "AIMS-02"),
    ("human_oversight_and_killswitch_active", "human_oversight_and_killswitch_missing", "AIMS-03"),
    ("training_data_lineage_and_bias_tested", "training_data_lineage_and_bias_missing", "AIMS-04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("reports,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_overdue_serious_incident_reports_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"overdue_serious_incident_reports": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["overdue_serious_incident_reports"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"overdue_serious_incident_reports_present"}
        assert x["findings"][0]["control"] == "AIMS-05"
        assert x["findings"][0]["clause_ref"] == "EU AI Act Art. 73"
        assert x["control_results"]["AIMS-05"] == "fail"
    else:
        assert x["findings"] == []


def test_aims_internal_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_aims_internal_audit_date": _ago(365)}),
        ("A366", {"last_aims_internal_audit_date": _ago(366)}),
        ("MISSING", {"last_aims_internal_audit_date": None}),
        ("BAD", {"last_aims_internal_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_aims_internal_audit"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_aims_internal_audit"}, k
    assert _one(d, "MISSING")["aims_internal_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["aims_internal_audit_age_days"] == 366
    assert _one(d, "A366")["control_results"]["AIMS-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_post_market_drift_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_post_market_drift_review_date": _ago(180)}),
        ("D181", {"last_post_market_drift_review_date": _ago(181)}),
        ("MISSING", {"last_post_market_drift_review_date": None}),
        ("BAD", {"last_post_market_drift_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_post_market_drift_review"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_post_market_drift_review"}, k
    assert _one(d, "D181")["post_market_drift_review_age_days"] == 181
    assert _one(d, "D181")["control_results"]["AIMS-06"] == "at_risk"


def test_invalid_ai_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"ai_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"ai_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_ai_tier"}
    assert x["control_results"]["AIMS-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_ai_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"ai_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"ai_tier": "High-Risk-Annex-III"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["ai_tier"] == "high_risk_annex_iii"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"ai_tier": "Defense Decision Support"})]))
    assert _one(d2, "TIER-ALT2")["ai_tier"] == "defense_decision_support"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"human_oversight_and_killswitch_active": 0, "last_aims_internal_audit_date": None,
                   "last_post_market_drift_review_date": None, "ai_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"human_oversight_and_killswitch_missing", "stale_aims_internal_audit",
                         "stale_post_market_drift_review", "invalid_ai_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["overdue_serious_incident_reports"] == 0


def test_ai_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, ai_tier="high_risk_annex_iii")) == ["AIA-05", "AIA-01"]
    d = _get(client, ai_tier="gpai_systemic_risk")
    assert _keys(d) == ["AIA-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["ai_tier"] == "gpai_systemic_risk"
    assert _keys(_get(client, ai_tier="High-Risk-Annex-III")) == ["AIA-05", "AIA-01"]
    assert _get(client, ai_tier="defense_decision_support")["summary"]["total_records"] == 1
    assert _get(client, ai_tier="biometric_critical_infra")["summary"]["total_records"] == 1
    assert _get(client, ai_tier="limited_risk_transparency")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["AIA-05", "AIA-06"]
    assert _keys(_get(client, status="at_risk")) == ["AIA-03", "AIA-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["AIA-01", "AIA-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", ai_tier="high_risk_annex_iii")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", ai_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"ai_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_post_market_drift_review_date": _ago(30),
                                            "last_aims_internal_audit_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=200)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_post_market_drift_review"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_iso42001_aims_eu_ai_act_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    assert _codes(_one(d, "ASOF")) == {"stale_aims_internal_audit", "stale_post_market_drift_review"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_iso42001_aims_eu_ai_act_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# ISO/IEC 42001 AIMS & EU AI Act High-Risk AI Governance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "AIA-01" in r2.text and "AIA-05" not in r2.text


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, overdue_serious_incident_reports=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["portfolio_value_usd"] == 10000.0
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_value_usd"] == 6000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_records"] == 0


def test_builder_without_org_returns_empty():
    d = kcontracts.build_govcon_iso42001_aims_eu_ai_act_audit(None, None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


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
        assert set(f) == {"code", "severity", "control", "record_code", "system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"AIA-03", "AIA-04", "AIA-05", "AIA-06"}
    assert d["findings"][0]["record_code"] == "AIA-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("ISO/IEC 42001 Clauses 4-5",
                       "ISO/IEC 42001 Clause 6.1.4 / Annex A.5 / EU AI Act Art. 27",
                       "EU AI Act Art. 14",
                       "EU AI Act Art. 10 / ISO/IEC 42001 Annex A.7",
                       "EU AI Act Art. 73",
                       "ISO/IEC 42001 Clause 9.2",
                       "EU AI Act Art. 72",
                       "ISO/IEC 42001 Clause 9.2 / EU AI Act Art. 72"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3330_govcon_iso42001_aims_eu_ai_act_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_iso42001_aims_eu_ai_act_audit)
    src += inspect.getsource(kcontracts._aims3330_rows)
    assert "FROM k_govcon_iso42001_aims_eu_ai_act_audits WHERE org_id = ?" in src
    assert "ensure_govcon_iso42001_aims_eu_ai_act_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_iso42001_aims_eu_ai_act_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_iso42001_aims_eu_ai_act_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_iso42001_aims_eu_ai_act_audit).lower()
    block += kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_ISO42001_AIMS_EU_AI_ACT_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
