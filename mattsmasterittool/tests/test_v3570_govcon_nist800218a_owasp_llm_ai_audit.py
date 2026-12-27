"""Tests for v35.70 GovCon/Enterprise NIST SP 800-218A (SSDF for GenAI) & OWASP Top 10 for LLM Applications Enterprise AI/Model Security Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3570_llm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800218a_owasp_llm_ai_audits"

URL = "/api/v1/contracts/govcon-nist800218a-owasp-llm-ai-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800218a_owasp_llm_ai_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "ai_system_name", "ai_deployment_tier",
    "contract_value_usd", "prompt_injection_guardrails_and_output_sanitization_active",
    "training_data_provenance_and_model_sbom_signed", "rag_tenant_acl_isolation_and_pii_dlp_redaction_enforced",
    "agentic_tool_least_privilege_and_human_approval_enforced", "unvetted_shadow_models_or_critical_jailbreaks_count",
    "last_llm_redteam_and_adversarial_eval_date", "last_model_supply_chain_and_weights_audit_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800218a_owasp_llm_ai_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "prompt_injection_guardrails_and_output_sanitization_active", "training_data_provenance_and_model_sbom_signed",
    "rag_tenant_acl_isolation_and_pii_dlp_redaction_enforced", "agentic_tool_least_privilege_and_human_approval_enforced",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_CLAUSE_REFS)
CONTROLS = ["AI-01", "AI-02", "AI-03", "AI-04", "AI-05", "AI-06"]
TIERS = ["fedramp_high_rag_copilot", "airgapped_defense_llm_enclave", "enterprise_agentic_tool_runtime",
         "customer_facing_llm_gateway", "fine_tuned_domain_model_pipeline"]
SEED_KEYS = ["LLM-01", "LLM-02", "LLM-03", "LLM-04", "LLM-05", "LLM-06"]
SEVERITY_SORTED = ["LLM-05", "LLM-06", "LLM-03", "LLM-04", "LLM-01", "LLM-02"]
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
    kcontracts.ensure_govcon_nist800218a_owasp_llm_ai_audits_table()
    c.execute("DELETE FROM k_govcon_nist800218a_owasp_llm_ai_audits")


def _row(c, key, **kw):
    # Default: healthy FedRAMP High RAG copilot, prompt-injection defense, system-prompt
    # isolation and structured output encoding/sanitization active, signed model weights/safetensors,
    # training-corpus provenance and AI-BOM verification signed, vector-store per-tenant ACL isolation
    # and PII/CUI prompt/response DLP redaction enforced, least-privilege agentic tool sandboxing and
    # human-in-the-loop approval enforced, no unapproved shadow LLM endpoints or unresolved critical
    # jailbreak/data-exfil findings, adversarial red-team 30 days ago, model supply-chain and weights
    # audit 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, ai_system_name="Test FedRAMP High RAG Copilot",
        ai_deployment_tier="fedramp_high_rag_copilot",
        contract_value_usd=1000000.0,
        prompt_injection_guardrails_and_output_sanitization_active=1, training_data_provenance_and_model_sbom_signed=1,
        rag_tenant_acl_isolation_and_pii_dlp_redaction_enforced=1, agentic_tool_least_privilege_and_human_approval_enforced=1,
        unvetted_shadow_models_or_critical_jailbreaks_count=0,
        last_model_supply_chain_and_weights_audit_date=_ago(40), last_llm_redteam_and_adversarial_eval_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3570_llm", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800218a_owasp_llm_ai_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800218a_owasp_llm_ai_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800218a_owasp_llm_ai_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800218a_owasp_llm_ai_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("unvetted_shadow_models_or_critical_jailbreaks_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "unvetted_shadow_models_or_critical_jailbreaks_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "ai_system_name", "ai_deployment_tier", "last_model_supply_chain_and_weights_audit_date",
                    "last_llm_redteam_and_adversarial_eval_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800218a_owasp_llm_ai_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800218a_owasp_llm_ai_audits")
    kcontracts.ensure_govcon_nist800218a_owasp_llm_ai_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800218a_owasp_llm_ai_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800218a_owasp_llm_ai_audits_table()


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
    assert d["filters"] == {"ai_deployment_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Prompt-Injection Defense" in controls[0][1] and "Structured Output Encoding/Sanitization" in controls[0][1]
    assert controls[0][2] == "OWASP LLM Top 10 LLM01 & LLM02"
    assert "Signed Model Weights/Safetensors" in controls[1][1] and "AI-BOM Verification" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-218A PW.3 & PS.3"
    assert "Vector-Store Per-Tenant ACL Isolation" in controls[2][1] and "DLP Redaction" in controls[2][1]
    assert controls[2][2] == "OWASP LLM Top 10 LLM06"
    assert "Least-Privilege Agentic Tool Sandboxing" in controls[3][1] and "Human-in-the-Loop Approval" in controls[3][1]
    assert controls[3][2] == "OWASP LLM Top 10 LLM07 & LLM08"
    assert "No Unapproved Shadow LLM Endpoints or Unresolved Critical Jailbreak/Data-Exfil Findings" in controls[4][1]
    assert controls[4][2] == "OWASP LLM Top 10 LLM03 & LLM05"
    assert "Quarterly NIST SP 800-218A Adversarial Red-Team & Prompt-Injection Benchmark" in controls[5][1]
    assert "Semi-Annual AI-BOM, " in controls[5][1]
    assert controls[5][2] == "NIST SP 800-218A Periodic Review"
    assert tuple(kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_SUPPLY_CHAIN_AUDIT_MAX_AGE_DAYS == 180
    assert kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_REDTEAM_EVAL_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, ai_deployment_tier, contract_value_usd "
                         "FROM k_govcon_nist800218a_owasp_llm_ai_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["fedramp_high_rag_copilot", "airgapped_defense_llm_enclave", "enterprise_agentic_tool_runtime",
                                    "customer_facing_llm_gateway", "fine_tuned_domain_model_pipeline", "fedramp_high_rag_copilot"]
    assert sum(r[2] for r in rows) == 950000000.0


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
    assert sm["portfolio_value_usd"] == 950000000.0
    assert sm["at_risk_value_usd"] == 540000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [135000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 145000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["AI-06"]["failing_count"] == 0 and roll["AI-06"]["at_risk_count"] == 2
    assert roll["AI-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "LLM-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["ai_deployment_tier"] == "fedramp_high_rag_copilot"
    assert a["model_supply_chain_and_weights_audit_age_days"] == 45 and a["llm_redteam_and_adversarial_eval_age_days"] == 20
    assert a["unvetted_shadow_models_or_critical_jailbreaks_count"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "FedRAMP High RAG Copilot" in a["ai_system_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "LLM-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["ai_deployment_tier"] == "airgapped_defense_llm_enclave"
    assert b["model_supply_chain_and_weights_audit_age_days"] == 90 and b["llm_redteam_and_adversarial_eval_age_days"] == 40
    assert b["contract_value_usd"] == 190000000.0
    assert "Airgapped Defense LLM Enclave" in b["ai_system_name"]


def test_seeded_at_risk_stale_model_supply_chain_and_weights_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LLM-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_model_supply_chain_and_weights_audit"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-218A PW.3 & PS.3"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "AI-06"
    assert "215 days ago" in x["findings"][0]["message"]
    assert x["ai_deployment_tier"] == "enterprise_agentic_tool_runtime"
    assert x["model_supply_chain_and_weights_audit_age_days"] == 215 and x["stale_model_supply_chain_and_weights_audit"] is True
    assert x["stale_llm_redteam_and_adversarial_eval"] is False
    assert x["control_results"]["AI-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_llm_redteam_and_adversarial_eval(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LLM-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_llm_redteam_and_adversarial_eval"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-218A Periodic Review"
    assert x["findings"][0]["control"] == "AI-06"
    assert "125 days ago" in x["findings"][0]["message"]
    assert x["ai_deployment_tier"] == "customer_facing_llm_gateway"
    assert x["llm_redteam_and_adversarial_eval_age_days"] == 125 and x["stale_llm_redteam_and_adversarial_eval"] is True
    assert x["stale_model_supply_chain_and_weights_audit"] is False
    assert x["control_results"]["AI-06"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_missing_prompt_injection_provenance_and_rag_acl(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LLM-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"prompt_injection_guardrails_and_output_sanitization_missing", "training_data_provenance_and_model_sbom_unsigned",
                         "rag_tenant_acl_isolation_and_pii_dlp_redaction_missing"}
    assert {f["control"] for f in x["findings"]} == {"AI-01", "AI-02", "AI-03"}
    assert x["ai_deployment_tier"] == "fine_tuned_domain_model_pipeline"
    assert x["control_results"]["AI-01"] == "fail"
    assert x["control_results"]["AI-02"] == "fail"
    assert x["control_results"]["AI-03"] == "fail"
    assert x["control_results"]["AI-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_agentic_tool_missing_and_shadow_models(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LLM-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"agentic_tool_least_privilege_and_human_approval_missing", "unvetted_shadow_models_or_critical_jailbreaks_present"}
    assert {f["control"] for f in x["findings"]} == {"AI-04", "AI-05"}
    assert x["unvetted_shadow_models_or_critical_jailbreaks_count"] == 3
    assert "3 unapproved shadow LLM endpoint(s) or unresolved critical jailbreak/data-exfil finding(s)" in next(
        f["message"] for f in x["findings"] if f["code"] == "unvetted_shadow_models_or_critical_jailbreaks_present")
    assert x["ai_deployment_tier"] == "fedramp_high_rag_copilot"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control", [
    ("prompt_injection_guardrails_and_output_sanitization_active", "prompt_injection_guardrails_and_output_sanitization_missing", "AI-01"),
    ("training_data_provenance_and_model_sbom_signed", "training_data_provenance_and_model_sbom_unsigned", "AI-02"),
    ("rag_tenant_acl_isolation_and_pii_dlp_redaction_enforced", "rag_tenant_acl_isolation_and_pii_dlp_redaction_missing", "AI-03"),
    ("agentic_tool_least_privilege_and_human_approval_enforced", "agentic_tool_least_privilege_and_human_approval_missing", "AI-04"),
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
def test_unvetted_shadow_models_or_critical_jailbreaks_count_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"unvetted_shadow_models_or_critical_jailbreaks_count": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["unvetted_shadow_models_or_critical_jailbreaks_count"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"unvetted_shadow_models_or_critical_jailbreaks_present"}
        assert x["findings"][0]["control"] == "AI-05"
        assert x["findings"][0]["clause_ref"] == "OWASP LLM Top 10 LLM03 & LLM05"
        assert x["control_results"]["AI-05"] == "fail"
    else:
        assert x["findings"] == []


def test_model_supply_chain_and_weights_audit_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A180", {"last_model_supply_chain_and_weights_audit_date": _ago(180)}),
        ("A181", {"last_model_supply_chain_and_weights_audit_date": _ago(181)}),
        ("MISSING", {"last_model_supply_chain_and_weights_audit_date": None}),
        ("BAD", {"last_model_supply_chain_and_weights_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "A180")["status"] == "compliant" and _one(d, "A180")["stale_model_supply_chain_and_weights_audit"] is False
    for k in ("A181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_model_supply_chain_and_weights_audit"}, k
    assert _one(d, "MISSING")["model_supply_chain_and_weights_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A181")["model_supply_chain_and_weights_audit_age_days"] == 181
    assert _one(d, "A181")["control_results"]["AI-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_llm_redteam_and_adversarial_eval_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_llm_redteam_and_adversarial_eval_date": _ago(90)}),
        ("D91", {"last_llm_redteam_and_adversarial_eval_date": _ago(91)}),
        ("MISSING", {"last_llm_redteam_and_adversarial_eval_date": None}),
        ("BAD", {"last_llm_redteam_and_adversarial_eval_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_llm_redteam_and_adversarial_eval"] is False
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_llm_redteam_and_adversarial_eval"}, k
    assert _one(d, "D91")["llm_redteam_and_adversarial_eval_age_days"] == 91
    assert _one(d, "D91")["control_results"]["AI-06"] == "at_risk"


def test_invalid_ai_deployment_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"ai_deployment_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"ai_deployment_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_ai_deployment_tier"}
    assert x["control_results"]["AI-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_ai_deployment_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"ai_deployment_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"ai_deployment_tier": "FedRAMP-High-RAG-Copilot"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["ai_deployment_tier"] == "fedramp_high_rag_copilot"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"ai_deployment_tier": "Enterprise Agentic Tool Runtime"})]))
    assert _one(d2, "TIER-ALT2")["ai_deployment_tier"] == "enterprise_agentic_tool_runtime"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"rag_tenant_acl_isolation_and_pii_dlp_redaction_enforced": 0, "last_model_supply_chain_and_weights_audit_date": None,
                   "last_llm_redteam_and_adversarial_eval_date": None, "ai_deployment_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"rag_tenant_acl_isolation_and_pii_dlp_redaction_missing", "stale_model_supply_chain_and_weights_audit",
                         "stale_llm_redteam_and_adversarial_eval", "invalid_ai_deployment_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["unvetted_shadow_models_or_critical_jailbreaks_count"] == 0


def test_ai_deployment_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, ai_deployment_tier="fedramp_high_rag_copilot")) == ["LLM-06", "LLM-01"]
    d = _get(client, ai_deployment_tier="customer_facing_llm_gateway")
    assert _keys(d) == ["LLM-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["ai_deployment_tier"] == "customer_facing_llm_gateway"
    assert _keys(_get(client, ai_deployment_tier="FedRAMP-High-RAG-Copilot")) == ["LLM-06", "LLM-01"]
    assert _get(client, ai_deployment_tier="airgapped_defense_llm_enclave")["summary"]["total_records"] == 1
    assert _get(client, ai_deployment_tier="enterprise_agentic_tool_runtime")["summary"]["total_records"] == 1
    assert _get(client, ai_deployment_tier="fine_tuned_domain_model_pipeline")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["LLM-05", "LLM-06"]
    assert _keys(_get(client, status="at_risk")) == ["LLM-03", "LLM-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["LLM-01", "LLM-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", ai_deployment_tier="fine_tuned_domain_model_pipeline")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", ai_deployment_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"ai_deployment_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_llm_redteam_and_adversarial_eval_date": _ago(30),
                                            "last_model_supply_chain_and_weights_audit_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=100)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_llm_redteam_and_adversarial_eval"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800218a_owasp_llm_ai_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=200))
    assert _codes(_one(d, "ASOF")) == {"stale_model_supply_chain_and_weights_audit", "stale_llm_redteam_and_adversarial_eval"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800218a_owasp_llm_ai_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-218A & OWASP Top 10 for LLM Applications Enterprise AI/Model Security Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "LLM-01" in r2.text and "LLM-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, unvetted_shadow_models_or_critical_jailbreaks_count=1)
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
    d = kcontracts.build_govcon_nist800218a_owasp_llm_ai_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "ai_system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"LLM-03", "LLM-04", "LLM-05", "LLM-06"}
    assert d["findings"][0]["record_code"] == "LLM-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("OWASP LLM Top 10 LLM01 & LLM02",
                       "NIST SP 800-218A PW.3 & PS.3",
                       "OWASP LLM Top 10 LLM03 & LLM05",
                       "OWASP LLM Top 10 LLM06",
                       "OWASP LLM Top 10 LLM07 & LLM08",
                       "NIST SP 800-218A Periodic Review"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3570_govcon_nist800218a_owasp_llm_ai_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800218a_owasp_llm_ai_audit)
    src += inspect.getsource(kcontracts._llm3570_rows)
    assert "FROM k_govcon_nist800218a_owasp_llm_ai_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800218a_owasp_llm_ai_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800218a_owasp_llm_ai_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800218a_owasp_llm_ai_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800218a_owasp_llm_ai_audit).lower()
    block += kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800218A_OWASP_LLM_AI_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
