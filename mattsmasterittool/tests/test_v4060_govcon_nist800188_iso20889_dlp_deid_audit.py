"""Tests for v40.60 GovCon/Enterprise NIST SP 800-188 & ISO/IEC 20889 Enterprise Data De-Identification, Pseudonymization & Sensitive-Data Loss Prevention (DLP) Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4060_dlp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800188_iso20889_dlp_deid_audits"

URL = "/api/v1/contracts/govcon-nist800188-iso20889-dlp-deid-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800188_iso20889_dlp_deid_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "dlp_program_name", "dlp_tier",
    "contract_value_usd", "sensitive_data_classification_taxonomy_cui_pii_phi_pci_enforced", "automated_labeling_across_repositories_email_enforced",
    "nist800188_iso20889_deidentification_k_anonymity_differential_privacy_tokenization_enforced", "key_vault_separation_for_pseudonymized_datasets_enforced",
    "egress_dlp_blocking_email_saas_cloud_uploads_enforced", "egress_dlp_blocking_web_proxy_removable_usb_media_enforced",
    "non_production_ai_training_environment_data_masking_enforced", "no_raw_production_pii_cui_in_dev_test_llm_prompts_enforced",
    "reidentification_risk_assessment_active", "dlp_alert_triage_sla_4_hours_high_severity_exfiltration_enforced",
    "sensitive_data_repository_count", "open_dlp_finding_count",
    "last_dlp_policy_false_positive_tuning_review_date", "last_deidentification_model_recertification_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800188_iso20889_dlp_deid_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("sensitive_data_classification_taxonomy_cui_pii_phi_pci_enforced", "automated_labeling_across_repositories_email_enforced",
             "nist800188_iso20889_deidentification_k_anonymity_differential_privacy_tokenization_enforced", "key_vault_separation_for_pseudonymized_datasets_enforced",
             "egress_dlp_blocking_email_saas_cloud_uploads_enforced", "egress_dlp_blocking_web_proxy_removable_usb_media_enforced",
             "non_production_ai_training_environment_data_masking_enforced", "no_raw_production_pii_cui_in_dev_test_llm_prompts_enforced",
             "reidentification_risk_assessment_active",
             "dlp_alert_triage_sla_4_hours_high_severity_exfiltration_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_CLAUSE_REFS)
CONTROLS = ["DLP-01", "DLP-02", "DLP-03", "DLP-04", "DLP-05", "DLP-06"]
TIERS = ["defense_cui_data_enclave", "federal_pii_phi_warehouse",
         "enterprise_saas_email_dlp", "analytics_deid_lakehouse",
         "endpoint_usb_egress_tier"]
SEED_KEYS = ["DLP-R01", "DLP-R02", "DLP-R03", "DLP-R04", "DLP-R05", "DLP-R06"]
SEVERITY_SORTED = ["DLP-R05", "DLP-R06", "DLP-R03", "DLP-R04", "DLP-R01", "DLP-R02"]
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
    kcontracts.ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()
    c.execute("DELETE FROM k_govcon_nist800188_iso20889_dlp_deid_audits")


def _row(c, key, **kw):
    # Default: healthy defense CUI data enclave tier, sensitive-data classification taxonomy (CUI / PII / PHI / PCI) enforced
    # and automated labeling across repositories and email, NIST SP 800-188 / ISO/IEC 20889 de-identification (k-anonymity / differential privacy / tokenization) and key-vault separation for pseudonymized datasets,
    # egress DLP blocking across email, SaaS / cloud uploads, web proxy and removable USB media,
    # non-production / AI-training environment data masking and exclusion of raw production PII / CUI from dev / test / LLM prompts,
    # re-identification risk assessment and DLP alert triage SLA (at most 4 hours for high-severity exfiltration alerts),
    # DLP policy and false-positive tuning review 5 days ago,
    # de-identification model recertification 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        dlp_program_name="Test Defense CUI Data Enclave",
        dlp_tier="defense_cui_data_enclave",
        contract_value_usd=1000000.0,
        sensitive_data_classification_taxonomy_cui_pii_phi_pci_enforced=1, automated_labeling_across_repositories_email_enforced=1,
        nist800188_iso20889_deidentification_k_anonymity_differential_privacy_tokenization_enforced=1, key_vault_separation_for_pseudonymized_datasets_enforced=1,
        egress_dlp_blocking_email_saas_cloud_uploads_enforced=1, egress_dlp_blocking_web_proxy_removable_usb_media_enforced=1,
        non_production_ai_training_environment_data_masking_enforced=1, no_raw_production_pii_cui_in_dev_test_llm_prompts_enforced=1,
        reidentification_risk_assessment_active=1,
        dlp_alert_triage_sla_4_hours_high_severity_exfiltration_enforced=1,
        sensitive_data_repository_count=120.0, open_dlp_finding_count=45.0,
        last_dlp_policy_false_positive_tuning_review_date=_ago(5), last_deidentification_model_recertification_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4060_dlp", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800188_iso20889_dlp_deid_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800188_iso20889_dlp_deid_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800188_iso20889_dlp_deid_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800188_iso20889_dlp_deid_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("sensitive_data_repository_count", "open_dlp_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "sensitive_data_repository_count", "open_dlp_finding_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "dlp_program_name", "dlp_tier", "last_deidentification_model_recertification_date",
                    "last_dlp_policy_false_positive_tuning_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800188_iso20889_dlp_deid_audits")
    kcontracts.ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()
    kcontracts.ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800188_iso20889_dlp_deid_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800188_iso20889_dlp_deid_audits")
    d = kcontracts.build_govcon_nist800188_iso20889_dlp_deid_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()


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
    assert d["filters"] == {"dlp_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Sensitive-Data Classification Taxonomy (CUI / PII / PHI / PCI) and Automated Labeling Across Repositories and Email Enforced Across Defense CUI Data Enclave, Federal PII PHI Warehouse, Enterprise SaaS Email DLP, Analytics De-Identification Lakehouse and Endpoint USB Egress Tier" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-188"
    assert "NIST SP 800-188 / ISO/IEC 20889 De-Identification (k-Anonymity / Differential Privacy / Tokenization) and Key-Vault Separation for Pseudonymized Datasets Enforced" in controls[1][1]
    assert controls[1][2] == "ISO/IEC 20889"
    assert "Egress DLP Blocking Across Email, SaaS / Cloud Uploads, Web Proxy and Removable USB Media Enforced" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-53 AC-4"
    assert "Non-Production / AI-Training Environment Data Masking (No Raw Production PII / CUI in Dev / Test / LLM Prompts) Enforced" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-188"
    assert "Re-Identification Risk Assessment and DLP Alert Triage SLA (At Most 4 Hours for High-Severity Exfiltration Alerts) Active" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 SI-4"
    assert "Periodic DLP Policy and False-Positive Tuning Review, De-Identification Model Recertification Currency and DLP Tier Checks" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53 CA-2"
    assert tuple(kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_DEID_MODEL_RECERT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_DLP_POLICY_REVIEW_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, dlp_tier, contract_value_usd "
                         "FROM k_govcon_nist800188_iso20889_dlp_deid_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_cui_data_enclave", "federal_pii_phi_warehouse",
                                    "enterprise_saas_email_dlp", "analytics_deid_lakehouse",
                                    "endpoint_usb_egress_tier", "defense_cui_data_enclave"]
    assert sum(r[2] for r in rows) == 920000000.0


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
    assert sm["portfolio_value_usd"] == 920000000.0
    assert sm["at_risk_value_usd"] == 520000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [170000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 120000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 305000000.0
    assert sum(by["non_compliant"]) == 215000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["DLP-04"]["failing_count"] == 1 and roll["DLP-04"]["at_risk_count"] == 0
    assert roll["DLP-04"]["passing_count"] == 5
    assert roll["DLP-05"]["failing_count"] == 1 and roll["DLP-05"]["at_risk_count"] == 0
    assert roll["DLP-05"]["passing_count"] == 5
    assert roll["DLP-06"]["failing_count"] == 0 and roll["DLP-06"]["at_risk_count"] == 2
    assert roll["DLP-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "DLP-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["dlp_tier"] == "defense_cui_data_enclave"
    assert a["dlp_policy_false_positive_tuning_review_age_days"] == 20 and a["deidentification_model_recertification_age_days"] == 60
    assert a["sensitive_data_repository_count"] == 32.0 and a["open_dlp_finding_count"] == 0.0
    assert a["automated_labeling_across_repositories_email_enforced"] == 1 and a["key_vault_separation_for_pseudonymized_datasets_enforced"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert "Defense CUI Data Enclave" in a["dlp_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "DLP-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["dlp_tier"] == "federal_pii_phi_warehouse"
    assert b["dlp_policy_false_positive_tuning_review_age_days"] == 45 and b["deidentification_model_recertification_age_days"] == 120
    assert b["contract_value_usd"] == 170000000.0
    assert "Federal PII PHI Warehouse" in b["dlp_program_name"]


def test_seeded_at_risk_stale_deidentification_model_recertification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DLP-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"DLP-06"}
    assert "de-identification model recertification" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 CA-2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "DLP-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["dlp_tier"] == "enterprise_saas_email_dlp"
    assert x["deidentification_model_recertification_age_days"] == 420 and x["stale_deidentification_model_recertification"] is True
    assert x["stale_dlp_policy_false_positive_tuning_review"] is False
    assert x["control_results"]["DLP-06"] == "at_risk"
    assert x["control_results"]["DLP-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_dlp_policy_false_positive_tuning_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DLP-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"DLP-06"}
    assert "DLP policy and false-positive tuning review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 CA-2"
    assert x["findings"][0]["control"] == "DLP-06"
    assert "240 days ago" in x["findings"][0]["message"]
    assert x["dlp_tier"] == "analytics_deid_lakehouse"
    assert x["dlp_policy_false_positive_tuning_review_age_days"] == 240 and x["stale_dlp_policy_false_positive_tuning_review"] is True
    assert x["stale_deidentification_model_recertification"] is False
    assert x["control_results"]["DLP-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_classification_deidentification_and_egress(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DLP-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DLP-01", "DLP-02", "DLP-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"DLP-01", "DLP-02", "DLP-03"}
    assert x["dlp_tier"] == "endpoint_usb_egress_tier"
    assert x["sensitive_data_repository_count"] == 8.0 and x["open_dlp_finding_count"] == 6.0
    assert x["control_results"]["DLP-01"] == "fail"
    assert x["control_results"]["DLP-02"] == "fail"
    assert x["control_results"]["DLP-03"] == "fail"
    assert x["control_results"]["DLP-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_raw_production_data_and_reidentification_assessment(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DLP-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DLP-04", "DLP-05"}
    assert {f["control"] for f in x["findings"]} == {"DLP-04", "DLP-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("exclusion of raw production PII / CUI from dev / test / LLM prompts " in f["message"] for f in x["findings"])
    assert any("re-identification risk assessment " in f["message"] for f in x["findings"])
    assert x["no_raw_production_pii_cui_in_dev_test_llm_prompts_enforced"] == 0
    assert x["non_production_ai_training_environment_data_masking_enforced"] == 1
    assert x["reidentification_risk_assessment_active"] == 0
    assert x["egress_dlp_blocking_email_saas_cloud_uploads_enforced"] == 1
    assert x["egress_dlp_blocking_web_proxy_removable_usb_media_enforced"] == 1
    assert x["control_results"]["DLP-05"] == "fail"
    assert x["control_results"]["DLP-04"] == "fail"
    assert x["dlp_tier"] == "defense_cui_data_enclave"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("sensitive_data_classification_taxonomy_cui_pii_phi_pci_enforced", "DLP-01", "DLP-01", "critical"),
    ("nist800188_iso20889_deidentification_k_anonymity_differential_privacy_tokenization_enforced", "DLP-02", "DLP-02", "high"),
    ("egress_dlp_blocking_email_saas_cloud_uploads_enforced", "DLP-03", "DLP-03", "high"),
    ("non_production_ai_training_environment_data_masking_enforced", "DLP-04", "DLP-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_sensitive_data_repository_and_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"sensitive_data_classification_taxonomy_cui_pii_phi_pci_enforced": 0,
                                               "sensitive_data_repository_count": 30.0, "open_dlp_finding_count": 45.0,
                                               "last_dlp_policy_false_positive_tuning_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DLP-01", "DLP-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "sensitive-data repositories 30.0" in msgs["DLP-01"]
    assert "open DLP findings 45.0" in msgs["DLP-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-188", "NIST SP 800-53 CA-2"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"automated_labeling_across_repositories_email_enforced": 0}),
                                    ("RECORD", {"reidentification_risk_assessment_active": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"DLP-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "automated labeling across repositories and email" in y["findings"][0]["message"]
    assert y["control_results"]["DLP-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"DLP-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["DLP-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"key_vault_separation_for_pseudonymized_datasets_enforced": 0}),
                                    ("SOCALERT", {"egress_dlp_blocking_web_proxy_removable_usb_media_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"DLP-02"}
    assert y["finding_count"] == 1 and "key-vault separation for pseudonymized datasets" in y["findings"][0]["message"]
    assert y["control_results"]["DLP-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"DLP-03"}
    assert y["finding_count"] == 1 and "egress DLP blocking across web proxy and removable USB media" in y["findings"][0]["message"]
    assert y["control_results"]["DLP-03"] == "fail"


def test_dlp_policy_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_dlp_policy_false_positive_tuning_review_date": _ago(180)}),
        ("D181", {"last_dlp_policy_false_positive_tuning_review_date": _ago(181)}),
        ("MISSING", {"last_dlp_policy_false_positive_tuning_review_date": None}),
        ("BAD", {"last_dlp_policy_false_positive_tuning_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_dlp_policy_false_positive_tuning_review"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"DLP-06"}, k
    assert _one(d, "MISSING")["dlp_policy_false_positive_tuning_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["dlp_policy_false_positive_tuning_review_age_days"] == 181
    assert _one(d, "D181")["control_results"]["DLP-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_deidentification_model_recertification_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_deidentification_model_recertification_date": _ago(365)}),
        ("E366", {"last_deidentification_model_recertification_date": _ago(366)}),
        ("MISSING", {"last_deidentification_model_recertification_date": None}),
        ("BAD", {"last_deidentification_model_recertification_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_deidentification_model_recertification"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"DLP-06"}, k
    assert _one(d, "E366")["deidentification_model_recertification_age_days"] == 366
    assert _one(d, "E366")["control_results"]["DLP-06"] == "at_risk"


def test_invalid_dlp_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"dlp_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"dlp_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"DLP-06"}
    assert x["invalid_dlp_tier"] is True
    assert x["control_results"]["DLP-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_dlp_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"dlp_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"dlp_tier": "Analytics-Deid-Lakehouse"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["dlp_tier"] == "analytics_deid_lakehouse"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"dlp_tier": "Federal-PII-PHI-Warehouse"})]))
    assert _one(d2, "TIER-ALT2")["dlp_tier"] == "federal_pii_phi_warehouse"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"key_vault_separation_for_pseudonymized_datasets_enforced": 0, "last_deidentification_model_recertification_date": None,
                   "last_dlp_policy_false_positive_tuning_review_date": None, "dlp_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"DLP-02", "DLP-06"}
    assert x["finding_count"] == 4
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_dlp_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, dlp_tier="defense_cui_data_enclave")) == ["DLP-R06", "DLP-R01"]
    d = _get(client, dlp_tier="analytics_deid_lakehouse")
    assert _keys(d) == ["DLP-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["dlp_tier"] == "analytics_deid_lakehouse"
    assert _keys(_get(client, dlp_tier="Defense-CUI-Data-Enclave")) == ["DLP-R06", "DLP-R01"]
    assert _get(client, dlp_tier="federal_pii_phi_warehouse")["summary"]["total_records"] == 1
    assert _get(client, dlp_tier="enterprise_saas_email_dlp")["summary"]["total_records"] == 1
    assert _get(client, dlp_tier="endpoint_usb_egress_tier")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["DLP-R05", "DLP-R06"]
    assert _keys(_get(client, status="at_risk")) == ["DLP-R03", "DLP-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["DLP-R01", "DLP-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", dlp_tier="endpoint_usb_egress_tier")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", dlp_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"dlp_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_dlp_policy_false_positive_tuning_review_date": _ago(5),
                                            "last_deidentification_model_recertification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=180)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"DLP-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800188_iso20889_dlp_deid_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    y = _one(d, "ASOF")
    assert _codes(y) == {"DLP-06"} and y["finding_count"] == 2
    assert y["stale_deidentification_model_recertification"] is True and y["stale_dlp_policy_false_positive_tuning_review"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800188_iso20889_dlp_deid_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-188 & ISO/IEC 20889 Enterprise Data De-Identification, Pseudonymization & Sensitive-Data Loss Prevention (DLP) Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "DLP-R01" in r2.text and "DLP-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, egress_dlp_blocking_email_saas_cloud_uploads_enforced=0)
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
    d = kcontracts.build_govcon_nist800188_iso20889_dlp_deid_audit(None, None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_endpoint_requires_authentication():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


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
        assert set(f) == {"code", "severity", "control", "record_code", "dlp_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"DLP-R03", "DLP-R04", "DLP-R05", "DLP-R06"}
    assert d["findings"][0]["record_code"] == "DLP-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-188", "ISO/IEC 20889", "NIST SP 800-53 AC-4",
                       "NIST SP 800-53 SI-4", "NIST SP 800-53 CA-2"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4060_govcon_nist800188_iso20889_dlp_deid_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800188_iso20889_dlp_deid_audit)
    src += inspect.getsource(kcontracts._dlp4060_rows)
    assert "FROM k_govcon_nist800188_iso20889_dlp_deid_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800188_iso20889_dlp_deid_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800188_iso20889_dlp_deid_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800188_iso20889_dlp_deid_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800188_iso20889_dlp_deid_audit).lower()
    block += kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800188_ISO20889_DLP_DEID_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
