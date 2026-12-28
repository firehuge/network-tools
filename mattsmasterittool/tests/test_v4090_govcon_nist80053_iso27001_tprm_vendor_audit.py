"""Tests for v40.90 GovCon/Enterprise NIST SP 800-53 Rev 5 & ISO/IEC 27001 Enterprise Third-Party Vendor Risk Management (TPRM), Subprocessor & SaaS Supply-Chain Hygiene Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4090_tpr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80053_iso27001_tprm_vendor_audits"

URL = "/api/v1/contracts/govcon-nist80053-iso27001-tprm-vendor-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80053_iso27001_tprm_vendor_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "vendor_program_name", "vendor_tier",
    "contract_value_usd", "tiered_vendor_risk_intake_enforced", "current_soc2_type_ii_iso27001_fedramp_attestation_before_production_data_access_verified",
    "contractual_cybersecurity_addendum_dpa_right_to_audit_signed", "breach_notice_72_hour_sla_and_subprocessor_flow_down_tracked",
    "least_privilege_third_party_identity_federation_sso_saml_mfa_enforced", "scoped_api_tokens_and_zero_shared_vendor_accounts_enforced",
    "fourth_party_subprocessor_inventory_maintained", "concentration_risk_and_geopolitical_supply_chain_screening_maintained",
    "offboarding_contract_termination_access_revocation_sla_24_hours_enforced", "certified_data_destruction_confirmation_enforced",
    "third_party_vendor_count", "open_vendor_finding_count",
    "last_critical_vendor_security_reassessment_date", "last_subprocessor_register_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80053_iso27001_tprm_vendor_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("tiered_vendor_risk_intake_enforced", "current_soc2_type_ii_iso27001_fedramp_attestation_before_production_data_access_verified",
             "contractual_cybersecurity_addendum_dpa_right_to_audit_signed", "breach_notice_72_hour_sla_and_subprocessor_flow_down_tracked",
             "least_privilege_third_party_identity_federation_sso_saml_mfa_enforced", "scoped_api_tokens_and_zero_shared_vendor_accounts_enforced",
             "fourth_party_subprocessor_inventory_maintained", "concentration_risk_and_geopolitical_supply_chain_screening_maintained",
             "offboarding_contract_termination_access_revocation_sla_24_hours_enforced",
             "certified_data_destruction_confirmation_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_CLAUSE_REFS)
CONTROLS = ["TPR-01", "TPR-02", "TPR-03", "TPR-04", "TPR-05", "TPR-06"]
TIERS = ["defense_subtier_cui_supplier", "federal_saas_cloud_provider",
         "enterprise_critical_vendor", "managed_service_partner",
         "data_subprocessor_tier"]
SEED_KEYS = ["TPR-R01", "TPR-R02", "TPR-R03", "TPR-R04", "TPR-R05", "TPR-R06"]
SEVERITY_SORTED = ["TPR-R05", "TPR-R06", "TPR-R03", "TPR-R04", "TPR-R01", "TPR-R02"]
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
    kcontracts.ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()
    c.execute("DELETE FROM k_govcon_nist80053_iso27001_tprm_vendor_audits")


def _row(c, key, **kw):
    # Default: healthy defense subtier CUI supplier tier, tiered vendor risk intake enforced
    # and current SOC 2 Type II / ISO 27001 / FedRAMP attestation prior to production data access verified, contractual cybersecurity addendum (DPA, right-to-audit) signed and 72-hour breach notice SLA and subprocessor flow-down tracked,
    # least-privilege third-party identity federation (SSO / SAML, MFA) and scoped API tokens and zero shared vendor accounts,
    # fourth-party subprocessor inventory and concentration-risk / geopolitical supply-chain screening maintained,
    # offboarding and contract-termination access revocation SLA (at most 24 hours) and certified data-destruction confirmation,
    # critical-vendor security re-assessment 5 days ago,
    # subprocessor register review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        vendor_program_name="Test Defense Subtier CUI Supplier",
        vendor_tier="defense_subtier_cui_supplier",
        contract_value_usd=1000000.0,
        tiered_vendor_risk_intake_enforced=1, current_soc2_type_ii_iso27001_fedramp_attestation_before_production_data_access_verified=1,
        contractual_cybersecurity_addendum_dpa_right_to_audit_signed=1, breach_notice_72_hour_sla_and_subprocessor_flow_down_tracked=1,
        least_privilege_third_party_identity_federation_sso_saml_mfa_enforced=1, scoped_api_tokens_and_zero_shared_vendor_accounts_enforced=1,
        fourth_party_subprocessor_inventory_maintained=1, concentration_risk_and_geopolitical_supply_chain_screening_maintained=1,
        offboarding_contract_termination_access_revocation_sla_24_hours_enforced=1,
        certified_data_destruction_confirmation_enforced=1,
        third_party_vendor_count=120.0, open_vendor_finding_count=45.0,
        last_critical_vendor_security_reassessment_date=_ago(5), last_subprocessor_register_review_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4090_tpr", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80053_iso27001_tprm_vendor_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80053_iso27001_tprm_vendor_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80053_iso27001_tprm_vendor_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80053_iso27001_tprm_vendor_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("third_party_vendor_count", "open_vendor_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "third_party_vendor_count", "open_vendor_finding_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "vendor_program_name", "vendor_tier", "last_subprocessor_register_review_date",
                    "last_critical_vendor_security_reassessment_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_iso27001_tprm_vendor_audits")
    kcontracts.ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()
    kcontracts.ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_iso27001_tprm_vendor_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_iso27001_tprm_vendor_audits")
    d = kcontracts.build_govcon_nist80053_iso27001_tprm_vendor_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()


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
    assert d["filters"] == {"vendor_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Tiered Vendor Risk Intake and Current SOC 2 Type II / ISO 27001 / FedRAMP Attestation Verified Prior to Production Data Access Across Defense Subtier CUI Supplier, Federal SaaS Cloud Provider, Enterprise Critical Vendor, Managed Service Partner and Data Subprocessor Tier" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-53 Rev 5 SR-6"
    assert "Contractual Cybersecurity Addendum (DPA, Right-to-Audit, 72-Hour Breach Notice SLA, Subprocessor Flow-Down) Signed and Tracked" in controls[1][1]
    assert controls[1][2] == "ISO/IEC 27001 A.5.20"
    assert "Least-Privilege Third-Party Identity Federation (SSO / SAML, MFA, Scoped API Tokens, Zero Shared Vendor Accounts) Enforced" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-53 Rev 5 AC-2"
    assert "Fourth-Party Subprocessor Inventory and Concentration-Risk / Geopolitical Supply-Chain Screening Maintained" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-161 Rev 1"
    assert "Offboarding and Contract-Termination Access Revocation SLA (At Most 24 Hours) Plus Certified Data-Destruction Confirmation Enforced" in controls[4][1]
    assert controls[4][2] == "ISO/IEC 27001 A.5.11"
    assert "Periodic Critical-Vendor Security Re-Assessment, Subprocessor Register Review Currency and Vendor Tier Checks" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53 Rev 5 SR-3"
    assert tuple(kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_REGISTER_REVIEW_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_REASSESSMENT_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, vendor_tier, contract_value_usd "
                         "FROM k_govcon_nist80053_iso27001_tprm_vendor_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_subtier_cui_supplier", "federal_saas_cloud_provider",
                                    "enterprise_critical_vendor", "managed_service_partner",
                                    "data_subprocessor_tier", "defense_subtier_cui_supplier"]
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
    assert sorted(by["compliant"]) == [170000000.0, 240000000.0]
    assert sorted(by["at_risk"]) == [145000000.0, 170000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 130000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 315000000.0
    assert sum(by["non_compliant"]) == 225000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["TPR-04"]["failing_count"] == 1 and roll["TPR-04"]["at_risk_count"] == 0
    assert roll["TPR-04"]["passing_count"] == 5
    assert roll["TPR-05"]["failing_count"] == 1 and roll["TPR-05"]["at_risk_count"] == 0
    assert roll["TPR-05"]["passing_count"] == 5
    assert roll["TPR-06"]["failing_count"] == 0 and roll["TPR-06"]["at_risk_count"] == 2
    assert roll["TPR-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "TPR-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["vendor_tier"] == "defense_subtier_cui_supplier"
    assert a["critical_vendor_security_reassessment_age_days"] == 20 and a["subprocessor_register_review_age_days"] == 60
    assert a["third_party_vendor_count"] == 32.0 and a["open_vendor_finding_count"] == 0.0
    assert a["current_soc2_type_ii_iso27001_fedramp_attestation_before_production_data_access_verified"] == 1 and a["breach_notice_72_hour_sla_and_subprocessor_flow_down_tracked"] == 1
    assert a["contract_value_usd"] == 240000000.0
    assert "Defense Subtier CUI Supplier" in a["vendor_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "TPR-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["vendor_tier"] == "federal_saas_cloud_provider"
    assert b["critical_vendor_security_reassessment_age_days"] == 45 and b["subprocessor_register_review_age_days"] == 120
    assert b["contract_value_usd"] == 170000000.0
    assert "Federal SaaS Cloud Provider" in b["vendor_program_name"]


def test_seeded_at_risk_stale_subprocessor_register_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TPR-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"TPR-06"}
    assert "subprocessor register review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev 5 SR-3"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "TPR-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["vendor_tier"] == "enterprise_critical_vendor"
    assert x["subprocessor_register_review_age_days"] == 420 and x["stale_subprocessor_register_review"] is True
    assert x["stale_critical_vendor_security_reassessment"] is False
    assert x["control_results"]["TPR-06"] == "at_risk"
    assert x["control_results"]["TPR-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 170000000.0


def test_seeded_at_risk_stale_critical_vendor_security_reassessment(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TPR-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"TPR-06"}
    assert "critical-vendor security re-assessment" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev 5 SR-3"
    assert x["findings"][0]["control"] == "TPR-06"
    assert "240 days ago" in x["findings"][0]["message"]
    assert x["vendor_tier"] == "managed_service_partner"
    assert x["critical_vendor_security_reassessment_age_days"] == 240 and x["stale_critical_vendor_security_reassessment"] is True
    assert x["stale_subprocessor_register_review"] is False
    assert x["control_results"]["TPR-06"] == "at_risk"
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_intake_addendum_and_identity(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TPR-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TPR-01", "TPR-02", "TPR-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"TPR-01", "TPR-02", "TPR-03"}
    assert x["vendor_tier"] == "data_subprocessor_tier"
    assert x["third_party_vendor_count"] == 8.0 and x["open_vendor_finding_count"] == 6.0
    assert x["control_results"]["TPR-01"] == "fail"
    assert x["control_results"]["TPR-02"] == "fail"
    assert x["control_results"]["TPR-03"] == "fail"
    assert x["control_results"]["TPR-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_screening_and_offboarding(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TPR-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TPR-04", "TPR-05"}
    assert {f["control"] for f in x["findings"]} == {"TPR-04", "TPR-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("concentration-risk / geopolitical supply-chain screening " in f["message"] for f in x["findings"])
    assert any("offboarding and contract-termination access revocation SLA (at most 24 hours) " in f["message"] for f in x["findings"])
    assert x["concentration_risk_and_geopolitical_supply_chain_screening_maintained"] == 0
    assert x["fourth_party_subprocessor_inventory_maintained"] == 1
    assert x["offboarding_contract_termination_access_revocation_sla_24_hours_enforced"] == 0
    assert x["least_privilege_third_party_identity_federation_sso_saml_mfa_enforced"] == 1
    assert x["scoped_api_tokens_and_zero_shared_vendor_accounts_enforced"] == 1
    assert x["control_results"]["TPR-05"] == "fail"
    assert x["control_results"]["TPR-04"] == "fail"
    assert x["vendor_tier"] == "defense_subtier_cui_supplier"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("tiered_vendor_risk_intake_enforced", "TPR-01", "TPR-01", "critical"),
    ("contractual_cybersecurity_addendum_dpa_right_to_audit_signed", "TPR-02", "TPR-02", "high"),
    ("least_privilege_third_party_identity_federation_sso_saml_mfa_enforced", "TPR-03", "TPR-03", "high"),
    ("fourth_party_subprocessor_inventory_maintained", "TPR-04", "TPR-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_vendor_and_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"tiered_vendor_risk_intake_enforced": 0,
                                               "third_party_vendor_count": 30.0, "open_vendor_finding_count": 45.0,
                                               "last_critical_vendor_security_reassessment_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TPR-01", "TPR-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "third-party vendors 30.0" in msgs["TPR-01"]
    assert "open vendor findings 45.0" in msgs["TPR-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-53 Rev 5 SR-6", "NIST SP 800-53 Rev 5 SR-3"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"current_soc2_type_ii_iso27001_fedramp_attestation_before_production_data_access_verified": 0}),
                                    ("RECORD", {"offboarding_contract_termination_access_revocation_sla_24_hours_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"TPR-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "current SOC 2 Type II / ISO 27001 / FedRAMP attestation prior to production data access" in y["findings"][0]["message"]
    assert y["control_results"]["TPR-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"TPR-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["TPR-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"breach_notice_72_hour_sla_and_subprocessor_flow_down_tracked": 0}),
                                    ("SOCALERT", {"scoped_api_tokens_and_zero_shared_vendor_accounts_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"TPR-02"}
    assert y["finding_count"] == 1 and "72-hour breach notice SLA and subprocessor flow-down" in y["findings"][0]["message"]
    assert y["control_results"]["TPR-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"TPR-03"}
    assert y["finding_count"] == 1 and "scoped API tokens and zero shared vendor accounts" in y["findings"][0]["message"]
    assert y["control_results"]["TPR-03"] == "fail"


def test_critical_vendor_security_reassessment_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_critical_vendor_security_reassessment_date": _ago(180)}),
        ("D181", {"last_critical_vendor_security_reassessment_date": _ago(181)}),
        ("MISSING", {"last_critical_vendor_security_reassessment_date": None}),
        ("BAD", {"last_critical_vendor_security_reassessment_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_critical_vendor_security_reassessment"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"TPR-06"}, k
    assert _one(d, "MISSING")["critical_vendor_security_reassessment_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["critical_vendor_security_reassessment_age_days"] == 181
    assert _one(d, "D181")["control_results"]["TPR-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_subprocessor_register_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_subprocessor_register_review_date": _ago(365)}),
        ("E366", {"last_subprocessor_register_review_date": _ago(366)}),
        ("MISSING", {"last_subprocessor_register_review_date": None}),
        ("BAD", {"last_subprocessor_register_review_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_subprocessor_register_review"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"TPR-06"}, k
    assert _one(d, "E366")["subprocessor_register_review_age_days"] == 366
    assert _one(d, "E366")["control_results"]["TPR-06"] == "at_risk"


def test_invalid_vendor_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"vendor_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"vendor_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"TPR-06"}
    assert x["invalid_vendor_tier"] is True
    assert x["control_results"]["TPR-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_vendor_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"vendor_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"vendor_tier": "Managed-Service-Partner"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["vendor_tier"] == "managed_service_partner"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"vendor_tier": "Federal-SaaS-Cloud-Provider"})]))
    assert _one(d2, "TIER-ALT2")["vendor_tier"] == "federal_saas_cloud_provider"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"breach_notice_72_hour_sla_and_subprocessor_flow_down_tracked": 0, "last_subprocessor_register_review_date": None,
                   "last_critical_vendor_security_reassessment_date": None, "vendor_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TPR-02", "TPR-06"}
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


def test_vendor_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, vendor_tier="defense_subtier_cui_supplier")) == ["TPR-R06", "TPR-R01"]
    d = _get(client, vendor_tier="managed_service_partner")
    assert _keys(d) == ["TPR-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["vendor_tier"] == "managed_service_partner"
    assert _keys(_get(client, vendor_tier="Defense-Subtier-CUI-Supplier")) == ["TPR-R06", "TPR-R01"]
    assert _get(client, vendor_tier="federal_saas_cloud_provider")["summary"]["total_records"] == 1
    assert _get(client, vendor_tier="enterprise_critical_vendor")["summary"]["total_records"] == 1
    assert _get(client, vendor_tier="data_subprocessor_tier")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["TPR-R05", "TPR-R06"]
    assert _keys(_get(client, status="at_risk")) == ["TPR-R03", "TPR-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["TPR-R01", "TPR-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", vendor_tier="data_subprocessor_tier")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", vendor_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"vendor_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_critical_vendor_security_reassessment_date": _ago(5),
                                            "last_subprocessor_register_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=180)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"TPR-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80053_iso27001_tprm_vendor_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    y = _one(d, "ASOF")
    assert _codes(y) == {"TPR-06"} and y["finding_count"] == 2
    assert y["stale_subprocessor_register_review"] is True and y["stale_critical_vendor_security_reassessment"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80053_iso27001_tprm_vendor_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-53 Rev 5 & ISO/IEC 27001 Enterprise Third-Party Vendor Risk Management (TPRM), Subprocessor & SaaS Supply-Chain Hygiene Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "TPR-R01" in r2.text and "TPR-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, least_privilege_third_party_identity_federation_sso_saml_mfa_enforced=0)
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
    d = kcontracts.build_govcon_nist80053_iso27001_tprm_vendor_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "vendor_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"TPR-R03", "TPR-R04", "TPR-R05", "TPR-R06"}
    assert d["findings"][0]["record_code"] == "TPR-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-53 Rev 5 SR-6", "ISO/IEC 27001 A.5.20", "NIST SP 800-53 Rev 5 AC-2",
                       "NIST SP 800-161 Rev 1", "ISO/IEC 27001 A.5.11", "NIST SP 800-53 Rev 5 SR-3"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4090_govcon_nist80053_iso27001_tprm_vendor_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80053_iso27001_tprm_vendor_audit)
    src += inspect.getsource(kcontracts._tpr4090_rows)
    assert "FROM k_govcon_nist80053_iso27001_tprm_vendor_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80053_iso27001_tprm_vendor_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80053_iso27001_tprm_vendor_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80053_iso27001_tprm_vendor_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80053_iso27001_tprm_vendor_audit).lower()
    block += kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80053_ISO27001_TPRM_VENDOR_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
