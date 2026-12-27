"""Tests for v32.90 CSA CCM v4.0 / CAIQ v4 Multi-Cloud Vendor Assurance & Shared-Responsibility Matrix Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3290_ccm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3290_govcon_csa_ccm_v4_caiq_vendor_audits"

URL = "/api/v1/contracts/govcon-csa-ccm-v4-caiq-vendor-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_csa_ccm_v4_caiq_vendor_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "cloud_model_tier",
    "assurance_lead", "contract_value_usd", "caiq_questionnaire_completeness_current",
    "csa_star_registry_listing_current", "ssrm_ownership_clarity_current",
    "zero_unowned_ssrm_gaps_current", "multicloud_identity_federation_current",
    "customer_key_mgmt_tenant_isolation_current", "supply_chain_fourth_party_register_current",
    "contractual_breach_notice_sla_current", "cloud_logging_telemetry_export_current",
    "incident_response_joint_runbook_current", "annual_ccm_reassessment_cadence_current",
    "high_risk_vendor_finding_remediation_current",
    "unanswered_caiq_controls", "unowned_ssrm_gaps",
    "last_caiq_submission_date", "last_ssrm_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_csa_ccm_v4_caiq_vendor_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "caiq_questionnaire_completeness_current", "csa_star_registry_listing_current",
    "ssrm_ownership_clarity_current", "zero_unowned_ssrm_gaps_current",
    "multicloud_identity_federation_current", "customer_key_mgmt_tenant_isolation_current",
    "supply_chain_fourth_party_register_current", "contractual_breach_notice_sla_current",
    "cloud_logging_telemetry_export_current", "incident_response_joint_runbook_current",
    "annual_ccm_reassessment_cadence_current", "high_risk_vendor_finding_remediation_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_CLAUSE_REFS)
CONTROLS = ["CCM-01", "CCM-02", "CCM-03", "CCM-04", "CCM-05", "CCM-06"]
TIERS = ["iaas_hyperscaler", "paas_managed_platform", "saas_enterprise_tier1",
         "multi_cloud_broker", "govcloud_regulated_csp"]
SEED_KEYS = ["CCM-S01", "CCM-S02", "CCM-S03", "CCM-S04", "CCM-S05", "CCM-S06"]
SEVERITY_SORTED = ["CCM-S05", "CCM-S06", "CCM-S03", "CCM-S04", "CCM-S01", "CCM-S02"]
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
    kcontracts.ensure_govcon_csa_ccm_v4_caiq_vendor_audits_table()
    c.execute("DELETE FROM k_govcon_csa_ccm_v4_caiq_vendor_audits")


def _row(c, key, **kw):
    # Default: healthy IaaS hyperscaler vendor assurance program, every CCM-01..CCM-06
    # control in place, no unanswered CAIQ controls, no unowned SSRM gaps,
    # CAIQ submission 45 days ago, SSRM review 30 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test IaaS Hyperscaler Vendor Assurance Program",
        business_unit="Test Vendor Assurance Unit", cloud_model_tier="iaas_hyperscaler",
        assurance_lead="Test Vendor Assurance Lead", contract_value_usd=1000000.0,
        caiq_questionnaire_completeness_current=1, csa_star_registry_listing_current=1,
        ssrm_ownership_clarity_current=1, zero_unowned_ssrm_gaps_current=1,
        multicloud_identity_federation_current=1, customer_key_mgmt_tenant_isolation_current=1,
        supply_chain_fourth_party_register_current=1, contractual_breach_notice_sla_current=1,
        cloud_logging_telemetry_export_current=1, incident_response_joint_runbook_current=1,
        annual_ccm_reassessment_cadence_current=1, high_risk_vendor_finding_remediation_current=1,
        unanswered_caiq_controls=0, unowned_ssrm_gaps=0,
        last_caiq_submission_date=_ago(45), last_ssrm_review_date=_ago(30),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["program_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["program_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3290_ccm", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_csa_ccm_v4_caiq_vendor_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_csa_ccm_v4_caiq_vendor_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_csa_ccm_v4_caiq_vendor_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_csa_ccm_v4_caiq_vendor_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("unanswered_caiq_controls", "unowned_ssrm_gaps", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "cloud_model_tier",
                    "assurance_lead", "contract_value_usd", "unanswered_caiq_controls",
                    "unowned_ssrm_gaps"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_caiq_submission_date", "last_ssrm_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_csa_ccm_v4_caiq_vendor_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_csa_ccm_v4_caiq_vendor_audits")
    kcontracts.ensure_govcon_csa_ccm_v4_caiq_vendor_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_csa_ccm_v4_caiq_vendor_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_csa_ccm_v4_caiq_vendor_audits_table()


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
    assert d["filters"] == {"cloud_model_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "CAIQ v4" in controls[0][1]
    assert "Questionnaire Completeness" in controls[0][1]
    assert "CSA STAR Registry Public Listing Verification" in controls[0][1]
    assert controls[0][2] == "CAIQ v4.0.3 / CSA STAR Registry"
    assert "Shared Security Responsibility Matrix (SSRM)" in controls[1][1]
    assert "Ownership Clarity" in controls[1][1]
    assert "Zero Unowned Control Gaps" in controls[1][1]
    assert controls[1][2] == "CSA CCM v4.0 SSRM"
    assert "Multi-Cloud Identity Federation (IAM)" in controls[2][1]
    assert "Customer Key-Management (KMS/CEK)" in controls[2][1]
    assert "Tenant Boundary Isolation" in controls[2][1]
    assert controls[2][2] == "CSA CCM v4.0 IAM / CEK"
    assert "Supply-Chain & Fourth-Party Sub-Processor Risk Register (CCM STA)" in controls[3][1]
    assert "Contractual Breach-Notice SLAs" in controls[3][1]
    assert controls[3][2] == "CSA CCM v4.0 STA"
    assert "Cloud Logging, Continuous Telemetry Export" in controls[4][1]
    assert "Incident-Response Joint Runbook Alignment" in controls[4][1]
    assert controls[4][2] == "CSA CCM v4.0 LOG / SEF"
    assert "Annual CCM v4.0 Independent Re-Assessment Cadence" in controls[5][1]
    assert "Remediation Tracking for High-Risk Vendor Findings" in controls[5][1]
    assert controls[5][2] == "CSA CCM v4.0 / NIST SP 800-53"
    assert tuple(kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_CAIQ_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_SSRM_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, cloud_model_tier, contract_value_usd "
                         "FROM k_govcon_csa_ccm_v4_caiq_vendor_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["iaas_hyperscaler", "saas_enterprise_tier1",
                                    "paas_managed_platform", "multi_cloud_broker",
                                    "govcloud_regulated_csp", "iaas_hyperscaler"]
    assert sum(r[2] for r in rows) == 910000000.0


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
    assert sm["portfolio_value_usd"] == 910000000.0
    assert sm["at_risk_value_usd"] == 515000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 215000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [110000000.0, 135000000.0]
    assert sum(by["compliant"]) == 395000000.0
    assert sum(by["at_risk"]) == 270000000.0
    assert sum(by["non_compliant"]) == 245000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 515000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["CCM-01"]["failing_count"] == 1 and roll["CCM-01"]["at_risk_count"] == 1
    assert roll["CCM-02"]["failing_count"] == 2 and roll["CCM-02"]["at_risk_count"] == 1
    assert roll["CCM-03"]["failing_count"] == 1 and roll["CCM-03"]["at_risk_count"] == 0
    assert roll["CCM-04"]["failing_count"] == 1 and roll["CCM-04"]["at_risk_count"] == 0
    assert roll["CCM-05"]["failing_count"] == 1 and roll["CCM-05"]["at_risk_count"] == 0
    assert roll["CCM-06"]["failing_count"] == 1 and roll["CCM-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CCM-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["cloud_model_tier"] == "iaas_hyperscaler"
    assert a["caiq_submission_age_days"] == 45 and a["ssrm_review_age_days"] == 30
    assert a["unanswered_caiq_controls"] == 0 and a["unowned_ssrm_gaps"] == 0
    assert a["contract_value_usd"] == 215000000.0
    assert "IaaS Hyperscaler" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CCM-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["cloud_model_tier"] == "saas_enterprise_tier1"
    assert b["caiq_submission_age_days"] == 80 and b["ssrm_review_age_days"] == 60
    assert b["contract_value_usd"] == 180000000.0
    assert "SaaS Enterprise" in b["program_name"]


def test_seeded_at_risk_stale_caiq_submission(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CCM-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_caiq_submission"}
    assert x["findings"][0]["clause_ref"] == "CAIQ v4.0.3 / CSA STAR Registry"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "CCM-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["cloud_model_tier"] == "paas_managed_platform"
    assert x["caiq_submission_age_days"] == 400 and x["stale_caiq_submission"] is True
    assert x["stale_ssrm_review"] is False
    assert x["control_results"]["CCM-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_ssrm_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CCM-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ssrm_review"}
    assert x["findings"][0]["clause_ref"] == "CSA CCM v4.0 SSRM"
    assert x["findings"][0]["control"] == "CCM-02"
    assert "210 days ago" in x["findings"][0]["message"]
    assert x["cloud_model_tier"] == "multi_cloud_broker"
    assert x["ssrm_review_age_days"] == 210 and x["stale_ssrm_review"] is True
    assert x["stale_caiq_submission"] is False
    assert x["control_results"]["CCM-02"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_unanswered_caiq_controls(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CCM-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"caiq_questionnaire_completeness_not_current", "csa_star_registry_listing_not_current",
                         "unanswered_caiq_controls_present",
                         "ssrm_ownership_clarity_not_current",
                         "zero_unowned_ssrm_gaps_not_current"}
    assert x["cloud_model_tier"] == "govcloud_regulated_csp"
    assert x["control_results"]["CCM-01"] == "fail"
    assert x["control_results"]["CCM-02"] == "fail"
    assert x["control_results"]["CCM-03"] == "pass"
    assert x["unanswered_caiq_controls"] == 4
    assert "4 unanswered" in next(
        f["message"] for f in x["findings"] if f["code"] == "unanswered_caiq_controls_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 135000000.0
    assert "GovCloud" in x["program_name"]


def test_seeded_non_compliant_unowned_ssrm_gaps_and_supply_chain(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CCM-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unowned_ssrm_gaps_present",
                         "multicloud_identity_federation_not_current",
                         "customer_key_mgmt_tenant_isolation_not_current",
                         "supply_chain_fourth_party_register_not_current",
                         "contractual_breach_notice_sla_not_current",
                         "cloud_logging_telemetry_export_not_current",
                         "incident_response_joint_runbook_not_current",
                         "annual_ccm_reassessment_cadence_not_current",
                         "high_risk_vendor_finding_remediation_not_current"}
    assert {f["control"] for f in x["findings"]} == {"CCM-02", "CCM-03", "CCM-04", "CCM-05", "CCM-06"}
    assert x["unowned_ssrm_gaps"] == 6 and x["unanswered_caiq_controls"] == 0
    assert "6 unowned" in next(
        f["message"] for f in x["findings"] if f["code"] == "unowned_ssrm_gaps_present")
    assert x["cloud_model_tier"] == "iaas_hyperscaler"
    assert x["contract_value_usd"] == 110000000.0


@pytest.mark.parametrize("col,code,control", [
    ("caiq_questionnaire_completeness_current", "caiq_questionnaire_completeness_not_current", "CCM-01"),
    ("csa_star_registry_listing_current", "csa_star_registry_listing_not_current", "CCM-01"),
    ("ssrm_ownership_clarity_current", "ssrm_ownership_clarity_not_current", "CCM-02"),
    ("zero_unowned_ssrm_gaps_current", "zero_unowned_ssrm_gaps_not_current", "CCM-02"),
    ("multicloud_identity_federation_current", "multicloud_identity_federation_not_current", "CCM-03"),
    ("customer_key_mgmt_tenant_isolation_current", "customer_key_mgmt_tenant_isolation_not_current", "CCM-03"),
    ("supply_chain_fourth_party_register_current", "supply_chain_fourth_party_register_not_current", "CCM-04"),
    ("contractual_breach_notice_sla_current", "contractual_breach_notice_sla_not_current", "CCM-04"),
    ("cloud_logging_telemetry_export_current", "cloud_logging_telemetry_export_not_current", "CCM-05"),
    ("incident_response_joint_runbook_current", "incident_response_joint_runbook_not_current", "CCM-05"),
    ("annual_ccm_reassessment_cadence_current", "annual_ccm_reassessment_cadence_not_current", "CCM-06"),
    ("high_risk_vendor_finding_remediation_current", "high_risk_vendor_finding_remediation_not_current", "CCM-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("gaps,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_unowned_ssrm_gaps_threshold(monkeypatch, gaps, expected):
    d = _get(_custom(monkeypatch, [("GAP", {"unowned_ssrm_gaps": gaps})]))
    x = _one(d, "GAP")
    assert x["status"] == expected
    assert x["unowned_ssrm_gaps"] == gaps
    if expected == "non_compliant":
        assert _codes(x) == {"unowned_ssrm_gaps_present"}
        assert x["findings"][0]["control"] == "CCM-02"
        assert x["control_results"]["CCM-02"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("unanswered,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unanswered_caiq_controls_threshold(monkeypatch, unanswered, expected):
    d = _get(_custom(monkeypatch, [("CAIQ", {"unanswered_caiq_controls": unanswered})]))
    x = _one(d, "CAIQ")
    assert x["status"] == expected
    assert x["unanswered_caiq_controls"] == unanswered
    if expected == "non_compliant":
        assert _codes(x) == {"unanswered_caiq_controls_present"}
        assert x["findings"][0]["control"] == "CCM-01"
        assert x["control_results"]["CCM-01"] == "fail"
    else:
        assert x["findings"] == []


def test_caiq_submission_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_caiq_submission_date": _ago(365)}),
        ("A366", {"last_caiq_submission_date": _ago(366)}),
        ("MISSING", {"last_caiq_submission_date": None}),
        ("BAD", {"last_caiq_submission_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_caiq_submission"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_caiq_submission"}, k
    assert _one(d, "MISSING")["caiq_submission_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["caiq_submission_age_days"] == 366
    assert _one(d, "A366")["control_results"]["CCM-01"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_ssrm_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S180", {"last_ssrm_review_date": _ago(180)}),
        ("S181", {"last_ssrm_review_date": _ago(181)}),
        ("MISSING", {"last_ssrm_review_date": None}),
        ("BAD", {"last_ssrm_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "S180")["status"] == "compliant" and _one(d, "S180")["stale_ssrm_review"] is False
    for k in ("S181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ssrm_review"}, k
    assert _one(d, "S181")["ssrm_review_age_days"] == 181
    assert _one(d, "S181")["control_results"]["CCM-02"] == "at_risk"


def test_invalid_cloud_model_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"cloud_model_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_cloud_model_tier"}
    assert x["control_results"]["CCM-01"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_cloud_model_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"cloud_model_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"cloud_model_tier": "IaaS-Hyperscaler"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["cloud_model_tier"] == "iaas_hyperscaler"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"cloud_model_tier": "GovCloud Regulated CSP"})]))
    assert _one(d2, "TIER-ALT2")["cloud_model_tier"] == "govcloud_regulated_csp"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"contractual_breach_notice_sla_current": 0, "last_ssrm_review_date": None,
                   "last_caiq_submission_date": None, "cloud_model_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"contractual_breach_notice_sla_not_current", "stale_ssrm_review",
                         "stale_caiq_submission", "invalid_cloud_model_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["unanswered_caiq_controls"] == 0 and x["unowned_ssrm_gaps"] == 0


def test_cloud_model_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, cloud_model_tier="iaas_hyperscaler")) == ["CCM-S06", "CCM-S01"]
    d = _get(client, cloud_model_tier="paas_managed_platform")
    assert _keys(d) == ["CCM-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["cloud_model_tier"] == "paas_managed_platform"
    assert _keys(_get(client, cloud_model_tier="IaaS-Hyperscaler")) == ["CCM-S06", "CCM-S01"]
    assert _get(client, cloud_model_tier="saas_enterprise_tier1")["summary"]["total_records"] == 1
    assert _get(client, cloud_model_tier="multi_cloud_broker")["summary"]["total_records"] == 1
    assert _get(client, cloud_model_tier="govcloud_regulated_csp")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CCM-S05", "CCM-S06"]
    assert _keys(_get(client, status="at_risk")) == ["CCM-S03", "CCM-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CCM-S01", "CCM-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", cloud_model_tier="iaas_hyperscaler")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", cloud_model_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"cloud_model_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, unowned_ssrm_gaps=1)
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
    d = kcontracts.build_govcon_csa_ccm_v4_caiq_vendor_audit(org_id=None)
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
        assert set(f) == {"code", "severity", "control", "program_code", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"CCM-S03", "CCM-S04", "CCM-S05", "CCM-S06"}
    assert d["findings"][0]["program_code"] == "CCM-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("CAIQ v4.0.3 / CSA STAR Registry", "CSA CCM v4.0 SSRM", "CSA CCM v4.0 IAM / CEK",
                       "CSA CCM v4.0 STA", "CSA CCM v4.0 LOG / SEF", "CSA CCM v4.0 / NIST SP 800-53"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3290_govcon_csa_ccm_v4_caiq_vendor_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_csa_ccm_v4_caiq_vendor_audit)
    assert "FROM k_govcon_csa_ccm_v4_caiq_vendor_audits WHERE org_id = ?" in src
    assert "ensure_govcon_csa_ccm_v4_caiq_vendor_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_csa_ccm_v4_caiq_vendor_audit).lower()
    block += kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_CSA_CCM_V4_CAIQ_VENDOR_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
