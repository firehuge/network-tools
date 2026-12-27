"""Tests for v35.00 GovCon/Enterprise CISA SCuBA & NIST SP 800-63B Enterprise Identity, Phishing-Resistant MFA & SaaS Tenant Baseline Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3500_scuba_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_cisa_scuba_nist80063b_iam_saas_audits"

URL = "/api/v1/contracts/govcon-cisa-scuba-nist80063b-iam-saas-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cisa_scuba_nist80063b_iam_saas_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "tenant_program_name", "tenant_tier",
    "contract_value_usd", "phishing_resistant_aal3_mfa_enforced",
    "legacy_auth_blocked_and_session_timeout_active", "privileged_jit_pim_and_breakglass_enforced",
    "unified_audit_log_and_dmarc_p_reject_active", "standing_unprotected_admin_or_oauth_apps_count",
    "last_scuba_baseline_scan_date", "last_privileged_access_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_cisa_scuba_nist80063b_iam_saas_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "phishing_resistant_aal3_mfa_enforced", "legacy_auth_blocked_and_session_timeout_active",
    "privileged_jit_pim_and_breakglass_enforced", "unified_audit_log_and_dmarc_p_reject_active",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_CLAUSE_REFS)
CONTROLS = ["SC-01", "SC-02", "SC-03", "SC-04", "SC-05", "SC-06"]
TIERS = ["federal_gcc_high_m365", "google_workspace_enterprise", "okta_entra_sso_idp",
         "salesforce_servicenow_saas", "multi_tenant_b2b_cloud"]
SEED_KEYS = ["SCUBA-01", "SCUBA-02", "SCUBA-03", "SCUBA-04", "SCUBA-05", "SCUBA-06"]
SEVERITY_SORTED = ["SCUBA-05", "SCUBA-06", "SCUBA-03", "SCUBA-04", "SCUBA-01", "SCUBA-02"]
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
    kcontracts.ensure_govcon_cisa_scuba_nist80063b_iam_saas_audits_table()
    c.execute("DELETE FROM k_govcon_cisa_scuba_nist80063b_iam_saas_audits")


def _row(c, key, **kw):
    # Default: healthy federal GCC High M365 tenant program, phishing-resistant AAL3 MFA
    # (FIDO2/WebAuthn or PIV/CAC) enforced for all users and privileged admins, legacy auth
    # protocols blocked and strict idle/re-auth session timeouts enforced, 2-8 global admin
    # cap with JIT/PIM role activation and hardware-key break-glass accounts enforced,
    # DMARC p=reject with DKIM/SPF and SIEM unified audit-log streaming active, no standing
    # privileged accounts without AAL3 MFA or unapproved high-privilege OAuth apps,
    # Scuba baseline scan 30 days ago, privileged access review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, tenant_program_name="Test Federal GCC High M365 Tenant Program",
        tenant_tier="federal_gcc_high_m365",
        contract_value_usd=1000000.0,
        phishing_resistant_aal3_mfa_enforced=1, legacy_auth_blocked_and_session_timeout_active=1,
        privileged_jit_pim_and_breakglass_enforced=1, unified_audit_log_and_dmarc_p_reject_active=1,
        standing_unprotected_admin_or_oauth_apps_count=0,
        last_privileged_access_review_date=_ago(40), last_scuba_baseline_scan_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3500_scuba", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_cisa_scuba_nist80063b_iam_saas_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cisa_scuba_nist80063b_iam_saas_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_cisa_scuba_nist80063b_iam_saas_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_cisa_scuba_nist80063b_iam_saas_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("standing_unprotected_admin_or_oauth_apps_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "standing_unprotected_admin_or_oauth_apps_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "tenant_program_name", "tenant_tier", "last_privileged_access_review_date",
                    "last_scuba_baseline_scan_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_cisa_scuba_nist80063b_iam_saas_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cisa_scuba_nist80063b_iam_saas_audits")
    kcontracts.ensure_govcon_cisa_scuba_nist80063b_iam_saas_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cisa_scuba_nist80063b_iam_saas_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_cisa_scuba_nist80063b_iam_saas_audits_table()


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
    assert d["filters"] == {"tenant_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Phishing-Resistant AAL3 MFA" in controls[0][1] and "FIDO2/WebAuthn or PIV/CAC" in controls[0][1]
    assert controls[0][2] == "CISA SCuBA MS.AAD.3.1 & NIST SP 800-63B AAL3"
    assert "Legacy Auth Protocols Blocked" in controls[1][1] and "Session Timeouts" in controls[1][1]
    assert controls[1][2] == "CISA SCuBA MS.AAD.1.1 & NIST SP 800-63B Sec 7.2"
    assert "2-8 Global Admin Cap" in controls[2][1] and "Hardware-Key Break-Glass Accounts" in controls[2][1]
    assert controls[2][2] == "CISA SCuBA MS.AAD.7.x"
    assert "DMARC p=reject with DKIM/SPF" in controls[3][1] and "SIEM Unified Audit-Log Streaming" in controls[3][1]
    assert controls[3][2] == "CISA SCuBA MS.EXO.4.x & BOD 18-01"
    assert "Standing Privileged Accounts Without AAL3 MFA" in controls[4][1]
    assert controls[4][2] == "CISA SCuBA MS.AAD & NIST SP 800-63B AAL3"
    assert "Quarterly CISA ScubaGear / ScubaGoggles SaaS Tenant Baseline Scan" in controls[5][1]
    assert "Semi-Annual Privileged Role & OAuth App Consent Review" in controls[5][1]
    assert controls[5][2] == "CISA SCuBA Periodic Review"
    assert tuple(kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_ACCESS_REVIEW_MAX_AGE_DAYS == 180
    assert kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_SCAN_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, tenant_tier, contract_value_usd "
                         "FROM k_govcon_cisa_scuba_nist80063b_iam_saas_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_gcc_high_m365", "google_workspace_enterprise", "okta_entra_sso_idp",
                                    "salesforce_servicenow_saas", "multi_tenant_b2b_cloud", "federal_gcc_high_m365"]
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
    assert roll["SC-06"]["failing_count"] == 0 and roll["SC-06"]["at_risk_count"] == 2
    assert roll["SC-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SCUBA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["tenant_tier"] == "federal_gcc_high_m365"
    assert a["privileged_access_review_age_days"] == 45 and a["scuba_baseline_scan_age_days"] == 20
    assert a["standing_unprotected_admin_or_oauth_apps_count"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal GCC High M365" in a["tenant_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SCUBA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["tenant_tier"] == "google_workspace_enterprise"
    assert b["privileged_access_review_age_days"] == 90 and b["scuba_baseline_scan_age_days"] == 40
    assert b["contract_value_usd"] == 190000000.0
    assert "Google Workspace Enterprise" in b["tenant_program_name"]


def test_seeded_at_risk_stale_privileged_access_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCUBA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_privileged_access_review"}
    assert x["findings"][0]["clause_ref"] == "CISA SCuBA Periodic Review"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SC-06"
    assert "215 days ago" in x["findings"][0]["message"]
    assert x["tenant_tier"] == "okta_entra_sso_idp"
    assert x["privileged_access_review_age_days"] == 215 and x["stale_privileged_access_review"] is True
    assert x["stale_scuba_baseline_scan"] is False
    assert x["control_results"]["SC-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_scuba_baseline_scan(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCUBA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_scuba_baseline_scan"}
    assert x["findings"][0]["clause_ref"] == "CISA SCuBA Periodic Review"
    assert x["findings"][0]["control"] == "SC-06"
    assert "125 days ago" in x["findings"][0]["message"]
    assert x["tenant_tier"] == "salesforce_servicenow_saas"
    assert x["scuba_baseline_scan_age_days"] == 125 and x["stale_scuba_baseline_scan"] is True
    assert x["stale_privileged_access_review"] is False
    assert x["control_results"]["SC-06"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_missing_aal3_mfa_legacy_auth_blocking_and_jit_pim(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCUBA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"phishing_resistant_aal3_mfa_missing", "legacy_auth_blocked_and_session_timeout_missing",
                         "privileged_jit_pim_and_breakglass_missing"}
    assert {f["control"] for f in x["findings"]} == {"SC-01", "SC-02", "SC-03"}
    assert x["tenant_tier"] == "multi_tenant_b2b_cloud"
    assert x["control_results"]["SC-01"] == "fail"
    assert x["control_results"]["SC-02"] == "fail"
    assert x["control_results"]["SC-03"] == "fail"
    assert x["control_results"]["SC-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_dmarc_missing_and_standing_unprotected_admins(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCUBA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unified_audit_log_and_dmarc_p_reject_missing", "standing_unprotected_admin_or_oauth_apps_present"}
    assert {f["control"] for f in x["findings"]} == {"SC-04", "SC-05"}
    assert x["standing_unprotected_admin_or_oauth_apps_count"] == 3
    assert "3 standing privileged account(s) without AAL3 MFA or unapproved high-privilege OAuth app(s)" in next(
        f["message"] for f in x["findings"] if f["code"] == "standing_unprotected_admin_or_oauth_apps_present")
    assert x["tenant_tier"] == "federal_gcc_high_m365"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control", [
    ("phishing_resistant_aal3_mfa_enforced", "phishing_resistant_aal3_mfa_missing", "SC-01"),
    ("legacy_auth_blocked_and_session_timeout_active", "legacy_auth_blocked_and_session_timeout_missing", "SC-02"),
    ("privileged_jit_pim_and_breakglass_enforced", "privileged_jit_pim_and_breakglass_missing", "SC-03"),
    ("unified_audit_log_and_dmarc_p_reject_active", "unified_audit_log_and_dmarc_p_reject_missing", "SC-04"),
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
def test_standing_unprotected_admin_or_oauth_apps_count_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"standing_unprotected_admin_or_oauth_apps_count": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["standing_unprotected_admin_or_oauth_apps_count"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"standing_unprotected_admin_or_oauth_apps_present"}
        assert x["findings"][0]["control"] == "SC-05"
        assert x["findings"][0]["clause_ref"] == "CISA SCuBA MS.AAD & NIST SP 800-63B AAL3"
        assert x["control_results"]["SC-05"] == "fail"
    else:
        assert x["findings"] == []


def test_privileged_access_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A180", {"last_privileged_access_review_date": _ago(180)}),
        ("A181", {"last_privileged_access_review_date": _ago(181)}),
        ("MISSING", {"last_privileged_access_review_date": None}),
        ("BAD", {"last_privileged_access_review_date": "not-a-date"}),
    ]))
    assert _one(d, "A180")["status"] == "compliant" and _one(d, "A180")["stale_privileged_access_review"] is False
    for k in ("A181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_privileged_access_review"}, k
    assert _one(d, "MISSING")["privileged_access_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A181")["privileged_access_review_age_days"] == 181
    assert _one(d, "A181")["control_results"]["SC-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_scuba_baseline_scan_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_scuba_baseline_scan_date": _ago(90)}),
        ("D91", {"last_scuba_baseline_scan_date": _ago(91)}),
        ("MISSING", {"last_scuba_baseline_scan_date": None}),
        ("BAD", {"last_scuba_baseline_scan_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_scuba_baseline_scan"] is False
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_scuba_baseline_scan"}, k
    assert _one(d, "D91")["scuba_baseline_scan_age_days"] == 91
    assert _one(d, "D91")["control_results"]["SC-06"] == "at_risk"


def test_invalid_tenant_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"tenant_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"tenant_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_tenant_tier"}
    assert x["control_results"]["SC-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_tenant_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"tenant_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"tenant_tier": "Federal-GCC-High-M365"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["tenant_tier"] == "federal_gcc_high_m365"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"tenant_tier": "Salesforce ServiceNow SaaS"})]))
    assert _one(d2, "TIER-ALT2")["tenant_tier"] == "salesforce_servicenow_saas"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"privileged_jit_pim_and_breakglass_enforced": 0, "last_privileged_access_review_date": None,
                   "last_scuba_baseline_scan_date": None, "tenant_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"privileged_jit_pim_and_breakglass_missing", "stale_privileged_access_review",
                         "stale_scuba_baseline_scan", "invalid_tenant_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["standing_unprotected_admin_or_oauth_apps_count"] == 0


def test_tenant_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, tenant_tier="federal_gcc_high_m365")) == ["SCUBA-06", "SCUBA-01"]
    d = _get(client, tenant_tier="salesforce_servicenow_saas")
    assert _keys(d) == ["SCUBA-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["tenant_tier"] == "salesforce_servicenow_saas"
    assert _keys(_get(client, tenant_tier="Federal-GCC-High-M365")) == ["SCUBA-06", "SCUBA-01"]
    assert _get(client, tenant_tier="google_workspace_enterprise")["summary"]["total_records"] == 1
    assert _get(client, tenant_tier="okta_entra_sso_idp")["summary"]["total_records"] == 1
    assert _get(client, tenant_tier="multi_tenant_b2b_cloud")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SCUBA-05", "SCUBA-06"]
    assert _keys(_get(client, status="at_risk")) == ["SCUBA-03", "SCUBA-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SCUBA-01", "SCUBA-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", tenant_tier="multi_tenant_b2b_cloud")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", tenant_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"tenant_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_scuba_baseline_scan_date": _ago(30),
                                            "last_privileged_access_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=100)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_scuba_baseline_scan"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_cisa_scuba_nist80063b_iam_saas_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=200))
    assert _codes(_one(d, "ASOF")) == {"stale_privileged_access_review", "stale_scuba_baseline_scan"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_cisa_scuba_nist80063b_iam_saas_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# CISA SCuBA & NIST SP 800-63B Enterprise Identity, Phishing-Resistant MFA & SaaS Tenant Baseline Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "SCUBA-01" in r2.text and "SCUBA-05" not in r2.text


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, standing_unprotected_admin_or_oauth_apps_count=1)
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
    d = kcontracts.build_govcon_cisa_scuba_nist80063b_iam_saas_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "tenant_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"SCUBA-03", "SCUBA-04", "SCUBA-05", "SCUBA-06"}
    assert d["findings"][0]["record_code"] == "SCUBA-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("CISA SCuBA MS.AAD.3.1 & NIST SP 800-63B AAL3",
                       "CISA SCuBA MS.AAD.1.1 & NIST SP 800-63B Sec 7.2",
                       "CISA SCuBA MS.AAD.7.x",
                       "CISA SCuBA MS.EXO.4.x & BOD 18-01",
                       "CISA SCuBA MS.AAD & NIST SP 800-63B AAL3",
                       "CISA SCuBA Periodic Review"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3490_govcon_cisa_scuba_nist80063b_iam_saas_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_cisa_scuba_nist80063b_iam_saas_audit)
    src += inspect.getsource(kcontracts._scuba3500_rows)
    assert "FROM k_govcon_cisa_scuba_nist80063b_iam_saas_audits WHERE org_id = ?" in src
    assert "ensure_govcon_cisa_scuba_nist80063b_iam_saas_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_cisa_scuba_nist80063b_iam_saas_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_cisa_scuba_nist80063b_iam_saas_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_cisa_scuba_nist80063b_iam_saas_audit).lower()
    block += kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_CISA_SCUBA_NIST80063B_IAM_SAAS_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
