"""Tests for v39.80 GovCon/Enterprise NIST SP 800-163 Rev 1 & OWASP MASVS Enterprise Mobile Application Vetting, Code-Signing & SDK Privacy Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3980_mav_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800163_masvs_mobile_app_vetting_audits"

URL = "/api/v1/contracts/govcon-nist800163-masvs-mobile-app-vetting-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800163_masvs_mobile_app_vetting_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "mobile_app_program_name", "mobile_app_tier",
    "contract_value_usd", "formal_predeployment_sast_dast_iast_masvs_l2_vetting_enforced", "zero_unapproved_sideloaded_apk_ipa_enforced",
    "enterprise_codesigning_key_fips_hsm_protection_enforced", "managed_app_store_distribution_signature_pinning_enforced",
    "tls13_certificate_pinning_ats_network_security_config_enforced", "zero_cleartext_http_insecure_webview_bridges_enforced",
    "hardware_keychain_keystore_encrypted_local_storage_enforced", "jailbreak_root_debugger_tamper_detection_active_enforced",
    "third_party_sdk_privacy_manifest_inventory_telemetry_blocked_enforced", "least_privilege_permissions_camera_mic_location_clipboard_enforced",
    "mobile_app_count", "open_mobile_app_gap_count",
    "last_mobile_app_revet_on_release_date", "last_masvs_compliance_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800163_masvs_mobile_app_vetting_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("formal_predeployment_sast_dast_iast_masvs_l2_vetting_enforced", "zero_unapproved_sideloaded_apk_ipa_enforced",
             "enterprise_codesigning_key_fips_hsm_protection_enforced", "managed_app_store_distribution_signature_pinning_enforced",
             "tls13_certificate_pinning_ats_network_security_config_enforced", "zero_cleartext_http_insecure_webview_bridges_enforced",
             "hardware_keychain_keystore_encrypted_local_storage_enforced", "jailbreak_root_debugger_tamper_detection_active_enforced",
             "third_party_sdk_privacy_manifest_inventory_telemetry_blocked_enforced",
             "least_privilege_permissions_camera_mic_location_clipboard_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_CLAUSE_REFS)
CONTROLS = ["MAV-01", "MAV-02", "MAV-03", "MAV-04", "MAV-05", "MAV-06"]
TIERS = ["mission_field_ios_app", "android_enterprise_work_app",
         "byod_managed_container_app", "executive_secure_comms_app",
         "third_party_saas_mobile_app"]
SEED_KEYS = ["MAV-R01", "MAV-R02", "MAV-R03", "MAV-R04", "MAV-R05", "MAV-R06"]
SEVERITY_SORTED = ["MAV-R05", "MAV-R06", "MAV-R03", "MAV-R04", "MAV-R01", "MAV-R02"]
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
    kcontracts.ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()
    c.execute("DELETE FROM k_govcon_nist800163_masvs_mobile_app_vetting_audits")


def _row(c, key, **kw):
    # Default: healthy mission field iOS app tier, formal pre-deployment SAST/DAST/IAST binary vetting against OWASP MASVS-L2 enforced
    # and zero unapproved sideloaded APKs/IPAs, enterprise code-signing key protection in FIPS HSM and Apple/Google managed app-store distribution and signature-pinning enforced,
    # TLS 1.3 + certificate pinning / ATS / Android Network Security Config enforced with zero cleartext HTTP or insecure WebView bridges,
    # hardware Keychain/Keystore encrypted local storage (no plaintext tokens/PII in SQLite/SharedPreferences/logs) and jailbreak/root/debugger tamper detection active,
    # third-party SDK and privacy-manifest inventory blocking unauthorized telemetry/ad-tracking SDKs and least-privilege permissions (camera/mic/location/clipboard) enforced,
    # mobile app re-vetting on release 5 days ago,
    # MASVS compliance review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        mobile_app_program_name="Test Mission Field iOS App",
        mobile_app_tier="mission_field_ios_app",
        contract_value_usd=1000000.0,
        formal_predeployment_sast_dast_iast_masvs_l2_vetting_enforced=1, zero_unapproved_sideloaded_apk_ipa_enforced=1,
        enterprise_codesigning_key_fips_hsm_protection_enforced=1, managed_app_store_distribution_signature_pinning_enforced=1,
        tls13_certificate_pinning_ats_network_security_config_enforced=1, zero_cleartext_http_insecure_webview_bridges_enforced=1,
        hardware_keychain_keystore_encrypted_local_storage_enforced=1, jailbreak_root_debugger_tamper_detection_active_enforced=1,
        third_party_sdk_privacy_manifest_inventory_telemetry_blocked_enforced=1,
        least_privilege_permissions_camera_mic_location_clipboard_enforced=1,
        mobile_app_count=120.0, open_mobile_app_gap_count=45.0,
        last_mobile_app_revet_on_release_date=_ago(5), last_masvs_compliance_review_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3980_mav", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800163_masvs_mobile_app_vetting_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800163_masvs_mobile_app_vetting_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800163_masvs_mobile_app_vetting_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800163_masvs_mobile_app_vetting_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("mobile_app_count", "open_mobile_app_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "mobile_app_count", "open_mobile_app_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "mobile_app_program_name", "mobile_app_tier", "last_masvs_compliance_review_date",
                    "last_mobile_app_revet_on_release_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800163_masvs_mobile_app_vetting_audits")
    kcontracts.ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()
    kcontracts.ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800163_masvs_mobile_app_vetting_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800163_masvs_mobile_app_vetting_audits")
    d = kcontracts.build_govcon_nist800163_masvs_mobile_app_vetting_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()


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
    assert d["filters"] == {"mobile_app_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Formal Pre-Deployment SAST/DAST/IAST Binary Vetting Against OWASP MASVS-L2 with Zero Unapproved Sideloaded APKs/IPAs Across Mission Field iOS, Android Enterprise Work, BYOD Managed Container, Executive Secure Comms and Third-Party SaaS Mobile App Tiers" in controls[0][1]
    assert controls[0][2] == "OWASP MASVS v2.1"
    assert "Enterprise Code-Signing Key Protection in FIPS HSM with Apple/Google Managed App-Store Distribution and Signature-Pinning Enforced" in controls[1][1]
    assert controls[1][2] == "NIAP PP_APP"
    assert "TLS 1.3 + Certificate Pinning / ATS / Android Network Security Config Enforced with Zero Cleartext HTTP or Insecure WebView Bridges" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-163 Rev 1"
    assert "Hardware Keychain/Keystore Encrypted Local Storage (No Plaintext Tokens/PII in SQLite/SharedPreferences/Logs) and Jailbreak/Root/Debugger Tamper Detection Active" in controls[3][1]
    assert controls[3][2] == "OWASP MASVS v2.1"
    assert "Third-Party SDK and Privacy-Manifest Inventory Blocking Unauthorized Telemetry/Ad-Tracking SDKs and Enforcing Least-Privilege Permissions (Camera/Mic/Location/Clipboard)" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 CM-11"
    assert "Periodic Mobile App Re-Vetting on Every Release and MASVS Compliance Review Currency" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53 SA-11"
    assert tuple(kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_REVIEW_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_REVET_MAX_AGE_DAYS == 30


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, mobile_app_tier, contract_value_usd "
                         "FROM k_govcon_nist800163_masvs_mobile_app_vetting_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["mission_field_ios_app", "android_enterprise_work_app",
                                    "byod_managed_container_app", "executive_secure_comms_app",
                                    "third_party_saas_mobile_app", "mission_field_ios_app"]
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
    assert sorted(by["compliant"]) == [180000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 120000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["MAV-04"]["failing_count"] == 1 and roll["MAV-04"]["at_risk_count"] == 0
    assert roll["MAV-04"]["passing_count"] == 5
    assert roll["MAV-05"]["failing_count"] == 1 and roll["MAV-05"]["at_risk_count"] == 0
    assert roll["MAV-05"]["passing_count"] == 5
    assert roll["MAV-06"]["failing_count"] == 0 and roll["MAV-06"]["at_risk_count"] == 2
    assert roll["MAV-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "MAV-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["mobile_app_tier"] == "mission_field_ios_app"
    assert a["mobile_app_revet_on_release_age_days"] == 5 and a["masvs_compliance_review_age_days"] == 30
    assert a["mobile_app_count"] == 420.0 and a["open_mobile_app_gap_count"] == 0.0
    assert a["zero_unapproved_sideloaded_apk_ipa_enforced"] == 1 and a["managed_app_store_distribution_signature_pinning_enforced"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Mission Field iOS App" in a["mobile_app_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "MAV-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["mobile_app_tier"] == "android_enterprise_work_app"
    assert b["mobile_app_revet_on_release_age_days"] == 10 and b["masvs_compliance_review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Android Enterprise Work App" in b["mobile_app_program_name"]


def test_seeded_at_risk_stale_masvs_compliance_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MAV-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"MAV-06"}
    assert "MASVS compliance review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-163 Rev 1"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "MAV-06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["mobile_app_tier"] == "byod_managed_container_app"
    assert x["masvs_compliance_review_age_days"] == 140 and x["stale_masvs_compliance_review"] is True
    assert x["stale_mobile_app_revet_on_release"] is False
    assert x["control_results"]["MAV-06"] == "at_risk"
    assert x["control_results"]["MAV-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_mobile_app_revet_on_release(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MAV-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"MAV-06"}
    assert "mobile app re-vetting on release" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 SA-11"
    assert x["findings"][0]["control"] == "MAV-06"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["mobile_app_tier"] == "executive_secure_comms_app"
    assert x["mobile_app_revet_on_release_age_days"] == 75 and x["stale_mobile_app_revet_on_release"] is True
    assert x["stale_masvs_compliance_review"] is False
    assert x["control_results"]["MAV-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_vetting_codesigning_and_tls_pinning(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MAV-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"MAV-01", "MAV-02", "MAV-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"MAV-01", "MAV-02", "MAV-03"}
    assert x["mobile_app_tier"] == "third_party_saas_mobile_app"
    assert x["mobile_app_count"] == 240.0 and x["open_mobile_app_gap_count"] == 9.0
    assert x["control_results"]["MAV-01"] == "fail"
    assert x["control_results"]["MAV-02"] == "fail"
    assert x["control_results"]["MAV-03"] == "fail"
    assert x["control_results"]["MAV-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_local_storage_and_sdk_inventory(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MAV-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"MAV-04", "MAV-05"}
    assert {f["control"] for f in x["findings"]} == {"MAV-04", "MAV-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("hardware Keychain/Keystore encrypted local storage (no plaintext tokens/PII " in f["message"] for f in x["findings"])
    assert any("third-party SDK and privacy-manifest inventory blocking unauthorized " in f["message"] for f in x["findings"])
    assert x["hardware_keychain_keystore_encrypted_local_storage_enforced"] == 0
    assert x["third_party_sdk_privacy_manifest_inventory_telemetry_blocked_enforced"] == 0
    assert x["tls13_certificate_pinning_ats_network_security_config_enforced"] == 1
    assert x["zero_cleartext_http_insecure_webview_bridges_enforced"] == 1
    assert x["control_results"]["MAV-05"] == "fail"
    assert x["control_results"]["MAV-04"] == "fail"
    assert x["mobile_app_tier"] == "mission_field_ios_app"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("formal_predeployment_sast_dast_iast_masvs_l2_vetting_enforced", "MAV-01", "MAV-01", "critical"),
    ("enterprise_codesigning_key_fips_hsm_protection_enforced", "MAV-02", "MAV-02", "high"),
    ("tls13_certificate_pinning_ats_network_security_config_enforced", "MAV-03", "MAV-03", "high"),
    ("hardware_keychain_keystore_encrypted_local_storage_enforced", "MAV-04", "MAV-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_mobile_app_and_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"formal_predeployment_sast_dast_iast_masvs_l2_vetting_enforced": 0,
                                               "mobile_app_count": 30.0, "open_mobile_app_gap_count": 45.0,
                                               "last_mobile_app_revet_on_release_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"MAV-01", "MAV-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "mobile apps 30.0" in msgs["MAV-01"]
    assert "open mobile app gaps 45.0" in msgs["MAV-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"OWASP MASVS v2.1", "NIST SP 800-53 SA-11"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"zero_unapproved_sideloaded_apk_ipa_enforced": 0}),
                                    ("RECORD", {"third_party_sdk_privacy_manifest_inventory_telemetry_blocked_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"MAV-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "zero unapproved sideloaded APKs/IPAs" in y["findings"][0]["message"]
    assert y["control_results"]["MAV-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"MAV-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["MAV-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"managed_app_store_distribution_signature_pinning_enforced": 0}),
                                    ("SOCALERT", {"zero_cleartext_http_insecure_webview_bridges_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"MAV-02"}
    assert y["finding_count"] == 1 and "Apple/Google managed app-store distribution and signature-pinning" in y["findings"][0]["message"]
    assert y["control_results"]["MAV-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"MAV-03"}
    assert y["finding_count"] == 1 and "zero cleartext HTTP or insecure WebView bridges" in y["findings"][0]["message"]
    assert y["control_results"]["MAV-03"] == "fail"


def test_mobile_app_revet_on_release_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_mobile_app_revet_on_release_date": _ago(30)}),
        ("D31", {"last_mobile_app_revet_on_release_date": _ago(31)}),
        ("MISSING", {"last_mobile_app_revet_on_release_date": None}),
        ("BAD", {"last_mobile_app_revet_on_release_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_mobile_app_revet_on_release"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"MAV-06"}, k
    assert _one(d, "MISSING")["mobile_app_revet_on_release_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["mobile_app_revet_on_release_age_days"] == 31
    assert _one(d, "D31")["control_results"]["MAV-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_masvs_compliance_review_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_masvs_compliance_review_date": _ago(90)}),
        ("E91", {"last_masvs_compliance_review_date": _ago(91)}),
        ("MISSING", {"last_masvs_compliance_review_date": None}),
        ("BAD", {"last_masvs_compliance_review_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_masvs_compliance_review"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"MAV-06"}, k
    assert _one(d, "E91")["masvs_compliance_review_age_days"] == 91
    assert _one(d, "E91")["control_results"]["MAV-06"] == "at_risk"


def test_invalid_mobile_app_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"mobile_app_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"mobile_app_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"MAV-06"}
    assert x["invalid_mobile_app_tier"] is True
    assert x["control_results"]["MAV-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_mobile_app_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"mobile_app_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"mobile_app_tier": "Executive-Secure-Comms-App"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["mobile_app_tier"] == "executive_secure_comms_app"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"mobile_app_tier": "Android-Enterprise-Work-App"})]))
    assert _one(d2, "TIER-ALT2")["mobile_app_tier"] == "android_enterprise_work_app"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"managed_app_store_distribution_signature_pinning_enforced": 0, "last_masvs_compliance_review_date": None,
                   "last_mobile_app_revet_on_release_date": None, "mobile_app_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"MAV-02", "MAV-06"}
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


def test_mobile_app_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, mobile_app_tier="mission_field_ios_app")) == ["MAV-R06", "MAV-R01"]
    d = _get(client, mobile_app_tier="executive_secure_comms_app")
    assert _keys(d) == ["MAV-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["mobile_app_tier"] == "executive_secure_comms_app"
    assert _keys(_get(client, mobile_app_tier="Mission-Field-iOS-App")) == ["MAV-R06", "MAV-R01"]
    assert _get(client, mobile_app_tier="android_enterprise_work_app")["summary"]["total_records"] == 1
    assert _get(client, mobile_app_tier="byod_managed_container_app")["summary"]["total_records"] == 1
    assert _get(client, mobile_app_tier="third_party_saas_mobile_app")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["MAV-R05", "MAV-R06"]
    assert _keys(_get(client, status="at_risk")) == ["MAV-R03", "MAV-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["MAV-R01", "MAV-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", mobile_app_tier="third_party_saas_mobile_app")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", mobile_app_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"mobile_app_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_mobile_app_revet_on_release_date": _ago(5),
                                            "last_masvs_compliance_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"MAV-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800163_masvs_mobile_app_vetting_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    y = _one(d, "ASOF")
    assert _codes(y) == {"MAV-06"} and y["finding_count"] == 2
    assert y["stale_masvs_compliance_review"] is True and y["stale_mobile_app_revet_on_release"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800163_masvs_mobile_app_vetting_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-163 Rev 1 & OWASP MASVS Enterprise Mobile Application Vetting, Code-Signing & SDK Privacy Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "MAV-R01" in r2.text and "MAV-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, tls13_certificate_pinning_ats_network_security_config_enforced=0)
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
    d = kcontracts.build_govcon_nist800163_masvs_mobile_app_vetting_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "mobile_app_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"MAV-R03", "MAV-R04", "MAV-R05", "MAV-R06"}
    assert d["findings"][0]["record_code"] == "MAV-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-163 Rev 1", "OWASP MASVS v2.1", "NIAP PP_APP",
                       "NIST SP 800-53 SA-11", "NIST SP 800-53 CM-11"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3980_govcon_nist800163_masvs_mobile_app_vetting_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800163_masvs_mobile_app_vetting_audit)
    src += inspect.getsource(kcontracts._mav3980_rows)
    assert "FROM k_govcon_nist800163_masvs_mobile_app_vetting_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800163_masvs_mobile_app_vetting_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800163_masvs_mobile_app_vetting_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800163_masvs_mobile_app_vetting_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800163_masvs_mobile_app_vetting_audit).lower()
    block += kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800163_MASVS_MOBILE_APP_VETTING_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
