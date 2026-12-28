"""Tests for v40.70 GovCon/Enterprise NIST SP 800-114 Rev 1 & CISA Enterprise Telework, BYOD & Home-Router Endpoint Security Hygiene Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4070_tlw_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800114_cisa_telework_byod_audits"

URL = "/api/v1/contracts/govcon-nist800114-cisa-telework-byod-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800114_cisa_telework_byod_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "telework_program_name", "telework_tier",
    "contract_value_usd", "hardware_backed_phishing_resistant_mfa_fido2_piv_enforced", "device_posture_attestation_before_remote_tunnel_vdi_admission_enforced",
    "byod_containerization_mam_selective_wipe_enforced", "zero_local_cui_pii_file_sync_on_unmanaged_personal_devices_enforced",
    "always_on_encrypted_vpn_ztna_tunnel_doh_dot_filtering_enforced", "full_disk_encryption_bitlocker_filevault_verified",
    "home_router_soho_wireless_hardening_wpa3_wpa2_aes_enforced", "home_router_upnp_wps_wan_admin_disabled_firmware_current_attested",
    "remote_endpoint_host_firewall_enforced", "screen_lock_timeout_5_min_and_privacy_filter_travel_device_policy_enforced",
    "remote_endpoint_count", "open_telework_finding_count",
    "last_telework_agreement_posture_attestation_review_date", "last_byod_remote_access_policy_recertification_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800114_cisa_telework_byod_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("hardware_backed_phishing_resistant_mfa_fido2_piv_enforced", "device_posture_attestation_before_remote_tunnel_vdi_admission_enforced",
             "byod_containerization_mam_selective_wipe_enforced", "zero_local_cui_pii_file_sync_on_unmanaged_personal_devices_enforced",
             "always_on_encrypted_vpn_ztna_tunnel_doh_dot_filtering_enforced", "full_disk_encryption_bitlocker_filevault_verified",
             "home_router_soho_wireless_hardening_wpa3_wpa2_aes_enforced", "home_router_upnp_wps_wan_admin_disabled_firmware_current_attested",
             "remote_endpoint_host_firewall_enforced",
             "screen_lock_timeout_5_min_and_privacy_filter_travel_device_policy_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_CLAUSE_REFS)
CONTROLS = ["TLW-01", "TLW-02", "TLW-03", "TLW-04", "TLW-05", "TLW-06"]
TIERS = ["defense_cui_remote_fleet", "federal_agency_telework",
         "enterprise_byod_mam_tier", "executive_travel_laptop",
         "contractor_vdi_remote"]
SEED_KEYS = ["TLW-R01", "TLW-R02", "TLW-R03", "TLW-R04", "TLW-R05", "TLW-R06"]
SEVERITY_SORTED = ["TLW-R05", "TLW-R06", "TLW-R03", "TLW-R04", "TLW-R01", "TLW-R02"]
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
    kcontracts.ensure_govcon_nist800114_cisa_telework_byod_audits_table()
    c.execute("DELETE FROM k_govcon_nist800114_cisa_telework_byod_audits")


def _row(c, key, **kw):
    # Default: healthy defense CUI remote fleet tier, hardware-backed phishing-resistant MFA (FIDO2 / PIV) enforced
    # and device posture attestation before remote tunnel / VDI session admission, BYOD containerization / MAM selective-wipe and zero local CUI / PII file sync on unmanaged personal devices,
    # always-on encrypted VPN / ZTNA tunnel with DNS-over-HTTPS / TLS filtering and full-disk encryption (BitLocker / FileVault),
    # home-router / SOHO wireless hardening (WPA3 / WPA2-AES) and home-router UPnP / WPS / WAN-admin disabled and firmware current attestation,
    # remote endpoint host firewall and screen-lock timeout (at most 5 minutes) and physical privacy-filter / travel-device policy,
    # telework agreement and posture attestation review 5 days ago,
    # BYOD / remote-access policy recertification 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        telework_program_name="Test Defense CUI Remote Fleet",
        telework_tier="defense_cui_remote_fleet",
        contract_value_usd=1000000.0,
        hardware_backed_phishing_resistant_mfa_fido2_piv_enforced=1, device_posture_attestation_before_remote_tunnel_vdi_admission_enforced=1,
        byod_containerization_mam_selective_wipe_enforced=1, zero_local_cui_pii_file_sync_on_unmanaged_personal_devices_enforced=1,
        always_on_encrypted_vpn_ztna_tunnel_doh_dot_filtering_enforced=1, full_disk_encryption_bitlocker_filevault_verified=1,
        home_router_soho_wireless_hardening_wpa3_wpa2_aes_enforced=1, home_router_upnp_wps_wan_admin_disabled_firmware_current_attested=1,
        remote_endpoint_host_firewall_enforced=1,
        screen_lock_timeout_5_min_and_privacy_filter_travel_device_policy_enforced=1,
        remote_endpoint_count=120.0, open_telework_finding_count=45.0,
        last_telework_agreement_posture_attestation_review_date=_ago(5), last_byod_remote_access_policy_recertification_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4070_tlw", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800114_cisa_telework_byod_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800114_cisa_telework_byod_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800114_cisa_telework_byod_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800114_cisa_telework_byod_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("remote_endpoint_count", "open_telework_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "remote_endpoint_count", "open_telework_finding_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "telework_program_name", "telework_tier", "last_byod_remote_access_policy_recertification_date",
                    "last_telework_agreement_posture_attestation_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800114_cisa_telework_byod_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800114_cisa_telework_byod_audits")
    kcontracts.ensure_govcon_nist800114_cisa_telework_byod_audits_table()
    kcontracts.ensure_govcon_nist800114_cisa_telework_byod_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800114_cisa_telework_byod_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800114_cisa_telework_byod_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800114_cisa_telework_byod_audits")
    d = kcontracts.build_govcon_nist800114_cisa_telework_byod_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800114_cisa_telework_byod_audits_table()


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
    assert d["filters"] == {"telework_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Hardware-Backed Phishing-Resistant MFA (FIDO2 / PIV) and Device Posture Attestation Required Before Remote Tunnel / VDI Session Admission Across Defense CUI Remote Fleet, Federal Agency Telework, Enterprise BYOD MAM Tier, Executive Travel Laptop and Contractor VDI Remote" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-114 Rev 1"
    assert "BYOD Containerization / MAM Selective-Wipe Enforcement and Zero Local CUI / PII File Sync on Unmanaged Personal Devices Enforced" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-124 Rev 2"
    assert "Always-On Encrypted VPN / ZTNA Tunnel with DNS-over-HTTPS / TLS Filtering and Full-Disk Encryption (BitLocker / FileVault) Verified" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-46 Rev 2"
    assert "Home-Router / SOHO Wireless Hardening Guidance and Attestation (WPA3 / WPA2-AES, UPnP / WPS / WAN-Admin Disabled, Firmware Current) Enforced" in controls[3][1]
    assert controls[3][2] == "CISA Telework Guidance"
    assert "Remote Endpoint Host Firewall, Screen-Lock Timeout (At Most 5 Minutes) and Physical Privacy-Filter / Travel-Device Policy Enforced" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-114 Rev 1"
    assert "Periodic Telework Agreement and Posture Attestation Review, BYOD / Remote-Access Policy Recertification Currency and Telework Tier Checks" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53 CA-2"
    assert tuple(kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_POLICY_RECERT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_AGREEMENT_REVIEW_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, telework_tier, contract_value_usd "
                         "FROM k_govcon_nist800114_cisa_telework_byod_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_cui_remote_fleet", "federal_agency_telework",
                                    "enterprise_byod_mam_tier", "executive_travel_laptop",
                                    "contractor_vdi_remote", "defense_cui_remote_fleet"]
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
    assert sorted(by["compliant"]) == [170000000.0, 235000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 125000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 305000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["TLW-04"]["failing_count"] == 1 and roll["TLW-04"]["at_risk_count"] == 0
    assert roll["TLW-04"]["passing_count"] == 5
    assert roll["TLW-05"]["failing_count"] == 1 and roll["TLW-05"]["at_risk_count"] == 0
    assert roll["TLW-05"]["passing_count"] == 5
    assert roll["TLW-06"]["failing_count"] == 0 and roll["TLW-06"]["at_risk_count"] == 2
    assert roll["TLW-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "TLW-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["telework_tier"] == "defense_cui_remote_fleet"
    assert a["telework_agreement_posture_attestation_review_age_days"] == 20 and a["byod_remote_access_policy_recertification_age_days"] == 60
    assert a["remote_endpoint_count"] == 32.0 and a["open_telework_finding_count"] == 0.0
    assert a["device_posture_attestation_before_remote_tunnel_vdi_admission_enforced"] == 1 and a["zero_local_cui_pii_file_sync_on_unmanaged_personal_devices_enforced"] == 1
    assert a["contract_value_usd"] == 235000000.0
    assert "Defense CUI Remote Fleet" in a["telework_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "TLW-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["telework_tier"] == "federal_agency_telework"
    assert b["telework_agreement_posture_attestation_review_age_days"] == 45 and b["byod_remote_access_policy_recertification_age_days"] == 120
    assert b["contract_value_usd"] == 170000000.0
    assert "Federal Agency Telework" in b["telework_program_name"]


def test_seeded_at_risk_stale_byod_remote_access_policy_recertification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TLW-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"TLW-06"}
    assert "BYOD / remote-access policy recertification" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 CA-2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "TLW-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["telework_tier"] == "enterprise_byod_mam_tier"
    assert x["byod_remote_access_policy_recertification_age_days"] == 420 and x["stale_byod_remote_access_policy_recertification"] is True
    assert x["stale_telework_agreement_posture_attestation_review"] is False
    assert x["control_results"]["TLW-06"] == "at_risk"
    assert x["control_results"]["TLW-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_telework_agreement_posture_attestation_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TLW-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"TLW-06"}
    assert "telework agreement and posture attestation review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 CA-2"
    assert x["findings"][0]["control"] == "TLW-06"
    assert "240 days ago" in x["findings"][0]["message"]
    assert x["telework_tier"] == "executive_travel_laptop"
    assert x["telework_agreement_posture_attestation_review_age_days"] == 240 and x["stale_telework_agreement_posture_attestation_review"] is True
    assert x["stale_byod_remote_access_policy_recertification"] is False
    assert x["control_results"]["TLW-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_mfa_byod_and_tunnel(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TLW-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TLW-01", "TLW-02", "TLW-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"TLW-01", "TLW-02", "TLW-03"}
    assert x["telework_tier"] == "contractor_vdi_remote"
    assert x["remote_endpoint_count"] == 8.0 and x["open_telework_finding_count"] == 6.0
    assert x["control_results"]["TLW-01"] == "fail"
    assert x["control_results"]["TLW-02"] == "fail"
    assert x["control_results"]["TLW-03"] == "fail"
    assert x["control_results"]["TLW-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_home_router_and_host_firewall(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TLW-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TLW-04", "TLW-05"}
    assert {f["control"] for f in x["findings"]} == {"TLW-04", "TLW-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("home-router UPnP / WPS / WAN-admin disabled and firmware current attestation " in f["message"] for f in x["findings"])
    assert any("remote endpoint host firewall " in f["message"] for f in x["findings"])
    assert x["home_router_upnp_wps_wan_admin_disabled_firmware_current_attested"] == 0
    assert x["home_router_soho_wireless_hardening_wpa3_wpa2_aes_enforced"] == 1
    assert x["remote_endpoint_host_firewall_enforced"] == 0
    assert x["always_on_encrypted_vpn_ztna_tunnel_doh_dot_filtering_enforced"] == 1
    assert x["full_disk_encryption_bitlocker_filevault_verified"] == 1
    assert x["control_results"]["TLW-05"] == "fail"
    assert x["control_results"]["TLW-04"] == "fail"
    assert x["telework_tier"] == "defense_cui_remote_fleet"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("hardware_backed_phishing_resistant_mfa_fido2_piv_enforced", "TLW-01", "TLW-01", "critical"),
    ("byod_containerization_mam_selective_wipe_enforced", "TLW-02", "TLW-02", "high"),
    ("always_on_encrypted_vpn_ztna_tunnel_doh_dot_filtering_enforced", "TLW-03", "TLW-03", "high"),
    ("home_router_soho_wireless_hardening_wpa3_wpa2_aes_enforced", "TLW-04", "TLW-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_remote_endpoint_and_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"hardware_backed_phishing_resistant_mfa_fido2_piv_enforced": 0,
                                               "remote_endpoint_count": 30.0, "open_telework_finding_count": 45.0,
                                               "last_telework_agreement_posture_attestation_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TLW-01", "TLW-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "remote endpoints 30.0" in msgs["TLW-01"]
    assert "open telework findings 45.0" in msgs["TLW-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-114 Rev 1", "NIST SP 800-53 CA-2"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"device_posture_attestation_before_remote_tunnel_vdi_admission_enforced": 0}),
                                    ("RECORD", {"remote_endpoint_host_firewall_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"TLW-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "device posture attestation before remote tunnel / VDI session admission" in y["findings"][0]["message"]
    assert y["control_results"]["TLW-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"TLW-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["TLW-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"zero_local_cui_pii_file_sync_on_unmanaged_personal_devices_enforced": 0}),
                                    ("SOCALERT", {"full_disk_encryption_bitlocker_filevault_verified": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"TLW-02"}
    assert y["finding_count"] == 1 and "zero local CUI / PII file sync on unmanaged personal devices" in y["findings"][0]["message"]
    assert y["control_results"]["TLW-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"TLW-03"}
    assert y["finding_count"] == 1 and "full-disk encryption (BitLocker / FileVault)" in y["findings"][0]["message"]
    assert y["control_results"]["TLW-03"] == "fail"


def test_telework_agreement_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_telework_agreement_posture_attestation_review_date": _ago(180)}),
        ("D181", {"last_telework_agreement_posture_attestation_review_date": _ago(181)}),
        ("MISSING", {"last_telework_agreement_posture_attestation_review_date": None}),
        ("BAD", {"last_telework_agreement_posture_attestation_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_telework_agreement_posture_attestation_review"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"TLW-06"}, k
    assert _one(d, "MISSING")["telework_agreement_posture_attestation_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["telework_agreement_posture_attestation_review_age_days"] == 181
    assert _one(d, "D181")["control_results"]["TLW-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_byod_remote_access_policy_recertification_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_byod_remote_access_policy_recertification_date": _ago(365)}),
        ("E366", {"last_byod_remote_access_policy_recertification_date": _ago(366)}),
        ("MISSING", {"last_byod_remote_access_policy_recertification_date": None}),
        ("BAD", {"last_byod_remote_access_policy_recertification_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_byod_remote_access_policy_recertification"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"TLW-06"}, k
    assert _one(d, "E366")["byod_remote_access_policy_recertification_age_days"] == 366
    assert _one(d, "E366")["control_results"]["TLW-06"] == "at_risk"


def test_invalid_telework_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"telework_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"telework_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"TLW-06"}
    assert x["invalid_telework_tier"] is True
    assert x["control_results"]["TLW-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_telework_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"telework_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"telework_tier": "Executive-Travel-Laptop"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["telework_tier"] == "executive_travel_laptop"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"telework_tier": "Federal-Agency-Telework"})]))
    assert _one(d2, "TIER-ALT2")["telework_tier"] == "federal_agency_telework"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"zero_local_cui_pii_file_sync_on_unmanaged_personal_devices_enforced": 0, "last_byod_remote_access_policy_recertification_date": None,
                   "last_telework_agreement_posture_attestation_review_date": None, "telework_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"TLW-02", "TLW-06"}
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


def test_telework_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, telework_tier="defense_cui_remote_fleet")) == ["TLW-R06", "TLW-R01"]
    d = _get(client, telework_tier="executive_travel_laptop")
    assert _keys(d) == ["TLW-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["telework_tier"] == "executive_travel_laptop"
    assert _keys(_get(client, telework_tier="Defense-CUI-Remote-Fleet")) == ["TLW-R06", "TLW-R01"]
    assert _get(client, telework_tier="federal_agency_telework")["summary"]["total_records"] == 1
    assert _get(client, telework_tier="enterprise_byod_mam_tier")["summary"]["total_records"] == 1
    assert _get(client, telework_tier="contractor_vdi_remote")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["TLW-R05", "TLW-R06"]
    assert _keys(_get(client, status="at_risk")) == ["TLW-R03", "TLW-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["TLW-R01", "TLW-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", telework_tier="contractor_vdi_remote")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", telework_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"telework_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_telework_agreement_posture_attestation_review_date": _ago(5),
                                            "last_byod_remote_access_policy_recertification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=180)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"TLW-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800114_cisa_telework_byod_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    y = _one(d, "ASOF")
    assert _codes(y) == {"TLW-06"} and y["finding_count"] == 2
    assert y["stale_byod_remote_access_policy_recertification"] is True and y["stale_telework_agreement_posture_attestation_review"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800114_cisa_telework_byod_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-114 Rev 1 & CISA Enterprise Telework, BYOD & Home-Router Endpoint Security Hygiene Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "TLW-R01" in r2.text and "TLW-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, always_on_encrypted_vpn_ztna_tunnel_doh_dot_filtering_enforced=0)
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
    d = kcontracts.build_govcon_nist800114_cisa_telework_byod_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "telework_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"TLW-R03", "TLW-R04", "TLW-R05", "TLW-R06"}
    assert d["findings"][0]["record_code"] == "TLW-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-114 Rev 1", "NIST SP 800-124 Rev 2", "NIST SP 800-46 Rev 2",
                       "CISA Telework Guidance", "NIST SP 800-53 CA-2"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4070_govcon_nist800114_cisa_telework_byod_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800114_cisa_telework_byod_audit)
    src += inspect.getsource(kcontracts._tlw4070_rows)
    assert "FROM k_govcon_nist800114_cisa_telework_byod_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800114_cisa_telework_byod_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800114_cisa_telework_byod_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800114_cisa_telework_byod_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800114_cisa_telework_byod_audit).lower()
    block += kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800114_CISA_TELEWORK_BYOD_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
