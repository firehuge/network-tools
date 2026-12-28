"""Tests for v39.90 GovCon/Enterprise NIST SP 800-147B & UEFI Secure Boot Enterprise Server BIOS/UEFI Protection & BMC/Redfish Out-of-Band Hardening Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3990_bmc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800147b_uefi_bmc_oob_audits"

URL = "/api/v1/contracts/govcon-nist800147b-uefi-bmc-oob-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800147b_uefi_bmc_oob_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "bmc_fleet_program_name", "bmc_tier",
    "contract_value_usd", "signed_bios_uefi_firmware_updates_hw_root_verified_enforced", "spi_flash_write_protection_locked_enforced",
    "uefi_secure_boot_current_dbx_revocation_enforced", "legacy_csm_bios_boot_disabled_enforced",
    "dedicated_airgapped_oob_bmc_mgmt_vlan_redfish_tls13_only_enforced", "legacy_ipmi_rakp_cipher0_http_telnet_snmpv1v2c_disabled_enforced",
    "unique_per_host_bmc_admin_passwords_zero_factory_defaults_enforced", "ldap_oidc_mfa_rbac_virtual_media_kvm_idle_timeout_locking_enforced",
    "immutable_bmc_uefi_audit_log_tls_syslog_siem_enforced", "chassis_intrusion_bios_setting_drift_alerting_enforced",
    "bmc_host_count", "open_bmc_gap_count",
    "last_uefi_bmc_firmware_cve_sweep_date", "last_nist800147b_baseline_recertification_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800147b_uefi_bmc_oob_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("signed_bios_uefi_firmware_updates_hw_root_verified_enforced", "spi_flash_write_protection_locked_enforced",
             "uefi_secure_boot_current_dbx_revocation_enforced", "legacy_csm_bios_boot_disabled_enforced",
             "dedicated_airgapped_oob_bmc_mgmt_vlan_redfish_tls13_only_enforced", "legacy_ipmi_rakp_cipher0_http_telnet_snmpv1v2c_disabled_enforced",
             "unique_per_host_bmc_admin_passwords_zero_factory_defaults_enforced", "ldap_oidc_mfa_rbac_virtual_media_kvm_idle_timeout_locking_enforced",
             "immutable_bmc_uefi_audit_log_tls_syslog_siem_enforced",
             "chassis_intrusion_bios_setting_drift_alerting_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_CLAUSE_REFS)
CONTROLS = ["BMC-01", "BMC-02", "BMC-03", "BMC-04", "BMC-05", "BMC-06"]
TIERS = ["datacenter_baremetal_bmc", "hypervisor_rack_bmc",
         "hpc_gpu_cluster_bmc", "edge_branch_server_bmc",
         "storage_appliance_bmc"]
SEED_KEYS = ["BMC-R01", "BMC-R02", "BMC-R03", "BMC-R04", "BMC-R05", "BMC-R06"]
SEVERITY_SORTED = ["BMC-R05", "BMC-R06", "BMC-R03", "BMC-R04", "BMC-R01", "BMC-R02"]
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
    kcontracts.ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()
    c.execute("DELETE FROM k_govcon_nist800147b_uefi_bmc_oob_audits")


def _row(c, key, **kw):
    # Default: healthy datacenter bare-metal BMC tier, cryptographically signed BIOS/UEFI firmware updates (RSA-3072/ECDSA-P384 hardware root verification before flash) enforced
    # and SPI flash write-protection locked, UEFI Secure Boot enforced with current Microsoft/OEM DBX revocation list applied and Legacy/CSM BIOS boot disabled,
    # dedicated air-gapped out-of-band BMC management VLAN (iDRAC/iLO/OpenBMC/IMM) with Redfish TLS 1.3 only and legacy IPMI v1.5 / RAKP-HMAC-SHA1 cipher-0 / HTTP / Telnet / SNMPv1-v2c disabled,
    # unique per-host BMC admin passwords (zero factory defaults) with LDAP/OIDC + MFA RBAC and virtual-media/KVM idle-timeout locking,
    # immutable BMC/UEFI audit log forwarding over TLS syslog to SIEM and chassis intrusion/BIOS-setting-drift alerting enforced,
    # UEFI/BMC firmware CVE sweep 5 days ago,
    # NIST SP 800-147B baseline recertification 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        bmc_fleet_program_name="Test Datacenter Bare-Metal BMC",
        bmc_tier="datacenter_baremetal_bmc",
        contract_value_usd=1000000.0,
        signed_bios_uefi_firmware_updates_hw_root_verified_enforced=1, spi_flash_write_protection_locked_enforced=1,
        uefi_secure_boot_current_dbx_revocation_enforced=1, legacy_csm_bios_boot_disabled_enforced=1,
        dedicated_airgapped_oob_bmc_mgmt_vlan_redfish_tls13_only_enforced=1, legacy_ipmi_rakp_cipher0_http_telnet_snmpv1v2c_disabled_enforced=1,
        unique_per_host_bmc_admin_passwords_zero_factory_defaults_enforced=1, ldap_oidc_mfa_rbac_virtual_media_kvm_idle_timeout_locking_enforced=1,
        immutable_bmc_uefi_audit_log_tls_syslog_siem_enforced=1,
        chassis_intrusion_bios_setting_drift_alerting_enforced=1,
        bmc_host_count=120.0, open_bmc_gap_count=45.0,
        last_uefi_bmc_firmware_cve_sweep_date=_ago(5), last_nist800147b_baseline_recertification_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3990_bmc", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800147b_uefi_bmc_oob_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800147b_uefi_bmc_oob_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800147b_uefi_bmc_oob_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800147b_uefi_bmc_oob_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("bmc_host_count", "open_bmc_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "bmc_host_count", "open_bmc_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "bmc_fleet_program_name", "bmc_tier", "last_nist800147b_baseline_recertification_date",
                    "last_uefi_bmc_firmware_cve_sweep_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800147b_uefi_bmc_oob_audits")
    kcontracts.ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()
    kcontracts.ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800147b_uefi_bmc_oob_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800147b_uefi_bmc_oob_audits")
    d = kcontracts.build_govcon_nist800147b_uefi_bmc_oob_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()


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
    assert d["filters"] == {"bmc_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Cryptographically Signed BIOS/UEFI Firmware Updates (RSA-3072/ECDSA-P384 Hardware Root Verification Before Flash) with SPI Flash Write-Protection Locked Across Datacenter Bare-Metal, Hypervisor Rack, HPC GPU Cluster, Edge Branch Server and Storage Appliance BMC Tiers" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-147B"
    assert "UEFI Secure Boot Enforced with Current Microsoft/OEM DBX Revocation List Applied and Legacy/CSM BIOS Boot Disabled" in controls[1][1]
    assert controls[1][2] == "UEFI 2.10"
    assert "Dedicated Air-Gapped Out-of-Band BMC Management VLAN (iDRAC/iLO/OpenBMC/IMM) with Redfish TLS 1.3 Only and Legacy IPMI v1.5 / RAKP-HMAC-SHA1 Cipher-0 / HTTP / Telnet / SNMPv1-v2c Disabled" in controls[2][1]
    assert controls[2][2] == "DMTF Redfish"
    assert "Unique Per-Host BMC Admin Passwords (Zero Factory Defaults) with LDAP/OIDC + MFA RBAC and Virtual-Media/KVM Idle-Timeout Locking" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 CM-6"
    assert "Immutable BMC/UEFI Audit Log Forwarding over TLS Syslog to SIEM and Chassis Intrusion/BIOS-Setting-Drift Alerting" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 SI-7"
    assert "Periodic UEFI/BMC Firmware CVE Sweep and NIST SP 800-147B Baseline Recertification Currency" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-147B"
    assert tuple(kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_REVIEW_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_SWEEP_MAX_AGE_DAYS == 30


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, bmc_tier, contract_value_usd "
                         "FROM k_govcon_nist800147b_uefi_bmc_oob_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["datacenter_baremetal_bmc", "hypervisor_rack_bmc",
                                    "hpc_gpu_cluster_bmc", "edge_branch_server_bmc",
                                    "storage_appliance_bmc", "datacenter_baremetal_bmc"]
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
    assert sorted(by["compliant"]) == [175000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 125000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 225000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["BMC-04"]["failing_count"] == 1 and roll["BMC-04"]["at_risk_count"] == 0
    assert roll["BMC-04"]["passing_count"] == 5
    assert roll["BMC-05"]["failing_count"] == 1 and roll["BMC-05"]["at_risk_count"] == 0
    assert roll["BMC-05"]["passing_count"] == 5
    assert roll["BMC-06"]["failing_count"] == 0 and roll["BMC-06"]["at_risk_count"] == 2
    assert roll["BMC-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "BMC-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["bmc_tier"] == "datacenter_baremetal_bmc"
    assert a["uefi_bmc_firmware_cve_sweep_age_days"] == 5 and a["nist800147b_baseline_recertification_age_days"] == 30
    assert a["bmc_host_count"] == 420.0 and a["open_bmc_gap_count"] == 0.0
    assert a["spi_flash_write_protection_locked_enforced"] == 1 and a["legacy_csm_bios_boot_disabled_enforced"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert "Datacenter Bare-Metal BMC" in a["bmc_fleet_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "BMC-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["bmc_tier"] == "hypervisor_rack_bmc"
    assert b["uefi_bmc_firmware_cve_sweep_age_days"] == 10 and b["nist800147b_baseline_recertification_age_days"] == 45
    assert b["contract_value_usd"] == 175000000.0
    assert "Hypervisor Rack BMC" in b["bmc_fleet_program_name"]


def test_seeded_at_risk_stale_nist800147b_baseline_recertification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BMC-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"BMC-06"}
    assert "NIST SP 800-147B baseline recertification" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-147B"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "BMC-06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["bmc_tier"] == "hpc_gpu_cluster_bmc"
    assert x["nist800147b_baseline_recertification_age_days"] == 140 and x["stale_nist800147b_baseline_recertification"] is True
    assert x["stale_uefi_bmc_firmware_cve_sweep"] is False
    assert x["control_results"]["BMC-06"] == "at_risk"
    assert x["control_results"]["BMC-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_uefi_bmc_firmware_cve_sweep(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BMC-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"BMC-06"}
    assert "UEFI/BMC firmware CVE sweep" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-147B"
    assert x["findings"][0]["control"] == "BMC-06"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["bmc_tier"] == "edge_branch_server_bmc"
    assert x["uefi_bmc_firmware_cve_sweep_age_days"] == 75 and x["stale_uefi_bmc_firmware_cve_sweep"] is True
    assert x["stale_nist800147b_baseline_recertification"] is False
    assert x["control_results"]["BMC-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_signed_firmware_secure_boot_and_redfish_vlan(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BMC-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"BMC-01", "BMC-02", "BMC-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"BMC-01", "BMC-02", "BMC-03"}
    assert x["bmc_tier"] == "storage_appliance_bmc"
    assert x["bmc_host_count"] == 240.0 and x["open_bmc_gap_count"] == 9.0
    assert x["control_results"]["BMC-01"] == "fail"
    assert x["control_results"]["BMC-02"] == "fail"
    assert x["control_results"]["BMC-03"] == "fail"
    assert x["control_results"]["BMC-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_bmc_passwords_and_audit_log_forwarding(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BMC-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"BMC-04", "BMC-05"}
    assert {f["control"] for f in x["findings"]} == {"BMC-04", "BMC-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("unique per-host BMC admin passwords (zero factory defaults) " in f["message"] for f in x["findings"])
    assert any("immutable BMC/UEFI audit log forwarding over TLS syslog to SIEM " in f["message"] for f in x["findings"])
    assert x["unique_per_host_bmc_admin_passwords_zero_factory_defaults_enforced"] == 0
    assert x["immutable_bmc_uefi_audit_log_tls_syslog_siem_enforced"] == 0
    assert x["dedicated_airgapped_oob_bmc_mgmt_vlan_redfish_tls13_only_enforced"] == 1
    assert x["legacy_ipmi_rakp_cipher0_http_telnet_snmpv1v2c_disabled_enforced"] == 1
    assert x["control_results"]["BMC-05"] == "fail"
    assert x["control_results"]["BMC-04"] == "fail"
    assert x["bmc_tier"] == "datacenter_baremetal_bmc"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("signed_bios_uefi_firmware_updates_hw_root_verified_enforced", "BMC-01", "BMC-01", "critical"),
    ("uefi_secure_boot_current_dbx_revocation_enforced", "BMC-02", "BMC-02", "high"),
    ("dedicated_airgapped_oob_bmc_mgmt_vlan_redfish_tls13_only_enforced", "BMC-03", "BMC-03", "high"),
    ("unique_per_host_bmc_admin_passwords_zero_factory_defaults_enforced", "BMC-04", "BMC-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_bmc_host_and_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"signed_bios_uefi_firmware_updates_hw_root_verified_enforced": 0,
                                               "bmc_host_count": 30.0, "open_bmc_gap_count": 45.0,
                                               "last_uefi_bmc_firmware_cve_sweep_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"BMC-01", "BMC-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "BMC hosts 30.0" in msgs["BMC-01"]
    assert "open BMC gaps 45.0" in msgs["BMC-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-147B"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"spi_flash_write_protection_locked_enforced": 0}),
                                    ("RECORD", {"immutable_bmc_uefi_audit_log_tls_syslog_siem_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"BMC-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "SPI flash write-protection locked" in y["findings"][0]["message"]
    assert y["control_results"]["BMC-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"BMC-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["BMC-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"legacy_csm_bios_boot_disabled_enforced": 0}),
                                    ("SOCALERT", {"legacy_ipmi_rakp_cipher0_http_telnet_snmpv1v2c_disabled_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"BMC-02"}
    assert y["finding_count"] == 1 and "Legacy/CSM BIOS boot disabled" in y["findings"][0]["message"]
    assert y["control_results"]["BMC-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"BMC-03"}
    assert y["finding_count"] == 1 and "legacy IPMI v1.5 / RAKP-HMAC-SHA1 cipher-0 / HTTP / Telnet / SNMPv1-v2c disabled" in y["findings"][0]["message"]
    assert y["control_results"]["BMC-03"] == "fail"


def test_uefi_bmc_firmware_cve_sweep_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_uefi_bmc_firmware_cve_sweep_date": _ago(30)}),
        ("D31", {"last_uefi_bmc_firmware_cve_sweep_date": _ago(31)}),
        ("MISSING", {"last_uefi_bmc_firmware_cve_sweep_date": None}),
        ("BAD", {"last_uefi_bmc_firmware_cve_sweep_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_uefi_bmc_firmware_cve_sweep"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"BMC-06"}, k
    assert _one(d, "MISSING")["uefi_bmc_firmware_cve_sweep_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["uefi_bmc_firmware_cve_sweep_age_days"] == 31
    assert _one(d, "D31")["control_results"]["BMC-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_nist800147b_baseline_recertification_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_nist800147b_baseline_recertification_date": _ago(90)}),
        ("E91", {"last_nist800147b_baseline_recertification_date": _ago(91)}),
        ("MISSING", {"last_nist800147b_baseline_recertification_date": None}),
        ("BAD", {"last_nist800147b_baseline_recertification_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_nist800147b_baseline_recertification"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"BMC-06"}, k
    assert _one(d, "E91")["nist800147b_baseline_recertification_age_days"] == 91
    assert _one(d, "E91")["control_results"]["BMC-06"] == "at_risk"


def test_invalid_bmc_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"bmc_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"bmc_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"BMC-06"}
    assert x["invalid_bmc_tier"] is True
    assert x["control_results"]["BMC-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_bmc_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"bmc_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"bmc_tier": "Edge-Branch-Server-BMC"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["bmc_tier"] == "edge_branch_server_bmc"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"bmc_tier": "Hypervisor-Rack-BMC"})]))
    assert _one(d2, "TIER-ALT2")["bmc_tier"] == "hypervisor_rack_bmc"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"legacy_csm_bios_boot_disabled_enforced": 0, "last_nist800147b_baseline_recertification_date": None,
                   "last_uefi_bmc_firmware_cve_sweep_date": None, "bmc_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"BMC-02", "BMC-06"}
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


def test_bmc_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, bmc_tier="datacenter_baremetal_bmc")) == ["BMC-R06", "BMC-R01"]
    d = _get(client, bmc_tier="edge_branch_server_bmc")
    assert _keys(d) == ["BMC-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["bmc_tier"] == "edge_branch_server_bmc"
    assert _keys(_get(client, bmc_tier="Datacenter-Baremetal-BMC")) == ["BMC-R06", "BMC-R01"]
    assert _get(client, bmc_tier="hypervisor_rack_bmc")["summary"]["total_records"] == 1
    assert _get(client, bmc_tier="hpc_gpu_cluster_bmc")["summary"]["total_records"] == 1
    assert _get(client, bmc_tier="storage_appliance_bmc")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["BMC-R05", "BMC-R06"]
    assert _keys(_get(client, status="at_risk")) == ["BMC-R03", "BMC-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["BMC-R01", "BMC-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", bmc_tier="storage_appliance_bmc")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", bmc_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"bmc_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_uefi_bmc_firmware_cve_sweep_date": _ago(5),
                                            "last_nist800147b_baseline_recertification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"BMC-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800147b_uefi_bmc_oob_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    y = _one(d, "ASOF")
    assert _codes(y) == {"BMC-06"} and y["finding_count"] == 2
    assert y["stale_nist800147b_baseline_recertification"] is True and y["stale_uefi_bmc_firmware_cve_sweep"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800147b_uefi_bmc_oob_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-147B & UEFI Secure Boot Enterprise Server BIOS/UEFI Protection & BMC/Redfish Out-of-Band Hardening Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "BMC-R01" in r2.text and "BMC-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, dedicated_airgapped_oob_bmc_mgmt_vlan_redfish_tls13_only_enforced=0)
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
    d = kcontracts.build_govcon_nist800147b_uefi_bmc_oob_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "bmc_fleet_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"BMC-R03", "BMC-R04", "BMC-R05", "BMC-R06"}
    assert d["findings"][0]["record_code"] == "BMC-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-147B", "UEFI 2.10", "DMTF Redfish",
                       "NIST SP 800-53 SI-7", "NIST SP 800-53 CM-6"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3990_govcon_nist800147b_uefi_bmc_oob_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800147b_uefi_bmc_oob_audit)
    src += inspect.getsource(kcontracts._bmc3990_rows)
    assert "FROM k_govcon_nist800147b_uefi_bmc_oob_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800147b_uefi_bmc_oob_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800147b_uefi_bmc_oob_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800147b_uefi_bmc_oob_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800147b_uefi_bmc_oob_audit).lower()
    block += kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800147B_UEFI_BMC_OOB_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
