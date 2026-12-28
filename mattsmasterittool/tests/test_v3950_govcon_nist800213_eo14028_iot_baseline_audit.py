"""Tests for v39.50 GovCon/Enterprise NIST SP 800-213 & EO 14028 Federal IoT Edge Device Cybersecurity Baseline, SBOM & Signed OTA Firmware Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3950_fwr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800213_eo14028_iot_baseline_audits"

URL = "/api/v1/contracts/govcon-nist800213-eo14028-iot-baseline-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800213_eo14028_iot_baseline_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "iot_program_name", "iot_tier",
    "contract_value_usd", "hw_backed_idevid_8021ar_identity_enforced", "factory_default_builtin_ssh_telnet_logins_absent_enforced",
    "signed_ota_ecdsa_ed25519_anti_rollback_enforced", "verified_cyclonedx_spdx_firmware_sbom_on_file_enforced",
    "vlan_microsegmentation_iot_isolated_from_corporate_it_enforced", "upnp_mdns_telnet_unencrypted_mqtt_absent_enforced",
    "tls13_dtls13_telemetry_mutual_cert_auth_enforced", "tamper_evident_debug_jtag_uart_ports_locked_enforced",
    "automated_asset_inventory_siem_anomaly_telemetry_enforced", "firmware_hash_drift_unexpected_outbound_alerting_enforced",
    "iot_device_count", "open_iot_gap_count",
    "last_iot_firmware_cve_sweep_date", "last_nistir8259a_baseline_recertification_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800213_eo14028_iot_baseline_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("hw_backed_idevid_8021ar_identity_enforced", "factory_default_builtin_ssh_telnet_logins_absent_enforced",
             "signed_ota_ecdsa_ed25519_anti_rollback_enforced", "verified_cyclonedx_spdx_firmware_sbom_on_file_enforced",
             "vlan_microsegmentation_iot_isolated_from_corporate_it_enforced", "upnp_mdns_telnet_unencrypted_mqtt_absent_enforced",
             "tls13_dtls13_telemetry_mutual_cert_auth_enforced", "tamper_evident_debug_jtag_uart_ports_locked_enforced",
             "automated_asset_inventory_siem_anomaly_telemetry_enforced",
             "firmware_hash_drift_unexpected_outbound_alerting_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_CLAUSE_REFS)
CONTROLS = ["IOT-01", "IOT-02", "IOT-03", "IOT-04", "IOT-05", "IOT-06"]
TIERS = ["facility_bms_hvac_iot", "physical_badge_cctv_iot",
         "fleet_telematics_edge_iot", "medical_clinical_iomt_edge",
         "smart_grid_metering_iot"]
SEED_KEYS = ["IOT-R01", "IOT-R02", "IOT-R03", "IOT-R04", "IOT-R05", "IOT-R06"]
SEVERITY_SORTED = ["IOT-R05", "IOT-R06", "IOT-R03", "IOT-R04", "IOT-R01", "IOT-R02"]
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
    kcontracts.ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()
    c.execute("DELETE FROM k_govcon_nist800213_eo14028_iot_baseline_audits")


def _row(c, key, **kw):
    # Default: healthy facility BMS/HVAC IoT tier, unique hardware-backed device identity (X.509 IDevID / IEEE 802.1AR) enforced
    # and factory-default passwords and built-in SSH/Telnet logins eliminated, cryptographically signed OTA firmware updates (ECDSA/Ed25519 verified before flash) with anti-rollback counters and verified CycloneDX/SPDX firmware SBOM on file,
    # strict VLAN/micro-segmentation isolating IoT devices from corporate IT and internet-facing management ports with zero UPnP/mDNS/Telnet/unencrypted MQTT,
    # TLS 1.3 / DTLS 1.3 encrypted telemetry-in-transit with mutual cert auth and tamper-evident debug/JTAG/UART ports locked,
    # automated asset inventory and SIEM anomaly telemetry for unexpected outbound destinations or firmware hash drift,
    # IoT firmware CVE sweep 5 days ago,
    # NISTIR 8259A baseline recertification 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        iot_program_name="Test Facility BMS HVAC IoT",
        iot_tier="facility_bms_hvac_iot",
        contract_value_usd=1000000.0,
        hw_backed_idevid_8021ar_identity_enforced=1, factory_default_builtin_ssh_telnet_logins_absent_enforced=1,
        signed_ota_ecdsa_ed25519_anti_rollback_enforced=1, verified_cyclonedx_spdx_firmware_sbom_on_file_enforced=1,
        vlan_microsegmentation_iot_isolated_from_corporate_it_enforced=1, upnp_mdns_telnet_unencrypted_mqtt_absent_enforced=1,
        tls13_dtls13_telemetry_mutual_cert_auth_enforced=1, tamper_evident_debug_jtag_uart_ports_locked_enforced=1,
        automated_asset_inventory_siem_anomaly_telemetry_enforced=1,
        firmware_hash_drift_unexpected_outbound_alerting_enforced=1,
        iot_device_count=120.0, open_iot_gap_count=45.0,
        last_iot_firmware_cve_sweep_date=_ago(5), last_nistir8259a_baseline_recertification_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3950_fwr", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800213_eo14028_iot_baseline_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800213_eo14028_iot_baseline_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800213_eo14028_iot_baseline_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800213_eo14028_iot_baseline_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("iot_device_count", "open_iot_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "iot_device_count", "open_iot_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "iot_program_name", "iot_tier", "last_nistir8259a_baseline_recertification_date",
                    "last_iot_firmware_cve_sweep_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800213_eo14028_iot_baseline_audits")
    kcontracts.ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()
    kcontracts.ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800213_eo14028_iot_baseline_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800213_eo14028_iot_baseline_audits")
    d = kcontracts.build_govcon_nist800213_eo14028_iot_baseline_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()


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
    assert d["filters"] == {"iot_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Unique Hardware-Backed Device Identity (X.509 IDevID / IEEE 802.1AR) with Factory-Default Passwords and Built-In SSH/Telnet Logins Eliminated Across Facility BMS/HVAC IoT, Physical Badge/CCTV IoT, Fleet Telematics Edge IoT, Medical Clinical IoMT Edge and Smart Grid Metering IoT Tiers" in controls[0][1]
    assert controls[0][2] == "NISTIR 8259A"
    assert "Cryptographically Signed OTA Firmware Updates (ECDSA/Ed25519 Verified Before Flash) with Anti-Rollback Counters and Verified CycloneDX/SPDX Firmware SBOM on File" in controls[1][1]
    assert controls[1][2] == "EO 14028"
    assert "Strict VLAN/Micro-Segmentation Isolating IoT Devices from Corporate IT and Internet-Facing Management Ports with Zero UPnP/mDNS/Telnet/Unencrypted MQTT" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-213"
    assert "TLS 1.3 / DTLS 1.3 Encrypted Telemetry-in-Transit with Mutual Cert Auth and Tamper-Evident Debug/JTAG/UART Ports Locked" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-213"
    assert "Automated Asset Inventory and SIEM Anomaly Telemetry for Unexpected Outbound Destinations or Firmware Hash Drift" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 CM-8"
    assert "Periodic IoT Firmware CVE Sweep and NISTIR 8259A Baseline Recertification Currency" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53 SI-7"
    assert tuple(kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_RECERT_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_SWEEP_MAX_AGE_DAYS == 30


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, iot_tier, contract_value_usd "
                         "FROM k_govcon_nist800213_eo14028_iot_baseline_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["facility_bms_hvac_iot", "physical_badge_cctv_iot",
                                    "fleet_telematics_edge_iot", "medical_clinical_iomt_edge",
                                    "smart_grid_metering_iot", "facility_bms_hvac_iot"]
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
    assert sorted(by["compliant"]) == [180000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [155000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [90000000.0, 120000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 315000000.0
    assert sum(by["non_compliant"]) == 210000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["IOT-04"]["failing_count"] == 1 and roll["IOT-04"]["at_risk_count"] == 0
    assert roll["IOT-04"]["passing_count"] == 5
    assert roll["IOT-05"]["failing_count"] == 1 and roll["IOT-05"]["at_risk_count"] == 0
    assert roll["IOT-05"]["passing_count"] == 5
    assert roll["IOT-06"]["failing_count"] == 0 and roll["IOT-06"]["at_risk_count"] == 2
    assert roll["IOT-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "IOT-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["iot_tier"] == "facility_bms_hvac_iot"
    assert a["iot_firmware_cve_sweep_age_days"] == 5 and a["nistir8259a_baseline_recertification_age_days"] == 30
    assert a["iot_device_count"] == 1850.0 and a["open_iot_gap_count"] == 0.0
    assert a["factory_default_builtin_ssh_telnet_logins_absent_enforced"] == 1 and a["verified_cyclonedx_spdx_firmware_sbom_on_file_enforced"] == 1
    assert a["contract_value_usd"] == 225000000.0
    assert "Facility BMS HVAC IoT" in a["iot_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "IOT-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["iot_tier"] == "physical_badge_cctv_iot"
    assert b["iot_firmware_cve_sweep_age_days"] == 10 and b["nistir8259a_baseline_recertification_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Physical Badge CCTV IoT" in b["iot_program_name"]


def test_seeded_at_risk_stale_nistir8259a_baseline_recertification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "IOT-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"IOT-06"}
    assert "NISTIR 8259A baseline recertification" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NISTIR 8259A"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "IOT-06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["iot_tier"] == "fleet_telematics_edge_iot"
    assert x["nistir8259a_baseline_recertification_age_days"] == 140 and x["stale_nistir8259a_baseline_recertification"] is True
    assert x["stale_iot_firmware_cve_sweep"] is False
    assert x["control_results"]["IOT-06"] == "at_risk"
    assert x["control_results"]["IOT-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_iot_firmware_cve_sweep(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "IOT-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"IOT-06"}
    assert "IoT firmware CVE sweep" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 SI-7"
    assert x["findings"][0]["control"] == "IOT-06"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["iot_tier"] == "medical_clinical_iomt_edge"
    assert x["iot_firmware_cve_sweep_age_days"] == 75 and x["stale_iot_firmware_cve_sweep"] is True
    assert x["stale_nistir8259a_baseline_recertification"] is False
    assert x["control_results"]["IOT-06"] == "at_risk"
    assert x["contract_value_usd"] == 155000000.0


def test_seeded_non_compliant_device_identity_signed_ota_and_segmentation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "IOT-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"IOT-01", "IOT-02", "IOT-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"IOT-01", "IOT-02", "IOT-03"}
    assert x["iot_tier"] == "smart_grid_metering_iot"
    assert x["iot_device_count"] == 640.0 and x["open_iot_gap_count"] == 11.0
    assert x["control_results"]["IOT-01"] == "fail"
    assert x["control_results"]["IOT-02"] == "fail"
    assert x["control_results"]["IOT-03"] == "fail"
    assert x["control_results"]["IOT-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_telemetry_encryption_and_asset_inventory(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "IOT-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"IOT-04", "IOT-05"}
    assert {f["control"] for f in x["findings"]} == {"IOT-04", "IOT-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("TLS 1.3 / DTLS 1.3 encrypted telemetry-in-transit with mutual cert auth" in f["message"] for f in x["findings"])
    assert any("automated asset inventory and SIEM anomaly telemetry" in f["message"] for f in x["findings"])
    assert x["tls13_dtls13_telemetry_mutual_cert_auth_enforced"] == 0
    assert x["automated_asset_inventory_siem_anomaly_telemetry_enforced"] == 0
    assert x["vlan_microsegmentation_iot_isolated_from_corporate_it_enforced"] == 1
    assert x["upnp_mdns_telnet_unencrypted_mqtt_absent_enforced"] == 1
    assert x["control_results"]["IOT-05"] == "fail"
    assert x["control_results"]["IOT-04"] == "fail"
    assert x["iot_tier"] == "facility_bms_hvac_iot"
    assert x["contract_value_usd"] == 90000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("hw_backed_idevid_8021ar_identity_enforced", "IOT-01", "IOT-01", "critical"),
    ("signed_ota_ecdsa_ed25519_anti_rollback_enforced", "IOT-02", "IOT-02", "high"),
    ("vlan_microsegmentation_iot_isolated_from_corporate_it_enforced", "IOT-03", "IOT-03", "high"),
    ("tls13_dtls13_telemetry_mutual_cert_auth_enforced", "IOT-04", "IOT-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_iot_device_and_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"hw_backed_idevid_8021ar_identity_enforced": 0,
                                               "iot_device_count": 30.0, "open_iot_gap_count": 45.0,
                                               "last_iot_firmware_cve_sweep_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"IOT-01", "IOT-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "IoT devices 30.0" in msgs["IOT-01"]
    assert "open IoT gaps 45.0" in msgs["IOT-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NISTIR 8259A", "NIST SP 800-53 SI-7"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"factory_default_builtin_ssh_telnet_logins_absent_enforced": 0}),
                                    ("RECORD", {"automated_asset_inventory_siem_anomaly_telemetry_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"IOT-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "elimination of factory-default passwords and built-in SSH/Telnet logins" in y["findings"][0]["message"]
    assert y["control_results"]["IOT-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"IOT-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["IOT-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"verified_cyclonedx_spdx_firmware_sbom_on_file_enforced": 0}),
                                    ("SOCALERT", {"upnp_mdns_telnet_unencrypted_mqtt_absent_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"IOT-02"}
    assert y["finding_count"] == 1 and "verified CycloneDX/SPDX firmware SBOM on file" in y["findings"][0]["message"]
    assert y["control_results"]["IOT-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"IOT-03"}
    assert y["finding_count"] == 1 and "zero UPnP/mDNS/Telnet/unencrypted MQTT exposure" in y["findings"][0]["message"]
    assert y["control_results"]["IOT-03"] == "fail"


def test_iot_firmware_cve_sweep_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_iot_firmware_cve_sweep_date": _ago(30)}),
        ("D31", {"last_iot_firmware_cve_sweep_date": _ago(31)}),
        ("MISSING", {"last_iot_firmware_cve_sweep_date": None}),
        ("BAD", {"last_iot_firmware_cve_sweep_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_iot_firmware_cve_sweep"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"IOT-06"}, k
    assert _one(d, "MISSING")["iot_firmware_cve_sweep_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["iot_firmware_cve_sweep_age_days"] == 31
    assert _one(d, "D31")["control_results"]["IOT-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_nistir8259a_baseline_recertification_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_nistir8259a_baseline_recertification_date": _ago(90)}),
        ("E91", {"last_nistir8259a_baseline_recertification_date": _ago(91)}),
        ("MISSING", {"last_nistir8259a_baseline_recertification_date": None}),
        ("BAD", {"last_nistir8259a_baseline_recertification_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_nistir8259a_baseline_recertification"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"IOT-06"}, k
    assert _one(d, "E91")["nistir8259a_baseline_recertification_age_days"] == 91
    assert _one(d, "E91")["control_results"]["IOT-06"] == "at_risk"


def test_invalid_iot_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"iot_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"iot_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"IOT-06"}
    assert x["invalid_iot_tier"] is True
    assert x["control_results"]["IOT-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_iot_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"iot_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"iot_tier": "Medical-Clinical-IoMT-Edge"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["iot_tier"] == "medical_clinical_iomt_edge"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"iot_tier": "Physical-Badge-CCTV-IoT"})]))
    assert _one(d2, "TIER-ALT2")["iot_tier"] == "physical_badge_cctv_iot"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"verified_cyclonedx_spdx_firmware_sbom_on_file_enforced": 0, "last_nistir8259a_baseline_recertification_date": None,
                   "last_iot_firmware_cve_sweep_date": None, "iot_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"IOT-02", "IOT-06"}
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


def test_iot_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, iot_tier="facility_bms_hvac_iot")) == ["IOT-R06", "IOT-R01"]
    d = _get(client, iot_tier="medical_clinical_iomt_edge")
    assert _keys(d) == ["IOT-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["iot_tier"] == "medical_clinical_iomt_edge"
    assert _keys(_get(client, iot_tier="Facility-BMS-HVAC-IoT")) == ["IOT-R06", "IOT-R01"]
    assert _get(client, iot_tier="physical_badge_cctv_iot")["summary"]["total_records"] == 1
    assert _get(client, iot_tier="fleet_telematics_edge_iot")["summary"]["total_records"] == 1
    assert _get(client, iot_tier="smart_grid_metering_iot")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["IOT-R05", "IOT-R06"]
    assert _keys(_get(client, status="at_risk")) == ["IOT-R03", "IOT-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["IOT-R01", "IOT-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", iot_tier="smart_grid_metering_iot")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", iot_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"iot_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_iot_firmware_cve_sweep_date": _ago(5),
                                            "last_nistir8259a_baseline_recertification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"IOT-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800213_eo14028_iot_baseline_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    y = _one(d, "ASOF")
    assert _codes(y) == {"IOT-06"} and y["finding_count"] == 2
    assert y["stale_nistir8259a_baseline_recertification"] is True and y["stale_iot_firmware_cve_sweep"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800213_eo14028_iot_baseline_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-213 & EO 14028 Federal IoT Edge Device Cybersecurity Baseline, SBOM & Signed OTA Firmware Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "IOT-R01" in r2.text and "IOT-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, vlan_microsegmentation_iot_isolated_from_corporate_it_enforced=0)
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
    d = kcontracts.build_govcon_nist800213_eo14028_iot_baseline_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "iot_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"IOT-R03", "IOT-R04", "IOT-R05", "IOT-R06"}
    assert d["findings"][0]["record_code"] == "IOT-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-213", "NISTIR 8259A", "EO 14028",
                       "NIST SP 800-53 CM-8", "NIST SP 800-53 SI-7"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3950_govcon_nist800213_eo14028_iot_baseline_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800213_eo14028_iot_baseline_audit)
    src += inspect.getsource(kcontracts._iot3950_rows)
    assert "FROM k_govcon_nist800213_eo14028_iot_baseline_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800213_eo14028_iot_baseline_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800213_eo14028_iot_baseline_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800213_eo14028_iot_baseline_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800213_eo14028_iot_baseline_audit).lower()
    block += kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800213_EO14028_IOT_BASELINE_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
