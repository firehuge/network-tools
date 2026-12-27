"""Tests for v35.40 GovCon/Enterprise NIST SP 800-82 Rev 3 & CISA ICS/OT Purdue-Model Critical-Infra Control-System Segmentation Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3540_ics_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80082_cisa_ics_ot_purdue_audits"

URL = "/api/v1/contracts/govcon-nist80082-cisa-ics-ot-purdue-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80082_cisa_ics_ot_purdue_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "ot_facility_name", "purdue_environment_tier",
    "contract_value_usd", "purdue_it_ot_dmz_and_unidirectional_gateway_enforced",
    "ot_remote_access_jump_host_mfa_and_session_rec_active", "passive_ot_asset_inventory_and_protocol_allowlist_active",
    "safety_instrumented_system_sis_isolation_verified", "internet_exposed_hmi_or_unsegmented_plc_count",
    "last_purdue_segmentation_and_firewall_audit_date", "last_ot_incident_failover_and_manual_drill_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80082_cisa_ics_ot_purdue_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "purdue_it_ot_dmz_and_unidirectional_gateway_enforced", "ot_remote_access_jump_host_mfa_and_session_rec_active",
    "passive_ot_asset_inventory_and_protocol_allowlist_active", "safety_instrumented_system_sis_isolation_verified",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_CLAUSE_REFS)
CONTROLS = ["OT-01", "OT-02", "OT-03", "OT-04", "OT-05", "OT-06"]
TIERS = ["water_wastewater_scada_plant", "substation_grid_dcs_enclave", "defense_manufacturing_plc_floor",
         "building_automation_bms_campus", "pipeline_compressor_rtu_field"]
SEED_KEYS = ["ICS-01", "ICS-02", "ICS-03", "ICS-04", "ICS-05", "ICS-06"]
SEVERITY_SORTED = ["ICS-05", "ICS-06", "ICS-03", "ICS-04", "ICS-01", "ICS-02"]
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
    kcontracts.ensure_govcon_nist80082_cisa_ics_ot_purdue_audits_table()
    c.execute("DELETE FROM k_govcon_nist80082_cisa_ics_ot_purdue_audits")


def _row(c, key, **kw):
    # Default: healthy water and wastewater SCADA plant, Purdue Level 3.5 IT/OT DMZ and
    # unidirectional gateway enforced, vendor and plant engineer remote access gated through a
    # hardened IDMZ jump host with phishing-resistant MFA and recorded sessions, passive
    # Modbus/DNP3/OPC-UA/BACnet deep-packet OT asset inventory and protocol allowlisting active,
    # SIS isolation and removable-media USB kiosk scanning verified, no HMIs or PLCs reachable
    # from enterprise IT or the internet, segmentation audit 30 days ago, manual-control drill
    # 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, ot_facility_name="Test Water Wastewater SCADA Plant",
        purdue_environment_tier="water_wastewater_scada_plant",
        contract_value_usd=1000000.0,
        purdue_it_ot_dmz_and_unidirectional_gateway_enforced=1, ot_remote_access_jump_host_mfa_and_session_rec_active=1,
        passive_ot_asset_inventory_and_protocol_allowlist_active=1, safety_instrumented_system_sis_isolation_verified=1,
        internet_exposed_hmi_or_unsegmented_plc_count=0,
        last_ot_incident_failover_and_manual_drill_date=_ago(40), last_purdue_segmentation_and_firewall_audit_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3540_ics", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80082_cisa_ics_ot_purdue_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80082_cisa_ics_ot_purdue_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80082_cisa_ics_ot_purdue_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80082_cisa_ics_ot_purdue_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("internet_exposed_hmi_or_unsegmented_plc_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "internet_exposed_hmi_or_unsegmented_plc_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "ot_facility_name", "purdue_environment_tier", "last_ot_incident_failover_and_manual_drill_date",
                    "last_purdue_segmentation_and_firewall_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80082_cisa_ics_ot_purdue_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80082_cisa_ics_ot_purdue_audits")
    kcontracts.ensure_govcon_nist80082_cisa_ics_ot_purdue_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80082_cisa_ics_ot_purdue_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80082_cisa_ics_ot_purdue_audits_table()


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
    assert d["filters"] == {"purdue_environment_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Purdue Level 3.5 IT/OT DMZ" in controls[0][1] and "Unidirectional Gateway" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-82 Rev 3 Sec 5.2"
    assert "Hardened IDMZ Jump Host" in controls[1][1] and "Phishing-Resistant MFA & Recorded Sessions" in controls[1][1]
    assert controls[1][2] == "CISA ICS/OT Guidance"
    assert "Passive Modbus/DNP3/OPC-UA/BACnet Deep-Packet OT Asset Inventory" in controls[2][1] and "Protocol Allowlisting" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-82 Rev 3 Sec 6.2"
    assert "Isolation of Safety Instrumented Systems (SIS)" in controls[3][1] and "USB Kiosk Scanning" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-82 Rev 3"
    assert "No HMIs, Engineering Workstations or PLCs Directly Reachable from Enterprise IT or the Internet" in controls[4][1]
    assert controls[4][2] == "CISA ICS/OT Guidance"
    assert "Quarterly IDMZ Firewall Rule & Purdue Zone-Conduit Segmentation Audit" in controls[5][1]
    assert "Semi-Annual OT Safe-State Manual-Control & Islanding Drill" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-82 Rev 3 Periodic Review"
    assert tuple(kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_MANUAL_DRILL_MAX_AGE_DAYS == 180
    assert kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_SEGMENTATION_AUDIT_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, purdue_environment_tier, contract_value_usd "
                         "FROM k_govcon_nist80082_cisa_ics_ot_purdue_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["water_wastewater_scada_plant", "substation_grid_dcs_enclave", "defense_manufacturing_plc_floor",
                                    "building_automation_bms_campus", "pipeline_compressor_rtu_field", "water_wastewater_scada_plant"]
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
    assert sorted(by["compliant"]) == [190000000.0, 210000000.0]
    assert sorted(by["at_risk"]) == [130000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [90000000.0, 140000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 290000000.0
    assert sum(by["non_compliant"]) == 230000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["OT-06"]["failing_count"] == 0 and roll["OT-06"]["at_risk_count"] == 2
    assert roll["OT-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "ICS-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["purdue_environment_tier"] == "water_wastewater_scada_plant"
    assert a["ot_incident_failover_and_manual_drill_age_days"] == 45 and a["purdue_segmentation_and_firewall_audit_age_days"] == 20
    assert a["internet_exposed_hmi_or_unsegmented_plc_count"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "Water Wastewater SCADA Plant" in a["ot_facility_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "ICS-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["purdue_environment_tier"] == "substation_grid_dcs_enclave"
    assert b["ot_incident_failover_and_manual_drill_age_days"] == 90 and b["purdue_segmentation_and_firewall_audit_age_days"] == 40
    assert b["contract_value_usd"] == 190000000.0
    assert "Substation Grid DCS Enclave" in b["ot_facility_name"]


def test_seeded_at_risk_stale_ot_incident_failover_and_manual_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICS-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ot_incident_failover_and_manual_drill"}
    assert x["findings"][0]["clause_ref"] == "CISA ICS/OT Periodic Review"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "OT-06"
    assert "215 days ago" in x["findings"][0]["message"]
    assert x["purdue_environment_tier"] == "defense_manufacturing_plc_floor"
    assert x["ot_incident_failover_and_manual_drill_age_days"] == 215 and x["stale_ot_incident_failover_and_manual_drill"] is True
    assert x["stale_purdue_segmentation_and_firewall_audit"] is False
    assert x["control_results"]["OT-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_purdue_segmentation_and_firewall_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICS-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_purdue_segmentation_and_firewall_audit"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-82 Rev 3 Periodic Review"
    assert x["findings"][0]["control"] == "OT-06"
    assert "125 days ago" in x["findings"][0]["message"]
    assert x["purdue_environment_tier"] == "building_automation_bms_campus"
    assert x["purdue_segmentation_and_firewall_audit_age_days"] == 125 and x["stale_purdue_segmentation_and_firewall_audit"] is True
    assert x["stale_ot_incident_failover_and_manual_drill"] is False
    assert x["control_results"]["OT-06"] == "at_risk"
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_missing_idmz_jump_host_and_passive_inventory(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICS-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"purdue_it_ot_dmz_and_unidirectional_gateway_missing", "ot_remote_access_jump_host_mfa_and_session_rec_missing",
                         "passive_ot_asset_inventory_and_protocol_allowlist_missing"}
    assert {f["control"] for f in x["findings"]} == {"OT-01", "OT-02", "OT-03"}
    assert x["purdue_environment_tier"] == "pipeline_compressor_rtu_field"
    assert x["control_results"]["OT-01"] == "fail"
    assert x["control_results"]["OT-02"] == "fail"
    assert x["control_results"]["OT-03"] == "fail"
    assert x["control_results"]["OT-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_silent_feed_alerting_missing_and_unmonitored_sources(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICS-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"safety_instrumented_system_sis_isolation_missing", "internet_exposed_hmi_or_unsegmented_plc_present"}
    assert {f["control"] for f in x["findings"]} == {"OT-04", "OT-05"}
    assert x["internet_exposed_hmi_or_unsegmented_plc_count"] == 3
    assert "3 HMI(s), engineering workstation(s) or PLC(s) directly reachable from enterprise IT or the internet" in next(
        f["message"] for f in x["findings"] if f["code"] == "internet_exposed_hmi_or_unsegmented_plc_present")
    assert x["purdue_environment_tier"] == "water_wastewater_scada_plant"
    assert x["contract_value_usd"] == 90000000.0


@pytest.mark.parametrize("col,code,control", [
    ("purdue_it_ot_dmz_and_unidirectional_gateway_enforced", "purdue_it_ot_dmz_and_unidirectional_gateway_missing", "OT-01"),
    ("ot_remote_access_jump_host_mfa_and_session_rec_active", "ot_remote_access_jump_host_mfa_and_session_rec_missing", "OT-02"),
    ("passive_ot_asset_inventory_and_protocol_allowlist_active", "passive_ot_asset_inventory_and_protocol_allowlist_missing", "OT-03"),
    ("safety_instrumented_system_sis_isolation_verified", "safety_instrumented_system_sis_isolation_missing", "OT-04"),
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
def test_internet_exposed_hmi_or_unsegmented_plc_count_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"internet_exposed_hmi_or_unsegmented_plc_count": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["internet_exposed_hmi_or_unsegmented_plc_count"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"internet_exposed_hmi_or_unsegmented_plc_present"}
        assert x["findings"][0]["control"] == "OT-05"
        assert x["findings"][0]["clause_ref"] == "CISA ICS/OT Guidance"
        assert x["control_results"]["OT-05"] == "fail"
    else:
        assert x["findings"] == []


def test_ot_incident_failover_and_manual_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A180", {"last_ot_incident_failover_and_manual_drill_date": _ago(180)}),
        ("A181", {"last_ot_incident_failover_and_manual_drill_date": _ago(181)}),
        ("MISSING", {"last_ot_incident_failover_and_manual_drill_date": None}),
        ("BAD", {"last_ot_incident_failover_and_manual_drill_date": "not-a-date"}),
    ]))
    assert _one(d, "A180")["status"] == "compliant" and _one(d, "A180")["stale_ot_incident_failover_and_manual_drill"] is False
    for k in ("A181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ot_incident_failover_and_manual_drill"}, k
    assert _one(d, "MISSING")["ot_incident_failover_and_manual_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A181")["ot_incident_failover_and_manual_drill_age_days"] == 181
    assert _one(d, "A181")["control_results"]["OT-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_purdue_segmentation_and_firewall_audit_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_purdue_segmentation_and_firewall_audit_date": _ago(90)}),
        ("D91", {"last_purdue_segmentation_and_firewall_audit_date": _ago(91)}),
        ("MISSING", {"last_purdue_segmentation_and_firewall_audit_date": None}),
        ("BAD", {"last_purdue_segmentation_and_firewall_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_purdue_segmentation_and_firewall_audit"] is False
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_purdue_segmentation_and_firewall_audit"}, k
    assert _one(d, "D91")["purdue_segmentation_and_firewall_audit_age_days"] == 91
    assert _one(d, "D91")["control_results"]["OT-06"] == "at_risk"


def test_invalid_purdue_environment_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"purdue_environment_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"purdue_environment_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_purdue_environment_tier"}
    assert x["control_results"]["OT-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_purdue_environment_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"purdue_environment_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"purdue_environment_tier": "Water-Wastewater-SCADA-Plant"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["purdue_environment_tier"] == "water_wastewater_scada_plant"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"purdue_environment_tier": "Building Automation BMS Campus"})]))
    assert _one(d2, "TIER-ALT2")["purdue_environment_tier"] == "building_automation_bms_campus"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"passive_ot_asset_inventory_and_protocol_allowlist_active": 0, "last_ot_incident_failover_and_manual_drill_date": None,
                   "last_purdue_segmentation_and_firewall_audit_date": None, "purdue_environment_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"passive_ot_asset_inventory_and_protocol_allowlist_missing", "stale_ot_incident_failover_and_manual_drill",
                         "stale_purdue_segmentation_and_firewall_audit", "invalid_purdue_environment_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["internet_exposed_hmi_or_unsegmented_plc_count"] == 0


def test_purdue_environment_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, purdue_environment_tier="water_wastewater_scada_plant")) == ["ICS-06", "ICS-01"]
    d = _get(client, purdue_environment_tier="building_automation_bms_campus")
    assert _keys(d) == ["ICS-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["purdue_environment_tier"] == "building_automation_bms_campus"
    assert _keys(_get(client, purdue_environment_tier="Water-Wastewater-SCADA-Plant")) == ["ICS-06", "ICS-01"]
    assert _get(client, purdue_environment_tier="substation_grid_dcs_enclave")["summary"]["total_records"] == 1
    assert _get(client, purdue_environment_tier="defense_manufacturing_plc_floor")["summary"]["total_records"] == 1
    assert _get(client, purdue_environment_tier="pipeline_compressor_rtu_field")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["ICS-05", "ICS-06"]
    assert _keys(_get(client, status="at_risk")) == ["ICS-03", "ICS-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["ICS-01", "ICS-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", purdue_environment_tier="pipeline_compressor_rtu_field")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", purdue_environment_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"purdue_environment_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_purdue_segmentation_and_firewall_audit_date": _ago(30),
                                            "last_ot_incident_failover_and_manual_drill_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=100)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_purdue_segmentation_and_firewall_audit"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80082_cisa_ics_ot_purdue_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=200))
    assert _codes(_one(d, "ASOF")) == {"stale_ot_incident_failover_and_manual_drill", "stale_purdue_segmentation_and_firewall_audit"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80082_cisa_ics_ot_purdue_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-82 Rev 3 & CISA ICS/OT Purdue-Model Critical-Infrastructure Control-System Segmentation Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "ICS-01" in r2.text and "ICS-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, internet_exposed_hmi_or_unsegmented_plc_count=1)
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
    d = kcontracts.build_govcon_nist80082_cisa_ics_ot_purdue_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "ot_facility_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"ICS-03", "ICS-04", "ICS-05", "ICS-06"}
    assert d["findings"][0]["record_code"] == "ICS-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-82 Rev 3 Sec 5.2",
                       "CISA ICS/OT Guidance",
                       "NIST SP 800-82 Rev 3 Sec 6.2",
                       "NIST SP 800-82 Rev 3",
                       "NIST SP 800-82 Rev 3 Periodic Review",
                       "CISA ICS/OT Periodic Review"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3530_govcon_nist80082_cisa_ics_ot_purdue_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80082_cisa_ics_ot_purdue_audit)
    src += inspect.getsource(kcontracts._ics3540_rows)
    assert "FROM k_govcon_nist80082_cisa_ics_ot_purdue_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80082_cisa_ics_ot_purdue_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80082_cisa_ics_ot_purdue_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80082_cisa_ics_ot_purdue_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80082_cisa_ics_ot_purdue_audit).lower()
    block += kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80082_CISA_ICS_OT_PURDUE_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
