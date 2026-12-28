"""Tests for v40.30 GovCon/Enterprise NIST SP 800-83 Rev 1 & CISA Enterprise Malware Prevention, EDR/XDR Tamper-Protection & Ransomware Containment Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4030_edr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80083_cisa_edr_ransomware_audits"

URL = "/api/v1/contracts/govcon-nist80083-cisa-edr-ransomware-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80083_cisa_edr_ransomware_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "edr_fleet_name", "edr_tier",
    "contract_value_usd", "edr_xdr_sensor_deployment_managed_endpoints_enforced", "kernel_tamper_protection_uninstall_token_lock_enforced",
    "automated_ransomware_containment_host_isolation_process_kill_enforced", "behavioral_heuristic_detection_active",
    "application_allowlisting_wdac_applocker_fapolicyd_enforced", "lolbin_script_host_powershell_constrained_language_macro_block_enforced",
    "immutable_offline_air_gapped_backup_vaulting_enforced", "volume_shadow_copy_vss_deletion_protection_enforced",
    "realtime_siem_soc_telemetry_forwarding_under_5_min_enforced", "mdr_soc_alert_triage_sla_24x7_active",
    "managed_endpoint_count", "open_edr_gap_count",
    "last_ransomware_containment_drill_date", "last_edr_exclusion_policy_hygiene_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80083_cisa_edr_ransomware_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("edr_xdr_sensor_deployment_managed_endpoints_enforced", "kernel_tamper_protection_uninstall_token_lock_enforced",
             "automated_ransomware_containment_host_isolation_process_kill_enforced", "behavioral_heuristic_detection_active",
             "application_allowlisting_wdac_applocker_fapolicyd_enforced", "lolbin_script_host_powershell_constrained_language_macro_block_enforced",
             "immutable_offline_air_gapped_backup_vaulting_enforced", "volume_shadow_copy_vss_deletion_protection_enforced",
             "realtime_siem_soc_telemetry_forwarding_under_5_min_enforced",
             "mdr_soc_alert_triage_sla_24x7_active")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_CLAUSE_REFS)
CONTROLS = ["EDR-01", "EDR-02", "EDR-03", "EDR-04", "EDR-05", "EDR-06"]
TIERS = ["defense_cui_endpoint_fleet", "federal_agency_workstation_edr",
         "enterprise_server_xdr_tier", "ot_ics_allowlist_tier",
         "cloud_workload_edr_tier"]
SEED_KEYS = ["EDR-R01", "EDR-R02", "EDR-R03", "EDR-R04", "EDR-R05", "EDR-R06"]
SEVERITY_SORTED = ["EDR-R05", "EDR-R06", "EDR-R03", "EDR-R04", "EDR-R01", "EDR-R02"]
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
    kcontracts.ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()
    c.execute("DELETE FROM k_govcon_nist80083_cisa_edr_ransomware_audits")


def _row(c, key, **kw):
    # Default: healthy defense CUI endpoint fleet tier, EDR/XDR sensor deployment across managed endpoints enforced
    # and kernel tamper-protection and uninstall-token lock, automated ransomware containment (host network isolation and malicious-process kill) and behavioral / heuristic detection active,
    # application allowlisting (WDAC/AppLocker/fapolicyd) and LOLBin / script-host (PowerShell Constrained Language, macro block) restriction,
    # immutable offline / air-gapped backup vaulting and Volume Shadow Copy (VSS) deletion protection,
    # real-time SIEM/SOC telemetry forwarding (under 5 minutes latency) and 24/7 MDR/SOC alert triage SLA active,
    # ransomware containment drill 5 days ago,
    # EDR exclusion / policy hygiene review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        edr_fleet_name="Test Defense CUI Endpoint Fleet",
        edr_tier="defense_cui_endpoint_fleet",
        contract_value_usd=1000000.0,
        edr_xdr_sensor_deployment_managed_endpoints_enforced=1, kernel_tamper_protection_uninstall_token_lock_enforced=1,
        automated_ransomware_containment_host_isolation_process_kill_enforced=1, behavioral_heuristic_detection_active=1,
        application_allowlisting_wdac_applocker_fapolicyd_enforced=1, lolbin_script_host_powershell_constrained_language_macro_block_enforced=1,
        immutable_offline_air_gapped_backup_vaulting_enforced=1, volume_shadow_copy_vss_deletion_protection_enforced=1,
        realtime_siem_soc_telemetry_forwarding_under_5_min_enforced=1,
        mdr_soc_alert_triage_sla_24x7_active=1,
        managed_endpoint_count=120.0, open_edr_gap_count=45.0,
        last_ransomware_containment_drill_date=_ago(5), last_edr_exclusion_policy_hygiene_review_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4030_edr", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80083_cisa_edr_ransomware_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80083_cisa_edr_ransomware_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80083_cisa_edr_ransomware_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80083_cisa_edr_ransomware_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("managed_endpoint_count", "open_edr_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "managed_endpoint_count", "open_edr_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "edr_fleet_name", "edr_tier", "last_edr_exclusion_policy_hygiene_review_date",
                    "last_ransomware_containment_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80083_cisa_edr_ransomware_audits")
    kcontracts.ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()
    kcontracts.ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80083_cisa_edr_ransomware_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80083_cisa_edr_ransomware_audits")
    d = kcontracts.build_govcon_nist80083_cisa_edr_ransomware_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()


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
    assert d["filters"] == {"edr_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "EDR/XDR Sensor Deployment Across Managed Endpoints with Kernel Tamper-Protection and Uninstall-Token Lock Across Defense CUI Endpoint Fleet, Federal Agency Workstation EDR, Enterprise Server XDR Tier, OT/ICS Allowlist Tier and Cloud Workload EDR Tier" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-83 Rev 1"
    assert "Automated Ransomware Containment (Host Network Isolation and Malicious-Process Kill) with Behavioral / Heuristic Detection Active" in controls[1][1]
    assert controls[1][2] == "CISA StopRansomware Guide"
    assert "Application Allowlisting (WDAC/AppLocker/fapolicyd) and LOLBin / Script-Host (PowerShell Constrained Language, Macro Block) Restriction" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-167"
    assert "Immutable Offline / Air-Gapped Backup Vaulting and Volume Shadow Copy (VSS) Deletion Protection" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 CP-9"
    assert "Real-Time SIEM/SOC Telemetry Forwarding (Under 5 Minutes Latency) and 24/7 MDR/SOC Alert Triage SLA" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 SI-4"
    assert "Periodic Ransomware Containment Drill, EDR Exclusion / Policy Hygiene Review Currency and EDR Tier Checks" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-61 Rev 3"
    assert tuple(kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_HYGIENE_REVIEW_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_DRILL_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, edr_tier, contract_value_usd "
                         "FROM k_govcon_nist80083_cisa_edr_ransomware_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_cui_endpoint_fleet", "federal_agency_workstation_edr",
                                    "enterprise_server_xdr_tier", "ot_ics_allowlist_tier",
                                    "cloud_workload_edr_tier", "defense_cui_endpoint_fleet"]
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
    assert sorted(by["non_compliant"]) == [90000000.0, 130000000.0]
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
    assert roll["EDR-04"]["failing_count"] == 1 and roll["EDR-04"]["at_risk_count"] == 0
    assert roll["EDR-04"]["passing_count"] == 5
    assert roll["EDR-05"]["failing_count"] == 1 and roll["EDR-05"]["at_risk_count"] == 0
    assert roll["EDR-05"]["passing_count"] == 5
    assert roll["EDR-06"]["failing_count"] == 0 and roll["EDR-06"]["at_risk_count"] == 2
    assert roll["EDR-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "EDR-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["edr_tier"] == "defense_cui_endpoint_fleet"
    assert a["ransomware_containment_drill_age_days"] == 20 and a["edr_exclusion_policy_hygiene_review_age_days"] == 60
    assert a["managed_endpoint_count"] == 32.0 and a["open_edr_gap_count"] == 0.0
    assert a["kernel_tamper_protection_uninstall_token_lock_enforced"] == 1 and a["behavioral_heuristic_detection_active"] == 1
    assert a["contract_value_usd"] == 235000000.0
    assert "Defense CUI Endpoint Fleet" in a["edr_fleet_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "EDR-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["edr_tier"] == "federal_agency_workstation_edr"
    assert b["ransomware_containment_drill_age_days"] == 45 and b["edr_exclusion_policy_hygiene_review_age_days"] == 120
    assert b["contract_value_usd"] == 170000000.0
    assert "Federal Agency Workstation EDR" in b["edr_fleet_name"]


def test_seeded_at_risk_stale_edr_exclusion_policy_hygiene_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EDR-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"EDR-06"}
    assert "EDR exclusion / policy hygiene review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-61 Rev 3"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "EDR-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["edr_tier"] == "enterprise_server_xdr_tier"
    assert x["edr_exclusion_policy_hygiene_review_age_days"] == 420 and x["stale_edr_exclusion_policy_hygiene_review"] is True
    assert x["stale_ransomware_containment_drill"] is False
    assert x["control_results"]["EDR-06"] == "at_risk"
    assert x["control_results"]["EDR-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_ransomware_containment_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EDR-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"EDR-06"}
    assert "ransomware containment drill" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-61 Rev 3"
    assert x["findings"][0]["control"] == "EDR-06"
    assert "240 days ago" in x["findings"][0]["message"]
    assert x["edr_tier"] == "ot_ics_allowlist_tier"
    assert x["ransomware_containment_drill_age_days"] == 240 and x["stale_ransomware_containment_drill"] is True
    assert x["stale_edr_exclusion_policy_hygiene_review"] is False
    assert x["control_results"]["EDR-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_sensor_containment_and_allowlisting(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EDR-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EDR-01", "EDR-02", "EDR-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"EDR-01", "EDR-02", "EDR-03"}
    assert x["edr_tier"] == "cloud_workload_edr_tier"
    assert x["managed_endpoint_count"] == 8.0 and x["open_edr_gap_count"] == 6.0
    assert x["control_results"]["EDR-01"] == "fail"
    assert x["control_results"]["EDR-02"] == "fail"
    assert x["control_results"]["EDR-03"] == "fail"
    assert x["control_results"]["EDR-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_vss_deletion_protection_and_telemetry(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EDR-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EDR-04", "EDR-05"}
    assert {f["control"] for f in x["findings"]} == {"EDR-04", "EDR-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("Volume Shadow Copy (VSS) deletion protection " in f["message"] for f in x["findings"])
    assert any("real-time SIEM/SOC telemetry forwarding (under 5 minutes latency) " in f["message"] for f in x["findings"])
    assert x["volume_shadow_copy_vss_deletion_protection_enforced"] == 0
    assert x["immutable_offline_air_gapped_backup_vaulting_enforced"] == 1
    assert x["realtime_siem_soc_telemetry_forwarding_under_5_min_enforced"] == 0
    assert x["application_allowlisting_wdac_applocker_fapolicyd_enforced"] == 1
    assert x["lolbin_script_host_powershell_constrained_language_macro_block_enforced"] == 1
    assert x["control_results"]["EDR-05"] == "fail"
    assert x["control_results"]["EDR-04"] == "fail"
    assert x["edr_tier"] == "defense_cui_endpoint_fleet"
    assert x["contract_value_usd"] == 90000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("edr_xdr_sensor_deployment_managed_endpoints_enforced", "EDR-01", "EDR-01", "critical"),
    ("automated_ransomware_containment_host_isolation_process_kill_enforced", "EDR-02", "EDR-02", "high"),
    ("application_allowlisting_wdac_applocker_fapolicyd_enforced", "EDR-03", "EDR-03", "high"),
    ("immutable_offline_air_gapped_backup_vaulting_enforced", "EDR-04", "EDR-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_managed_endpoint_and_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"edr_xdr_sensor_deployment_managed_endpoints_enforced": 0,
                                               "managed_endpoint_count": 30.0, "open_edr_gap_count": 45.0,
                                               "last_ransomware_containment_drill_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EDR-01", "EDR-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "managed endpoints 30.0" in msgs["EDR-01"]
    assert "open EDR gaps 45.0" in msgs["EDR-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-83 Rev 1", "NIST SP 800-61 Rev 3"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"kernel_tamper_protection_uninstall_token_lock_enforced": 0}),
                                    ("RECORD", {"realtime_siem_soc_telemetry_forwarding_under_5_min_enforced": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"EDR-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "kernel tamper-protection and uninstall-token lock" in y["findings"][0]["message"]
    assert y["control_results"]["EDR-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"EDR-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["EDR-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"behavioral_heuristic_detection_active": 0}),
                                    ("SOCALERT", {"lolbin_script_host_powershell_constrained_language_macro_block_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"EDR-02"}
    assert y["finding_count"] == 1 and "behavioral / heuristic detection" in y["findings"][0]["message"]
    assert y["control_results"]["EDR-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"EDR-03"}
    assert y["finding_count"] == 1 and "LOLBin / script-host (PowerShell Constrained Language, macro block) restriction" in y["findings"][0]["message"]
    assert y["control_results"]["EDR-03"] == "fail"


def test_ransomware_containment_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_ransomware_containment_drill_date": _ago(180)}),
        ("D181", {"last_ransomware_containment_drill_date": _ago(181)}),
        ("MISSING", {"last_ransomware_containment_drill_date": None}),
        ("BAD", {"last_ransomware_containment_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_ransomware_containment_drill"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"EDR-06"}, k
    assert _one(d, "MISSING")["ransomware_containment_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["ransomware_containment_drill_age_days"] == 181
    assert _one(d, "D181")["control_results"]["EDR-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_edr_exclusion_policy_hygiene_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_edr_exclusion_policy_hygiene_review_date": _ago(365)}),
        ("E366", {"last_edr_exclusion_policy_hygiene_review_date": _ago(366)}),
        ("MISSING", {"last_edr_exclusion_policy_hygiene_review_date": None}),
        ("BAD", {"last_edr_exclusion_policy_hygiene_review_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_edr_exclusion_policy_hygiene_review"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"EDR-06"}, k
    assert _one(d, "E366")["edr_exclusion_policy_hygiene_review_age_days"] == 366
    assert _one(d, "E366")["control_results"]["EDR-06"] == "at_risk"


def test_invalid_edr_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"edr_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"edr_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"EDR-06"}
    assert x["invalid_edr_tier"] is True
    assert x["control_results"]["EDR-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_edr_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"edr_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"edr_tier": "OT-ICS-Allowlist-Tier"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["edr_tier"] == "ot_ics_allowlist_tier"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"edr_tier": "Federal-Agency-Workstation-EDR"})]))
    assert _one(d2, "TIER-ALT2")["edr_tier"] == "federal_agency_workstation_edr"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"behavioral_heuristic_detection_active": 0, "last_edr_exclusion_policy_hygiene_review_date": None,
                   "last_ransomware_containment_drill_date": None, "edr_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EDR-02", "EDR-06"}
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


def test_edr_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, edr_tier="defense_cui_endpoint_fleet")) == ["EDR-R06", "EDR-R01"]
    d = _get(client, edr_tier="ot_ics_allowlist_tier")
    assert _keys(d) == ["EDR-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["edr_tier"] == "ot_ics_allowlist_tier"
    assert _keys(_get(client, edr_tier="Defense-CUI-Endpoint-Fleet")) == ["EDR-R06", "EDR-R01"]
    assert _get(client, edr_tier="federal_agency_workstation_edr")["summary"]["total_records"] == 1
    assert _get(client, edr_tier="enterprise_server_xdr_tier")["summary"]["total_records"] == 1
    assert _get(client, edr_tier="cloud_workload_edr_tier")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["EDR-R05", "EDR-R06"]
    assert _keys(_get(client, status="at_risk")) == ["EDR-R03", "EDR-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["EDR-R01", "EDR-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", edr_tier="cloud_workload_edr_tier")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", edr_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"edr_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_ransomware_containment_drill_date": _ago(5),
                                            "last_edr_exclusion_policy_hygiene_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=180)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"EDR-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80083_cisa_edr_ransomware_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    y = _one(d, "ASOF")
    assert _codes(y) == {"EDR-06"} and y["finding_count"] == 2
    assert y["stale_edr_exclusion_policy_hygiene_review"] is True and y["stale_ransomware_containment_drill"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80083_cisa_edr_ransomware_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-83 Rev 1 & CISA Enterprise Malware Prevention, EDR/XDR Tamper-Protection & Ransomware Containment Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "EDR-R01" in r2.text and "EDR-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, application_allowlisting_wdac_applocker_fapolicyd_enforced=0)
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
    d = kcontracts.build_govcon_nist80083_cisa_edr_ransomware_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "edr_fleet_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"EDR-R03", "EDR-R04", "EDR-R05", "EDR-R06"}
    assert d["findings"][0]["record_code"] == "EDR-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-83 Rev 1", "CISA StopRansomware Guide", "NIST SP 800-167",
                       "NIST SP 800-53 CP-9", "NIST SP 800-53 SI-4", "NIST SP 800-61 Rev 3"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4020_govcon_nist80083_cisa_edr_ransomware_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80083_cisa_edr_ransomware_audit)
    src += inspect.getsource(kcontracts._edr4030_rows)
    assert "FROM k_govcon_nist80083_cisa_edr_ransomware_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80083_cisa_edr_ransomware_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80083_cisa_edr_ransomware_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80083_cisa_edr_ransomware_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80083_cisa_edr_ransomware_audit).lower()
    block += kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80083_CISA_EDR_RANSOMWARE_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
