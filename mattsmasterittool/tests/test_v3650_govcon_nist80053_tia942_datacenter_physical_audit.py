"""Tests for v36.50 GovCon/Enterprise NIST SP 800-53 Rev 5 (PE) & TIA-942 / Uptime Tier III Physical Data-Center & Environmental Security Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3650_dcp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80053_tia942_datacenter_physical_audits"

URL = "/api/v1/contracts/govcon-nist80053-tia942-datacenter-physical-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80053_tia942_datacenter_physical_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "facility_name", "facility_tier",
    "contract_value_usd", "dual_factor_mantrap_access_enforced", "cctv_access_log_90day_retention_met",
    "ups_backup_power_load_test_ready", "fire_suppression_vesda_inspection_current",
    "cctv_access_log_retention_days", "backup_power_runtime_minutes",
    "last_environmental_telemetry_alert_test_date", "last_visitor_badge_revocation_audit_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80053_tia942_datacenter_physical_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("dual_factor_mantrap_access_enforced", "cctv_access_log_90day_retention_met",
             "ups_backup_power_load_test_ready", "fire_suppression_vesda_inspection_current")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_CLAUSE_REFS)
CONTROLS = ["DCP-C01", "DCP-C02", "DCP-C03", "DCP-C04", "DCP-C05", "DCP-C06"]
TIERS = ["uptime_tier_iii_concurrently_maintainable", "uptime_tier_iv_fault_tolerant",
         "tia942_rated_3_facility", "federal_civilian_datacenter_facility",
         "dod_mission_datacenter_facility"]
SEED_KEYS = ["DCP-01", "DCP-02", "DCP-03", "DCP-04", "DCP-05", "DCP-06"]
SEVERITY_SORTED = ["DCP-05", "DCP-06", "DCP-03", "DCP-04", "DCP-01", "DCP-02"]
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
    kcontracts.ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()
    c.execute("DELETE FROM k_govcon_nist80053_tia942_datacenter_physical_audits")


def _row(c, key, **kw):
    # Default: healthy Uptime Tier III concurrently maintainable data center, dual-factor biometric and badge
    # mantrap access control enforced, 90-day CCTV and physical access-log retention met,
    # N+1 redundant UPS and backup diesel power load-test ready,
    # clean-agent fire suppression and VESDA smoke detection inspection current, environmental telemetry alert test 5 days ago,
    # quarterly escorted-visitor and badge-revocation audit 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        facility_name="Test Uptime Tier III Concurrently Maintainable Data Center",
        facility_tier="uptime_tier_iii_concurrently_maintainable",
        contract_value_usd=1000000.0,
        dual_factor_mantrap_access_enforced=1, cctv_access_log_90day_retention_met=1,
        ups_backup_power_load_test_ready=1, fire_suppression_vesda_inspection_current=1,
        cctv_access_log_retention_days=120.0, backup_power_runtime_minutes=45.0,
        last_environmental_telemetry_alert_test_date=_ago(5), last_visitor_badge_revocation_audit_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3650_dcp", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80053_tia942_datacenter_physical_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80053_tia942_datacenter_physical_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80053_tia942_datacenter_physical_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80053_tia942_datacenter_physical_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("cctv_access_log_retention_days", "backup_power_runtime_minutes", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "cctv_access_log_retention_days", "backup_power_runtime_minutes"):
            assert notnull[col] == 1, col
        for col in ("record_code", "facility_name", "facility_tier", "last_visitor_badge_revocation_audit_date",
                    "last_environmental_telemetry_alert_test_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_tia942_datacenter_physical_audits")
    kcontracts.ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()
    kcontracts.ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_tia942_datacenter_physical_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_tia942_datacenter_physical_audits")
    d = kcontracts.build_govcon_nist80053_tia942_datacenter_physical_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()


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
    assert d["filters"] == {"facility_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Dual-Factor Biometric and Badge Mantrap Access Control Enforced" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-53 Rev 5 PE-3"
    assert "90-Day CCTV and Physical Access-Log Retention Met" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-53 Rev 5 PE-6"
    assert "N+1 Redundant UPS and Backup Diesel Power Load-Test Ready" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-53 Rev 5 PE-11 & TIA-942"
    assert "Clean-Agent Fire Suppression and VESDA Smoke Detection Inspection Current" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 Rev 5 PE-13 & TIA-942"
    assert "Environmental HVAC, Humidity and Water-Leak Telemetry Alerting Current" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 Rev 5 PE-14 & PE-15"
    assert "Quarterly Escorted-Visitor and Badge-Revocation Audit Current" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53 Rev 5 PE-3 & PE-8"
    assert tuple(kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_RETENTION_DAYS == 90
    assert kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_ENV_TELEMETRY_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_VISITOR_AUDIT_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, facility_tier, contract_value_usd "
                         "FROM k_govcon_nist80053_tia942_datacenter_physical_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["uptime_tier_iii_concurrently_maintainable", "uptime_tier_iv_fault_tolerant",
                                    "tia942_rated_3_facility", "federal_civilian_datacenter_facility",
                                    "dod_mission_datacenter_facility", "uptime_tier_iii_concurrently_maintainable"]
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
    assert sorted(by["compliant"]) == [180000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [145000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [105000000.0, 130000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 305000000.0
    assert sum(by["non_compliant"]) == 235000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["DCP-C04"]["failing_count"] == 1 and roll["DCP-C04"]["passing_count"] == 5
    for cid in ("DCP-C05", "DCP-C06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 1, cid
        assert roll[cid]["passing_count"] == 5, cid
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "DCP-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["facility_tier"] == "uptime_tier_iii_concurrently_maintainable"
    assert a["environmental_telemetry_alert_test_age_days"] == 5 and a["visitor_badge_revocation_audit_age_days"] == 30
    assert a["cctv_access_log_retention_days"] == 120.0 and a["backup_power_runtime_minutes"] == 45.0
    assert a["cctv_access_log_90day_retention_met"] == 1 and a["ups_backup_power_load_test_ready"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert "Uptime Tier III Concurrently Maintainable Data Center" in a["facility_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "DCP-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["facility_tier"] == "uptime_tier_iv_fault_tolerant"
    assert b["environmental_telemetry_alert_test_age_days"] == 10 and b["visitor_badge_revocation_audit_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Uptime Tier IV Fault Tolerant Data Center" in b["facility_name"]


def test_seeded_at_risk_stale_visitor_badge_revocation_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DCP-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_visitor_badge_revocation_audit"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev 5 PE-3 & PE-8"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "DCP-C06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["facility_tier"] == "tia942_rated_3_facility"
    assert x["visitor_badge_revocation_audit_age_days"] == 140 and x["stale_visitor_badge_revocation_audit"] is True
    assert x["stale_environmental_telemetry_alert_test"] is False
    assert x["control_results"]["DCP-C06"] == "at_risk"
    assert x["control_results"]["DCP-C05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_environmental_telemetry_alert_test(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DCP-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_environmental_telemetry_alert_test"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev 5 PE-14 & PE-15"
    assert x["findings"][0]["control"] == "DCP-C05"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["facility_tier"] == "federal_civilian_datacenter_facility"
    assert x["environmental_telemetry_alert_test_age_days"] == 75 and x["stale_environmental_telemetry_alert_test"] is True
    assert x["stale_visitor_badge_revocation_audit"] is False
    assert x["control_results"]["DCP-C05"] == "at_risk"
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_mantrap_retention_and_backup_power(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DCP-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dual_factor_mantrap_access_not_enforced", "cctv_access_log_90day_retention_not_met",
                         "ups_backup_power_load_test_not_ready"}
    assert {f["control"] for f in x["findings"]} == {"DCP-C01", "DCP-C02", "DCP-C03"}
    assert x["facility_tier"] == "dod_mission_datacenter_facility"
    assert x["cctv_access_log_retention_days"] == 30.0 and x["backup_power_runtime_minutes"] == 5.0
    assert x["control_results"]["DCP-C01"] == "fail"
    assert x["control_results"]["DCP-C02"] == "fail"
    assert x["control_results"]["DCP-C03"] == "fail"
    assert x["control_results"]["DCP-C04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_fire_suppression_vesda_inspection(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "DCP-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fire_suppression_vesda_inspection_not_current"}
    assert {f["control"] for f in x["findings"]} == {"DCP-C04"}
    assert x["fire_suppression_vesda_inspection_current"] == 0
    assert x["facility_tier"] == "uptime_tier_iii_concurrently_maintainable"
    assert x["contract_value_usd"] == 105000000.0


@pytest.mark.parametrize("col,code,control", [
    ("dual_factor_mantrap_access_enforced", "dual_factor_mantrap_access_not_enforced", "DCP-C01"),
    ("cctv_access_log_90day_retention_met", "cctv_access_log_90day_retention_not_met", "DCP-C02"),
    ("ups_backup_power_load_test_ready", "ups_backup_power_load_test_not_ready", "DCP-C03"),
    ("fire_suppression_vesda_inspection_current", "fire_suppression_vesda_inspection_not_current", "DCP-C04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_retention_days_and_runtime_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"cctv_access_log_90day_retention_met": 0, "ups_backup_power_load_test_ready": 0,
                                               "cctv_access_log_retention_days": 30.0, "backup_power_runtime_minutes": 5.0})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "current retention 30.0 days" in msgs["cctv_access_log_90day_retention_not_met"]
    assert "backup power runtime 5.0 minutes" in msgs["ups_backup_power_load_test_not_ready"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-53 Rev 5 PE-6", "NIST SP 800-53 Rev 5 PE-11 & TIA-942"}


def test_environmental_telemetry_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_environmental_telemetry_alert_test_date": _ago(30)}),
        ("D31", {"last_environmental_telemetry_alert_test_date": _ago(31)}),
        ("MISSING", {"last_environmental_telemetry_alert_test_date": None}),
        ("BAD", {"last_environmental_telemetry_alert_test_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_environmental_telemetry_alert_test"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_environmental_telemetry_alert_test"}, k
    assert _one(d, "MISSING")["environmental_telemetry_alert_test_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["environmental_telemetry_alert_test_age_days"] == 31
    assert _one(d, "D31")["control_results"]["DCP-C05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_visitor_badge_revocation_audit_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_visitor_badge_revocation_audit_date": _ago(90)}),
        ("E91", {"last_visitor_badge_revocation_audit_date": _ago(91)}),
        ("MISSING", {"last_visitor_badge_revocation_audit_date": None}),
        ("BAD", {"last_visitor_badge_revocation_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_visitor_badge_revocation_audit"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_visitor_badge_revocation_audit"}, k
    assert _one(d, "E91")["visitor_badge_revocation_audit_age_days"] == 91
    assert _one(d, "E91")["control_results"]["DCP-C06"] == "at_risk"


def test_invalid_facility_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"facility_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"facility_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_facility_tier"}
    assert x["control_results"]["DCP-C06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_facility_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"facility_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"facility_tier": "TIA942-Rated-3-Facility"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["facility_tier"] == "tia942_rated_3_facility"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"facility_tier": "Uptime Tier IV Fault Tolerant"})]))
    assert _one(d2, "TIER-ALT2")["facility_tier"] == "uptime_tier_iv_fault_tolerant"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"ups_backup_power_load_test_ready": 0, "last_visitor_badge_revocation_audit_date": None,
                   "last_environmental_telemetry_alert_test_date": None, "facility_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"ups_backup_power_load_test_not_ready", "stale_visitor_badge_revocation_audit",
                         "stale_environmental_telemetry_alert_test", "invalid_facility_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_facility_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, facility_tier="uptime_tier_iii_concurrently_maintainable")) == ["DCP-06", "DCP-01"]
    d = _get(client, facility_tier="federal_civilian_datacenter_facility")
    assert _keys(d) == ["DCP-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["facility_tier"] == "federal_civilian_datacenter_facility"
    assert _keys(_get(client, facility_tier="Uptime-Tier-III-Concurrently-Maintainable")) == ["DCP-06", "DCP-01"]
    assert _get(client, facility_tier="uptime_tier_iv_fault_tolerant")["summary"]["total_records"] == 1
    assert _get(client, facility_tier="tia942_rated_3_facility")["summary"]["total_records"] == 1
    assert _get(client, facility_tier="dod_mission_datacenter_facility")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["DCP-05", "DCP-06"]
    assert _keys(_get(client, status="at_risk")) == ["DCP-03", "DCP-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["DCP-01", "DCP-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", facility_tier="dod_mission_datacenter_facility")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", facility_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"facility_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_environmental_telemetry_alert_test_date": _ago(5),
                                            "last_visitor_badge_revocation_audit_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_environmental_telemetry_alert_test"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80053_tia942_datacenter_physical_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    assert _codes(_one(d, "ASOF")) == {"stale_visitor_badge_revocation_audit", "stale_environmental_telemetry_alert_test"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80053_tia942_datacenter_physical_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-53 Rev 5 (PE) & TIA-942 / Uptime Tier III Physical Data-Center & Environmental Security Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "DCP-01" in r2.text and "DCP-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, fire_suppression_vesda_inspection_current=0)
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
    d = kcontracts.build_govcon_nist80053_tia942_datacenter_physical_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "facility_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"DCP-03", "DCP-04", "DCP-05", "DCP-06"}
    assert d["findings"][0]["record_code"] == "DCP-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-53 Rev 5 PE-3",
                       "NIST SP 800-53 Rev 5 PE-6",
                       "NIST SP 800-53 Rev 5 PE-11 & TIA-942",
                       "NIST SP 800-53 Rev 5 PE-13 & TIA-942",
                       "NIST SP 800-53 Rev 5 PE-14 & PE-15",
                       "NIST SP 800-53 Rev 5 PE-3 & PE-8"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3650_govcon_nist80053_tia942_datacenter_physical_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80053_tia942_datacenter_physical_audit)
    src += inspect.getsource(kcontracts._dcp3650_rows)
    assert "FROM k_govcon_nist80053_tia942_datacenter_physical_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80053_tia942_datacenter_physical_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80053_tia942_datacenter_physical_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80053_tia942_datacenter_physical_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80053_tia942_datacenter_physical_audit).lower()
    block += kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80053_TIA942_DATACENTER_PHYSICAL_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
