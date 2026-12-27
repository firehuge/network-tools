"""Tests for v31.00 GovCon DoD IL4/IL5/IL6 (Cloud Computing SRG) & CNSSI 1253 National-Security Cloud Impact-Level Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3100_srg_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3100_govcon_dod_srg_il4_il6_cnssi1253_audits"

URL = "/api/v1/contracts/govcon-dod-srg-il4-il6-cnssi1253-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_dod_srg_il4_il6_cnssi1253_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "impact_level",
    "enclave_lead", "contract_value_usd", "disa_pa_active", "mission_owner_auth_current",
    "cap_boundary_protection_enforced", "enclave_separation_enforced", "cnssi_1253_overlay_applied",
    "fips_140_3_csfc_crypto_validated", "us_person_cleared_ops_enforced", "us_sovereign_region_enforced",
    "foreign_remote_maintenance_blocked", "cssp_dco_telemetry_active", "dod_incident_reporting_ready",
    "stig_baseline_compliant", "rmf_poam_tracking_active",
    "open_cat1_stig_findings", "overdue_rmf_poam_items",
    "last_stig_scan_date", "last_cssp_exercise_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_dod_srg_il4_il6_cnssi1253_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "disa_pa_active", "mission_owner_auth_current", "cap_boundary_protection_enforced",
    "enclave_separation_enforced", "cnssi_1253_overlay_applied", "fips_140_3_csfc_crypto_validated",
    "us_person_cleared_ops_enforced", "us_sovereign_region_enforced", "foreign_remote_maintenance_blocked",
    "cssp_dco_telemetry_active", "dod_incident_reporting_ready", "stig_baseline_compliant",
    "rmf_poam_tracking_active",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_DOD_SRG_IL4_IL6_CNSSI1253_CLAUSE_REFS)
CONTROLS = ["SRG-01", "SRG-02", "SRG-03", "SRG-04", "SRG-05", "SRG-06"]
LEVELS = ["dod_il4", "dod_il5", "dod_il6", "cnssi_1253_moderate", "cnssi_1253_high"]
SEED_KEYS = ["SRG-A01", "SRG-A02", "SRG-A03", "SRG-A04", "SRG-A05", "SRG-A06"]
SEVERITY_SORTED = ["SRG-A05", "SRG-A06", "SRG-A03", "SRG-A04", "SRG-A01", "SRG-A02"]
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
    kcontracts.ensure_govcon_dod_srg_il4_il6_cnssi1253_audits_table()
    c.execute("DELETE FROM k_govcon_dod_srg_il4_il6_cnssi1253_audits")


def _row(c, key, **kw):
    # Default: healthy DoD IL5 enclave, every SRG-01..SRG-06 control in place, no open CAT I STIG
    # findings, no overdue RMF POA&M items, STIG scan 10 days ago, CSSP exercise 90 days ago,
    # 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Enclave Program",
        business_unit="Test Business Unit", impact_level="dod_il5", enclave_lead="Test Enclave Lead",
        contract_value_usd=1000000.0, disa_pa_active=1, mission_owner_auth_current=1,
        cap_boundary_protection_enforced=1, enclave_separation_enforced=1, cnssi_1253_overlay_applied=1,
        fips_140_3_csfc_crypto_validated=1, us_person_cleared_ops_enforced=1, us_sovereign_region_enforced=1,
        foreign_remote_maintenance_blocked=1, cssp_dco_telemetry_active=1, dod_incident_reporting_ready=1,
        stig_baseline_compliant=1, rmf_poam_tracking_active=1, open_cat1_stig_findings=0,
        overdue_rmf_poam_items=0, last_stig_scan_date=_ago(10), last_cssp_exercise_date=_ago(90),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3100_srg", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_dod_srg_il4_il6_cnssi1253_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_dod_srg_il4_il6_cnssi1253_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_dod_srg_il4_il6_cnssi1253_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_cat1_stig_findings", "overdue_rmf_poam_items", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "impact_level",
                    "enclave_lead", "contract_value_usd", "open_cat1_stig_findings", "overdue_rmf_poam_items"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_stig_scan_date", "last_cssp_exercise_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_dod_srg_il4_il6_cnssi1253_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_dod_srg_il4_il6_cnssi1253_audits")
    kcontracts.ensure_govcon_dod_srg_il4_il6_cnssi1253_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_dod_srg_il4_il6_cnssi1253_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_dod_srg_il4_il6_cnssi1253_audits_table()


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
    assert d["filters"] == {"impact_level": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_DOD_SRG_IL4_IL6_CNSSI1253_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "DISA Provisional Authorization (PA)" in controls[0][1]
    assert "Mission-Owner RMF Authorization Currency" in controls[0][1]
    assert controls[0][2] == "DoDI 8510.01 RMF"
    assert "Cloud Access Point (CAP / BCAP)" in controls[1][1]
    assert "Enclave Separation" in controls[1][1]
    assert "CNSSI 1253" in controls[2][1] and "NSA CSfC" in controls[2][1]
    assert "US-Person Cleared Operations Personnel" in controls[3][1]
    assert controls[3][2] == "DFARS 252.239-7010"
    assert "CSSP" in controls[4][1] and "DCO" in controls[4][1]
    assert "DISA STIG Baseline" in controls[5][1] and "POA&M" in controls[5][1]
    assert tuple(kcontracts.GOVCON_DOD_SRG_IL4_IL6_CNSSI1253_LEVELS) == tuple(LEVELS)
    assert kcontracts.GOVCON_DOD_SRG_IL4_IL6_CNSSI1253_STIG_SCAN_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_DOD_SRG_IL4_IL6_CNSSI1253_CSSP_EXERCISE_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, impact_level, contract_value_usd "
                         "FROM k_govcon_dod_srg_il4_il6_cnssi1253_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["dod_il5", "dod_il6", "dod_il4",
                                    "cnssi_1253_high", "dod_il5", "cnssi_1253_moderate"]
    assert sum(r[2] for r in rows) == 960000000.0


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
    assert sm["portfolio_value_usd"] == 960000000.0
    assert sm["at_risk_value_usd"] == 540000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 155000000.0]
    assert sorted(by["non_compliant"]) == [120000000.0, 140000000.0]
    assert sum(by["compliant"]) == 420000000.0
    assert sum(by["at_risk"]) == 280000000.0
    assert sum(by["non_compliant"]) == 260000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["SRG-01"]["failing_count"] == 1 and roll["SRG-01"]["at_risk_count"] == 0
    assert roll["SRG-02"]["failing_count"] == 1
    assert roll["SRG-03"]["failing_count"] == 1
    assert roll["SRG-04"]["failing_count"] == 1
    assert roll["SRG-05"]["failing_count"] == 1 and roll["SRG-05"]["at_risk_count"] == 1
    assert roll["SRG-06"]["failing_count"] == 1 and roll["SRG-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SRG-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["impact_level"] == "dod_il5"
    assert a["stig_scan_age_days"] == 12 and a["cssp_exercise_age_days"] == 120
    assert a["open_cat1_stig_findings"] == 0 and a["overdue_rmf_poam_items"] == 0
    assert a["contract_value_usd"] == 230000000.0
    assert "Defense Mission Command IL5 Cloud Enclave" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SRG-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["impact_level"] == "dod_il6"
    assert b["stig_scan_age_days"] == 20 and b["cssp_exercise_age_days"] == 200
    assert b["contract_value_usd"] == 190000000.0
    assert "Intelligence IL6 Secret Cloud Enclave" in b["program_name"]


def test_seeded_at_risk_stale_stig_scan(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRG-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_stig_scan"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev. 5 CM-6"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SRG-06"
    assert "45 days ago" in x["findings"][0]["message"]
    assert x["impact_level"] == "dod_il4"
    assert x["stig_scan_age_days"] == 45 and x["stale_stig_scan"] is True
    assert x["stale_cssp_exercise"] is False
    assert x["control_results"]["SRG-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 155000000.0


def test_seeded_at_risk_stale_cssp_exercise(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRG-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cssp_exercise"}
    assert x["findings"][0]["clause_ref"] == "DoD Cloud Computing SRG v1r4"
    assert x["findings"][0]["control"] == "SRG-05"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["impact_level"] == "cnssi_1253_high"
    assert x["cssp_exercise_age_days"] == 400 and x["stale_cssp_exercise"] is True
    assert x["stale_stig_scan"] is False
    assert x["control_results"]["SRG-05"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_pa_and_stig_poam(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRG-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"disa_pa_inactive", "mission_owner_auth_not_current",
                         "stig_baseline_not_compliant", "open_cat1_stig_findings_present",
                         "rmf_poam_tracking_inactive", "overdue_rmf_poam_items_present"}
    assert x["open_cat1_stig_findings"] == 3 and x["overdue_rmf_poam_items"] == 5
    assert x["impact_level"] == "dod_il5"
    assert x["control_results"]["SRG-01"] == "fail" and x["control_results"]["SRG-06"] == "fail"
    assert x["control_results"]["SRG-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 6
    assert x["contract_value_usd"] == 140000000.0
    assert "Legacy IL5 Mission Support Cloud Enclave" in x["program_name"]


def test_seeded_non_compliant_boundary_overlay_sovereignty(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SRG-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cap_boundary_protection_missing", "enclave_separation_missing",
                         "cnssi_1253_overlay_missing", "fips_140_3_csfc_crypto_not_validated",
                         "us_person_cleared_ops_missing", "us_sovereign_region_missing",
                         "foreign_remote_maintenance_not_blocked", "cssp_dco_telemetry_inactive",
                         "dod_incident_reporting_not_ready"}
    assert {f["control"] for f in x["findings"]} == {"SRG-02", "SRG-03", "SRG-04", "SRG-05"}
    assert x["impact_level"] == "cnssi_1253_moderate"
    assert x["contract_value_usd"] == 120000000.0
    assert "Cross-Domain Transfer Enclave" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("disa_pa_active", "disa_pa_inactive", "SRG-01"),
    ("mission_owner_auth_current", "mission_owner_auth_not_current", "SRG-01"),
    ("cap_boundary_protection_enforced", "cap_boundary_protection_missing", "SRG-02"),
    ("enclave_separation_enforced", "enclave_separation_missing", "SRG-02"),
    ("cnssi_1253_overlay_applied", "cnssi_1253_overlay_missing", "SRG-03"),
    ("fips_140_3_csfc_crypto_validated", "fips_140_3_csfc_crypto_not_validated", "SRG-03"),
    ("us_person_cleared_ops_enforced", "us_person_cleared_ops_missing", "SRG-04"),
    ("us_sovereign_region_enforced", "us_sovereign_region_missing", "SRG-04"),
    ("foreign_remote_maintenance_blocked", "foreign_remote_maintenance_not_blocked", "SRG-04"),
    ("cssp_dco_telemetry_active", "cssp_dco_telemetry_inactive", "SRG-05"),
    ("dod_incident_reporting_ready", "dod_incident_reporting_not_ready", "SRG-05"),
    ("stig_baseline_compliant", "stig_baseline_not_compliant", "SRG-06"),
    ("rmf_poam_tracking_active", "rmf_poam_tracking_inactive", "SRG-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_open_cat1_stig_findings_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CAT1-2", {"open_cat1_stig_findings": 2}), ("CAT1-0", {})]))
    x = _one(d, "CAT1-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_cat1_stig_findings_present"}
    assert "2 open CAT I STIG finding" in x["findings"][0]["message"]
    assert x["control_results"]["SRG-06"] == "fail"
    assert _one(d, "CAT1-0")["status"] == "compliant"


def test_overdue_rmf_poam_items_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("POAM-3", {"overdue_rmf_poam_items": 3}), ("POAM-0", {})]))
    x = _one(d, "POAM-3")
    assert x["status"] == "non_compliant" and _codes(x) == {"overdue_rmf_poam_items_present"}
    assert "3 overdue RMF POA&M item" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev. 5 CA-5"
    assert x["control_results"]["SRG-06"] == "fail"
    assert _one(d, "POAM-0")["status"] == "compliant"


def test_stig_scan_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S30", {"last_stig_scan_date": _ago(30)}),
        ("S31", {"last_stig_scan_date": _ago(31)}),
        ("MISSING", {"last_stig_scan_date": None}),
        ("BAD", {"last_stig_scan_date": "not-a-date"}),
    ]))
    assert _one(d, "S30")["status"] == "compliant" and _one(d, "S30")["stale_stig_scan"] is False
    for k in ("S31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_stig_scan"}, k
    assert _one(d, "MISSING")["stig_scan_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S31")["stig_scan_age_days"] == 31
    assert d["summary"]["overall_status"] == "amber"


def test_cssp_exercise_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_cssp_exercise_date": _ago(365)}),
        ("C366", {"last_cssp_exercise_date": _ago(366)}),
        ("MISSING", {"last_cssp_exercise_date": None}),
        ("BAD", {"last_cssp_exercise_date": "2026-13-01"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_cssp_exercise"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cssp_exercise"}, k
    assert _one(d, "C366")["cssp_exercise_age_days"] == 366


def test_invalid_impact_level_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("LVL-BAD", {"impact_level": "shadow_unknown"}), ("LVL-OK", {})]))
    x = _one(d, "LVL-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_impact_level"}
    assert x["control_results"]["SRG-01"] == "at_risk"
    assert _one(d, "LVL-OK")["status"] == "compliant"


def test_all_recognized_impact_levels_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"LVL-{i}", {"impact_level": m}) for i, m in enumerate(LEVELS)]
                     + [("LVL-ALT", {"impact_level": "DoD IL6"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "LVL-ALT")["impact_level"] == "dod_il6"
    d2 = _get(_custom(monkeypatch, [("LVL-ALT2", {"impact_level": "CNSSI 1253-High"})]))
    assert _one(d2, "LVL-ALT2")["impact_level"] == "cnssi_1253_high"
    assert _one(d2, "LVL-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"fips_140_3_csfc_crypto_validated": 0, "last_stig_scan_date": None,
                   "last_cssp_exercise_date": None, "impact_level": "level_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fips_140_3_csfc_crypto_not_validated", "stale_stig_scan", "stale_cssp_exercise",
                         "invalid_impact_level"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_impact_level_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, impact_level="dod_il5")) == ["SRG-A05", "SRG-A01"]
    d = _get(client, impact_level="cnssi_1253_moderate")
    assert _keys(d) == ["SRG-A06"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["impact_level"] == "cnssi_1253_moderate"
    assert _keys(_get(client, impact_level="DoD IL5")) == ["SRG-A05", "SRG-A01"]
    assert _get(client, impact_level="dod_il4")["summary"]["total_records"] == 1
    assert _get(client, impact_level="dod_il6")["summary"]["total_records"] == 1
    assert _get(client, impact_level="cnssi_1253_high")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SRG-A05", "SRG-A06"]
    assert _keys(_get(client, status="at_risk")) == ["SRG-A03", "SRG-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SRG-A01", "SRG-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", impact_level="dod_il5")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", impact_level="level_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"impact_level": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, cap_boundary_protection_enforced=0)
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
    d = kcontracts.build_govcon_dod_srg_il4_il6_cnssi1253_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"SRG-A03", "SRG-A04", "SRG-A05", "SRG-A06"}
    assert d["findings"][0]["program_code"] == "SRG-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("DoD Cloud Computing SRG v1r4", "CNSSI 1253", "NIST SP 800-53 Rev. 5",
                               "DoDI 8510.01 RMF", "DFARS 252.239-7010")), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3100_govcon_dod_srg_il4_il6_cnssi1253_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_dod_srg_il4_il6_cnssi1253_audit)
    assert "FROM k_govcon_dod_srg_il4_il6_cnssi1253_audits WHERE org_id = ?" in src
    assert "ensure_govcon_dod_srg_il4_il6_cnssi1253_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_dod_srg_il4_il6_cnssi1253_audit).lower()
    block += kcontracts.GOVCON_DOD_SRG_IL4_IL6_CNSSI1253_SCHEMA.lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
