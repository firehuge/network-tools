"""Tests for v31.30 NIST SP 800-172 Enhanced CUI Protection (CMMC Level 3 / DIBCAC) APT-Defense Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3130_cl3_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3130_govcon_nist_800_172_cmmc_l3_audits"

URL = "/api/v1/contracts/govcon-nist-800-172-cmmc-l3-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist_800_172_cmmc_l3_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "cmmc_scope",
    "dibcac_lead", "contract_value_usd", "cmmc_l2_c3pao_final_cert_current", "dibcac_l3_assessment_current",
    "dual_authorization_critical_ops_enforced", "hardware_root_of_trust_auth_enforced",
    "penetration_resistant_enclave_architecture", "non_persistent_isolated_browsing_enforced",
    "soc_24x7_threat_hunting_active", "cti_integration_active", "component_provenance_verified",
    "firmware_integrity_verified", "anti_tamper_supply_chain_enforced", "insider_threat_screening_active",
    "apt_tabletop_readiness_current", "open_l3_poam_items", "conditional_poam_days_remaining",
    "last_threat_hunt_date", "last_apt_tabletop_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist_800_172_cmmc_l3_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "cmmc_l2_c3pao_final_cert_current", "dibcac_l3_assessment_current",
    "dual_authorization_critical_ops_enforced", "hardware_root_of_trust_auth_enforced",
    "penetration_resistant_enclave_architecture", "non_persistent_isolated_browsing_enforced",
    "soc_24x7_threat_hunting_active", "cti_integration_active", "component_provenance_verified",
    "firmware_integrity_verified", "anti_tamper_supply_chain_enforced", "insider_threat_screening_active",
    "apt_tabletop_readiness_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST_800_172_CMMC_L3_CLAUSE_REFS)
CONTROLS = ["CL3-01", "CL3-02", "CL3-03", "CL3-04", "CL3-05", "CL3-06"]
SCOPES = ["cmmc_l3_dibcac", "cmmc_l3_conditional", "sp800_172_critical_program", "sp800_172_weapons_enclave",
          "sp800_172_rdte_enclave"]
SEED_KEYS = ["CL3-A01", "CL3-A02", "CL3-A03", "CL3-A04", "CL3-A05", "CL3-A06"]
SEVERITY_SORTED = ["CL3-A05", "CL3-A06", "CL3-A03", "CL3-A04", "CL3-A01", "CL3-A02"]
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
    kcontracts.ensure_govcon_nist_800_172_cmmc_l3_audits_table()
    c.execute("DELETE FROM k_govcon_nist_800_172_cmmc_l3_audits")


def _row(c, key, **kw):
    # Default: healthy DIBCAC CMMC Level 3 CUI enclave, every CL3-01..CL3-06 control in place, no open
    # Level 3 POA&M items, 180 conditional POA&M days remaining, threat hunt 7 days ago, APT tabletop
    # 120 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test CUI Program",
        business_unit="Test Business Unit", cmmc_scope="cmmc_l3_dibcac", dibcac_lead="Test DIBCAC Lead",
        contract_value_usd=1000000.0, cmmc_l2_c3pao_final_cert_current=1, dibcac_l3_assessment_current=1,
        dual_authorization_critical_ops_enforced=1, hardware_root_of_trust_auth_enforced=1,
        penetration_resistant_enclave_architecture=1, non_persistent_isolated_browsing_enforced=1,
        soc_24x7_threat_hunting_active=1, cti_integration_active=1, component_provenance_verified=1,
        firmware_integrity_verified=1, anti_tamper_supply_chain_enforced=1, insider_threat_screening_active=1,
        apt_tabletop_readiness_current=1, open_l3_poam_items=0, conditional_poam_days_remaining=180,
        last_threat_hunt_date=_ago(7), last_apt_tabletop_date=_ago(120),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3130_cl3", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist_800_172_cmmc_l3_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist_800_172_cmmc_l3_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist_800_172_cmmc_l3_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_l3_poam_items", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        assert float(defaults["conditional_poam_days_remaining"]) == 180.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "cmmc_scope",
                    "dibcac_lead", "contract_value_usd", "open_l3_poam_items", "conditional_poam_days_remaining"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_threat_hunt_date", "last_apt_tabletop_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist_800_172_cmmc_l3_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist_800_172_cmmc_l3_audits")
    kcontracts.ensure_govcon_nist_800_172_cmmc_l3_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist_800_172_cmmc_l3_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist_800_172_cmmc_l3_audits_table()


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
    assert d["filters"] == {"cmmc_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST_800_172_CMMC_L3_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "CMMC Level 2 C3PAO Final Certification Prerequisite" in controls[0][1]
    assert "DIBCAC Level 3 Assessment Status" in controls[0][1]
    assert controls[0][2] == "32 CFR Part 170 CMMC Level 3"
    assert "Dual-Authorization for Critical Operations" in controls[1][1]
    assert "Hardware Root-of-Trust Authentication" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-172 3.1.1e / 3.5.1e"
    assert "Penetration-Resistant CUI Enclave Architecture" in controls[2][1]
    assert "Isolated Browsing" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-172 3.13.1e / 3.13.3e"
    assert "24x7 SOC Automated Threat Hunting" in controls[3][1] and "CTI" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-172 3.11.1e / 3.14.6e"
    assert "Component Provenance" in controls[4][1] and "Anti-Tamper" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-172 3.14.1e"
    assert "Insider-Threat Screening" in controls[5][1]
    assert "APT Cyber-Incident Tabletop Readiness" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-172 3.9.2e / 3.6.2e"
    assert tuple(kcontracts.GOVCON_NIST_800_172_CMMC_L3_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_NIST_800_172_CMMC_L3_THREAT_HUNT_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_NIST_800_172_CMMC_L3_TABLETOP_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, cmmc_scope, contract_value_usd "
                         "FROM k_govcon_nist_800_172_cmmc_l3_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["cmmc_l3_dibcac", "sp800_172_critical_program", "cmmc_l3_conditional",
                                    "sp800_172_weapons_enclave", "cmmc_l3_dibcac", "sp800_172_rdte_enclave"]
    assert sum(r[2] for r in rows) == 980000000.0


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
    assert sm["portfolio_value_usd"] == 980000000.0
    assert sm["at_risk_value_usd"] == 550000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [195000000.0, 235000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 155000000.0]
    assert sorted(by["non_compliant"]) == [125000000.0, 145000000.0]
    assert sum(by["compliant"]) == 430000000.0
    assert sum(by["at_risk"]) == 280000000.0
    assert sum(by["non_compliant"]) == 270000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 550000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["CL3-01"]["failing_count"] == 2 and roll["CL3-01"]["at_risk_count"] == 0
    assert roll["CL3-02"]["failing_count"] == 1 and roll["CL3-02"]["at_risk_count"] == 0
    assert roll["CL3-03"]["failing_count"] == 1 and roll["CL3-03"]["at_risk_count"] == 0
    assert roll["CL3-04"]["failing_count"] == 1 and roll["CL3-04"]["at_risk_count"] == 1
    assert roll["CL3-05"]["failing_count"] == 1 and roll["CL3-05"]["at_risk_count"] == 0
    assert roll["CL3-06"]["failing_count"] == 1 and roll["CL3-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CL3-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["cmmc_scope"] == "cmmc_l3_dibcac"
    assert a["threat_hunt_age_days"] == 7 and a["apt_tabletop_age_days"] == 120
    assert a["open_l3_poam_items"] == 0 and a["conditional_poam_days_remaining"] == 180
    assert a["contract_value_usd"] == 235000000.0
    assert "Strategic Missile Defense CUI Enclave" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CL3-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["cmmc_scope"] == "sp800_172_critical_program"
    assert b["threat_hunt_age_days"] == 14 and b["apt_tabletop_age_days"] == 200
    assert b["contract_value_usd"] == 195000000.0
    assert "Satellite Communications CUI Platform" in b["program_name"]


def test_seeded_at_risk_stale_threat_hunt(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CL3-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_threat_hunt"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-172 3.14.6e"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "CL3-04"
    assert "45 days ago" in x["findings"][0]["message"]
    assert x["cmmc_scope"] == "cmmc_l3_conditional"
    assert x["conditional_poam_days_remaining"] == 90
    assert x["threat_hunt_age_days"] == 45 and x["stale_threat_hunt"] is True
    assert x["stale_apt_tabletop"] is False
    assert x["control_results"]["CL3-04"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 155000000.0


def test_seeded_at_risk_stale_apt_tabletop(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CL3-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_apt_tabletop"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-172 3.6.2e"
    assert x["findings"][0]["control"] == "CL3-06"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["cmmc_scope"] == "sp800_172_weapons_enclave"
    assert x["apt_tabletop_age_days"] == 400 and x["stale_apt_tabletop"] is True
    assert x["stale_threat_hunt"] is False
    assert x["control_results"]["CL3-06"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_l2_prerequisite_and_poam(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CL3-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cmmc_l2_c3pao_final_cert_not_current", "dibcac_l3_assessment_not_current",
                         "open_l3_poam_items_present"}
    assert x["open_l3_poam_items"] == 3
    assert x["cmmc_scope"] == "cmmc_l3_dibcac"
    assert x["control_results"]["CL3-01"] == "fail"
    assert x["control_results"]["CL3-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 145000000.0
    assert "Radar and Sensors CUI Enclave" in x["program_name"]


def test_seeded_non_compliant_apt_defense_controls(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CL3-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dual_authorization_critical_ops_missing", "hardware_root_of_trust_auth_missing",
                         "penetration_resistant_enclave_missing", "non_persistent_isolated_browsing_missing",
                         "soc_24x7_threat_hunting_inactive", "cti_integration_inactive",
                         "component_provenance_not_verified", "firmware_integrity_not_verified",
                         "anti_tamper_supply_chain_missing", "insider_threat_screening_inactive",
                         "apt_tabletop_readiness_not_current", "conditional_poam_overdue"}
    assert {f["control"] for f in x["findings"]} == {"CL3-01", "CL3-02", "CL3-03", "CL3-04", "CL3-05", "CL3-06"}
    assert x["conditional_poam_days_remaining"] == -15
    assert "overdue by 15 day" in next(f["message"] for f in x["findings"] if f["code"] == "conditional_poam_overdue")
    assert x["cmmc_scope"] == "sp800_172_rdte_enclave"
    assert x["contract_value_usd"] == 125000000.0
    assert "Advanced Research CUI Platform" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("cmmc_l2_c3pao_final_cert_current", "cmmc_l2_c3pao_final_cert_not_current", "CL3-01"),
    ("dibcac_l3_assessment_current", "dibcac_l3_assessment_not_current", "CL3-01"),
    ("dual_authorization_critical_ops_enforced", "dual_authorization_critical_ops_missing", "CL3-02"),
    ("hardware_root_of_trust_auth_enforced", "hardware_root_of_trust_auth_missing", "CL3-02"),
    ("penetration_resistant_enclave_architecture", "penetration_resistant_enclave_missing", "CL3-03"),
    ("non_persistent_isolated_browsing_enforced", "non_persistent_isolated_browsing_missing", "CL3-03"),
    ("soc_24x7_threat_hunting_active", "soc_24x7_threat_hunting_inactive", "CL3-04"),
    ("cti_integration_active", "cti_integration_inactive", "CL3-04"),
    ("component_provenance_verified", "component_provenance_not_verified", "CL3-05"),
    ("firmware_integrity_verified", "firmware_integrity_not_verified", "CL3-05"),
    ("anti_tamper_supply_chain_enforced", "anti_tamper_supply_chain_missing", "CL3-05"),
    ("insider_threat_screening_active", "insider_threat_screening_inactive", "CL3-06"),
    ("apt_tabletop_readiness_current", "apt_tabletop_readiness_not_current", "CL3-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_open_l3_poam_items_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("POAM-2", {"open_l3_poam_items": 2}), ("POAM-0", {})]))
    x = _one(d, "POAM-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_l3_poam_items_present"}
    assert "2 open CMMC Level 3 POA&M item" in x["findings"][0]["message"]
    assert x["findings"][0]["control"] == "CL3-01"
    assert x["control_results"]["CL3-01"] == "fail"
    assert _one(d, "POAM-0")["status"] == "compliant"


@pytest.mark.parametrize("days,expected", [(180, "compliant"), (1, "compliant"), (0, "compliant"),
                                           (-1, "non_compliant"), (-30, "non_compliant")])
def test_conditional_poam_days_remaining_boundary(monkeypatch, days, expected):
    d = _get(_custom(monkeypatch, [("DAYS", {"conditional_poam_days_remaining": days})]))
    x = _one(d, "DAYS")
    assert x["status"] == expected
    assert x["conditional_poam_days_remaining"] == days
    if expected == "non_compliant":
        assert _codes(x) == {"conditional_poam_overdue"}
        assert x["findings"][0]["clause_ref"] == "DFARS 252.204-7021"
        assert x["control_results"]["CL3-01"] == "fail"
    else:
        assert x["findings"] == []


def test_threat_hunt_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("H30", {"last_threat_hunt_date": _ago(30)}),
        ("H31", {"last_threat_hunt_date": _ago(31)}),
        ("MISSING", {"last_threat_hunt_date": None}),
        ("BAD", {"last_threat_hunt_date": "not-a-date"}),
    ]))
    assert _one(d, "H30")["status"] == "compliant" and _one(d, "H30")["stale_threat_hunt"] is False
    for k in ("H31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_threat_hunt"}, k
    assert _one(d, "MISSING")["threat_hunt_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "H31")["threat_hunt_age_days"] == 31
    assert _one(d, "H31")["control_results"]["CL3-04"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_apt_tabletop_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("T365", {"last_apt_tabletop_date": _ago(365)}),
        ("T366", {"last_apt_tabletop_date": _ago(366)}),
        ("MISSING", {"last_apt_tabletop_date": None}),
        ("BAD", {"last_apt_tabletop_date": "2026-13-01"}),
    ]))
    assert _one(d, "T365")["status"] == "compliant" and _one(d, "T365")["stale_apt_tabletop"] is False
    for k in ("T366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_apt_tabletop"}, k
    assert _one(d, "T366")["apt_tabletop_age_days"] == 366
    assert _one(d, "T366")["control_results"]["CL3-06"] == "at_risk"


def test_invalid_cmmc_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"cmmc_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_cmmc_scope"}
    assert x["control_results"]["CL3-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_cmmc_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"cmmc_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"cmmc_scope": "CMMC L3 DIBCAC"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["cmmc_scope"] == "cmmc_l3_dibcac"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"cmmc_scope": "SP800-172-RDTE-Enclave"})]))
    assert _one(d2, "SCOPE-ALT2")["cmmc_scope"] == "sp800_172_rdte_enclave"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"dual_authorization_critical_ops_enforced": 0, "last_threat_hunt_date": None,
                   "last_apt_tabletop_date": None, "cmmc_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dual_authorization_critical_ops_missing", "stale_threat_hunt", "stale_apt_tabletop",
                         "invalid_cmmc_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_l3_poam_items"] == 0 and x["conditional_poam_days_remaining"] == 180


def test_cmmc_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, cmmc_scope="cmmc_l3_dibcac")) == ["CL3-A05", "CL3-A01"]
    d = _get(client, cmmc_scope="cmmc_l3_conditional")
    assert _keys(d) == ["CL3-A03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["cmmc_scope"] == "cmmc_l3_conditional"
    assert _keys(_get(client, cmmc_scope="CMMC L3 DIBCAC")) == ["CL3-A05", "CL3-A01"]
    assert _get(client, cmmc_scope="sp800_172_critical_program")["summary"]["total_records"] == 1
    assert _get(client, cmmc_scope="sp800_172_weapons_enclave")["summary"]["total_records"] == 1
    assert _get(client, cmmc_scope="sp800_172_rdte_enclave")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CL3-A05", "CL3-A06"]
    assert _keys(_get(client, status="at_risk")) == ["CL3-A03", "CL3-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CL3-A01", "CL3-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", cmmc_scope="cmmc_l3_dibcac")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", cmmc_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"cmmc_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, penetration_resistant_enclave_architecture=0)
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
    d = kcontracts.build_govcon_nist_800_172_cmmc_l3_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"CL3-A03", "CL3-A04", "CL3-A05", "CL3-A06"}
    assert d["findings"][0]["program_code"] == "CL3-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("NIST SP 800-172", "32 CFR Part 170", "DFARS 252.204-7021", "DIBCAC")), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3130_govcon_nist_800_172_cmmc_l3_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist_800_172_cmmc_l3_audit)
    assert "FROM k_govcon_nist_800_172_cmmc_l3_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist_800_172_cmmc_l3_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist_800_172_cmmc_l3_audit).lower()
    block += kcontracts.GOVCON_NIST_800_172_CMMC_L3_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST_800_172_CMMC_L3_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST_800_172_CMMC_L3_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
