"""Tests for v33.00 CIS Critical Security Controls v8.1 (IG1/IG2/IG3) & NIST CSF 2.0 Enterprise Implementation Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3300_cis81_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3300_govcon_cis_v81_nist_csf20_audits"

URL = "/api/v1/contracts/govcon-cis-v81-nist-csf20-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cis_v81_nist_csf20_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "implementation_group",
    "program_lead", "contract_value_usd", "csf20_gv_cyber_risk_strategy_current",
    "csf20_gv_supply_chain_policy_current", "cis_ig1_cyber_hygiene_safeguards_current",
    "cis_ig1_asset_data_account_baseline_current", "cis_ig2_vuln_mgmt_audit_log_current",
    "cis_ig2_network_defense_hardening_current", "cis_ig3_app_security_pentest_current",
    "cis_ig3_incident_response_automation_current", "csf20_profile_gap_remediation_current",
    "csf20_executive_board_scorecard_current", "cis_v81_semiannual_maturity_scoring_current",
    "csf20_annual_target_profile_revalidation_current",
    "open_ig1_safeguard_gaps", "unmapped_csf20_gv_outcomes",
    "last_cis_v81_scoring_date", "last_csf20_profile_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_cis_v81_nist_csf20_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "csf20_gv_cyber_risk_strategy_current", "csf20_gv_supply_chain_policy_current",
    "cis_ig1_cyber_hygiene_safeguards_current", "cis_ig1_asset_data_account_baseline_current",
    "cis_ig2_vuln_mgmt_audit_log_current", "cis_ig2_network_defense_hardening_current",
    "cis_ig3_app_security_pentest_current", "cis_ig3_incident_response_automation_current",
    "csf20_profile_gap_remediation_current", "csf20_executive_board_scorecard_current",
    "cis_v81_semiannual_maturity_scoring_current", "csf20_annual_target_profile_revalidation_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_CIS_V81_NIST_CSF20_CLAUSE_REFS)
CONTROLS = ["CIS-01", "CIS-02", "CIS-03", "CIS-04", "CIS-05", "CIS-06"]
GROUPS = ["cis_ig1_essential", "cis_ig2_enterprise", "cis_ig3_high_assurance",
          "csf20_tier3_repeatable", "csf20_tier4_adaptive"]
SEED_KEYS = ["CIS-S01", "CIS-S02", "CIS-S03", "CIS-S04", "CIS-S05", "CIS-S06"]
SEVERITY_SORTED = ["CIS-S05", "CIS-S06", "CIS-S03", "CIS-S04", "CIS-S01", "CIS-S02"]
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
    kcontracts.ensure_govcon_cis_v81_nist_csf20_audits_table()
    c.execute("DELETE FROM k_govcon_cis_v81_nist_csf20_audits")


def _row(c, key, **kw):
    # Default: healthy CIS IG1 essential program, every CIS-01..CIS-06
    # control in place, no open IG1 safeguard gaps, no unmapped CSF 2.0 GV outcomes,
    # CIS v8.1 scoring 45 days ago, CSF 2.0 profile review 30 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test CIS IG1 Essential Program",
        business_unit="Test Enterprise Security Unit", implementation_group="cis_ig1_essential",
        program_lead="Test CIS Program Lead", contract_value_usd=1000000.0,
        csf20_gv_cyber_risk_strategy_current=1, csf20_gv_supply_chain_policy_current=1,
        cis_ig1_cyber_hygiene_safeguards_current=1, cis_ig1_asset_data_account_baseline_current=1,
        cis_ig2_vuln_mgmt_audit_log_current=1, cis_ig2_network_defense_hardening_current=1,
        cis_ig3_app_security_pentest_current=1, cis_ig3_incident_response_automation_current=1,
        csf20_profile_gap_remediation_current=1, csf20_executive_board_scorecard_current=1,
        cis_v81_semiannual_maturity_scoring_current=1, csf20_annual_target_profile_revalidation_current=1,
        open_ig1_safeguard_gaps=0, unmapped_csf20_gv_outcomes=0,
        last_cis_v81_scoring_date=_ago(45), last_csf20_profile_review_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3300_cis81", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_cis_v81_nist_csf20_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cis_v81_nist_csf20_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_cis_v81_nist_csf20_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_cis_v81_nist_csf20_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_ig1_safeguard_gaps", "unmapped_csf20_gv_outcomes", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "implementation_group",
                    "program_lead", "contract_value_usd", "open_ig1_safeguard_gaps",
                    "unmapped_csf20_gv_outcomes"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_cis_v81_scoring_date", "last_csf20_profile_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_cis_v81_nist_csf20_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cis_v81_nist_csf20_audits")
    kcontracts.ensure_govcon_cis_v81_nist_csf20_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cis_v81_nist_csf20_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_cis_v81_nist_csf20_audits_table()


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
    assert d["filters"] == {"implementation_group": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_CIS_V81_NIST_CSF20_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "NIST CSF 2.0" in controls[0][1]
    assert "Govern (GV)" in controls[0][1]
    assert "Organizational Cyber-Risk Strategy & Supply-Chain Policy Alignment" in controls[0][1]
    assert controls[0][2] == "NIST CSF 2.0 GV"
    assert "CIS v8.1 IG1" in controls[1][1]
    assert "Foundational Cyber-Hygiene Safeguard Enforcement" in controls[1][1]
    assert "Controls 1-6 Asset/Data/Account Baseline" in controls[1][1]
    assert controls[1][2] == "CIS v8.1 IG1 Controls 1-6"
    assert "CIS v8.1 IG2" in controls[2][1]
    assert "Continuous Vulnerability Management, Audit-Log Collection" in controls[2][1]
    assert "Network Defense Hardening (Controls 7-13)" in controls[2][1]
    assert controls[2][2] == "CIS v8.1 IG2 Controls 7-13"
    assert "CIS v8.1 IG3 Application Security, Penetration Testing" in controls[3][1]
    assert "Incident-Response Automation (Controls 16-18)" in controls[3][1]
    assert controls[3][2] == "CIS v8.1 IG3 Controls 16-18"
    assert "NIST CSF 2.0 Current-vs-Target Organizational Profile Gap Remediation" in controls[4][1]
    assert "Executive Board Scorecard Reporting (GV.OC / GV.RM)" in controls[4][1]
    assert controls[4][2] == "NIST CSF 2.0 GV.OC / GV.RM"
    assert "Semi-Annual CIS v8.1 Control-Maturity Scoring" in controls[5][1]
    assert "Annual NIST CSF 2.0 Target-Profile Re-Validation Cadence" in controls[5][1]
    assert controls[5][2] == "CIS v8.1 / NIST CSF 2.0"
    assert tuple(kcontracts.GOVCON_CIS_V81_NIST_CSF20_GROUPS) == tuple(GROUPS)
    assert kcontracts.GOVCON_CIS_V81_NIST_CSF20_SCORING_MAX_AGE_DAYS == 180
    assert kcontracts.GOVCON_CIS_V81_NIST_CSF20_PROFILE_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, implementation_group, contract_value_usd "
                         "FROM k_govcon_cis_v81_nist_csf20_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["cis_ig1_essential", "cis_ig2_enterprise",
                                    "cis_ig3_high_assurance", "csf20_tier3_repeatable",
                                    "csf20_tier4_adaptive", "cis_ig1_essential"]
    assert sum(r[2] for r in rows) == 940000000.0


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
    assert sm["portfolio_value_usd"] == 940000000.0
    assert sm["at_risk_value_usd"] == 530000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [130000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 140000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 275000000.0
    assert sum(by["non_compliant"]) == 255000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 530000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["CIS-01"]["failing_count"] == 2 and roll["CIS-01"]["at_risk_count"] == 0
    assert roll["CIS-02"]["failing_count"] == 1 and roll["CIS-02"]["at_risk_count"] == 0
    assert roll["CIS-03"]["failing_count"] == 1 and roll["CIS-03"]["at_risk_count"] == 0
    assert roll["CIS-04"]["failing_count"] == 1 and roll["CIS-04"]["at_risk_count"] == 0
    assert roll["CIS-05"]["failing_count"] == 1 and roll["CIS-05"]["at_risk_count"] == 1
    assert roll["CIS-06"]["failing_count"] == 1 and roll["CIS-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CIS-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["implementation_group"] == "cis_ig1_essential"
    assert a["cis_v81_scoring_age_days"] == 45 and a["csf20_profile_review_age_days"] == 30
    assert a["open_ig1_safeguard_gaps"] == 0 and a["unmapped_csf20_gv_outcomes"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "CIS IG1 Essential" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CIS-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["implementation_group"] == "cis_ig2_enterprise"
    assert b["cis_v81_scoring_age_days"] == 80 and b["csf20_profile_review_age_days"] == 60
    assert b["contract_value_usd"] == 190000000.0
    assert "CIS IG2 Enterprise" in b["program_name"]


def test_seeded_at_risk_stale_cis_v81_scoring(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIS-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cis_v81_scoring"}
    assert x["findings"][0]["clause_ref"] == "CIS v8.1 / NIST CSF 2.0"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "CIS-06"
    assert "200 days ago" in x["findings"][0]["message"]
    assert x["implementation_group"] == "cis_ig3_high_assurance"
    assert x["cis_v81_scoring_age_days"] == 200 and x["stale_cis_v81_scoring"] is True
    assert x["stale_csf20_profile_review"] is False
    assert x["control_results"]["CIS-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_csf20_profile_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIS-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_csf20_profile_review"}
    assert x["findings"][0]["clause_ref"] == "NIST CSF 2.0 GV.OC / GV.RM"
    assert x["findings"][0]["control"] == "CIS-05"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["implementation_group"] == "csf20_tier3_repeatable"
    assert x["csf20_profile_review_age_days"] == 400 and x["stale_csf20_profile_review"] is True
    assert x["stale_cis_v81_scoring"] is False
    assert x["control_results"]["CIS-05"] == "at_risk"
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_open_ig1_safeguard_gaps(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIS-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"csf20_gv_cyber_risk_strategy_not_current", "csf20_gv_supply_chain_policy_not_current",
                         "cis_ig1_cyber_hygiene_safeguards_not_current",
                         "cis_ig1_asset_data_account_baseline_not_current",
                         "open_ig1_safeguard_gaps_present"}
    assert x["implementation_group"] == "csf20_tier4_adaptive"
    assert x["control_results"]["CIS-01"] == "fail"
    assert x["control_results"]["CIS-02"] == "fail"
    assert x["control_results"]["CIS-03"] == "pass"
    assert x["open_ig1_safeguard_gaps"] == 4
    assert "4 open" in next(
        f["message"] for f in x["findings"] if f["code"] == "open_ig1_safeguard_gaps_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 140000000.0
    assert "Tier 4" in x["program_name"]


def test_seeded_non_compliant_unmapped_gv_outcomes_and_ig2_hardening(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIS-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unmapped_csf20_gv_outcomes_present",
                         "cis_ig2_vuln_mgmt_audit_log_not_current",
                         "cis_ig2_network_defense_hardening_not_current",
                         "cis_ig3_app_security_pentest_not_current",
                         "cis_ig3_incident_response_automation_not_current",
                         "csf20_profile_gap_remediation_not_current",
                         "csf20_executive_board_scorecard_not_current",
                         "cis_v81_semiannual_maturity_scoring_not_current",
                         "csf20_annual_target_profile_revalidation_not_current"}
    assert {f["control"] for f in x["findings"]} == {"CIS-01", "CIS-03", "CIS-04", "CIS-05", "CIS-06"}
    assert x["unmapped_csf20_gv_outcomes"] == 6 and x["open_ig1_safeguard_gaps"] == 0
    assert "6 unmapped" in next(
        f["message"] for f in x["findings"] if f["code"] == "unmapped_csf20_gv_outcomes_present")
    assert x["implementation_group"] == "cis_ig1_essential"
    assert x["contract_value_usd"] == 115000000.0


@pytest.mark.parametrize("col,code,control", [
    ("csf20_gv_cyber_risk_strategy_current", "csf20_gv_cyber_risk_strategy_not_current", "CIS-01"),
    ("csf20_gv_supply_chain_policy_current", "csf20_gv_supply_chain_policy_not_current", "CIS-01"),
    ("cis_ig1_cyber_hygiene_safeguards_current", "cis_ig1_cyber_hygiene_safeguards_not_current", "CIS-02"),
    ("cis_ig1_asset_data_account_baseline_current", "cis_ig1_asset_data_account_baseline_not_current", "CIS-02"),
    ("cis_ig2_vuln_mgmt_audit_log_current", "cis_ig2_vuln_mgmt_audit_log_not_current", "CIS-03"),
    ("cis_ig2_network_defense_hardening_current", "cis_ig2_network_defense_hardening_not_current", "CIS-03"),
    ("cis_ig3_app_security_pentest_current", "cis_ig3_app_security_pentest_not_current", "CIS-04"),
    ("cis_ig3_incident_response_automation_current", "cis_ig3_incident_response_automation_not_current", "CIS-04"),
    ("csf20_profile_gap_remediation_current", "csf20_profile_gap_remediation_not_current", "CIS-05"),
    ("csf20_executive_board_scorecard_current", "csf20_executive_board_scorecard_not_current", "CIS-05"),
    ("cis_v81_semiannual_maturity_scoring_current", "cis_v81_semiannual_maturity_scoring_not_current", "CIS-06"),
    ("csf20_annual_target_profile_revalidation_current", "csf20_annual_target_profile_revalidation_not_current", "CIS-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("gaps,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_open_ig1_safeguard_gaps_threshold(monkeypatch, gaps, expected):
    d = _get(_custom(monkeypatch, [("GAP", {"open_ig1_safeguard_gaps": gaps})]))
    x = _one(d, "GAP")
    assert x["status"] == expected
    assert x["open_ig1_safeguard_gaps"] == gaps
    if expected == "non_compliant":
        assert _codes(x) == {"open_ig1_safeguard_gaps_present"}
        assert x["findings"][0]["control"] == "CIS-02"
        assert x["control_results"]["CIS-02"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("unmapped,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unmapped_csf20_gv_outcomes_threshold(monkeypatch, unmapped, expected):
    d = _get(_custom(monkeypatch, [("GV", {"unmapped_csf20_gv_outcomes": unmapped})]))
    x = _one(d, "GV")
    assert x["status"] == expected
    assert x["unmapped_csf20_gv_outcomes"] == unmapped
    if expected == "non_compliant":
        assert _codes(x) == {"unmapped_csf20_gv_outcomes_present"}
        assert x["findings"][0]["control"] == "CIS-01"
        assert x["control_results"]["CIS-01"] == "fail"
    else:
        assert x["findings"] == []


def test_cis_v81_scoring_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S180", {"last_cis_v81_scoring_date": _ago(180)}),
        ("S181", {"last_cis_v81_scoring_date": _ago(181)}),
        ("MISSING", {"last_cis_v81_scoring_date": None}),
        ("BAD", {"last_cis_v81_scoring_date": "not-a-date"}),
    ]))
    assert _one(d, "S180")["status"] == "compliant" and _one(d, "S180")["stale_cis_v81_scoring"] is False
    for k in ("S181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cis_v81_scoring"}, k
    assert _one(d, "MISSING")["cis_v81_scoring_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S181")["cis_v81_scoring_age_days"] == 181
    assert _one(d, "S181")["control_results"]["CIS-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_csf20_profile_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("P365", {"last_csf20_profile_review_date": _ago(365)}),
        ("P366", {"last_csf20_profile_review_date": _ago(366)}),
        ("MISSING", {"last_csf20_profile_review_date": None}),
        ("BAD", {"last_csf20_profile_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "P365")["status"] == "compliant" and _one(d, "P365")["stale_csf20_profile_review"] is False
    for k in ("P366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_csf20_profile_review"}, k
    assert _one(d, "P366")["csf20_profile_review_age_days"] == 366
    assert _one(d, "P366")["control_results"]["CIS-05"] == "at_risk"


def test_invalid_implementation_group_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("GRP-BAD", {"implementation_group": "shadow_unknown"}), ("GRP-OK", {})]))
    x = _one(d, "GRP-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_implementation_group"}
    assert x["control_results"]["CIS-01"] == "at_risk"
    assert _one(d, "GRP-OK")["status"] == "compliant"


def test_all_recognized_implementation_groups_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"GRP-{i}", {"implementation_group": m}) for i, m in enumerate(GROUPS)]
                     + [("GRP-ALT", {"implementation_group": "CIS-IG1-Essential"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "GRP-ALT")["implementation_group"] == "cis_ig1_essential"
    d2 = _get(_custom(monkeypatch, [("GRP-ALT2", {"implementation_group": "CSF20 Tier4 Adaptive"})]))
    assert _one(d2, "GRP-ALT2")["implementation_group"] == "csf20_tier4_adaptive"
    assert _one(d2, "GRP-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cis_ig3_incident_response_automation_current": 0, "last_csf20_profile_review_date": None,
                   "last_cis_v81_scoring_date": None, "implementation_group": "group_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cis_ig3_incident_response_automation_not_current", "stale_csf20_profile_review",
                         "stale_cis_v81_scoring", "invalid_implementation_group"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_ig1_safeguard_gaps"] == 0 and x["unmapped_csf20_gv_outcomes"] == 0


def test_implementation_group_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, implementation_group="cis_ig1_essential")) == ["CIS-S06", "CIS-S01"]
    d = _get(client, implementation_group="cis_ig3_high_assurance")
    assert _keys(d) == ["CIS-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["implementation_group"] == "cis_ig3_high_assurance"
    assert _keys(_get(client, implementation_group="CIS-IG1-Essential")) == ["CIS-S06", "CIS-S01"]
    assert _get(client, implementation_group="cis_ig2_enterprise")["summary"]["total_records"] == 1
    assert _get(client, implementation_group="csf20_tier3_repeatable")["summary"]["total_records"] == 1
    assert _get(client, implementation_group="csf20_tier4_adaptive")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CIS-S05", "CIS-S06"]
    assert _keys(_get(client, status="at_risk")) == ["CIS-S03", "CIS-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CIS-S01", "CIS-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", implementation_group="cis_ig1_essential")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", implementation_group="group_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"implementation_group": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, open_ig1_safeguard_gaps=1)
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
    d = kcontracts.build_govcon_cis_v81_nist_csf20_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"CIS-S03", "CIS-S04", "CIS-S05", "CIS-S06"}
    assert d["findings"][0]["program_code"] == "CIS-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("NIST CSF 2.0 GV", "CIS v8.1 IG1 Controls 1-6", "CIS v8.1 IG2 Controls 7-13",
                       "CIS v8.1 IG3 Controls 16-18", "NIST CSF 2.0 GV.OC / GV.RM", "CIS v8.1 / NIST CSF 2.0"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3300_govcon_cis_v81_nist_csf20_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_cis_v81_nist_csf20_audit)
    assert "FROM k_govcon_cis_v81_nist_csf20_audits WHERE org_id = ?" in src
    assert "ensure_govcon_cis_v81_nist_csf20_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_cis_v81_nist_csf20_audit).lower()
    block += kcontracts.GOVCON_CIS_V81_NIST_CSF20_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_CIS_V81_NIST_CSF20_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_CIS_V81_NIST_CSF20_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
