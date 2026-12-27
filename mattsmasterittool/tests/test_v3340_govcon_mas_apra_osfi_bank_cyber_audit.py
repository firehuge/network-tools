"""Tests for v33.30 MAS TRM / APRA CPS 234 / OSFI B-13 Global Banking Cyber Resilience Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3340_gbc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_mas_apra_osfi_bank_cyber_audits"

URL = "/api/v1/contracts/govcon-mas-apra-osfi-bank-cyber-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_mas_apra_osfi_bank_cyber_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "institution_name", "business_unit", "regime_tier",
    "cyber_resilience_lead", "contract_value_usd", "board_cyber_accountability_charter_active",
    "critical_info_asset_classification_complete", "third_party_cloud_cyber_clauses_enforced",
    "cyber_hygiene_mfa_and_patching_enforced", "overdue_supervisory_incident_notices",
    "last_independent_control_assurance_date", "last_red_team_and_resilience_drill_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_mas_apra_osfi_bank_cyber_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "board_cyber_accountability_charter_active", "critical_info_asset_classification_complete",
    "third_party_cloud_cyber_clauses_enforced", "cyber_hygiene_mfa_and_patching_enforced",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_CLAUSE_REFS)
CONTROLS = ["GBC-01", "GBC-02", "GBC-03", "GBC-04", "GBC-05", "GBC-06"]
TIERS = ["mas_trm_singapore", "apra_cps234_australia", "osfi_b13_canada",
         "multi_jurisdiction_gsib", "cross_border_payment_psp"]
SEED_KEYS = ["GBK-01", "GBK-02", "GBK-03", "GBK-04", "GBK-05", "GBK-06"]
SEVERITY_SORTED = ["GBK-05", "GBK-06", "GBK-03", "GBK-04", "GBK-01", "GBK-02"]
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
    kcontracts.ensure_govcon_mas_apra_osfi_bank_cyber_audits_table()
    c.execute("DELETE FROM k_govcon_mas_apra_osfi_bank_cyber_audits")


def _row(c, key, **kw):
    # Default: healthy MAS TRM Singapore bank, board cyber accountability charter active,
    # critical information asset classification complete, third-party and cloud cyber clauses
    # enforced, cyber hygiene MFA and patching enforced, no overdue supervisory incident notices,
    # independent control assurance 40 days ago, red team and resilience drill 30 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, institution_name="Test MAS TRM Singapore Bank",
        business_unit="Test Banking Cyber Resilience Unit", regime_tier="mas_trm_singapore",
        cyber_resilience_lead="Test Cyber Resilience Lead", contract_value_usd=1000000.0,
        board_cyber_accountability_charter_active=1, critical_info_asset_classification_complete=1,
        third_party_cloud_cyber_clauses_enforced=1, cyber_hygiene_mfa_and_patching_enforced=1,
        overdue_supervisory_incident_notices=0,
        last_independent_control_assurance_date=_ago(40), last_red_team_and_resilience_drill_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3340_gbc", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_mas_apra_osfi_bank_cyber_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_mas_apra_osfi_bank_cyber_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_mas_apra_osfi_bank_cyber_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_mas_apra_osfi_bank_cyber_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_supervisory_incident_notices", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "overdue_supervisory_incident_notices"):
            assert notnull[col] == 1, col
        for col in ("record_code", "institution_name", "regime_tier", "last_independent_control_assurance_date",
                    "last_red_team_and_resilience_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_mas_apra_osfi_bank_cyber_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_mas_apra_osfi_bank_cyber_audits")
    kcontracts.ensure_govcon_mas_apra_osfi_bank_cyber_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_mas_apra_osfi_bank_cyber_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_mas_apra_osfi_bank_cyber_audits_table()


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
    assert d["filters"] == {"regime_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Board Cyber Accountability" in controls[0][1] and "Risk Appetite" in controls[0][1]
    assert controls[0][2] == "APRA CPS 234 para 13 / OSFI B-13 Domain 1"
    assert "Critical Information Asset" in controls[1][1] and "Criticality Tiering" in controls[1][1]
    assert controls[1][2] == "APRA CPS 234 para 16 / MAS TRM Sec 5"
    assert "Third-Party" in controls[2][1] and "Right-to-Audit" in controls[2][1]
    assert controls[2][2] == "APRA CPS 234 para 22 / OSFI B-13 Sec 2.4"
    assert "Cyber Hygiene" in controls[3][1] and "MFA" in controls[3][1] and "Patching" in controls[3][1]
    assert controls[3][2] == "MAS Notice on Cyber Hygiene"
    assert "Supervisory Cyber Incident Notices" in controls[4][1] and "24-Hour" in controls[4][1]
    assert controls[4][2] == "APRA CPS 234 72-hour / MAS 1-hour / OSFI 24-hour"
    assert "Independent Control Assurance" in controls[5][1] and "Resilience Drill" in controls[5][1]
    assert controls[5][2] == "APRA CPS 234 para 30 / OSFI B-13 / MAS TRM Sec 13"
    assert tuple(kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_ASSURANCE_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_DRILL_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, regime_tier, contract_value_usd "
                         "FROM k_govcon_mas_apra_osfi_bank_cyber_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["mas_trm_singapore", "multi_jurisdiction_gsib", "apra_cps234_australia",
                                    "osfi_b13_canada", "cross_border_payment_psp", "mas_trm_singapore"]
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
    assert sm["at_risk_value_usd"] == 545000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [195000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [135000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 150000000.0]
    assert sum(by["compliant"]) == 415000000.0
    assert sum(by["at_risk"]) == 295000000.0
    assert sum(by["non_compliant"]) == 250000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 545000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["GBC-06"]["failing_count"] == 0 and roll["GBC-06"]["at_risk_count"] == 2
    assert roll["GBC-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "GBK-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["regime_tier"] == "mas_trm_singapore"
    assert a["independent_control_assurance_age_days"] == 45 and a["red_team_and_resilience_drill_age_days"] == 35
    assert a["overdue_supervisory_incident_notices"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "MAS TRM Singapore" in a["institution_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "GBK-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["regime_tier"] == "multi_jurisdiction_gsib"
    assert b["independent_control_assurance_age_days"] == 100 and b["red_team_and_resilience_drill_age_days"] == 70
    assert b["contract_value_usd"] == 195000000.0
    assert "G-SIB" in b["institution_name"]


def test_seeded_at_risk_stale_independent_control_assurance(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GBK-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_independent_control_assurance"}
    assert x["findings"][0]["clause_ref"] == "APRA CPS 234 para 30 / OSFI B-13"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "GBC-06"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["regime_tier"] == "apra_cps234_australia"
    assert x["independent_control_assurance_age_days"] == 410 and x["stale_independent_control_assurance"] is True
    assert x["stale_red_team_and_resilience_drill"] is False
    assert x["control_results"]["GBC-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_red_team_and_resilience_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GBK-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_red_team_and_resilience_drill"}
    assert x["findings"][0]["clause_ref"] == "MAS TRM Sec 13 / OSFI B-13 Domain 3"
    assert x["findings"][0]["control"] == "GBC-06"
    assert "210 days ago" in x["findings"][0]["message"]
    assert x["regime_tier"] == "osfi_b13_canada"
    assert x["red_team_and_resilience_drill_age_days"] == 210 and x["stale_red_team_and_resilience_drill"] is True
    assert x["stale_independent_control_assurance"] is False
    assert x["control_results"]["GBC-06"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_missing_board_charter_assets_clauses(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GBK-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"board_cyber_accountability_charter_missing", "critical_info_asset_classification_missing",
                         "third_party_cloud_cyber_clauses_missing"}
    assert {f["control"] for f in x["findings"]} == {"GBC-01", "GBC-02", "GBC-03"}
    assert x["regime_tier"] == "cross_border_payment_psp"
    assert x["control_results"]["GBC-01"] == "fail"
    assert x["control_results"]["GBC-02"] == "fail"
    assert x["control_results"]["GBC-03"] == "fail"
    assert x["control_results"]["GBC-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_non_compliant_hygiene_and_overdue_notices(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GBK-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cyber_hygiene_mfa_and_patching_missing", "overdue_supervisory_incident_notices_present"}
    assert {f["control"] for f in x["findings"]} == {"GBC-04", "GBC-05"}
    assert x["overdue_supervisory_incident_notices"] == 2
    assert "2 supervisory cyber incident" in next(
        f["message"] for f in x["findings"] if f["code"] == "overdue_supervisory_incident_notices_present")
    assert x["regime_tier"] == "mas_trm_singapore"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control", [
    ("board_cyber_accountability_charter_active", "board_cyber_accountability_charter_missing", "GBC-01"),
    ("critical_info_asset_classification_complete", "critical_info_asset_classification_missing", "GBC-02"),
    ("third_party_cloud_cyber_clauses_enforced", "third_party_cloud_cyber_clauses_missing", "GBC-03"),
    ("cyber_hygiene_mfa_and_patching_enforced", "cyber_hygiene_mfa_and_patching_missing", "GBC-04"),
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
def test_overdue_supervisory_incident_notices_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"overdue_supervisory_incident_notices": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["overdue_supervisory_incident_notices"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"overdue_supervisory_incident_notices_present"}
        assert x["findings"][0]["control"] == "GBC-05"
        assert x["findings"][0]["clause_ref"] == "APRA CPS 234 72-hour / MAS 1-hour / OSFI 24-hour"
        assert x["control_results"]["GBC-05"] == "fail"
    else:
        assert x["findings"] == []


def test_independent_control_assurance_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_independent_control_assurance_date": _ago(365)}),
        ("A366", {"last_independent_control_assurance_date": _ago(366)}),
        ("MISSING", {"last_independent_control_assurance_date": None}),
        ("BAD", {"last_independent_control_assurance_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_independent_control_assurance"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_independent_control_assurance"}, k
    assert _one(d, "MISSING")["independent_control_assurance_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["independent_control_assurance_age_days"] == 366
    assert _one(d, "A366")["control_results"]["GBC-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_red_team_and_resilience_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_red_team_and_resilience_drill_date": _ago(180)}),
        ("D181", {"last_red_team_and_resilience_drill_date": _ago(181)}),
        ("MISSING", {"last_red_team_and_resilience_drill_date": None}),
        ("BAD", {"last_red_team_and_resilience_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_red_team_and_resilience_drill"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_red_team_and_resilience_drill"}, k
    assert _one(d, "D181")["red_team_and_resilience_drill_age_days"] == 181
    assert _one(d, "D181")["control_results"]["GBC-06"] == "at_risk"


def test_invalid_regime_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"regime_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"regime_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_regime_tier"}
    assert x["control_results"]["GBC-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_regime_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"regime_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"regime_tier": "MAS-TRM-Singapore"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["regime_tier"] == "mas_trm_singapore"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"regime_tier": "Cross Border Payment PSP"})]))
    assert _one(d2, "TIER-ALT2")["regime_tier"] == "cross_border_payment_psp"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"third_party_cloud_cyber_clauses_enforced": 0, "last_independent_control_assurance_date": None,
                   "last_red_team_and_resilience_drill_date": None, "regime_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"third_party_cloud_cyber_clauses_missing", "stale_independent_control_assurance",
                         "stale_red_team_and_resilience_drill", "invalid_regime_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["overdue_supervisory_incident_notices"] == 0


def test_regime_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, regime_tier="mas_trm_singapore")) == ["GBK-06", "GBK-01"]
    d = _get(client, regime_tier="apra_cps234_australia")
    assert _keys(d) == ["GBK-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["regime_tier"] == "apra_cps234_australia"
    assert _keys(_get(client, regime_tier="MAS-TRM-Singapore")) == ["GBK-06", "GBK-01"]
    assert _get(client, regime_tier="multi_jurisdiction_gsib")["summary"]["total_records"] == 1
    assert _get(client, regime_tier="osfi_b13_canada")["summary"]["total_records"] == 1
    assert _get(client, regime_tier="cross_border_payment_psp")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["GBK-05", "GBK-06"]
    assert _keys(_get(client, status="at_risk")) == ["GBK-03", "GBK-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["GBK-01", "GBK-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", regime_tier="cross_border_payment_psp")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", regime_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"regime_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_red_team_and_resilience_drill_date": _ago(30),
                                            "last_independent_control_assurance_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=200)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_red_team_and_resilience_drill"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_mas_apra_osfi_bank_cyber_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    assert _codes(_one(d, "ASOF")) == {"stale_independent_control_assurance", "stale_red_team_and_resilience_drill"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_mas_apra_osfi_bank_cyber_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# MAS TRM / APRA CPS 234 / OSFI B-13 Global Banking Cyber Resilience Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "960000000.0" in body and "545000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "GBK-01" in r2.text and "GBK-05" not in r2.text


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, overdue_supervisory_incident_notices=1)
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
    d = kcontracts.build_govcon_mas_apra_osfi_bank_cyber_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "institution_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"GBK-03", "GBK-04", "GBK-05", "GBK-06"}
    assert d["findings"][0]["record_code"] == "GBK-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("APRA CPS 234 para 13 / OSFI B-13 Domain 1",
                       "APRA CPS 234 para 16 / MAS TRM Sec 5",
                       "APRA CPS 234 para 22 / OSFI B-13 Sec 2.4",
                       "MAS Notice on Cyber Hygiene",
                       "APRA CPS 234 72-hour / MAS 1-hour / OSFI 24-hour",
                       "APRA CPS 234 para 30 / OSFI B-13",
                       "MAS TRM Sec 13 / OSFI B-13 Domain 3",
                       "APRA CPS 234 para 30 / OSFI B-13 / MAS TRM Sec 13"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3340_govcon_mas_apra_osfi_bank_cyber_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_mas_apra_osfi_bank_cyber_audit)
    src += inspect.getsource(kcontracts._gbc3340_rows)
    assert "FROM k_govcon_mas_apra_osfi_bank_cyber_audits WHERE org_id = ?" in src
    assert "ensure_govcon_mas_apra_osfi_bank_cyber_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_mas_apra_osfi_bank_cyber_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_mas_apra_osfi_bank_cyber_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_mas_apra_osfi_bank_cyber_audit).lower()
    block += kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_MAS_APRA_OSFI_BANK_CYBER_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
