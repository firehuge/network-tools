"""Tests for v34.20 GovCon/Enterprise ISO/IEC 27035 & CISA CIRCIA 72-Hour Critical-Infra Incident Reporting & CSIRT Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3420_csirt_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_iso27035_circia_csirt_incident_audits"

URL = "/api/v1/contracts/govcon-iso27035-circia-csirt-incident-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_iso27035_circia_csirt_incident_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "csirt_program_name", "sector_tier",
    "contract_value_usd", "circia_72h_incident_reporting_workflow_active",
    "circia_24h_ransom_payment_notice_active", "iso27035_csirt_charter_and_triage_active",
    "forensic_evidence_preservation_2yr_enforced", "overdue_72h_incident_filings_count",
    "last_tabletop_exercise_date", "last_playbook_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_iso27035_circia_csirt_incident_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "circia_72h_incident_reporting_workflow_active", "circia_24h_ransom_payment_notice_active",
    "iso27035_csirt_charter_and_triage_active", "forensic_evidence_preservation_2yr_enforced",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_CLAUSE_REFS)
CONTROLS = ["CS-01", "CS-02", "CS-03", "CS-04", "CS-05", "CS-06"]
TIERS = ["defense_industrial_base", "energy_grid_utility", "financial_services_infra",
         "healthcare_public_health", "it_comms_cloud_provider"]
SEED_KEYS = ["CSIRT-01", "CSIRT-02", "CSIRT-03", "CSIRT-04", "CSIRT-05", "CSIRT-06"]
SEVERITY_SORTED = ["CSIRT-05", "CSIRT-06", "CSIRT-03", "CSIRT-04", "CSIRT-01", "CSIRT-02"]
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
    kcontracts.ensure_govcon_iso27035_circia_csirt_incident_audits_table()
    c.execute("DELETE FROM k_govcon_iso27035_circia_csirt_incident_audits")


def _row(c, key, **kw):
    # Default: healthy defense industrial base CSIRT program, 72-hour substantial cyber incident
    # filing workflow and CISA portal intake active, 24-hour ransom payment disclosure and
    # legal/executive escalation runbook active, formal CSIRT charter, severity taxonomy and 24x7
    # triage playbook active, 2-year immutable incident logs and forensic evidence preservation
    # enforced, no overdue filings, CIRCIA 72h tabletop drill 40 days ago, playbook review 30 days ago,
    # 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, csirt_program_name="Test Defense Industrial Base CSIRT Program",
        sector_tier="defense_industrial_base",
        contract_value_usd=1000000.0,
        circia_72h_incident_reporting_workflow_active=1, circia_24h_ransom_payment_notice_active=1,
        iso27035_csirt_charter_and_triage_active=1, forensic_evidence_preservation_2yr_enforced=1,
        overdue_72h_incident_filings_count=0,
        last_tabletop_exercise_date=_ago(40), last_playbook_review_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3420_csirt", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_iso27035_circia_csirt_incident_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_iso27035_circia_csirt_incident_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_iso27035_circia_csirt_incident_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_iso27035_circia_csirt_incident_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_72h_incident_filings_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "overdue_72h_incident_filings_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "csirt_program_name", "sector_tier", "last_tabletop_exercise_date",
                    "last_playbook_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_iso27035_circia_csirt_incident_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27035_circia_csirt_incident_audits")
    kcontracts.ensure_govcon_iso27035_circia_csirt_incident_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27035_circia_csirt_incident_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_iso27035_circia_csirt_incident_audits_table()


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
    assert d["filters"] == {"sector_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "72-Hour" in controls[0][1] and "CISA Portal Intake" in controls[0][1]
    assert controls[0][2] == "CISA CIRCIA 6 USC 681b(a)(1)"
    assert "24-Hour Ransom Payment" in controls[1][1] and "Escalation Runbook" in controls[1][1]
    assert controls[1][2] == "CISA CIRCIA 6 USC 681b(a)(2)"
    assert "CSIRT Charter" in controls[2][1] and "24x7 Triage" in controls[2][1]
    assert controls[2][2] == "ISO/IEC 27035-1 Sec 5 & 27035-2"
    assert "2-Year Immutable Incident Logs" in controls[3][1] and "Forensic Evidence" in controls[3][1]
    assert controls[3][2] == "CISA CIRCIA 6 USC 681b(a)(4) & ISO 27035-2"
    assert "Past the 72h/24h Filing Window" in controls[4][1]
    assert controls[4][2] == "CISA CIRCIA 6 USC 681b(a)(1) & (a)(2)"
    assert "Tabletop Drill" in controls[5][1] and "CISA Contact Roster Review" in controls[5][1]
    assert controls[5][2] == "ISO/IEC 27035-2 & CISA CIRCIA 6 USC 681b"
    assert tuple(kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_TABLETOP_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_PLAYBOOK_REVIEW_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, sector_tier, contract_value_usd "
                         "FROM k_govcon_iso27035_circia_csirt_incident_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_industrial_base", "energy_grid_utility", "financial_services_infra",
                                    "healthcare_public_health", "it_comms_cloud_provider", "defense_industrial_base"]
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
    assert sorted(by["at_risk"]) == [135000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 145000000.0]
    assert sum(by["compliant"]) == 415000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 245000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 545000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["CS-06"]["failing_count"] == 0 and roll["CS-06"]["at_risk_count"] == 2
    assert roll["CS-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CSIRT-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["sector_tier"] == "defense_industrial_base"
    assert a["tabletop_exercise_age_days"] == 55 and a["playbook_review_age_days"] == 30
    assert a["overdue_72h_incident_filings_count"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "Defense Industrial Base" in a["csirt_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CSIRT-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["sector_tier"] == "energy_grid_utility"
    assert b["tabletop_exercise_age_days"] == 110 and b["playbook_review_age_days"] == 75
    assert b["contract_value_usd"] == 195000000.0
    assert "Energy Grid Utility" in b["csirt_program_name"]


def test_seeded_at_risk_stale_tabletop_exercise(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CSIRT-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_tabletop_exercise"}
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 27035-2 & CISA CIRCIA 6 USC 681b"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "CS-06"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["sector_tier"] == "financial_services_infra"
    assert x["tabletop_exercise_age_days"] == 400 and x["stale_tabletop_exercise"] is True
    assert x["stale_playbook_review"] is False
    assert x["control_results"]["CS-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_playbook_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CSIRT-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_playbook_review"}
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 27035-2 & CISA CIRCIA 6 USC 681b"
    assert x["findings"][0]["control"] == "CS-06"
    assert "225 days ago" in x["findings"][0]["message"]
    assert x["sector_tier"] == "healthcare_public_health"
    assert x["playbook_review_age_days"] == 225 and x["stale_playbook_review"] is True
    assert x["stale_tabletop_exercise"] is False
    assert x["control_results"]["CS-06"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_missing_72h_workflow_ransom_notice_and_charter(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CSIRT-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"circia_72h_incident_reporting_workflow_missing", "circia_24h_ransom_payment_notice_missing",
                         "iso27035_csirt_charter_and_triage_missing"}
    assert {f["control"] for f in x["findings"]} == {"CS-01", "CS-02", "CS-03"}
    assert x["sector_tier"] == "it_comms_cloud_provider"
    assert x["control_results"]["CS-01"] == "fail"
    assert x["control_results"]["CS-02"] == "fail"
    assert x["control_results"]["CS-03"] == "fail"
    assert x["control_results"]["CS-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_evidence_preservation_and_overdue_filings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CSIRT-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"forensic_evidence_preservation_2yr_missing", "overdue_72h_incident_filings_present"}
    assert {f["control"] for f in x["findings"]} == {"CS-04", "CS-05"}
    assert x["overdue_72h_incident_filings_count"] == 2
    assert "2 substantial cyber incident(s) or ransom payment(s) past the 72h/24h filing window" in next(
        f["message"] for f in x["findings"] if f["code"] == "overdue_72h_incident_filings_present")
    assert x["sector_tier"] == "defense_industrial_base"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control", [
    ("circia_72h_incident_reporting_workflow_active", "circia_72h_incident_reporting_workflow_missing", "CS-01"),
    ("circia_24h_ransom_payment_notice_active", "circia_24h_ransom_payment_notice_missing", "CS-02"),
    ("iso27035_csirt_charter_and_triage_active", "iso27035_csirt_charter_and_triage_missing", "CS-03"),
    ("forensic_evidence_preservation_2yr_enforced", "forensic_evidence_preservation_2yr_missing", "CS-04"),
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
def test_overdue_72h_incident_filings_count_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"overdue_72h_incident_filings_count": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["overdue_72h_incident_filings_count"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"overdue_72h_incident_filings_present"}
        assert x["findings"][0]["control"] == "CS-05"
        assert x["findings"][0]["clause_ref"] == "CISA CIRCIA 6 USC 681b(a)(1) & (a)(2)"
        assert x["control_results"]["CS-05"] == "fail"
    else:
        assert x["findings"] == []


def test_tabletop_exercise_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_tabletop_exercise_date": _ago(365)}),
        ("A366", {"last_tabletop_exercise_date": _ago(366)}),
        ("MISSING", {"last_tabletop_exercise_date": None}),
        ("BAD", {"last_tabletop_exercise_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_tabletop_exercise"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_tabletop_exercise"}, k
    assert _one(d, "MISSING")["tabletop_exercise_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["tabletop_exercise_age_days"] == 366
    assert _one(d, "A366")["control_results"]["CS-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_playbook_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_playbook_review_date": _ago(180)}),
        ("D181", {"last_playbook_review_date": _ago(181)}),
        ("MISSING", {"last_playbook_review_date": None}),
        ("BAD", {"last_playbook_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_playbook_review"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_playbook_review"}, k
    assert _one(d, "D181")["playbook_review_age_days"] == 181
    assert _one(d, "D181")["control_results"]["CS-06"] == "at_risk"


def test_invalid_sector_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"sector_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"sector_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_sector_tier"}
    assert x["control_results"]["CS-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_sector_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"sector_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"sector_tier": "Defense-Industrial-Base"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["sector_tier"] == "defense_industrial_base"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"sector_tier": "Healthcare Public Health"})]))
    assert _one(d2, "TIER-ALT2")["sector_tier"] == "healthcare_public_health"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"iso27035_csirt_charter_and_triage_active": 0, "last_tabletop_exercise_date": None,
                   "last_playbook_review_date": None, "sector_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"iso27035_csirt_charter_and_triage_missing", "stale_tabletop_exercise",
                         "stale_playbook_review", "invalid_sector_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["overdue_72h_incident_filings_count"] == 0


def test_sector_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, sector_tier="defense_industrial_base")) == ["CSIRT-06", "CSIRT-01"]
    d = _get(client, sector_tier="healthcare_public_health")
    assert _keys(d) == ["CSIRT-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["sector_tier"] == "healthcare_public_health"
    assert _keys(_get(client, sector_tier="Defense-Industrial-Base")) == ["CSIRT-06", "CSIRT-01"]
    assert _get(client, sector_tier="energy_grid_utility")["summary"]["total_records"] == 1
    assert _get(client, sector_tier="financial_services_infra")["summary"]["total_records"] == 1
    assert _get(client, sector_tier="it_comms_cloud_provider")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CSIRT-05", "CSIRT-06"]
    assert _keys(_get(client, status="at_risk")) == ["CSIRT-03", "CSIRT-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CSIRT-01", "CSIRT-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", sector_tier="it_comms_cloud_provider")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", sector_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"sector_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_playbook_review_date": _ago(30),
                                            "last_tabletop_exercise_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=200)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_playbook_review"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_iso27035_circia_csirt_incident_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    assert _codes(_one(d, "ASOF")) == {"stale_tabletop_exercise", "stale_playbook_review"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_iso27035_circia_csirt_incident_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# ISO/IEC 27035 & CISA CIRCIA 72-Hour Critical-Infra Incident Reporting & CSIRT Readiness Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "960000000.0" in body and "545000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "CSIRT-01" in r2.text and "CSIRT-05" not in r2.text


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, overdue_72h_incident_filings_count=1)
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
    d = kcontracts.build_govcon_iso27035_circia_csirt_incident_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "csirt_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"CSIRT-03", "CSIRT-04", "CSIRT-05", "CSIRT-06"}
    assert d["findings"][0]["record_code"] == "CSIRT-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("CISA CIRCIA 6 USC 681b(a)(1)",
                       "CISA CIRCIA 6 USC 681b(a)(2)",
                       "ISO/IEC 27035-1 Sec 5 & 27035-2",
                       "CISA CIRCIA 6 USC 681b(a)(4) & ISO 27035-2",
                       "CISA CIRCIA 6 USC 681b(a)(1) & (a)(2)",
                       "ISO/IEC 27035-2 & CISA CIRCIA 6 USC 681b"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3420_govcon_iso27035_circia_csirt_incident_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_iso27035_circia_csirt_incident_audit)
    src += inspect.getsource(kcontracts._csirt3420_rows)
    assert "FROM k_govcon_iso27035_circia_csirt_incident_audits WHERE org_id = ?" in src
    assert "ensure_govcon_iso27035_circia_csirt_incident_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_iso27035_circia_csirt_incident_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_iso27035_circia_csirt_incident_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_iso27035_circia_csirt_incident_audit).lower()
    block += kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_ISO27035_CIRCIA_CSIRT_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
