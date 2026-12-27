"""Tests for v30.70 GovCon StateRAMP (GovRAMP) & Texas TX-RAMP State/Local Government (SLED) Cloud Authorization & ConMon Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3070_sled_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3070_govcon_stateramp_txramp_sled_audits"

URL = "/api/v1/contracts/govcon-stateramp-txramp-sled-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_stateramp_txramp_sled_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "sled_tier",
    "sponsor_state", "sled_lead", "contract_value_usd", "cloud_authorization_active",
    "marketplace_registry_listed", "conmon_scan_submitted", "poam_submission_current",
    "nist_baseline_implemented", "fips_140_3_crypto_validated", "us_sovereign_residency",
    "multitenant_logical_isolation", "state_data_ownership_guardrails", "incident_notice_sla_met",
    "scr_governance_active", "state_sponsor_renewal_ready", "overdue_poam_items", "conmon_days_since_upload",
    "last_3pao_assessment_date", "last_incident_drill_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_stateramp_txramp_sled_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "cloud_authorization_active", "marketplace_registry_listed", "conmon_scan_submitted",
    "poam_submission_current", "nist_baseline_implemented", "fips_140_3_crypto_validated",
    "us_sovereign_residency", "multitenant_logical_isolation", "state_data_ownership_guardrails",
    "incident_notice_sla_met", "scr_governance_active", "state_sponsor_renewal_ready",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_STATERAMP_TXRAMP_SLED_CLAUSE_REFS)
CONTROLS = ["SLD-01", "SLD-02", "SLD-03", "SLD-04", "SLD-05", "SLD-06"]
TIERS = ["govramp_low", "govramp_moderate", "govramp_high", "txramp_level1", "txramp_level2"]
SEED_KEYS = ["SLD-A01", "SLD-A02", "SLD-A03", "SLD-A04", "SLD-A05", "SLD-A06"]
SEVERITY_SORTED = ["SLD-A05", "SLD-A06", "SLD-A03", "SLD-A04", "SLD-A01", "SLD-A02"]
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
    kcontracts.ensure_govcon_stateramp_txramp_sled_audits_table()
    c.execute("DELETE FROM k_govcon_stateramp_txramp_sled_audits")


def _row(c, key, **kw):
    # Default: healthy GovRAMP Moderate SLED program sponsored by Texas, every SLD-01..SLD-06 control in
    # place, no overdue POA&M items, ConMon upload 10 days ago, 3PAO assessment 60 days ago, incident
    # drill 90 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test SLED Cloud Program",
        business_unit="Test Business Unit", sled_tier="govramp_moderate", sponsor_state="Texas",
        sled_lead="Test SLED Lead", contract_value_usd=1000000.0, cloud_authorization_active=1,
        marketplace_registry_listed=1, conmon_scan_submitted=1, poam_submission_current=1,
        nist_baseline_implemented=1, fips_140_3_crypto_validated=1, us_sovereign_residency=1,
        multitenant_logical_isolation=1, state_data_ownership_guardrails=1, incident_notice_sla_met=1,
        scr_governance_active=1, state_sponsor_renewal_ready=1, overdue_poam_items=0,
        conmon_days_since_upload=10, last_3pao_assessment_date=_ago(60), last_incident_drill_date=_ago(90),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3070_sled", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_stateramp_txramp_sled_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_stateramp_txramp_sled_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_stateramp_txramp_sled_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_poam_items", "conmon_days_since_upload", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "sled_tier", "sponsor_state",
                    "sled_lead", "contract_value_usd", "overdue_poam_items", "conmon_days_since_upload"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_3pao_assessment_date", "last_incident_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_stateramp_txramp_sled_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_stateramp_txramp_sled_audits")
    kcontracts.ensure_govcon_stateramp_txramp_sled_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_stateramp_txramp_sled_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_stateramp_txramp_sled_audits_table()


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
    assert d["filters"] == {"sled_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, sled_tier, sponsor_state, contract_value_usd "
                         "FROM k_govcon_stateramp_txramp_sled_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["txramp_level2", "govramp_moderate", "govramp_low",
                                    "govramp_high", "govramp_moderate", "txramp_level1"]
    assert [r[2] for r in rows] == ["Texas", "Colorado", "Arizona", "Utah", "Ohio", "North Carolina"]
    assert sum(r[3] for r in rows) == 840000000.0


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
    assert sm["portfolio_value_usd"] == 840000000.0
    assert sm["at_risk_value_usd"] == 470000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [170000000.0, 200000000.0]
    assert sorted(by["at_risk"]) == [105000000.0, 135000000.0]
    assert sorted(by["non_compliant"]) == [105000000.0, 125000000.0]
    assert sum(by["compliant"]) == 370000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 470000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["SLD-01"]["failing_count"] == 1 and roll["SLD-01"]["at_risk_count"] == 0
    assert roll["SLD-02"]["failing_count"] == 2
    assert roll["SLD-03"]["failing_count"] == 1
    assert roll["SLD-04"]["failing_count"] == 1
    assert roll["SLD-05"]["failing_count"] == 1 and roll["SLD-05"]["at_risk_count"] == 1
    assert roll["SLD-06"]["failing_count"] == 1 and roll["SLD-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SLD-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["sled_tier"] == "txramp_level2" and a["sponsor_state"] == "Texas"
    assert a["pao_assessment_age_days"] == 100 and a["incident_drill_age_days"] == 140
    assert a["conmon_days_since_upload"] == 12 and a["overdue_poam_items"] == 0
    assert a["contract_value_usd"] == 200000000.0
    assert "Texas Health and Human Services Cloud Case Platform" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SLD-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["sled_tier"] == "govramp_moderate" and b["sponsor_state"] == "Colorado"
    assert b["pao_assessment_age_days"] == 160 and b["incident_drill_age_days"] == 200
    assert b["contract_value_usd"] == 170000000.0
    assert "Colorado Statewide Benefits Eligibility SaaS" in b["program_name"]


def test_seeded_at_risk_stale_3pao_assessment(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SLD-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_3pao_assessment"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev. 5 CA-2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SLD-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["sponsor_state"] == "Arizona" and x["sled_tier"] == "govramp_low"
    assert x["pao_assessment_age_days"] == 420 and x["stale_3pao_assessment"] is True
    assert x["stale_incident_drill"] is False
    assert x["control_results"]["SLD-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_at_risk_stale_incident_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SLD-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_incident_drill"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev. 5 CP-4"
    assert x["findings"][0]["control"] == "SLD-05"
    assert "440 days ago" in x["findings"][0]["message"]
    assert x["sponsor_state"] == "Utah" and x["sled_tier"] == "govramp_high"
    assert x["incident_drill_age_days"] == 440 and x["stale_incident_drill"] is True
    assert x["stale_3pao_assessment"] is False
    assert x["control_results"]["SLD-05"] == "at_risk"
    assert x["contract_value_usd"] == 105000000.0


def test_seeded_non_compliant_status_listing_and_poam(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SLD-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cloud_authorization_inactive", "marketplace_registry_unlisted",
                         "overdue_poam_items_present", "state_sponsor_renewal_not_ready"}
    assert x["overdue_poam_items"] == 3
    assert x["sponsor_state"] == "Ohio"
    assert x["control_results"]["SLD-01"] == "fail" and x["control_results"]["SLD-02"] == "fail"
    assert x["control_results"]["SLD-06"] == "fail" and x["control_results"]["SLD-03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["contract_value_usd"] == 125000000.0
    assert "Ohio Unemployment Insurance Legacy Hosting" in x["program_name"]


def test_seeded_non_compliant_conmon_crypto_residency_incident(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SLD-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"conmon_scan_not_submitted", "poam_submission_not_current", "conmon_upload_over_35_days",
                         "nist_baseline_not_implemented", "fips_140_3_crypto_not_validated",
                         "us_sovereign_residency_missing", "multitenant_isolation_missing",
                         "state_data_ownership_missing", "incident_notice_sla_missed", "scr_governance_inactive"}
    assert {f["control"] for f in x["findings"]} == {"SLD-02", "SLD-03", "SLD-04", "SLD-05"}
    assert x["conmon_days_since_upload"] == 62
    assert x["sponsor_state"] == "North Carolina" and x["sled_tier"] == "txramp_level1"
    assert x["contract_value_usd"] == 105000000.0
    assert "North Carolina Education Data Exchange Platform" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("cloud_authorization_active", "cloud_authorization_inactive", "SLD-01"),
    ("marketplace_registry_listed", "marketplace_registry_unlisted", "SLD-01"),
    ("conmon_scan_submitted", "conmon_scan_not_submitted", "SLD-02"),
    ("poam_submission_current", "poam_submission_not_current", "SLD-02"),
    ("nist_baseline_implemented", "nist_baseline_not_implemented", "SLD-03"),
    ("fips_140_3_crypto_validated", "fips_140_3_crypto_not_validated", "SLD-03"),
    ("us_sovereign_residency", "us_sovereign_residency_missing", "SLD-04"),
    ("multitenant_logical_isolation", "multitenant_isolation_missing", "SLD-04"),
    ("state_data_ownership_guardrails", "state_data_ownership_missing", "SLD-04"),
    ("incident_notice_sla_met", "incident_notice_sla_missed", "SLD-05"),
    ("scr_governance_active", "scr_governance_inactive", "SLD-05"),
    ("state_sponsor_renewal_ready", "state_sponsor_renewal_not_ready", "SLD-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_overdue_poam_items_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("PO-2", {"overdue_poam_items": 2}), ("PO-0", {})]))
    x = _one(d, "PO-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"overdue_poam_items_present"}
    assert "2 overdue POA&M item" in x["findings"][0]["message"]
    assert x["control_results"]["SLD-02"] == "fail"
    assert _one(d, "PO-0")["status"] == "compliant"


def test_conmon_upload_35_day_boundary(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C0", {"conmon_days_since_upload": 0}),
        ("C35", {"conmon_days_since_upload": 35}),
        ("C36", {"conmon_days_since_upload": 36}),
    ]))
    assert _one(d, "C0")["status"] == "compliant"
    assert _one(d, "C35")["status"] == "compliant"
    x = _one(d, "C36")
    assert x["status"] == "non_compliant" and _codes(x) == {"conmon_upload_over_35_days"}
    assert "36 days ago" in x["findings"][0]["message"]
    assert x["control_results"]["SLD-02"] == "fail"


def test_3pao_assessment_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("P365", {"last_3pao_assessment_date": _ago(365)}),
        ("P366", {"last_3pao_assessment_date": _ago(366)}),
        ("MISSING", {"last_3pao_assessment_date": None}),
        ("BAD", {"last_3pao_assessment_date": "not-a-date"}),
    ]))
    assert _one(d, "P365")["status"] == "compliant" and _one(d, "P365")["stale_3pao_assessment"] is False
    for k in ("P366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_3pao_assessment"}, k
    assert _one(d, "MISSING")["pao_assessment_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "P366")["pao_assessment_age_days"] == 366
    assert d["summary"]["overall_status"] == "amber"


def test_incident_drill_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D365", {"last_incident_drill_date": _ago(365)}),
        ("D366", {"last_incident_drill_date": _ago(366)}),
        ("MISSING", {"last_incident_drill_date": None}),
        ("BAD", {"last_incident_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "D365")["status"] == "compliant" and _one(d, "D365")["stale_incident_drill"] is False
    for k in ("D366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_incident_drill"}, k
    assert _one(d, "D366")["incident_drill_age_days"] == 366


def test_invalid_sled_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"sled_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_sled_tier"}
    assert x["control_results"]["SLD-01"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_sled_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"sled_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"sled_tier": "TXRAMP Level2"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["sled_tier"] == "txramp_level2"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"nist_baseline_implemented": 0, "last_3pao_assessment_date": None,
                   "last_incident_drill_date": None, "sled_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"nist_baseline_not_implemented", "stale_3pao_assessment", "stale_incident_drill",
                         "invalid_sled_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_sled_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, sled_tier="govramp_moderate")) == ["SLD-A05", "SLD-A02"]
    d = _get(client, sled_tier="txramp_level1")
    assert _keys(d) == ["SLD-A06"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["sled_tier"] == "txramp_level1"
    assert _keys(_get(client, sled_tier="GovRAMP Moderate")) == ["SLD-A05", "SLD-A02"]
    assert _get(client, sled_tier="txramp_level2")["summary"]["total_records"] == 1
    assert _get(client, sled_tier="govramp_low")["summary"]["total_records"] == 1
    assert _get(client, sled_tier="govramp_high")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SLD-A05", "SLD-A06"]
    assert _keys(_get(client, status="at_risk")) == ["SLD-A03", "SLD-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SLD-A01", "SLD-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", sled_tier="govramp_moderate")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", sled_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"sled_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, nist_baseline_implemented=0)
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
    d = kcontracts.build_govcon_stateramp_txramp_sled_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"SLD-A03", "SLD-A04", "SLD-A05", "SLD-A06"}
    assert d["findings"][0]["program_code"] == "SLD-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("GovRAMP", "Texas DIR TX-RAMP", "NIST SP 800-53 Rev. 5")), ref


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3070_govcon_stateramp_txramp_sled_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_stateramp_txramp_sled_audit)
    assert "FROM k_govcon_stateramp_txramp_sled_audits WHERE org_id = ?" in src
    assert "ensure_govcon_stateramp_txramp_sled_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_stateramp_txramp_sled_audit).lower()
    block += kcontracts.GOVCON_STATERAMP_TXRAMP_SLED_SCHEMA.lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
