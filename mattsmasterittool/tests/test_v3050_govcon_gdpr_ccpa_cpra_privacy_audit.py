"""Tests for v30.50 GovCon EU GDPR (Regulation 2016/679) & US State Privacy (CCPA/CPRA) Enterprise Data-Subject Rights & Cross-Border Transfer Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3050_privacy_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3050_govcon_gdpr_ccpa_cpra_privacy_audits"

URL = "/api/v1/contracts/govcon-gdpr-ccpa-cpra-privacy-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_gdpr_ccpa_cpra_privacy_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "jurisdiction_scope",
    "dpo_lead", "contract_value_usd", "dsar_sla_met", "identity_verified_intake", "overdue_dsar_count",
    "max_dsar_response_days", "dpa_current", "subprocessor_register_current",
    "cross_border_transfer_safeguards_active", "breach_playbook_72h_active", "last_breach_drill_date",
    "ropa_art30_current", "dpia_risk_assessment_signed", "retention_schedule_enforced",
    "erasure_propagated_verified", "gpc_opt_out_honored", "cookie_consent_verified",
    "sensitive_pi_limit_enforced", "last_privacy_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_gdpr_ccpa_cpra_privacy_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "dsar_sla_met", "identity_verified_intake", "dpa_current", "subprocessor_register_current",
    "cross_border_transfer_safeguards_active", "breach_playbook_72h_active", "ropa_art30_current",
    "dpia_risk_assessment_signed", "retention_schedule_enforced", "erasure_propagated_verified",
    "gpc_opt_out_honored", "cookie_consent_verified", "sensitive_pi_limit_enforced",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_GDPR_CCPA_CPRA_PRIVACY_CLAUSE_REFS)
CONTROLS = ["PRV-01", "PRV-02", "PRV-03", "PRV-04", "PRV-05", "PRV-06"]
SCOPES = ["eu_gdpr", "us_ccpa_cpra", "dual_eu_us", "uk_gdpr", "global_multinational"]
SEED_KEYS = ["PRV-A01", "PRV-A02", "PRV-A03", "PRV-A04", "PRV-A05", "PRV-A06"]
SEVERITY_SORTED = ["PRV-A05", "PRV-A06", "PRV-A03", "PRV-A04", "PRV-A01", "PRV-A02"]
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
    kcontracts.ensure_govcon_gdpr_ccpa_cpra_privacy_audits_table()
    c.execute("DELETE FROM k_govcon_gdpr_ccpa_cpra_privacy_audits")


def _row(c, key, **kw):
    # Default: healthy EU GDPR program, every PRV-01..PRV-06 control in place, no overdue DSARs,
    # longest DSAR response 15 days, breach drill 30 days ago, privacy review 60 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Enterprise Privacy Program",
        business_unit="Test Business Unit", jurisdiction_scope="eu_gdpr", dpo_lead="Test Privacy Lead",
        contract_value_usd=1000000.0, dsar_sla_met=1, identity_verified_intake=1, overdue_dsar_count=0,
        max_dsar_response_days=15, dpa_current=1, subprocessor_register_current=1,
        cross_border_transfer_safeguards_active=1, breach_playbook_72h_active=1, last_breach_drill_date=_ago(30),
        ropa_art30_current=1, dpia_risk_assessment_signed=1, retention_schedule_enforced=1,
        erasure_propagated_verified=1, gpc_opt_out_honored=1, cookie_consent_verified=1,
        sensitive_pi_limit_enforced=1, last_privacy_review_date=_ago(60), notes="",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3050_privacy", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_gdpr_ccpa_cpra_privacy_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_gdpr_ccpa_cpra_privacy_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_gdpr_ccpa_cpra_privacy_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_dsar_count", "max_dsar_response_days", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "jurisdiction_scope",
                    "dpo_lead", "contract_value_usd"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_gdpr_ccpa_cpra_privacy_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_gdpr_ccpa_cpra_privacy_audits")
    kcontracts.ensure_govcon_gdpr_ccpa_cpra_privacy_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_gdpr_ccpa_cpra_privacy_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_gdpr_ccpa_cpra_privacy_audits_table()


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
    assert d["filters"] == {"jurisdiction_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, jurisdiction_scope, contract_value_usd "
                         "FROM k_govcon_gdpr_ccpa_cpra_privacy_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["eu_gdpr", "dual_eu_us", "us_ccpa_cpra", "global_multinational",
                                    "us_ccpa_cpra", "eu_gdpr"]
    assert sum(r[2] for r in rows) == 880000000.0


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
    assert sm["portfolio_value_usd"] == 880000000.0
    assert sm["at_risk_value_usd"] == 490000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["PRV-01"]["failing_count"] == 1
    assert roll["PRV-02"]["failing_count"] == 1
    assert roll["PRV-03"]["failing_count"] == 0 and roll["PRV-03"]["at_risk_count"] == 1
    assert roll["PRV-04"]["failing_count"] == 1
    assert roll["PRV-05"]["failing_count"] == 1
    assert roll["PRV-06"]["failing_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PRV-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["jurisdiction_scope"] == "eu_gdpr" and a["dsar_sla_days"] == 30
    assert a["breach_drill_age_days"] == 60 and a["privacy_review_age_days"] == 120
    assert a["contract_value_usd"] == 210000000.0
    assert "EU Citizen Services Portal" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PRV-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["jurisdiction_scope"] == "dual_eu_us"
    assert b["breach_drill_age_days"] == 90 and b["privacy_review_age_days"] == 150
    assert b["contract_value_usd"] == 180000000.0
    assert "Multinational Benefits Enrollment Platform" in b["program_name"]


def test_seeded_at_risk_stale_breach_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PRV-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_breach_drill"}
    assert x["findings"][0]["clause_ref"] == "GDPR Art. 34"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "PRV-03"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["jurisdiction_scope"] == "us_ccpa_cpra" and x["dsar_sla_days"] == 45
    assert x["breach_drill_age_days"] == 400 and x["stale_breach_drill"] is True
    assert x["stale_privacy_review"] is False
    assert x["control_results"]["PRV-03"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_at_risk_stale_privacy_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PRV-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_privacy_review"}
    assert x["findings"][0]["clause_ref"] == "NIST Privacy Framework GV/CT"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["privacy_review_age_days"] == 420 and x["stale_privacy_review"] is True
    assert x["stale_breach_drill"] is False
    assert x["contract_value_usd"] == 110000000.0


def test_seeded_non_compliant_dsar_and_gpc(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PRV-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dsar_sla_breached", "identity_intake_unverified", "overdue_dsar_backlog",
                         "dsar_response_over_sla", "gpc_opt_out_not_honored", "cookie_consent_unverified"}
    assert x["overdue_dsar_count"] == 7 and x["max_dsar_response_days"] == 62
    assert x["control_results"]["PRV-01"] == "fail" and x["control_results"]["PRV-06"] == "fail"
    assert x["control_results"]["PRV-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 6
    assert x["contract_value_usd"] == 130000000.0
    assert "Legacy Consumer Marketing CRM" in x["program_name"]


def test_seeded_non_compliant_transfers_ropa_erasure(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PRV-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dpa_not_current", "subprocessor_register_not_current", "cross_border_transfer_unguarded",
                         "ropa_not_current", "dpia_not_signed", "erasure_not_propagated"}
    assert {f["control"] for f in x["findings"]} == {"PRV-02", "PRV-04", "PRV-05"}
    assert x["contract_value_usd"] == 110000000.0
    assert "Offshore Payroll Processing Hub" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("dsar_sla_met", "dsar_sla_breached", "PRV-01"),
    ("identity_verified_intake", "identity_intake_unverified", "PRV-01"),
    ("dpa_current", "dpa_not_current", "PRV-02"),
    ("subprocessor_register_current", "subprocessor_register_not_current", "PRV-02"),
    ("cross_border_transfer_safeguards_active", "cross_border_transfer_unguarded", "PRV-02"),
    ("breach_playbook_72h_active", "breach_playbook_missing", "PRV-03"),
    ("ropa_art30_current", "ropa_not_current", "PRV-04"),
    ("dpia_risk_assessment_signed", "dpia_not_signed", "PRV-04"),
    ("retention_schedule_enforced", "retention_schedule_not_enforced", "PRV-05"),
    ("erasure_propagated_verified", "erasure_not_propagated", "PRV-05"),
    ("gpc_opt_out_honored", "gpc_opt_out_not_honored", "PRV-06"),
    ("cookie_consent_verified", "cookie_consent_unverified", "PRV-06"),
    ("sensitive_pi_limit_enforced", "sensitive_pi_limit_not_enforced", "PRV-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_overdue_dsar_backlog_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("BL-2", {"overdue_dsar_count": 2}), ("BL-0", {})]))
    x = _one(d, "BL-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"overdue_dsar_backlog"}
    assert "2 overdue DSAR" in x["findings"][0]["message"]
    assert _one(d, "BL-0")["status"] == "compliant"


def test_dsar_response_sla_by_jurisdiction(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("EU30", {"max_dsar_response_days": 30}),
        ("EU31", {"max_dsar_response_days": 31}),
        ("CA45", {"jurisdiction_scope": "us_ccpa_cpra", "max_dsar_response_days": 45}),
        ("CA46", {"jurisdiction_scope": "us_ccpa_cpra", "max_dsar_response_days": 46}),
        ("DUAL31", {"jurisdiction_scope": "dual_eu_us", "max_dsar_response_days": 31}),
    ]))
    assert _one(d, "EU30")["status"] == "compliant"
    assert _one(d, "CA45")["status"] == "compliant"
    for k in ("EU31", "DUAL31"):
        x = _one(d, k)
        assert x["status"] == "non_compliant" and _codes(x) == {"dsar_response_over_sla"}, k
        assert x["findings"][0]["clause_ref"] == "GDPR Art. 12"
    x = _one(d, "CA46")
    assert x["status"] == "non_compliant" and _codes(x) == {"dsar_response_over_sla"}
    assert x["findings"][0]["clause_ref"] == "CPRA section 1798.130"


def test_breach_drill_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D365", {"last_breach_drill_date": _ago(365)}),
        ("D366", {"last_breach_drill_date": _ago(366)}),
        ("MISSING", {"last_breach_drill_date": None}),
        ("BAD", {"last_breach_drill_date": "not-a-date"}),
    ]))
    assert _one(d, "D365")["status"] == "compliant" and _one(d, "D365")["stale_breach_drill"] is False
    for k in ("D366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_breach_drill"}, k
    assert _one(d, "MISSING")["breach_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D366")["breach_drill_age_days"] == 366
    assert d["summary"]["overall_status"] == "amber"


def test_privacy_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("V365", {"last_privacy_review_date": _ago(365)}),
        ("V366", {"last_privacy_review_date": _ago(366)}),
        ("MISSING", {"last_privacy_review_date": None}),
        ("BAD", {"last_privacy_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "V365")["status"] == "compliant" and _one(d, "V365")["stale_privacy_review"] is False
    for k in ("V366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_privacy_review"}, k
    assert _one(d, "V366")["privacy_review_age_days"] == 366


def test_invalid_jurisdiction_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"jurisdiction_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_jurisdiction_scope"}
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_jurisdiction_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"jurisdiction_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"jurisdiction_scope": "EU-GDPR"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["jurisdiction_scope"] == "eu_gdpr"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"dpa_current": 0, "last_breach_drill_date": None,
                   "last_privacy_review_date": None, "jurisdiction_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dpa_not_current", "stale_breach_drill", "stale_privacy_review", "invalid_jurisdiction_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    kw.update(overdue_dsar_count=None, max_dsar_response_days=None)
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["overdue_dsar_count"] == 0 and x["max_dsar_response_days"] == 0


def test_jurisdiction_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, jurisdiction_scope="eu_gdpr")) == ["PRV-A06", "PRV-A01"]
    d = _get(client, jurisdiction_scope="us_ccpa_cpra")
    assert _keys(d) == ["PRV-A05", "PRV-A03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["jurisdiction_scope"] == "us_ccpa_cpra"
    assert _keys(_get(client, jurisdiction_scope="EU GDPR")) == ["PRV-A06", "PRV-A01"]
    assert _get(client, jurisdiction_scope="dual_eu_us")["summary"]["total_records"] == 1
    assert _get(client, jurisdiction_scope="global_multinational")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PRV-A05", "PRV-A06"]
    assert _keys(_get(client, status="at_risk")) == ["PRV-A03", "PRV-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PRV-A01", "PRV-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", jurisdiction_scope="eu_gdpr")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", jurisdiction_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"jurisdiction_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, dpa_current=0)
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
    assert {f["program_code"] for f in d["findings"]} == {"PRV-A03", "PRV-A04", "PRV-A05", "PRV-A06"}
    assert d["findings"][0]["program_code"] == "PRV-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3050_govcon_gdpr_ccpa_cpra_privacy_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_gdpr_ccpa_cpra_privacy_audit)
    assert "FROM k_govcon_gdpr_ccpa_cpra_privacy_audits WHERE org_id = ?" in src
    assert "ensure_govcon_gdpr_ccpa_cpra_privacy_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_gdpr_ccpa_cpra_privacy_audit).lower()
    block += kcontracts.GOVCON_GDPR_CCPA_CPRA_PRIVACY_SCHEMA.lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
