"""Tests for v31.70 SOC 1 Type II (SSAE 18 / AT-C 320) ICFR & CSA STAR Level 2 Cloud Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3170_sc1_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3170_govcon_soc1_ssae18_csa_star_audits"

URL = "/api/v1/contracts/govcon-soc1-ssae18-csa-star-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_soc1_ssae18_csa_star_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "assurance_scope",
    "assurance_lead", "contract_value_usd", "soc1_type2_unqualified_cpa_opinion_current",
    "soc1_type2_audit_window_current", "icfr_financial_reporting_itgcs_current",
    "change_control_approvals_current", "billing_ledger_interface_reconciliation_current",
    "cuec_mapping_current", "subservice_org_monitoring_current", "csa_star_l2_registry_listing_current",
    "ccm_v4_control_matrix_mapping_current", "caiq_v4_questionnaire_published",
    "soc1_bridge_letter_issuance_current", "control_deviation_remediation_closure_evidenced",
    "cpa_firm_peer_review_verified", "icfr_control_owner_self_testing_current",
    "open_soc1_exceptions", "overdue_cuec_reviews",
    "last_soc1_report_date", "last_csa_star_listing_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_soc1_ssae18_csa_star_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "soc1_type2_unqualified_cpa_opinion_current", "soc1_type2_audit_window_current",
    "icfr_financial_reporting_itgcs_current", "change_control_approvals_current",
    "billing_ledger_interface_reconciliation_current", "cuec_mapping_current",
    "subservice_org_monitoring_current", "csa_star_l2_registry_listing_current",
    "ccm_v4_control_matrix_mapping_current", "caiq_v4_questionnaire_published",
    "soc1_bridge_letter_issuance_current", "control_deviation_remediation_closure_evidenced",
    "cpa_firm_peer_review_verified", "icfr_control_owner_self_testing_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_CLAUSE_REFS)
CONTROLS = ["SC1-01", "SC1-02", "SC1-03", "SC1-04", "SC1-05", "SC1-06"]
SCOPES = ["soc1_type2_payroll_icfr", "soc1_type2_billing_saas", "soc1_type2_claims_clearing",
          "csa_star_l2_cloud_iaas", "csa_star_l2_managed_erp"]
SEED_KEYS = ["SC1-S01", "SC1-S02", "SC1-S03", "SC1-S04", "SC1-S05", "SC1-S06"]
SEVERITY_SORTED = ["SC1-S05", "SC1-S06", "SC1-S03", "SC1-S04", "SC1-S01", "SC1-S02"]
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
    kcontracts.ensure_govcon_soc1_ssae18_csa_star_audits_table()
    c.execute("DELETE FROM k_govcon_soc1_ssae18_csa_star_audits")


def _row(c, key, **kw):
    # Default: healthy SOC 1 Type II payroll ICFR assurance program, every SC1-01..SC1-06 control
    # in place, no open SOC 1 exceptions, no overdue CUEC reviews, SOC 1 report 90 days ago,
    # CSA STAR listing 60 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Assurance Program",
        business_unit="Test Assurance Unit", assurance_scope="soc1_type2_payroll_icfr",
        assurance_lead="Test Assurance Lead", contract_value_usd=1000000.0,
        soc1_type2_unqualified_cpa_opinion_current=1, soc1_type2_audit_window_current=1,
        icfr_financial_reporting_itgcs_current=1, change_control_approvals_current=1,
        billing_ledger_interface_reconciliation_current=1, cuec_mapping_current=1,
        subservice_org_monitoring_current=1, csa_star_l2_registry_listing_current=1,
        ccm_v4_control_matrix_mapping_current=1, caiq_v4_questionnaire_published=1,
        soc1_bridge_letter_issuance_current=1, control_deviation_remediation_closure_evidenced=1,
        cpa_firm_peer_review_verified=1, icfr_control_owner_self_testing_current=1,
        open_soc1_exceptions=0, overdue_cuec_reviews=0,
        last_soc1_report_date=_ago(90), last_csa_star_listing_date=_ago(60),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3170_sc1", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_soc1_ssae18_csa_star_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_soc1_ssae18_csa_star_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_soc1_ssae18_csa_star_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_soc1_ssae18_csa_star_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_soc1_exceptions", "overdue_cuec_reviews", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "assurance_scope",
                    "assurance_lead", "contract_value_usd", "open_soc1_exceptions", "overdue_cuec_reviews"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_soc1_report_date", "last_csa_star_listing_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_soc1_ssae18_csa_star_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_soc1_ssae18_csa_star_audits")
    kcontracts.ensure_govcon_soc1_ssae18_csa_star_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_soc1_ssae18_csa_star_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_soc1_ssae18_csa_star_audits_table()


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
    assert d["filters"] == {"assurance_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "SSAE 18 / AT-C 320" in controls[0][1]
    assert "SOC 1 Type II Unqualified CPA Opinion" in controls[0][1]
    assert "12-Month Audit Window Currency" in controls[0][1]
    assert controls[0][2] == "SSAE 18 AT-C 320"
    assert "ICFR Financial-Reporting ITGCs" in controls[1][1]
    assert "Change-Control Approvals" in controls[1][1]
    assert "Automated Billing/Ledger Interface Reconciliation" in controls[1][1]
    assert controls[1][2] == "SOC 1 Type II"
    assert "Complementary User Entity Controls (CUEC) Mapping" in controls[2][1]
    assert "Subservice-Org Carve-Out / Inclusive Monitoring" in controls[2][1]
    assert controls[2][2] == "ICFR"
    assert "CSA STAR Level 2 Registry Listing" in controls[3][1]
    assert "CCM v4 Control Matrix Mapping" in controls[3][1]
    assert "CAIQ v4 Questionnaire Publication" in controls[3][1]
    assert controls[3][2] == "CSA STAR Level 2"
    assert "SOC 1 Bridge-Letter Issuance for Gap Periods" in controls[4][1]
    assert "Control-Deviation Remediation Closure Evidence" in controls[4][1]
    assert controls[4][2] == "SOC 1 Type II"
    assert "Independent CPA Firm Peer-Review Verification" in controls[5][1]
    assert "Semi-Annual ICFR Control-Owner Self-Testing" in controls[5][1]
    assert controls[5][2] == "ICFR"
    assert tuple(kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_SOC1_REPORT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_CSA_STAR_LISTING_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, assurance_scope, contract_value_usd "
                         "FROM k_govcon_soc1_ssae18_csa_star_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["soc1_type2_payroll_icfr", "soc1_type2_billing_saas",
                                    "soc1_type2_claims_clearing", "csa_star_l2_cloud_iaas",
                                    "csa_star_l2_managed_erp", "soc1_type2_billing_saas"]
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
    assert sm["at_risk_value_usd"] == 535000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 150000000.0]
    assert sorted(by["non_compliant"]) == [120000000.0, 140000000.0]
    assert sum(by["compliant"]) == 415000000.0
    assert sum(by["at_risk"]) == 275000000.0
    assert sum(by["non_compliant"]) == 260000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 535000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["SC1-01"]["failing_count"] == 2 and roll["SC1-01"]["at_risk_count"] == 1
    assert roll["SC1-02"]["failing_count"] == 1 and roll["SC1-02"]["at_risk_count"] == 0
    assert roll["SC1-03"]["failing_count"] == 1 and roll["SC1-03"]["at_risk_count"] == 0
    assert roll["SC1-04"]["failing_count"] == 1 and roll["SC1-04"]["at_risk_count"] == 1
    assert roll["SC1-05"]["failing_count"] == 1 and roll["SC1-05"]["at_risk_count"] == 0
    assert roll["SC1-06"]["failing_count"] == 1 and roll["SC1-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SC1-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["assurance_scope"] == "soc1_type2_payroll_icfr"
    assert a["soc1_report_age_days"] == 90 and a["csa_star_listing_age_days"] == 60
    assert a["open_soc1_exceptions"] == 0 and a["overdue_cuec_reviews"] == 0
    assert a["contract_value_usd"] == 225000000.0
    assert "Enterprise Payroll SaaS Platform" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SC1-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["assurance_scope"] == "soc1_type2_billing_saas"
    assert b["soc1_report_age_days"] == 120 and b["csa_star_listing_age_days"] == 90
    assert b["contract_value_usd"] == 190000000.0
    assert "Subscription Revenue Platform" in b["program_name"]


def test_seeded_at_risk_stale_soc1_report(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SC1-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_soc1_report"}
    assert x["findings"][0]["clause_ref"] == "SOC 1 Type II"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SC1-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["assurance_scope"] == "soc1_type2_claims_clearing"
    assert x["soc1_report_age_days"] == 400 and x["stale_soc1_report"] is True
    assert x["stale_csa_star_listing"] is False
    assert x["control_results"]["SC1-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_at_risk_stale_csa_star_listing(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SC1-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_csa_star_listing"}
    assert x["findings"][0]["clause_ref"] == "CSA STAR Level 2"
    assert x["findings"][0]["control"] == "SC1-04"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["assurance_scope"] == "csa_star_l2_cloud_iaas"
    assert x["csa_star_listing_age_days"] == 400 and x["stale_csa_star_listing"] is True
    assert x["stale_soc1_report"] is False
    assert x["control_results"]["SC1-04"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_soc1_opinion_and_bridge_letter(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SC1-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"soc1_type2_unqualified_cpa_opinion_not_current", "soc1_type2_audit_window_not_current",
                         "soc1_bridge_letter_issuance_not_current",
                         "control_deviation_remediation_closure_not_evidenced"}
    assert x["assurance_scope"] == "csa_star_l2_managed_erp"
    assert x["control_results"]["SC1-01"] == "fail"
    assert x["control_results"]["SC1-05"] == "fail"
    assert x["control_results"]["SC1-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["contract_value_usd"] == 140000000.0
    assert "Managed ERP Financials Platform" in x["program_name"]


def test_seeded_non_compliant_icfr_and_csa_star_controls(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SC1-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"open_soc1_exceptions_present",
                         "icfr_financial_reporting_itgcs_not_current", "change_control_approvals_not_current",
                         "billing_ledger_interface_reconciliation_not_current",
                         "cuec_mapping_not_current", "subservice_org_monitoring_not_current",
                         "overdue_cuec_reviews_present",
                         "csa_star_l2_registry_listing_not_current", "ccm_v4_control_matrix_mapping_not_current",
                         "caiq_v4_questionnaire_not_published",
                         "cpa_firm_peer_review_not_verified", "icfr_control_owner_self_testing_not_current"}
    assert {f["control"] for f in x["findings"]} == {"SC1-01", "SC1-02", "SC1-03", "SC1-04", "SC1-06"}
    assert x["open_soc1_exceptions"] == 3 and x["overdue_cuec_reviews"] == 2
    assert "3 open SOC 1" in next(f["message"] for f in x["findings"] if f["code"] == "open_soc1_exceptions_present")
    assert "2 overdue" in next(
        f["message"] for f in x["findings"] if f["code"] == "overdue_cuec_reviews_present")
    assert x["assurance_scope"] == "soc1_type2_billing_saas"
    assert x["contract_value_usd"] == 120000000.0
    assert "Health Plan Premium Billing Platform" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("soc1_type2_unqualified_cpa_opinion_current", "soc1_type2_unqualified_cpa_opinion_not_current", "SC1-01"),
    ("soc1_type2_audit_window_current", "soc1_type2_audit_window_not_current", "SC1-01"),
    ("icfr_financial_reporting_itgcs_current", "icfr_financial_reporting_itgcs_not_current", "SC1-02"),
    ("change_control_approvals_current", "change_control_approvals_not_current", "SC1-02"),
    ("billing_ledger_interface_reconciliation_current", "billing_ledger_interface_reconciliation_not_current", "SC1-02"),
    ("cuec_mapping_current", "cuec_mapping_not_current", "SC1-03"),
    ("subservice_org_monitoring_current", "subservice_org_monitoring_not_current", "SC1-03"),
    ("csa_star_l2_registry_listing_current", "csa_star_l2_registry_listing_not_current", "SC1-04"),
    ("ccm_v4_control_matrix_mapping_current", "ccm_v4_control_matrix_mapping_not_current", "SC1-04"),
    ("caiq_v4_questionnaire_published", "caiq_v4_questionnaire_not_published", "SC1-04"),
    ("soc1_bridge_letter_issuance_current", "soc1_bridge_letter_issuance_not_current", "SC1-05"),
    ("control_deviation_remediation_closure_evidenced", "control_deviation_remediation_closure_not_evidenced", "SC1-05"),
    ("cpa_firm_peer_review_verified", "cpa_firm_peer_review_not_verified", "SC1-06"),
    ("icfr_control_owner_self_testing_current", "icfr_control_owner_self_testing_not_current", "SC1-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("exceptions,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_open_soc1_exceptions_threshold(monkeypatch, exceptions, expected):
    d = _get(_custom(monkeypatch, [("EXC", {"open_soc1_exceptions": exceptions})]))
    x = _one(d, "EXC")
    assert x["status"] == expected
    assert x["open_soc1_exceptions"] == exceptions
    if expected == "non_compliant":
        assert _codes(x) == {"open_soc1_exceptions_present"}
        assert x["findings"][0]["control"] == "SC1-01"
        assert x["control_results"]["SC1-01"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("reviews,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_overdue_cuec_reviews_threshold(monkeypatch, reviews, expected):
    d = _get(_custom(monkeypatch, [("CUEC", {"overdue_cuec_reviews": reviews})]))
    x = _one(d, "CUEC")
    assert x["status"] == expected
    assert x["overdue_cuec_reviews"] == reviews
    if expected == "non_compliant":
        assert _codes(x) == {"overdue_cuec_reviews_present"}
        assert x["findings"][0]["control"] == "SC1-03"
        assert x["control_results"]["SC1-03"] == "fail"
    else:
        assert x["findings"] == []


def test_soc1_report_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("R365", {"last_soc1_report_date": _ago(365)}),
        ("R366", {"last_soc1_report_date": _ago(366)}),
        ("MISSING", {"last_soc1_report_date": None}),
        ("BAD", {"last_soc1_report_date": "not-a-date"}),
    ]))
    assert _one(d, "R365")["status"] == "compliant" and _one(d, "R365")["stale_soc1_report"] is False
    for k in ("R366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_soc1_report"}, k
    assert _one(d, "MISSING")["soc1_report_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "R366")["soc1_report_age_days"] == 366
    assert _one(d, "R366")["control_results"]["SC1-01"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_csa_star_listing_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("L365", {"last_csa_star_listing_date": _ago(365)}),
        ("L366", {"last_csa_star_listing_date": _ago(366)}),
        ("MISSING", {"last_csa_star_listing_date": None}),
        ("BAD", {"last_csa_star_listing_date": "2026-13-01"}),
    ]))
    assert _one(d, "L365")["status"] == "compliant" and _one(d, "L365")["stale_csa_star_listing"] is False
    for k in ("L366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_csa_star_listing"}, k
    assert _one(d, "L366")["csa_star_listing_age_days"] == 366
    assert _one(d, "L366")["control_results"]["SC1-04"] == "at_risk"


def test_invalid_assurance_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"assurance_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_assurance_scope"}
    assert x["control_results"]["SC1-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_assurance_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"assurance_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"assurance_scope": "SOC1-Type2-Payroll-ICFR"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["assurance_scope"] == "soc1_type2_payroll_icfr"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"assurance_scope": "CSA STAR L2 Managed ERP"})]))
    assert _one(d2, "SCOPE-ALT2")["assurance_scope"] == "csa_star_l2_managed_erp"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cuec_mapping_current": 0, "last_soc1_report_date": None,
                   "last_csa_star_listing_date": None, "assurance_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cuec_mapping_not_current", "stale_soc1_report",
                         "stale_csa_star_listing", "invalid_assurance_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_soc1_exceptions"] == 0 and x["overdue_cuec_reviews"] == 0


def test_assurance_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, assurance_scope="soc1_type2_billing_saas")) == ["SC1-S06", "SC1-S02"]
    d = _get(client, assurance_scope="soc1_type2_claims_clearing")
    assert _keys(d) == ["SC1-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["assurance_scope"] == "soc1_type2_claims_clearing"
    assert _keys(_get(client, assurance_scope="SOC1-Type2-Billing-SaaS")) == ["SC1-S06", "SC1-S02"]
    assert _get(client, assurance_scope="soc1_type2_payroll_icfr")["summary"]["total_records"] == 1
    assert _get(client, assurance_scope="csa_star_l2_cloud_iaas")["summary"]["total_records"] == 1
    assert _get(client, assurance_scope="csa_star_l2_managed_erp")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SC1-S05", "SC1-S06"]
    assert _keys(_get(client, status="at_risk")) == ["SC1-S03", "SC1-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SC1-S01", "SC1-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", assurance_scope="soc1_type2_billing_saas")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", assurance_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"assurance_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, open_soc1_exceptions=1)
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
    d = kcontracts.build_govcon_soc1_ssae18_csa_star_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"SC1-S03", "SC1-S04", "SC1-S05", "SC1-S06"}
    assert d["findings"][0]["program_code"] == "SC1-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("SSAE 18 AT-C 320", "SOC 1 Type II", "ICFR", "CSA STAR Level 2", "CCM v4", "CAIQ v4"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3170_govcon_soc1_ssae18_csa_star_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_soc1_ssae18_csa_star_audit)
    assert "FROM k_govcon_soc1_ssae18_csa_star_audits WHERE org_id = ?" in src
    assert "ensure_govcon_soc1_ssae18_csa_star_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_soc1_ssae18_csa_star_audit).lower()
    block += kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_SOC1_SSAE18_CSA_STAR_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
