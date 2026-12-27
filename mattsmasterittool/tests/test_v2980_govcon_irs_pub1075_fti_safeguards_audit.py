"""Tests for v29.80 GovCon IRS Publication 1075 (FTI) Safeguards & State Revenue/Benefits Contractor Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2980_fti_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_irs_pub1075_fti_safeguards_audits"

URL = "/api/v1/contracts/govcon-irs-pub1075-fti-safeguards-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_irs_pub1075_fti_safeguards_audits"
COLUMNS = (
    "id", "org_id", "program_key", "contract_id", "program_name", "agency_function",
    "exhibit_7_clause_flowdown", "fti_segregated_and_encrypted", "background_check_10yr_current",
    "offshore_access_prohibited", "last_annual_ssr_filing_date", "last_internal_inspection_date",
    "unreported_24h_fti_disclosures", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_irs_pub1075_fti_safeguards_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant", "at_risk", "non_compliant", "missing_exhibit_7_count",
    "missing_fti_encryption_count", "missing_10yr_bg_count", "offshore_violation_count",
    "stale_ssr_filing_count", "stale_inspection_count", "total_unreported_fti_disclosures",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
S = "\u00a7"
REF_EX7 = "Pub 1075 Exhibit 7"
REF_ENC = "Pub 1075 " + S + "2.B"
REF_BG = "Pub 1075 " + S + "2.C.2"
REF_OFF = "Pub 1075 " + S + "2.E.3"
REF_SSR = "Pub 1075 " + S + "2.D.1"
REF_INSP = "Pub 1075 " + S + "2.D.4"
REF_DISC = "Pub 1075 " + S + "2.E.6"
CLAUSE_REFS = [REF_EX7, REF_ENC, REF_BG, REF_OFF, REF_SSR, REF_INSP, REF_DISC]
FUNCTIONS = ["state_tax_revenue", "child_support_enforcement", "human_services_benefits",
             "workforce_unemployment", "higher_ed_aid_match"]
SEED_KEYS = ["FTI-01", "FTI-02", "FTI-03", "FTI-04", "FTI-05", "FTI-06"]
SEVERITY_SORTED = ["FTI-05", "FTI-06", "FTI-03", "FTI-04", "FTI-01", "FTI-02"]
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
    kcontracts.ensure_govcon_irs_pub1075_fti_safeguards_audits_table()
    c.execute("DELETE FROM k_govcon_irs_pub1075_fti_safeguards_audits")


def _row(c, key, **kw):
    # Default: healthy state tax revenue program, Exhibit 7 flowed down, FTI segregated and encrypted,
    # 10-year background checks current, offshore access prohibited, SSR filing 30 days ago,
    # internal inspection 60 days ago, no unreported FTI disclosures, 1,000,000 USD.
    row = dict(
        org_id=1, program_key=key, contract_id=None, program_name="Test FTI Program",
        agency_function="state_tax_revenue", exhibit_7_clause_flowdown=1, fti_segregated_and_encrypted=1,
        background_check_10yr_current=1, offshore_access_prohibited=1, last_annual_ssr_filing_date=_ago(30),
        last_internal_inspection_date=_ago(60), unreported_24h_fti_disclosures=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["programs"] if x["program_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["program_key"] for x in d["programs"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2980_fti", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_irs_pub1075_fti_safeguards_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_irs_pub1075_fti_safeguards_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_irs_pub1075_fti_safeguards_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("exhibit_7_clause_flowdown", "fti_segregated_and_encrypted", "background_check_10yr_current",
                    "offshore_access_prohibited"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_24h_fti_disclosures"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_key", "program_name", "agency_function"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_irs_pub1075_fti_safeguards_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_irs_pub1075_fti_safeguards_audits")
    kcontracts.ensure_govcon_irs_pub1075_fti_safeguards_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_irs_pub1075_fti_safeguards_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_irs_pub1075_fti_safeguards_audits_table()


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
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"agency_function": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "programs", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_key, agency_function, contract_value_usd "
                         "FROM k_govcon_irs_pub1075_fti_safeguards_audits WHERE org_id=1 ORDER BY program_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["state_tax_revenue", "child_support_enforcement", "human_services_benefits",
                                    "workforce_unemployment", "higher_ed_aid_match", "state_tax_revenue"]
    assert sum(r[2] for r in rows) == 700000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_programs"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_exhibit_7_count"] == 1
    assert sm["missing_fti_encryption_count"] == 1
    assert sm["missing_10yr_bg_count"] == 1
    assert sm["offshore_violation_count"] == 1
    assert sm["stale_ssr_filing_count"] == 1
    assert sm["stale_inspection_count"] == 1
    assert sm["total_unreported_fti_disclosures"] == 2
    assert sm["total_contract_value_usd"] == 700000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 400000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_fti01_revenue_tax_core_and_fti02_child_support(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "FTI-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["agency_function"] == "state_tax_revenue" and a["exhibit_7_clause_flowdown"] == 1
    assert a["ssr_filing_age_days"] == 120 and a["internal_inspection_age_days"] == 90
    assert a["contract_value_usd"] == 165000000.0
    assert "State Department of Revenue Modernized Tax Core" in a["program_name"]
    b = _one(d, "FTI-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["agency_function"] == "child_support_enforcement"
    assert b["ssr_filing_age_days"] == 140 and b["internal_inspection_age_days"] == 110
    assert b["background_check_10yr_current"] == 1 and b["contract_value_usd"] == 135000000.0
    assert "Interstate Child-Support Enforcement Portal" in b["program_name"]


def test_seeded_at_risk_fti03_stale_ssr_filing_benefits_engine(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FTI-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ssr_filing"}
    assert x["findings"][0]["clause_ref"] == REF_SSR
    assert x["findings"][0]["severity"] == "medium"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["agency_function"] == "human_services_benefits"
    assert x["ssr_filing_age_days"] == 410 and x["stale_ssr_filing"] is True
    assert x["stale_inspection"] is False
    assert "State Integrated Eligibility & Benefits Engine" in x["program_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_at_risk_fti04_stale_inspection_unemployment_hub(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FTI-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_inspection"}
    assert x["findings"][0]["clause_ref"] == REF_INSP
    assert "395 days ago" in x["findings"][0]["message"]
    assert x["agency_function"] == "workforce_unemployment"
    assert x["internal_inspection_age_days"] == 395 and x["stale_inspection"] is True
    assert x["stale_ssr_filing"] is False
    assert "State Unemployment Insurance Wage-Match Hub" in x["program_name"]
    assert x["contract_value_usd"] == 85000000.0


def test_seeded_non_compliant_fti05_missing_exhibit_7_and_10yr_bg(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FTI-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_exhibit_7", "missing_10yr_bg"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_EX7, REF_BG}
    assert x["exhibit_7_clause_flowdown"] == 0 and x["background_check_10yr_current"] == 0
    assert x["fti_segregated_and_encrypted"] == 1 and x["offshore_access_prohibited"] == 1
    assert x["agency_function"] == "higher_ed_aid_match"
    assert x["internal_inspection_age_days"] == 85 and x["contract_value_usd"] == 105000000.0
    assert "State Student Grant Income Verification" in x["program_name"]


def test_seeded_non_compliant_fti06_encryption_offshore_and_disclosures(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FTI-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_fti_encryption", "offshore_violation", "unreported_fti_disclosures"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_ENC, REF_OFF, REF_DISC}
    assert x["fti_segregated_and_encrypted"] == 0 and x["offshore_access_prohibited"] == 0
    assert x["unreported_24h_fti_disclosures"] == 2 and x["exhibit_7_clause_flowdown"] == 1
    assert x["agency_function"] == "state_tax_revenue"
    assert x["ssr_filing_age_days"] == 130 and x["contract_value_usd"] == 115000000.0
    assert "Legacy Tax Collections & Call-Center Cloud" in x["program_name"]


def test_missing_exhibit_7_flowdown_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("EX7-BAD", {"exhibit_7_clause_flowdown": 0}), ("EX7-OK", {})]))
    x = _one(d, "EX7-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_exhibit_7"}
    assert x["findings"][0]["clause_ref"] == REF_EX7
    assert x["findings"][0]["severity"] == "high"
    assert "Exhibit 7" in x["findings"][0]["message"]
    assert _one(d, "EX7-OK")["status"] == "compliant"
    assert d["summary"]["missing_exhibit_7_count"] == 1


def test_missing_fti_segregation_and_encryption_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("ENC-BAD", {"fti_segregated_and_encrypted": 0,
                                                "agency_function": "child_support_enforcement"}),
                                   ("ENC-OK", {})]))
    x = _one(d, "ENC-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_fti_encryption"}
    assert x["findings"][0]["clause_ref"] == REF_ENC
    assert "FIPS 140-3" in x["findings"][0]["message"]
    assert _one(d, "ENC-OK")["status"] == "compliant"
    assert d["summary"]["missing_fti_encryption_count"] == 1


def test_missing_10yr_background_checks_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("BG-BAD", {"background_check_10yr_current": 0,
                                               "agency_function": "higher_ed_aid_match"}),
                                   ("BG-OK", {})]))
    x = _one(d, "BG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_10yr_bg"}
    assert x["findings"][0]["clause_ref"] == REF_BG
    assert "10-year" in x["findings"][0]["message"]
    assert _one(d, "BG-OK")["status"] == "compliant"
    assert d["summary"]["missing_10yr_bg_count"] == 1


def test_offshore_access_not_prohibited_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("OFF-BAD", {"offshore_access_prohibited": 0}), ("OFF-OK", {})]))
    x = _one(d, "OFF-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"offshore_violation"}
    assert x["findings"][0]["clause_ref"] == REF_OFF
    assert "offshore" in x["findings"][0]["message"]
    assert _one(d, "OFF-OK")["status"] == "compliant"
    assert d["summary"]["offshore_violation_count"] == 1


def test_unreported_24h_fti_disclosures_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("DISC-1", {"unreported_24h_fti_disclosures": 1}),
        ("DISC-3", {"unreported_24h_fti_disclosures": 3, "agency_function": "workforce_unemployment"}),
        ("DISC-0", {}),
    ]))
    x = _one(d, "DISC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_fti_disclosures"}
    assert "1 unauthorized FTI disclosure(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_DISC
    y = _one(d, "DISC-3")
    assert y["status"] == "non_compliant" and y["unreported_24h_fti_disclosures"] == 3
    assert _one(d, "DISC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_fti_disclosures"] == 4


def test_ssr_filing_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S365", {"last_annual_ssr_filing_date": _ago(365)}),
        ("S366", {"last_annual_ssr_filing_date": _ago(366)}),
        ("MISSING", {"last_annual_ssr_filing_date": None}),
        ("BAD", {"last_annual_ssr_filing_date": "2026-13-01"}),
    ]))
    assert _one(d, "S365")["status"] == "compliant" and _one(d, "S365")["stale_ssr_filing"] is False
    for k in ("S366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ssr_filing"}, k
        assert x["findings"][0]["clause_ref"] == REF_SSR
    assert _one(d, "MISSING")["ssr_filing_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S366")["ssr_filing_age_days"] == 366
    assert d["summary"]["stale_ssr_filing_count"] == 3


def test_internal_inspection_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("I365", {"last_internal_inspection_date": _ago(365)}),
        ("I366", {"last_internal_inspection_date": _ago(366)}),
        ("MISSING", {"last_internal_inspection_date": None}),
        ("BAD", {"last_internal_inspection_date": "not-a-date"}),
    ]))
    assert _one(d, "I365")["status"] == "compliant" and _one(d, "I365")["stale_inspection"] is False
    for k in ("I366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_inspection"}, k
        assert x["findings"][0]["clause_ref"] == REF_INSP
    assert _one(d, "MISSING")["internal_inspection_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "I366")["internal_inspection_age_days"] == 366
    assert d["summary"]["stale_inspection_count"] == 3


def test_invalid_agency_function_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("FN-BAD", {"agency_function": "shadow_unknown"}), ("FN-OK", {})]))
    x = _one(d, "FN-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_agency_function"}
    assert _one(d, "FN-OK")["status"] == "compliant"


def test_all_recognized_agency_functions_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"FN-{i}", {"agency_function": m}) for i, m in enumerate(FUNCTIONS)]
                     + [("FN-ALT", {"agency_function": "State-Tax Revenue"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_programs"] == 6
    assert _one(d, "FN-ALT")["agency_function"] == "state_tax_revenue"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"exhibit_7_clause_flowdown": 0, "last_internal_inspection_date": None,
                   "last_annual_ssr_filing_date": None, "agency_function": "function_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_exhibit_7", "stale_inspection", "stale_ssr_filing", "invalid_agency_function"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"exhibit_7_clause_flowdown": None, "fti_segregated_and_encrypted": None,
                   "background_check_10yr_current": None, "offshore_access_prohibited": None,
                   "unreported_24h_fti_disclosures": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["exhibit_7_clause_flowdown"] == 1 and x["fti_segregated_and_encrypted"] == 1
    assert x["background_check_10yr_current"] == 1 and x["offshore_access_prohibited"] == 1
    assert x["unreported_24h_fti_disclosures"] == 0


def test_agency_function_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, agency_function="state_tax_revenue")) == ["FTI-06", "FTI-01"]
    d = _get(client, agency_function="child_support_enforcement")
    assert _keys(d) == ["FTI-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["filters"]["agency_function"] == "child_support_enforcement"
    assert _keys(_get(client, agency_function="Human-Services Benefits")) == ["FTI-03"]
    assert _get(client, agency_function="higher_ed_aid_match")["summary"]["total_programs"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["FTI-05", "FTI-06"]
    assert _keys(_get(client, status="at_risk")) == ["FTI-03", "FTI-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["FTI-01", "FTI-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", agency_function="state_tax_revenue")["summary"]["total_programs"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", agency_function="function_9")
    assert d["summary"]["total_programs"] == 6
    assert d["filters"] == {"agency_function": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, exhibit_7_clause_flowdown=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_programs"] == 0


def test_missing_org_claim_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"client_id": "test", "scopes": [scope]})
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["summary"]["total_programs"] == 0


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
        assert set(f) == {"code", "severity", "program_key", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["program_key"] for f in d["findings"]} == {"FTI-03", "FTI-04", "FTI-05", "FTI-06"}
    assert d["findings"][0]["program_key"] == "FTI-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2980_govcon_irs_pub1075_fti_safeguards_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_irs_pub1075_fti_safeguards_audit)
    assert "FROM k_govcon_irs_pub1075_fti_safeguards_audits WHERE org_id = ?" in src
    assert "ensure_govcon_irs_pub1075_fti_safeguards_audits_table()" not in src
