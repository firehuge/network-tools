"""Tests for v29.40 GovCon FERPA (34 CFR Part 99) & GLBA Safeguards Rule (16 CFR Part 314) Higher-Ed & Financial-Services Data-Protection Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2940_fgl_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_ferpa_glba_safeguards_audits"

URL = "/api/v1/contracts/govcon-ferpa-glba-safeguards-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_ferpa_glba_safeguards_audits"
COLUMNS = (
    "id", "org_id", "program_key", "contract_id", "program_name", "sector_type",
    "qualified_individual_named", "data_encrypted_transit_rest", "mfa_enforced_all_access", "ferpa_school_official_dpa",
    "last_annual_board_report_date", "last_semiannual_vuln_scan_date", "unreported_ftc_30d_breaches",
    "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_ferpa_glba_safeguards_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant", "at_risk", "non_compliant", "missing_qualified_individual_count",
    "unencrypted_data_count", "missing_mfa_count", "missing_ferpa_dpa_count", "stale_board_report_count",
    "stale_vuln_scan_count", "total_unreported_ftc_breaches", "total_contract_value_usd",
    "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["16 CFR 314.4(a)", "16 CFR 314.4(c)(3)", "16 CFR 314.4(c)(5)", "16 CFR 314.4(d)(2)",
               "16 CFR 314.4(i)", "16 CFR 314.4(j)", "34 CFR 99.31(a)(1)"]
SECTORS = ["higher_ed_sis", "title_iv_financial_aid", "non_bank_lender", "fintech_servicer", "edtech_school_official"]
SEED_KEYS = ["FGL-01", "FGL-02", "FGL-03", "FGL-04", "FGL-05", "FGL-06"]
SEVERITY_SORTED = ["FGL-05", "FGL-06", "FGL-03", "FGL-04", "FGL-01", "FGL-02"]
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
    kcontracts.ensure_govcon_ferpa_glba_safeguards_audits_table()
    c.execute("DELETE FROM k_govcon_ferpa_glba_safeguards_audits")


def _row(c, key, **kw):
    # Default: healthy Title IV financial aid program, Qualified Individual named, data encrypted in transit and at
    # rest, MFA enforced for all access, FERPA school-official DPA in place, board report 60 days ago, vulnerability
    # scan 30 days ago, no unreported FTC breaches, 1,000,000 USD.
    row = dict(
        org_id=1, program_key=key, contract_id=None, program_name="Test Student Aid Data Program",
        sector_type="title_iv_financial_aid", qualified_individual_named=1, data_encrypted_transit_rest=1,
        mfa_enforced_all_access=1, ferpa_school_official_dpa=1, last_annual_board_report_date=_ago(60),
        last_semiannual_vuln_scan_date=_ago(30), unreported_ftc_30d_breaches=0, contract_value_usd=1000000.0, notes="",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2940_fgl", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_ferpa_glba_safeguards_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_ferpa_glba_safeguards_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_ferpa_glba_safeguards_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("qualified_individual_named", "data_encrypted_transit_rest", "mfa_enforced_all_access",
                    "ferpa_school_official_dpa"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_ftc_30d_breaches"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_key", "program_name", "sector_type"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_ferpa_glba_safeguards_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_ferpa_glba_safeguards_audits")
    kcontracts.ensure_govcon_ferpa_glba_safeguards_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_ferpa_glba_safeguards_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_ferpa_glba_safeguards_audits_table()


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
    assert d["filters"] == {"sector_type": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "programs", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_key, sector_type, contract_value_usd "
                         "FROM k_govcon_ferpa_glba_safeguards_audits WHERE org_id=1 ORDER BY program_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["title_iv_financial_aid", "non_bank_lender", "higher_ed_sis", "fintech_servicer",
                                    "edtech_school_official", "fintech_servicer"]
    assert sum(r[2] for r in rows) == 650000000.0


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
    assert sm["missing_qualified_individual_count"] == 1
    assert sm["unencrypted_data_count"] == 1
    assert sm["missing_mfa_count"] == 1
    assert sm["missing_ferpa_dpa_count"] == 1
    assert sm["stale_board_report_count"] == 1
    assert sm["stale_vuln_scan_count"] == 1
    assert sm["total_unreported_ftc_breaches"] == 2
    assert sm["total_contract_value_usd"] == 650000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 385000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_fgl01_title_iv_and_fgl02_mortgage_servicing(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "FGL-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["sector_type"] == "title_iv_financial_aid" and a["qualified_individual_named"] == 1
    assert a["board_report_age_days"] == 110 and a["vuln_scan_age_days"] == 60
    assert a["contract_value_usd"] == 140000000.0
    assert "Title IV Financial Aid Platform" in a["program_name"]
    b = _one(d, "FGL-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["sector_type"] == "non_bank_lender" and b["board_report_age_days"] == 150 and b["vuln_scan_age_days"] == 90
    assert b["data_encrypted_transit_rest"] == 1 and b["contract_value_usd"] == 125000000.0
    assert "Mortgage & Loan Servicing Cloud" in b["program_name"]


def test_seeded_at_risk_fgl03_stale_vuln_scan_student_information_system(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FGL-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_vuln_scan"}
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(d)(2)"
    assert x["findings"][0]["severity"] == "medium"
    assert "210 days ago" in x["findings"][0]["message"]
    assert x["sector_type"] == "higher_ed_sis"
    assert x["vuln_scan_age_days"] == 210 and x["stale_vuln_scan"] is True and x["stale_board_report"] is False
    assert "Student Information System" in x["program_name"]
    assert x["contract_value_usd"] == 80000000.0


def test_seeded_at_risk_fgl04_stale_board_report_fintech_portal(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FGL-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_board_report"}
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(i)"
    assert x["sector_type"] == "fintech_servicer"
    assert x["board_report_age_days"] == 400 and x["stale_board_report"] is True and x["stale_vuln_scan"] is False
    assert "Fintech Portal" in x["program_name"]
    assert x["contract_value_usd"] == 90000000.0


def test_seeded_non_compliant_fgl05_missing_qi_and_ferpa_dpa(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FGL-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_qualified_individual", "missing_ferpa_dpa"}
    assert {f["clause_ref"] for f in x["findings"]} == {"16 CFR 314.4(a)", "34 CFR 99.31(a)(1)"}
    assert x["qualified_individual_named"] == 0 and x["ferpa_school_official_dpa"] == 0
    assert x["data_encrypted_transit_rest"] == 1 and x["mfa_enforced_all_access"] == 1
    assert x["sector_type"] == "edtech_school_official"
    assert x["board_report_age_days"] == 100 and x["contract_value_usd"] == 105000000.0
    assert "LMS Analytics Suite" in x["program_name"]


def test_seeded_non_compliant_fgl06_encryption_mfa_and_ftc_breaches(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "FGL-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unencrypted_data", "missing_mfa", "unreported_ftc_30d_breaches"}
    assert {f["clause_ref"] for f in x["findings"]} == {
        "16 CFR 314.4(c)(3)", "16 CFR 314.4(c)(5)", "16 CFR 314.4(j)"}
    assert x["data_encrypted_transit_rest"] == 0 and x["mfa_enforced_all_access"] == 0
    assert x["unreported_ftc_30d_breaches"] == 2 and x["qualified_individual_named"] == 1
    assert x["sector_type"] == "fintech_servicer"
    assert x["vuln_scan_age_days"] == 55 and x["contract_value_usd"] == 110000000.0
    assert "Collections Servicer" in x["program_name"]


def test_missing_qualified_individual_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("QI-BAD", {"qualified_individual_named": 0}), ("QI-OK", {})]))
    x = _one(d, "QI-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_qualified_individual"}
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(a)"
    assert x["findings"][0]["severity"] == "high"
    assert "Qualified Individual" in x["findings"][0]["message"]
    assert _one(d, "QI-OK")["status"] == "compliant"
    assert d["summary"]["missing_qualified_individual_count"] == 1


def test_unencrypted_data_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("ENC-BAD", {"data_encrypted_transit_rest": 0, "sector_type": "higher_ed_sis"}),
                                   ("ENC-OK", {})]))
    x = _one(d, "ENC-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unencrypted_data"}
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(c)(3)"
    assert "encrypted" in x["findings"][0]["message"]
    assert _one(d, "ENC-OK")["status"] == "compliant"
    assert d["summary"]["unencrypted_data_count"] == 1


def test_mfa_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MFA-BAD", {"mfa_enforced_all_access": 0}), ("MFA-OK", {})]))
    x = _one(d, "MFA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_mfa"}
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(c)(5)"
    assert "multi-factor" in x["findings"][0]["message"]
    assert _one(d, "MFA-OK")["status"] == "compliant"
    assert d["summary"]["missing_mfa_count"] == 1


def test_ferpa_school_official_dpa_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("DPA-BAD", {"ferpa_school_official_dpa": 0, "sector_type": "edtech_school_official"}),
                                   ("DPA-OK", {})]))
    x = _one(d, "DPA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_ferpa_dpa"}
    assert x["findings"][0]["clause_ref"] == "34 CFR 99.31(a)(1)"
    assert "redisclosure" in x["findings"][0]["message"]
    assert _one(d, "DPA-OK")["status"] == "compliant"
    assert d["summary"]["missing_ferpa_dpa_count"] == 1


def test_unreported_ftc_30d_breaches_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("FTC-1", {"unreported_ftc_30d_breaches": 1}),
        ("FTC-3", {"unreported_ftc_30d_breaches": 3, "sector_type": "non_bank_lender"}),
        ("FTC-0", {}),
    ]))
    x = _one(d, "FTC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_ftc_30d_breaches"}
    assert "1 breach notice(s) to the FTC" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(j)"
    y = _one(d, "FTC-3")
    assert y["status"] == "non_compliant" and y["unreported_ftc_30d_breaches"] == 3
    assert _one(d, "FTC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_ftc_breaches"] == 4


def test_board_report_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B365", {"last_annual_board_report_date": _ago(365)}),
        ("B366", {"last_annual_board_report_date": _ago(366)}),
        ("MISSING", {"last_annual_board_report_date": None}),
        ("BAD", {"last_annual_board_report_date": "2026-13-01"}),
    ]))
    assert _one(d, "B365")["status"] == "compliant" and _one(d, "B365")["stale_board_report"] is False
    for k in ("B366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_board_report"}, k
        assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(i)"
    assert _one(d, "MISSING")["board_report_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "B366")["board_report_age_days"] == 366
    assert d["summary"]["stale_board_report_count"] == 3


def test_vuln_scan_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S180", {"last_semiannual_vuln_scan_date": _ago(180)}),
        ("S181", {"last_semiannual_vuln_scan_date": _ago(181)}),
        ("MISSING", {"last_semiannual_vuln_scan_date": None}),
        ("BAD", {"last_semiannual_vuln_scan_date": "not-a-date"}),
    ]))
    assert _one(d, "S180")["status"] == "compliant" and _one(d, "S180")["stale_vuln_scan"] is False
    for k in ("S181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_vuln_scan"}, k
        assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(d)(2)"
    assert _one(d, "MISSING")["vuln_scan_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S181")["vuln_scan_age_days"] == 181
    assert d["summary"]["stale_vuln_scan_count"] == 3


def test_invalid_sector_type_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SEC-BAD", {"sector_type": "k12_unknown"}), ("SEC-OK", {})]))
    x = _one(d, "SEC-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_sector_type"}
    assert x["findings"][0]["clause_ref"] == "16 CFR 314.4(a)"
    assert _one(d, "SEC-OK")["status"] == "compliant"


def test_all_recognized_sector_types_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SEC-{i}", {"sector_type": m}) for i, m in enumerate(SECTORS)]
                     + [("SEC-ALT", {"sector_type": "Higher-Ed-SIS"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_programs"] == 6
    assert _one(d, "SEC-ALT")["sector_type"] == "higher_ed_sis"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"qualified_individual_named": 0, "last_annual_board_report_date": None,
                   "last_semiannual_vuln_scan_date": None, "sector_type": "sector_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_qualified_individual", "stale_board_report", "stale_vuln_scan", "invalid_sector_type"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"qualified_individual_named": None, "data_encrypted_transit_rest": None,
                   "mfa_enforced_all_access": None, "ferpa_school_official_dpa": None,
                   "unreported_ftc_30d_breaches": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["qualified_individual_named"] == 1 and x["data_encrypted_transit_rest"] == 1
    assert x["mfa_enforced_all_access"] == 1 and x["ferpa_school_official_dpa"] == 1
    assert x["unreported_ftc_30d_breaches"] == 0


def test_sector_type_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, sector_type="fintech_servicer")
    assert sorted(_keys(d)) == ["FGL-04", "FGL-06"]
    assert d["summary"]["total_programs"] == 2 and d["filters"]["sector_type"] == "fintech_servicer"
    assert d["summary"]["total_contract_value_usd"] == 200000000.0
    assert _keys(_get(client, sector_type="TITLE-IV-FINANCIAL-AID")) == ["FGL-01"]
    assert _keys(_get(client, sector_type="non_bank_lender")) == ["FGL-02"]
    assert _keys(_get(client, sector_type="higher_ed_sis")) == ["FGL-03"]
    assert _keys(_get(client, sector_type="edtech_school_official")) == ["FGL-05"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["FGL-05", "FGL-06"]
    assert _keys(_get(client, status="at_risk")) == ["FGL-03", "FGL-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["FGL-01", "FGL-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", sector_type="fintech_servicer")["summary"]["total_programs"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", sector_type="sector_9")
    assert d["summary"]["total_programs"] == 6
    assert d["filters"] == {"sector_type": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, qualified_individual_named=0)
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
    assert {f["program_key"] for f in d["findings"]} == {"FGL-03", "FGL-04", "FGL-05", "FGL-06"}
    assert d["findings"][0]["program_key"] == "FGL-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2940_govcon_ferpa_glba_safeguards_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_ferpa_glba_safeguards_audit)
    assert "FROM k_govcon_ferpa_glba_safeguards_audits WHERE org_id = ?" in src
    assert "ensure_govcon_ferpa_glba_safeguards_audits_table()" not in src
