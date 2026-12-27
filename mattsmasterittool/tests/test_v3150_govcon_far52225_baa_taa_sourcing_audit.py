"""Tests for v31.50 FAR 52.225 Buy American Act (BAA) / Trade Agreements Act (TAA) & DFARS 252.225 Domestic-Sourcing Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3150_taa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3150_govcon_far52225_baa_taa_sourcing_audits"

URL = "/api/v1/contracts/govcon-far52225-baa-taa-sourcing-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_far52225_baa_taa_sourcing_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "sourcing_scope",
    "supply_chain_lead", "contract_value_usd", "baa_domestic_content_threshold_met",
    "baa_substantial_transformation_certified", "taa_designated_country_coo_verified",
    "specialty_metals_flowdown_enforced", "berry_amendment_flowdown_enforced",
    "baba_domestic_manufacturing_flowdown_enforced", "prohibited_country_screening_current",
    "ndaa_889_screening_current", "section_848_screening_current", "cots_exception_file_complete",
    "nonavailability_waiver_file_complete", "contracting_officer_df_file_complete",
    "annual_supplier_coo_recertification_current", "bom_origin_traceability_current",
    "unverified_coo_skus", "prohibited_country_findings",
    "last_supplier_coo_audit_date", "last_bom_origin_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_far52225_baa_taa_sourcing_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "baa_domestic_content_threshold_met", "baa_substantial_transformation_certified",
    "taa_designated_country_coo_verified", "specialty_metals_flowdown_enforced",
    "berry_amendment_flowdown_enforced", "baba_domestic_manufacturing_flowdown_enforced",
    "prohibited_country_screening_current", "ndaa_889_screening_current", "section_848_screening_current",
    "cots_exception_file_complete", "nonavailability_waiver_file_complete",
    "contracting_officer_df_file_complete", "annual_supplier_coo_recertification_current",
    "bom_origin_traceability_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_CLAUSE_REFS)
CONTROLS = ["TAA-01", "TAA-02", "TAA-03", "TAA-04", "TAA-05", "TAA-06"]
SCOPES = ["baa_domestic_end_product", "taa_designated_country", "dfars_specialty_metals_berry",
          "baba_infrastructure_supply", "cots_hardware_reseller"]
SEED_KEYS = ["TAA-S01", "TAA-S02", "TAA-S03", "TAA-S04", "TAA-S05", "TAA-S06"]
SEVERITY_SORTED = ["TAA-S05", "TAA-S06", "TAA-S03", "TAA-S04", "TAA-S01", "TAA-S02"]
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
    kcontracts.ensure_govcon_far52225_baa_taa_sourcing_audits_table()
    c.execute("DELETE FROM k_govcon_far52225_baa_taa_sourcing_audits")


def _row(c, key, **kw):
    # Default: healthy BAA domestic end-product sourcing program, every TAA-01..TAA-06 control
    # in place, no unverified CoO SKUs, no prohibited-country findings, supplier CoO audit 90 days ago,
    # BOM origin review 60 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Sourcing Program",
        business_unit="Test Business Unit", sourcing_scope="baa_domestic_end_product",
        supply_chain_lead="Test Supply Chain Lead",
        contract_value_usd=1000000.0, baa_domestic_content_threshold_met=1,
        baa_substantial_transformation_certified=1, taa_designated_country_coo_verified=1,
        specialty_metals_flowdown_enforced=1, berry_amendment_flowdown_enforced=1,
        baba_domestic_manufacturing_flowdown_enforced=1, prohibited_country_screening_current=1,
        ndaa_889_screening_current=1, section_848_screening_current=1, cots_exception_file_complete=1,
        nonavailability_waiver_file_complete=1, contracting_officer_df_file_complete=1,
        annual_supplier_coo_recertification_current=1, bom_origin_traceability_current=1,
        unverified_coo_skus=0, prohibited_country_findings=0,
        last_supplier_coo_audit_date=_ago(90), last_bom_origin_review_date=_ago(60),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3150_taa", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_far52225_baa_taa_sourcing_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_far52225_baa_taa_sourcing_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_far52225_baa_taa_sourcing_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_far52225_baa_taa_sourcing_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("unverified_coo_skus", "prohibited_country_findings", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "sourcing_scope",
                    "supply_chain_lead", "contract_value_usd", "unverified_coo_skus", "prohibited_country_findings"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_supplier_coo_audit_date", "last_bom_origin_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_far52225_baa_taa_sourcing_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_far52225_baa_taa_sourcing_audits")
    kcontracts.ensure_govcon_far52225_baa_taa_sourcing_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_far52225_baa_taa_sourcing_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_far52225_baa_taa_sourcing_audits_table()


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
    assert d["filters"] == {"sourcing_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "FAR 52.225-1 / 52.225-2" in controls[0][1]
    assert "65% Domestic-Content Threshold" in controls[0][1]
    assert "Substantial-Transformation Certification" in controls[0][1]
    assert controls[0][2] == "FAR 52.225-1"
    assert "FAR 52.225-5" in controls[1][1]
    assert "Designated-Country Country-of-Origin (CoO) Verification" in controls[1][1]
    assert controls[1][2] == "FAR 52.225-5"
    assert "DFARS 252.225-7009 Specialty Metals" in controls[2][1]
    assert "Berry Amendment" in controls[2][1] and "BABA Domestic-Manufacturing Flowdown" in controls[2][1]
    assert controls[2][2] == "DFARS 252.225-7009"
    assert "Prohibited-Country" in controls[3][1] and "NDAA Section 889" in controls[3][1]
    assert "Section 848" in controls[3][1]
    assert controls[3][2] == "NDAA Section 889"
    assert "COTS Exception" in controls[4][1] and "Non-Availability Waiver" in controls[4][1]
    assert "Determination-and-Findings (D&F) File Completeness" in controls[4][1]
    assert controls[4][2] == "FAR 52.225-2"
    assert "Annual Supplier CoO Re-Certification" in controls[5][1]
    assert "Bill-of-Materials (BOM) Origin Traceability" in controls[5][1]
    assert controls[5][2] == "DFARS 252.225-7001"
    assert tuple(kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_SUPPLIER_COO_AUDIT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_BOM_ORIGIN_REVIEW_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, sourcing_scope, contract_value_usd "
                         "FROM k_govcon_far52225_baa_taa_sourcing_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["baa_domestic_end_product", "taa_designated_country",
                                    "dfars_specialty_metals_berry", "baba_infrastructure_supply",
                                    "cots_hardware_reseller", "taa_designated_country"]
    assert sum(r[2] for r in rows) == 870000000.0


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
    assert sm["portfolio_value_usd"] == 870000000.0
    assert sm["at_risk_value_usd"] == 495000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [170000000.0, 205000000.0]
    assert sorted(by["at_risk"]) == [115000000.0, 140000000.0]
    assert sorted(by["non_compliant"]) == [110000000.0, 130000000.0]
    assert sum(by["compliant"]) == 375000000.0
    assert sum(by["at_risk"]) == 255000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 495000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["TAA-01"]["failing_count"] == 1 and roll["TAA-01"]["at_risk_count"] == 0
    assert roll["TAA-02"]["failing_count"] == 1 and roll["TAA-02"]["at_risk_count"] == 0
    assert roll["TAA-03"]["failing_count"] == 1 and roll["TAA-03"]["at_risk_count"] == 0
    assert roll["TAA-04"]["failing_count"] == 1 and roll["TAA-04"]["at_risk_count"] == 0
    assert roll["TAA-05"]["failing_count"] == 1 and roll["TAA-05"]["at_risk_count"] == 0
    assert roll["TAA-06"]["failing_count"] == 1 and roll["TAA-06"]["at_risk_count"] == 2
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "TAA-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["sourcing_scope"] == "baa_domestic_end_product"
    assert a["supplier_coo_audit_age_days"] == 90 and a["bom_origin_review_age_days"] == 60
    assert a["unverified_coo_skus"] == 0 and a["prohibited_country_findings"] == 0
    assert a["contract_value_usd"] == 205000000.0
    assert "Federal Data Center Hardware Refresh" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "TAA-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["sourcing_scope"] == "taa_designated_country"
    assert b["supplier_coo_audit_age_days"] == 120 and b["bom_origin_review_age_days"] == 90
    assert b["contract_value_usd"] == 170000000.0
    assert "Federal Civilian End-User Device Program" in b["program_name"]


def test_seeded_at_risk_stale_supplier_coo_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TAA-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_supplier_coo_audit"}
    assert x["findings"][0]["clause_ref"] == "DFARS 252.225-7021"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "TAA-06"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["sourcing_scope"] == "dfars_specialty_metals_berry"
    assert x["supplier_coo_audit_age_days"] == 400 and x["stale_supplier_coo_audit"] is True
    assert x["stale_bom_origin_review"] is False
    assert x["control_results"]["TAA-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_at_risk_stale_bom_origin_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TAA-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_bom_origin_review"}
    assert x["findings"][0]["clause_ref"] == "DFARS 252.225-7009"
    assert x["findings"][0]["control"] == "TAA-06"
    assert "200 days ago" in x["findings"][0]["message"]
    assert x["sourcing_scope"] == "baba_infrastructure_supply"
    assert x["bom_origin_review_age_days"] == 200 and x["stale_bom_origin_review"] is True
    assert x["stale_supplier_coo_audit"] is False
    assert x["control_results"]["TAA-06"] == "at_risk"
    assert x["contract_value_usd"] == 115000000.0


def test_seeded_non_compliant_baa_and_df_files(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TAA-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"baa_domestic_content_threshold_not_met", "baa_substantial_transformation_not_certified",
                         "cots_exception_file_incomplete", "nonavailability_waiver_file_incomplete",
                         "contracting_officer_df_file_incomplete"}
    assert x["sourcing_scope"] == "cots_hardware_reseller"
    assert x["control_results"]["TAA-01"] == "fail"
    assert x["control_results"]["TAA-05"] == "fail"
    assert x["control_results"]["TAA-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 130000000.0
    assert "Federal Agency Workstation Procurement" in x["program_name"]


def test_seeded_non_compliant_taa_sourcing_controls(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TAA-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"taa_designated_country_coo_not_verified", "unverified_coo_skus_present",
                         "specialty_metals_flowdown_not_enforced", "berry_amendment_flowdown_not_enforced",
                         "baba_domestic_manufacturing_flowdown_not_enforced",
                         "prohibited_country_screening_not_current", "ndaa_889_screening_not_current",
                         "section_848_screening_not_current", "prohibited_country_findings_present",
                         "annual_supplier_coo_recertification_not_current", "bom_origin_traceability_not_current"}
    assert {f["control"] for f in x["findings"]} == {"TAA-02", "TAA-03", "TAA-04", "TAA-06"}
    assert x["unverified_coo_skus"] == 4 and x["prohibited_country_findings"] == 2
    assert "4 SKU(s)" in next(f["message"] for f in x["findings"] if f["code"] == "unverified_coo_skus_present")
    assert "2 prohibited-country" in next(
        f["message"] for f in x["findings"] if f["code"] == "prohibited_country_findings_present")
    assert x["sourcing_scope"] == "taa_designated_country"
    assert x["contract_value_usd"] == 110000000.0
    assert "Tactical Network Equipment Supply" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("baa_domestic_content_threshold_met", "baa_domestic_content_threshold_not_met", "TAA-01"),
    ("baa_substantial_transformation_certified", "baa_substantial_transformation_not_certified", "TAA-01"),
    ("taa_designated_country_coo_verified", "taa_designated_country_coo_not_verified", "TAA-02"),
    ("specialty_metals_flowdown_enforced", "specialty_metals_flowdown_not_enforced", "TAA-03"),
    ("berry_amendment_flowdown_enforced", "berry_amendment_flowdown_not_enforced", "TAA-03"),
    ("baba_domestic_manufacturing_flowdown_enforced", "baba_domestic_manufacturing_flowdown_not_enforced", "TAA-03"),
    ("prohibited_country_screening_current", "prohibited_country_screening_not_current", "TAA-04"),
    ("ndaa_889_screening_current", "ndaa_889_screening_not_current", "TAA-04"),
    ("section_848_screening_current", "section_848_screening_not_current", "TAA-04"),
    ("cots_exception_file_complete", "cots_exception_file_incomplete", "TAA-05"),
    ("nonavailability_waiver_file_complete", "nonavailability_waiver_file_incomplete", "TAA-05"),
    ("contracting_officer_df_file_complete", "contracting_officer_df_file_incomplete", "TAA-05"),
    ("annual_supplier_coo_recertification_current", "annual_supplier_coo_recertification_not_current", "TAA-06"),
    ("bom_origin_traceability_current", "bom_origin_traceability_not_current", "TAA-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("skus,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unverified_coo_skus_threshold(monkeypatch, skus, expected):
    d = _get(_custom(monkeypatch, [("SKU", {"unverified_coo_skus": skus})]))
    x = _one(d, "SKU")
    assert x["status"] == expected
    assert x["unverified_coo_skus"] == skus
    if expected == "non_compliant":
        assert _codes(x) == {"unverified_coo_skus_present"}
        assert x["findings"][0]["control"] == "TAA-02"
        assert x["control_results"]["TAA-02"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("findings,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_prohibited_country_findings_threshold(monkeypatch, findings, expected):
    d = _get(_custom(monkeypatch, [("PROH", {"prohibited_country_findings": findings})]))
    x = _one(d, "PROH")
    assert x["status"] == expected
    assert x["prohibited_country_findings"] == findings
    if expected == "non_compliant":
        assert _codes(x) == {"prohibited_country_findings_present"}
        assert x["findings"][0]["control"] == "TAA-04"
        assert x["control_results"]["TAA-04"] == "fail"
    else:
        assert x["findings"] == []


def test_supplier_coo_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_supplier_coo_audit_date": _ago(365)}),
        ("C366", {"last_supplier_coo_audit_date": _ago(366)}),
        ("MISSING", {"last_supplier_coo_audit_date": None}),
        ("BAD", {"last_supplier_coo_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_supplier_coo_audit"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_supplier_coo_audit"}, k
    assert _one(d, "MISSING")["supplier_coo_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "C366")["supplier_coo_audit_age_days"] == 366
    assert _one(d, "C366")["control_results"]["TAA-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_bom_origin_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B180", {"last_bom_origin_review_date": _ago(180)}),
        ("B181", {"last_bom_origin_review_date": _ago(181)}),
        ("MISSING", {"last_bom_origin_review_date": None}),
        ("BAD", {"last_bom_origin_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "B180")["status"] == "compliant" and _one(d, "B180")["stale_bom_origin_review"] is False
    for k in ("B181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_bom_origin_review"}, k
    assert _one(d, "B181")["bom_origin_review_age_days"] == 181
    assert _one(d, "B181")["control_results"]["TAA-06"] == "at_risk"


def test_invalid_sourcing_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"sourcing_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_sourcing_scope"}
    assert x["control_results"]["TAA-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_sourcing_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"sourcing_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"sourcing_scope": "BAA-Domestic-End-Product"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["sourcing_scope"] == "baa_domestic_end_product"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"sourcing_scope": "COTS Hardware Reseller"})]))
    assert _one(d2, "SCOPE-ALT2")["sourcing_scope"] == "cots_hardware_reseller"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"taa_designated_country_coo_verified": 0, "last_supplier_coo_audit_date": None,
                   "last_bom_origin_review_date": None, "sourcing_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"taa_designated_country_coo_not_verified", "stale_supplier_coo_audit",
                         "stale_bom_origin_review", "invalid_sourcing_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["unverified_coo_skus"] == 0 and x["prohibited_country_findings"] == 0


def test_sourcing_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, sourcing_scope="taa_designated_country")) == ["TAA-S06", "TAA-S02"]
    d = _get(client, sourcing_scope="dfars_specialty_metals_berry")
    assert _keys(d) == ["TAA-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["sourcing_scope"] == "dfars_specialty_metals_berry"
    assert _keys(_get(client, sourcing_scope="TAA-Designated-Country")) == ["TAA-S06", "TAA-S02"]
    assert _get(client, sourcing_scope="baa_domestic_end_product")["summary"]["total_records"] == 1
    assert _get(client, sourcing_scope="baba_infrastructure_supply")["summary"]["total_records"] == 1
    assert _get(client, sourcing_scope="cots_hardware_reseller")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["TAA-S05", "TAA-S06"]
    assert _keys(_get(client, status="at_risk")) == ["TAA-S03", "TAA-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["TAA-S01", "TAA-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", sourcing_scope="taa_designated_country")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", sourcing_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"sourcing_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, unverified_coo_skus=1)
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
    d = kcontracts.build_govcon_far52225_baa_taa_sourcing_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"TAA-S03", "TAA-S04", "TAA-S05", "TAA-S06"}
    assert d["findings"][0]["program_code"] == "TAA-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("FAR 52.225-1", "FAR 52.225-2", "FAR 52.225-5", "DFARS 252.225-7001",
                               "DFARS 252.225-7009", "DFARS 252.225-7021", "BABA Pub. L. 117-58",
                               "NDAA Section 889", "NDAA Section 848")), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3150_govcon_far52225_baa_taa_sourcing_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_far52225_baa_taa_sourcing_audit)
    assert "FROM k_govcon_far52225_baa_taa_sourcing_audits WHERE org_id = ?" in src
    assert "ensure_govcon_far52225_baa_taa_sourcing_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_far52225_baa_taa_sourcing_audit).lower()
    block += kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_FAR52225_BAA_TAA_SOURCING_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
