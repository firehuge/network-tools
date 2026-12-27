"""Tests for v32.60 CISA BOD 22-01 (KEV Remediation) & BOD 23-01 Asset Visibility / Vulnerability Enumeration Federal Directive Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3260_bod_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3260_govcon_cisa_bod2201_bod2301_kev_audits"

URL = "/api/v1/contracts/govcon-cisa-bod2201-bod2301-kev-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cisa_bod2201_bod2301_kev_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "directive_scope",
    "directive_lead", "contract_value_usd", "kev_catalog_daily_ingestion_current",
    "kev_zero_overdue_tracking_current", "kev_remediation_sla_current",
    "kev_exception_signoff_current", "asset_enumeration_7day_current",
    "cmdb_reconciliation_current", "authenticated_vuln_enumeration_current",
    "managed_endpoint_vuln_scope_current", "cdm_dashboard_telemetry_current",
    "cisa_reporting_verification_current", "rogue_asset_quarantine_current",
    "quarterly_executive_attestation_current",
    "overdue_kev_count", "unscanned_subnet_count",
    "last_asset_sweep_date", "last_vuln_enum_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_cisa_bod2201_bod2301_kev_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "kev_catalog_daily_ingestion_current", "kev_zero_overdue_tracking_current",
    "kev_remediation_sla_current", "kev_exception_signoff_current",
    "asset_enumeration_7day_current", "cmdb_reconciliation_current",
    "authenticated_vuln_enumeration_current", "managed_endpoint_vuln_scope_current",
    "cdm_dashboard_telemetry_current", "cisa_reporting_verification_current",
    "rogue_asset_quarantine_current", "quarterly_executive_attestation_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_CLAUSE_REFS)
CONTROLS = ["BOD-01", "BOD-02", "BOD-03", "BOD-04", "BOD-05", "BOD-06"]
SCOPES = ["fcebs_agency_enterprise", "dod_dib_kev_aligned", "cloud_iaas_paas_enclave",
          "ot_ics_network_segment", "hybrid_cdm_federal_boundary"]
SEED_KEYS = ["BOD-S01", "BOD-S02", "BOD-S03", "BOD-S04", "BOD-S05", "BOD-S06"]
SEVERITY_SORTED = ["BOD-S05", "BOD-S06", "BOD-S03", "BOD-S04", "BOD-S01", "BOD-S02"]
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
    kcontracts.ensure_govcon_cisa_bod2201_bod2301_kev_audits_table()
    c.execute("DELETE FROM k_govcon_cisa_bod2201_bod2301_kev_audits")


def _row(c, key, **kw):
    # Default: healthy FCEB agency enterprise directive program, every BOD-01..BOD-06 control
    # in place, no overdue KEV entries, no unscanned subnets,
    # asset sweep 2 days ago, vulnerability enumeration 3 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test FCEB Agency Enterprise Directive Program",
        business_unit="Test Federal Directive Unit", directive_scope="fcebs_agency_enterprise",
        directive_lead="Test Directive Lead", contract_value_usd=1000000.0,
        kev_catalog_daily_ingestion_current=1, kev_zero_overdue_tracking_current=1,
        kev_remediation_sla_current=1, kev_exception_signoff_current=1,
        asset_enumeration_7day_current=1, cmdb_reconciliation_current=1,
        authenticated_vuln_enumeration_current=1, managed_endpoint_vuln_scope_current=1,
        cdm_dashboard_telemetry_current=1, cisa_reporting_verification_current=1,
        rogue_asset_quarantine_current=1, quarterly_executive_attestation_current=1,
        overdue_kev_count=0, unscanned_subnet_count=0,
        last_asset_sweep_date=_ago(2), last_vuln_enum_date=_ago(3),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3260_bod", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_cisa_bod2201_bod2301_kev_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cisa_bod2201_bod2301_kev_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_cisa_bod2201_bod2301_kev_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_cisa_bod2201_bod2301_kev_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_kev_count", "unscanned_subnet_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "directive_scope",
                    "directive_lead", "contract_value_usd", "overdue_kev_count",
                    "unscanned_subnet_count"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_asset_sweep_date", "last_vuln_enum_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_cisa_bod2201_bod2301_kev_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cisa_bod2201_bod2301_kev_audits")
    kcontracts.ensure_govcon_cisa_bod2201_bod2301_kev_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cisa_bod2201_bod2301_kev_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_cisa_bod2201_bod2301_kev_audits_table()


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
    assert d["filters"] == {"directive_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "CISA BOD 22-01" in controls[0][1]
    assert "KEV Catalog Automated Daily Ingestion" in controls[0][1]
    assert "Zero Overdue Known-Exploited Vulnerabilities" in controls[0][1]
    assert controls[0][2] == "CISA BOD 22-01 / KEV Catalog"
    assert "KEV Patch / Compensating-Control Remediation SLA Enforcement" in controls[1][1]
    assert "14-21 Day Federal Due-Date Tracking" in controls[1][1]
    assert "Exception Sign-Off" in controls[1][1]
    assert controls[1][2] == "CISA BOD 22-01 / NIST SP 800-53 SI-2"
    assert "CISA BOD 23-01" in controls[2][1]
    assert "Automated 7-Day IPv4/IPv6 Asset Enumeration" in controls[2][1]
    assert "Authoritative CMDB Reconciliation" in controls[2][1]
    assert controls[2][2] == "CISA BOD 23-01 / NIST SP 800-53 CM-8"
    assert "CISA BOD 23-01" in controls[3][1]
    assert "14-Day Authenticated Vulnerability Enumeration" in controls[3][1]
    assert "Managed Endpoints, Servers & Network Appliances" in controls[3][1]
    assert controls[3][2] == "CISA BOD 23-01 / NIST SP 800-53 RA-5"
    assert "CDM Federal Dashboard Automated 72-Hour Telemetry Ingestion" in controls[4][1]
    assert "CISA Reporting Verification" in controls[4][1]
    assert controls[4][2] == "CDM Dashboard"
    assert "Rogue / Unmanaged Asset Quarantine Enforcement" in controls[5][1]
    assert "Quarterly Executive Directive Compliance Attestation" in controls[5][1]
    assert controls[5][2] == "CISA BOD 22-01 / CISA BOD 23-01"
    assert tuple(kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_ASSET_SWEEP_MAX_AGE_DAYS == 7
    assert kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_VULN_ENUM_MAX_AGE_DAYS == 14


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, directive_scope, contract_value_usd "
                         "FROM k_govcon_cisa_bod2201_bod2301_kev_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["fcebs_agency_enterprise", "dod_dib_kev_aligned",
                                    "cloud_iaas_paas_enclave", "ot_ics_network_segment",
                                    "hybrid_cdm_federal_boundary", "fcebs_agency_enterprise"]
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
    assert sorted(by["compliant"]) == [190000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [135000000.0, 150000000.0]
    assert sorted(by["non_compliant"]) == [120000000.0, 140000000.0]
    assert sum(by["compliant"]) == 415000000.0
    assert sum(by["at_risk"]) == 285000000.0
    assert sum(by["non_compliant"]) == 260000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 545000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["BOD-01"]["failing_count"] == 1 and roll["BOD-01"]["at_risk_count"] == 0
    assert roll["BOD-02"]["failing_count"] == 1 and roll["BOD-02"]["at_risk_count"] == 0
    assert roll["BOD-03"]["failing_count"] == 1 and roll["BOD-03"]["at_risk_count"] == 1
    assert roll["BOD-04"]["failing_count"] == 1 and roll["BOD-04"]["at_risk_count"] == 1
    assert roll["BOD-05"]["failing_count"] == 1 and roll["BOD-05"]["at_risk_count"] == 0
    assert roll["BOD-06"]["failing_count"] == 1 and roll["BOD-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "BOD-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["directive_scope"] == "fcebs_agency_enterprise"
    assert a["asset_sweep_age_days"] == 2 and a["vuln_enum_age_days"] == 3
    assert a["overdue_kev_count"] == 0 and a["unscanned_subnet_count"] == 0
    assert a["contract_value_usd"] == 225000000.0
    assert "CISA BOD 22-01" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "BOD-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["directive_scope"] == "dod_dib_kev_aligned"
    assert b["asset_sweep_age_days"] == 4 and b["vuln_enum_age_days"] == 4
    assert b["contract_value_usd"] == 190000000.0
    assert "CISA BOD 23-01" in b["program_name"]


def test_seeded_at_risk_stale_asset_sweep(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BOD-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_asset_sweep"}
    assert x["findings"][0]["clause_ref"] == "CISA BOD 23-01 / NIST SP 800-53 CM-8"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "BOD-03"
    assert "10 days ago" in x["findings"][0]["message"]
    assert x["directive_scope"] == "cloud_iaas_paas_enclave"
    assert x["asset_sweep_age_days"] == 10 and x["stale_asset_sweep"] is True
    assert x["stale_vuln_enumeration"] is False
    assert x["control_results"]["BOD-03"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_at_risk_stale_vuln_enumeration(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BOD-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_vuln_enumeration"}
    assert x["findings"][0]["clause_ref"] == "CISA BOD 23-01 / NIST SP 800-53 RA-5"
    assert x["findings"][0]["control"] == "BOD-04"
    assert "18 days ago" in x["findings"][0]["message"]
    assert x["directive_scope"] == "ot_ics_network_segment"
    assert x["vuln_enum_age_days"] == 18 and x["stale_vuln_enumeration"] is True
    assert x["stale_asset_sweep"] is False
    assert x["control_results"]["BOD-04"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_overdue_kev_and_remediation_sla(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BOD-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"kev_catalog_daily_ingestion_not_current", "kev_zero_overdue_tracking_not_current",
                         "overdue_kev_present", "kev_remediation_sla_not_current",
                         "kev_exception_signoff_not_current"}
    assert x["directive_scope"] == "hybrid_cdm_federal_boundary"
    assert x["control_results"]["BOD-01"] == "fail"
    assert x["control_results"]["BOD-02"] == "fail"
    assert x["control_results"]["BOD-03"] == "pass"
    assert x["overdue_kev_count"] == 4
    assert "4 overdue" in next(
        f["message"] for f in x["findings"] if f["code"] == "overdue_kev_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 140000000.0
    assert "Hybrid CDM" in x["program_name"]


def test_seeded_non_compliant_unscanned_subnets_cdm_and_quarantine(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BOD-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"asset_enumeration_7day_not_current", "cmdb_reconciliation_not_current",
                         "unscanned_subnets_present",
                         "authenticated_vuln_enumeration_not_current",
                         "managed_endpoint_vuln_scope_not_current",
                         "cdm_dashboard_telemetry_not_current",
                         "cisa_reporting_verification_not_current",
                         "rogue_asset_quarantine_not_current",
                         "quarterly_executive_attestation_not_current"}
    assert {f["control"] for f in x["findings"]} == {"BOD-03", "BOD-04", "BOD-05", "BOD-06"}
    assert x["unscanned_subnet_count"] == 6 and x["overdue_kev_count"] == 0
    assert "6 unscanned subnet" in next(
        f["message"] for f in x["findings"] if f["code"] == "unscanned_subnets_present")
    assert x["directive_scope"] == "fcebs_agency_enterprise"
    assert x["contract_value_usd"] == 120000000.0


@pytest.mark.parametrize("col,code,control", [
    ("kev_catalog_daily_ingestion_current", "kev_catalog_daily_ingestion_not_current", "BOD-01"),
    ("kev_zero_overdue_tracking_current", "kev_zero_overdue_tracking_not_current", "BOD-01"),
    ("kev_remediation_sla_current", "kev_remediation_sla_not_current", "BOD-02"),
    ("kev_exception_signoff_current", "kev_exception_signoff_not_current", "BOD-02"),
    ("asset_enumeration_7day_current", "asset_enumeration_7day_not_current", "BOD-03"),
    ("cmdb_reconciliation_current", "cmdb_reconciliation_not_current", "BOD-03"),
    ("authenticated_vuln_enumeration_current", "authenticated_vuln_enumeration_not_current", "BOD-04"),
    ("managed_endpoint_vuln_scope_current", "managed_endpoint_vuln_scope_not_current", "BOD-04"),
    ("cdm_dashboard_telemetry_current", "cdm_dashboard_telemetry_not_current", "BOD-05"),
    ("cisa_reporting_verification_current", "cisa_reporting_verification_not_current", "BOD-05"),
    ("rogue_asset_quarantine_current", "rogue_asset_quarantine_not_current", "BOD-06"),
    ("quarterly_executive_attestation_current", "quarterly_executive_attestation_not_current", "BOD-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("overdue,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_overdue_kev_count_threshold(monkeypatch, overdue, expected):
    d = _get(_custom(monkeypatch, [("KEV", {"overdue_kev_count": overdue})]))
    x = _one(d, "KEV")
    assert x["status"] == expected
    assert x["overdue_kev_count"] == overdue
    if expected == "non_compliant":
        assert _codes(x) == {"overdue_kev_present"}
        assert x["findings"][0]["control"] == "BOD-01"
        assert x["control_results"]["BOD-01"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("subnets,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unscanned_subnet_count_threshold(monkeypatch, subnets, expected):
    d = _get(_custom(monkeypatch, [("SUB", {"unscanned_subnet_count": subnets})]))
    x = _one(d, "SUB")
    assert x["status"] == expected
    assert x["unscanned_subnet_count"] == subnets
    if expected == "non_compliant":
        assert _codes(x) == {"unscanned_subnets_present"}
        assert x["findings"][0]["control"] == "BOD-03"
        assert x["control_results"]["BOD-03"] == "fail"
    else:
        assert x["findings"] == []


def test_asset_sweep_7_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S7", {"last_asset_sweep_date": _ago(7)}),
        ("S8", {"last_asset_sweep_date": _ago(8)}),
        ("MISSING", {"last_asset_sweep_date": None}),
        ("BAD", {"last_asset_sweep_date": "not-a-date"}),
    ]))
    assert _one(d, "S7")["status"] == "compliant" and _one(d, "S7")["stale_asset_sweep"] is False
    for k in ("S8", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_asset_sweep"}, k
    assert _one(d, "MISSING")["asset_sweep_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S8")["asset_sweep_age_days"] == 8
    assert _one(d, "S8")["control_results"]["BOD-03"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_vuln_enumeration_14_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("V14", {"last_vuln_enum_date": _ago(14)}),
        ("V15", {"last_vuln_enum_date": _ago(15)}),
        ("MISSING", {"last_vuln_enum_date": None}),
        ("BAD", {"last_vuln_enum_date": "2026-13-01"}),
    ]))
    assert _one(d, "V14")["status"] == "compliant" and _one(d, "V14")["stale_vuln_enumeration"] is False
    for k in ("V15", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_vuln_enumeration"}, k
    assert _one(d, "V15")["vuln_enum_age_days"] == 15
    assert _one(d, "V15")["control_results"]["BOD-04"] == "at_risk"


def test_invalid_directive_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"directive_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_directive_scope"}
    assert x["control_results"]["BOD-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_directive_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"directive_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"directive_scope": "FCEBS-Agency-Enterprise"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["directive_scope"] == "fcebs_agency_enterprise"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"directive_scope": "Hybrid CDM Federal Boundary"})]))
    assert _one(d2, "SCOPE-ALT2")["directive_scope"] == "hybrid_cdm_federal_boundary"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cdm_dashboard_telemetry_current": 0, "last_vuln_enum_date": None,
                   "last_asset_sweep_date": None, "directive_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cdm_dashboard_telemetry_not_current", "stale_vuln_enumeration",
                         "stale_asset_sweep", "invalid_directive_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["overdue_kev_count"] == 0 and x["unscanned_subnet_count"] == 0


def test_directive_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, directive_scope="fcebs_agency_enterprise")) == ["BOD-S06", "BOD-S01"]
    d = _get(client, directive_scope="cloud_iaas_paas_enclave")
    assert _keys(d) == ["BOD-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["directive_scope"] == "cloud_iaas_paas_enclave"
    assert _keys(_get(client, directive_scope="FCEBS-Agency-Enterprise")) == ["BOD-S06", "BOD-S01"]
    assert _get(client, directive_scope="dod_dib_kev_aligned")["summary"]["total_records"] == 1
    assert _get(client, directive_scope="ot_ics_network_segment")["summary"]["total_records"] == 1
    assert _get(client, directive_scope="hybrid_cdm_federal_boundary")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["BOD-S05", "BOD-S06"]
    assert _keys(_get(client, status="at_risk")) == ["BOD-S03", "BOD-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["BOD-S01", "BOD-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", directive_scope="fcebs_agency_enterprise")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", directive_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"directive_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, overdue_kev_count=1)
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
    d = kcontracts.build_govcon_cisa_bod2201_bod2301_kev_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"BOD-S03", "BOD-S04", "BOD-S05", "BOD-S06"}
    assert d["findings"][0]["program_code"] == "BOD-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("CISA BOD 22-01 / KEV Catalog", "CISA BOD 22-01 / NIST SP 800-53 SI-2",
                       "CISA BOD 23-01 / NIST SP 800-53 CM-8", "CISA BOD 23-01 / NIST SP 800-53 RA-5",
                       "CDM Dashboard", "CISA BOD 22-01 / CISA BOD 23-01"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3260_govcon_cisa_bod2201_bod2301_kev_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_cisa_bod2201_bod2301_kev_audit)
    assert "FROM k_govcon_cisa_bod2201_bod2301_kev_audits WHERE org_id = ?" in src
    assert "ensure_govcon_cisa_bod2201_bod2301_kev_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_cisa_bod2201_bod2301_kev_audit).lower()
    block += kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_CISA_BOD2201_BOD2301_KEV_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
