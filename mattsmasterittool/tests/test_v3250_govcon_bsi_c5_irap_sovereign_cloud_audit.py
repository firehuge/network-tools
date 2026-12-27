"""Tests for v32.50 BSI C5:2020 (German Federal Cloud) & Australian ISM / IRAP Protected Sovereign Cloud Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3250_sov_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3250_govcon_bsi_c5_irap_sovereign_cloud_audits"

URL = "/api/v1/contracts/govcon-bsi-c5-irap-sovereign-cloud-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_bsi_c5_irap_sovereign_cloud_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "sovereign_regime",
    "sovereign_lead", "contract_value_usd", "c5_type2_attestation_current",
    "cloud_system_description_scope_verified", "irap_endorsed_assessor_report_current",
    "essential_eight_ml3_alignment_current", "sovereign_data_residency_geo_fence_current",
    "cross_border_transfer_controls_current", "customer_managed_sovereign_keys_current",
    "foreign_access_legal_shield_current", "sovereign_tenant_isolation_current",
    "subprocessor_transparency_support_gate_current", "annual_independent_reassessment_current",
    "assessor_finding_closure_current",
    "open_assessor_findings", "unapproved_cross_border_transfers",
    "last_c5_attestation_date", "last_irap_assessment_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_bsi_c5_irap_sovereign_cloud_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "c5_type2_attestation_current", "cloud_system_description_scope_verified",
    "irap_endorsed_assessor_report_current", "essential_eight_ml3_alignment_current",
    "sovereign_data_residency_geo_fence_current", "cross_border_transfer_controls_current",
    "customer_managed_sovereign_keys_current", "foreign_access_legal_shield_current",
    "sovereign_tenant_isolation_current", "subprocessor_transparency_support_gate_current",
    "annual_independent_reassessment_current", "assessor_finding_closure_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_CLAUSE_REFS)
CONTROLS = ["SOV-01", "SOV-02", "SOV-03", "SOV-04", "SOV-05", "SOV-06"]
REGIMES = ["bsi_c5_type2_cloud", "acsc_irap_protected", "bsi_c5_irap_dual_region",
           "eu_sovereign_eucs_high", "five_eyes_protected_enclave"]
SEED_KEYS = ["SOV-S01", "SOV-S02", "SOV-S03", "SOV-S04", "SOV-S05", "SOV-S06"]
SEVERITY_SORTED = ["SOV-S05", "SOV-S06", "SOV-S03", "SOV-S04", "SOV-S01", "SOV-S02"]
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
    kcontracts.ensure_govcon_bsi_c5_irap_sovereign_cloud_audits_table()
    c.execute("DELETE FROM k_govcon_bsi_c5_irap_sovereign_cloud_audits")


def _row(c, key, **kw):
    # Default: healthy BSI C5:2020 Type 2 cloud program, every SOV-01..SOV-06 control
    # in place, no open assessor findings, no unapproved cross-border transfers,
    # C5 attestation 60 days ago, IRAP assessment 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test BSI C5 Type 2 Cloud Program",
        business_unit="Test Sovereign Cloud Unit", sovereign_regime="bsi_c5_type2_cloud",
        sovereign_lead="Test Sovereign Lead", contract_value_usd=1000000.0,
        c5_type2_attestation_current=1, cloud_system_description_scope_verified=1,
        irap_endorsed_assessor_report_current=1, essential_eight_ml3_alignment_current=1,
        sovereign_data_residency_geo_fence_current=1, cross_border_transfer_controls_current=1,
        customer_managed_sovereign_keys_current=1, foreign_access_legal_shield_current=1,
        sovereign_tenant_isolation_current=1, subprocessor_transparency_support_gate_current=1,
        annual_independent_reassessment_current=1, assessor_finding_closure_current=1,
        open_assessor_findings=0, unapproved_cross_border_transfers=0,
        last_c5_attestation_date=_ago(60), last_irap_assessment_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3250_sov", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_bsi_c5_irap_sovereign_cloud_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_bsi_c5_irap_sovereign_cloud_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_bsi_c5_irap_sovereign_cloud_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_bsi_c5_irap_sovereign_cloud_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_assessor_findings", "unapproved_cross_border_transfers", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "sovereign_regime",
                    "sovereign_lead", "contract_value_usd", "open_assessor_findings",
                    "unapproved_cross_border_transfers"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_c5_attestation_date", "last_irap_assessment_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_bsi_c5_irap_sovereign_cloud_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_bsi_c5_irap_sovereign_cloud_audits")
    kcontracts.ensure_govcon_bsi_c5_irap_sovereign_cloud_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_bsi_c5_irap_sovereign_cloud_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_bsi_c5_irap_sovereign_cloud_audits_table()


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
    assert d["filters"] == {"sovereign_regime": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "BSI C5:2020" in controls[0][1]
    assert "Type 2 Attestation Currency" in controls[0][1]
    assert "Cloud System Description Scope Verification" in controls[0][1]
    assert controls[0][2] == "BSI C5:2020"
    assert "ACSC ISM / IRAP PROTECTED" in controls[1][1]
    assert "Endorsed Assessor Report" in controls[1][1]
    assert "Essential Eight Maturity Level 3 Alignment" in controls[1][1]
    assert controls[1][2] == "ACSC ISM / IRAP PROTECTED"
    assert "Sovereign Data-Residency Geo-Fencing" in controls[2][1]
    assert "Zero Unapproved Cross-Border Data Transfers" in controls[2][1]
    assert controls[2][2] == "BSI C5:2020 / SecNumCloud"
    assert "Customer-Managed Sovereign Encryption Keys" in controls[3][1]
    assert "BYOK" in controls[3][1] and "HYOK" in controls[3][1] and "FIPS 140-3 HSM" in controls[3][1]
    assert "Foreign-Access Legal-Shield Controls" in controls[3][1]
    assert controls[3][2] == "BSI C5:2020 CRY"
    assert "Sovereign Tenant Isolation" in controls[4][1]
    assert "Sub-Processor Transparency Register" in controls[4][1]
    assert "Privileged-Support Access-Approval Gate" in controls[4][1]
    assert controls[4][2] == "EUCS High"
    assert "Annual Independent Re-Assessment Cadence" in controls[5][1]
    assert "Zero Open High/Critical Assessor Findings" in controls[5][1]
    assert controls[5][2] == "IRAP PROTECTED"
    assert tuple(kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_REGIMES) == tuple(REGIMES)
    assert kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_C5_ATTESTATION_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_IRAP_ASSESSMENT_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, sovereign_regime, contract_value_usd "
                         "FROM k_govcon_bsi_c5_irap_sovereign_cloud_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["bsi_c5_type2_cloud", "acsc_irap_protected",
                                    "bsi_c5_irap_dual_region", "eu_sovereign_eucs_high",
                                    "five_eyes_protected_enclave", "bsi_c5_type2_cloud"]
    assert sum(r[2] for r in rows) == 930000000.0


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
    assert sm["portfolio_value_usd"] == 930000000.0
    assert sm["at_risk_value_usd"] == 525000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [185000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [130000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 135000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 275000000.0
    assert sum(by["non_compliant"]) == 250000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["SOV-01"]["failing_count"] == 1 and roll["SOV-01"]["at_risk_count"] == 1
    assert roll["SOV-02"]["failing_count"] == 1 and roll["SOV-02"]["at_risk_count"] == 1
    assert roll["SOV-03"]["failing_count"] == 1 and roll["SOV-03"]["at_risk_count"] == 0
    assert roll["SOV-04"]["failing_count"] == 1 and roll["SOV-04"]["at_risk_count"] == 0
    assert roll["SOV-05"]["failing_count"] == 1 and roll["SOV-05"]["at_risk_count"] == 0
    assert roll["SOV-06"]["failing_count"] == 1 and roll["SOV-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SOV-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["sovereign_regime"] == "bsi_c5_type2_cloud"
    assert a["c5_attestation_age_days"] == 60 and a["irap_assessment_age_days"] == 40
    assert a["open_assessor_findings"] == 0 and a["unapproved_cross_border_transfers"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "BSI C5:2020 Type 2" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SOV-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["sovereign_regime"] == "acsc_irap_protected"
    assert b["c5_attestation_age_days"] == 90 and b["irap_assessment_age_days"] == 70
    assert b["contract_value_usd"] == 185000000.0
    assert "IRAP PROTECTED" in b["program_name"]


def test_seeded_at_risk_stale_c5_attestation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SOV-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_c5_attestation"}
    assert x["findings"][0]["clause_ref"] == "BSI C5:2020"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SOV-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["sovereign_regime"] == "bsi_c5_irap_dual_region"
    assert x["c5_attestation_age_days"] == 400 and x["stale_c5_attestation"] is True
    assert x["stale_irap_assessment"] is False
    assert x["control_results"]["SOV-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_irap_assessment(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SOV-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_irap_assessment"}
    assert x["findings"][0]["clause_ref"] == "ACSC ISM / IRAP PROTECTED"
    assert x["findings"][0]["control"] == "SOV-02"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["sovereign_regime"] == "eu_sovereign_eucs_high"
    assert x["irap_assessment_age_days"] == 400 and x["stale_irap_assessment"] is True
    assert x["stale_c5_attestation"] is False
    assert x["control_results"]["SOV-02"] == "at_risk"
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_c5_attestation_and_open_findings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SOV-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"c5_type2_attestation_not_current", "cloud_system_description_scope_not_verified",
                         "annual_independent_reassessment_not_current", "assessor_finding_closure_not_current",
                         "open_assessor_findings_present"}
    assert x["sovereign_regime"] == "five_eyes_protected_enclave"
    assert x["control_results"]["SOV-01"] == "fail"
    assert x["control_results"]["SOV-06"] == "fail"
    assert x["control_results"]["SOV-02"] == "pass"
    assert x["open_assessor_findings"] == 2
    assert "2 open" in next(
        f["message"] for f in x["findings"] if f["code"] == "open_assessor_findings_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 135000000.0
    assert "Five Eyes" in x["program_name"]


def test_seeded_non_compliant_irap_geofence_keys_and_isolation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SOV-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"irap_endorsed_assessor_report_not_current", "essential_eight_ml3_alignment_not_current",
                         "sovereign_data_residency_geo_fence_not_current",
                         "cross_border_transfer_controls_not_current",
                         "unapproved_cross_border_transfers_present",
                         "customer_managed_sovereign_keys_not_current",
                         "foreign_access_legal_shield_not_current",
                         "sovereign_tenant_isolation_not_current",
                         "subprocessor_transparency_support_gate_not_current"}
    assert {f["control"] for f in x["findings"]} == {"SOV-02", "SOV-03", "SOV-04", "SOV-05"}
    assert x["unapproved_cross_border_transfers"] == 3 and x["open_assessor_findings"] == 0
    assert "3 unapproved cross-border" in next(
        f["message"] for f in x["findings"] if f["code"] == "unapproved_cross_border_transfers_present")
    assert x["sovereign_regime"] == "bsi_c5_type2_cloud"
    assert x["contract_value_usd"] == 115000000.0


@pytest.mark.parametrize("col,code,control", [
    ("c5_type2_attestation_current", "c5_type2_attestation_not_current", "SOV-01"),
    ("cloud_system_description_scope_verified", "cloud_system_description_scope_not_verified", "SOV-01"),
    ("irap_endorsed_assessor_report_current", "irap_endorsed_assessor_report_not_current", "SOV-02"),
    ("essential_eight_ml3_alignment_current", "essential_eight_ml3_alignment_not_current", "SOV-02"),
    ("sovereign_data_residency_geo_fence_current", "sovereign_data_residency_geo_fence_not_current", "SOV-03"),
    ("cross_border_transfer_controls_current", "cross_border_transfer_controls_not_current", "SOV-03"),
    ("customer_managed_sovereign_keys_current", "customer_managed_sovereign_keys_not_current", "SOV-04"),
    ("foreign_access_legal_shield_current", "foreign_access_legal_shield_not_current", "SOV-04"),
    ("sovereign_tenant_isolation_current", "sovereign_tenant_isolation_not_current", "SOV-05"),
    ("subprocessor_transparency_support_gate_current", "subprocessor_transparency_support_gate_not_current", "SOV-05"),
    ("annual_independent_reassessment_current", "annual_independent_reassessment_not_current", "SOV-06"),
    ("assessor_finding_closure_current", "assessor_finding_closure_not_current", "SOV-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("findings,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_open_assessor_findings_threshold(monkeypatch, findings, expected):
    d = _get(_custom(monkeypatch, [("AF", {"open_assessor_findings": findings})]))
    x = _one(d, "AF")
    assert x["status"] == expected
    assert x["open_assessor_findings"] == findings
    if expected == "non_compliant":
        assert _codes(x) == {"open_assessor_findings_present"}
        assert x["findings"][0]["control"] == "SOV-06"
        assert x["control_results"]["SOV-06"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("transfers,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unapproved_cross_border_transfers_threshold(monkeypatch, transfers, expected):
    d = _get(_custom(monkeypatch, [("XB", {"unapproved_cross_border_transfers": transfers})]))
    x = _one(d, "XB")
    assert x["status"] == expected
    assert x["unapproved_cross_border_transfers"] == transfers
    if expected == "non_compliant":
        assert _codes(x) == {"unapproved_cross_border_transfers_present"}
        assert x["findings"][0]["control"] == "SOV-03"
        assert x["control_results"]["SOV-03"] == "fail"
    else:
        assert x["findings"] == []


def test_c5_attestation_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_c5_attestation_date": _ago(365)}),
        ("C366", {"last_c5_attestation_date": _ago(366)}),
        ("MISSING", {"last_c5_attestation_date": None}),
        ("BAD", {"last_c5_attestation_date": "not-a-date"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_c5_attestation"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_c5_attestation"}, k
    assert _one(d, "MISSING")["c5_attestation_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "C366")["c5_attestation_age_days"] == 366
    assert _one(d, "C366")["control_results"]["SOV-01"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_irap_assessment_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("I365", {"last_irap_assessment_date": _ago(365)}),
        ("I366", {"last_irap_assessment_date": _ago(366)}),
        ("MISSING", {"last_irap_assessment_date": None}),
        ("BAD", {"last_irap_assessment_date": "2026-13-01"}),
    ]))
    assert _one(d, "I365")["status"] == "compliant" and _one(d, "I365")["stale_irap_assessment"] is False
    for k in ("I366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_irap_assessment"}, k
    assert _one(d, "I366")["irap_assessment_age_days"] == 366
    assert _one(d, "I366")["control_results"]["SOV-02"] == "at_risk"


def test_invalid_sovereign_regime_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("REGIME-BAD", {"sovereign_regime": "shadow_unknown"}), ("REGIME-OK", {})]))
    x = _one(d, "REGIME-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_sovereign_regime"}
    assert x["control_results"]["SOV-01"] == "at_risk"
    assert _one(d, "REGIME-OK")["status"] == "compliant"


def test_all_recognized_sovereign_regimes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"REGIME-{i}", {"sovereign_regime": m}) for i, m in enumerate(REGIMES)]
                     + [("REGIME-ALT", {"sovereign_regime": "BSI-C5-Type2-Cloud"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "REGIME-ALT")["sovereign_regime"] == "bsi_c5_type2_cloud"
    d2 = _get(_custom(monkeypatch, [("REGIME-ALT2", {"sovereign_regime": "Five Eyes Protected Enclave"})]))
    assert _one(d2, "REGIME-ALT2")["sovereign_regime"] == "five_eyes_protected_enclave"
    assert _one(d2, "REGIME-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"sovereign_tenant_isolation_current": 0, "last_irap_assessment_date": None,
                   "last_c5_attestation_date": None, "sovereign_regime": "regime_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"sovereign_tenant_isolation_not_current", "stale_irap_assessment",
                         "stale_c5_attestation", "invalid_sovereign_regime"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_assessor_findings"] == 0 and x["unapproved_cross_border_transfers"] == 0


def test_sovereign_regime_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, sovereign_regime="bsi_c5_type2_cloud")) == ["SOV-S06", "SOV-S01"]
    d = _get(client, sovereign_regime="bsi_c5_irap_dual_region")
    assert _keys(d) == ["SOV-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["sovereign_regime"] == "bsi_c5_irap_dual_region"
    assert _keys(_get(client, sovereign_regime="BSI-C5-Type2-Cloud")) == ["SOV-S06", "SOV-S01"]
    assert _get(client, sovereign_regime="acsc_irap_protected")["summary"]["total_records"] == 1
    assert _get(client, sovereign_regime="eu_sovereign_eucs_high")["summary"]["total_records"] == 1
    assert _get(client, sovereign_regime="five_eyes_protected_enclave")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SOV-S05", "SOV-S06"]
    assert _keys(_get(client, status="at_risk")) == ["SOV-S03", "SOV-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SOV-S01", "SOV-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", sovereign_regime="bsi_c5_type2_cloud")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", sovereign_regime="regime_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"sovereign_regime": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, open_assessor_findings=1)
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
    d = kcontracts.build_govcon_bsi_c5_irap_sovereign_cloud_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"SOV-S03", "SOV-S04", "SOV-S05", "SOV-S06"}
    assert d["findings"][0]["program_code"] == "SOV-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("BSI C5:2020", "ACSC ISM / IRAP PROTECTED", "BSI C5:2020 / SecNumCloud",
                       "BSI C5:2020 CRY", "EUCS High", "IRAP PROTECTED"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3250_govcon_bsi_c5_irap_sovereign_cloud_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_bsi_c5_irap_sovereign_cloud_audit)
    assert "FROM k_govcon_bsi_c5_irap_sovereign_cloud_audits WHERE org_id = ?" in src
    assert "ensure_govcon_bsi_c5_irap_sovereign_cloud_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_bsi_c5_irap_sovereign_cloud_audit).lower()
    block += kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_BSI_C5_IRAP_SOVEREIGN_CLOUD_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
