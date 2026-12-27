"""Tests for v32.30 ISO/IEC 27701 Privacy Information Management (PIMS) & ISO 22301 Business Continuity (BCMS) Enterprise Resilience Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3230_bcm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3230_govcon_iso27701_pims_iso22301_bcms_audits"

URL = "/api/v1/contracts/govcon-iso27701-pims-iso22301-bcms-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_iso27701_pims_iso22301_bcms_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "resilience_scope",
    "resilience_lead", "contract_value_usd", "pims_certification_current",
    "ropa_register_current", "privacy_by_design_dpia_current",
    "subprocessor_tia_enforcement_current", "bcms_bia_current",
    "tiered_rto_rpo_alignment_current", "immutable_offsite_backup_airgap_current",
    "regional_failover_restoration_time_verified", "crisis_comms_tree_current",
    "annual_continuity_tabletop_ready", "surveillance_ncr_closure_current",
    "internal_pims_bcms_audit_cadence_current",
    "open_surveillance_ncrs", "rto_sla_breach_count",
    "last_bia_refresh_date", "last_failover_exercise_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_iso27701_pims_iso22301_bcms_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "pims_certification_current", "ropa_register_current",
    "privacy_by_design_dpia_current", "subprocessor_tia_enforcement_current",
    "bcms_bia_current", "tiered_rto_rpo_alignment_current",
    "immutable_offsite_backup_airgap_current", "regional_failover_restoration_time_verified",
    "crisis_comms_tree_current", "annual_continuity_tabletop_ready",
    "surveillance_ncr_closure_current", "internal_pims_bcms_audit_cadence_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_CLAUSE_REFS)
CONTROLS = ["BCM-01", "BCM-02", "BCM-03", "BCM-04", "BCM-05", "BCM-06"]
SCOPES = ["iso27701_pii_controller", "iso27701_pii_processor", "iso22301_tier1_enterprise_bcms",
          "iso22301_cloud_region_failover", "iso27701_22301_dual_certified"]
SEED_KEYS = ["BCM-S01", "BCM-S02", "BCM-S03", "BCM-S04", "BCM-S05", "BCM-S06"]
SEVERITY_SORTED = ["BCM-S05", "BCM-S06", "BCM-S03", "BCM-S04", "BCM-S01", "BCM-S02"]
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
    kcontracts.ensure_govcon_iso27701_pims_iso22301_bcms_audits_table()
    c.execute("DELETE FROM k_govcon_iso27701_pims_iso22301_bcms_audits")


def _row(c, key, **kw):
    # Default: healthy ISO/IEC 27701 PII controller program, every BCM-01..BCM-06 control
    # in place, no open surveillance NCRs, no RTO SLA breaches,
    # BIA refresh 60 days ago, failover exercise 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test PII Controller Program",
        business_unit="Test Privacy and Continuity Unit", resilience_scope="iso27701_pii_controller",
        resilience_lead="Test Resilience Lead", contract_value_usd=1000000.0,
        pims_certification_current=1, ropa_register_current=1,
        privacy_by_design_dpia_current=1, subprocessor_tia_enforcement_current=1,
        bcms_bia_current=1, tiered_rto_rpo_alignment_current=1,
        immutable_offsite_backup_airgap_current=1, regional_failover_restoration_time_verified=1,
        crisis_comms_tree_current=1, annual_continuity_tabletop_ready=1,
        surveillance_ncr_closure_current=1, internal_pims_bcms_audit_cadence_current=1,
        open_surveillance_ncrs=0, rto_sla_breach_count=0,
        last_bia_refresh_date=_ago(60), last_failover_exercise_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3230_bcm", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_iso27701_pims_iso22301_bcms_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_iso27701_pims_iso22301_bcms_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_iso27701_pims_iso22301_bcms_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_iso27701_pims_iso22301_bcms_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_surveillance_ncrs", "rto_sla_breach_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "resilience_scope",
                    "resilience_lead", "contract_value_usd", "open_surveillance_ncrs",
                    "rto_sla_breach_count"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_bia_refresh_date", "last_failover_exercise_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_iso27701_pims_iso22301_bcms_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27701_pims_iso22301_bcms_audits")
    kcontracts.ensure_govcon_iso27701_pims_iso22301_bcms_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27701_pims_iso22301_bcms_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_iso27701_pims_iso22301_bcms_audits_table()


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
    assert d["filters"] == {"resilience_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "ISO/IEC 27701" in controls[0][1]
    assert "PIMS Certification Currency" in controls[0][1]
    assert "Record of Processing Activities (RoPA) Register" in controls[0][1]
    assert controls[0][2] == "ISO/IEC 27701:2019 Clause 7"
    assert "Privacy-by-Design DPIA Completion" in controls[1][1]
    assert "Sub-Processor Transfer-Impact Assessment (TIA) Enforcement" in controls[1][1]
    assert controls[1][2] == "ISO/IEC 27701:2019 Clause 7.2.5"
    assert "ISO 22301" in controls[2][1]
    assert "Business Impact Analysis (BIA) Currency" in controls[2][1]
    assert "Tiered RTO/RPO Target Alignment" in controls[2][1]
    assert controls[2][2] == "ISO 22301:2019 Clause 8.2"
    assert "Immutable Off-Site Backup Air-Gap" in controls[3][1]
    assert "Regional Failover Restoration-Time Verification" in controls[3][1]
    assert controls[3][2] == "ISO 22301:2019 Clause 8.4"
    assert "Crisis-Management Executive Communications Tree" in controls[4][1]
    assert "Annual Continuity Tabletop Exercise Readiness" in controls[4][1]
    assert controls[4][2] == "ISO 22301:2019 Clause 8.5"
    assert "Accredited Registrar Surveillance-Audit Non-Conformity Closure" in controls[5][1]
    assert "Internal PIMS/BCMS Audit Cadence" in controls[5][1]
    assert controls[5][2] == "ISO 22301:2019 Clause 9.2"
    assert tuple(kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_BIA_REFRESH_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_FAILOVER_EXERCISE_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, resilience_scope, contract_value_usd "
                         "FROM k_govcon_iso27701_pims_iso22301_bcms_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["iso27701_pii_controller", "iso22301_tier1_enterprise_bcms",
                                    "iso27701_pii_processor", "iso22301_cloud_region_failover",
                                    "iso27701_22301_dual_certified", "iso22301_cloud_region_failover"]
    assert sum(r[2] for r in rows) == 920000000.0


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
    assert sm["portfolio_value_usd"] == 920000000.0
    assert sm["at_risk_value_usd"] == 520000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [185000000.0, 215000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 135000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 270000000.0
    assert sum(by["non_compliant"]) == 250000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["BCM-01"]["failing_count"] == 1 and roll["BCM-01"]["at_risk_count"] == 0
    assert roll["BCM-02"]["failing_count"] == 1 and roll["BCM-02"]["at_risk_count"] == 0
    assert roll["BCM-03"]["failing_count"] == 1 and roll["BCM-03"]["at_risk_count"] == 1
    assert roll["BCM-04"]["failing_count"] == 1 and roll["BCM-04"]["at_risk_count"] == 1
    assert roll["BCM-05"]["failing_count"] == 1 and roll["BCM-05"]["at_risk_count"] == 0
    assert roll["BCM-06"]["failing_count"] == 1 and roll["BCM-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "BCM-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["resilience_scope"] == "iso27701_pii_controller"
    assert a["bia_refresh_age_days"] == 60 and a["failover_exercise_age_days"] == 40
    assert a["open_surveillance_ncrs"] == 0 and a["rto_sla_breach_count"] == 0
    assert a["contract_value_usd"] == 215000000.0
    assert "PII Controller" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "BCM-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["resilience_scope"] == "iso22301_tier1_enterprise_bcms"
    assert b["bia_refresh_age_days"] == 90 and b["failover_exercise_age_days"] == 70
    assert b["contract_value_usd"] == 185000000.0
    assert "Tier-1 Enterprise BCMS" in b["program_name"]


def test_seeded_at_risk_stale_bia_refresh(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BCM-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_bia_refresh"}
    assert x["findings"][0]["clause_ref"] == "ISO 22301:2019 Clause 8.2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "BCM-03"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["resilience_scope"] == "iso27701_pii_processor"
    assert x["bia_refresh_age_days"] == 400 and x["stale_bia_refresh"] is True
    assert x["stale_failover_exercise"] is False
    assert x["control_results"]["BCM-03"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_failover_exercise(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BCM-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_failover_exercise"}
    assert x["findings"][0]["clause_ref"] == "ISO 22301:2019 Clause 8.4"
    assert x["findings"][0]["control"] == "BCM-04"
    assert "200 days ago" in x["findings"][0]["message"]
    assert x["resilience_scope"] == "iso22301_cloud_region_failover"
    assert x["failover_exercise_age_days"] == 200 and x["stale_failover_exercise"] is True
    assert x["stale_bia_refresh"] is False
    assert x["control_results"]["BCM-04"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_pims_certification_and_open_ncrs(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BCM-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"pims_certification_not_current", "ropa_register_not_current",
                         "surveillance_ncr_closure_not_current", "internal_pims_bcms_audit_cadence_not_current",
                         "open_surveillance_ncrs_present"}
    assert x["resilience_scope"] == "iso27701_22301_dual_certified"
    assert x["control_results"]["BCM-01"] == "fail"
    assert x["control_results"]["BCM-06"] == "fail"
    assert x["control_results"]["BCM-02"] == "pass"
    assert x["open_surveillance_ncrs"] == 2
    assert "2 open" in next(
        f["message"] for f in x["findings"] if f["code"] == "open_surveillance_ncrs_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 135000000.0
    assert "Dual-Certified" in x["program_name"]


def test_seeded_non_compliant_dpia_rto_backup_and_crisis(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BCM-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"privacy_by_design_dpia_not_current", "subprocessor_tia_enforcement_not_current",
                         "bcms_bia_not_current", "tiered_rto_rpo_alignment_not_current",
                         "rto_sla_breaches_present",
                         "immutable_offsite_backup_airgap_not_current",
                         "regional_failover_restoration_time_not_verified",
                         "crisis_comms_tree_not_current", "annual_continuity_tabletop_not_ready"}
    assert {f["control"] for f in x["findings"]} == {"BCM-02", "BCM-03", "BCM-04", "BCM-05"}
    assert x["rto_sla_breach_count"] == 3 and x["open_surveillance_ncrs"] == 0
    assert "3 RTO SLA breach" in next(
        f["message"] for f in x["findings"] if f["code"] == "rto_sla_breaches_present")
    assert x["resilience_scope"] == "iso22301_cloud_region_failover"
    assert x["contract_value_usd"] == 115000000.0


@pytest.mark.parametrize("col,code,control", [
    ("pims_certification_current", "pims_certification_not_current", "BCM-01"),
    ("ropa_register_current", "ropa_register_not_current", "BCM-01"),
    ("privacy_by_design_dpia_current", "privacy_by_design_dpia_not_current", "BCM-02"),
    ("subprocessor_tia_enforcement_current", "subprocessor_tia_enforcement_not_current", "BCM-02"),
    ("bcms_bia_current", "bcms_bia_not_current", "BCM-03"),
    ("tiered_rto_rpo_alignment_current", "tiered_rto_rpo_alignment_not_current", "BCM-03"),
    ("immutable_offsite_backup_airgap_current", "immutable_offsite_backup_airgap_not_current", "BCM-04"),
    ("regional_failover_restoration_time_verified", "regional_failover_restoration_time_not_verified", "BCM-04"),
    ("crisis_comms_tree_current", "crisis_comms_tree_not_current", "BCM-05"),
    ("annual_continuity_tabletop_ready", "annual_continuity_tabletop_not_ready", "BCM-05"),
    ("surveillance_ncr_closure_current", "surveillance_ncr_closure_not_current", "BCM-06"),
    ("internal_pims_bcms_audit_cadence_current", "internal_pims_bcms_audit_cadence_not_current", "BCM-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("ncrs,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_open_surveillance_ncrs_threshold(monkeypatch, ncrs, expected):
    d = _get(_custom(monkeypatch, [("NCR", {"open_surveillance_ncrs": ncrs})]))
    x = _one(d, "NCR")
    assert x["status"] == expected
    assert x["open_surveillance_ncrs"] == ncrs
    if expected == "non_compliant":
        assert _codes(x) == {"open_surveillance_ncrs_present"}
        assert x["findings"][0]["control"] == "BCM-06"
        assert x["control_results"]["BCM-06"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("breaches,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_rto_sla_breach_count_threshold(monkeypatch, breaches, expected):
    d = _get(_custom(monkeypatch, [("RTO", {"rto_sla_breach_count": breaches})]))
    x = _one(d, "RTO")
    assert x["status"] == expected
    assert x["rto_sla_breach_count"] == breaches
    if expected == "non_compliant":
        assert _codes(x) == {"rto_sla_breaches_present"}
        assert x["findings"][0]["control"] == "BCM-03"
        assert x["control_results"]["BCM-03"] == "fail"
    else:
        assert x["findings"] == []


def test_bia_refresh_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B365", {"last_bia_refresh_date": _ago(365)}),
        ("B366", {"last_bia_refresh_date": _ago(366)}),
        ("MISSING", {"last_bia_refresh_date": None}),
        ("BAD", {"last_bia_refresh_date": "not-a-date"}),
    ]))
    assert _one(d, "B365")["status"] == "compliant" and _one(d, "B365")["stale_bia_refresh"] is False
    for k in ("B366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_bia_refresh"}, k
    assert _one(d, "MISSING")["bia_refresh_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "B366")["bia_refresh_age_days"] == 366
    assert _one(d, "B366")["control_results"]["BCM-03"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_failover_exercise_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("T180", {"last_failover_exercise_date": _ago(180)}),
        ("T181", {"last_failover_exercise_date": _ago(181)}),
        ("MISSING", {"last_failover_exercise_date": None}),
        ("BAD", {"last_failover_exercise_date": "2026-13-01"}),
    ]))
    assert _one(d, "T180")["status"] == "compliant" and _one(d, "T180")["stale_failover_exercise"] is False
    for k in ("T181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_failover_exercise"}, k
    assert _one(d, "T181")["failover_exercise_age_days"] == 181
    assert _one(d, "T181")["control_results"]["BCM-04"] == "at_risk"


def test_invalid_resilience_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"resilience_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_resilience_scope"}
    assert x["control_results"]["BCM-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_resilience_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"resilience_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"resilience_scope": "ISO27701-PII-Controller"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["resilience_scope"] == "iso27701_pii_controller"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"resilience_scope": "ISO22301 Cloud Region Failover"})]))
    assert _one(d2, "SCOPE-ALT2")["resilience_scope"] == "iso22301_cloud_region_failover"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"privacy_by_design_dpia_current": 0, "last_failover_exercise_date": None,
                   "last_bia_refresh_date": None, "resilience_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"privacy_by_design_dpia_not_current", "stale_failover_exercise",
                         "stale_bia_refresh", "invalid_resilience_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_surveillance_ncrs"] == 0 and x["rto_sla_breach_count"] == 0


def test_resilience_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, resilience_scope="iso22301_cloud_region_failover")) == ["BCM-S06", "BCM-S04"]
    d = _get(client, resilience_scope="iso27701_pii_processor")
    assert _keys(d) == ["BCM-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["resilience_scope"] == "iso27701_pii_processor"
    assert _keys(_get(client, resilience_scope="ISO22301-Cloud-Region-Failover")) == ["BCM-S06", "BCM-S04"]
    assert _get(client, resilience_scope="iso27701_pii_controller")["summary"]["total_records"] == 1
    assert _get(client, resilience_scope="iso22301_tier1_enterprise_bcms")["summary"]["total_records"] == 1
    assert _get(client, resilience_scope="iso27701_22301_dual_certified")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["BCM-S05", "BCM-S06"]
    assert _keys(_get(client, status="at_risk")) == ["BCM-S03", "BCM-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["BCM-S01", "BCM-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", resilience_scope="iso22301_cloud_region_failover")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", resilience_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"resilience_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, open_surveillance_ncrs=1)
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
    d = kcontracts.build_govcon_iso27701_pims_iso22301_bcms_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"BCM-S03", "BCM-S04", "BCM-S05", "BCM-S06"}
    assert d["findings"][0]["program_code"] == "BCM-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("ISO/IEC 27701:2019 Clause 7", "ISO/IEC 27701:2019 Clause 7.2.5", "ISO 22301:2019 Clause 8.2",
                       "ISO 22301:2019 Clause 8.4", "ISO 22301:2019 Clause 8.5", "ISO 22301:2019 Clause 9.2"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3230_govcon_iso27701_pims_iso22301_bcms_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_iso27701_pims_iso22301_bcms_audit)
    assert "FROM k_govcon_iso27701_pims_iso22301_bcms_audits WHERE org_id = ?" in src
    assert "ensure_govcon_iso27701_pims_iso22301_bcms_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_iso27701_pims_iso22301_bcms_audit).lower()
    block += kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_ISO27701_PIMS_ISO22301_BCMS_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
