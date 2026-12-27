"""Tests for v31.40 CMS MARS-E v2.2 / ARS v5.1 Federal Health Exchange & Medicaid Contractor Security Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3140_cms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3140_govcon_cms_marse_ars_health_audits"

URL = "/api/v1/contracts/govcon-cms-marse-ars-health-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cms_marse_ars_health_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "cms_scope",
    "isso_lead", "contract_value_usd", "cfacts_authority_package_current", "annual_sca_current",
    "fds_hub_interconnection_current", "fips_140_3_encryption_enforced", "pia_current", "sorn_current",
    "enrollee_consent_audit_current", "iscm_continuous_monitoring_active", "baseline_configuration_drift_enforced",
    "ial2_aal2_mfa_enforced", "session_timeout_enforced", "pam_enforced", "csirc_incident_runbook_current",
    "continuity_failover_exercise_current", "open_high_poam_items", "critical_vuln_sla_breaches",
    "last_sca_date", "last_failover_drill_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_cms_marse_ars_health_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "cfacts_authority_package_current", "annual_sca_current",
    "fds_hub_interconnection_current", "fips_140_3_encryption_enforced",
    "pia_current", "sorn_current", "enrollee_consent_audit_current",
    "iscm_continuous_monitoring_active", "baseline_configuration_drift_enforced",
    "ial2_aal2_mfa_enforced", "session_timeout_enforced", "pam_enforced",
    "csirc_incident_runbook_current", "continuity_failover_exercise_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_CLAUSE_REFS)
CONTROLS = ["CMS-01", "CMS-02", "CMS-03", "CMS-04", "CMS-05", "CMS-06"]
SCOPES = ["cms_marse_aca_exchange", "cms_ars_medicare_mac", "cms_medicaid_mmis_mes", "cms_fds_hub_connector",
          "cms_qio_analytics_enclave"]
SEED_KEYS = ["CMS-H01", "CMS-H02", "CMS-H03", "CMS-H04", "CMS-H05", "CMS-H06"]
SEVERITY_SORTED = ["CMS-H05", "CMS-H06", "CMS-H03", "CMS-H04", "CMS-H01", "CMS-H02"]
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
    kcontracts.ensure_govcon_cms_marse_ars_health_audits_table()
    c.execute("DELETE FROM k_govcon_cms_marse_ars_health_audits")


def _row(c, key, **kw):
    # Default: healthy CMS MARS-E v2.2 federal health exchange platform, every CMS-01..CMS-06 control
    # in place, no open high POA&M items, no critical vulnerability SLA breaches, SCA 90 days ago,
    # failover drill 150 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Health Exchange Program",
        business_unit="Test Business Unit", cms_scope="cms_marse_aca_exchange", isso_lead="Test ISSO Lead",
        contract_value_usd=1000000.0, cfacts_authority_package_current=1, annual_sca_current=1,
        fds_hub_interconnection_current=1, fips_140_3_encryption_enforced=1, pia_current=1, sorn_current=1,
        enrollee_consent_audit_current=1, iscm_continuous_monitoring_active=1,
        baseline_configuration_drift_enforced=1, ial2_aal2_mfa_enforced=1, session_timeout_enforced=1,
        pam_enforced=1, csirc_incident_runbook_current=1, continuity_failover_exercise_current=1,
        open_high_poam_items=0, critical_vuln_sla_breaches=0,
        last_sca_date=_ago(90), last_failover_drill_date=_ago(150),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3140_cms", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_cms_marse_ars_health_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cms_marse_ars_health_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_cms_marse_ars_health_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_cms_marse_ars_health_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_high_poam_items", "critical_vuln_sla_breaches", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "cms_scope",
                    "isso_lead", "contract_value_usd", "open_high_poam_items", "critical_vuln_sla_breaches"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_sca_date", "last_failover_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_cms_marse_ars_health_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cms_marse_ars_health_audits")
    kcontracts.ensure_govcon_cms_marse_ars_health_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cms_marse_ars_health_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_cms_marse_ars_health_audits_table()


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
    assert d["filters"] == {"cms_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "CFACTS System Authority Package" in controls[0][1]
    assert "Security Control Assessment (SCA) Currency" in controls[0][1]
    assert controls[0][2] == "CFACTS"
    assert "Federal Data Services (FDS) Hub Interconnection" in controls[1][1]
    assert "FIPS 140-3 Encryption" in controls[1][1]
    assert controls[1][2] == "FIPS 140-3"
    assert "Privacy Impact Assessment (PIA)" in controls[2][1]
    assert "Enrollee Consent Audit Controls" in controls[2][1]
    assert controls[2][2] == "ACA 45 CFR 155.260"
    assert "Continuous Monitoring (ISCM)" in controls[3][1] and "Baseline Configuration Drift" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 Rev. 5"
    assert "IAL2/AAL2 Multi-Factor Authentication" in controls[4][1] and "PAM" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-63-3 IAL2/AAL2"
    assert "CMS CSIRC 1-Hour Cyber-Incident Reporting Runbook" in controls[5][1]
    assert "Failover Restoration Exercise" in controls[5][1]
    assert controls[5][2] == "CMS CSIRC"
    assert tuple(kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_SCA_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_FAILOVER_DRILL_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, cms_scope, contract_value_usd "
                         "FROM k_govcon_cms_marse_ars_health_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["cms_marse_aca_exchange", "cms_ars_medicare_mac", "cms_medicaid_mmis_mes",
                                    "cms_fds_hub_connector", "cms_qio_analytics_enclave", "cms_marse_aca_exchange"]
    assert sum(r[2] for r in rows) == 910000000.0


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
    assert sm["portfolio_value_usd"] == 910000000.0
    assert sm["at_risk_value_usd"] == 515000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 215000000.0]
    assert sorted(by["at_risk"]) == [120000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 135000000.0]
    assert sum(by["compliant"]) == 395000000.0
    assert sum(by["at_risk"]) == 265000000.0
    assert sum(by["non_compliant"]) == 250000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 515000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["CMS-01"]["failing_count"] == 1 and roll["CMS-01"]["at_risk_count"] == 1
    assert roll["CMS-02"]["failing_count"] == 1 and roll["CMS-02"]["at_risk_count"] == 0
    assert roll["CMS-03"]["failing_count"] == 1 and roll["CMS-03"]["at_risk_count"] == 0
    assert roll["CMS-04"]["failing_count"] == 1 and roll["CMS-04"]["at_risk_count"] == 0
    assert roll["CMS-05"]["failing_count"] == 1 and roll["CMS-05"]["at_risk_count"] == 0
    assert roll["CMS-06"]["failing_count"] == 1 and roll["CMS-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CMS-H01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["cms_scope"] == "cms_marse_aca_exchange"
    assert a["sca_age_days"] == 90 and a["failover_drill_age_days"] == 150
    assert a["open_high_poam_items"] == 0 and a["critical_vuln_sla_breaches"] == 0
    assert a["contract_value_usd"] == 215000000.0
    assert "Federal Health Exchange Eligibility and Enrollment Platform" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CMS-H02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["cms_scope"] == "cms_ars_medicare_mac"
    assert b["sca_age_days"] == 120 and b["failover_drill_age_days"] == 210
    assert b["contract_value_usd"] == 180000000.0
    assert "Medicare Administrative Contractor Claims Processing Enclave" in b["program_name"]


def test_seeded_at_risk_stale_sca(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CMS-H03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_sca"}
    assert x["findings"][0]["clause_ref"] == "CMS MARS-E v2.2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "CMS-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["cms_scope"] == "cms_medicaid_mmis_mes"
    assert x["sca_age_days"] == 400 and x["stale_sca"] is True
    assert x["stale_failover_drill"] is False
    assert x["control_results"]["CMS-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_failover_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CMS-H04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_failover_drill"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev. 5"
    assert x["findings"][0]["control"] == "CMS-06"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["cms_scope"] == "cms_fds_hub_connector"
    assert x["failover_drill_age_days"] == 410 and x["stale_failover_drill"] is True
    assert x["stale_sca"] is False
    assert x["control_results"]["CMS-06"] == "at_risk"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_cfacts_sca_and_poam(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CMS-H05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cfacts_authority_package_not_current", "annual_sca_not_current",
                         "open_high_poam_items_present"}
    assert x["open_high_poam_items"] == 3
    assert x["cms_scope"] == "cms_qio_analytics_enclave"
    assert x["control_results"]["CMS-01"] == "fail"
    assert x["control_results"]["CMS-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 135000000.0
    assert "Quality Improvement Organization Analytics Enclave" in x["program_name"]


def test_seeded_non_compliant_health_exchange_controls(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CMS-H06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fds_hub_interconnection_not_current", "fips_140_3_encryption_missing",
                         "pia_not_current", "sorn_not_current", "enrollee_consent_audit_not_current",
                         "iscm_continuous_monitoring_inactive", "baseline_configuration_drift_not_enforced",
                         "critical_vuln_sla_breaches_present", "ial2_aal2_mfa_missing", "session_timeout_missing",
                         "pam_missing", "csirc_incident_runbook_not_current",
                         "continuity_failover_exercise_not_current"}
    assert {f["control"] for f in x["findings"]} == {"CMS-02", "CMS-03", "CMS-04", "CMS-05", "CMS-06"}
    assert x["critical_vuln_sla_breaches"] == 2
    assert "2 critical vulnerability" in next(
        f["message"] for f in x["findings"] if f["code"] == "critical_vuln_sla_breaches_present")
    assert x["cms_scope"] == "cms_marse_aca_exchange"
    assert x["contract_value_usd"] == 115000000.0
    assert "State-Based Health Exchange Contractor Consumer Portal" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("cfacts_authority_package_current", "cfacts_authority_package_not_current", "CMS-01"),
    ("annual_sca_current", "annual_sca_not_current", "CMS-01"),
    ("fds_hub_interconnection_current", "fds_hub_interconnection_not_current", "CMS-02"),
    ("fips_140_3_encryption_enforced", "fips_140_3_encryption_missing", "CMS-02"),
    ("pia_current", "pia_not_current", "CMS-03"),
    ("sorn_current", "sorn_not_current", "CMS-03"),
    ("enrollee_consent_audit_current", "enrollee_consent_audit_not_current", "CMS-03"),
    ("iscm_continuous_monitoring_active", "iscm_continuous_monitoring_inactive", "CMS-04"),
    ("baseline_configuration_drift_enforced", "baseline_configuration_drift_not_enforced", "CMS-04"),
    ("ial2_aal2_mfa_enforced", "ial2_aal2_mfa_missing", "CMS-05"),
    ("session_timeout_enforced", "session_timeout_missing", "CMS-05"),
    ("pam_enforced", "pam_missing", "CMS-05"),
    ("csirc_incident_runbook_current", "csirc_incident_runbook_not_current", "CMS-06"),
    ("continuity_failover_exercise_current", "continuity_failover_exercise_not_current", "CMS-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_open_high_poam_items_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("POAM-2", {"open_high_poam_items": 2}), ("POAM-0", {})]))
    x = _one(d, "POAM-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_high_poam_items_present"}
    assert "2 open high POA&M item" in x["findings"][0]["message"]
    assert x["findings"][0]["control"] == "CMS-01"
    assert x["control_results"]["CMS-01"] == "fail"
    assert _one(d, "POAM-0")["status"] == "compliant"


@pytest.mark.parametrize("breaches,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_critical_vuln_sla_breaches_threshold(monkeypatch, breaches, expected):
    d = _get(_custom(monkeypatch, [("VULN", {"critical_vuln_sla_breaches": breaches})]))
    x = _one(d, "VULN")
    assert x["status"] == expected
    assert x["critical_vuln_sla_breaches"] == breaches
    if expected == "non_compliant":
        assert _codes(x) == {"critical_vuln_sla_breaches_present"}
        assert x["findings"][0]["control"] == "CMS-04"
        assert x["control_results"]["CMS-04"] == "fail"
    else:
        assert x["findings"] == []


def test_sca_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S365", {"last_sca_date": _ago(365)}),
        ("S366", {"last_sca_date": _ago(366)}),
        ("MISSING", {"last_sca_date": None}),
        ("BAD", {"last_sca_date": "not-a-date"}),
    ]))
    assert _one(d, "S365")["status"] == "compliant" and _one(d, "S365")["stale_sca"] is False
    for k in ("S366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_sca"}, k
    assert _one(d, "MISSING")["sca_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S366")["sca_age_days"] == 366
    assert _one(d, "S366")["control_results"]["CMS-01"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_failover_drill_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("F365", {"last_failover_drill_date": _ago(365)}),
        ("F366", {"last_failover_drill_date": _ago(366)}),
        ("MISSING", {"last_failover_drill_date": None}),
        ("BAD", {"last_failover_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "F365")["status"] == "compliant" and _one(d, "F365")["stale_failover_drill"] is False
    for k in ("F366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_failover_drill"}, k
    assert _one(d, "F366")["failover_drill_age_days"] == 366
    assert _one(d, "F366")["control_results"]["CMS-06"] == "at_risk"


def test_invalid_cms_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"cms_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_cms_scope"}
    assert x["control_results"]["CMS-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_cms_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"cms_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"cms_scope": "CMS-MARSE-ACA-Exchange"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["cms_scope"] == "cms_marse_aca_exchange"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"cms_scope": "CMS QIO Analytics Enclave"})]))
    assert _one(d2, "SCOPE-ALT2")["cms_scope"] == "cms_qio_analytics_enclave"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"fds_hub_interconnection_current": 0, "last_sca_date": None,
                   "last_failover_drill_date": None, "cms_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fds_hub_interconnection_not_current", "stale_sca", "stale_failover_drill",
                         "invalid_cms_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_high_poam_items"] == 0 and x["critical_vuln_sla_breaches"] == 0


def test_cms_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, cms_scope="cms_marse_aca_exchange")) == ["CMS-H06", "CMS-H01"]
    d = _get(client, cms_scope="cms_medicaid_mmis_mes")
    assert _keys(d) == ["CMS-H03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["cms_scope"] == "cms_medicaid_mmis_mes"
    assert _keys(_get(client, cms_scope="CMS-MARSE-ACA-Exchange")) == ["CMS-H06", "CMS-H01"]
    assert _get(client, cms_scope="cms_ars_medicare_mac")["summary"]["total_records"] == 1
    assert _get(client, cms_scope="cms_fds_hub_connector")["summary"]["total_records"] == 1
    assert _get(client, cms_scope="cms_qio_analytics_enclave")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CMS-H05", "CMS-H06"]
    assert _keys(_get(client, status="at_risk")) == ["CMS-H03", "CMS-H04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CMS-H01", "CMS-H02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", cms_scope="cms_marse_aca_exchange")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", cms_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"cms_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, fips_140_3_encryption_enforced=0)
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
    d = kcontracts.build_govcon_cms_marse_ars_health_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"CMS-H03", "CMS-H04", "CMS-H05", "CMS-H06"}
    assert d["findings"][0]["program_code"] == "CMS-H05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("CMS MARS-E v2.2", "CMS ARS v5.1", "CFACTS", "ACA 45 CFR 155.260",
                               "NIST SP 800-53 Rev. 5", "NIST SP 800-63-3 IAL2/AAL2", "FIPS 140-3",
                               "CMS CSIRC", "Federal Data Services (FDS) Hub")), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3140_govcon_cms_marse_ars_health_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_cms_marse_ars_health_audit)
    assert "FROM k_govcon_cms_marse_ars_health_audits WHERE org_id = ?" in src
    assert "ensure_govcon_cms_marse_ars_health_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_cms_marse_ars_health_audit).lower()
    block += kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_CMS_MARSE_ARS_HEALTH_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
