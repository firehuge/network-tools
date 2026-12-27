"""Tests for v32.70 ISO/IEC 27017 / 27018 Cloud Security & Public-Cloud PII Protection + UK Cyber Essentials Plus Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3270_cld_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3270_govcon_iso27017_27018_ceplus_cloud_audits"

URL = "/api/v1/contracts/govcon-iso27017-27018-ceplus-cloud-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_iso27017_27018_ceplus_cloud_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "cloud_assurance_scope",
    "cloud_assurance_lead", "contract_value_usd", "shared_responsibility_matrix_current",
    "tenant_isolation_controls_current", "pii_purpose_limitation_current",
    "zero_unapproved_marketing_profiling_current", "pii_return_crypto_erasure_current",
    "subprocessor_disclosure_register_current", "ceplus_endpoint_mobile_sample_testing_current",
    "zero_open_critical_high_cves_current", "boundary_firewall_secure_config_current",
    "security_update_14day_enforcement_current", "annual_iasme_iso_surveillance_recert_current",
    "multitenant_cloud_audit_log_retention_current",
    "open_ceplus_critical_vulns", "unapproved_pii_marketing_uses",
    "last_iso27017_27018_audit_date", "last_ceplus_sample_test_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_iso27017_27018_ceplus_cloud_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "shared_responsibility_matrix_current", "tenant_isolation_controls_current",
    "pii_purpose_limitation_current", "zero_unapproved_marketing_profiling_current",
    "pii_return_crypto_erasure_current", "subprocessor_disclosure_register_current",
    "ceplus_endpoint_mobile_sample_testing_current", "zero_open_critical_high_cves_current",
    "boundary_firewall_secure_config_current", "security_update_14day_enforcement_current",
    "annual_iasme_iso_surveillance_recert_current", "multitenant_cloud_audit_log_retention_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_CLAUSE_REFS)
CONTROLS = ["CLD-01", "CLD-02", "CLD-03", "CLD-04", "CLD-05", "CLD-06"]
SCOPES = ["iso27017_csp_iaas_paas", "iso27018_public_cloud_pii", "uk_ce_plus_public_sector",
          "iso27017_27018_dual_saas", "uk_crown_commercial_g_cloud"]
SEED_KEYS = ["CLD-S01", "CLD-S02", "CLD-S03", "CLD-S04", "CLD-S05", "CLD-S06"]
SEVERITY_SORTED = ["CLD-S05", "CLD-S06", "CLD-S03", "CLD-S04", "CLD-S01", "CLD-S02"]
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
    kcontracts.ensure_govcon_iso27017_27018_ceplus_cloud_audits_table()
    c.execute("DELETE FROM k_govcon_iso27017_27018_ceplus_cloud_audits")


def _row(c, key, **kw):
    # Default: healthy ISO/IEC 27017 CSP IaaS/PaaS cloud assurance program, every CLD-01..CLD-06
    # control in place, no open CE Plus critical vulnerabilities, no unapproved PII marketing uses,
    # ISO audit 40 days ago, CE Plus sample test 60 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test ISO/IEC 27017 CSP IaaS/PaaS Cloud Program",
        business_unit="Test Cloud Assurance Unit", cloud_assurance_scope="iso27017_csp_iaas_paas",
        cloud_assurance_lead="Test Cloud Assurance Lead", contract_value_usd=1000000.0,
        shared_responsibility_matrix_current=1, tenant_isolation_controls_current=1,
        pii_purpose_limitation_current=1, zero_unapproved_marketing_profiling_current=1,
        pii_return_crypto_erasure_current=1, subprocessor_disclosure_register_current=1,
        ceplus_endpoint_mobile_sample_testing_current=1, zero_open_critical_high_cves_current=1,
        boundary_firewall_secure_config_current=1, security_update_14day_enforcement_current=1,
        annual_iasme_iso_surveillance_recert_current=1, multitenant_cloud_audit_log_retention_current=1,
        open_ceplus_critical_vulns=0, unapproved_pii_marketing_uses=0,
        last_iso27017_27018_audit_date=_ago(40), last_ceplus_sample_test_date=_ago(60),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3270_cld", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_iso27017_27018_ceplus_cloud_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_iso27017_27018_ceplus_cloud_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_iso27017_27018_ceplus_cloud_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_iso27017_27018_ceplus_cloud_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_ceplus_critical_vulns", "unapproved_pii_marketing_uses", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "cloud_assurance_scope",
                    "cloud_assurance_lead", "contract_value_usd", "open_ceplus_critical_vulns",
                    "unapproved_pii_marketing_uses"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_iso27017_27018_audit_date", "last_ceplus_sample_test_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_iso27017_27018_ceplus_cloud_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27017_27018_ceplus_cloud_audits")
    kcontracts.ensure_govcon_iso27017_27018_ceplus_cloud_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27017_27018_ceplus_cloud_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_iso27017_27018_ceplus_cloud_audits_table()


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
    assert d["filters"] == {"cloud_assurance_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "ISO/IEC 27017" in controls[0][1]
    assert "Shared-Responsibility Matrix Currency" in controls[0][1]
    assert "Virtual-Network / Hypervisor Tenant Isolation Controls" in controls[0][1]
    assert controls[0][2] == "ISO/IEC 27017:2015"
    assert "ISO/IEC 27018" in controls[1][1]
    assert "Public-Cloud PII Processor Purpose Limitation" in controls[1][1]
    assert "Zero Unapproved Marketing / Profiling Uses" in controls[1][1]
    assert controls[1][2] == "ISO/IEC 27018:2019"
    assert "ISO/IEC 27018" in controls[2][1]
    assert "Customer PII Return / Cryptographic Erasure on Termination" in controls[2][1]
    assert "Sub-Processor Disclosure Register" in controls[2][1]
    assert controls[2][2] == "ISO/IEC 27018:2019 / NIST SP 800-53"
    assert "UK Cyber Essentials Plus" in controls[3][1]
    assert "Accredited Hands-On Endpoint / Mobile Sample Testing" in controls[3][1]
    assert "Zero Open Critical/High Unpatched CVEs" in controls[3][1]
    assert controls[3][2] == "NCSC UK Cyber Essentials Plus"
    assert "UK Cyber Essentials Plus" in controls[4][1]
    assert "Boundary Firewall / Secure-Config Baseline" in controls[4][1]
    assert "14-Day High/Critical Security-Update Enforcement" in controls[4][1]
    assert controls[4][2] == "NCSC UK Cyber Essentials Plus / IASME"
    assert "Annual Independent IASME / ISO 27017/27018 Surveillance Re-Certification" in controls[5][1]
    assert "Multi-Tenant Cloud Audit-Log Retention" in controls[5][1]
    assert controls[5][2] == "IASME / ISO/IEC 27017:2015 / ISO/IEC 27018:2019"
    assert tuple(kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_ISO_AUDIT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_CEPLUS_TEST_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, cloud_assurance_scope, contract_value_usd "
                         "FROM k_govcon_iso27017_27018_ceplus_cloud_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["iso27017_csp_iaas_paas", "iso27018_public_cloud_pii",
                                    "uk_ce_plus_public_sector", "iso27017_27018_dual_saas",
                                    "uk_crown_commercial_g_cloud", "iso27017_csp_iaas_paas"]
    assert sum(r[2] for r in rows) == 890000000.0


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
    assert sm["portfolio_value_usd"] == 890000000.0
    assert sm["at_risk_value_usd"] == 505000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [175000000.0, 210000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 140000000.0]
    assert sorted(by["non_compliant"]) == [110000000.0, 130000000.0]
    assert sum(by["compliant"]) == 385000000.0
    assert sum(by["at_risk"]) == 265000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 505000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["CLD-01"]["failing_count"] == 1 and roll["CLD-01"]["at_risk_count"] == 0
    assert roll["CLD-02"]["failing_count"] == 1 and roll["CLD-02"]["at_risk_count"] == 0
    assert roll["CLD-03"]["failing_count"] == 1 and roll["CLD-03"]["at_risk_count"] == 0
    assert roll["CLD-04"]["failing_count"] == 1 and roll["CLD-04"]["at_risk_count"] == 1
    assert roll["CLD-05"]["failing_count"] == 1 and roll["CLD-05"]["at_risk_count"] == 0
    assert roll["CLD-06"]["failing_count"] == 1 and roll["CLD-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CLD-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["cloud_assurance_scope"] == "iso27017_csp_iaas_paas"
    assert a["iso27017_27018_audit_age_days"] == 40 and a["ceplus_sample_test_age_days"] == 60
    assert a["open_ceplus_critical_vulns"] == 0 and a["unapproved_pii_marketing_uses"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "ISO/IEC 27017" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CLD-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["cloud_assurance_scope"] == "iso27018_public_cloud_pii"
    assert b["iso27017_27018_audit_age_days"] == 90 and b["ceplus_sample_test_age_days"] == 75
    assert b["contract_value_usd"] == 175000000.0
    assert "ISO/IEC 27018" in b["program_name"]


def test_seeded_at_risk_stale_iso_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CLD-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_iso27017_27018_audit"}
    assert x["findings"][0]["clause_ref"] == "IASME / ISO/IEC 27017:2015 / ISO/IEC 27018:2019"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "CLD-06"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["cloud_assurance_scope"] == "uk_ce_plus_public_sector"
    assert x["iso27017_27018_audit_age_days"] == 400 and x["stale_iso27017_27018_audit"] is True
    assert x["stale_ceplus_sample_test"] is False
    assert x["control_results"]["CLD-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_at_risk_stale_ceplus_sample_test(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CLD-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ceplus_sample_test"}
    assert x["findings"][0]["clause_ref"] == "NCSC UK Cyber Essentials Plus"
    assert x["findings"][0]["control"] == "CLD-04"
    assert "380 days ago" in x["findings"][0]["message"]
    assert x["cloud_assurance_scope"] == "iso27017_27018_dual_saas"
    assert x["ceplus_sample_test_age_days"] == 380 and x["stale_ceplus_sample_test"] is True
    assert x["stale_iso27017_27018_audit"] is False
    assert x["control_results"]["CLD-04"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_unapproved_pii_marketing(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CLD-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"shared_responsibility_matrix_not_current", "tenant_isolation_controls_not_current",
                         "pii_purpose_limitation_not_current",
                         "zero_unapproved_marketing_profiling_not_current",
                         "unapproved_pii_marketing_uses_present"}
    assert x["cloud_assurance_scope"] == "uk_crown_commercial_g_cloud"
    assert x["control_results"]["CLD-01"] == "fail"
    assert x["control_results"]["CLD-02"] == "fail"
    assert x["control_results"]["CLD-03"] == "pass"
    assert x["unapproved_pii_marketing_uses"] == 3
    assert "3 unapproved" in next(
        f["message"] for f in x["findings"] if f["code"] == "unapproved_pii_marketing_uses_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 130000000.0
    assert "G-Cloud" in x["program_name"]


def test_seeded_non_compliant_open_ceplus_vulns_and_surveillance(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CLD-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"pii_return_crypto_erasure_not_current", "subprocessor_disclosure_register_not_current",
                         "ceplus_endpoint_mobile_sample_testing_not_current",
                         "zero_open_critical_high_cves_not_current",
                         "open_ceplus_critical_vulns_present",
                         "boundary_firewall_secure_config_not_current",
                         "security_update_14day_enforcement_not_current",
                         "annual_iasme_iso_surveillance_recert_not_current",
                         "multitenant_cloud_audit_log_retention_not_current"}
    assert {f["control"] for f in x["findings"]} == {"CLD-03", "CLD-04", "CLD-05", "CLD-06"}
    assert x["open_ceplus_critical_vulns"] == 5 and x["unapproved_pii_marketing_uses"] == 0
    assert "5 open" in next(
        f["message"] for f in x["findings"] if f["code"] == "open_ceplus_critical_vulns_present")
    assert x["cloud_assurance_scope"] == "iso27017_csp_iaas_paas"
    assert x["contract_value_usd"] == 110000000.0


@pytest.mark.parametrize("col,code,control", [
    ("shared_responsibility_matrix_current", "shared_responsibility_matrix_not_current", "CLD-01"),
    ("tenant_isolation_controls_current", "tenant_isolation_controls_not_current", "CLD-01"),
    ("pii_purpose_limitation_current", "pii_purpose_limitation_not_current", "CLD-02"),
    ("zero_unapproved_marketing_profiling_current", "zero_unapproved_marketing_profiling_not_current", "CLD-02"),
    ("pii_return_crypto_erasure_current", "pii_return_crypto_erasure_not_current", "CLD-03"),
    ("subprocessor_disclosure_register_current", "subprocessor_disclosure_register_not_current", "CLD-03"),
    ("ceplus_endpoint_mobile_sample_testing_current", "ceplus_endpoint_mobile_sample_testing_not_current", "CLD-04"),
    ("zero_open_critical_high_cves_current", "zero_open_critical_high_cves_not_current", "CLD-04"),
    ("boundary_firewall_secure_config_current", "boundary_firewall_secure_config_not_current", "CLD-05"),
    ("security_update_14day_enforcement_current", "security_update_14day_enforcement_not_current", "CLD-05"),
    ("annual_iasme_iso_surveillance_recert_current", "annual_iasme_iso_surveillance_recert_not_current", "CLD-06"),
    ("multitenant_cloud_audit_log_retention_current", "multitenant_cloud_audit_log_retention_not_current", "CLD-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("vulns,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_open_ceplus_critical_vulns_threshold(monkeypatch, vulns, expected):
    d = _get(_custom(monkeypatch, [("VULN", {"open_ceplus_critical_vulns": vulns})]))
    x = _one(d, "VULN")
    assert x["status"] == expected
    assert x["open_ceplus_critical_vulns"] == vulns
    if expected == "non_compliant":
        assert _codes(x) == {"open_ceplus_critical_vulns_present"}
        assert x["findings"][0]["control"] == "CLD-04"
        assert x["control_results"]["CLD-04"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("uses,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unapproved_pii_marketing_uses_threshold(monkeypatch, uses, expected):
    d = _get(_custom(monkeypatch, [("MKT", {"unapproved_pii_marketing_uses": uses})]))
    x = _one(d, "MKT")
    assert x["status"] == expected
    assert x["unapproved_pii_marketing_uses"] == uses
    if expected == "non_compliant":
        assert _codes(x) == {"unapproved_pii_marketing_uses_present"}
        assert x["findings"][0]["control"] == "CLD-02"
        assert x["control_results"]["CLD-02"] == "fail"
    else:
        assert x["findings"] == []


def test_iso_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_iso27017_27018_audit_date": _ago(365)}),
        ("A366", {"last_iso27017_27018_audit_date": _ago(366)}),
        ("MISSING", {"last_iso27017_27018_audit_date": None}),
        ("BAD", {"last_iso27017_27018_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_iso27017_27018_audit"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_iso27017_27018_audit"}, k
    assert _one(d, "MISSING")["iso27017_27018_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["iso27017_27018_audit_age_days"] == 366
    assert _one(d, "A366")["control_results"]["CLD-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_ceplus_sample_test_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_ceplus_sample_test_date": _ago(365)}),
        ("C366", {"last_ceplus_sample_test_date": _ago(366)}),
        ("MISSING", {"last_ceplus_sample_test_date": None}),
        ("BAD", {"last_ceplus_sample_test_date": "2026-13-01"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_ceplus_sample_test"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ceplus_sample_test"}, k
    assert _one(d, "C366")["ceplus_sample_test_age_days"] == 366
    assert _one(d, "C366")["control_results"]["CLD-04"] == "at_risk"


def test_invalid_cloud_assurance_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"cloud_assurance_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_cloud_assurance_scope"}
    assert x["control_results"]["CLD-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_cloud_assurance_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"cloud_assurance_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"cloud_assurance_scope": "ISO27017-CSP-IaaS-PaaS"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["cloud_assurance_scope"] == "iso27017_csp_iaas_paas"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"cloud_assurance_scope": "UK Crown Commercial G Cloud"})]))
    assert _one(d2, "SCOPE-ALT2")["cloud_assurance_scope"] == "uk_crown_commercial_g_cloud"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"boundary_firewall_secure_config_current": 0, "last_ceplus_sample_test_date": None,
                   "last_iso27017_27018_audit_date": None, "cloud_assurance_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"boundary_firewall_secure_config_not_current", "stale_ceplus_sample_test",
                         "stale_iso27017_27018_audit", "invalid_cloud_assurance_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_ceplus_critical_vulns"] == 0 and x["unapproved_pii_marketing_uses"] == 0


def test_cloud_assurance_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, cloud_assurance_scope="iso27017_csp_iaas_paas")) == ["CLD-S06", "CLD-S01"]
    d = _get(client, cloud_assurance_scope="uk_ce_plus_public_sector")
    assert _keys(d) == ["CLD-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["cloud_assurance_scope"] == "uk_ce_plus_public_sector"
    assert _keys(_get(client, cloud_assurance_scope="ISO27017-CSP-IaaS-PaaS")) == ["CLD-S06", "CLD-S01"]
    assert _get(client, cloud_assurance_scope="iso27018_public_cloud_pii")["summary"]["total_records"] == 1
    assert _get(client, cloud_assurance_scope="iso27017_27018_dual_saas")["summary"]["total_records"] == 1
    assert _get(client, cloud_assurance_scope="uk_crown_commercial_g_cloud")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CLD-S05", "CLD-S06"]
    assert _keys(_get(client, status="at_risk")) == ["CLD-S03", "CLD-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CLD-S01", "CLD-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", cloud_assurance_scope="iso27017_csp_iaas_paas")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", cloud_assurance_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"cloud_assurance_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, open_ceplus_critical_vulns=1)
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
    d = kcontracts.build_govcon_iso27017_27018_ceplus_cloud_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"CLD-S03", "CLD-S04", "CLD-S05", "CLD-S06"}
    assert d["findings"][0]["program_code"] == "CLD-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("ISO/IEC 27017:2015", "ISO/IEC 27018:2019", "ISO/IEC 27018:2019 / NIST SP 800-53",
                       "NCSC UK Cyber Essentials Plus", "NCSC UK Cyber Essentials Plus / IASME",
                       "IASME / ISO/IEC 27017:2015 / ISO/IEC 27018:2019"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3270_govcon_iso27017_27018_ceplus_cloud_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_iso27017_27018_ceplus_cloud_audit)
    assert "FROM k_govcon_iso27017_27018_ceplus_cloud_audits WHERE org_id = ?" in src
    assert "ensure_govcon_iso27017_27018_ceplus_cloud_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_iso27017_27018_ceplus_cloud_audit).lower()
    block += kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_ISO27017_27018_CEPLUS_CLOUD_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
