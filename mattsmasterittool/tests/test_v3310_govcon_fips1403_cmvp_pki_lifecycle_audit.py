"""Tests for v33.10 FIPS 140-3 / CMVP Cryptographic-Module Validation & PKI / X.509 Short-Lived Certificate Lifecycle Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3310_pki_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3310_govcon_fips1403_cmvp_pki_lifecycle_audits"

URL = "/api/v1/contracts/govcon-fips1403-cmvp-pki-lifecycle-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_fips1403_cmvp_pki_lifecycle_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "crypto_tier",
    "pki_lead", "contract_value_usd", "fips1403_active_cmvp_cert_check_current",
    "zero_sunset_fips1402_modules_current", "cab_forum_47day_public_tls_current",
    "acme_rfc8555_renewal_enforcement_current", "hsm_l3_root_issuing_ca_key_custody_current",
    "dual_control_key_ceremony_trail_current", "ct_monitoring_ocsp_crl_freshness_current",
    "zero_unmanaged_wildcard_self_signed_current", "tls13_mtls_minimum_cipher_enforcement_current",
    "expiry_alerting_14day_floor_current", "quarterly_cmvp_inventory_reconciliation_current",
    "annual_root_ca_key_ceremony_audit_current",
    "expired_or_unvalidated_modules", "certs_over_47day_limit",
    "last_cmvp_inventory_date", "last_ca_key_ceremony_audit_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_fips1403_cmvp_pki_lifecycle_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "fips1403_active_cmvp_cert_check_current", "zero_sunset_fips1402_modules_current",
    "cab_forum_47day_public_tls_current", "acme_rfc8555_renewal_enforcement_current",
    "hsm_l3_root_issuing_ca_key_custody_current", "dual_control_key_ceremony_trail_current",
    "ct_monitoring_ocsp_crl_freshness_current", "zero_unmanaged_wildcard_self_signed_current",
    "tls13_mtls_minimum_cipher_enforcement_current", "expiry_alerting_14day_floor_current",
    "quarterly_cmvp_inventory_reconciliation_current", "annual_root_ca_key_ceremony_audit_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_CLAUSE_REFS)
CONTROLS = ["PKI-01", "PKI-02", "PKI-03", "PKI-04", "PKI-05", "PKI-06"]
TIERS = ["fips1403_l3_hsm_root_ca", "fips1403_l1_kernel_tls", "acme_47day_public_pki",
         "internal_mtls_mesh_pki", "gov_cnsa2_hybrid_pki"]
SEED_KEYS = ["PKI-S01", "PKI-S02", "PKI-S03", "PKI-S04", "PKI-S05", "PKI-S06"]
SEVERITY_SORTED = ["PKI-S05", "PKI-S06", "PKI-S03", "PKI-S04", "PKI-S01", "PKI-S02"]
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
    kcontracts.ensure_govcon_fips1403_cmvp_pki_lifecycle_audits_table()
    c.execute("DELETE FROM k_govcon_fips1403_cmvp_pki_lifecycle_audits")


def _row(c, key, **kw):
    # Default: healthy FIPS 140-3 Level 3 HSM root CA program, every PKI-01..PKI-06
    # control in place, no expired or unvalidated modules, no certs over the 47-day limit,
    # CMVP inventory 30 days ago, CA key-ceremony audit 45 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test FIPS 140-3 Level 3 HSM Root CA Program",
        business_unit="Test Enterprise PKI Unit", crypto_tier="fips1403_l3_hsm_root_ca",
        pki_lead="Test PKI Lead", contract_value_usd=1000000.0,
        fips1403_active_cmvp_cert_check_current=1, zero_sunset_fips1402_modules_current=1,
        cab_forum_47day_public_tls_current=1, acme_rfc8555_renewal_enforcement_current=1,
        hsm_l3_root_issuing_ca_key_custody_current=1, dual_control_key_ceremony_trail_current=1,
        ct_monitoring_ocsp_crl_freshness_current=1, zero_unmanaged_wildcard_self_signed_current=1,
        tls13_mtls_minimum_cipher_enforcement_current=1, expiry_alerting_14day_floor_current=1,
        quarterly_cmvp_inventory_reconciliation_current=1, annual_root_ca_key_ceremony_audit_current=1,
        expired_or_unvalidated_modules=0, certs_over_47day_limit=0,
        last_cmvp_inventory_date=_ago(30), last_ca_key_ceremony_audit_date=_ago(45),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3310_pki", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_fips1403_cmvp_pki_lifecycle_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_fips1403_cmvp_pki_lifecycle_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_fips1403_cmvp_pki_lifecycle_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_fips1403_cmvp_pki_lifecycle_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("expired_or_unvalidated_modules", "certs_over_47day_limit", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "crypto_tier",
                    "pki_lead", "contract_value_usd", "expired_or_unvalidated_modules",
                    "certs_over_47day_limit"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_cmvp_inventory_date", "last_ca_key_ceremony_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_fips1403_cmvp_pki_lifecycle_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fips1403_cmvp_pki_lifecycle_audits")
    kcontracts.ensure_govcon_fips1403_cmvp_pki_lifecycle_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fips1403_cmvp_pki_lifecycle_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_fips1403_cmvp_pki_lifecycle_audits_table()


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
    assert d["filters"] == {"crypto_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "FIPS 140-3" in controls[0][1]
    assert "Active CMVP Certificate Verification" in controls[0][1]
    assert "Zero Historical / Sunset FIPS 140-2 Modules in Production" in controls[0][1]
    assert controls[0][2] == "FIPS 140-3 / NIST CMVP"
    assert "CA/B Forum 47-Day" in controls[1][1]
    assert "Short-Lived Public TLS Certificate Compliance" in controls[1][1]
    assert "Automated ACME (RFC 8555) Renewal Enforcement" in controls[1][1]
    assert controls[1][2] == "CA/B Forum SC-081 47-Day Max Validity"
    assert "Hardware Security Module (HSM FIPS 140-3 Level 3)" in controls[2][1]
    assert "Root / Issuing CA Key Custody" in controls[2][1]
    assert "Dual-Control Key-Ceremony Audit Trail" in controls[2][1]
    assert controls[2][2] == "FIPS 140-3 Level 3 / NIST SP 800-57"
    assert "Certificate Transparency (CT) Monitoring" in controls[3][1]
    assert "Automated OCSP / CRL Revocation Freshness" in controls[3][1]
    assert "Zero Unmanaged Wildcard / Self-Signed Production Certs" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-57"
    assert "TLS 1.3 / mTLS Minimum-Cipher Enforcement" in controls[4][1]
    assert "Zero SHA-1, RSA-1024, 3DES, TLS 1.0/1.1" in controls[4][1]
    assert "Automated Expiry Alerting (<= 14 Day Floor)" in controls[4][1]
    assert controls[4][2] == "CNSA 2.0"
    assert "Quarterly CMVP Cryptographic-Inventory Reconciliation" in controls[5][1]
    assert "Annual Root-CA Key-Ceremony Independent Audit Cadence" in controls[5][1]
    assert controls[5][2] == "NIST CMVP / NIST SP 800-57"
    assert tuple(kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_INVENTORY_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_CEREMONY_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, crypto_tier, contract_value_usd "
                         "FROM k_govcon_fips1403_cmvp_pki_lifecycle_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["fips1403_l3_hsm_root_ca", "fips1403_l1_kernel_tls",
                                    "acme_47day_public_pki", "internal_mtls_mesh_pki",
                                    "gov_cnsa2_hybrid_pki", "fips1403_l3_hsm_root_ca"]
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
    assert sorted(by["at_risk"]) == [130000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [120000000.0, 140000000.0]
    assert sum(by["compliant"]) == 415000000.0
    assert sum(by["at_risk"]) == 275000000.0
    assert sum(by["non_compliant"]) == 260000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 535000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["PKI-01"]["failing_count"] == 1 and roll["PKI-01"]["at_risk_count"] == 0
    assert roll["PKI-02"]["failing_count"] == 2 and roll["PKI-02"]["at_risk_count"] == 0
    assert roll["PKI-03"]["failing_count"] == 1 and roll["PKI-03"]["at_risk_count"] == 1
    assert roll["PKI-04"]["failing_count"] == 1 and roll["PKI-04"]["at_risk_count"] == 0
    assert roll["PKI-05"]["failing_count"] == 1 and roll["PKI-05"]["at_risk_count"] == 0
    assert roll["PKI-06"]["failing_count"] == 1 and roll["PKI-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PKI-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["crypto_tier"] == "fips1403_l3_hsm_root_ca"
    assert a["cmvp_inventory_age_days"] == 30 and a["ca_key_ceremony_audit_age_days"] == 45
    assert a["expired_or_unvalidated_modules"] == 0 and a["certs_over_47day_limit"] == 0
    assert a["contract_value_usd"] == 225000000.0
    assert "HSM Root CA" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PKI-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["crypto_tier"] == "fips1403_l1_kernel_tls"
    assert b["cmvp_inventory_age_days"] == 60 and b["ca_key_ceremony_audit_age_days"] == 80
    assert b["contract_value_usd"] == 190000000.0
    assert "Kernel TLS" in b["program_name"]


def test_seeded_at_risk_stale_cmvp_inventory(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKI-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cmvp_inventory"}
    assert x["findings"][0]["clause_ref"] == "NIST CMVP / NIST SP 800-57"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "PKI-06"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["crypto_tier"] == "acme_47day_public_pki"
    assert x["cmvp_inventory_age_days"] == 120 and x["stale_cmvp_inventory"] is True
    assert x["stale_ca_key_ceremony_audit"] is False
    assert x["control_results"]["PKI-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_ca_key_ceremony_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKI-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ca_key_ceremony_audit"}
    assert x["findings"][0]["clause_ref"] == "FIPS 140-3 Level 3 / NIST SP 800-57"
    assert x["findings"][0]["control"] == "PKI-03"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["crypto_tier"] == "internal_mtls_mesh_pki"
    assert x["ca_key_ceremony_audit_age_days"] == 400 and x["stale_ca_key_ceremony_audit"] is True
    assert x["stale_cmvp_inventory"] is False
    assert x["control_results"]["PKI-03"] == "at_risk"
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_expired_or_unvalidated_modules(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKI-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fips1403_active_cmvp_cert_check_not_current", "zero_sunset_fips1402_modules_not_current",
                         "expired_or_unvalidated_modules_present",
                         "cab_forum_47day_public_tls_not_current",
                         "acme_rfc8555_renewal_enforcement_not_current"}
    assert x["crypto_tier"] == "gov_cnsa2_hybrid_pki"
    assert x["control_results"]["PKI-01"] == "fail"
    assert x["control_results"]["PKI-02"] == "fail"
    assert x["control_results"]["PKI-03"] == "pass"
    assert x["expired_or_unvalidated_modules"] == 4
    assert "4 expired" in next(
        f["message"] for f in x["findings"] if f["code"] == "expired_or_unvalidated_modules_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 140000000.0
    assert "CNSA 2.0" in x["program_name"]


def test_seeded_non_compliant_certs_over_47day_limit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKI-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"certs_over_47day_limit_present",
                         "hsm_l3_root_issuing_ca_key_custody_not_current",
                         "dual_control_key_ceremony_trail_not_current",
                         "ct_monitoring_ocsp_crl_freshness_not_current",
                         "zero_unmanaged_wildcard_self_signed_not_current",
                         "tls13_mtls_minimum_cipher_enforcement_not_current",
                         "expiry_alerting_14day_floor_not_current",
                         "quarterly_cmvp_inventory_reconciliation_not_current",
                         "annual_root_ca_key_ceremony_audit_not_current"}
    assert {f["control"] for f in x["findings"]} == {"PKI-02", "PKI-03", "PKI-04", "PKI-05", "PKI-06"}
    assert x["certs_over_47day_limit"] == 6 and x["expired_or_unvalidated_modules"] == 0
    assert "6 public TLS" in next(
        f["message"] for f in x["findings"] if f["code"] == "certs_over_47day_limit_present")
    assert x["crypto_tier"] == "fips1403_l3_hsm_root_ca"
    assert x["contract_value_usd"] == 120000000.0


@pytest.mark.parametrize("col,code,control", [
    ("fips1403_active_cmvp_cert_check_current", "fips1403_active_cmvp_cert_check_not_current", "PKI-01"),
    ("zero_sunset_fips1402_modules_current", "zero_sunset_fips1402_modules_not_current", "PKI-01"),
    ("cab_forum_47day_public_tls_current", "cab_forum_47day_public_tls_not_current", "PKI-02"),
    ("acme_rfc8555_renewal_enforcement_current", "acme_rfc8555_renewal_enforcement_not_current", "PKI-02"),
    ("hsm_l3_root_issuing_ca_key_custody_current", "hsm_l3_root_issuing_ca_key_custody_not_current", "PKI-03"),
    ("dual_control_key_ceremony_trail_current", "dual_control_key_ceremony_trail_not_current", "PKI-03"),
    ("ct_monitoring_ocsp_crl_freshness_current", "ct_monitoring_ocsp_crl_freshness_not_current", "PKI-04"),
    ("zero_unmanaged_wildcard_self_signed_current", "zero_unmanaged_wildcard_self_signed_not_current", "PKI-04"),
    ("tls13_mtls_minimum_cipher_enforcement_current", "tls13_mtls_minimum_cipher_enforcement_not_current", "PKI-05"),
    ("expiry_alerting_14day_floor_current", "expiry_alerting_14day_floor_not_current", "PKI-05"),
    ("quarterly_cmvp_inventory_reconciliation_current", "quarterly_cmvp_inventory_reconciliation_not_current", "PKI-06"),
    ("annual_root_ca_key_ceremony_audit_current", "annual_root_ca_key_ceremony_audit_not_current", "PKI-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("modules,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_expired_or_unvalidated_modules_threshold(monkeypatch, modules, expected):
    d = _get(_custom(monkeypatch, [("MOD", {"expired_or_unvalidated_modules": modules})]))
    x = _one(d, "MOD")
    assert x["status"] == expected
    assert x["expired_or_unvalidated_modules"] == modules
    if expected == "non_compliant":
        assert _codes(x) == {"expired_or_unvalidated_modules_present"}
        assert x["findings"][0]["control"] == "PKI-01"
        assert x["control_results"]["PKI-01"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("certs,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_certs_over_47day_limit_threshold(monkeypatch, certs, expected):
    d = _get(_custom(monkeypatch, [("CERT", {"certs_over_47day_limit": certs})]))
    x = _one(d, "CERT")
    assert x["status"] == expected
    assert x["certs_over_47day_limit"] == certs
    if expected == "non_compliant":
        assert _codes(x) == {"certs_over_47day_limit_present"}
        assert x["findings"][0]["control"] == "PKI-02"
        assert x["control_results"]["PKI-02"] == "fail"
    else:
        assert x["findings"] == []


def test_cmvp_inventory_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("I90", {"last_cmvp_inventory_date": _ago(90)}),
        ("I91", {"last_cmvp_inventory_date": _ago(91)}),
        ("MISSING", {"last_cmvp_inventory_date": None}),
        ("BAD", {"last_cmvp_inventory_date": "not-a-date"}),
    ]))
    assert _one(d, "I90")["status"] == "compliant" and _one(d, "I90")["stale_cmvp_inventory"] is False
    for k in ("I91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cmvp_inventory"}, k
    assert _one(d, "MISSING")["cmvp_inventory_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "I91")["cmvp_inventory_age_days"] == 91
    assert _one(d, "I91")["control_results"]["PKI-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_ca_key_ceremony_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_ca_key_ceremony_audit_date": _ago(365)}),
        ("C366", {"last_ca_key_ceremony_audit_date": _ago(366)}),
        ("MISSING", {"last_ca_key_ceremony_audit_date": None}),
        ("BAD", {"last_ca_key_ceremony_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_ca_key_ceremony_audit"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ca_key_ceremony_audit"}, k
    assert _one(d, "C366")["ca_key_ceremony_audit_age_days"] == 366
    assert _one(d, "C366")["control_results"]["PKI-03"] == "at_risk"


def test_invalid_crypto_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"crypto_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_crypto_tier"}
    assert x["control_results"]["PKI-01"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_crypto_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"crypto_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"crypto_tier": "FIPS1403-L3-HSM-Root-CA"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["crypto_tier"] == "fips1403_l3_hsm_root_ca"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"crypto_tier": "Gov CNSA2 Hybrid PKI"})]))
    assert _one(d2, "TIER-ALT2")["crypto_tier"] == "gov_cnsa2_hybrid_pki"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"expiry_alerting_14day_floor_current": 0, "last_ca_key_ceremony_audit_date": None,
                   "last_cmvp_inventory_date": None, "crypto_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"expiry_alerting_14day_floor_not_current", "stale_ca_key_ceremony_audit",
                         "stale_cmvp_inventory", "invalid_crypto_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["expired_or_unvalidated_modules"] == 0 and x["certs_over_47day_limit"] == 0


def test_crypto_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, crypto_tier="fips1403_l3_hsm_root_ca")) == ["PKI-S06", "PKI-S01"]
    d = _get(client, crypto_tier="acme_47day_public_pki")
    assert _keys(d) == ["PKI-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["crypto_tier"] == "acme_47day_public_pki"
    assert _keys(_get(client, crypto_tier="FIPS1403-L3-HSM-Root-CA")) == ["PKI-S06", "PKI-S01"]
    assert _get(client, crypto_tier="fips1403_l1_kernel_tls")["summary"]["total_records"] == 1
    assert _get(client, crypto_tier="internal_mtls_mesh_pki")["summary"]["total_records"] == 1
    assert _get(client, crypto_tier="gov_cnsa2_hybrid_pki")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PKI-S05", "PKI-S06"]
    assert _keys(_get(client, status="at_risk")) == ["PKI-S03", "PKI-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PKI-S01", "PKI-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", crypto_tier="fips1403_l3_hsm_root_ca")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", crypto_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"crypto_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, expired_or_unvalidated_modules=1)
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
    d = kcontracts.build_govcon_fips1403_cmvp_pki_lifecycle_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"PKI-S03", "PKI-S04", "PKI-S05", "PKI-S06"}
    assert d["findings"][0]["program_code"] == "PKI-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("FIPS 140-3 / NIST CMVP", "CA/B Forum SC-081 47-Day Max Validity",
                       "FIPS 140-3 Level 3 / NIST SP 800-57", "NIST SP 800-57", "CNSA 2.0",
                       "NIST CMVP / NIST SP 800-57"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3310_govcon_fips1403_cmvp_pki_lifecycle_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_fips1403_cmvp_pki_lifecycle_audit)
    assert "FROM k_govcon_fips1403_cmvp_pki_lifecycle_audits WHERE org_id = ?" in src
    assert "ensure_govcon_fips1403_cmvp_pki_lifecycle_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_fips1403_cmvp_pki_lifecycle_audit).lower()
    block += kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_FIPS1403_CMVP_PKI_LIFECYCLE_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
