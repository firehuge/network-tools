"""Tests for v37.80 GovCon/Enterprise FIPS 201-3 & NIST SP 800-73 PIV/CAC Smart-Card Hardware Credential Lifecycle & PKI-Bridge Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3780_piv_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_fips201_nist80073_piv_cac_audits"

URL = "/api/v1/contracts/govcon-fips201-nist80073-piv-cac-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_fips201_nist80073_piv_cac_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "credential_system_name", "credential_tier",
    "contract_value_usd", "fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_enforced", "realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_enforced",
    "strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_enforced", "automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_enforced",
    "active_piv_cac_credential_count", "open_credential_revocation_gap_count",
    "last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date", "last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_fips201_nist80073_piv_cac_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_enforced", "realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_enforced",
             "strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_enforced", "automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_CLAUSE_REFS)
CONTROLS = ["PIV-C01", "PIV-C02", "PIV-C03", "PIV-C04", "PIV-C05", "PIV-C06"]
TIERS = ["federal_piv_card_issuance_tier", "dod_cac_pki_enclave_tier",
         "piv_i_contractor_bridge_tier", "derived_piv_mobile_credential_tier",
         "physical_pacs_badge_reader_tier"]
SEED_KEYS = ["PIV-01", "PIV-02", "PIV-03", "PIV-04", "PIV-05", "PIV-06"]
SEVERITY_SORTED = ["PIV-05", "PIV-06", "PIV-03", "PIV-04", "PIV-01", "PIV-02"]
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
    kcontracts.ensure_govcon_fips201_nist80073_piv_cac_audits_table()
    c.execute("DELETE FROM k_govcon_fips201_nist80073_piv_cac_audits")


def _row(c, key, **kw):
    # Default: healthy federal PIV card issuance tier, FIPS 201-3 identity-proofing (IAL3) and hardware smart-card keypair
    # issuance with PIN-protected private key non-exportability enforced, real-time OCSP/CRL revocation checking
    # and Federal PKI Bridge CA path verification at workstation/VPN/PACS login enforced,
    # strict PIV/CAC hardware-credential enforcement for privileged and logical access with zero password-only fallback enforced,
    # automated offboarding / termination credential revocation within 24 hours and physical badge-to-logical-access sync enforced,
    # active PIV/CAC certificate-expiry, CRL/OCSP responder health and orphan-badge sweep 5 days ago,
    # Federal PKI Bridge cross-certification trust-store and PACS reader compliance review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        credential_system_name="Test Federal PIV Card Issuance",
        credential_tier="federal_piv_card_issuance_tier",
        contract_value_usd=1000000.0,
        fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_enforced=1, realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_enforced=1,
        strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_enforced=1, automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_enforced=1,
        active_piv_cac_credential_count=120.0, open_credential_revocation_gap_count=45.0,
        last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date=_ago(5), last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date=_ago(40),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["record_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["record_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3780_piv", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_fips201_nist80073_piv_cac_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_fips201_nist80073_piv_cac_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_fips201_nist80073_piv_cac_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_fips201_nist80073_piv_cac_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("active_piv_cac_credential_count", "open_credential_revocation_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "active_piv_cac_credential_count", "open_credential_revocation_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "credential_system_name", "credential_tier", "last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date",
                    "last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_fips201_nist80073_piv_cac_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fips201_nist80073_piv_cac_audits")
    kcontracts.ensure_govcon_fips201_nist80073_piv_cac_audits_table()
    kcontracts.ensure_govcon_fips201_nist80073_piv_cac_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fips201_nist80073_piv_cac_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_fips201_nist80073_piv_cac_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fips201_nist80073_piv_cac_audits")
    d = kcontracts.build_govcon_fips201_nist80073_piv_cac_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_fips201_nist80073_piv_cac_audits_table()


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
    assert d["filters"] == {"credential_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "FIPS 201-3 Identity-Proofing (IAL3) and Hardware Smart-Card Keypair Issuance with PIN-Protected Private Key Non-Exportability" in controls[0][1]
    assert controls[0][2] == "FIPS 201-3 / NIST SP 800-73"
    assert "Real-Time OCSP/CRL Revocation Checking and Federal PKI Bridge CA Path Verification at Workstation/VPN/PACS Login" in controls[1][1]
    assert controls[1][2] == "FIPS 201-3"
    assert "Strict PIV/CAC Hardware-Credential Enforcement for Privileged and Logical Access with Zero Password-Only Fallback" in controls[2][1]
    assert controls[2][2] == "OMB M-19-17 / FIPS 201-3"
    assert "Automated Offboarding / Termination Credential Revocation within 24 Hours and Physical Badge-to-Logical-Access Sync" in controls[3][1]
    assert controls[3][2] == "FIPS 201-3 / NIST SP 800-73"
    assert "Active PIV/CAC Certificate-Expiry, CRL/OCSP Responder Health and Orphan-Badge Sweep Current (30 Days or Less)" in controls[4][1]
    assert controls[4][2] == "FIPS 201-3 / NIST SP 800-73"
    assert "Federal PKI Bridge Cross-Certification Trust-Store and PACS Reader Compliance Review Current (90 Days or Less)" in controls[5][1]
    assert controls[5][2] == "FIPS 201-3"
    assert tuple(kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_TRUST_STORE_REVIEW_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_CREDENTIAL_SWEEP_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_TRUST_STORE_REVIEW_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, credential_tier, contract_value_usd "
                         "FROM k_govcon_fips201_nist80073_piv_cac_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_piv_card_issuance_tier", "dod_cac_pki_enclave_tier",
                                    "piv_i_contractor_bridge_tier", "derived_piv_mobile_credential_tier",
                                    "physical_pacs_badge_reader_tier", "federal_piv_card_issuance_tier"]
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
    assert sorted(by["compliant"]) == [180000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [135000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [110000000.0, 130000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 280000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["PIV-C04"]["failing_count"] == 1 and roll["PIV-C04"]["passing_count"] == 5
    for cid in ("PIV-C05", "PIV-C06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 1, cid
        assert roll[cid]["passing_count"] == 5, cid
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PIV-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["credential_tier"] == "federal_piv_card_issuance_tier"
    assert a["active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_age_days"] == 5 and a["federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_age_days"] == 30
    assert a["active_piv_cac_credential_count"] == 4200.0 and a["open_credential_revocation_gap_count"] == 0.0
    assert a["realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_enforced"] == 1 and a["strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_enforced"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal PIV Card Issuance" in a["credential_system_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PIV-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["credential_tier"] == "dod_cac_pki_enclave_tier"
    assert b["active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_age_days"] == 10 and b["federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "DoD CAC PKI Enclave" in b["credential_system_name"]


def test_seeded_at_risk_stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PIV-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review"}
    assert x["findings"][0]["clause_ref"] == "FIPS 201-3"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "PIV-C06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["credential_tier"] == "piv_i_contractor_bridge_tier"
    assert x["federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_age_days"] == 140 and x["stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review"] is True
    assert x["stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"] is False
    assert x["control_results"]["PIV-C06"] == "at_risk"
    assert x["control_results"]["PIV-C05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PIV-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"}
    assert x["findings"][0]["clause_ref"] == "FIPS 201-3 / NIST SP 800-73"
    assert x["findings"][0]["control"] == "PIV-C05"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["credential_tier"] == "derived_piv_mobile_credential_tier"
    assert x["active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_age_days"] == 75 and x["stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"] is True
    assert x["stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review"] is False
    assert x["control_results"]["PIV-C05"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_identity_proofing_revocation_checking_and_password_fallback(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PIV-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_not_enforced", "realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_not_enforced",
                         "strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"PIV-C01", "PIV-C02", "PIV-C03"}
    assert x["credential_tier"] == "physical_pacs_badge_reader_tier"
    assert x["active_piv_cac_credential_count"] == 2600.0 and x["open_credential_revocation_gap_count"] == 14.0
    assert x["control_results"]["PIV-C01"] == "fail"
    assert x["control_results"]["PIV-C02"] == "fail"
    assert x["control_results"]["PIV-C03"] == "fail"
    assert x["control_results"]["PIV-C04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_offboarding_revocation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PIV-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"PIV-C04"}
    assert x["automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_enforced"] == 0
    assert x["credential_tier"] == "federal_piv_card_issuance_tier"
    assert x["contract_value_usd"] == 110000000.0


@pytest.mark.parametrize("col,code,control", [
    ("fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_enforced", "fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_not_enforced", "PIV-C01"),
    ("realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_enforced", "realtime_ocsp_crl_revocation_checking_federal_pki_bridge_ca_path_verification_login_not_enforced", "PIV-C02"),
    ("strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_enforced", "strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_not_enforced", "PIV-C03"),
    ("automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_enforced", "automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_not_enforced", "PIV-C04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_active_credential_and_revocation_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_enforced": 0,
                                               "active_piv_cac_credential_count": 30.0, "open_credential_revocation_gap_count": 45.0,
                                               "last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "active PIV/CAC credentials 30.0" in msgs["fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_not_enforced"]
    assert "open credential revocation gaps 45.0" in msgs["fips201_ial3_identity_proofing_hardware_smart_card_keypair_pin_protected_private_key_non_exportability_not_enforced"]
    assert {f["clause_ref"] for f in x["findings"]} == {"FIPS 201-3 / NIST SP 800-73"}


def test_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": _ago(30)}),
        ("D31", {"last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": _ago(31)}),
        ("MISSING", {"last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": None}),
        ("BAD", {"last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"}, k
    assert _one(d, "MISSING")["active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_age_days"] == 31
    assert _one(d, "D31")["control_results"]["PIV-C05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date": _ago(90)}),
        ("E91", {"last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date": _ago(91)}),
        ("MISSING", {"last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date": None}),
        ("BAD", {"last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review"}, k
    assert _one(d, "E91")["federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_age_days"] == 91
    assert _one(d, "E91")["control_results"]["PIV-C06"] == "at_risk"


def test_invalid_credential_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"credential_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"credential_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_credential_tier"}
    assert x["control_results"]["PIV-C06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_credential_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"credential_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"credential_tier": "PIV-I-Contractor-Bridge-Tier"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["credential_tier"] == "piv_i_contractor_bridge_tier"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"credential_tier": "DoD-CAC-PKI-Enclave-Tier"})]))
    assert _one(d2, "TIER-ALT2")["credential_tier"] == "dod_cac_pki_enclave_tier"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_enforced": 0, "last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date": None,
                   "last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": None, "credential_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"strict_piv_cac_hardware_credential_privileged_logical_access_zero_password_only_fallback_not_enforced", "stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review",
                         "stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep", "invalid_credential_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_credential_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, credential_tier="federal_piv_card_issuance_tier")) == ["PIV-06", "PIV-01"]
    d = _get(client, credential_tier="derived_piv_mobile_credential_tier")
    assert _keys(d) == ["PIV-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["credential_tier"] == "derived_piv_mobile_credential_tier"
    assert _keys(_get(client, credential_tier="Federal-PIV-Card-Issuance-Tier")) == ["PIV-06", "PIV-01"]
    assert _get(client, credential_tier="dod_cac_pki_enclave_tier")["summary"]["total_records"] == 1
    assert _get(client, credential_tier="piv_i_contractor_bridge_tier")["summary"]["total_records"] == 1
    assert _get(client, credential_tier="physical_pacs_badge_reader_tier")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PIV-05", "PIV-06"]
    assert _keys(_get(client, status="at_risk")) == ["PIV-03", "PIV-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PIV-01", "PIV-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", credential_tier="physical_pacs_badge_reader_tier")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", credential_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"credential_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep_date": _ago(5),
                                            "last_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_fips201_nist80073_piv_cac_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    assert _codes(_one(d, "ASOF")) == {"stale_federal_pki_bridge_cross_certification_trust_store_pacs_reader_compliance_review", "stale_active_piv_cac_certificate_expiry_crl_ocsp_responder_health_orphan_badge_sweep"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_fips201_nist80073_piv_cac_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# FIPS 201-3 & NIST SP 800-73 PIV/CAC Smart-Card Hardware Credential Lifecycle & PKI-Bridge Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "PIV-01" in r2.text and "PIV-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, automated_offboarding_termination_credential_revocation_within_24_hours_badge_logical_access_sync_enforced=0)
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
    d = kcontracts.build_govcon_fips201_nist80073_piv_cac_audit(None, None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_endpoint_requires_authentication():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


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
        assert set(f) == {"code", "severity", "control", "record_code", "credential_system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"PIV-03", "PIV-04", "PIV-05", "PIV-06"}
    assert d["findings"][0]["record_code"] == "PIV-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("FIPS 201-3 / NIST SP 800-73", "FIPS 201-3",
                       "OMB M-19-17 / FIPS 201-3"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3780_govcon_fips201_nist80073_piv_cac_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_fips201_nist80073_piv_cac_audit)
    src += inspect.getsource(kcontracts._piv3780_rows)
    assert "FROM k_govcon_fips201_nist80073_piv_cac_audits WHERE org_id = ?" in src
    assert "ensure_govcon_fips201_nist80073_piv_cac_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_fips201_nist80073_piv_cac_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_fips201_nist80073_piv_cac_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_fips201_nist80073_piv_cac_audit).lower()
    block += kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_FIPS201_NIST80073_PIV_CAC_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
