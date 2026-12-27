"""Tests for v34.50 GovCon/Enterprise PCI SSF / PCI P2PE / PCI 3DS Payment Software & Hardware Cryptographic Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3450_pay_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_pci_ssf_p2pe_3ds_payment_audits"

URL = "/api/v1/contracts/govcon-pci-ssf-p2pe-3ds-payment-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_pci_ssf_p2pe_3ds_payment_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "payment_system_name", "assurance_tier",
    "contract_value_usd", "ssf_secure_sdlc_and_delta_attestation_active",
    "p2pe_poi_hardware_encryption_and_tamper_verified", "hsm_tr31_key_block_and_split_knowledge_active",
    "threeds_acs_mtls_and_fraud_telemetry_enforced", "expired_pts_poi_or_ssf_listings_count",
    "last_qsa_ssf_reassessment_date", "last_key_custodian_ceremony_audit_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_pci_ssf_p2pe_3ds_payment_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "ssf_secure_sdlc_and_delta_attestation_active", "p2pe_poi_hardware_encryption_and_tamper_verified",
    "hsm_tr31_key_block_and_split_knowledge_active", "threeds_acs_mtls_and_fraud_telemetry_enforced",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_CLAUSE_REFS)
CONTROLS = ["PS-01", "PS-02", "PS-03", "PS-04", "PS-05", "PS-06"]
TIERS = ["pci_ssf_secure_software", "pci_p2pe_hardware_poi", "pci_3ds_acs_directory",
         "pci_pin_hsm_key_block", "pci_mpoc_softpos_sdk"]
SEED_KEYS = ["PAY-01", "PAY-02", "PAY-03", "PAY-04", "PAY-05", "PAY-06"]
SEVERITY_SORTED = ["PAY-05", "PAY-06", "PAY-03", "PAY-04", "PAY-01", "PAY-02"]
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
    kcontracts.ensure_govcon_pci_ssf_p2pe_3ds_payment_audits_table()
    c.execute("DELETE FROM k_govcon_pci_ssf_p2pe_3ds_payment_audits")


def _row(c, key, **kw):
    # Default: healthy PCI SSF secure payment software platform, verified secure payment software
    # lifecycle and delta-change attestation active, hardware POI encryption and tamper-evident
    # key-injection controls verified, ANSI X9.143 / TR-31 key blocks and dual-custody
    # split-knowledge ceremonies active, mTLS between 3DS Server / DS / ACS and real-time
    # transaction anomaly telemetry enforced, no expired PCI SSC listings, QSA / SSF reassessment
    # 40 days ago, key-custodian ceremony audit 30 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, payment_system_name="Test PCI SSF Secure Payment Software Platform",
        assurance_tier="pci_ssf_secure_software",
        contract_value_usd=1000000.0,
        ssf_secure_sdlc_and_delta_attestation_active=1, p2pe_poi_hardware_encryption_and_tamper_verified=1,
        hsm_tr31_key_block_and_split_knowledge_active=1, threeds_acs_mtls_and_fraud_telemetry_enforced=1,
        expired_pts_poi_or_ssf_listings_count=0,
        last_qsa_ssf_reassessment_date=_ago(40), last_key_custodian_ceremony_audit_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3450_pay", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_pci_ssf_p2pe_3ds_payment_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_pci_ssf_p2pe_3ds_payment_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_pci_ssf_p2pe_3ds_payment_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_pci_ssf_p2pe_3ds_payment_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("expired_pts_poi_or_ssf_listings_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "expired_pts_poi_or_ssf_listings_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "payment_system_name", "assurance_tier", "last_qsa_ssf_reassessment_date",
                    "last_key_custodian_ceremony_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_pci_ssf_p2pe_3ds_payment_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_pci_ssf_p2pe_3ds_payment_audits")
    kcontracts.ensure_govcon_pci_ssf_p2pe_3ds_payment_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_pci_ssf_p2pe_3ds_payment_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_pci_ssf_p2pe_3ds_payment_audits_table()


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
    assert d["filters"] == {"assurance_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Secure Payment Software Lifecycle" in controls[0][1] and "Delta-Change Attestation" in controls[0][1]
    assert controls[0][2] == "PCI Secure Software Standard v1.2.1 & SLC"
    assert "Hardware POI Encryption" in controls[1][1] and "Tamper-Evident Key-Injection" in controls[1][1]
    assert controls[1][2] == "PCI P2PE v3.1 Domain 1-3 & PTS POI"
    assert "TR-31 Key Blocks" in controls[2][1] and "Split-Knowledge Ceremonies" in controls[2][1]
    assert controls[2][2] == "PCI PIN v3.1 & HSM Key Management"
    assert "mTLS Between 3DS Server / DS / ACS" in controls[3][1] and "Anomaly Telemetry" in controls[3][1]
    assert controls[3][2] == "PCI 3DS Core Security Standard v1.0.2"
    assert "Expired PCI SSC Listings" in controls[4][1]
    assert controls[4][2] == "PCI SSC Approved Listings (PTS POI, HSM, SSF)"
    assert "Assessor Listing Renewal" in controls[5][1] and "Semi-Annual Key-Custodian Audit" in controls[5][1]
    assert controls[5][2] == "PCI SSF / P2PE v3.1 Assessor Program"
    assert tuple(kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_QSA_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_CUSTODIAN_AUDIT_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, assurance_tier, contract_value_usd "
                         "FROM k_govcon_pci_ssf_p2pe_3ds_payment_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["pci_ssf_secure_software", "pci_p2pe_hardware_poi", "pci_3ds_acs_directory",
                                    "pci_pin_hsm_key_block", "pci_mpoc_softpos_sdk", "pci_ssf_secure_software"]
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
    assert sorted(by["compliant"]) == [190000000.0, 210000000.0]
    assert sorted(by["at_risk"]) == [125000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 140000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 285000000.0
    assert sum(by["non_compliant"]) == 235000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["PS-06"]["failing_count"] == 0 and roll["PS-06"]["at_risk_count"] == 2
    assert roll["PS-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PAY-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["assurance_tier"] == "pci_ssf_secure_software"
    assert a["qsa_ssf_reassessment_age_days"] == 60 and a["key_custodian_ceremony_audit_age_days"] == 35
    assert a["expired_pts_poi_or_ssf_listings_count"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "PCI SSF" in a["payment_system_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PAY-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["assurance_tier"] == "pci_p2pe_hardware_poi"
    assert b["qsa_ssf_reassessment_age_days"] == 120 and b["key_custodian_ceremony_audit_age_days"] == 70
    assert b["contract_value_usd"] == 190000000.0
    assert "PCI P2PE" in b["payment_system_name"]


def test_seeded_at_risk_stale_qsa_ssf_reassessment(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAY-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_qsa_ssf_reassessment"}
    assert x["findings"][0]["clause_ref"] == "PCI SSF / P2PE v3.1 Assessor Program"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "PS-06"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["assurance_tier"] == "pci_3ds_acs_directory"
    assert x["qsa_ssf_reassessment_age_days"] == 410 and x["stale_qsa_ssf_reassessment"] is True
    assert x["stale_key_custodian_ceremony_audit"] is False
    assert x["control_results"]["PS-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_key_custodian_ceremony_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAY-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_key_custodian_ceremony_audit"}
    assert x["findings"][0]["clause_ref"] == "PCI SSF / P2PE v3.1 Assessor Program"
    assert x["findings"][0]["control"] == "PS-06"
    assert "230 days ago" in x["findings"][0]["message"]
    assert x["assurance_tier"] == "pci_pin_hsm_key_block"
    assert x["key_custodian_ceremony_audit_age_days"] == 230 and x["stale_key_custodian_ceremony_audit"] is True
    assert x["stale_qsa_ssf_reassessment"] is False
    assert x["control_results"]["PS-06"] == "at_risk"
    assert x["contract_value_usd"] == 125000000.0


def test_seeded_non_compliant_missing_sdlc_poi_encryption_and_key_blocks(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAY-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"ssf_secure_sdlc_and_delta_attestation_missing", "p2pe_poi_hardware_encryption_and_tamper_missing",
                         "hsm_tr31_key_block_and_split_knowledge_missing"}
    assert {f["control"] for f in x["findings"]} == {"PS-01", "PS-02", "PS-03"}
    assert x["assurance_tier"] == "pci_mpoc_softpos_sdk"
    assert x["control_results"]["PS-01"] == "fail"
    assert x["control_results"]["PS-02"] == "fail"
    assert x["control_results"]["PS-03"] == "fail"
    assert x["control_results"]["PS-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_threeds_mtls_and_expired_listings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAY-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"threeds_acs_mtls_and_fraud_telemetry_missing", "expired_pts_poi_or_ssf_listings_present"}
    assert {f["control"] for f in x["findings"]} == {"PS-04", "PS-05"}
    assert x["expired_pts_poi_or_ssf_listings_count"] == 3
    assert "3 deployed payment terminal(s), HSM(s) or software version(s) with expired PCI SSC listings" in next(
        f["message"] for f in x["findings"] if f["code"] == "expired_pts_poi_or_ssf_listings_present")
    assert x["assurance_tier"] == "pci_ssf_secure_software"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control", [
    ("ssf_secure_sdlc_and_delta_attestation_active", "ssf_secure_sdlc_and_delta_attestation_missing", "PS-01"),
    ("p2pe_poi_hardware_encryption_and_tamper_verified", "p2pe_poi_hardware_encryption_and_tamper_missing", "PS-02"),
    ("hsm_tr31_key_block_and_split_knowledge_active", "hsm_tr31_key_block_and_split_knowledge_missing", "PS-03"),
    ("threeds_acs_mtls_and_fraud_telemetry_enforced", "threeds_acs_mtls_and_fraud_telemetry_missing", "PS-04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("reports,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_expired_pts_poi_or_ssf_listings_count_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"expired_pts_poi_or_ssf_listings_count": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["expired_pts_poi_or_ssf_listings_count"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"expired_pts_poi_or_ssf_listings_present"}
        assert x["findings"][0]["control"] == "PS-05"
        assert x["findings"][0]["clause_ref"] == "PCI SSC Approved Listings (PTS POI, HSM, SSF)"
        assert x["control_results"]["PS-05"] == "fail"
    else:
        assert x["findings"] == []


def test_qsa_ssf_reassessment_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_qsa_ssf_reassessment_date": _ago(365)}),
        ("A366", {"last_qsa_ssf_reassessment_date": _ago(366)}),
        ("MISSING", {"last_qsa_ssf_reassessment_date": None}),
        ("BAD", {"last_qsa_ssf_reassessment_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_qsa_ssf_reassessment"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_qsa_ssf_reassessment"}, k
    assert _one(d, "MISSING")["qsa_ssf_reassessment_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["qsa_ssf_reassessment_age_days"] == 366
    assert _one(d, "A366")["control_results"]["PS-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_key_custodian_ceremony_audit_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_key_custodian_ceremony_audit_date": _ago(180)}),
        ("D181", {"last_key_custodian_ceremony_audit_date": _ago(181)}),
        ("MISSING", {"last_key_custodian_ceremony_audit_date": None}),
        ("BAD", {"last_key_custodian_ceremony_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_key_custodian_ceremony_audit"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_key_custodian_ceremony_audit"}, k
    assert _one(d, "D181")["key_custodian_ceremony_audit_age_days"] == 181
    assert _one(d, "D181")["control_results"]["PS-06"] == "at_risk"


def test_invalid_assurance_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"assurance_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"assurance_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_assurance_tier"}
    assert x["control_results"]["PS-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_assurance_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"assurance_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"assurance_tier": "PCI-SSF-Secure-Software"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["assurance_tier"] == "pci_ssf_secure_software"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"assurance_tier": "PCI PIN HSM Key Block"})]))
    assert _one(d2, "TIER-ALT2")["assurance_tier"] == "pci_pin_hsm_key_block"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"hsm_tr31_key_block_and_split_knowledge_active": 0, "last_qsa_ssf_reassessment_date": None,
                   "last_key_custodian_ceremony_audit_date": None, "assurance_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"hsm_tr31_key_block_and_split_knowledge_missing", "stale_qsa_ssf_reassessment",
                         "stale_key_custodian_ceremony_audit", "invalid_assurance_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["expired_pts_poi_or_ssf_listings_count"] == 0


def test_assurance_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, assurance_tier="pci_ssf_secure_software")) == ["PAY-06", "PAY-01"]
    d = _get(client, assurance_tier="pci_pin_hsm_key_block")
    assert _keys(d) == ["PAY-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["assurance_tier"] == "pci_pin_hsm_key_block"
    assert _keys(_get(client, assurance_tier="PCI-SSF-Secure-Software")) == ["PAY-06", "PAY-01"]
    assert _get(client, assurance_tier="pci_p2pe_hardware_poi")["summary"]["total_records"] == 1
    assert _get(client, assurance_tier="pci_3ds_acs_directory")["summary"]["total_records"] == 1
    assert _get(client, assurance_tier="pci_mpoc_softpos_sdk")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PAY-05", "PAY-06"]
    assert _keys(_get(client, status="at_risk")) == ["PAY-03", "PAY-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PAY-01", "PAY-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", assurance_tier="pci_mpoc_softpos_sdk")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", assurance_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"assurance_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_key_custodian_ceremony_audit_date": _ago(30),
                                            "last_qsa_ssf_reassessment_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=200)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_key_custodian_ceremony_audit"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_pci_ssf_p2pe_3ds_payment_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    assert _codes(_one(d, "ASOF")) == {"stale_qsa_ssf_reassessment", "stale_key_custodian_ceremony_audit"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_pci_ssf_p2pe_3ds_payment_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# PCI SSF / PCI P2PE / PCI 3DS Payment Software & Hardware Cryptographic Assurance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "PAY-01" in r2.text and "PAY-05" not in r2.text


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, expired_pts_poi_or_ssf_listings_count=1)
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
    d = kcontracts.build_govcon_pci_ssf_p2pe_3ds_payment_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "payment_system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"PAY-03", "PAY-04", "PAY-05", "PAY-06"}
    assert d["findings"][0]["record_code"] == "PAY-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("PCI Secure Software Standard v1.2.1 & SLC",
                       "PCI P2PE v3.1 Domain 1-3 & PTS POI",
                       "PCI PIN v3.1 & HSM Key Management",
                       "PCI 3DS Core Security Standard v1.0.2",
                       "PCI SSC Approved Listings (PTS POI, HSM, SSF)",
                       "PCI SSF / P2PE v3.1 Assessor Program"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3450_govcon_pci_ssf_p2pe_3ds_payment_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_pci_ssf_p2pe_3ds_payment_audit)
    src += inspect.getsource(kcontracts._pay3450_rows)
    assert "FROM k_govcon_pci_ssf_p2pe_3ds_payment_audits WHERE org_id = ?" in src
    assert "ensure_govcon_pci_ssf_p2pe_3ds_payment_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_pci_ssf_p2pe_3ds_payment_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_pci_ssf_p2pe_3ds_payment_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_pci_ssf_p2pe_3ds_payment_audit).lower()
    block += kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_PCI_SSF_P2PE_3DS_PAYMENT_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
