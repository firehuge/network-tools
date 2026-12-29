"""Tests for v51.10 GovCon/Enterprise NIST SP 800-133 Cryptographic Key Generation & Seed-Entropy Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v5110_cks_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v5110_govcon_nist800133_crypto_keygen_seed_audits"

URL = "/api/v1/kcontracts/nist800133-crypto-keygen-seed-audits"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800133_crypto_keygen_seed_audits"
INDEX = "k_govcon_nist800133_crypto_keygen_seed_audits_org_key"
COLUMNS = (
    "id", "org_id", "contract_id", "audit_key", "contract_ref", "program_name", "keygen_method",
    "contract_value_usd", "approved_drbg_used", "seed_entropy_bits", "sp80090b_noise_verified",
    "key_split_zeroized", "fips_module_boundary", "key_usage_bound", "open_findings",
    "last_reviewed_at", "status", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800133_crypto_keygen_seed_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("approved_drbg_used", "sp80090b_noise_verified", "key_split_zeroized",
             "fips_module_boundary", "key_usage_bound")
SUMMARY_KEYS = (
    "total", "compliant", "at_risk", "non_compliant",
    "portfolio_value_usd", "at_risk_or_non_compliant_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_CLAUSE_REFS)
CONTROLS = ["CKS-R01", "CKS-R02", "CKS-R03", "CKS-R04", "CKS-R05",
            "CKS-R06", "CKS-R07", "CKS-R08"]
TYPES = ["hsm_drbg_ctr_aes256", "fips140_3_trng_seed", "asymmetric_ecdsa_p384",
         "symmetric_hkdf_sha384", "software_unseeded_prng"]
APPROVED_TYPES = TYPES[:4]
SEED_KEYS = ["CKS-01", "CKS-02", "CKS-03", "CKS-04", "CKS-05", "CKS-06"]
SEVERITY_SORTED = ["CKS-05", "CKS-06", "CKS-03", "CKS-04", "CKS-01", "CKS-02"]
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
    kcontracts.ensure_nist800133_crypto_keygen_seed_audits_table()
    c.execute("DELETE FROM k_govcon_nist800133_crypto_keygen_seed_audits")


def _row(c, key, **kw):
    # Default: healthy HSM-DRBG-CTR-AES256 keygen method,
    # cryptographic keys created with an approved NIST SP 800-90A DRBG inside the FIPS 140-3 boundary,
    # 256-bit DRBG seed entropy (top-tier strength),
    # SP 800-90B entropy source health tests and min-entropy verified,
    # intermediate key material and split-knowledge shares zeroized immediately after use,
    # key creation strictly inside a validated FIPS 140-3 cryptographic module,
    # single-purpose key usage strictly enforced, no open findings,
    # quarterly NIST SP 800-133 key creation and seed-entropy review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, audit_key=key, contract_ref="DEMO-C-0001",
        program_name="Test HSM-DRBG-CTR-AES256 Key Creation",
        keygen_method="hsm_drbg_ctr_aes256",
        contract_value_usd=1000000.0,
        approved_drbg_used=1, seed_entropy_bits=256.0, sp80090b_noise_verified=1,
        key_split_zeroized=1, fips_module_boundary=1, key_usage_bound=1,
        open_findings=0,
        last_reviewed_at=_ago(10),
        status="compliant",
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["items"] if x["audit_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["audit_key"] for x in d["items"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v5110_cks", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800133_crypto_keygen_seed_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800133_crypto_keygen_seed_audits)").fetchall() if r[2]]
        assert INDEX in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(k_govcon_nist800133_crypto_keygen_seed_audits_org_key)").fetchall()]
        assert cols == ["org_id", "audit_key"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["seed_entropy_bits"]) == 256.0
        for col in ("open_findings", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "seed_entropy_bits", "open_findings"):
            assert notnull[col] == 1, col
        for col in ("audit_key", "contract_ref", "program_name", "keygen_method", "last_reviewed_at", "status"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_nist800133_crypto_keygen_seed_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800133_crypto_keygen_seed_audits")
    kcontracts.ensure_nist800133_crypto_keygen_seed_audits_table()
    kcontracts.ensure_nist800133_crypto_keygen_seed_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800133_crypto_keygen_seed_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["items"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 8
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_nist800133_crypto_keygen_seed_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800133_crypto_keygen_seed_audits")
    d = kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits(None, 1)
    assert d["items"] == [] and d["summary"]["total"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_nist800133_crypto_keygen_seed_audits_table()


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
    assert d["items"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert sm["overall_status"] == "green"
    assert [c["control"] for c in sm["control_rollup"]] == CONTROLS
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"status": None, "severity": None, "contract_ref": None,
                            "keygen_method": None, "search": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "items", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_eight_controls_defined():
    controls = kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Approved NIST SP 800-90A DRBG Inside the FIPS 140-3 Boundary" in controls[0][1]
    assert controls[0][2] == "NIST-800-133-S5.1"
    assert "DRBG Seed Entropy Meets the 128-Bit Minimum and the 256-Bit Top-Tier Strength" in controls[1][1]
    assert controls[1][2] == "NIST-800-133-S5.2"
    assert "Entropy Source Health Tests and Min-Entropy Are Verified per NIST SP 800-90B" in controls[2][1]
    assert controls[2][2] == "NIST-800-90B-S4"
    assert "Intermediate Key Material and Split-Knowledge Shares Are Zeroized Immediately After Use" in controls[3][1]
    assert controls[3][2] == "NIST-800-133-S6.1"
    assert "Key Creation Executes Strictly Inside a Validated FIPS 140-3 Cryptographic Module" in controls[4][1]
    assert controls[4][2] == "FIPS-140-3"
    assert "Single-Purpose Key Usage Is Strictly Enforced" in controls[5][1]
    assert controls[5][2] == "NIST-800-57-P1-S5.2"
    assert "No Open Cryptographic Key Creation and Seed-Entropy Findings Remain Unresolved" in controls[6][1]
    assert controls[6][2] == "NIST-800-133-S4"
    assert "Quarterly NIST SP 800-133 Cryptographic Key Creation and Seed-Entropy Review Completed Within 90 Days" in controls[7][1]
    assert controls[7][2] == "NIST-800-133-S4.1"
    assert tuple(kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_KEYGEN_METHODS) == tuple(TYPES)
    assert tuple(kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_UNAPPROVED_METHODS) == ("software_unseeded_prng",)
    assert kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_REVIEW_MAX_AGE_DAYS == 90
    assert kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_MIN_ENTROPY_BITS == 128.0
    assert kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_TOP_TIER_ENTROPY_BITS == 256.0


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits).parameters
    assert list(params) == ["s", "org_id", "status", "severity", "contract_ref", "keygen_method", "search"]
    for name in ("status", "severity", "contract_ref", "keygen_method", "search"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT audit_key, keygen_method, contract_value_usd, contract_ref, status "
                         "FROM k_govcon_nist800133_crypto_keygen_seed_audits WHERE org_id=1 ORDER BY audit_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["HSM-DRBG-CTR-AES256", "FIPS140-3-TRNG-Seed",
                                    "Asymmetric-ECDSA-P384", "Symmetric-HKDF-SHA384",
                                    "Software-Unseeded-PRNG", "HSM-DRBG-CTR-AES256"]
    assert [r[2] for r in rows] == [230000000.0, 180000000.0, 170000000.0, 150000000.0, 120000000.0, 100000000.0]
    assert sum(r[2] for r in rows) == 950000000.0
    assert all(r[3] for r in rows)
    assert [r[4] for r in rows] == ["compliant", "compliant", "at_risk", "at_risk", "non_compliant", "non_compliant"]


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["portfolio_value_usd"] == 950000000.0
    assert sm["at_risk_or_non_compliant_value_usd"] == 540000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["items"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [150000000.0, 170000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 120000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 320000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in ("CKS-R01", "CKS-R02", "CKS-R03", "CKS-R04", "CKS-R05", "CKS-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["CKS-R07"]["failing_count"] == 2 and roll["CKS-R07"]["at_risk_count"] == 0
    assert roll["CKS-R07"]["passing_count"] == 4
    assert roll["CKS-R08"]["failing_count"] == 0 and roll["CKS-R08"]["at_risk_count"] == 2
    assert roll["CKS-R08"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CKS-01")
    assert a["status"] == "compliant" and a["severity"] == "low"
    assert a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["keygen_method"] == "hsm_drbg_ctr_aes256"
    assert a["review_age_days"] == 20
    assert a["seed_entropy_bits"] == 256.0 and a["open_findings"] == 0
    assert a["approved_drbg_used"] == 1 and a["key_usage_bound"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert a["contract_ref"] == "DEMO-C-0001"
    assert a["recorded_status"] == "compliant"
    assert "HSM-DRBG-CTR-AES256" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "CKS-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["keygen_method"] == "fips140_3_trng_seed"
    assert b["seed_entropy_bits"] == 384.0
    assert b["review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "FIPS140-3-TRNG-Seed" in b["program_name"]


def test_seeded_at_risk_stale_keygen_review_asymmetric_ecdsa_p384(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CKS-03")
    assert x["status"] == "at_risk" and x["severity"] == "medium"
    assert _codes(x) == {"CKS-R08"}
    assert "quarterly NIST SP 800-133 cryptographic key creation and seed-entropy review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST-800-133-S4.1"
    assert x["findings"][0]["control"] == "CKS-R08"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["keygen_method"] == "asymmetric_ecdsa_p384"
    assert x["review_age_days"] == 145 and x["stale_keygen_review"] is True
    assert x["invalid_keygen_method"] is False
    assert x["control_results"]["CKS-R08"] == "at_risk"
    assert x["control_results"]["CKS-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["recorded_status"] == "at_risk"
    assert x["contract_value_usd"] == 170000000.0


def test_seeded_at_risk_stale_keygen_review_symmetric_hkdf_sha384(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CKS-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"CKS-R08"}
    assert "quarterly NIST SP 800-133 cryptographic key creation and seed-entropy review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST-800-133-S4.1"
    assert x["findings"][0]["control"] == "CKS-R08"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["keygen_method"] == "symmetric_hkdf_sha384"
    assert x["review_age_days"] == 120 and x["stale_keygen_review"] is True
    assert x["control_results"]["CKS-R08"] == "at_risk"
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_non_compliant_unseeded_prng_drbg_boundary_and_key_usage(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CKS-05")
    assert x["status"] == "non_compliant" and x["severity"] == "critical"
    assert _codes(x) == {"CKS-R01", "CKS-R05", "CKS-R06", "CKS-R07"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"CKS-R01", "CKS-R05", "CKS-R06", "CKS-R07"}
    assert x["keygen_method"] == "software_unseeded_prng"
    assert x["unapproved_keygen_method"] is True
    assert x["seed_entropy_bits"] == 256.0 and x["open_findings"] == 0
    assert x["control_results"]["CKS-R01"] == "fail"
    assert x["control_results"]["CKS-R05"] == "fail"
    assert x["control_results"]["CKS-R06"] == "fail"
    assert x["control_results"]["CKS-R07"] == "fail"
    assert x["control_results"]["CKS-R02"] == "pass"
    assert any("software unseeded PRNG" in f["message"] for f in x["findings"])
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["recorded_status"] == "non_compliant"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_seed_entropy_noise_zeroization_and_open_findings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CKS-06")
    assert x["status"] == "non_compliant" and x["severity"] == "high"
    assert _codes(x) == {"CKS-R02", "CKS-R03", "CKS-R04", "CKS-R07"}
    assert {f["control"] for f in x["findings"]} == {"CKS-R02", "CKS-R03", "CKS-R04", "CKS-R07"}
    assert x["finding_count"] == 4
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("DRBG seed entropy is 64.0 bits, below the 128-bit minimum" in f["message"] for f in x["findings"])
    assert any("entropy source health tests and min-entropy are not verified" in f["message"] for f in x["findings"])
    assert any("split-knowledge shares are not zeroized immediately" in f["message"] for f in x["findings"])
    assert any("3 open cryptographic key creation and seed-entropy findings" in f["message"] for f in x["findings"])
    assert x["sp80090b_noise_verified"] == 0 and x["key_split_zeroized"] == 0
    assert x["approved_drbg_used"] == 1 and x["fips_module_boundary"] == 1
    assert x["key_usage_bound"] == 1
    assert x["seed_entropy_bits"] == 64.0 and x["open_findings"] == 3
    assert x["seed_entropy_below_minimum"] is True and x["seed_entropy_below_top_tier"] is False
    assert x["control_results"]["CKS-R02"] == "fail"
    assert x["control_results"]["CKS-R04"] == "fail"
    assert x["keygen_method"] == "hsm_drbg_ctr_aes256"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("approved_drbg_used", "CKS-R01", "CKS-R01", "critical"),
    ("sp80090b_noise_verified", "CKS-R03", "CKS-R03", "high"),
    ("key_split_zeroized", "CKS-R04", "CKS-R04", "high"),
    ("fips_module_boundary", "CKS-R05", "CKS-R05", "critical"),
    ("key_usage_bound", "CKS-R06", "CKS-R06", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    for extra_kw, extra_code in (({"seed_entropy_bits": 64.0}, "CKS-R02"),
                                 ({"open_findings": 2}, "CKS-R07")):
        e = _one(_get(_custom(monkeypatch, [("EXTRA", extra_kw)])), "EXTRA")
        assert e["status"] == "non_compliant" and e["severity"] == "high" and _codes(e) == {extra_code}
        assert e["control_results"][extra_code] == "fail"
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["severity"] == severity
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_seed_entropy_thresholds_and_unapproved_method(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E64", {"seed_entropy_bits": 64.0}),
        ("E127", {"seed_entropy_bits": 127.0}),
        ("E128", {"seed_entropy_bits": 128.0}),
        ("E255", {"seed_entropy_bits": 255.0}),
        ("E256", {"seed_entropy_bits": 256.0}),
        ("PRNG", {"keygen_method": "Software-Unseeded-PRNG"}),
    ]))
    for k in ("E64", "E127"):
        x = _one(d, k)
        assert x["status"] == "non_compliant" and _codes(x) == {"CKS-R02"}, k
        assert x["seed_entropy_below_minimum"] is True and x["control_results"]["CKS-R02"] == "fail"
    for k in ("E128", "E255"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and x["severity"] == "medium" and _codes(x) == {"CKS-R02"}, k
        assert x["seed_entropy_below_top_tier"] is True and x["seed_entropy_below_minimum"] is False
        assert x["control_results"]["CKS-R02"] == "at_risk"
        assert "below the 256-bit top-tier strength" in x["findings"][0]["message"]
    assert _one(d, "E256")["status"] == "compliant"
    p = _one(d, "PRNG")
    assert p["status"] == "non_compliant" and _codes(p) == {"CKS-R07"}
    assert p["unapproved_keygen_method"] is True and p["invalid_keygen_method"] is False
    assert p["control_results"]["CKS-R07"] == "fail"


def test_seed_entropy_and_open_findings_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"approved_drbg_used": 0,
                                               "seed_entropy_bits": 64.0, "open_findings": 4,
                                               "last_reviewed_at": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"CKS-R01", "CKS-R02", "CKS-R07", "CKS-R08"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "seed entropy 64.0 bits" in msgs["CKS-R01"]
    assert "open findings 4" in msgs["CKS-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST-800-133-S5.1", "NIST-800-133-S5.2", "NIST-800-133-S4",
                                                        "NIST-800-133-S4.1"}


def test_keygen_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_reviewed_at": _ago(90)}),
        ("D91", {"last_reviewed_at": _ago(91)}),
        ("MISSING", {"last_reviewed_at": None}),
        ("BAD", {"last_reviewed_at": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_keygen_review"] is False
    assert _one(d, "D90")["review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"CKS-R08"}, k
    assert _one(d, "MISSING")["review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["CKS-R08"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_keygen_method_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TYPE-BAD", {"keygen_method": "type_unknown"}), ("TYPE-OK", {}),
                                  ("TYPE-NONE", {"keygen_method": None})]))
    x = _one(d, "TYPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"CKS-R08"}
    assert x["invalid_keygen_method"] is True
    assert x["control_results"]["CKS-R08"] == "at_risk"
    assert _one(d, "TYPE-NONE")["status"] == "at_risk"
    assert _one(d, "TYPE-OK")["status"] == "compliant"


def test_all_recognized_keygen_methods_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TYPE-{i}", {"keygen_method": m}) for i, m in enumerate(APPROVED_TYPES)]
                     + [("TYPE-ALT", {"keygen_method": "Symmetric-HKDF-SHA384"})]))
    assert d["summary"]["compliant"] == 5 and d["summary"]["total"] == 5
    assert _one(d, "TYPE-ALT")["keygen_method"] == "symmetric_hkdf_sha384"
    d2 = _get(_custom(monkeypatch, [("TYPE-ALT2", {"keygen_method": "HSM-DRBG-CTR-AES256"}),
                                   ("TYPE-ALT3", {"keygen_method": "Asymmetric ECDSA P384"})]))
    assert _one(d2, "TYPE-ALT2")["keygen_method"] == "hsm_drbg_ctr_aes256"
    assert _one(d2, "TYPE-ALT2")["status"] == "compliant"
    assert _one(d2, "TYPE-ALT3")["keygen_method"] == "asymmetric_ecdsa_p384"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"key_usage_bound": 0, "last_reviewed_at": None, "keygen_method": "type_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"CKS-R08", "CKS-R06"}
    assert x["finding_count"] == 3
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["seed_entropy_bits"] == 256.0 and x["open_findings"] == 0


def test_keygen_method_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, keygen_method="hsm_drbg_ctr_aes256")) == ["CKS-06", "CKS-01"]
    d = _get(client, keygen_method="asymmetric_ecdsa_p384")
    assert _keys(d) == ["CKS-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["keygen_method"] == "asymmetric_ecdsa_p384"
    assert _keys(_get(client, keygen_method="HSM-DRBG-CTR-AES256")) == ["CKS-06", "CKS-01"]
    assert _get(client, keygen_method="fips140_3_trng_seed")["summary"]["total"] == 1
    assert _get(client, keygen_method="symmetric_hkdf_sha384")["summary"]["total"] == 1
    assert _keys(_get(client, keygen_method="Software-Unseeded-PRNG")) == ["CKS-05"]
    assert _keys(_get(client, keygen_method="FIPS140-3-TRNG-Seed")) == ["CKS-02"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CKS-05", "CKS-06"]
    assert _keys(_get(client, status="at_risk")) == ["CKS-03", "CKS-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CKS-01", "CKS-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", keygen_method="software_unseeded_prng")["summary"]["total"] == 1


def test_contract_ref_and_severity_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, contract_ref="DEMO-C-0002")
    assert _keys(d) == ["CKS-05", "CKS-02"] and d["filters"]["contract_ref"] == "DEMO-C-0002"
    assert d["summary"]["non_compliant"] == 1
    assert _keys(_get(client, contract_ref="demo-c-0003")) == ["CKS-06", "CKS-03"]
    assert _get(client, contract_ref="DEMO-C-9999")["summary"]["total"] == 0
    d = kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits(None, 1, contract_ref="DEMO-C-0001")
    assert _keys(d) == ["CKS-04", "CKS-01"] and d["summary"]["at_risk"] == 1
    assert _keys(_get(client, severity="critical")) == ["CKS-05"]
    assert _keys(_get(client, severity="high")) == ["CKS-06"]
    assert _keys(_get(client, severity="medium")) == ["CKS-03", "CKS-04"]
    d = _get(client, severity="low")
    assert _keys(d) == ["CKS-01", "CKS-02"] and d["filters"]["severity"] == "low"


def test_search_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, search="software")
    assert _keys(d) == ["CKS-05"] and d["filters"]["search"] == "software"
    assert _keys(_get(client, search="CKS-03")) == ["CKS-03"]
    assert _keys(_get(client, search="asymmetric_ecdsa_p384")) == ["CKS-03"]
    assert _get(client, search="no-such-program")["summary"]["total"] == 0
    d = kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits(None, 1, search="trng")
    assert _keys(d) == ["CKS-02"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", keygen_method="type_9", severity="bogus")
    assert d["summary"]["total"] == 6
    assert d["filters"] == {"status": None, "severity": None, "contract_ref": None,
                            "keygen_method": None, "search": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-133 Cryptographic Key Creation & Seed-Entropy Assurance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "CKS-01" in r2.text and "CKS-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, fips_module_boundary=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["portfolio_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk_or_non_compliant_value_usd"] == 6000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total"] == 0
    with conn() as c:
        _reset(c)
        _row(c, "LINK-01", contract_ref="DEMO-C-0001", contract_id=None)
        _row(c, "LINK-02", contract_ref="NO-SUCH-CONTRACT", contract_id=None)
        _row(c, "LINK-03", contract_ref="DEMO-C-0002", contract_id=77)
        try:
            hit = c.execute("SELECT id FROM fin_customer_contracts WHERE org_id=1 AND contract_no='DEMO-C-0001'").fetchone()
        except sqlite3.Error:
            hit = None
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    if hit is not None:
        assert _one(d, "LINK-01")["linked_contract_id"] == hit[0]
    assert _one(d, "LINK-02")["linked_contract_id"] is None
    assert _one(d, "LINK-03")["linked_contract_id"] == 77


def test_builder_without_org_returns_empty():
    d = kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits(None, None)
    assert d["items"] == [] and d["org_id"] is None
    assert d["summary"]["total"] == 0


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
        assert set(f) == {"code", "severity", "control", "audit_key", "contract_ref", "program_name",
                          "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["audit_key"] for f in d["findings"]} == {"CKS-03", "CKS-04", "CKS-05", "CKS-06"}
    assert d["findings"][0]["audit_key"] == "CKS-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST-800-133-S4", "NIST-800-133-S4.1", "NIST-800-133-S5.1", "NIST-800-133-S5.2",
                       "NIST-800-133-S6.1", "NIST-800-90B-S4", "FIPS-140-3", "NIST-800-57-P1-S5.2"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v5110_govcon_nist800133_crypto_keygen_seed.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits)
    src += inspect.getsource(kcontracts._cks5110_rows)
    assert "FROM k_govcon_nist800133_crypto_keygen_seed_audits WHERE org_id = ?" in src
    assert "ensure_nist800133_crypto_keygen_seed_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_v5110_nist800133_crypto_keygen_seed_audits).lower()
    block += inspect.getsource(kcontracts.render_v5110_nist800133_crypto_keygen_seed_markdown).lower()
    block += inspect.getsource(kcontracts.api_kcontracts_nist800133_crypto_keygen_seed_audits).lower()
    block += kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_SCHEMA.lower()
    block += repr(kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_CONTROLS).lower()
    block += repr(kcontracts.NIST800133_CRYPTO_KEYGEN_SEED_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
