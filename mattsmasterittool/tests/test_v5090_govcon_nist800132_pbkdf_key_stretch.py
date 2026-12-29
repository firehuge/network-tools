"""Tests for v50.90 GovCon/Enterprise NIST SP 800-132 Password-Based Key Derivation (PBKDF2 / Argon2id) & Key-Stretching Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v5090_pbkdf_key_stretch_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v5090_govcon_nist800132_pbkdf_key_stretch_audits"

URL = "/api/v1/kcontracts/nist800132-pbkdf-key-stretch-audits"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800132_pbkdf_key_stretch_audits"
INDEX = "k_govcon_nist800132_pbkdf_key_stretch_audits_org_key"
COLUMNS = (
    "id", "org_id", "contract_id", "audit_key", "contract_ref", "program_name", "kdf_family",
    "contract_value_usd", "salt_entropy_bits", "iteration_count", "prf_approved", "mk_dpk_separated",
    "legacy_hash_sunset_done", "hsm_pepper_isolated", "open_findings", "last_reviewed_at", "status",
    "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800132_pbkdf_key_stretch_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("prf_approved", "mk_dpk_separated", "legacy_hash_sunset_done", "hsm_pepper_isolated")
SUMMARY_KEYS = (
    "total", "compliant", "at_risk", "non_compliant",
    "portfolio_value_usd", "at_risk_or_non_compliant_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.NIST800132_PBKDF_KEY_STRETCH_CLAUSE_REFS)
CONTROLS = ["PKS-R01", "PKS-R02", "PKS-R03", "PKS-R04", "PKS-R05",
            "PKS-R06", "PKS-R07", "PKS-R08", "PKS-R09"]
FAMILIES = ["pbkdf2_hmac_sha512", "argon2id", "pbkdf2_hmac_sha256", "scrypt", "legacy_pbkdf2_sha1"]
SEED_KEYS = ["PKS-01", "PKS-02", "PKS-03", "PKS-04", "PKS-05", "PKS-06"]
SEVERITY_SORTED = ["PKS-05", "PKS-06", "PKS-03", "PKS-04", "PKS-01", "PKS-02"]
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
    kcontracts.ensure_nist800132_pbkdf_key_stretch_audits_table()
    c.execute("DELETE FROM k_govcon_nist800132_pbkdf_key_stretch_audits")


def _row(c, key, **kw):
    # Default: healthy PBKDF2-HMAC-SHA512 KDF family, 256-bit salt, 210,000 iterations,
    # FIPS-approved PRF, master key derivation kept separate from the data protection key,
    # legacy hashes sunset, server-side pepper isolated in HSM/KMS, no open findings,
    # quarterly review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, audit_key=key, contract_ref="DEMO-C-0001",
        program_name="Test Federal Civilian PBKDF2-HMAC-SHA512 Key Stretching",
        kdf_family="PBKDF2-HMAC-SHA512",
        contract_value_usd=1000000.0,
        salt_entropy_bits=256.0, iteration_count=210000.0,
        prf_approved=1, mk_dpk_separated=1, legacy_hash_sunset_done=1, hsm_pepper_isolated=1,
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v5090_pbkdf_key_stretch", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800132_pbkdf_key_stretch_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800132_pbkdf_key_stretch_audits)").fetchall() if r[2]]
        assert INDEX in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(k_govcon_nist800132_pbkdf_key_stretch_audits_org_key)").fetchall()]
        assert cols == ["org_id", "audit_key"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["salt_entropy_bits"]) == 128.0
        for col in ("iteration_count", "open_findings", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "salt_entropy_bits", "iteration_count", "open_findings"):
            assert notnull[col] == 1, col
        for col in ("audit_key", "contract_ref", "program_name", "kdf_family", "last_reviewed_at", "status"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_nist800132_pbkdf_key_stretch_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800132_pbkdf_key_stretch_audits")
    kcontracts.ensure_nist800132_pbkdf_key_stretch_audits_table()
    kcontracts.ensure_nist800132_pbkdf_key_stretch_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800132_pbkdf_key_stretch_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["items"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 9
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_nist800132_pbkdf_key_stretch_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800132_pbkdf_key_stretch_audits")
    d = kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits(None, 1)
    assert d["items"] == [] and d["summary"]["total"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_nist800132_pbkdf_key_stretch_audits_table()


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
                            "kdf_family": None, "search": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "items", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_nine_controls_defined():
    controls = kcontracts.NIST800132_PBKDF_KEY_STRETCH_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Salt Is Random and Carries at Least 128 Bits of Entropy" in controls[0][1]
    assert controls[0][2] == "NIST-800-132-S5.1"
    assert "600,000 for HMAC-SHA-256 or 210,000 for HMAC-SHA-512" in controls[1][1]
    assert controls[1][2] == "NIST-800-132-S5.2"
    assert "FIPS-Approved HMAC-SHA-256 or HMAC-SHA-512" in controls[2][1]
    assert controls[2][2] == "NIST-800-132-S5.1"
    assert "Master Key Derivation Is Kept Separate From the Data Protection Key" in controls[3][1]
    assert controls[3][2] == "NIST-800-132-S5.4"
    assert "Legacy MD5, SHA-1 and Unsalted Password Hashes Are Fully Sunset" in controls[4][1]
    assert controls[4][2] == "NIST-800-63B-S5.1.1"
    assert "Pepper Is Isolated in an HSM or KMS" in controls[5][1]
    assert controls[5][2] == "NIST-800-132-S6"
    assert "No Open Password-Based Key Derivation and Key-Stretching Findings" in controls[6][1]
    assert controls[6][2] == "NIST-800-53-IA-5"
    assert "Not a Legacy PBKDF2 With HMAC-SHA-1" in controls[7][1]
    assert controls[7][2] == "NIST-800-132-S5.1"
    assert "Quarterly NIST SP 800-132 Password-Based Key Derivation and Key-Stretching Governance Review Completed Within 90 Days" in controls[8][1]
    assert tuple(kcontracts.NIST800132_PBKDF_KEY_STRETCH_KDF_FAMILIES) == tuple(FAMILIES)
    assert kcontracts.NIST800132_PBKDF_KEY_STRETCH_REVIEW_MAX_AGE_DAYS == 90
    mins = kcontracts.NIST800132_PBKDF_KEY_STRETCH_MIN_WORK
    assert mins["pbkdf2_hmac_sha256"] == 600000 and mins["pbkdf2_hmac_sha512"] == 210000
    assert kcontracts.NIST800132_PBKDF_KEY_STRETCH_MIN_SALT_BITS == 128


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits).parameters
    assert list(params) == ["s", "org_id", "status", "severity", "contract_ref", "kdf_family", "search"]
    for name in ("status", "severity", "contract_ref", "kdf_family", "search"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT audit_key, kdf_family, contract_value_usd, contract_ref "
                         "FROM k_govcon_nist800132_pbkdf_key_stretch_audits WHERE org_id=1 ORDER BY audit_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["PBKDF2-HMAC-SHA512", "Argon2id", "PBKDF2-HMAC-SHA256", "scrypt",
                                    "Legacy-PBKDF2-SHA1", "PBKDF2-HMAC-SHA256"]
    assert sum(r[2] for r in rows) == 930000000.0
    assert all(r[3] for r in rows)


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
    assert sm["portfolio_value_usd"] == 930000000.0
    assert sm["at_risk_or_non_compliant_value_usd"] == 525000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["items"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 120000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 305000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in ("PKS-R01", "PKS-R03", "PKS-R05", "PKS-R08", "PKS-R02", "PKS-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("PKS-R04", "PKS-R07"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 6, cid
    assert roll["PKS-R09"]["failing_count"] == 0 and roll["PKS-R09"]["at_risk_count"] == 2
    assert roll["PKS-R09"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PKS-01")
    assert a["status"] == "compliant" and a["severity"] == "low"
    assert a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["kdf_family"] == "pbkdf2_hmac_sha512"
    assert a["review_age_days"] == 20
    assert a["salt_entropy_bits"] == 256.0 and a["iteration_count"] == 210000.0
    assert a["minimum_work_factor"] == 210000
    assert a["prf_approved"] == 1 and a["hsm_pepper_isolated"] == 1
    assert a["contract_value_usd"] == 225000000.0
    assert a["contract_ref"] == "DEMO-C-0001"
    assert a["recorded_status"] == "compliant"
    assert "PBKDF2-HMAC-SHA512" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PKS-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["kdf_family"] == "argon2id"
    assert b["review_age_days"] == 45
    assert b["iteration_count"] == 3.0 and b["minimum_work_factor"] == 2
    assert b["contract_value_usd"] == 180000000.0
    assert "Argon2id" in b["program_name"]


def test_seeded_at_risk_stale_review_pbkdf2_hmac_sha256(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKS-03")
    assert x["status"] == "at_risk" and x["severity"] == "medium"
    assert _codes(x) == {"PKS-R09"}
    assert "quarterly NIST SP 800-132 password-based key derivation and key-stretching governance review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST-800-132-S5.2"
    assert x["findings"][0]["control"] == "PKS-R09"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["kdf_family"] == "pbkdf2_hmac_sha256"
    assert x["review_age_days"] == 145 and x["stale_key_stretch_review"] is True
    assert x["invalid_kdf_family"] is False
    assert x["control_results"]["PKS-R09"] == "at_risk"
    assert x["control_results"]["PKS-R02"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_review_scrypt(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKS-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"PKS-R09"}
    assert "quarterly NIST SP 800-132 password-based key derivation and key-stretching governance review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST-800-132-S5.2"
    assert x["findings"][0]["control"] == "PKS-R09"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["kdf_family"] == "scrypt"
    assert x["review_age_days"] == 120 and x["stale_key_stretch_review"] is True
    assert x["control_results"]["PKS-R09"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_legacy_salt_prf_and_sunset(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKS-05")
    assert x["status"] == "non_compliant" and x["severity"] == "critical"
    assert _codes(x) == {"PKS-R01", "PKS-R03", "PKS-R05", "PKS-R08"}
    assert {f["severity"] for f in x["findings"]} == {"critical"}
    assert x["kdf_family"] == "legacy_pbkdf2_sha1"
    assert x["salt_entropy_bits"] == 64.0
    assert x["control_results"]["PKS-R01"] == "fail"
    assert x["control_results"]["PKS-R03"] == "fail"
    assert x["control_results"]["PKS-R05"] == "fail"
    assert x["control_results"]["PKS-R08"] == "fail"
    assert x["control_results"]["PKS-R02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["recorded_status"] == "non_compliant"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_iteration_count_and_pepper(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PKS-06")
    assert x["status"] == "non_compliant" and x["severity"] == "high"
    assert _codes(x) == {"PKS-R02", "PKS-R06"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("below the minimum 600000" in f["message"] for f in x["findings"])
    assert any("server-side pepper is not isolated in an HSM or KMS" in f["message"] for f in x["findings"])
    assert x["iteration_count"] == 100000.0 and x["hsm_pepper_isolated"] == 0
    assert x["prf_approved"] == 1 and x["mk_dpk_separated"] == 1
    assert x["control_results"]["PKS-R02"] == "fail"
    assert x["control_results"]["PKS-R06"] == "fail"
    assert x["kdf_family"] == "pbkdf2_hmac_sha256"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,severity", [
    ("prf_approved", "PKS-R03", "critical"),
    ("mk_dpk_separated", "PKS-R04", "high"),
    ("legacy_hash_sunset_done", "PKS-R05", "critical"),
    ("hsm_pepper_isolated", "PKS-R06", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == code
    assert x["severity"] == severity
    assert x["control_results"][code] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_salt_iteration_open_findings_and_legacy_family_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("SALT", {"salt_entropy_bits": 127.0}),
        ("SALT-OK", {"salt_entropy_bits": 128.0}),
        ("ITER256", {"kdf_family": "PBKDF2-HMAC-SHA256", "iteration_count": 599999.0}),
        ("ITER256-OK", {"kdf_family": "PBKDF2-HMAC-SHA256", "iteration_count": 600000.0}),
        ("ITER512", {"iteration_count": 209999.0}),
        ("ARGON", {"kdf_family": "Argon2id", "iteration_count": 1.0}),
        ("SCRYPT", {"kdf_family": "scrypt", "iteration_count": 16384.0}),
        ("OPEN", {"open_findings": 2}),
        ("LEGACY", {"kdf_family": "Legacy-PBKDF2-SHA1"}),
    ]))
    assert _codes(_one(d, "SALT")) == {"PKS-R01"} and _one(d, "SALT")["severity"] == "critical"
    assert _one(d, "SALT-OK")["status"] == "compliant"
    assert _codes(_one(d, "ITER256")) == {"PKS-R02"} and _one(d, "ITER256")["severity"] == "high"
    assert _one(d, "ITER256-OK")["status"] == "compliant"
    assert _codes(_one(d, "ITER512")) == {"PKS-R02"}
    assert _codes(_one(d, "ARGON")) == {"PKS-R02"}
    assert _codes(_one(d, "SCRYPT")) == {"PKS-R02"}
    x = _one(d, "OPEN")
    assert _codes(x) == {"PKS-R07"} and "2 open" in x["findings"][0]["message"]
    assert _codes(_one(d, "LEGACY")) == {"PKS-R08"}


def test_salt_and_iteration_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"salt_entropy_bits": 64.0, "iteration_count": 1000.0,
                                               "last_reviewed_at": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"PKS-R01", "PKS-R02", "PKS-R09"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "salt entropy 64.0 bits" in msgs["PKS-R01"]
    assert "iteration count 1000.0" in msgs["PKS-R01"]
    assert "work factor 1000.0 is below the minimum 210000" in msgs["PKS-R02"]


def test_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_reviewed_at": _ago(90)}),
        ("D91", {"last_reviewed_at": _ago(91)}),
        ("MISSING", {"last_reviewed_at": None}),
        ("BAD", {"last_reviewed_at": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_key_stretch_review"] is False
    assert _one(d, "D90")["review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"PKS-R09"}, k
    assert _one(d, "MISSING")["review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["PKS-R09"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_kdf_family_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("FAM-BAD", {"kdf_family": "kdf_unknown", "iteration_count": 0.0}),
                                  ("FAM-OK", {}), ("FAM-NONE", {"kdf_family": None})]))
    x = _one(d, "FAM-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"PKS-R09"}
    assert x["invalid_kdf_family"] is True
    assert x["minimum_work_factor"] is None
    assert x["control_results"]["PKS-R09"] == "at_risk"
    assert _one(d, "FAM-NONE")["status"] == "at_risk"
    assert _one(d, "FAM-OK")["status"] == "compliant"


def test_all_recognized_kdf_families_compliant(monkeypatch):
    rows = [("FAM-0", {"kdf_family": "PBKDF2-HMAC-SHA512", "iteration_count": 210000.0}),
            ("FAM-1", {"kdf_family": "Argon2id", "iteration_count": 2.0}),
            ("FAM-2", {"kdf_family": "PBKDF2-HMAC-SHA256", "iteration_count": 600000.0}),
            ("FAM-3", {"kdf_family": "scrypt", "iteration_count": 131072.0}),
            ("FAM-ALT", {"kdf_family": "PBKDF2 HMAC SHA512"})]
    d = _get(_custom(monkeypatch, rows))
    assert d["summary"]["compliant"] == 5 and d["summary"]["total"] == 5
    assert _one(d, "FAM-ALT")["kdf_family"] == "pbkdf2_hmac_sha512"
    d2 = _get(_custom(monkeypatch, [("FAM-ALT2", {"kdf_family": "argon2id", "iteration_count": 4.0})]))
    assert _one(d2, "FAM-ALT2")["kdf_family"] == "argon2id"
    assert _one(d2, "FAM-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"hsm_pepper_isolated": 0, "last_reviewed_at": None, "kdf_family": "kdf_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"PKS-R09", "PKS-R06"}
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
    assert x["salt_entropy_bits"] == 256.0 and x["open_findings"] == 0


def test_kdf_family_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, kdf_family="PBKDF2-HMAC-SHA256")) == ["PKS-06", "PKS-03"]
    d = _get(client, kdf_family="scrypt")
    assert _keys(d) == ["PKS-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["kdf_family"] == "scrypt"
    assert _keys(_get(client, kdf_family="pbkdf2 hmac sha256")) == ["PKS-06", "PKS-03"]
    assert _get(client, kdf_family="Argon2id")["summary"]["total"] == 1
    assert _get(client, kdf_family="PBKDF2-HMAC-SHA512")["summary"]["total"] == 1
    assert _get(client, kdf_family="Legacy-PBKDF2-SHA1")["summary"]["total"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PKS-05", "PKS-06"]
    assert _keys(_get(client, status="at_risk")) == ["PKS-03", "PKS-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PKS-01", "PKS-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", kdf_family="Legacy-PBKDF2-SHA1")["summary"]["total"] == 1


def test_contract_ref_and_severity_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, contract_ref="DEMO-C-0002")
    assert _keys(d) == ["PKS-05", "PKS-02"] and d["filters"]["contract_ref"] == "DEMO-C-0002"
    assert d["summary"]["non_compliant"] == 1
    assert _keys(_get(client, contract_ref="demo-c-0003")) == ["PKS-06", "PKS-03"]
    assert _get(client, contract_ref="DEMO-C-9999")["summary"]["total"] == 0
    d = kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits(None, 1, contract_ref="DEMO-C-0001")
    assert _keys(d) == ["PKS-04", "PKS-01"] and d["summary"]["at_risk"] == 1
    assert _keys(_get(client, severity="critical")) == ["PKS-05"]
    assert _keys(_get(client, severity="high")) == ["PKS-06"]
    assert _keys(_get(client, severity="medium")) == ["PKS-03", "PKS-04"]
    d = _get(client, severity="low")
    assert _keys(d) == ["PKS-01", "PKS-02"] and d["filters"]["severity"] == "low"


def test_search_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, search="contractor")
    assert _keys(d) == ["PKS-05"] and d["filters"]["search"] == "contractor"
    assert _keys(_get(client, search="PKS-03")) == ["PKS-03"]
    assert _keys(_get(client, search="healthcare clinical")) == ["PKS-04"]
    assert _get(client, search="no-such-program")["summary"]["total"] == 0
    d = kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits(None, 1, search="defense mission")
    assert _keys(d) == ["PKS-02"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", kdf_family="kdf_9", severity="bogus")
    assert d["summary"]["total"] == 6
    assert d["filters"] == {"status": None, "severity": None, "contract_ref": None,
                            "kdf_family": None, "search": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-132 Password-Based Key Derivation and Key-Stretching Governance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "PKS-01" in r2.text and "PKS-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, hsm_pepper_isolated=0)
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
    d = kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits(None, None)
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
    assert {f["audit_key"] for f in d["findings"]} == {"PKS-03", "PKS-04", "PKS-05", "PKS-06"}
    assert d["findings"][0]["audit_key"] == "PKS-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST-800-132-S5.1", "NIST-800-132-S5.2", "NIST-800-132-S5.4", "NIST-800-132-S6",
                       "NIST-800-63B-S5.1.1", "NIST-800-53-IA-5"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v5090_govcon_nist800132_pbkdf_key_stretch.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits)
    src += inspect.getsource(kcontracts._pks5090_rows)
    assert "FROM k_govcon_nist800132_pbkdf_key_stretch_audits WHERE org_id = ?" in src
    assert "ensure_nist800132_pbkdf_key_stretch_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_v5090_nist800132_pbkdf_key_stretch_audits).lower()
    block += inspect.getsource(kcontracts.render_v5090_nist800132_pbkdf_key_stretch_markdown).lower()
    block += inspect.getsource(kcontracts.api_kcontracts_nist800132_pbkdf_key_stretch_audits).lower()
    block += kcontracts.NIST800132_PBKDF_KEY_STRETCH_SCHEMA.lower()
    block += repr(kcontracts.NIST800132_PBKDF_KEY_STRETCH_CONTROLS).lower()
    block += repr(kcontracts.NIST800132_PBKDF_KEY_STRETCH_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
