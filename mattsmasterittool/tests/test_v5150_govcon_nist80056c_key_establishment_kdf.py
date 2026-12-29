"""Tests for v51.50 GovCon/Enterprise NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v5150_scp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v5150_govcon_nist80056c_key_establishment_kdf_audits"

URL = "/api/v1/kcontracts/nist80056c-key-establishment-kdf-audits"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80056c_key_establishment_kdf_audits"
INDEX = "k_govcon_nist80056c_key_establishment_kdf_audits_org_key"
COLUMNS = (
    "id", "org_id", "contract_id", "audit_key", "contract_ref", "program_name", "establishment_scheme",
    "contract_value_usd", "approved_kdf_method_selected", "approved_prf_used", "salt_context_binding_applied",
    "derived_length_matched", "purpose_separation_enforced", "deprecated_kdf_retired", "open_findings",
    "last_reviewed_at", "status", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80056c_key_establishment_kdf_audits(org_id, contract_id, audit_key, contract_ref, program_name, "
              "establishment_scheme, contract_value_usd, approved_kdf_method_selected, approved_prf_used, "
              "salt_context_binding_applied, derived_length_matched, purpose_separation_enforced, deprecated_kdf_retired, "
              "open_findings, last_reviewed_at, status, notes) "
              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
FLAG_COLS = ("approved_kdf_method_selected", "approved_prf_used", "salt_context_binding_applied",
             "derived_length_matched", "purpose_separation_enforced", "deprecated_kdf_retired")
SUMMARY_KEYS = (
    "total", "compliant", "at_risk", "non_compliant",
    "portfolio_value_usd", "at_risk_or_non_compliant_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_CLAUSE_REFS)
CONTROLS = ["KES-R01", "KES-R02", "KES-R03", "KES-R04", "KES-R05",
            "KES-R06", "KES-R07", "KES-R08"]
TYPES = ["finite_field_dh", "elliptic_curve_ecdh", "rsa_key_transport",
         "ml_kem_encapsulation", "hybrid_pqc_classical", "ikev2_key_agreement"]
SEED_KEYS = ["KES-01", "KES-02", "KES-03", "KES-04", "KES-05", "KES-06"]
SEVERITY_SORTED = ["KES-05", "KES-06", "KES-03", "KES-04", "KES-01", "KES-02"]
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
    kcontracts.ensure_nist80056c_key_establishment_kdf_audits_table()
    c.execute("DELETE FROM k_govcon_nist80056c_key_establishment_kdf_audits")


def _row(c, key, **kw):
    # Default: healthy Finite-Field-DH establishment scheme,
    # approved one-step or two-step (extract-then-expand) key-derivation method selected,
    # approved hash, HMAC or KMAC pseudorandom function used by the key-derivation method,
    # salt, FixedInfo and context binding applied to the derived keying material,
    # extracted shared secret and expanded keying-material length match the required output,
    # derived keys separated by purpose and not reused across key-establishment contexts,
    # deprecated or unapproved key-derivation constructions retired, no open findings,
    # quarterly NIST SP 800-56C key-derivation review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, audit_key=key, contract_ref="DEMO-C-0001",
        program_name="Test Finite-Field-DH Key-Establishment KDF Program",
        establishment_scheme="finite_field_dh",
        contract_value_usd=1000000.0,
        approved_kdf_method_selected=1, approved_prf_used=1, salt_context_binding_applied=1,
        derived_length_matched=1, purpose_separation_enforced=1,
        deprecated_kdf_retired=1, open_findings=0,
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v5150_scp", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80056c_key_establishment_kdf_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80056c_key_establishment_kdf_audits)").fetchall() if r[2]]
        assert INDEX in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(k_govcon_nist80056c_key_establishment_kdf_audits_org_key)").fetchall()]
        assert cols == ["org_id", "audit_key"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["deprecated_kdf_retired"]) == 1.0
        for col in ("open_findings", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd"):
            assert notnull[col] == 1, col
        for col in ("audit_key", "contract_ref", "program_name", "establishment_scheme", "last_reviewed_at", "status", "deprecated_kdf_retired", "open_findings"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_nist80056c_key_establishment_kdf_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80056c_key_establishment_kdf_audits")
    kcontracts.ensure_nist80056c_key_establishment_kdf_audits_table()
    kcontracts.ensure_nist80056c_key_establishment_kdf_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80056c_key_establishment_kdf_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["items"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 8
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_nist80056c_key_establishment_kdf_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80056c_key_establishment_kdf_audits")
    d = kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits(None, 1)
    assert d["items"] == [] and d["summary"]["total"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_nist80056c_key_establishment_kdf_audits_table()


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
                            "establishment_scheme": None, "search": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "items", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_eight_controls_defined():
    controls = kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Approved One-Step or Two-Step (Extract-Then-Expand) Key-Derivation Method Selected for the Key-Establishment Scheme" in controls[0][1]
    assert controls[0][2] == "NIST-800-56C-4"
    assert "Approved Hash, HMAC or KMAC Pseudorandom Function Used by the Key-Derivation Method" in controls[1][1]
    assert controls[1][2] == "NIST-800-56C-5"
    assert "Salt, FixedInfo and Context Binding Applied to the Derived Keying Material" in controls[2][1]
    assert controls[2][2] == "NIST-800-56C-6"
    assert "Extracted Shared Secret and Expanded Keying-Material Length Match the Required Output" in controls[3][1]
    assert controls[3][2] == "NIST-800-56C-5.1"
    assert "Derived Keys Separated by Purpose and Not Reused Across Key-Establishment Contexts" in controls[4][1]
    assert controls[4][2] == "NIST-800-56C-7"
    assert "Deprecated or Unapproved Key-Derivation Constructions Retired" in controls[5][1]
    assert controls[5][2] == "NIST-800-131A"
    assert "No Open Key-Establishment Key-Derivation Findings Remain Unresolved" in controls[6][1]
    assert controls[6][2] == "NIST-800-57-5"
    assert "Quarterly NIST SP 800-56C Key-Derivation Review Completed Within 90 Days" in controls[7][1]
    assert controls[7][2] == "NIST-800-56C-4"
    assert tuple(kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_SCHEMES) == tuple(TYPES)
    assert kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_REVIEW_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits).parameters
    assert list(params) == ["s", "org_id", "status", "severity", "contract_ref", "establishment_scheme", "search"]
    for name in ("status", "severity", "contract_ref", "establishment_scheme", "search"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT audit_key, establishment_scheme, contract_value_usd, contract_ref, status "
                         "FROM k_govcon_nist80056c_key_establishment_kdf_audits WHERE org_id=1 ORDER BY audit_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["Finite-Field-DH", "Elliptic-Curve-ECDH",
                                    "RSA-Key-Transport", "ML-KEM-Encapsulation",
                                    "Hybrid-PQC-Classical", "IKEv2-Key-Agreement"]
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
    for cid in ("KES-R01", "KES-R03", "KES-R05", "KES-R02", "KES-R04", "KES-R06", "KES-R07"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["KES-R08"]["failing_count"] == 0 and roll["KES-R08"]["at_risk_count"] == 2
    assert roll["KES-R08"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "KES-01")
    assert a["status"] == "compliant" and a["severity"] == "low"
    assert a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["establishment_scheme"] == "finite_field_dh"
    assert a["review_age_days"] == 20
    assert a["deprecated_kdf_retired"] == 1 and a["open_findings"] == 0
    assert a["approved_kdf_method_selected"] == 1 and a["purpose_separation_enforced"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert a["contract_ref"] == "DEMO-C-0001"
    assert a["recorded_status"] == "compliant"
    assert "Finite-Field-DH" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "KES-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["establishment_scheme"] == "elliptic_curve_ecdh"
    assert b["review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Elliptic-Curve-ECDH" in b["program_name"]


def test_seeded_at_risk_stale_kdf_review_rsa_key_transport(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "KES-03")
    assert x["status"] == "at_risk" and x["severity"] == "medium"
    assert _codes(x) == {"KES-R08"}
    assert "quarterly NIST SP 800-56C key-derivation review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST-800-56C-4"
    assert x["findings"][0]["control"] == "KES-R08"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["establishment_scheme"] == "rsa_key_transport"
    assert x["review_age_days"] == 145 and x["stale_kdf_review"] is True
    assert x["invalid_establishment_scheme"] is False
    assert x["control_results"]["KES-R08"] == "at_risk"
    assert x["control_results"]["KES-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["recorded_status"] == "at_risk"
    assert x["contract_value_usd"] == 170000000.0


def test_seeded_at_risk_stale_kdf_review_ml_kem_encapsulation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "KES-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"KES-R08"}
    assert "quarterly NIST SP 800-56C key-derivation review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST-800-56C-4"
    assert x["findings"][0]["control"] == "KES-R08"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["establishment_scheme"] == "ml_kem_encapsulation"
    assert x["review_age_days"] == 120 and x["stale_kdf_review"] is True
    assert x["control_results"]["KES-R08"] == "at_risk"
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_non_compliant_kdf_method_context_binding_and_purpose_separation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "KES-05")
    assert x["status"] == "non_compliant" and x["severity"] == "critical"
    assert _codes(x) == {"KES-R01", "KES-R03", "KES-R05"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"KES-R01", "KES-R03", "KES-R05"}
    assert x["establishment_scheme"] == "hybrid_pqc_classical"
    assert x["deprecated_kdf_retired"] == 1 and x["open_findings"] == 0
    assert x["control_results"]["KES-R01"] == "fail"
    assert x["control_results"]["KES-R03"] == "fail"
    assert x["control_results"]["KES-R05"] == "fail"
    assert x["control_results"]["KES-R02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["recorded_status"] == "non_compliant"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_prf_length_deprecated_kdf_and_open_findings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "KES-06")
    assert x["status"] == "non_compliant" and x["severity"] == "high"
    assert _codes(x) == {"KES-R02", "KES-R04", "KES-R06", "KES-R07"}
    assert {f["control"] for f in x["findings"]} == {"KES-R02", "KES-R04", "KES-R06", "KES-R07"}
    assert x["finding_count"] == 4
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("pseudorandom function is not used by the" in f["message"]
               for f in x["findings"])
    assert any("expanded keying-material length do not match the required output" in f["message"]
               for f in x["findings"])
    assert any("deprecated or unapproved key-derivation constructions are not retired" in f["message"] for f in x["findings"])
    assert any("3 open key-establishment key-derivation findings" in f["message"] for f in x["findings"])
    assert x["approved_prf_used"] == 0 and x["derived_length_matched"] == 0
    assert x["approved_kdf_method_selected"] == 1 and x["salt_context_binding_applied"] == 1
    assert x["purpose_separation_enforced"] == 1
    assert x["deprecated_kdf_retired"] == 0 and x["open_findings"] == 3
    assert x["control_results"]["KES-R02"] == "fail"
    assert x["control_results"]["KES-R04"] == "fail"
    assert x["establishment_scheme"] == "ikev2_key_agreement"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("approved_kdf_method_selected", "KES-R01", "KES-R01", "critical"),
    ("approved_prf_used", "KES-R02", "KES-R02", "high"),
    ("salt_context_binding_applied", "KES-R03", "KES-R03", "critical"),
    ("derived_length_matched", "KES-R04", "KES-R04", "high"),
    ("purpose_separation_enforced", "KES-R05", "KES-R05", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    for extra_kw, extra_code in (({"deprecated_kdf_retired": 0}, "KES-R06"),
                                 ({"open_findings": 2}, "KES-R07")):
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


def test_deprecated_kdf_and_open_findings_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"approved_kdf_method_selected": 0,
                                               "deprecated_kdf_retired": 0, "open_findings": 4,
                                               "last_reviewed_at": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"KES-R01", "KES-R06", "KES-R07", "KES-R08"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "key-derivation method is not" in msgs["KES-R01"]
    assert "open findings 4" in msgs["KES-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST-800-56C-4", "NIST-800-131A", "NIST-800-57-5", "NIST-800-56C-4"}


def test_kdf_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_reviewed_at": _ago(90)}),
        ("D91", {"last_reviewed_at": _ago(91)}),
        ("MISSING", {"last_reviewed_at": None}),
        ("BAD", {"last_reviewed_at": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_kdf_review"] is False
    assert _one(d, "D90")["review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"KES-R08"}, k
    assert _one(d, "MISSING")["review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["KES-R08"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_establishment_scheme_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TYPE-BAD", {"establishment_scheme": "type_unknown"}), ("TYPE-OK", {}),
                                  ("TYPE-NONE", {"establishment_scheme": None})]))
    x = _one(d, "TYPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"KES-R08"}
    assert x["invalid_establishment_scheme"] is True
    assert x["control_results"]["KES-R08"] == "at_risk"
    assert _one(d, "TYPE-NONE")["status"] == "at_risk"
    assert _one(d, "TYPE-OK")["status"] == "compliant"


def test_all_recognized_establishment_schemes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TYPE-{i}", {"establishment_scheme": m}) for i, m in enumerate(TYPES)]
                     + [("TYPE-ALT", {"establishment_scheme": "IKEv2-Key-Agreement"})]))
    assert d["summary"]["compliant"] == 7 and d["summary"]["total"] == 7
    assert _one(d, "TYPE-ALT")["establishment_scheme"] == "ikev2_key_agreement"
    d2 = _get(_custom(monkeypatch, [("TYPE-ALT2", {"establishment_scheme": "Finite-Field-DH"}),
                                   ("TYPE-ALT3", {"establishment_scheme": "ML KEM Encapsulation"})]))
    assert _one(d2, "TYPE-ALT2")["establishment_scheme"] == "finite_field_dh"
    assert _one(d2, "TYPE-ALT2")["status"] == "compliant"
    assert _one(d2, "TYPE-ALT3")["establishment_scheme"] == "ml_kem_encapsulation"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"purpose_separation_enforced": 0, "last_reviewed_at": None, "establishment_scheme": "type_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"KES-R08", "KES-R05"}
    assert x["finding_count"] == 3
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    kw.update(deprecated_kdf_retired=None, open_findings=None)
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["deprecated_kdf_retired"] == 1 and x["open_findings"] == 0


def test_establishment_scheme_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, establishment_scheme="finite_field_dh")) == ["KES-01"]
    d = _get(client, establishment_scheme="rsa_key_transport")
    assert _keys(d) == ["KES-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["establishment_scheme"] == "rsa_key_transport"
    assert _keys(_get(client, establishment_scheme="Finite-Field-DH")) == ["KES-01"]
    assert _get(client, establishment_scheme="elliptic_curve_ecdh")["summary"]["total"] == 1
    assert _get(client, establishment_scheme="ml_kem_encapsulation")["summary"]["total"] == 1
    assert _get(client, establishment_scheme="hybrid_pqc_classical")["summary"]["total"] == 1
    assert _keys(_get(client, establishment_scheme="IKEv2-Key-Agreement")) == ["KES-06"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["KES-05", "KES-06"]
    assert _keys(_get(client, status="at_risk")) == ["KES-03", "KES-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["KES-01", "KES-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", establishment_scheme="hybrid_pqc_classical")["summary"]["total"] == 1


def test_contract_ref_and_severity_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, contract_ref="DEMO-C-0002")
    assert _keys(d) == ["KES-05", "KES-02"] and d["filters"]["contract_ref"] == "DEMO-C-0002"
    assert d["summary"]["non_compliant"] == 1
    assert _keys(_get(client, contract_ref="demo-c-0003")) == ["KES-06", "KES-03"]
    assert _get(client, contract_ref="DEMO-C-9999")["summary"]["total"] == 0
    d = kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits(None, 1, contract_ref="DEMO-C-0001")
    assert _keys(d) == ["KES-04", "KES-01"] and d["summary"]["at_risk"] == 1
    assert _keys(_get(client, severity="critical")) == ["KES-05"]
    assert _keys(_get(client, severity="high")) == ["KES-06"]
    assert _keys(_get(client, severity="medium")) == ["KES-03", "KES-04"]
    d = _get(client, severity="low")
    assert _keys(d) == ["KES-01", "KES-02"] and d["filters"]["severity"] == "low"


def test_search_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, search="hybrid")
    assert _keys(d) == ["KES-05"] and d["filters"]["search"] == "hybrid"
    assert _keys(_get(client, search="KES-03")) == ["KES-03"]
    assert _keys(_get(client, search="rsa-key-transport")) == ["KES-03"]
    assert _get(client, search="no-such-program")["summary"]["total"] == 0
    d = kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits(None, 1, search="elliptic")
    assert _keys(d) == ["KES-02"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", establishment_scheme="type_9", severity="bogus")
    assert d["summary"]["total"] == 6
    assert d["filters"] == {"status": None, "severity": None, "contract_ref": None,
                            "establishment_scheme": None, "search": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "KES-01" in r2.text and "KES-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, salt_context_binding_applied=0)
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
    d = kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits(None, None)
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
    assert {f["audit_key"] for f in d["findings"]} == {"KES-03", "KES-04", "KES-05", "KES-06"}
    assert d["findings"][0]["audit_key"] == "KES-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST-800-56C-4", "NIST-800-56C-6", "NIST-800-56C-5", "NIST-800-56C-4",
                       "NIST-800-56C-7", "NIST-800-56C-5.1", "NIST-800-131A", "NIST-800-57-5"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v5150_govcon_nist80056c_key_establishment_kdf.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits)
    src += inspect.getsource(kcontracts._kek5150_rows)
    assert "FROM k_govcon_nist80056c_key_establishment_kdf_audits WHERE org_id = ?" in src
    assert "ensure_nist80056c_key_establishment_kdf_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_v5150_nist80056c_key_establishment_kdf_audits).lower()
    block += inspect.getsource(kcontracts.render_v5150_nist80056c_key_establishment_kdf_markdown).lower()
    block += inspect.getsource(kcontracts.api_kcontracts_nist80056c_key_establishment_kdf_audits).lower()
    block += kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_SCHEMA.lower()
    block += repr(kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_CONTROLS).lower()
    block += repr(kcontracts.NIST80056C_KEY_ESTABLISHMENT_KDF_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
