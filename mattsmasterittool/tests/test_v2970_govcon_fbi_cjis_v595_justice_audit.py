"""Tests for v29.70 GovCon FBI CJIS Security Policy v5.9.5 Law-Enforcement & State/Local Justice Contractor Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2970_cjs_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_fbi_cjis_v595_justice_audits"

URL = "/api/v1/contracts/govcon-fbi-cjis-v595-justice-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_fbi_cjis_v595_justice_audits"
COLUMNS = (
    "id", "org_id", "agency_key", "contract_id", "system_name", "justice_domain",
    "security_addendum_signed", "fips_140_3_cji_encryption", "advanced_mfa_enforced",
    "fingerprint_bg_checks_current", "last_security_awareness_date", "last_csa_triennial_audit_date",
    "unreported_1h_cji_incidents", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_fbi_cjis_v595_justice_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_systems", "compliant", "at_risk", "non_compliant", "missing_addendum_count",
    "missing_fips_encryption_count", "missing_mfa_count", "missing_fingerprint_bg_count",
    "stale_awareness_training_count", "stale_triennial_audit_count", "total_unreported_cji_incidents",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
S = "\u00a7"
REF_ADD = "CJIS " + S + "5.1.1.5"
REF_FIPS = "CJIS " + S + "5.10.1.2"
REF_MFA = "CJIS " + S + "5.6.2.2"
REF_BG = "CJIS " + S + "5.12.1.1"
REF_TRAIN = "CJIS " + S + "5.2.1"
REF_AUDIT = "CJIS " + S + "5.11.1.1"
REF_INC = "CJIS " + S + "5.3.1"
CLAUSE_REFS = [REF_ADD, REF_FIPS, REF_MFA, REF_BG, REF_TRAIN, REF_AUDIT, REF_INC]
DOMAINS = ["cad_dispatch", "rms_case_mgmt", "afis_biometrics", "courts_docket", "corrections_jail"]
SEED_KEYS = ["CJS-01", "CJS-02", "CJS-03", "CJS-04", "CJS-05", "CJS-06"]
SEVERITY_SORTED = ["CJS-05", "CJS-06", "CJS-03", "CJS-04", "CJS-01", "CJS-02"]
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
    kcontracts.ensure_govcon_fbi_cjis_v595_justice_audits_table()
    c.execute("DELETE FROM k_govcon_fbi_cjis_v595_justice_audits")


def _row(c, key, **kw):
    # Default: healthy CAD dispatch system, security addendum signed, FIPS 140-3 CJI encryption in place,
    # advanced MFA enforced, fingerprint background checks current, awareness training 30 days ago,
    # CSA triennial audit 60 days ago, no unreported CJI incidents, 1,000,000 USD.
    row = dict(
        org_id=1, agency_key=key, contract_id=None, system_name="Test Justice System",
        justice_domain="cad_dispatch", security_addendum_signed=1, fips_140_3_cji_encryption=1,
        advanced_mfa_enforced=1, fingerprint_bg_checks_current=1, last_security_awareness_date=_ago(30),
        last_csa_triennial_audit_date=_ago(60), unreported_1h_cji_incidents=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["systems"] if x["agency_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["agency_key"] for x in d["systems"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2970_cjs", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_fbi_cjis_v595_justice_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_fbi_cjis_v595_justice_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_fbi_cjis_v595_justice_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("security_addendum_signed", "fips_140_3_cji_encryption", "advanced_mfa_enforced",
                    "fingerprint_bg_checks_current"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_1h_cji_incidents"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "agency_key", "system_name", "justice_domain"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_fbi_cjis_v595_justice_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fbi_cjis_v595_justice_audits")
    kcontracts.ensure_govcon_fbi_cjis_v595_justice_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fbi_cjis_v595_justice_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_fbi_cjis_v595_justice_audits_table()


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
    assert d["systems"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"justice_domain": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "systems", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT agency_key, justice_domain, contract_value_usd "
                         "FROM k_govcon_fbi_cjis_v595_justice_audits WHERE org_id=1 ORDER BY agency_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["cad_dispatch", "afis_biometrics", "rms_case_mgmt", "courts_docket",
                                    "corrections_jail", "rms_case_mgmt"]
    assert sum(r[2] for r in rows) == 700000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_systems"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_addendum_count"] == 1
    assert sm["missing_fips_encryption_count"] == 1
    assert sm["missing_mfa_count"] == 1
    assert sm["missing_fingerprint_bg_count"] == 1
    assert sm["stale_awareness_training_count"] == 1
    assert sm["stale_triennial_audit_count"] == 1
    assert sm["total_unreported_cji_incidents"] == 2
    assert sm["total_contract_value_usd"] == 700000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 410000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_cjs01_state_patrol_cad_and_cjs02_afis_biometrics(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CJS-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["justice_domain"] == "cad_dispatch" and a["security_addendum_signed"] == 1
    assert a["security_awareness_age_days"] == 180 and a["csa_triennial_audit_age_days"] == 300
    assert a["contract_value_usd"] == 155000000.0
    assert "State Patrol CAD & Mobile Dispatch Cloud" in a["system_name"]
    b = _one(d, "CJS-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["justice_domain"] == "afis_biometrics"
    assert b["security_awareness_age_days"] == 240 and b["csa_triennial_audit_age_days"] == 410
    assert b["fingerprint_bg_checks_current"] == 1 and b["contract_value_usd"] == 135000000.0
    assert "Statewide AFIS Latent Biometrics Hub" in b["system_name"]


def test_seeded_at_risk_cjs03_stale_awareness_training_police_rms(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CJS-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_awareness_training"}
    assert x["findings"][0]["clause_ref"] == REF_TRAIN
    assert x["findings"][0]["severity"] == "medium"
    assert "790 days ago" in x["findings"][0]["message"]
    assert x["justice_domain"] == "rms_case_mgmt"
    assert x["security_awareness_age_days"] == 790 and x["stale_awareness_training"] is True
    assert x["stale_triennial_audit"] is False
    assert "Municipal Police RMS & Evidence Vault" in x["system_name"]
    assert x["contract_value_usd"] == 85000000.0


def test_seeded_at_risk_cjs04_stale_triennial_audit_courts_docket(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CJS-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_triennial_audit"}
    assert x["findings"][0]["clause_ref"] == REF_AUDIT
    assert "1160 days ago" in x["findings"][0]["message"]
    assert x["justice_domain"] == "courts_docket"
    assert x["csa_triennial_audit_age_days"] == 1160 and x["stale_triennial_audit"] is True
    assert x["stale_awareness_training"] is False
    assert "Unified State Courts E-Filing & Docket" in x["system_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_non_compliant_cjs05_missing_addendum_and_fingerprint_bg(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CJS-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_addendum", "missing_fingerprint_bg"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_ADD, REF_BG}
    assert x["security_addendum_signed"] == 0 and x["fingerprint_bg_checks_current"] == 0
    assert x["fips_140_3_cji_encryption"] == 1 and x["advanced_mfa_enforced"] == 1
    assert x["justice_domain"] == "corrections_jail"
    assert x["csa_triennial_audit_age_days"] == 280 and x["contract_value_usd"] == 110000000.0
    assert "County Corrections & Intake Platform" in x["system_name"]


def test_seeded_non_compliant_cjs06_fips_mfa_and_unreported_incidents(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CJS-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_fips_encryption", "missing_mfa", "unreported_cji_incidents"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_FIPS, REF_MFA, REF_INC}
    assert x["fips_140_3_cji_encryption"] == 0 and x["advanced_mfa_enforced"] == 0
    assert x["unreported_1h_cji_incidents"] == 2 and x["security_addendum_signed"] == 1
    assert x["justice_domain"] == "rms_case_mgmt"
    assert x["security_awareness_age_days"] == 120 and x["contract_value_usd"] == 120000000.0
    assert "Regional Task-Force Intelligence Exchange" in x["system_name"]


def test_missing_addendum_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("ADD-BAD", {"security_addendum_signed": 0}), ("ADD-OK", {})]))
    x = _one(d, "ADD-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_addendum"}
    assert x["findings"][0]["clause_ref"] == REF_ADD
    assert x["findings"][0]["severity"] == "high"
    assert "Security Addendum" in x["findings"][0]["message"]
    assert _one(d, "ADD-OK")["status"] == "compliant"
    assert d["summary"]["missing_addendum_count"] == 1


def test_missing_fips_140_3_encryption_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("FIPS-BAD", {"fips_140_3_cji_encryption": 0, "justice_domain": "afis_biometrics"}),
                                   ("FIPS-OK", {})]))
    x = _one(d, "FIPS-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_fips_encryption"}
    assert x["findings"][0]["clause_ref"] == REF_FIPS
    assert "FIPS 140-3" in x["findings"][0]["message"]
    assert _one(d, "FIPS-OK")["status"] == "compliant"
    assert d["summary"]["missing_fips_encryption_count"] == 1


def test_missing_advanced_mfa_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MFA-BAD", {"advanced_mfa_enforced": 0}), ("MFA-OK", {})]))
    x = _one(d, "MFA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_mfa"}
    assert x["findings"][0]["clause_ref"] == REF_MFA
    assert "MFA" in x["findings"][0]["message"]
    assert _one(d, "MFA-OK")["status"] == "compliant"
    assert d["summary"]["missing_mfa_count"] == 1


def test_missing_fingerprint_bg_checks_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("BG-BAD", {"fingerprint_bg_checks_current": 0, "justice_domain": "corrections_jail"}),
                                   ("BG-OK", {})]))
    x = _one(d, "BG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_fingerprint_bg"}
    assert x["findings"][0]["clause_ref"] == REF_BG
    assert "fingerprint" in x["findings"][0]["message"]
    assert _one(d, "BG-OK")["status"] == "compliant"
    assert d["summary"]["missing_fingerprint_bg_count"] == 1


def test_unreported_1h_cji_incidents_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("INC-1", {"unreported_1h_cji_incidents": 1}),
        ("INC-3", {"unreported_1h_cji_incidents": 3, "justice_domain": "courts_docket"}),
        ("INC-0", {}),
    ]))
    x = _one(d, "INC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_cji_incidents"}
    assert "1 CJI security incident(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_INC
    y = _one(d, "INC-3")
    assert y["status"] == "non_compliant" and y["unreported_1h_cji_incidents"] == 3
    assert _one(d, "INC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_cji_incidents"] == 4


def test_awareness_training_730_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("T730", {"last_security_awareness_date": _ago(730)}),
        ("T731", {"last_security_awareness_date": _ago(731)}),
        ("MISSING", {"last_security_awareness_date": None}),
        ("BAD", {"last_security_awareness_date": "2026-13-01"}),
    ]))
    assert _one(d, "T730")["status"] == "compliant" and _one(d, "T730")["stale_awareness_training"] is False
    for k in ("T731", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_awareness_training"}, k
        assert x["findings"][0]["clause_ref"] == REF_TRAIN
    assert _one(d, "MISSING")["security_awareness_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "T731")["security_awareness_age_days"] == 731
    assert d["summary"]["stale_awareness_training_count"] == 3


def test_triennial_audit_1095_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A1095", {"last_csa_triennial_audit_date": _ago(1095)}),
        ("A1096", {"last_csa_triennial_audit_date": _ago(1096)}),
        ("MISSING", {"last_csa_triennial_audit_date": None}),
        ("BAD", {"last_csa_triennial_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "A1095")["status"] == "compliant" and _one(d, "A1095")["stale_triennial_audit"] is False
    for k in ("A1096", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_triennial_audit"}, k
        assert x["findings"][0]["clause_ref"] == REF_AUDIT
    assert _one(d, "MISSING")["csa_triennial_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A1096")["csa_triennial_audit_age_days"] == 1096
    assert d["summary"]["stale_triennial_audit_count"] == 3


def test_invalid_justice_domain_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("DOM-BAD", {"justice_domain": "shadow_unknown"}), ("DOM-OK", {})]))
    x = _one(d, "DOM-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_justice_domain"}
    assert _one(d, "DOM-OK")["status"] == "compliant"


def test_all_recognized_justice_domains_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"DOM-{i}", {"justice_domain": m}) for i, m in enumerate(DOMAINS)]
                     + [("DOM-ALT", {"justice_domain": "CAD-Dispatch"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_systems"] == 6
    assert _one(d, "DOM-ALT")["justice_domain"] == "cad_dispatch"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"security_addendum_signed": 0, "last_csa_triennial_audit_date": None,
                   "last_security_awareness_date": None, "justice_domain": "domain_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_addendum", "stale_triennial_audit", "stale_awareness_training",
                         "invalid_justice_domain"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"security_addendum_signed": None, "fips_140_3_cji_encryption": None,
                   "advanced_mfa_enforced": None, "fingerprint_bg_checks_current": None,
                   "unreported_1h_cji_incidents": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["security_addendum_signed"] == 1 and x["fips_140_3_cji_encryption"] == 1
    assert x["advanced_mfa_enforced"] == 1 and x["fingerprint_bg_checks_current"] == 1
    assert x["unreported_1h_cji_incidents"] == 0


def test_justice_domain_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, justice_domain="rms_case_mgmt")) == ["CJS-06", "CJS-03"]
    d = _get(client, justice_domain="cad_dispatch")
    assert _keys(d) == ["CJS-01"] and d["summary"]["readiness_pct"] == 100.0
    assert d["filters"]["justice_domain"] == "cad_dispatch"
    assert _keys(_get(client, justice_domain="AFIS-Biometrics")) == ["CJS-02"]
    assert _get(client, justice_domain="courts_docket")["summary"]["total_systems"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CJS-05", "CJS-06"]
    assert _keys(_get(client, status="at_risk")) == ["CJS-03", "CJS-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CJS-01", "CJS-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", justice_domain="rms_case_mgmt")["summary"]["total_systems"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", justice_domain="domain_9")
    assert d["summary"]["total_systems"] == 6
    assert d["filters"] == {"justice_domain": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, security_addendum_signed=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_systems"] == 0


def test_missing_org_claim_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"client_id": "test", "scopes": [scope]})
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["summary"]["total_systems"] == 0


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
        assert set(f) == {"code", "severity", "agency_key", "system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["agency_key"] for f in d["findings"]} == {"CJS-03", "CJS-04", "CJS-05", "CJS-06"}
    assert d["findings"][0]["agency_key"] == "CJS-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2970_govcon_fbi_cjis_v595_justice_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_fbi_cjis_v595_justice_audit)
    assert "FROM k_govcon_fbi_cjis_v595_justice_audits WHERE org_id = ?" in src
    assert "ensure_govcon_fbi_cjis_v595_justice_audits_table()" not in src
