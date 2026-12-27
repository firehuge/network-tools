"""Tests for v33.70 GovCon/Enterprise OWASP ASVS v5.0 & OWASP API Security Top 10 Application & API Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3370_app_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_owasp_asvs_api_sec_audits"

URL = "/api/v1/contracts/govcon-owasp-asvs-api-sec-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_owasp_asvs_api_sec_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "application_name", "assurance_tier",
    "contract_value_usd", "object_level_authz_bola_enforced",
    "schema_validation_and_ssrf_egress_locked", "auth_token_signing_and_mfa_enforced",
    "rate_limiting_and_inventory_catalog_active", "overdue_critical_sast_dast_findings",
    "last_asvs_verification_date", "last_api_pentest_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_owasp_asvs_api_sec_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "object_level_authz_bola_enforced", "schema_validation_and_ssrf_egress_locked",
    "auth_token_signing_and_mfa_enforced", "rate_limiting_and_inventory_catalog_active",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_OWASP_ASVS_API_SEC_CLAUSE_REFS)
CONTROLS = ["APP-01", "APP-02", "APP-03", "APP-04", "APP-05", "APP-06"]
TIERS = ["asvs_level3_mission_critical", "asvs_level2_enterprise_saas", "public_api_gateway",
         "b2b_partner_graphql", "federal_portal_webapp"]
SEED_KEYS = ["APP-01", "APP-02", "APP-03", "APP-04", "APP-05", "APP-06"]
SEVERITY_SORTED = ["APP-05", "APP-06", "APP-03", "APP-04", "APP-01", "APP-02"]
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
    kcontracts.ensure_govcon_owasp_asvs_api_sec_audits_table()
    c.execute("DELETE FROM k_govcon_owasp_asvs_api_sec_audits")


def _row(c, key, **kw):
    # Default: healthy ASVS Level 3 Mission Critical application, object-level authorization
    # against BOLA enforced, input schema validation and SSRF egress allowlist locked, signed
    # auth tokens and MFA enforced, rate limiting and live OpenAPI inventory catalog active, no
    # overdue critical SAST/DAST findings, ASVS verification 40 days ago, API penetration test 30 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, application_name="Test ASVS Level 3 Mission Critical Application",
        assurance_tier="asvs_level3_mission_critical",
        contract_value_usd=1000000.0,
        object_level_authz_bola_enforced=1, schema_validation_and_ssrf_egress_locked=1,
        auth_token_signing_and_mfa_enforced=1, rate_limiting_and_inventory_catalog_active=1,
        overdue_critical_sast_dast_findings=0,
        last_asvs_verification_date=_ago(40), last_api_pentest_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3370_app", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_owasp_asvs_api_sec_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_owasp_asvs_api_sec_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_owasp_asvs_api_sec_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_owasp_asvs_api_sec_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("overdue_critical_sast_dast_findings", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "overdue_critical_sast_dast_findings"):
            assert notnull[col] == 1, col
        for col in ("record_code", "application_name", "assurance_tier", "last_asvs_verification_date",
                    "last_api_pentest_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_owasp_asvs_api_sec_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_owasp_asvs_api_sec_audits")
    kcontracts.ensure_govcon_owasp_asvs_api_sec_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_owasp_asvs_api_sec_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_owasp_asvs_api_sec_audits_table()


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
    controls = kcontracts.GOVCON_OWASP_ASVS_API_SEC_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Object-Level Authorization" in controls[0][1] and "BOLA" in controls[0][1]
    assert controls[0][2] == "OWASP API1:2023 / ASVS v5.0 V4"
    assert "Schema Validation" in controls[1][1] and "SSRF" in controls[1][1]
    assert controls[1][2] == "OWASP API7:2023 / ASVS v5.0 V5 & V13"
    assert "Signed Auth Tokens" in controls[2][1] and "MFA" in controls[2][1]
    assert controls[2][2] == "OWASP API2:2023 / ASVS v5.0 V2 & V3"
    assert "Rate Limiting" in controls[3][1] and "Inventory Catalog" in controls[3][1]
    assert controls[3][2] == "OWASP API4:2023 & API9:2023"
    assert "Critical SAST" in controls[4][1] and "DAST" in controls[4][1]
    assert controls[4][2] == "OWASP ASVS v5.0 Verification"
    assert "ASVS v5.0 Verification" in controls[5][1] and "API Penetration Test" in controls[5][1]
    assert controls[5][2] == "OWASP ASVS v5.0 Levels / API Pentest"
    assert tuple(kcontracts.GOVCON_OWASP_ASVS_API_SEC_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_OWASP_ASVS_API_SEC_VERIFICATION_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_OWASP_ASVS_API_SEC_PENTEST_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, assurance_tier, contract_value_usd "
                         "FROM k_govcon_owasp_asvs_api_sec_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["asvs_level3_mission_critical", "asvs_level2_enterprise_saas", "public_api_gateway",
                                    "b2b_partner_graphql", "federal_portal_webapp", "asvs_level3_mission_critical"]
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
    assert sorted(by["at_risk"]) == [130000000.0, 155000000.0]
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
    assert roll["APP-06"]["failing_count"] == 0 and roll["APP-06"]["at_risk_count"] == 2
    assert roll["APP-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "APP-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["assurance_tier"] == "asvs_level3_mission_critical"
    assert a["asvs_verification_age_days"] == 45 and a["api_pentest_age_days"] == 35
    assert a["overdue_critical_sast_dast_findings"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "Mission Critical" in a["application_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "APP-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["assurance_tier"] == "asvs_level2_enterprise_saas"
    assert b["asvs_verification_age_days"] == 100 and b["api_pentest_age_days"] == 70
    assert b["contract_value_usd"] == 190000000.0
    assert "Enterprise SaaS" in b["application_name"]


def test_seeded_at_risk_stale_asvs_verification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "APP-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_asvs_verification"}
    assert x["findings"][0]["clause_ref"] == "OWASP ASVS v5.0 Annual Verification"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "APP-06"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["assurance_tier"] == "public_api_gateway"
    assert x["asvs_verification_age_days"] == 410 and x["stale_asvs_verification"] is True
    assert x["stale_api_pentest"] is False
    assert x["control_results"]["APP-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 155000000.0


def test_seeded_at_risk_stale_api_pentest(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "APP-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_api_pentest"}
    assert x["findings"][0]["clause_ref"] == "OWASP API Security Top 10 Pentest"
    assert x["findings"][0]["control"] == "APP-06"
    assert "210 days ago" in x["findings"][0]["message"]
    assert x["assurance_tier"] == "b2b_partner_graphql"
    assert x["api_pentest_age_days"] == 210 and x["stale_api_pentest"] is True
    assert x["stale_asvs_verification"] is False
    assert x["control_results"]["APP-06"] == "at_risk"
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_missing_bola_and_ssrf_locks(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "APP-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"object_level_authz_bola_missing", "schema_validation_and_ssrf_egress_unlocked"}
    assert {f["control"] for f in x["findings"]} == {"APP-01", "APP-02"}
    assert x["assurance_tier"] == "federal_portal_webapp"
    assert x["control_results"]["APP-01"] == "fail"
    assert x["control_results"]["APP-02"] == "fail"
    assert x["control_results"]["APP-03"] == "pass"
    assert x["control_results"]["APP-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 2
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_auth_rate_limit_and_overdue_findings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "APP-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"auth_token_signing_and_mfa_missing", "rate_limiting_and_inventory_catalog_missing",
                         "overdue_critical_sast_dast_findings_present"}
    assert {f["control"] for f in x["findings"]} == {"APP-03", "APP-04", "APP-05"}
    assert x["overdue_critical_sast_dast_findings"] == 2
    assert "2 unresolved critical SAST/DAST" in next(
        f["message"] for f in x["findings"] if f["code"] == "overdue_critical_sast_dast_findings_present")
    assert x["assurance_tier"] == "asvs_level3_mission_critical"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control", [
    ("object_level_authz_bola_enforced", "object_level_authz_bola_missing", "APP-01"),
    ("schema_validation_and_ssrf_egress_locked", "schema_validation_and_ssrf_egress_unlocked", "APP-02"),
    ("auth_token_signing_and_mfa_enforced", "auth_token_signing_and_mfa_missing", "APP-03"),
    ("rate_limiting_and_inventory_catalog_active", "rate_limiting_and_inventory_catalog_missing", "APP-04"),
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
def test_overdue_critical_sast_dast_findings_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"overdue_critical_sast_dast_findings": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["overdue_critical_sast_dast_findings"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"overdue_critical_sast_dast_findings_present"}
        assert x["findings"][0]["control"] == "APP-05"
        assert x["findings"][0]["clause_ref"] == "OWASP ASVS v5.0 Verification"
        assert x["control_results"]["APP-05"] == "fail"
    else:
        assert x["findings"] == []


def test_asvs_verification_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A365", {"last_asvs_verification_date": _ago(365)}),
        ("A366", {"last_asvs_verification_date": _ago(366)}),
        ("MISSING", {"last_asvs_verification_date": None}),
        ("BAD", {"last_asvs_verification_date": "not-a-date"}),
    ]))
    assert _one(d, "A365")["status"] == "compliant" and _one(d, "A365")["stale_asvs_verification"] is False
    for k in ("A366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_asvs_verification"}, k
    assert _one(d, "MISSING")["asvs_verification_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A366")["asvs_verification_age_days"] == 366
    assert _one(d, "A366")["control_results"]["APP-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_api_pentest_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_api_pentest_date": _ago(180)}),
        ("D181", {"last_api_pentest_date": _ago(181)}),
        ("MISSING", {"last_api_pentest_date": None}),
        ("BAD", {"last_api_pentest_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_api_pentest"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_api_pentest"}, k
    assert _one(d, "D181")["api_pentest_age_days"] == 181
    assert _one(d, "D181")["control_results"]["APP-06"] == "at_risk"


def test_invalid_assurance_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"assurance_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"assurance_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_assurance_tier"}
    assert x["control_results"]["APP-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_assurance_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"assurance_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"assurance_tier": "ASVS-Level3-Mission-Critical"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["assurance_tier"] == "asvs_level3_mission_critical"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"assurance_tier": "Federal Portal Webapp"})]))
    assert _one(d2, "TIER-ALT2")["assurance_tier"] == "federal_portal_webapp"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"auth_token_signing_and_mfa_enforced": 0, "last_asvs_verification_date": None,
                   "last_api_pentest_date": None, "assurance_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"auth_token_signing_and_mfa_missing", "stale_asvs_verification",
                         "stale_api_pentest", "invalid_assurance_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["overdue_critical_sast_dast_findings"] == 0


def test_assurance_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, assurance_tier="asvs_level3_mission_critical")) == ["APP-06", "APP-01"]
    d = _get(client, assurance_tier="public_api_gateway")
    assert _keys(d) == ["APP-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["assurance_tier"] == "public_api_gateway"
    assert _keys(_get(client, assurance_tier="ASVS-Level3-Mission-Critical")) == ["APP-06", "APP-01"]
    assert _get(client, assurance_tier="asvs_level2_enterprise_saas")["summary"]["total_records"] == 1
    assert _get(client, assurance_tier="b2b_partner_graphql")["summary"]["total_records"] == 1
    assert _get(client, assurance_tier="federal_portal_webapp")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["APP-05", "APP-06"]
    assert _keys(_get(client, status="at_risk")) == ["APP-03", "APP-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["APP-01", "APP-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", assurance_tier="federal_portal_webapp")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", assurance_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"assurance_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_api_pentest_date": _ago(30),
                                            "last_asvs_verification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=200)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_api_pentest"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_owasp_asvs_api_sec_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    assert _codes(_one(d, "ASOF")) == {"stale_asvs_verification", "stale_api_pentest"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_owasp_asvs_api_sec_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# OWASP ASVS v5.0 & OWASP API Security Top 10 Application & API Assurance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "APP-01" in r2.text and "APP-05" not in r2.text


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, overdue_critical_sast_dast_findings=1)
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
    d = kcontracts.build_govcon_owasp_asvs_api_sec_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "application_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"APP-03", "APP-04", "APP-05", "APP-06"}
    assert d["findings"][0]["record_code"] == "APP-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("OWASP API1:2023 / ASVS v5.0 V4",
                       "OWASP API7:2023 / ASVS v5.0 V5 & V13",
                       "OWASP API2:2023 / ASVS v5.0 V2 & V3",
                       "OWASP API4:2023 & API9:2023",
                       "OWASP ASVS v5.0 Verification",
                       "OWASP ASVS v5.0 Annual Verification",
                       "OWASP API Security Top 10 Pentest",
                       "OWASP ASVS v5.0 Levels / API Pentest"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3370_govcon_owasp_asvs_api_sec_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_owasp_asvs_api_sec_audit)
    src += inspect.getsource(kcontracts._app3370_rows)
    assert "FROM k_govcon_owasp_asvs_api_sec_audits WHERE org_id = ?" in src
    assert "ensure_govcon_owasp_asvs_api_sec_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_owasp_asvs_api_sec_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_owasp_asvs_api_sec_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_owasp_asvs_api_sec_audit).lower()
    block += kcontracts.GOVCON_OWASP_ASVS_API_SEC_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_OWASP_ASVS_API_SEC_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_OWASP_ASVS_API_SEC_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
