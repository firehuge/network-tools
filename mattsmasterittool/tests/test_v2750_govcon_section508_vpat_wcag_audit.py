"""Tests for v27.50 GovCon Section 508 (FAR Subpart 39.2 / 36 CFR Part 1194), WCAG 2.1 Level AA & VPAT 2.5 Accessibility Conformance Report (ACR) ICT Accessibility Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
import time
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2750_sec508_vpat_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-section508-vpat-wcag-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sec508_vpat_acrs"
COLUMNS = (
    "id", "org_id", "acr_key", "contract_id", "product_name", "ict_category", "vpat_edition",
    "acr_published_date", "wcag_level", "conformance_rating", "open_sev1_defects", "open_sev2_defects",
    "assistive_tech_tested", "far39_exception_type", "exception_signed_by_co", "remediation_plan_due",
    "contract_value_usd", "agency_name", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_sec508_vpat_acrs(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_products", "compliant", "at_risk", "non_compliant", "total_contract_value_usd",
    "at_risk_value_usd", "open_sev1_defects", "open_sev2_defects", "expired_vpat_count",
    "valid_far39_exceptions", "readiness_pct",
)
CLAUSE_REFS = [
    "FAR Subpart 39.2", "FAR 39.203", "FAR 39.204", "36 CFR Part 1194", "WCAG 2.1 Level AA", "VPAT 2.5 Rev 508",
]
SEED_KEYS = ["ACR-01", "ACR-02", "ACR-03", "ACR-04", "ACR-05", "ACR-06"]
SEVERITY_SORTED = ["ACR-05", "ACR-06", "ACR-03", "ACR-04", "ACR-01", "ACR-02"]
TODAY = dt.date.today()


def _ago(days):
    return (TODAY - dt.timedelta(days=days)).isoformat()


def _ahead(days):
    return (TODAY + dt.timedelta(days=days)).isoformat()


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_sec508_vpat_acrs_table()
    c.execute("DELETE FROM k_govcon_sec508_vpat_acrs")


def _row(c, key, **kw):
    # Default: healthy web portal with a current VPAT 2.5 Rev 508, WCAG AA, supports, tested.
    row = dict(
        org_id=1, acr_key=key, contract_id=None, product_name="Test ICT Product", ict_category="web_portal",
        vpat_edition="VPAT 2.5Rev508", acr_published_date=_ago(30), wcag_level="AA",
        conformance_rating="supports", open_sev1_defects=0, open_sev2_defects=0, assistive_tech_tested=1,
        far39_exception_type="none", exception_signed_by_co=0, remediation_plan_due=None,
        contract_value_usd=1000000.0, agency_name="Federal Civilian Agency", notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["products"] if x["acr_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["acr_key"] for x in d["products"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2750_sec508", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_sec508_vpat_acrs(s, 1, {})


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
        info = c.execute("PRAGMA table_info(k_govcon_sec508_vpat_acrs)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_sec508_vpat_acrs)").fetchall() if r[2]]
        assert "ux_k_govcon_sec508_vpat_acrs_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("open_sev1_defects", "open_sev2_defects", "assistive_tech_tested",
                    "exception_signed_by_co", "contract_value_usd"):
            assert str(defaults[col]) == "0", col
        assert "none" in str(defaults["far39_exception_type"])
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "acr_key", "product_name", "ict_category", "vpat_edition", "wcag_level",
                    "conformance_rating"):
            assert notnull[col] == 1, col
        assert notnull["contract_id"] == 0 and notnull["acr_published_date"] == 0


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_sec508_vpat_acrs_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sec508_vpat_acrs")
    kcontracts.ensure_govcon_sec508_vpat_acrs_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sec508_vpat_acrs")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["products"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_sec508_vpat_acrs_table()


def test_unique_index_blocks_duplicate_key_per_org():
    import sqlite3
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
    assert d["products"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"ict_category": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "products", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT acr_key, ict_category, contract_value_usd FROM k_govcon_sec508_vpat_acrs "
                         "WHERE org_id=1 ORDER BY acr_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["web_portal", "saas_app", "document_suite", "hardware_kiosk",
                                    "mobile_app", "authoring_tool"]
    assert sum(r[2] for r in rows) == 166000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    import inspect
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2750_main", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    params = list(inspect.signature(mod.seed_govcon_sec508_vpat_acrs).parameters)
    assert params == ["s", "org", "A"]
    assert "seed_govcon_sec508_vpat_acrs(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    sm = d["summary"]
    assert sm["total_products"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["total_contract_value_usd"] == 166000000.0
    assert sm["at_risk_value_usd"] == 84000000.0
    assert sm["open_sev1_defects"] == 5
    assert sm["open_sev2_defects"] == 7
    assert sm["expired_vpat_count"] == 2
    assert sm["valid_far39_exceptions"] == 1
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _keys(d) == SEVERITY_SORTED


def test_seeded_compliant_acr01_acr02(monkeypatch):
    d = _get(_seeded(monkeypatch))
    for key, value, cat in (("ACR-01", 48000000.0, "web_portal"), ("ACR-02", 34000000.0, "saas_app")):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["findings"] == [] and x["finding_count"] == 0
        assert x["contract_value_usd"] == value and x["ict_category"] == cat
        assert x["vpat_edition"] == "VPAT 2.5Rev508" and x["wcag_level"] == "AA"
        assert x["conformance_rating"] == "supports" and x["assistive_tech_tested"] == 1
        assert x["open_sev1_defects"] == 0 and x["open_sev2_defects"] == 0


def test_seeded_at_risk_acr03_partial_sev2(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "ACR-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"partially_supports_with_sev2_or_plan_gap"}
    assert x["open_sev2_defects"] == 4 and x["open_sev1_defects"] == 0
    assert x["remediation_plan_active"] is True
    assert x["remediation_plan_due"] == _ahead(45)
    assert x["contract_value_usd"] == 22500000.0


def test_seeded_at_risk_acr04_exception_but_expired_vpat(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "ACR-04")
    assert x["status"] == "at_risk"
    assert x["valid_far39_exception"] is True
    assert x["far39_exception_type"] == "best_meets" and x["exception_signed_by_co"] == 1
    assert x["vpat_age_days"] == 400
    assert "vpat_expired_over_365_days" in _codes(x)
    assert "does_not_support_without_exception" not in _codes(x)
    assert x["contract_value_usd"] == 18000000.0


def test_seeded_non_compliant_acr05_mobile(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "ACR-05")
    assert x["status"] == "non_compliant"
    assert {"does_not_support_without_exception", "open_sev1_without_exception",
            "assistive_tech_not_tested"} <= _codes(x)
    assert x["open_sev1_defects"] == 3 and x["assistive_tech_tested"] == 0
    assert x["valid_far39_exception"] is False
    assert x["contract_value_usd"] == 29500000.0


def test_seeded_non_compliant_acr06_untested_no_vpat(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "ACR-06")
    assert x["status"] == "non_compliant"
    assert {"vpat_missing_or_untested", "wcag_level_below_aa", "open_sev1_without_exception"} <= _codes(x)
    assert x["vpat_edition"] == "none" and x["conformance_rating"] == "untested"
    assert x["open_sev1_defects"] == 2 and x["contract_value_usd"] == 14000000.0


def test_far39_exception_requires_co_signature(monkeypatch):
    client = _custom(monkeypatch, [
        ("EX-UNSIGNED", {"conformance_rating": "does_not_support", "far39_exception_type": "undue_burden",
                         "exception_signed_by_co": 0, "remediation_plan_due": _ahead(30)}),
        ("EX-SIGNED", {"conformance_rating": "does_not_support", "far39_exception_type": "undue_burden",
                       "exception_signed_by_co": 1, "remediation_plan_due": _ahead(30)}),
        ("EX-NONE-TYPE", {"conformance_rating": "does_not_support", "far39_exception_type": "none",
                          "exception_signed_by_co": 1, "remediation_plan_due": _ahead(30)}),
        ("EX-SEV1", {"open_sev1_defects": 2, "far39_exception_type": "fundamental_alteration",
                     "exception_signed_by_co": 1, "remediation_plan_due": _ahead(10)}),
    ])
    d = _get(client)
    assert _one(d, "EX-UNSIGNED")["status"] == "non_compliant"
    assert _one(d, "EX-NONE-TYPE")["status"] == "non_compliant"
    signed = _one(d, "EX-SIGNED")
    assert signed["status"] == "compliant" and signed["valid_far39_exception"] is True
    sev1 = _one(d, "EX-SEV1")
    assert sev1["status"] == "compliant" and sev1["valid_far39_exception"] is True
    assert d["summary"]["valid_far39_exceptions"] == 2


def test_exception_without_active_remediation_is_at_risk(monkeypatch):
    client = _custom(monkeypatch, [
        ("EX-NOPLAN", {"conformance_rating": "does_not_support", "far39_exception_type": "best_meets",
                       "exception_signed_by_co": 1, "remediation_plan_due": None}),
        ("EX-OVERDUE", {"open_sev1_defects": 1, "far39_exception_type": "best_meets",
                        "exception_signed_by_co": 1, "remediation_plan_due": _ago(5)}),
    ])
    d = _get(client)
    for key in ("EX-NOPLAN", "EX-OVERDUE"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert "exception_without_active_remediation" in _codes(x)


def test_vpat_age_boundaries(monkeypatch):
    client = _custom(monkeypatch, [
        ("AGE-304", {"acr_published_date": _ago(304)}),
        ("AGE-305", {"acr_published_date": _ago(305)}),
        ("AGE-365", {"acr_published_date": _ago(365)}),
        ("AGE-366", {"acr_published_date": _ago(366)}),
        ("AGE-NONE", {"acr_published_date": None}),
    ])
    d = _get(client)
    assert _one(d, "AGE-304")["status"] == "compliant"
    for key in ("AGE-305", "AGE-365"):
        assert _one(d, key)["status"] == "at_risk", key
        assert _codes(_one(d, key)) == {"vpat_expiring_within_60_days"}, key
    for key in ("AGE-366", "AGE-NONE"):
        assert _one(d, key)["status"] == "at_risk", key
        assert _codes(_one(d, key)) == {"vpat_expired_over_365_days"}, key
    assert _one(d, "AGE-366")["vpat_age_days"] == 366
    assert d["summary"]["expired_vpat_count"] == 2


def test_assistive_tech_flag(monkeypatch):
    client = _custom(monkeypatch, [
        ("AT-YES", {"assistive_tech_tested": 1}),
        ("AT-NO", {"assistive_tech_tested": 0}),
    ])
    d = _get(client)
    assert _one(d, "AT-YES")["status"] == "compliant"
    x = _one(d, "AT-NO")
    assert x["status"] == "at_risk" and _codes(x) == {"assistive_tech_not_tested"}


def test_old_vpat_edition_and_wcag_level_below_aa(monkeypatch):
    client = _custom(monkeypatch, [
        ("ED-23", {"vpat_edition": "VPAT 2.3"}),
        ("ED-24", {"vpat_edition": "VPAT 2.4Rev508"}),
        ("WC-A", {"wcag_level": "A"}),
    ])
    d = _get(client)
    assert _one(d, "ED-23")["status"] == "non_compliant"
    assert "vpat_edition_older_than_2_4" in _codes(_one(d, "ED-23"))
    assert _one(d, "ED-24")["status"] == "compliant"
    assert _one(d, "WC-A")["status"] == "non_compliant"
    assert "wcag_level_below_aa" in _codes(_one(d, "WC-A"))


def test_partially_supports_plan_states(monkeypatch):
    client = _custom(monkeypatch, [
        ("PS-OKPLAN", {"conformance_rating": "partially_supports", "remediation_plan_due": _ahead(20)}),
        ("PS-NOPLAN", {"conformance_rating": "partially_supports", "remediation_plan_due": None}),
        ("PS-LATE", {"conformance_rating": "partially_supports", "remediation_plan_due": _ago(1)}),
        ("SUP-SEV2", {"conformance_rating": "supports", "open_sev2_defects": 1}),
    ])
    d = _get(client)
    assert _one(d, "PS-OKPLAN")["status"] == "at_risk"
    assert _codes(_one(d, "PS-OKPLAN")) == {"partially_supports_without_exception"}
    assert _codes(_one(d, "PS-NOPLAN")) == {"partially_supports_with_sev2_or_plan_gap"}
    assert _codes(_one(d, "PS-LATE")) == {"partially_supports_with_sev2_or_plan_gap"}
    assert _one(d, "SUP-SEV2")["status"] == "at_risk"
    assert _codes(_one(d, "SUP-SEV2")) == {"supports_with_open_sev2"}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORG1-A", org_id=1, contract_value_usd=5000000.0)
        _row(c, "ORG2-A", org_id=2, contract_value_usd=7000000.0, conformance_rating="does_not_support")
        _row(c, "ORG2-B", org_id=2, contract_value_usd=3000000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORG1-A"] and d["org_id"] == 1
    assert d["summary"]["total_contract_value_usd"] == 5000000.0
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORG2-A", "ORG2-B"] and d["org_id"] == 2
    assert d["summary"]["total_contract_value_usd"] == 10000000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=None)
    d = _get(TestClient(fastapi_app))
    assert d["products"] == [] and d["summary"]["total_products"] == 0


def test_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, status="non_compliant")
    assert _keys(d) == ["ACR-05", "ACR-06"]
    assert d["filters"]["status"] == "non_compliant"
    d = _get(client, ict_category="hardware_kiosk")
    assert _keys(d) == ["ACR-04"]
    d = _get(client, status="bogus", ict_category="bogus")
    assert d["summary"]["total_products"] == 6


def test_auth_required_and_scope_enforced():
    client = TestClient(fastapi_app)
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(b"v2750-sec508-wrong-scope").hexdigest(), "v2750-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2750-sec508-wrong-scope"})
    assert r.status_code == 403, r.text


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "compliance:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert d["findings"]
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "acr_key", "product_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["acr_key"] for f in d["findings"]} == {"ACR-03", "ACR-04", "ACR-05", "ACR-06"}
    assert d["findings"][0]["acr_key"] == "ACR-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    import re
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "tests/test_v2750_govcon_section508_vpat_wcag_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    import inspect
    src = inspect.getsource(kcontracts.build_govcon_sec508_vpat_wcag_audit)
    assert "k_govcon_sec508_vpat_acrs WHERE org_id = ?" in src
    assert "ensure_govcon_sec508_vpat_acrs_table()" not in src
