"""Tests for v28.00 GovCon HIPAA Security Rule, HITECH Breach Notification, BAA Execution & PHI Controls Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
import time
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2800_hipaa_baa_phi_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-hipaa-baa-phi-controls-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_hipaa_baa_phi_controls"
COLUMNS = (
    "id", "org_id", "control_key", "contract_id", "program_name", "entity_role", "baa_executed", "baa_signed_date",
    "phi_at_rest_aes256", "phi_in_transit_tls12_plus", "sra_last_completed_date", "audit_log_retention_years",
    "open_phi_breaches", "breach_hhs_notified_within_60d", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_hipaa_baa_phi_controls(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant", "at_risk", "non_compliant", "missing_baa_count", "unencrypted_phi_count",
    "stale_sra_count", "short_retention_count", "open_phi_breaches_total", "overdue_breach_notifications",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["45 CFR 164.308", "45 CFR 164.312", "45 CFR 164.316", "45 CFR 164.404", "45 CFR 164.406",
               "45 CFR 164.408"]
SEED_KEYS = ["HPA-01", "HPA-02", "HPA-03", "HPA-04", "HPA-05", "HPA-06"]
SEVERITY_SORTED = ["HPA-05", "HPA-06", "HPA-03", "HPA-04", "HPA-01", "HPA-02"]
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
    kcontracts.ensure_govcon_hipaa_baa_phi_controls_table()
    c.execute("DELETE FROM k_govcon_hipaa_baa_phi_controls")


def _row(c, key, **kw):
    # Default: healthy business associate, BAA executed, AES-256 + TLS 1.2+, SRA 30 days ago, 6 years, no breaches.
    row = dict(
        org_id=1, control_key=key, contract_id=None, program_name="Test Health Program",
        entity_role="business_associate", baa_executed=1, baa_signed_date=_ago(200), phi_at_rest_aes256=1,
        phi_in_transit_tls12_plus=1, sra_last_completed_date=_ago(30), audit_log_retention_years=6,
        open_phi_breaches=0, breach_hhs_notified_within_60d=1, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["programs"] if x["control_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["control_key"] for x in d["programs"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2800_hipaa", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_hipaa_baa_phi_controls(s, 1, {})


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
        info = c.execute("PRAGMA table_info(k_govcon_hipaa_baa_phi_controls)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_hipaa_baa_phi_controls)").fetchall() if r[2]]
        assert "ux_k_govcon_hipaa_baa_phi_controls_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("baa_executed", "phi_at_rest_aes256", "phi_in_transit_tls12_plus", "audit_log_retention_years",
                    "open_phi_breaches", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        assert float(defaults["breach_hhs_notified_within_60d"]) == 1.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "control_key", "program_name", "entity_role"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "baa_signed_date", "sra_last_completed_date", "notes"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_hipaa_baa_phi_controls_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_hipaa_baa_phi_controls")
    kcontracts.ensure_govcon_hipaa_baa_phi_controls_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_hipaa_baa_phi_controls")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_hipaa_baa_phi_controls_table()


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
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"entity_role": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "programs", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT control_key, entity_role, contract_value_usd FROM k_govcon_hipaa_baa_phi_controls "
                         "WHERE org_id=1 ORDER BY control_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["business_associate", "health_entity", "business_associate", "subcontractor_ba",
                                    "business_associate", "subcontractor_ba"]
    assert sum(r[2] for r in rows) == 370000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    import inspect
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2800_main", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    params = list(inspect.signature(mod.seed_govcon_hipaa_baa_phi_controls).parameters)
    assert params == ["s", "org", "A"]
    assert "seed_govcon_hipaa_baa_phi_controls(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    sm = d["summary"]
    assert sm["total_programs"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_baa_count"] == 1
    assert sm["unencrypted_phi_count"] == 1
    assert sm["stale_sra_count"] == 1
    assert sm["short_retention_count"] == 1
    assert sm["open_phi_breaches_total"] == 2
    assert sm["overdue_breach_notifications"] == 1
    assert sm["total_contract_value_usd"] == 370000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 200000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _keys(d) == SEVERITY_SORTED


def test_seeded_compliant_hpa01_hpa02(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "HPA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["program_name"] == "HHS Claims Analytics Platform" and a["entity_role"] == "business_associate"
    assert a["baa_executed"] == 1 and a["phi_at_rest_aes256"] == 1 and a["phi_in_transit_tls12_plus"] == 1
    assert a["sra_age_days"] == 45 and a["audit_log_retention_years"] == 7 and a["open_phi_breaches"] == 0
    assert a["contract_value_usd"] == 92000000.0
    b = _one(d, "HPA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["program_name"] == "VA Telehealth Portal" and b["entity_role"] == "health_entity"
    assert b["sra_age_days"] == 90 and b["audit_log_retention_years"] == 6
    assert b["contract_value_usd"] == 78000000.0


def test_seeded_at_risk_hpa03_stale_sra(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "HPA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"sra_stale"}
    assert x["program_name"] == "DHA EHR Interface" and x["entity_role"] == "business_associate"
    assert x["sra_age_days"] == 410 and x["sra_stale"] is True
    assert x["baa_executed"] == 1 and x["audit_log_retention_years"] == 6
    assert x["contract_value_usd"] == 54000000.0


def test_seeded_at_risk_hpa04_short_retention_notified_breach(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "HPA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"short_retention", "open_breach_notified_within_60d"}
    assert x["entity_role"] == "subcontractor_ba"
    assert x["audit_log_retention_years"] == 3 and x["short_retention"] is True
    assert x["open_phi_breaches"] == 1 and x["breach_hhs_notified_within_60d"] == 1
    assert x["overdue_breach_notification"] is False
    assert x["sra_age_days"] == 120 and x["sra_stale"] is False
    assert x["contract_value_usd"] == 36000000.0


def test_seeded_non_compliant_hpa05_missing_baa(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "HPA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_baa"}
    assert x["program_name"] == "Federal Health Clearinghouse" and x["entity_role"] == "business_associate"
    assert x["baa_executed"] == 0 and x["baa_signed_date"] is None and x["missing_baa"] is True
    assert x["unencrypted_phi"] is False
    assert x["contract_value_usd"] == 65000000.0


def test_seeded_non_compliant_hpa06_unencrypted_overdue_breach(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "HPA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"phi_at_rest_unencrypted", "overdue_breach_notification"}
    assert x["entity_role"] == "subcontractor_ba" and x["baa_executed"] == 1
    assert x["phi_at_rest_aes256"] == 0 and x["phi_in_transit_tls12_plus"] == 1
    assert x["open_phi_breaches"] == 1 and x["breach_hhs_notified_within_60d"] == 0
    assert x["contract_value_usd"] == 45000000.0


def test_missing_baa_by_entity_role(monkeypatch):
    client = _custom(monkeypatch, [
        ("BA-NOBAA", {"entity_role": "business_associate", "baa_executed": 0}),
        ("SUB-NOBAA", {"entity_role": "subcontractor_ba", "baa_executed": 0}),
        ("HE-NOBAA", {"entity_role": "health_entity", "baa_executed": 0}),
        ("CH-NOBAA", {"entity_role": "health_clearinghouse", "baa_executed": 0}),
        ("BA-BAA", {"entity_role": "Business Associate", "baa_executed": 1}),
    ])
    d = _get(client)
    for key in ("BA-NOBAA", "SUB-NOBAA"):
        x = _one(d, key)
        assert x["status"] == "non_compliant", key
        assert _codes(x) == {"missing_baa"}, key
    for key in ("HE-NOBAA", "CH-NOBAA", "BA-BAA"):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["missing_baa"] is False, key
    assert _one(d, "BA-BAA")["entity_role"] == "business_associate"
    assert d["summary"]["missing_baa_count"] == 2


def test_phi_encryption_at_rest_and_in_transit(monkeypatch):
    client = _custom(monkeypatch, [
        ("ENC-OK", {}),
        ("ENC-REST", {"phi_at_rest_aes256": 0}),
        ("ENC-TRANSIT", {"phi_in_transit_tls12_plus": 0}),
        ("ENC-BOTH", {"phi_at_rest_aes256": 0, "phi_in_transit_tls12_plus": 0}),
    ])
    d = _get(client)
    assert _one(d, "ENC-OK")["status"] == "compliant"
    rest = _one(d, "ENC-REST")
    assert rest["status"] == "non_compliant" and _codes(rest) == {"phi_at_rest_unencrypted"}
    tr = _one(d, "ENC-TRANSIT")
    assert tr["status"] == "non_compliant" and _codes(tr) == {"phi_in_transit_unencrypted"}
    both = _one(d, "ENC-BOTH")
    assert both["status"] == "non_compliant"
    assert _codes(both) == {"phi_at_rest_unencrypted", "phi_in_transit_unencrypted"}
    assert both["finding_count"] == 2
    assert d["summary"]["unencrypted_phi_count"] == 3


def test_sra_365_day_boundary(monkeypatch):
    client = _custom(monkeypatch, [
        ("SRA-364", {"sra_last_completed_date": _ago(364)}),
        ("SRA-365", {"sra_last_completed_date": _ago(365)}),
        ("SRA-366", {"sra_last_completed_date": _ago(366)}),
        ("SRA-NONE", {"sra_last_completed_date": None}),
        ("SRA-BAD", {"sra_last_completed_date": "not-a-date"}),
    ])
    d = _get(client)
    for key in ("SRA-364", "SRA-365"):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["sra_stale"] is False, key
    for key in ("SRA-366", "SRA-NONE", "SRA-BAD"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert _codes(x) == {"sra_stale"}, key
    assert _one(d, "SRA-365")["sra_age_days"] == 365
    assert _one(d, "SRA-366")["sra_age_days"] == 366
    assert _one(d, "SRA-NONE")["sra_age_days"] is None
    assert d["summary"]["stale_sra_count"] == 3


def test_audit_log_retention_six_year_minimum(monkeypatch):
    client = _custom(monkeypatch, [
        ("RET-0", {"audit_log_retention_years": 0}),
        ("RET-5", {"audit_log_retention_years": 5}),
        ("RET-6", {"audit_log_retention_years": 6}),
        ("RET-10", {"audit_log_retention_years": 10}),
    ])
    d = _get(client)
    for key in ("RET-0", "RET-5"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert _codes(x) == {"short_retention"}, key
    for key in ("RET-6", "RET-10"):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["short_retention"] is False, key
    assert d["summary"]["short_retention_count"] == 2


def test_open_breaches_notified_vs_overdue(monkeypatch):
    client = _custom(monkeypatch, [
        ("BR-NONE", {"open_phi_breaches": 0, "breach_hhs_notified_within_60d": 0}),
        ("BR-NOTIFIED", {"open_phi_breaches": 2, "breach_hhs_notified_within_60d": 1}),
        ("BR-OVERDUE", {"open_phi_breaches": 3, "breach_hhs_notified_within_60d": 0}),
    ])
    d = _get(client)
    none = _one(d, "BR-NONE")
    assert none["status"] == "compliant" and none["findings"] == []
    notified = _one(d, "BR-NOTIFIED")
    assert notified["status"] == "at_risk" and _codes(notified) == {"open_breach_notified_within_60d"}
    overdue = _one(d, "BR-OVERDUE")
    assert overdue["status"] == "non_compliant" and _codes(overdue) == {"overdue_breach_notification"}
    sm = d["summary"]
    assert sm["open_phi_breaches_total"] == 5
    assert sm["overdue_breach_notifications"] == 1


def test_non_compliant_outranks_at_risk(monkeypatch):
    client = _custom(monkeypatch, [
        ("MIX-01", {"phi_at_rest_aes256": 0, "sra_last_completed_date": _ago(500), "audit_log_retention_years": 2}),
    ])
    d = _get(client)
    x = _one(d, "MIX-01")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"phi_at_rest_unencrypted", "sra_stale", "short_retention"}
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORG1-A", org_id=1, contract_value_usd=5000000.0)
        _row(c, "ORG2-A", org_id=2, contract_value_usd=7000000.0, phi_at_rest_aes256=0)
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
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 7000000.0
    _auth(monkeypatch, org=None)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["summary"]["total_programs"] == 0


def test_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, status="non_compliant")
    assert _keys(d) == ["HPA-05", "HPA-06"]
    assert d["filters"]["status"] == "non_compliant"
    d = _get(client, entity_role="subcontractor_ba")
    assert sorted(_keys(d)) == ["HPA-04", "HPA-06"]
    d = _get(client, status="bogus", entity_role="bogus")
    assert d["summary"]["total_programs"] == 6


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
                  (hashlib.sha256(b"v2800-hipaa-wrong-scope").hexdigest(), "v2800-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2800-hipaa-wrong-scope"})
    assert r.status_code == 403, r.text


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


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
        assert set(f) == {"code", "severity", "control_key", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["control_key"] for f in d["findings"]} == {"HPA-03", "HPA-04", "HPA-05", "HPA-06"}
    assert d["findings"][0]["control_key"] == "HPA-05"
    refs = {f["clause_ref"] for f in d["findings"]}
    assert {"45 CFR 164.308", "45 CFR 164.312", "45 CFR 164.316", "45 CFR 164.404", "45 CFR 164.408"} <= refs
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    import re
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py",
                "tests/test_v2800_govcon_hipaa_baa_phi_controls_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    import inspect
    src = inspect.getsource(kcontracts.build_govcon_hipaa_baa_phi_controls_audit)
    assert "FROM k_govcon_hipaa_baa_phi_controls WHERE org_id = ?" in src
    assert "ensure_govcon_hipaa_baa_phi_controls_table()" not in src
