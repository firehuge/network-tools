"""Tests for v27.60 GovCon SOX 404 ITGC & ASC 606 Revenue Recognition / Contract Backlog Controls Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
import time
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2760_sox404_asc606_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-sox404-asc606-revenue-controls-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sox404_asc606_controls"
COLUMNS = (
    "id", "org_id", "control_key", "contract_id", "system_or_program", "control_domain", "sox_control_id",
    "asc606_step", "sod_conflicts", "unapproved_prod_changes", "quarterly_access_review_date", "eac_variance_pct",
    "deficiency_class", "remediation_due_date", "external_audit_tested", "backlog_revenue_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_sox404_asc606_controls(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_controls", "compliant", "at_risk", "non_compliant", "material_weaknesses", "significant_deficiencies",
    "total_sod_conflicts", "total_unapproved_changes", "overdue_access_reviews", "total_backlog_revenue_usd",
    "at_risk_revenue_usd", "readiness_pct",
)
CLAUSE_REFS = ["SOX 404", "PCAOB AS 2201", "ASC 606", "ASC 606-10-25", "COSO 2013"]
SEED_KEYS = ["SOX-01", "SOX-02", "SOX-03", "SOX-04", "SOX-05", "SOX-06"]
SEVERITY_SORTED = ["SOX-05", "SOX-06", "SOX-03", "SOX-04", "SOX-01", "SOX-02"]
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
    kcontracts.ensure_govcon_sox404_asc606_controls_table()
    c.execute("DELETE FROM k_govcon_sox404_asc606_controls")


def _row(c, key, **kw):
    # Default: healthy ITGC access control, reviewed 20 days ago, tested by the external auditor.
    row = dict(
        org_id=1, control_key=key, contract_id=None, system_or_program="Test Financial System",
        control_domain="itgc_access", sox_control_id="ITGC-AC-99", asc606_step="itgc_foundation",
        sod_conflicts=0, unapproved_prod_changes=0, quarterly_access_review_date=_ago(20), eac_variance_pct=0.0,
        deficiency_class="none", remediation_due_date=None, external_audit_tested=1,
        backlog_revenue_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["controls"] if x["control_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["control_key"] for x in d["controls"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2760_sox404", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_sox404_asc606_controls(s, 1, {})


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
        info = c.execute("PRAGMA table_info(k_govcon_sox404_asc606_controls)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_sox404_asc606_controls)").fetchall() if r[2]]
        assert "ux_k_govcon_sox404_asc606_controls_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("sod_conflicts", "unapproved_prod_changes", "eac_variance_pct", "external_audit_tested",
                    "backlog_revenue_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "control_key", "system_or_program", "control_domain", "sox_control_id",
                    "asc606_step", "deficiency_class"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "quarterly_access_review_date", "remediation_due_date", "notes"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_sox404_asc606_controls_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sox404_asc606_controls")
    kcontracts.ensure_govcon_sox404_asc606_controls_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sox404_asc606_controls")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["controls"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_sox404_asc606_controls_table()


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
    assert d["controls"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"control_domain": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "controls", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT control_key, control_domain, backlog_revenue_usd FROM k_govcon_sox404_asc606_controls "
                         "WHERE org_id=1 ORDER BY control_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["itgc_access", "asc606_revrec", "asc606_eac_backlog", "itgc_access",
                                    "itgc_change", "sod_billing"]
    assert sum(r[2] for r in rows) == 680000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    import inspect
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2760_main", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    params = list(inspect.signature(mod.seed_govcon_sox404_asc606_controls).parameters)
    assert params == ["s", "org", "A"]
    assert "seed_govcon_sox404_asc606_controls(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    sm = d["summary"]
    assert sm["total_controls"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["material_weaknesses"] == 2
    assert sm["significant_deficiencies"] == 1
    assert sm["total_sod_conflicts"] == 4
    assert sm["total_unapproved_changes"] == 3
    assert sm["overdue_access_reviews"] == 1
    assert sm["total_backlog_revenue_usd"] == 680000000.0
    assert sm["at_risk_revenue_usd"] == 355000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _keys(d) == SEVERITY_SORTED


def test_seeded_compliant_sox01_sox02(monkeypatch):
    d = _get(_seeded(monkeypatch))
    for key, value, domain in (("SOX-01", 185000000.0, "itgc_access"), ("SOX-02", 140000000.0, "asc606_revrec")):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["findings"] == [] and x["finding_count"] == 0
        assert x["backlog_revenue_usd"] == value and x["control_domain"] == domain
        assert x["deficiency_class"] == "none" and x["external_audit_tested"] == 1
        assert x["sod_conflicts"] == 0 and x["unapproved_prod_changes"] == 0
        assert x["quarterly_access_review_overdue"] is False
    a = _one(d, "SOX-01")
    assert a["access_review_age_days"] == 20 and a["asc606_step"] == "itgc_foundation"
    b = _one(d, "SOX-02")
    assert b["eac_variance_pct"] == 1.2 and b["asc606_step"] == "step5_recognize"


def test_seeded_at_risk_sox03_significant_deficiency_eac(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "SOX-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"significant_deficiency", "eac_variance_at_or_above_5_pct"}
    assert x["deficiency_class"] == "significant_deficiency" and x["eac_variance_pct"] == 6.8
    assert x["control_domain"] == "asc606_eac_backlog"
    assert x["remediation_active"] is True and x["remediation_due_date"] == _ahead(45)
    assert x["backlog_revenue_usd"] == 95000000.0


def test_seeded_at_risk_sox04_overdue_access_review(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "SOX-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"control_deficiency", "quarterly_access_review_overdue"}
    assert x["deficiency_class"] == "control_deficiency"
    assert x["access_review_age_days"] == 115 and x["quarterly_access_review_overdue"] is True
    assert x["backlog_revenue_usd"] == 62000000.0


def test_seeded_non_compliant_sox05_material_weakness_changes(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "SOX-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"material_weakness", "unapproved_prod_changes_without_remediation"}
    assert x["unapproved_prod_changes"] == 3 and x["control_domain"] == "itgc_change"
    assert x["remediation_active"] is False
    assert x["backlog_revenue_usd"] == 118000000.0


def test_seeded_non_compliant_sox06_sod_conflicts(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "SOX-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"material_weakness", "sod_conflicts_open"}
    assert x["sod_conflicts"] == 4 and x["control_domain"] == "sod_billing"
    assert x["backlog_revenue_usd"] == 80000000.0


def test_quarterly_access_review_90_day_boundary(monkeypatch):
    client = _custom(monkeypatch, [
        ("AR-89", {"quarterly_access_review_date": _ago(89)}),
        ("AR-90", {"quarterly_access_review_date": _ago(90)}),
        ("AR-91", {"quarterly_access_review_date": _ago(91)}),
        ("AR-NONE", {"quarterly_access_review_date": None}),
        ("AR-BAD", {"quarterly_access_review_date": "not-a-date"}),
    ])
    d = _get(client)
    for key in ("AR-89", "AR-90"):
        x = _one(d, key)
        assert x["status"] == "compliant" and x["quarterly_access_review_overdue"] is False, key
    for key in ("AR-91", "AR-NONE", "AR-BAD"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert _codes(x) == {"quarterly_access_review_overdue"}, key
    assert _one(d, "AR-90")["access_review_age_days"] == 90
    assert _one(d, "AR-91")["access_review_age_days"] == 91
    assert _one(d, "AR-NONE")["access_review_age_days"] is None
    assert d["summary"]["overdue_access_reviews"] == 3


def test_eac_variance_threshold_uses_absolute_value(monkeypatch):
    client = _custom(monkeypatch, [
        ("EV-49", {"eac_variance_pct": 4.9}),
        ("EV-50", {"eac_variance_pct": 5.0}),
        ("EV-NEG", {"eac_variance_pct": -5.5}),
        ("EV-NEG-OK", {"eac_variance_pct": -4.0}),
    ])
    d = _get(client)
    assert _one(d, "EV-49")["status"] == "compliant"
    assert _one(d, "EV-NEG-OK")["status"] == "compliant"
    for key in ("EV-50", "EV-NEG"):
        x = _one(d, key)
        assert x["status"] == "at_risk", key
        assert _codes(x) == {"eac_variance_at_or_above_5_pct"}, key


def test_external_audit_not_tested_is_at_risk(monkeypatch):
    client = _custom(monkeypatch, [
        ("EXT-YES", {"external_audit_tested": 1}),
        ("EXT-NO", {"external_audit_tested": 0}),
    ])
    d = _get(client)
    assert _one(d, "EXT-YES")["status"] == "compliant"
    x = _one(d, "EXT-NO")
    assert x["status"] == "at_risk" and _codes(x) == {"external_audit_not_tested"}


def test_deficiency_classes(monkeypatch):
    client = _custom(monkeypatch, [
        ("DC-NONE", {"deficiency_class": "none"}),
        ("DC-CD", {"deficiency_class": "control_deficiency"}),
        ("DC-SD", {"deficiency_class": "Significant Deficiency"}),
        ("DC-MW", {"deficiency_class": "material_weakness"}),
    ])
    d = _get(client)
    assert _one(d, "DC-NONE")["status"] == "compliant"
    assert _one(d, "DC-CD")["status"] == "at_risk"
    assert _codes(_one(d, "DC-CD")) == {"control_deficiency"}
    assert _one(d, "DC-SD")["status"] == "at_risk"
    assert _codes(_one(d, "DC-SD")) == {"significant_deficiency"}
    assert _one(d, "DC-MW")["status"] == "non_compliant"
    assert _codes(_one(d, "DC-MW")) == {"material_weakness"}
    sm = d["summary"]
    assert sm["material_weaknesses"] == 1 and sm["significant_deficiencies"] == 1


def test_sod_conflicts_and_unapproved_changes_remediation(monkeypatch):
    client = _custom(monkeypatch, [
        ("SOD-1", {"sod_conflicts": 1}),
        ("UC-NOREM", {"unapproved_prod_changes": 2}),
        ("UC-ACTIVE", {"unapproved_prod_changes": 2, "remediation_due_date": _ahead(10)}),
        ("UC-LATE", {"unapproved_prod_changes": 1, "remediation_due_date": _ago(3)}),
    ])
    d = _get(client)
    sod = _one(d, "SOD-1")
    assert sod["status"] == "non_compliant" and _codes(sod) == {"sod_conflicts_open"}
    norem = _one(d, "UC-NOREM")
    assert norem["status"] == "non_compliant" and _codes(norem) == {"unapproved_prod_changes_without_remediation"}
    active = _one(d, "UC-ACTIVE")
    assert active["status"] == "at_risk" and _codes(active) == {"unapproved_prod_changes_with_remediation"}
    late = _one(d, "UC-LATE")
    assert late["status"] == "non_compliant" and _codes(late) == {"unapproved_prod_changes_without_remediation"}
    sm = d["summary"]
    assert sm["total_sod_conflicts"] == 1 and sm["total_unapproved_changes"] == 5
    assert sm["non_compliant"] == 3 and sm["at_risk"] == 1


def test_overdue_remediation_on_deficiency_is_at_risk(monkeypatch):
    client = _custom(monkeypatch, [
        ("RM-LATE", {"deficiency_class": "control_deficiency", "remediation_due_date": _ago(2)}),
        ("RM-OK", {"deficiency_class": "control_deficiency", "remediation_due_date": _ahead(2)}),
    ])
    d = _get(client)
    late = _one(d, "RM-LATE")
    assert late["status"] == "at_risk" and "remediation_overdue" in _codes(late)
    assert "remediation_overdue" not in _codes(_one(d, "RM-OK"))


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORG1-A", org_id=1, backlog_revenue_usd=5000000.0)
        _row(c, "ORG2-A", org_id=2, backlog_revenue_usd=7000000.0, deficiency_class="material_weakness")
        _row(c, "ORG2-B", org_id=2, backlog_revenue_usd=3000000.0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORG1-A"] and d["org_id"] == 1
    assert d["summary"]["total_backlog_revenue_usd"] == 5000000.0
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORG2-A", "ORG2-B"] and d["org_id"] == 2
    assert d["summary"]["total_backlog_revenue_usd"] == 10000000.0
    assert d["summary"]["non_compliant"] == 1
    assert d["summary"]["at_risk_revenue_usd"] == 7000000.0
    _auth(monkeypatch, org=None)
    d = _get(TestClient(fastapi_app))
    assert d["controls"] == [] and d["summary"]["total_controls"] == 0


def test_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, status="non_compliant")
    assert _keys(d) == ["SOX-05", "SOX-06"]
    assert d["filters"]["status"] == "non_compliant"
    d = _get(client, control_domain="itgc_access")
    assert sorted(_keys(d)) == ["SOX-01", "SOX-04"]
    d = _get(client, status="bogus", control_domain="bogus")
    assert d["summary"]["total_controls"] == 6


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
                  (hashlib.sha256(b"v2760-sox404-wrong-scope").hexdigest(), "v2760-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2760-sox404-wrong-scope"})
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
        assert set(f) == {"code", "severity", "control_key", "system_or_program", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["control_key"] for f in d["findings"]} == {"SOX-03", "SOX-04", "SOX-05", "SOX-06"}
    assert d["findings"][0]["control_key"] == "SOX-05"
    refs = {f["clause_ref"] for f in d["findings"]}
    assert {"SOX 404", "PCAOB AS 2201", "ASC 606-10-25"} <= refs
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    import re
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py",
                "tests/test_v2760_govcon_sox404_asc606_revenue_controls_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    import inspect
    src = inspect.getsource(kcontracts.build_govcon_sox404_asc606_revenue_controls_audit)
    assert "FROM k_govcon_sox404_asc606_controls WHERE org_id = ?" in src
    assert "ensure_govcon_sox404_asc606_controls_table()" not in src
