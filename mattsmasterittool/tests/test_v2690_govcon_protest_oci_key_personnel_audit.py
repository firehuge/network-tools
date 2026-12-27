"""Tests for v26.90 GovCon Bid Protest (GAO / COFC / FAR 33.1), FAR 15.506 Post-Award Debriefing & 31 U.S.C. 3553 CICA Stay, FAR Subpart 9.5 OCI Mitigation Plan & H-Clause Key Personnel Substitution Governance Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2690_protest_oci_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-protest-oci-key-personnel-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_protest_oci_key_personnel"
COLUMNS = (
    "id", "org_id", "contract_id", "gov_ref", "program_name", "governance_stage", "contract_value_usd",
    "oci_risk_type", "oci_mitigation_approved", "debrief_request_due", "debrief_requested", "cica_stay_deadline",
    "protest_filed", "key_personnel_unapproved_subs", "key_personnel_vacancy_over_30d", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_protest_oci_key_personnel(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant_count", "at_risk_count", "non_compliant_count", "unapproved_oci_count",
    "missed_debrief_or_cica_count", "active_protest_count", "unapproved_key_sub_total",
    "key_vacancy_over_30d_total", "total_contract_value_usd", "at_risk_contract_value_usd",
    "protest_oci_readiness_pct",
)
CLAUSE_REFS = [
    "FAR Subpart 9.5 (OCI)", "FAR 15.506 (Debriefing)", "FAR Subpart 33.1 (Protests)",
    "31 U.S.C. 3553 (CICA Stay)", "H-Clause Key Personnel",
]
SEED_REFS = ["POK-01", "POK-02", "POK-03", "POK-04", "POK-05", "POK-06"]
SEVERITY_SORTED = ["POK-04", "POK-05", "POK-06", "POK-03", "POK-01", "POK-02"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _ahead(n):
    return (dt.date.today() + dt.timedelta(days=n)).isoformat()


def _reset(c):
    kcontracts.ensure_govcon_protest_oci_key_personnel_table()
    c.execute("DELETE FROM k_govcon_protest_oci_key_personnel")


def _row(c, ref, **kw):
    # Default: post-award program with no OCI, debriefing requested, no protest, no Key Personnel issues.
    row = dict(
        org_id=1, contract_id=None, gov_ref=ref, program_name="Test Governance Program",
        governance_stage="post_award", contract_value_usd=1000000.0, oci_risk_type="none",
        oci_mitigation_approved=1, debrief_request_due=None, debrief_requested=1, cica_stay_deadline=None,
        protest_filed=0, key_personnel_unapproved_subs=0, key_personnel_vacancy_over_30d=0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["records"] if x["gov_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["gov_ref"] for x in d["records"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2690_protest_oci", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_protest_oci_key_personnel(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def _custom(monkeypatch, rows):
    with conn() as c:
        _reset(c)
        for ref, kw in rows:
            _row(c, ref, **kw)
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_defaults():
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_protest_oci_key_personnel)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_protest_oci_key_personnel)").fetchall() if r[2]]
        assert "ux_k_govcon_protest_oci_key_personnel_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "post_award" in str(defaults["governance_stage"])
        assert "none" in str(defaults["oci_risk_type"])
        assert str(defaults["oci_mitigation_approved"]) == "1"
        assert str(defaults["debrief_requested"]) == "1"
        assert str(defaults["protest_filed"]) == "0"
        assert str(defaults["key_personnel_unapproved_subs"]) == "0"
        assert str(defaults["key_personnel_vacancy_over_30d"]) == "0"
        assert str(defaults["contract_value_usd"]) == "0.0"
        notnull = {r[1]: r[3] for r in info}
        assert notnull["org_id"] == 1 and notnull["gov_ref"] == 1 and notnull["program_name"] == 1
        assert notnull["contract_id"] == 0


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_protest_oci_key_personnel_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_protest_oci_key_personnel")
    kcontracts.ensure_govcon_protest_oci_key_personnel_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_creates_table_when_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_protest_oci_key_personnel")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == []
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_unique_index_blocks_duplicate_ref_per_org():
    import sqlite3
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        with pytest.raises(sqlite3.IntegrityError):
            _row(c, "DUP-01")


def test_empty_org_defaults(monkeypatch):
    with conn() as c:
        _reset(c)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_programs"] == 0 and sm["compliant_count"] == 0
    assert sm["at_risk_count"] == 0 and sm["non_compliant_count"] == 0
    assert sm["unapproved_oci_count"] == 0 and sm["missed_debrief_or_cica_count"] == 0
    assert sm["active_protest_count"] == 0 and sm["unapproved_key_sub_total"] == 0
    assert sm["key_vacancy_over_30d_total"] == 0
    assert sm["total_contract_value_usd"] == 0.0 and sm["at_risk_contract_value_usd"] == 0.0
    assert sm["protest_oci_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"governance_stage": None, "oci_risk_type": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT gov_ref, governance_stage, contract_value_usd FROM "
                         "k_govcon_protest_oci_key_personnel WHERE org_id=1 ORDER BY gov_ref").fetchall()
    assert [r[0] for r in rows] == SEED_REFS
    assert [r[1] for r in rows] == ["post_award", "pre_award", "protest_active", "pre_award", "transition",
                                    "post_award"]
    assert sum(r[2] for r in rows) == 430000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    import inspect
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2690_main", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    params = list(inspect.signature(mod.seed_govcon_protest_oci_key_personnel).parameters)
    assert params == ["s", "org", "A"]
    assert "seed_govcon_protest_oci_key_personnel(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_summary_counts_and_value_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    sm = d["summary"]
    assert sm["total_programs"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["non_compliant_count"] == 3
    assert sm["unapproved_oci_count"] == 1
    assert sm["missed_debrief_or_cica_count"] == 1
    assert sm["active_protest_count"] == 1
    assert sm["unapproved_key_sub_total"] == 2
    assert sm["key_vacancy_over_30d_total"] == 2
    assert sm["total_contract_value_usd"] == 430000000.0
    assert sm["at_risk_contract_value_usd"] == 303000000.0
    assert sm["protest_oci_readiness_pct"] == 33.3


def test_seeded_records_sorted_by_severity_then_ref(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "POK-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["oci_risk_type"] == "unequal_access" and a["oci_mitigation_approved"] == 1
    assert a["governance_stage"] == "post_award" and a["contract_value_usd"] == 85000000.0
    b = _one(d, "POK-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["oci_risk_type"] == "none" and b["governance_stage"] == "pre_award"


def test_seeded_at_risk_pok03(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "POK-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"cica_stay_window_expiring", "key_personnel_vacancy_exceeds_30d"}
    assert x["cica_stay_deadline"] == _ahead(3) and x["days_to_cica_stay_deadline"] == 3
    assert x["protest_filed"] == 0 and x["debrief_requested"] == 1
    assert x["key_personnel_vacancy_over_30d"] == 1


def test_seeded_non_compliant_pok04_unapproved_oci(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "POK-04")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"oci_mitigation_unapproved"}
    assert x["oci_risk_type"] == "impaired_objectivity" and x["oci_mitigation_approved"] == 0


def test_seeded_non_compliant_pok05_key_personnel(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "POK-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"key_personnel_unapproved_substitution", "key_personnel_vacancy_exceeds_30d"}
    assert x["key_personnel_unapproved_subs"] == 2 and x["governance_stage"] == "transition"


def test_seeded_non_compliant_pok06_missed_windows(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "POK-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"far15506_debrief_window_missed", "cica_stay_window_missed"}
    assert x["debrief_request_due"] == _ahead(-2) and x["days_to_debrief_request_due"] == -2
    assert x["cica_stay_deadline"] == _ahead(-1) and x["days_to_cica_stay_deadline"] == -1


def test_oci_none_does_not_fire_unapproved(monkeypatch):
    client = _custom(monkeypatch, [
        ("OCI-NONE", {"oci_risk_type": "none", "oci_mitigation_approved": 0}),
        ("OCI-BIAS", {"oci_risk_type": "biased_ground_rules", "oci_mitigation_approved": 0}),
        ("OCI-UNEQ", {"oci_risk_type": "unequal_access", "oci_mitigation_approved": 1}),
    ])
    d = _get(client)
    assert _one(d, "OCI-NONE")["status"] == "compliant"
    assert _one(d, "OCI-NONE")["oci_mitigation_unapproved"] is False
    assert _one(d, "OCI-BIAS")["status"] == "non_compliant"
    assert _codes(_one(d, "OCI-BIAS")) == {"oci_mitigation_unapproved"}
    assert _one(d, "OCI-UNEQ")["status"] == "compliant"
    assert d["summary"]["unapproved_oci_count"] == 1


def test_debrief_window_boundaries(monkeypatch):
    client = _custom(monkeypatch, [
        ("DB-SOON0", {"debrief_requested": 0, "debrief_request_due": _ahead(0)}),
        ("DB-SOON3", {"debrief_requested": 0, "debrief_request_due": _ahead(3)}),
        ("DB-LATER", {"debrief_requested": 0, "debrief_request_due": _ahead(4)}),
        ("DB-MISSED", {"debrief_requested": 0, "debrief_request_due": _ahead(-1)}),
        ("DB-DONE", {"debrief_requested": 1, "debrief_request_due": _ahead(-5)}),
        ("DB-NODATE", {"debrief_requested": 0, "debrief_request_due": None}),
        ("DB-BAD", {"debrief_requested": 0, "debrief_request_due": "not-a-date"}),
    ])
    d = _get(client)
    assert _one(d, "DB-SOON0")["status"] == "at_risk"
    assert _codes(_one(d, "DB-SOON0")) == {"far15506_debrief_due_soon"}
    assert _codes(_one(d, "DB-SOON3")) == {"far15506_debrief_due_soon"}
    assert _one(d, "DB-LATER")["status"] == "compliant"
    assert _one(d, "DB-MISSED")["status"] == "non_compliant"
    assert _codes(_one(d, "DB-MISSED")) == {"far15506_debrief_window_missed"}
    for ref in ("DB-DONE", "DB-NODATE", "DB-BAD"):
        assert _one(d, ref)["status"] == "compliant", ref


def test_cica_stay_boundaries_and_filed_protest(monkeypatch):
    client = _custom(monkeypatch, [
        ("CS-TODAY", {"cica_stay_deadline": _ahead(0)}),
        ("CS-FIVE", {"cica_stay_deadline": _ahead(5)}),
        ("CS-SIX", {"cica_stay_deadline": _ahead(6)}),
        ("CS-PAST", {"cica_stay_deadline": _ahead(-1)}),
        ("CS-FILED", {"cica_stay_deadline": _ahead(-3), "protest_filed": 1}),
        ("CS-FILED-SOON", {"cica_stay_deadline": _ahead(2), "protest_filed": 1}),
    ])
    d = _get(client)
    assert _one(d, "CS-TODAY")["status"] == "at_risk"
    assert _codes(_one(d, "CS-FIVE")) == {"cica_stay_window_expiring"}
    assert _one(d, "CS-SIX")["status"] == "compliant"
    assert _one(d, "CS-PAST")["status"] == "non_compliant"
    assert _codes(_one(d, "CS-PAST")) == {"cica_stay_window_missed"}
    assert _one(d, "CS-FILED")["status"] == "compliant"
    assert _one(d, "CS-FILED-SOON")["status"] == "compliant"
    assert d["summary"]["active_protest_count"] == 2


def test_filter_governance_stage(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, governance_stage="post_award")
    assert sorted(_refs(d)) == ["POK-01", "POK-06"]
    assert d["filters"]["governance_stage"] == "post_award"
    assert d["summary"]["total_programs"] == 2
    d = _get(client, governance_stage="PROTEST-ACTIVE")
    assert _refs(d) == ["POK-03"]
    d = _get(client, governance_stage="transition")
    assert _refs(d) == ["POK-05"]
    d = _get(client, governance_stage="bogus")
    assert len(d["records"]) == 6 and d["filters"]["governance_stage"] is None


def test_filter_oci_risk_type(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, oci_risk_type="none")
    assert sorted(_refs(d)) == ["POK-02", "POK-03", "POK-05", "POK-06"]
    assert d["filters"]["oci_risk_type"] == "none"
    d = _get(client, oci_risk_type="impaired_objectivity")
    assert _refs(d) == ["POK-04"]
    d = _get(client, oci_risk_type="unequal_access")
    assert _refs(d) == ["POK-01"]
    d = _get(client, oci_risk_type="biased_ground_rules")
    assert d["records"] == [] and d["summary"]["protest_oci_readiness_pct"] == 100.0


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, status="compliant")
    assert _refs(d) == ["POK-01", "POK-02"]
    assert d["summary"]["protest_oci_readiness_pct"] == 100.0
    assert d["summary"]["at_risk_contract_value_usd"] == 0.0
    d = _get(client, status="at_risk")
    assert _refs(d) == ["POK-03"]
    d = _get(client, status="non_compliant")
    assert _refs(d) == ["POK-04", "POK-05", "POK-06"]
    assert d["summary"]["at_risk_contract_value_usd"] == 193000000.0
    d = _get(client, status="non-compliant", governance_stage="pre_award")
    assert _refs(d) == ["POK-04"]
    assert d["filters"] == {"governance_stage": "pre_award", "oci_risk_type": None, "status": "non_compliant"}


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, contract_value_usd=500000.0, key_personnel_unapproved_subs=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_contract_value_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["records"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["records"] == []


def test_scope_is_proposals_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["proposals:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import time

    client = TestClient(fastapi_app)
    r = client.get(URL)
    assert r.status_code == 401, r.text
    with conn() as c:
        c.execute("CREATE TABLE IF NOT EXISTS api_tokens(token_hash TEXT PRIMARY KEY, client_id TEXT, org_id INTEGER, "
                  "scopes TEXT, exp REAL)")
        cols = {row[1] for row in c.execute("PRAGMA table_info(api_tokens)").fetchall()}
        for col, decl in (("kind", "TEXT"), ("revoked", "INTEGER"), ("allow_ips", "TEXT")):
            if col not in cols:
                c.execute("ALTER TABLE api_tokens ADD COLUMN " + col + " " + decl)
        c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(b"v2690-protest-wrong-scope").hexdigest(), "v2690-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2690-protest-wrong-scope"})
    assert r.status_code == 403, r.text


def test_api_spec_presence():
    assert KEY in apispec.PUBLIC
    assert apispec.PUBLIC[KEY]["scope"] == "proposals:read"
    assert KEY in apispec._EXTRA_TREES
    assert KEY in apispec.SINGLE_OBJECTS
    src = (ROOT / "app/p4/apispec.py").read_text()
    assert src.count("SINGLE_OBJECTS = ") == 1
    spec = (ROOT / "docs/api/openapi-v1.json").read_text()
    assert URL in spec
    assert URL in (ROOT / "docs/api/README.md").read_text()


def test_findings_are_flat_and_reference_clauses(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert len(d["findings"]) == 7
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "gov_ref", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["gov_ref"] for f in d["findings"]} == {"POK-03", "POK-04", "POK-05", "POK-06"}
    assert [f["gov_ref"] for f in d["findings"]][:1] == ["POK-04"]
    assert d["clause_refs"] == CLAUSE_REFS


def test_https_only_open_refuses_non_https():
    import urllib.request
    req = urllib.request.Request("file:///etc/hostname")
    with pytest.raises(ValueError):
        kcontracts._https_only_open(req, 1.0)
    with pytest.raises(ValueError):
        kcontracts._https_only_open("http://example.com/", 1.0)


def test_no_nosec_comments_in_kcontracts():
    import re
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    assert not re.search(r"#\s*nosec\b", src)
