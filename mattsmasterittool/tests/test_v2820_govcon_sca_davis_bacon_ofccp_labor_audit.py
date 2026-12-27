"""Tests for v28.20 GovCon Service Contract Act (FAR Subpart 22.10), Davis-Bacon (FAR Subpart 22.4 / WH-347) & EEO/VEVRAA/OFCCP Labor-Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2820_lbr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_sca_dba_ofccp_labor_audits"

URL = "/api/v1/contracts/govcon-sca-davis-bacon-ofccp-labor-audit"
OLD_URL = "/api/v1/contracts/govcon-sca-dba-prevailing-wage-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sca_dba_ofccp_labor_audits"
COLUMNS = (
    "id", "org_id", "audit_key", "contract_id", "program_name", "labor_statute", "wd_number", "wd_revision_current",
    "hw_fringe_compliant", "wh347_certified_payroll_current", "ofccp_aap_last_certified_date",
    "vets4212_filed_current_year", "underpaid_workers_count", "back_wages_exposure_usd", "contract_value_usd",
    "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_sca_dba_ofccp_labor_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant", "at_risk", "non_compliant", "stale_wd_count", "hw_fringe_deficiencies",
    "missing_wh347_count", "stale_ofccp_aap_count", "missing_vets4212_count", "total_underpaid_workers",
    "total_back_wages_exposure_usd", "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["FAR 22.10", "FAR 22.4 / 29 CFR 5.5", "41 CFR 60-2", "41 CFR 61-300"]
SEED_KEYS = ["LBR-01", "LBR-02", "LBR-03", "LBR-04", "LBR-05", "LBR-06"]
SEVERITY_SORTED = ["LBR-05", "LBR-06", "LBR-03", "LBR-04", "LBR-01", "LBR-02"]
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
    kcontracts.ensure_govcon_sca_dba_ofccp_labor_audits_table()
    c.execute("DELETE FROM k_govcon_sca_dba_ofccp_labor_audits")


def _row(c, key, **kw):
    # Default: healthy SCA and OFCCP program, WD current, H&W met, WH-347 current, AAP 30 days ago, VETS-4212 filed.
    row = dict(
        org_id=1, audit_key=key, contract_id=None, program_name="Test Labor Program", labor_statute="sca_and_ofccp",
        wd_number="2015-4281", wd_revision_current=1, hw_fringe_compliant=1, wh347_certified_payroll_current=1,
        ofccp_aap_last_certified_date=_ago(30), vets4212_filed_current_year=1, underpaid_workers_count=0,
        back_wages_exposure_usd=0.0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["programs"] if x["audit_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["audit_key"] for x in d["programs"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2820_lbr", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_sca_dba_ofccp_labor_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_sca_dba_ofccp_labor_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_sca_dba_ofccp_labor_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("wd_revision_current", "hw_fringe_compliant", "wh347_certified_payroll_current",
                    "vets4212_filed_current_year"):
            assert float(defaults[col]) == 1.0, col
        for col in ("underpaid_workers_count", "back_wages_exposure_usd", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "audit_key", "program_name", "labor_statute"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_sca_dba_ofccp_labor_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sca_dba_ofccp_labor_audits")
    kcontracts.ensure_govcon_sca_dba_ofccp_labor_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sca_dba_ofccp_labor_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_sca_dba_ofccp_labor_audits_table()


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
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"labor_statute": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "programs", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT audit_key, labor_statute, contract_value_usd FROM k_govcon_sca_dba_ofccp_labor_audits "
                         "WHERE org_id=1 ORDER BY audit_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["sca_and_ofccp", "davis_bacon", "sca", "ofccp_only", "sca_and_ofccp", "davis_bacon"]
    assert sum(r[2] for r in rows) == 355000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_programs"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["stale_wd_count"] == 1
    assert sm["hw_fringe_deficiencies"] == 1
    assert sm["missing_wh347_count"] == 1
    assert sm["stale_ofccp_aap_count"] == 1
    assert sm["missing_vets4212_count"] == 1
    assert sm["total_underpaid_workers"] == 20
    assert sm["total_back_wages_exposure_usd"] == 280000.0
    assert sm["total_contract_value_usd"] == 355000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 205000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_lbr01_lbr02(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "LBR-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["labor_statute"] == "sca_and_ofccp" and a["wd_number"] == "2015-4281"
    assert a["ofccp_aap_age_days"] == 45 and a["contract_value_usd"] == 88000000.0
    b = _one(d, "LBR-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["labor_statute"] == "davis_bacon" and b["wd_number"] == "TX20260042"
    assert b["wh347_certified_payroll_current"] == 1 and b["ofccp_aap_age_days"] == 70
    assert b["contract_value_usd"] == 62000000.0


def test_seeded_at_risk_lbr03_stale_wd(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LBR-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_wd"}
    assert x["labor_statute"] == "sca" and x["wd_number"] == "2015-5637" and x["wd_revision_current"] == 0
    assert x["findings"][0]["clause_ref"] == "FAR 22.10"
    assert x["ofccp_aap_age_days"] == 100 and x["contract_value_usd"] == 44000000.0


def test_seeded_at_risk_lbr04_stale_aap_and_missing_vets(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LBR-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ofccp_aap", "missing_vets4212"}
    refs = {f["code"]: f["clause_ref"] for f in x["findings"]}
    assert refs["stale_ofccp_aap"] == "41 CFR 60-2"
    assert refs["missing_vets4212"] == "41 CFR 61-300"
    assert x["labor_statute"] == "ofccp_only" and x["ofccp_aap_age_days"] == 410
    assert x["vets4212_filed_current_year"] == 0 and x["contract_value_usd"] == 51000000.0


def test_seeded_non_compliant_lbr05_hw_fringe_underpaid_back_wages(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LBR-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"hw_fringe_deficiency", "underpaid_workers", "back_wages_exposure"}
    assert {f["clause_ref"] for f in x["findings"]} == {"FAR 22.10"}
    assert x["hw_fringe_compliant"] == 0 and x["underpaid_workers_count"] == 14
    assert x["back_wages_exposure_usd"] == 185000.0 and x["contract_value_usd"] == 72000000.0


def test_seeded_non_compliant_lbr06_davis_bacon_wh347(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LBR-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_wh347", "underpaid_workers", "back_wages_exposure"}
    assert {f["clause_ref"] for f in x["findings"]} == {"FAR 22.4 / 29 CFR 5.5"}
    assert x["labor_statute"] == "davis_bacon" and x["wh347_certified_payroll_current"] == 0
    assert x["underpaid_workers_count"] == 6 and x["back_wages_exposure_usd"] == 95000.0
    assert x["contract_value_usd"] == 38000000.0


def test_hw_fringe_deficiency_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("HW-BAD", {"hw_fringe_compliant": 0}), ("HW-OK", {})]))
    x = _one(d, "HW-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"hw_fringe_deficiency"}
    assert _one(d, "HW-OK")["status"] == "compliant"
    assert d["summary"]["hw_fringe_deficiencies"] == 1


def test_underpaid_workers_and_back_wages_each_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("UNDER", {"underpaid_workers_count": 3}),
        ("BACKWAGE", {"back_wages_exposure_usd": 1250.5}),
    ]))
    u = _one(d, "UNDER")
    assert u["status"] == "non_compliant" and _codes(u) == {"underpaid_workers"} and u["underpaid_workers_count"] == 3
    b = _one(d, "BACKWAGE")
    assert b["status"] == "non_compliant" and _codes(b) == {"back_wages_exposure"}
    assert d["summary"]["total_underpaid_workers"] == 3
    assert d["summary"]["total_back_wages_exposure_usd"] == 1250.5


def test_wh347_rule_applies_to_davis_bacon_only(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("DBA-NOWH", {"labor_statute": "davis_bacon", "wh347_certified_payroll_current": 0}),
        ("SCA-NOWH", {"labor_statute": "sca", "wh347_certified_payroll_current": 0}),
        ("SCAO-NOWH", {"labor_statute": "sca_and_ofccp", "wh347_certified_payroll_current": 0}),
        ("OFCCP-NOWH", {"labor_statute": "ofccp_only", "wh347_certified_payroll_current": 0}),
        ("DBA-OK", {"labor_statute": "Davis-Bacon", "wh347_certified_payroll_current": 1}),
    ]))
    x = _one(d, "DBA-NOWH")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_wh347"}
    assert x["findings"][0]["clause_ref"] == "FAR 22.4 / 29 CFR 5.5"
    for k in ("SCA-NOWH", "SCAO-NOWH", "OFCCP-NOWH", "DBA-OK"):
        y = _one(d, k)
        assert y["status"] == "compliant" and y["missing_wh347"] is False, k
    assert _one(d, "DBA-OK")["labor_statute"] == "davis_bacon"
    assert d["summary"]["missing_wh347_count"] == 1


def test_stale_wd_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("WD-OLD-DBA", {"labor_statute": "davis_bacon", "wd_revision_current": 0}),
        ("WD-OLD-SCA", {"wd_revision_current": 0}),
        ("WD-OK", {}),
    ]))
    a = _one(d, "WD-OLD-DBA")
    assert a["status"] == "at_risk" and _codes(a) == {"stale_wd"}
    assert a["findings"][0]["clause_ref"] == "FAR 22.4 / 29 CFR 5.5"
    b = _one(d, "WD-OLD-SCA")
    assert b["status"] == "at_risk" and _codes(b) == {"stale_wd"}
    assert _one(d, "WD-OK")["status"] == "compliant"
    assert d["summary"]["stale_wd_count"] == 2


def test_ofccp_aap_staleness_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D365", {"ofccp_aap_last_certified_date": _ago(365)}),
        ("D366", {"ofccp_aap_last_certified_date": _ago(366)}),
        ("MISSING", {"ofccp_aap_last_certified_date": None}),
        ("BAD", {"ofccp_aap_last_certified_date": "not-a-date"}),
    ]))
    assert _one(d, "D365")["status"] == "compliant" and _one(d, "D365")["stale_ofccp_aap"] is False
    for k in ("D366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ofccp_aap"}, k
        assert x["findings"][0]["clause_ref"] == "41 CFR 60-2"
    assert _one(d, "MISSING")["ofccp_aap_age_days"] is None
    assert d["summary"]["stale_ofccp_aap_count"] == 3


def test_missing_vets4212_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("NOVETS", {"vets4212_filed_current_year": 0}), ("VETS", {})]))
    x = _one(d, "NOVETS")
    assert x["status"] == "at_risk" and _codes(x) == {"missing_vets4212"}
    assert x["findings"][0]["clause_ref"] == "41 CFR 61-300"
    assert _one(d, "VETS")["status"] == "compliant"
    assert d["summary"]["missing_vets4212_count"] == 1


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"hw_fringe_compliant": 0, "wd_revision_current": 0, "vets4212_filed_current_year": 0,
                   "ofccp_aap_last_certified_date": None}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"hw_fringe_deficiency", "stale_wd", "stale_ofccp_aap", "missing_vets4212"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_labor_statute_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, labor_statute="davis_bacon")
    assert sorted(_keys(d)) == ["LBR-02", "LBR-06"]
    assert d["summary"]["total_programs"] == 2 and d["filters"]["labor_statute"] == "davis_bacon"
    assert d["summary"]["total_contract_value_usd"] == 100000000.0
    assert _keys(_get(client, labor_statute="sca")) == ["LBR-03"]
    assert _keys(_get(client, labor_statute="ofccp_only")) == ["LBR-04"]
    assert _get(client, labor_statute="SCA-and-OFCCP")["summary"]["total_programs"] == 2


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["LBR-05", "LBR-06"]
    assert _keys(_get(client, status="at_risk")) == ["LBR-03", "LBR-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["LBR-01", "LBR-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", labor_statute="davis_bacon")["summary"]["total_programs"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", labor_statute="nope")
    assert d["summary"]["total_programs"] == 6
    assert d["filters"] == {"labor_statute": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, hw_fringe_compliant=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"] and d["org_id"] == 2
    assert d["summary"]["total_contract_value_usd"] == 10000.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _keys(d1) == ["ORGA-01"] and d1["summary"]["total_contract_value_usd"] == 1000000.0
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_programs"] == 0


def test_existing_prevailing_wage_table_untouched(monkeypatch):
    kcontracts.ensure_govcon_sca_dba_wage_audits_table()
    with conn() as c:
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_sca_dba_wage_audits)").fetchall())
        before = c.execute("SELECT COUNT(*) FROM k_govcon_sca_dba_wage_audits").fetchone()[0]
    assert "audit_key" not in cols
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        after = c.execute("SELECT COUNT(*) FROM k_govcon_sca_dba_wage_audits").fetchone()[0]
    assert after == before
    assert ("GET", OLD_URL) in apispec.PUBLIC and OLD_URL != URL


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_api_spec_presence_and_no_overlap():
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
        assert set(f) == {"code", "severity", "audit_key", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["audit_key"] for f in d["findings"]} == {"LBR-03", "LBR-04", "LBR-05", "LBR-06"}
    assert d["findings"][0]["audit_key"] == "LBR-05"
    assert set(CLAUSE_REFS) <= {f["clause_ref"] for f in d["findings"]}
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py",
                "tests/test_v2820_govcon_sca_davis_bacon_ofccp_labor_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_sca_davis_bacon_ofccp_labor_audit)
    assert "FROM k_govcon_sca_dba_ofccp_labor_audits WHERE org_id = ?" in src
    assert "ensure_govcon_sca_dba_ofccp_labor_audits_table()" not in src
