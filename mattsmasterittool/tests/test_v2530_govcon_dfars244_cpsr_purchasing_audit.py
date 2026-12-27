"""Tests for v25.30 Enterprise GovCon Contractor Purchasing System Review (CPSR / DFARS 252.244-7001 / FAR Subpart 44.3) Subcontract File & Consent-to-Subcontract Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2530_cpsr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-dfars244-cpsr-purchasing-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_dfars244_cpsr_files"
COLUMNS = (
    "id", "org_id", "contract_id", "po_ref", "program_name", "subcontractor_name", "subcontract_type",
    "award_value_usd", "competition_mode", "sole_source_ja_on_file", "price_cost_analysis_complete",
    "commercial_item_det_on_file", "consent_required", "consent_granted", "required_flowdowns_complete",
    "small_biz_source_documented", "open_dcma_car_count", "withhold_risk_pct", "last_file_audit_date",
    "next_cpsr_review_due", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_files", "compliant_count", "at_risk_count", "non_compliant_count", "missing_consent_count",
    "missing_price_analysis_count", "missing_ja_count", "incomplete_flowdowns_count", "open_car_total",
    "total_subcontract_value_usd", "at_risk_subcontract_value_usd", "dfars242_withhold_exposure_usd",
    "cpsr_approval_readiness_pct", "clause_refs",
)
CLAUSE_REFS = ["DFARS 252.244-7001", "FAR Subpart 44.3", "FAR 52.244-2", "DFARS 252.242-7005"]
SEED_REFS = ["CPR-01", "CPR-02", "CPR-03", "CPR-04", "CPR-05", "CPR-06"]
SEVERITY_SORTED = ["CPR-04", "CPR-05", "CPR-06", "CPR-03", "CPR-01", "CPR-02"]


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
    kcontracts.ensure_govcon_dfars244_cpsr_files_table()
    c.execute("DELETE FROM k_govcon_dfars244_cpsr_files")


def _row(c, po, **kw):
    # Default: competitive FFP, every document complete, no consent needed, no open requests, review far ahead.
    row = dict(
        org_id=1, contract_id=None, po_ref=po, program_name="Generic Test Program",
        subcontractor_name="Generic Test Subcontractor", subcontract_type="ffp", award_value_usd=100000.0,
        competition_mode="full_open", sole_source_ja_on_file=1, price_cost_analysis_complete=1,
        commercial_item_det_on_file=1, consent_required=0, consent_granted=0, required_flowdowns_complete=1,
        small_biz_source_documented=1, open_dcma_car_count=0, withhold_risk_pct=0.0,
        last_file_audit_date=_ahead(-10), next_cpsr_review_due=_ahead(180), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, po):
    return next(x for x in d["files"] if x["po_ref"] == po)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2530_cpsr", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_dfars244_cpsr_files(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_dfars244_cpsr_files)").fetchall())
        assert cols == COLUMNS
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["files"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_files"] == 0 and sm["dfars242_withhold_exposure_usd"] == 0.0
    assert sm["clause_refs"] == CLAUSE_REFS and d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()


def test_seed_idempotent_six_files(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(x["po_ref"] for x in d["files"]) == SEED_REFS
    assert d["summary"]["total_files"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_dfars244_cpsr_files WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "seed_govcon_dfars244_cpsr_files(s, org, A)" in src


def test_seeded_summary_rollup_and_withhold_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert [x["po_ref"] for x in d["files"]] == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_files"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["missing_consent_count"] == 1
    assert sm["missing_price_analysis_count"] == 1
    assert sm["missing_ja_count"] == 1
    assert sm["incomplete_flowdowns_count"] == 1
    assert sm["open_car_total"] == 3
    assert sm["total_subcontract_value_usd"] == 8920000.0
    assert sm["at_risk_subcontract_value_usd"] == 6850000.0
    # 2,800,000 * 5% + 1,150,000 * 5% + 1,920,000 * 5%
    assert sm["dfars242_withhold_exposure_usd"] == 293500.0
    assert sm["cpsr_approval_readiness_pct"] == 33.3
    assert sm["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["files"])


def test_compliant_files_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "CPR-01"), _one(d, "CPR-02")
    assert _codes(x1) == set() and x1["compliance_status"] == "compliant"
    assert x1["subcontract_type"] == "ffp" and x1["competition_mode"] == "full_open"
    assert x1["award_value_usd"] == 1450000.0 and x1["days_until_review_due"] == 180
    assert x1["withhold_exposure_usd"] == 0.0
    assert _codes(x2) == set() and x2["compliance_status"] == "compliant"
    assert x2["subcontract_type"] == "commercial_item" and x2["commercial_item_det_on_file"] == 1
    assert x2["award_value_usd"] == 620000.0


def test_at_risk_missing_small_biz_and_review_due_soon(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CPR-03")
    assert _codes(x) == {"missing_small_biz_sourcing", "cpsr_review_due_soon"}
    assert x["compliance_status"] == "at_risk"
    assert x["subcontract_type"] == "t_and_m" and x["small_biz_source_documented"] == 0
    assert x["days_until_review_due"] == 15
    assert x["withhold_exposure_usd"] == 0.0


def test_non_compliant_missing_ja_consent_and_open_car(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CPR-04")
    assert _codes(x) == {"missing_sole_source_ja", "missing_aco_consent", "open_dcma_car"}
    assert x["compliance_status"] == "non_compliant"
    assert x["competition_mode"] == "sole_source" and x["subcontract_type"] == "cpff"
    assert x["consent_required"] == 1 and x["consent_granted"] == 0 and x["open_dcma_car_count"] == 1
    assert x["withhold_risk_pct"] == 5.0 and x["withhold_exposure_usd"] == 140000.0


def test_non_compliant_missing_cid_and_price_analysis(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CPR-05")
    assert _codes(x) == {"missing_commercial_item_det", "missing_price_cost_analysis"}
    assert x["compliance_status"] == "non_compliant"
    assert x["subcontract_type"] == "commercial_item"
    assert x["withhold_exposure_usd"] == 57500.0


def test_non_compliant_incomplete_flowdowns_and_overdue_review(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "CPR-06")
    assert _codes(x) == {"incomplete_flowdowns", "open_dcma_car", "cpsr_review_overdue"}
    assert x["compliance_status"] == "non_compliant"
    assert x["open_dcma_car_count"] == 2 and x["days_until_review_due"] == -12
    assert x["withhold_exposure_usd"] == 96000.0


def test_finding_rules_and_review_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "E-LIMITED", competition_mode="limited_sources", sole_source_ja_on_file=0)
        _row(c, "E-OPEN-NOJA", competition_mode="full_open", sole_source_ja_on_file=0)
        _row(c, "E-FFP-NOCID", subcontract_type="ffp", commercial_item_det_on_file=0)
        _row(c, "E-CONSENT-OK", consent_required=1, consent_granted=1)
        _row(c, "E-DUE-TODAY", next_cpsr_review_due=_ahead(0))
        _row(c, "E-DUE-30", next_cpsr_review_due=_ahead(30))
        _row(c, "E-DUE-31", next_cpsr_review_due=_ahead(31))
        _row(c, "E-DUE-NONE", next_cpsr_review_due=None)
        _row(c, "E-SB-ONLY", small_biz_source_documented=0)
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _codes(_one(d, "E-LIMITED")) == {"missing_sole_source_ja"}
    assert _one(d, "E-LIMITED")["compliance_status"] == "non_compliant"
    for po in ("E-OPEN-NOJA", "E-FFP-NOCID", "E-CONSENT-OK", "E-DUE-31", "E-DUE-NONE"):
        assert _codes(_one(d, po)) == set() and _one(d, po)["compliance_status"] == "compliant", po
    for po in ("E-DUE-TODAY", "E-DUE-30"):
        assert _codes(_one(d, po)) == {"cpsr_review_due_soon"} and _one(d, po)["compliance_status"] == "at_risk", po
    assert _one(d, "E-SB-ONLY")["compliance_status"] == "at_risk"
    assert _one(d, "E-DUE-NONE")["days_until_review_due"] is None


def test_query_filters(monkeypatch):
    client = _seeded(monkeypatch)
    assert sorted(x["po_ref"] for x in _get(client, subcontract_type="commercial_item")["files"]) == ["CPR-02", "CPR-05"]
    assert [x["po_ref"] for x in _get(client, subcontract_type="CPFF")["files"]] == ["CPR-04", "CPR-06"]
    assert [x["po_ref"] for x in _get(client, subcontract_type="t-and-m")["files"]] == ["CPR-03"]
    assert [x["po_ref"] for x in _get(client, status="compliant")["files"]] == ["CPR-01", "CPR-02"]
    assert [x["po_ref"] for x in _get(client, status="at_risk")["files"]] == ["CPR-03"]
    assert [x["po_ref"] for x in _get(client, status="non-compliant")["files"]] == ["CPR-04", "CPR-05", "CPR-06"]
    for v in ("true", "1"):
        d = _get(client, consent_required=v)
        assert [x["po_ref"] for x in d["files"]] == ["CPR-04", "CPR-06"], v
        assert d["filters"]["consent_required"] is True
    for v in ("false", "0"):
        d = _get(client, consent_required=v)
        assert [x["po_ref"] for x in d["files"]] == ["CPR-05", "CPR-03", "CPR-01", "CPR-02"], v
        assert d["filters"]["consent_required"] is False
    d = _get(client, subcontract_type="cpff", consent_required="true", status="non_compliant")
    assert [x["po_ref"] for x in d["files"]] == ["CPR-04", "CPR-06"]
    assert d["summary"]["total_files"] == 2 and d["summary"]["dfars242_withhold_exposure_usd"] == 236000.0
    # unknown filter values are ignored
    assert _get(client, status="bogus", subcontract_type="nope", consent_required="maybe")["summary"]["total_files"] == 6


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", award_value_usd=1000.0)
        _row(c, "ORGB-01", org_id=2, award_value_usd=5000.0, open_dcma_car_count=1, withhold_risk_pct=5.0)
        _row(c, "ORGB-02", org_id=2, award_value_usd=2500.0)
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(x["po_ref"] for x in d2["files"]) == ["ORGB-01", "ORGB-02"]
    assert all(x["org_id"] == 2 for x in d2["files"]) and d2["org_id"] == 2
    assert d2["summary"]["total_subcontract_value_usd"] == 7500.0
    assert d2["summary"]["dfars242_withhold_exposure_usd"] == 250.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert [x["po_ref"] for x in d1["files"]] == ["ORGA-01"]
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["files"] == [] and d3["summary"]["total_files"] == 0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["files"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_unauthenticated_and_wrong_scope_rejected():
    import hashlib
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
        for raw, scopes in (("v2530-cpsr-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2530-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2530-cpsr-wrong-scope"})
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
