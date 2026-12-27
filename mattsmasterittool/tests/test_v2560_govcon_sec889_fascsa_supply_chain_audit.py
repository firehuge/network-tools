"""Tests for v25.60 Enterprise GovCon Section 889 (FAR 52.204-24 / 52.204-25 / 52.204-26) & FASCSA (FAR 52.204-30) Prohibited Telecom & Supply-Chain Exclusion Order Auditor."""
import datetime as dt
import importlib.util
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2560_sec889_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent

URL = "/api/v1/contracts/govcon-sec889-fascsa-supply-chain-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sec889_fascsa_attestations"
COLUMNS = (
    "id", "org_id", "contract_id", "att_ref", "vendor_name", "supply_tier", "contract_value_usd",
    "sec889_part_a_prohibited_provided", "sec889_part_b_prohibited_used", "sec889_waiver_active",
    "reasonable_inquiry_completed", "sam_annual_rep_current", "fascsa_order_checked",
    "fascsa_excluded_item_found", "fascsa_disclosure_submitted_3d", "flowdown_clause_verified",
    "last_inquiry_date", "next_recheck_due", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = "INSERT INTO " + TABLE + "(" + ", ".join(INSERT_COLS) + ") VALUES(" + ",".join("?" for _ in INSERT_COLS) + ")"
SUMMARY_KEYS = (
    "total_attestations", "compliant_count", "at_risk_count", "non_compliant_count",
    "sec889_part_a_breach_count", "sec889_part_b_unwaived_count", "fascsa_hit_count",
    "missing_inquiry_count", "missing_flowdown_count", "total_contract_value_usd",
    "at_risk_contract_value_usd", "supply_chain_readiness_pct",
)
CLAUSE_REFS = ["FAR 52.204-24", "FAR 52.204-25", "FAR 52.204-26", "FAR 52.204-30"]
SEED_REFS = ["S89-01", "S89-02", "S89-03", "S89-04", "S89-05", "S89-06"]
SEVERITY_SORTED = ["S89-04", "S89-05", "S89-06", "S89-03", "S89-01", "S89-02"]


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
    kcontracts.ensure_govcon_sec889_fascsa_attestations_table()
    c.execute("DELETE FROM k_govcon_sec889_fascsa_attestations")


def _row(c, ref, **kw):
    # Default: prime, clean checks, recheck far ahead.
    row = dict(
        org_id=1, contract_id=None, att_ref=ref, vendor_name="Test Supply Vendor", supply_tier="prime",
        contract_value_usd=100000.0, sec889_part_a_prohibited_provided=0, sec889_part_b_prohibited_used=0,
        sec889_waiver_active=0, reasonable_inquiry_completed=1, sam_annual_rep_current=1,
        fascsa_order_checked=1, fascsa_excluded_item_found=0, fascsa_disclosure_submitted_3d=1,
        flowdown_clause_verified=1, last_inquiry_date=_ahead(-30), next_recheck_due=_ahead(90), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["attestations"] if x["att_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["att_ref"] for x in d["attestations"]]


def _seed_demo_rows():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2560_sec889", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_sec889_fascsa_attestations(s, 1, {})


def _seeded(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _auth(monkeypatch, org=1)
    return TestClient(fastapi_app)


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        cols = tuple(r[1] for r in c.execute("PRAGMA table_info(k_govcon_sec889_fascsa_attestations)").fetchall())
        assert cols == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_sec889_fascsa_attestations)").fetchall() if r[2]]
        assert "ux_k_govcon_sec889_fascsa_attestations_org_att" in idx
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["attestations"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_attestations"] == 0 and sm["total_contract_value_usd"] == 0.0
    assert sm["supply_chain_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["filters"] == {"supply_tier": None, "status": None, "fascsa_hit": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "attestations", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_attestations(monkeypatch):
    client = _seeded(monkeypatch)
    _seed_demo_rows()
    _seed_demo_rows()
    d = _get(client)
    assert sorted(_refs(d)) == SEED_REFS
    assert d["summary"]["total_attestations"] == 6
    with conn() as c:
        n = c.execute("SELECT COUNT(*) FROM k_govcon_sec889_fascsa_attestations WHERE org_id=1").fetchone()[0]
    assert n == 6
    src = (ROOT / "scripts" / "seed_full_demo.py").read_text()
    assert "def seed_govcon_sec889_fascsa_attestations(s, org, A):" in src
    assert "        seed_govcon_sec889_fascsa_attestations(s, org, A)" in src


def test_seeded_summary_rollup_and_dollar_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED
    sm = d["summary"]
    assert sm["total_attestations"] == 6
    assert sm["compliant_count"] == 2 and sm["at_risk_count"] == 1 and sm["non_compliant_count"] == 3
    assert sm["sec889_part_a_breach_count"] == 1
    assert sm["sec889_part_b_unwaived_count"] == 1
    assert sm["fascsa_hit_count"] == 1
    assert sm["missing_inquiry_count"] == 1
    assert sm["missing_flowdown_count"] == 1
    assert sm["total_contract_value_usd"] == 16600000.0
    assert sm["at_risk_contract_value_usd"] == 9000000.0
    assert sm["supply_chain_readiness_pct"] == 33.3
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["org_id"] == 1
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["attestations"])
    assert {f["code"] for f in d["findings"]} == {
        "sec889_part_b_waived_watch", "stale_sam_annual_rep", "recheck_due_soon",
        "sec889_part_a_breach", "missing_supply_flowdown",
        "fascsa_excluded_item_hit", "fascsa_3day_notice_missed",
        "sec889_part_b_unwaived_use", "missing_reasonable_inquiry", "recheck_overdue",
    }


def test_compliant_attestations_have_no_findings(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x1, x2 = _one(d, "S89-01"), _one(d, "S89-02")
    assert _codes(x1) == set() and x1["status"] == "compliant"
    assert x1["supply_tier"] == "prime" and x1["contract_value_usd"] == 5500000.0
    assert x1["days_until_recheck"] == 90
    assert _codes(x2) == set() and x2["status"] == "compliant"
    assert x2["supply_tier"] == "tier1_sub" and x2["contract_value_usd"] == 2100000.0
    assert x2["days_until_recheck"] == 75
    for x in (x1, x2):
        assert x["sec889_part_a_prohibited_provided"] == 0 and x["sec889_part_b_prohibited_used"] == 0
        assert x["reasonable_inquiry_completed"] == 1 and x["sam_annual_rep_current"] == 1
        assert x["fascsa_order_checked"] == 1 and x["fascsa_excluded_item_found"] == 0
        assert x["flowdown_clause_verified"] == 1


def test_at_risk_waived_part_b_stale_sam_and_due_soon(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "S89-03")
    assert _codes(x) == {"sec889_part_b_waived_watch", "stale_sam_annual_rep", "recheck_due_soon"}
    assert x["status"] == "at_risk"
    assert x["supply_tier"] == "saas_provider" and x["contract_value_usd"] == 1250000.0
    assert x["sec889_part_b_prohibited_used"] == 1 and x["sec889_waiver_active"] == 1
    assert x["sec889_part_b_unwaived_use"] is False
    assert x["sam_annual_rep_current"] == 0
    assert x["days_until_recheck"] == 15


def test_non_compliant_part_a_breach_and_missing_flowdown(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "S89-04")
    assert _codes(x) == {"sec889_part_a_breach", "missing_supply_flowdown"}
    assert x["status"] == "non_compliant"
    assert x["supply_tier"] == "tier2_oem" and x["contract_value_usd"] == 3400000.0
    assert x["sec889_part_a_prohibited_provided"] == 1 and x["flowdown_clause_verified"] == 0


def test_non_compliant_fascsa_hit_and_missed_3day_notice(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "S89-05")
    assert _codes(x) == {"fascsa_excluded_item_hit", "fascsa_3day_notice_missed"}
    assert x["status"] == "non_compliant"
    assert x["supply_tier"] == "tier1_sub" and x["contract_value_usd"] == 2750000.0
    assert x["fascsa_excluded_item_found"] == 1 and x["fascsa_disclosure_submitted_3d"] == 0


def test_non_compliant_unwaived_part_b_missing_inquiry_and_overdue(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "S89-06")
    assert _codes(x) == {"sec889_part_b_unwaived_use", "missing_reasonable_inquiry", "recheck_overdue"}
    assert x["status"] == "non_compliant"
    assert x["supply_tier"] == "tier2_oem" and x["contract_value_usd"] == 1600000.0
    assert x["sec889_part_b_prohibited_used"] == 1 and x["sec889_waiver_active"] == 0
    assert x["reasonable_inquiry_completed"] == 0
    assert x["days_until_recheck"] == -18


def test_finding_rules_and_recheck_window_edges(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "T-WAIVER-ONLY", sec889_waiver_active=1)
        _row(c, "T-FASCSA-NOTICED", fascsa_excluded_item_found=1, fascsa_disclosure_submitted_3d=1)
        _row(c, "T-NOTICE-NO-HIT", fascsa_disclosure_submitted_3d=0)
        _row(c, "T-UNCHECKED", fascsa_order_checked=0)
        _row(c, "T-DUE-TODAY", next_recheck_due=_ahead(0))
        _row(c, "T-DUE-30", next_recheck_due=_ahead(30))
        _row(c, "T-DUE-31", next_recheck_due=_ahead(31))
        _row(c, "T-DUE-NONE", next_recheck_due=None)
        _row(c, "T-OVERDUE", next_recheck_due=_ahead(-1))
        _row(c, "T-PART-B-WAIVED-OVERDUE", sec889_part_b_prohibited_used=1, sec889_waiver_active=1,
             next_recheck_due=_ahead(-2))
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    x = _one(d, "T-WAIVER-ONLY")
    assert _codes(x) == set() and x["status"] == "compliant"
    x = _one(d, "T-FASCSA-NOTICED")
    assert _codes(x) == {"fascsa_excluded_item_hit"} and x["status"] == "non_compliant"
    assert _codes(_one(d, "T-NOTICE-NO-HIT")) == set()
    x = _one(d, "T-UNCHECKED")
    assert _codes(x) == {"fascsa_order_unchecked"} and x["status"] == "at_risk"
    for ref in ("T-DUE-TODAY", "T-DUE-30"):
        assert _codes(_one(d, ref)) == {"recheck_due_soon"} and _one(d, ref)["status"] == "at_risk", ref
    for ref in ("T-DUE-31", "T-DUE-NONE"):
        assert _codes(_one(d, ref)) == set() and _one(d, ref)["status"] == "compliant", ref
    assert _one(d, "T-DUE-NONE")["days_until_recheck"] is None
    x = _one(d, "T-OVERDUE")
    assert _codes(x) == {"recheck_overdue"} and x["status"] == "non_compliant"
    x = _one(d, "T-PART-B-WAIVED-OVERDUE")
    assert _codes(x) == {"sec889_part_b_waived_watch", "recheck_overdue"} and x["status"] == "non_compliant"


def test_query_filters_supply_tier_status_and_fascsa_hit(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, supply_tier="prime")) == ["S89-01"]
    assert _refs(_get(client, supply_tier="tier1_sub")) == ["S89-05", "S89-02"]
    assert _refs(_get(client, supply_tier="TIER2-OEM")) == ["S89-04", "S89-06"]
    assert _refs(_get(client, supply_tier="saas provider")) == ["S89-03"]
    assert _refs(_get(client, status="compliant")) == ["S89-01", "S89-02"]
    assert _refs(_get(client, status="at_risk")) == ["S89-03"]
    assert _refs(_get(client, status="non-compliant")) == ["S89-04", "S89-05", "S89-06"]
    for v in ("true", "1"):
        d = _get(client, fascsa_hit=v)
        assert _refs(d) == ["S89-05"] and d["filters"]["fascsa_hit"] is True, v
    for v in ("false", "0"):
        d = _get(client, fascsa_hit=v)
        assert _refs(d) == ["S89-04", "S89-06", "S89-03", "S89-01", "S89-02"] and d["filters"]["fascsa_hit"] is False, v
    d = _get(client, supply_tier="tier2_oem", status="non_compliant")
    assert _refs(d) == ["S89-04", "S89-06"] and d["summary"]["total_attestations"] == 2
    assert d["summary"]["total_contract_value_usd"] == 5000000.0
    assert d["filters"] == {"supply_tier": "tier2_oem", "status": "non_compliant", "fascsa_hit": None}
    d = _get(client, supply_tier="prime", fascsa_hit="true")
    assert d["attestations"] == [] and d["summary"]["supply_chain_readiness_pct"] == 100.0
    # unknown filter values are ignored
    assert _get(client, status="bogus", supply_tier="nope", fascsa_hit="maybe")["summary"]["total_attestations"] == 6


def test_org_isolation_and_empty_org_readiness(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", contract_value_usd=1000.0)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=2000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=4000.0, sec889_part_a_prohibited_provided=1)
    _auth(monkeypatch, org=2)
    d2 = _get(TestClient(fastapi_app))
    assert sorted(_refs(d2)) == ["ORGB-01", "ORGB-02"]
    assert all(x["org_id"] == 2 for x in d2["attestations"]) and d2["org_id"] == 2
    assert d2["summary"]["total_contract_value_usd"] == 6000.0
    assert d2["summary"]["at_risk_contract_value_usd"] == 4000.0
    assert d2["summary"]["supply_chain_readiness_pct"] == 50.0
    _auth(monkeypatch, org=1)
    d1 = _get(TestClient(fastapi_app))
    assert _refs(d1) == ["ORGA-01"]
    assert d1["summary"]["non_compliant_count"] == 0
    _auth(monkeypatch, org=3)
    d3 = _get(TestClient(fastapi_app))
    assert d3["attestations"] == [] and d3["summary"]["total_attestations"] == 0
    assert d3["summary"]["supply_chain_readiness_pct"] == 100.0
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["attestations"] == []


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
        for raw, scopes in (("v2560-sec889-wrong-scope", "assets:read"),):
            c.execute("INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                      (hashlib.sha256(raw.encode()).hexdigest(), "v2560-test", 1, scopes, time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2560-sec889-wrong-scope"})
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
