"""Tests for v26.80 GovCon Shipley Capture Gate Review (Gate 0 - Gate 4), Black-Hat / Price-to-Win (PTW), Teaming Agreement / Mutual NDA & Color-Team (Pink/Red/Gold) Proposal Readiness Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2680_capture_gate_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-capture-gate-color-team-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_capture_gate_color_teams"
COLUMNS = (
    "id", "org_id", "contract_id", "pursuit_ref", "opportunity_name", "capture_gate",
    "total_contract_value_usd", "pwin_pct", "bnp_budget_usd", "bnp_spent_usd", "teaming_agreements_signed",
    "black_hat_complete", "ptw_vs_igce_variance_pct", "pink_team_complete", "red_team_score_pct",
    "gold_team_signed", "rfp_due_date", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_capture_gate_color_teams(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_pursuits", "ready_count", "at_risk_count", "blocked_count", "total_pipeline_tcv_usd",
    "pwin_weighted_tcv_usd", "at_risk_or_blocked_tcv_usd", "total_bnp_budget_usd", "total_bnp_spent_usd",
    "bnp_overrun_count", "avg_pwin_pct", "avg_red_team_score_pct", "capture_readiness_pct",
)
METHODOLOGY_REFS = [
    "Shipley Gate 0-4 Lifecycle", "Color-Team Reviews (Pink/Red/Gold)", "Black-Hat & Price-to-Win (PTW)",
    "FAR 9.6 Contractor Team Arrangements", "B&P Cost Control (FAR 31.205-18)",
]
SEED_REFS = ["CAP-01", "CAP-02", "CAP-03", "CAP-04", "CAP-05", "CAP-06"]
SEVERITY_SORTED = ["CAP-04", "CAP-05", "CAP-06", "CAP-03", "CAP-01", "CAP-02"]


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
    kcontracts.ensure_govcon_capture_gate_color_teams_table()
    c.execute("DELETE FROM k_govcon_capture_gate_color_teams")


def _row(c, ref, **kw):
    # Default: Gate 2 bid pursuit with every review complete, healthy PWin, B&P within budget,
    # Price-to-Win below the IGCE and the RFP due well beyond the 14-day window.
    row = dict(
        org_id=1, contract_id=None, pursuit_ref=ref, opportunity_name="Test Capture Pursuit",
        capture_gate="gate_2_bid", total_contract_value_usd=1000000.0, pwin_pct=60.0,
        bnp_budget_usd=100000.0, bnp_spent_usd=50000.0, teaming_agreements_signed=1, black_hat_complete=1,
        ptw_vs_igce_variance_pct=0.0, pink_team_complete=1, red_team_score_pct=90.0, gold_team_signed=1,
        rfp_due_date=_ahead(60), notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["pursuits"] if x["pursuit_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["pursuit_ref"] for x in d["pursuits"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2680_capture_gate", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_capture_gate_color_teams(s, 1, {})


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


def test_schema_columns_unique_index_and_empty_org(monkeypatch):
    with conn() as c:
        _reset(c)
        info = c.execute("PRAGMA table_info(k_govcon_capture_gate_color_teams)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_capture_gate_color_teams)").fetchall() if r[2]]
        assert "ux_k_govcon_capture_gate_color_teams_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "gate_2_bid" in str(defaults["capture_gate"])
        assert str(defaults["pwin_pct"]) == "50.0"
        assert str(defaults["teaming_agreements_signed"]) == "1"
        assert str(defaults["black_hat_complete"]) == "1"
        assert str(defaults["pink_team_complete"]) == "1"
        assert str(defaults["red_team_score_pct"]) == "90.0"
        assert str(defaults["gold_team_signed"]) == "1"
        notnull = {r[1]: r[3] for r in info}
        assert notnull["org_id"] == 1 and notnull["pursuit_ref"] == 1 and notnull["opportunity_name"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["pursuits"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_pursuits"] == 0 and sm["ready_count"] == 0
    assert sm["at_risk_count"] == 0 and sm["blocked_count"] == 0
    assert sm["total_pipeline_tcv_usd"] == 0.0 and sm["pwin_weighted_tcv_usd"] == 0.0
    assert sm["at_risk_or_blocked_tcv_usd"] == 0.0
    assert sm["total_bnp_budget_usd"] == 0.0 and sm["total_bnp_spent_usd"] == 0.0
    assert sm["bnp_overrun_count"] == 0
    assert sm["avg_pwin_pct"] == 0.0
    assert sm["avg_red_team_score_pct"] == 100.0
    assert sm["capture_readiness_pct"] == 100.0
    assert d["methodology_refs"] == METHODOLOGY_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"capture_gate": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "pursuits", "findings",
              "methodology_refs"):
        assert k in d, k


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_capture_gate_color_teams_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_capture_gate_color_teams")
    kcontracts.ensure_govcon_capture_gate_color_teams_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_unique_index_blocks_duplicate_ref_per_org():
    import sqlite3
    with conn() as c:
        _reset(c)
        _row(c, "DUP-01")
        _row(c, "DUP-01", org_id=2)
        try:
            _row(c, "DUP-01")
            raised = False
        except sqlite3.IntegrityError:
            raised = True
        assert raised


def test_seed_idempotent_six_pursuits():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT pursuit_ref, capture_gate, total_contract_value_usd, pwin_pct FROM "
                         "k_govcon_capture_gate_color_teams WHERE org_id=1 ORDER BY pursuit_ref").fetchall()
        total = c.execute("SELECT COUNT(*) FROM k_govcon_capture_gate_color_teams").fetchone()[0]
    assert [r[0] for r in rows] == SEED_REFS
    assert total == 6
    assert [r[1] for r in rows] == ["gate_4_submit", "gate_2_bid", "gate_2_bid", "gate_3_proposal",
                                    "gate_4_submit", "gate_3_proposal"]
    assert [r[3] for r in rows] == [70.0, 55.0, 30.0, 60.0, 65.0, 45.0]
    assert round(sum(r[2] for r in rows), 2) == 550000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    src = SEED_PATH.read_text()
    assert "def seed_govcon_capture_gate_color_teams(s, org, A):" in src
    assert "        seed_govcon_capture_gate_color_teams(s, org, A)" in src


def test_seeded_summary_rollup_and_tcv_math(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    sm = d["summary"]
    assert _refs(d) == SEVERITY_SORTED
    assert sm["total_pursuits"] == 6
    assert sm["ready_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["blocked_count"] == 3
    assert sm["total_pipeline_tcv_usd"] == 550000000.0
    assert sm["pwin_weighted_tcv_usd"] == 322250000.0
    assert sm["at_risk_or_blocked_tcv_usd"] == 365000000.0
    assert sm["total_bnp_budget_usd"] == 2040000.0
    assert sm["total_bnp_spent_usd"] == 1915000.0
    assert sm["bnp_overrun_count"] == 1
    assert sm["avg_pwin_pct"] == 54.17
    assert sm["avg_red_team_score_pct"] == 86.25
    assert sm["capture_readiness_pct"] == 33.3


def test_ready_pursuits_have_no_findings(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    for ref in ("CAP-01", "CAP-02"):
        x = _one(d, ref)
        assert x["status"] == "ready", ref
        assert x["findings"] == [] and x["finding_count"] == 0
    c1 = _one(d, "CAP-01")
    assert c1["capture_gate"] == "gate_4_submit" and c1["red_team_score_pct"] == 93.5
    assert c1["ptw_vs_igce_variance_pct"] == -2.5 and c1["days_to_rfp_due"] == 20
    assert c1["pwin_weighted_tcv_usd"] == 84000000.0
    c2 = _one(d, "CAP-02")
    assert c2["capture_gate"] == "gate_2_bid" and c2["days_to_rfp_due"] == 75


def test_at_risk_low_pwin_bnp_overrun_and_black_hat_missing(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "CAP-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"low_pwin_for_bid_gate", "bnp_budget_overrun", "black_hat_missing"}
    assert x["low_pwin_for_bid_gate"] and x["bnp_budget_overrun"] and x["black_hat_missing"]
    assert not x["teaming_agreements_unsigned"]


def test_blocked_red_team_fail_ptw_above_igce_and_rfp_soon(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "CAP-04")
    assert x["status"] == "blocked"
    assert _codes(x) == {"red_team_score_below_80pct", "ptw_above_igce_ceiling", "rfp_due_within_14d_with_gaps"}
    assert x["days_to_rfp_due"] == 10


def test_blocked_gold_team_and_teaming_unsigned(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "CAP-05")
    assert x["status"] == "blocked"
    assert _codes(x) == {"gold_team_exec_signoff_missing", "teaming_agreements_unsigned",
                         "rfp_due_within_14d_with_gaps"}
    assert x["days_to_rfp_due"] == 7


def test_blocked_pink_team_incomplete(monkeypatch):
    client = _seeded(monkeypatch)
    x = _one(_get(client), "CAP-06")
    assert x["status"] == "blocked"
    assert _codes(x) == {"pink_team_incomplete"}
    assert x["red_team_score_pct"] == 84.0


def test_early_gate_exemptions(monkeypatch):
    gaps = dict(pink_team_complete=0, gold_team_signed=0, black_hat_complete=0,
                teaming_agreements_signed=0, red_team_score_pct=50.0, pwin_pct=10.0)
    client = _custom(monkeypatch, [
        ("EARLY-0", dict(gaps, capture_gate="gate_0_id")),
        ("EARLY-1", dict(gaps, capture_gate="gate_1_qualify")),
        ("BID-2", dict(gaps, capture_gate="gate_2_bid")),
    ])
    d = _get(client)
    for ref in ("EARLY-0", "EARLY-1"):
        x = _one(d, ref)
        assert x["status"] == "ready", ref
        assert x["findings"] == []
        for k in ("pink_team_incomplete", "gold_team_exec_signoff_missing", "black_hat_missing",
                  "teaming_agreements_unsigned", "red_team_score_below_80pct", "low_pwin_for_bid_gate"):
            assert x[k] is False, (ref, k)
    bid = _one(d, "BID-2")
    assert _codes(bid) == {"black_hat_missing", "teaming_agreements_unsigned", "low_pwin_for_bid_gate"}
    assert bid["status"] == "blocked"


def test_gate_specific_color_team_rules(monkeypatch):
    client = _custom(monkeypatch, [
        ("G2-PINK", dict(capture_gate="gate_2_bid", pink_team_complete=0, red_team_score_pct=40.0,
                         gold_team_signed=0)),
        ("G3-GOLD", dict(capture_gate="gate_3_proposal", gold_team_signed=0)),
        ("G4-GOLD", dict(capture_gate="gate_4_submit", gold_team_signed=0)),
        ("G3-RED80", dict(capture_gate="gate_3_proposal", red_team_score_pct=80.0)),
        ("G3-RED79", dict(capture_gate="gate_3_proposal", red_team_score_pct=79.9)),
    ])
    d = _get(client)
    assert _one(d, "G2-PINK")["status"] == "ready"
    assert _one(d, "G3-GOLD")["status"] == "ready"
    g4 = _one(d, "G4-GOLD")
    assert g4["status"] == "blocked" and _codes(g4) == {"gold_team_exec_signoff_missing"}
    assert _one(d, "G3-RED80")["status"] == "ready"
    r79 = _one(d, "G3-RED79")
    assert r79["status"] == "blocked" and _codes(r79) == {"red_team_score_below_80pct"}


def test_ptw_bnp_and_pwin_boundaries(monkeypatch):
    client = _custom(monkeypatch, [
        ("PTW-5", dict(ptw_vs_igce_variance_pct=5.0)),
        ("PTW-51", dict(ptw_vs_igce_variance_pct=5.1, capture_gate="gate_0_id")),
        ("BNP-EQ", dict(bnp_budget_usd=100000.0, bnp_spent_usd=100000.0)),
        ("BNP-NOBUDGET", dict(bnp_budget_usd=0.0, bnp_spent_usd=5000.0)),
        ("PWIN-35", dict(pwin_pct=35.0)),
        ("PWIN-349", dict(pwin_pct=34.9)),
    ])
    d = _get(client)
    assert _one(d, "PTW-5")["status"] == "ready"
    p = _one(d, "PTW-51")
    assert p["status"] == "blocked" and _codes(p) == {"ptw_above_igce_ceiling"}
    assert _one(d, "BNP-EQ")["status"] == "ready"
    assert _one(d, "BNP-NOBUDGET")["status"] == "ready"
    assert _one(d, "PWIN-35")["status"] == "ready"
    w = _one(d, "PWIN-349")
    assert w["status"] == "at_risk" and _codes(w) == {"low_pwin_for_bid_gate"}


def test_rfp_due_window_boundaries(monkeypatch):
    client = _custom(monkeypatch, [
        ("DUE-0", dict(black_hat_complete=0, rfp_due_date=_ahead(0))),
        ("DUE-14", dict(black_hat_complete=0, rfp_due_date=_ahead(14))),
        ("DUE-15", dict(black_hat_complete=0, rfp_due_date=_ahead(15))),
        ("DUE-PAST", dict(black_hat_complete=0, rfp_due_date=_ahead(-1))),
        ("DUE-CLEAN", dict(rfp_due_date=_ahead(3))),
        ("DUE-NONE", dict(black_hat_complete=0, rfp_due_date=None)),
        ("DUE-BAD", dict(black_hat_complete=0, rfp_due_date="not-a-date")),
    ])
    d = _get(client)
    assert "rfp_due_within_14d_with_gaps" in _codes(_one(d, "DUE-0"))
    assert "rfp_due_within_14d_with_gaps" in _codes(_one(d, "DUE-14"))
    for ref in ("DUE-15", "DUE-PAST", "DUE-NONE", "DUE-BAD"):
        assert _codes(_one(d, ref)) == {"black_hat_missing"}, ref
        assert _one(d, ref)["status"] == "at_risk"
    clean = _one(d, "DUE-CLEAN")
    assert clean["status"] == "ready" and clean["findings"] == []


def test_filter_capture_gate(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, capture_gate="gate_2_bid")) == ["CAP-03", "CAP-02"]
    assert _refs(_get(client, capture_gate="gate_3_proposal")) == ["CAP-04", "CAP-06"]
    d = _get(client, capture_gate="gate-4-submit")
    assert _refs(d) == ["CAP-05", "CAP-01"] and d["filters"]["capture_gate"] == "gate_4_submit"
    assert _get(client, capture_gate="gate_0_id")["pursuits"] == []
    d = _get(client, capture_gate="bogus")
    assert d["filters"]["capture_gate"] is None and d["summary"]["total_pursuits"] == 6


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    assert _refs(_get(client, status="ready")) == ["CAP-01", "CAP-02"]
    assert _refs(_get(client, status="at_risk")) == ["CAP-03"]
    d = _get(client, status="blocked")
    assert _refs(d) == ["CAP-04", "CAP-05", "CAP-06"]
    assert d["summary"]["total_pipeline_tcv_usd"] == 320000000.0
    assert d["summary"]["capture_readiness_pct"] == 0.0
    d = _get(client, capture_gate="gate_3_proposal", status="blocked")
    assert _refs(d) == ["CAP-04", "CAP-06"]
    assert d["filters"] == {"capture_gate": "gate_3_proposal", "status": "blocked"}
    assert _get(client, status="bogus")["filters"]["status"] is None


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, total_contract_value_usd=500000.0, pink_team_complete=0,
             capture_gate="gate_3_proposal")
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["blocked_count"] == 1 and d["summary"]["total_pipeline_tcv_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["pursuits"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["pursuits"] == []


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
                  (hashlib.sha256(b"v2680-capture-wrong-scope").hexdigest(), "v2680-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2680-capture-wrong-scope"})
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


def test_findings_are_flat_and_reference_methodology(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client)
    assert len(d["findings"]) == 10
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "pursuit_ref", "opportunity_name", "message", "methodology_ref"}
        assert f["methodology_ref"] in METHODOLOGY_REFS
    assert {f["pursuit_ref"] for f in d["findings"]} == {"CAP-03", "CAP-04", "CAP-05", "CAP-06"}
    assert [f["pursuit_ref"] for f in d["findings"]][0] == "CAP-04"
