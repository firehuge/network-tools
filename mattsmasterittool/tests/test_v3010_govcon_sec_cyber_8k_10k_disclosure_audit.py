"""Tests for v30.10 GovCon SEC Cyber Disclosure (17 CFR 229.106 Form 8-K Item 1.05 & 10-K Item 1C Governance) Public-Company Enterprise Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3010_seccyber_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_sec_cyber_8k_10k_disclosure_audits"

URL = "/api/v1/contracts/govcon-sec-cyber-8k-10k-disclosure-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_sec_cyber_8k_10k_disclosure_audits"
COLUMNS = (
    "id", "org_id", "issuer_key", "contract_id", "issuer_name", "filer_tier",
    "materiality_committee_active", "board_cyber_oversight_charter", "ciso_expertise_disclosed",
    "third_party_vendor_risk_process", "last_10k_item1c_filing_date", "last_8k_tabletop_drill_date",
    "overdue_4bd_8k_item105_filings", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_sec_cyber_8k_10k_disclosure_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_issuers", "compliant", "at_risk", "non_compliant", "missing_materiality_committee_count",
    "missing_board_oversight_count", "missing_ciso_disclosure_count", "missing_third_party_risk_count",
    "stale_10k_item1c_count", "stale_8k_drill_count", "total_overdue_8k_filings",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
S = "\u00a7"
REF_8K = "Form 8-K Item 1.05"
REF_BOARD = "17 CFR " + S + "229.106(c)(1)"
REF_CISO = "17 CFR " + S + "229.106(c)(2)"
REF_TP = "17 CFR " + S + "229.106(b)(1)(iii)"
REF_10K = "17 CFR " + S + "229.106(b)"
CLAUSE_REFS = [REF_8K, REF_BOARD, REF_CISO, REF_TP, REF_10K]
TIERS = ["large_accelerated", "accelerated", "non_accelerated", "foreign_private_20f", "smaller_reporting"]
SEED_KEYS = ["SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06"]
SEVERITY_SORTED = ["SEC-05", "SEC-06", "SEC-03", "SEC-04", "SEC-01", "SEC-02"]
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
    kcontracts.ensure_govcon_sec_cyber_8k_10k_disclosure_audits_table()
    c.execute("DELETE FROM k_govcon_sec_cyber_8k_10k_disclosure_audits")


def _row(c, key, **kw):
    # Default: healthy large accelerated filer, materiality committee active, board cyber oversight
    # charter in place, CISO expertise disclosed, third-party vendor risk process active,
    # 10-K Item 1C filing 30 days ago, 8-K tabletop drill 60 days ago, no overdue 8-K filings, 1,000,000 USD.
    row = dict(
        org_id=1, issuer_key=key, contract_id=None, issuer_name="Test Public Issuer",
        filer_tier="large_accelerated", materiality_committee_active=1, board_cyber_oversight_charter=1,
        ciso_expertise_disclosed=1, third_party_vendor_risk_process=1, last_10k_item1c_filing_date=_ago(30),
        last_8k_tabletop_drill_date=_ago(60), overdue_4bd_8k_item105_filings=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["issuers"] if x["issuer_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["issuer_key"] for x in d["issuers"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3010_seccyber", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_sec_cyber_8k_10k_disclosure_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_sec_cyber_8k_10k_disclosure_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_sec_cyber_8k_10k_disclosure_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("materiality_committee_active", "board_cyber_oversight_charter", "ciso_expertise_disclosed",
                    "third_party_vendor_risk_process"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["overdue_4bd_8k_item105_filings"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "issuer_key", "issuer_name", "filer_tier"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_sec_cyber_8k_10k_disclosure_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sec_cyber_8k_10k_disclosure_audits")
    kcontracts.ensure_govcon_sec_cyber_8k_10k_disclosure_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_sec_cyber_8k_10k_disclosure_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["issuers"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_sec_cyber_8k_10k_disclosure_audits_table()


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
    assert d["issuers"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"filer_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "issuers", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT issuer_key, filer_tier, contract_value_usd "
                         "FROM k_govcon_sec_cyber_8k_10k_disclosure_audits WHERE org_id=1 ORDER BY issuer_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["large_accelerated", "large_accelerated", "accelerated",
                                    "foreign_private_20f", "non_accelerated", "smaller_reporting"]
    assert sum(r[2] for r in rows) == 850000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_issuers"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_materiality_committee_count"] == 1
    assert sm["missing_board_oversight_count"] == 1
    assert sm["missing_ciso_disclosure_count"] == 1
    assert sm["missing_third_party_risk_count"] == 1
    assert sm["stale_10k_item1c_count"] == 1
    assert sm["stale_8k_drill_count"] == 1
    assert sm["total_overdue_8k_filings"] == 2
    assert sm["total_contract_value_usd"] == 850000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 475000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_sec01_defense_prime_and_sec02_hyperscale_cloud(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SEC-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["filer_tier"] == "large_accelerated" and a["materiality_committee_active"] == 1
    assert a["item1c_filing_age_days"] == 110 and a["tabletop_drill_age_days"] == 65
    assert a["contract_value_usd"] == 200000000.0
    assert "Global Defense Systems Prime Issuer" in a["issuer_name"]
    b = _one(d, "SEC-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["filer_tier"] == "large_accelerated"
    assert b["item1c_filing_age_days"] == 145 and b["tabletop_drill_age_days"] == 80
    assert b["third_party_vendor_risk_process"] == 1 and b["contract_value_usd"] == 175000000.0
    assert "Hyperscale Cloud Infrastructure Issuer" in b["issuer_name"]


def test_seeded_at_risk_sec03_stale_8k_drill_semiconductor(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SEC-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_8k_drill"}
    assert x["findings"][0]["clause_ref"] == REF_8K
    assert x["findings"][0]["severity"] == "medium"
    assert "220 days ago" in x["findings"][0]["message"]
    assert x["filer_tier"] == "accelerated"
    assert x["tabletop_drill_age_days"] == 220 and x["stale_8k_drill"] is True
    assert x["stale_10k_item1c"] is False
    assert "Industrial Semiconductor Equipment Filer" in x["issuer_name"]
    assert x["contract_value_usd"] == 105000000.0


def test_seeded_at_risk_sec04_stale_10k_item1c_telecom_adr(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SEC-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_10k_item1c"}
    assert x["findings"][0]["clause_ref"] == REF_10K
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["filer_tier"] == "foreign_private_20f"
    assert x["item1c_filing_age_days"] == 400 and x["stale_10k_item1c"] is True
    assert x["stale_8k_drill"] is False
    assert "Cross-Border Telecom ADR Issuer" in x["issuer_name"]
    assert x["contract_value_usd"] == 115000000.0


def test_seeded_non_compliant_sec05_missing_materiality_committee_and_ciso(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SEC-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_materiality_committee", "missing_ciso_disclosure"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_8K, REF_CISO}
    assert x["materiality_committee_active"] == 0 and x["ciso_expertise_disclosed"] == 0
    assert x["board_cyber_oversight_charter"] == 1 and x["third_party_vendor_risk_process"] == 1
    assert x["filer_tier"] == "non_accelerated"
    assert x["tabletop_drill_age_days"] == 60 and x["contract_value_usd"] == 125000000.0
    assert "Mid-Cap Healthcare Diagnostics Filer" in x["issuer_name"]


def test_seeded_non_compliant_sec06_board_third_party_and_overdue_8k(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SEC-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_board_oversight", "missing_third_party_risk", "overdue_8k_filings"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_BOARD, REF_TP, REF_8K}
    assert x["board_cyber_oversight_charter"] == 0 and x["third_party_vendor_risk_process"] == 0
    assert x["overdue_4bd_8k_item105_filings"] == 2 and x["materiality_committee_active"] == 1
    assert x["filer_tier"] == "smaller_reporting"
    assert x["item1c_filing_age_days"] == 95 and x["contract_value_usd"] == 130000000.0
    assert "Regional Retail & Payments Issuer" in x["issuer_name"]


def test_missing_materiality_committee_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MC-BAD", {"materiality_committee_active": 0}), ("MC-OK", {})]))
    x = _one(d, "MC-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_materiality_committee"}
    assert x["findings"][0]["clause_ref"] == REF_8K
    assert x["findings"][0]["severity"] == "high"
    assert "materiality" in x["findings"][0]["message"]
    assert _one(d, "MC-OK")["status"] == "compliant"
    assert d["summary"]["missing_materiality_committee_count"] == 1


def test_missing_board_cyber_oversight_charter_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("BD-BAD", {"board_cyber_oversight_charter": 0, "filer_tier": "accelerated"}),
                                   ("BD-OK", {})]))
    x = _one(d, "BD-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_board_oversight"}
    assert x["findings"][0]["clause_ref"] == REF_BOARD
    assert "board" in x["findings"][0]["message"]
    assert _one(d, "BD-OK")["status"] == "compliant"
    assert d["summary"]["missing_board_oversight_count"] == 1


def test_missing_ciso_expertise_disclosure_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CISO-BAD", {"ciso_expertise_disclosed": 0,
                                                 "filer_tier": "smaller_reporting"}),
                                   ("CISO-OK", {})]))
    x = _one(d, "CISO-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_ciso_disclosure"}
    assert x["findings"][0]["clause_ref"] == REF_CISO
    assert "CISO" in x["findings"][0]["message"]
    assert _one(d, "CISO-OK")["status"] == "compliant"
    assert d["summary"]["missing_ciso_disclosure_count"] == 1


def test_missing_third_party_vendor_risk_process_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("TP-BAD", {"third_party_vendor_risk_process": 0}), ("TP-OK", {})]))
    x = _one(d, "TP-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_third_party_risk"}
    assert x["findings"][0]["clause_ref"] == REF_TP
    assert "third-party" in x["findings"][0]["message"]
    assert _one(d, "TP-OK")["status"] == "compliant"
    assert d["summary"]["missing_third_party_risk_count"] == 1


def test_overdue_4bd_8k_item105_filings_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("LATE-1", {"overdue_4bd_8k_item105_filings": 1}),
        ("LATE-3", {"overdue_4bd_8k_item105_filings": 3, "filer_tier": "non_accelerated"}),
        ("LATE-0", {}),
    ]))
    x = _one(d, "LATE-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"overdue_8k_filings"}
    assert "1 material cyber incident(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_8K
    y = _one(d, "LATE-3")
    assert y["status"] == "non_compliant" and y["overdue_4bd_8k_item105_filings"] == 3
    assert _one(d, "LATE-0")["status"] == "compliant"
    assert d["summary"]["total_overdue_8k_filings"] == 4


def test_10k_item1c_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("F365", {"last_10k_item1c_filing_date": _ago(365)}),
        ("F366", {"last_10k_item1c_filing_date": _ago(366)}),
        ("MISSING", {"last_10k_item1c_filing_date": None}),
        ("BAD", {"last_10k_item1c_filing_date": "2026-13-01"}),
    ]))
    assert _one(d, "F365")["status"] == "compliant" and _one(d, "F365")["stale_10k_item1c"] is False
    for k in ("F366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_10k_item1c"}, k
        assert x["findings"][0]["clause_ref"] == REF_10K
    assert _one(d, "MISSING")["item1c_filing_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "F366")["item1c_filing_age_days"] == 366
    assert d["summary"]["stale_10k_item1c_count"] == 3


def test_8k_tabletop_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_8k_tabletop_drill_date": _ago(180)}),
        ("D181", {"last_8k_tabletop_drill_date": _ago(181)}),
        ("MISSING", {"last_8k_tabletop_drill_date": None}),
        ("BAD", {"last_8k_tabletop_drill_date": "not-a-date"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_8k_drill"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_8k_drill"}, k
        assert x["findings"][0]["clause_ref"] == REF_8K
    assert _one(d, "MISSING")["tabletop_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["tabletop_drill_age_days"] == 181
    assert d["summary"]["stale_8k_drill_count"] == 3


def test_invalid_filer_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"filer_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_filer_tier"}
    assert x["findings"][0]["clause_ref"] == REF_10K
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_filer_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"filer_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"filer_tier": "Large-Accelerated"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_issuers"] == 6
    assert _one(d, "TIER-ALT")["filer_tier"] == "large_accelerated"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"materiality_committee_active": 0, "last_8k_tabletop_drill_date": None,
                   "last_10k_item1c_filing_date": None, "filer_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_materiality_committee", "stale_8k_drill", "stale_10k_item1c", "invalid_filer_tier"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"materiality_committee_active": None, "board_cyber_oversight_charter": None,
                   "ciso_expertise_disclosed": None, "third_party_vendor_risk_process": None,
                   "overdue_4bd_8k_item105_filings": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["materiality_committee_active"] == 1 and x["board_cyber_oversight_charter"] == 1
    assert x["ciso_expertise_disclosed"] == 1 and x["third_party_vendor_risk_process"] == 1
    assert x["overdue_4bd_8k_item105_filings"] == 0


def test_filer_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, filer_tier="large_accelerated")) == ["SEC-01", "SEC-02"]
    d = _get(client, filer_tier="accelerated")
    assert _keys(d) == ["SEC-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["filer_tier"] == "accelerated"
    assert _keys(_get(client, filer_tier="Large Accelerated")) == ["SEC-01", "SEC-02"]
    assert _get(client, filer_tier="smaller_reporting")["summary"]["total_issuers"] == 1
    assert _get(client, filer_tier="foreign_private_20f")["summary"]["total_issuers"] == 1
    assert _get(client, filer_tier="non_accelerated")["summary"]["total_issuers"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SEC-05", "SEC-06"]
    assert _keys(_get(client, status="at_risk")) == ["SEC-03", "SEC-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SEC-01", "SEC-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", filer_tier="smaller_reporting")["summary"]["total_issuers"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", filer_tier="tier_9")
    assert d["summary"]["total_issuers"] == 6
    assert d["filters"] == {"filer_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, materiality_committee_active=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_issuers"] == 0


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
        assert set(f) == {"code", "severity", "issuer_key", "issuer_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["issuer_key"] for f in d["findings"]} == {"SEC-03", "SEC-04", "SEC-05", "SEC-06"}
    assert d["findings"][0]["issuer_key"] == "SEC-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3010_govcon_sec_cyber_8k_10k_disclosure_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_sec_cyber_8k_10k_disclosure_audit)
    assert "FROM k_govcon_sec_cyber_8k_10k_disclosure_audits WHERE org_id = ?" in src
    assert "ensure_govcon_sec_cyber_8k_10k_disclosure_audits_table()" not in src
