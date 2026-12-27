"""Tests for v27.00 GovCon Earned Value Management (EVM / EIA-748 / DFARS 252.234-7002 / FAR 52.234-4), Integrated Baseline Review (IBR), CPI / SPI Performance, EAC vs BAC Overrun, IPMDAR Monthly Reporting, Management Reserve (MR) & Over-Target Baseline (OTB) Auditor."""
import datetime as dt
import hashlib
import importlib.util
import os
import tempfile
import time
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2700_eia748_evm_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"

URL = "/api/v1/contracts/govcon-eia748-evm-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_eia748_evm_programs"
COLUMNS = (
    "id", "org_id", "contract_id", "evm_ref", "program_name", "contract_type", "bac_usd", "bcws_usd",
    "bcwp_usd", "acwp_usd", "eac_usd", "mgmt_reserve_pct", "dcma_evms_verified", "ibr_completed",
    "ipmdar_current_month_submitted", "unapproved_otb_flag", "notes", "created_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_eia748_evm_programs(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_programs", "compliant_count", "at_risk_count", "non_compliant_count", "total_bac_usd",
    "total_eac_usd", "portfolio_vac_usd", "portfolio_cpi", "portfolio_spi",
    "at_risk_or_non_compliant_bac_usd", "missing_dcma_evms_count", "unapproved_otb_count",
    "missed_ipmdar_count", "evm_readiness_pct",
)
CLAUSE_REFS = [
    "EIA-748 (32 Guidelines)", "DFARS 252.234-7002", "FAR 52.234-4", "DI-MGMT-81861 (IPMDAR)", "DoD EVMIG",
]
SEED_REFS = ["EVM-01", "EVM-02", "EVM-03", "EVM-04", "EVM-05", "EVM-06"]
SEVERITY_SORTED = ["EVM-04", "EVM-05", "EVM-06", "EVM-03", "EVM-01", "EVM-02"]


def _auth(monkeypatch, org=1):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": org, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    return seen


def _reset(c):
    kcontracts.ensure_govcon_eia748_evm_programs_table()
    c.execute("DELETE FROM k_govcon_eia748_evm_programs")


def _row(c, ref, **kw):
    # Default: healthy cost-plus-award-fee program with CPI 1.0, SPI 1.0, EAC equal to BAC.
    row = dict(
        org_id=1, contract_id=None, evm_ref=ref, program_name="Test EVM Program", contract_type="cpaf",
        bac_usd=10000000.0, bcws_usd=5000000.0, bcwp_usd=5000000.0, acwp_usd=5000000.0, eac_usd=10000000.0,
        mgmt_reserve_pct=8.0, dcma_evms_verified=1, ibr_completed=1, ipmdar_current_month_submitted=1,
        unapproved_otb_flag=0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, ref):
    return next(x for x in d["programs"] if x["evm_ref"] == ref)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _refs(d):
    return [x["evm_ref"] for x in d["programs"]]


def _seed_demo_rows():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2700_eia748_evm", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _S:
        pass

    s = _S()
    with conn() as c:
        s.db = c
        mod.seed_govcon_eia748_evm_programs(s, 1, {})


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
        info = c.execute("PRAGMA table_info(k_govcon_eia748_evm_programs)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_eia748_evm_programs)").fetchall() if r[2]]
        assert "ux_k_govcon_eia748_evm_programs_org_ref" in idx
        defaults = {r[1]: r[4] for r in info}
        assert "cpaf" in str(defaults["contract_type"])
        for col in ("bac_usd", "bcws_usd", "bcwp_usd", "acwp_usd", "eac_usd"):
            assert str(defaults[col]) == "0.0", col
        assert str(defaults["mgmt_reserve_pct"]) == "8.0"
        assert str(defaults["dcma_evms_verified"]) == "1"
        assert str(defaults["ibr_completed"]) == "1"
        assert str(defaults["ipmdar_current_month_submitted"]) == "1"
        assert str(defaults["unapproved_otb_flag"]) == "0"
        notnull = {r[1]: r[3] for r in info}
        assert notnull["org_id"] == 1 and notnull["evm_ref"] == 1 and notnull["program_name"] == 1
        assert notnull["contract_id"] == 0


def test_migrate_calls_ensure_and_ensure_creates_table():
    import inspect
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_eia748_evm_programs_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_eia748_evm_programs")
    kcontracts.ensure_govcon_eia748_evm_programs_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_creates_table_when_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_eia748_evm_programs")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["programs"] == []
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
    assert d["programs"] == [] and d["findings"] == []
    sm = d["summary"]
    for k in SUMMARY_KEYS:
        assert k in sm, k
    assert sm["total_programs"] == 0 and sm["compliant_count"] == 0
    assert sm["at_risk_count"] == 0 and sm["non_compliant_count"] == 0
    assert sm["total_bac_usd"] == 0.0 and sm["total_eac_usd"] == 0.0 and sm["portfolio_vac_usd"] == 0.0
    assert sm["portfolio_cpi"] == 1.0 and sm["portfolio_spi"] == 1.0
    assert sm["at_risk_or_non_compliant_bac_usd"] == 0.0
    assert sm["missing_dcma_evms_count"] == 0 and sm["unapproved_otb_count"] == 0
    assert sm["missed_ipmdar_count"] == 0
    assert sm["evm_readiness_pct"] == 100.0
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == dt.date.today().isoformat()
    assert d["org_id"] == 1
    assert d["filters"] == {"contract_type": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "programs", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_programs():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT evm_ref, contract_type, bac_usd FROM k_govcon_eia748_evm_programs "
                         "WHERE org_id=1 ORDER BY evm_ref").fetchall()
    assert [r[0] for r in rows] == SEED_REFS
    assert [r[1] for r in rows] == ["cpaf", "fpif", "cpif", "cpaf", "cpff", "cpif"]
    assert sum(r[2] for r in rows) == 600000000.0


def test_seed_function_called_from_main():
    if not SEED_PATH.exists():
        pytest.skip("scripts/seed_full_demo.py is not part of this tree")
    import inspect
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2700_main", SEED_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    params = list(inspect.signature(mod.seed_govcon_eia748_evm_programs).parameters)
    assert params == ["s", "org", "A"]
    assert "seed_govcon_eia748_evm_programs(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_summary_counts_and_portfolio_math(monkeypatch):
    d = _get(_seeded(monkeypatch))
    sm = d["summary"]
    assert sm["total_programs"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 1
    assert sm["non_compliant_count"] == 3
    assert sm["total_bac_usd"] == 600000000.0
    assert sm["total_eac_usd"] == 630000000.0
    assert sm["portfolio_vac_usd"] == -30000000.0
    assert sm["portfolio_cpi"] == round(259100000.0 / 274500000.0, 3) == 0.944
    assert sm["portfolio_spi"] == round(259100000.0 / 275000000.0, 3) == 0.942
    assert sm["at_risk_or_non_compliant_bac_usd"] == 405000000.0
    assert sm["missing_dcma_evms_count"] == 1
    assert sm["unapproved_otb_count"] == 1
    assert sm["missed_ipmdar_count"] == 1
    assert sm["evm_readiness_pct"] == 33.3


def test_seeded_programs_sorted_by_severity_then_ref(monkeypatch):
    d = _get(_seeded(monkeypatch))
    assert _refs(d) == SEVERITY_SORTED


def test_seeded_compliant_programs(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "EVM-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["contract_type"] == "cpaf" and a["bac_usd"] == 140000000.0
    assert a["cpi"] == 1.02 and a["spi"] == 1.02
    assert a["eac_usd"] == 138000000.0 and a["vac_usd"] == 2000000.0
    assert a["mgmt_reserve_pct"] == 9.0 and a["dcma_evms_verified"] == 1
    b = _one(d, "EVM-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["contract_type"] == "fpif" and b["bac_usd"] == 55000000.0
    assert b["cpi"] == 1.02 and b["spi"] == 1.0
    assert b["vac_usd"] == 1000000.0 and b["mgmt_reserve_pct"] == 7.5


def test_seeded_at_risk_evm03(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EVM-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"cpi_watch_below_095", "spi_watch_below_095", "management_reserve_below_5pct"}
    assert x["cpi"] == 0.93 and x["spi"] == 0.93
    assert x["eac_overrun_pct"] == 6.25 and x["vac_usd"] == -5000000.0
    assert x["mgmt_reserve_pct"] == 3.8 and x["contract_type"] == "cpif"
    assert all(f["severity"] == "medium" for f in x["findings"])


def test_seeded_non_compliant_evm04_cpi_spi_overrun_dcma(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EVM-04")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cpi_critical_below_090", "spi_critical_below_090", "eac_overrun_above_10pct",
                         "dcma_evms_verification_missing_100m"}
    assert x["cpi"] == 0.85 and x["spi"] == 0.85
    assert x["eac_overrun_pct"] == 15.0 and x["vac_usd"] == -24000000.0
    assert x["dcma_evms_verified"] == 0 and x["bac_usd"] == 160000000.0


def test_seeded_non_compliant_evm05_ibr_ipmdar(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EVM-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"ibr_not_completed", "ipmdar_monthly_submission_missed"}
    assert x["cpi"] == 0.96 and x["spi"] == 0.96
    assert x["ibr_completed"] == 0 and x["ipmdar_current_month_submitted"] == 0
    assert x["contract_type"] == "cpff"


def test_seeded_non_compliant_evm06_unapproved_otb(monkeypatch):
    d = _get(_seeded(monkeypatch))
    x = _one(d, "EVM-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unapproved_otb_rebaseline"}
    assert x["cpi"] == 0.97 and x["spi"] == 0.97
    assert x["unapproved_otb_flag"] == 1 and x["eac_overrun_pct"] == 2.5


def test_dcma_verification_threshold_100m(monkeypatch):
    client = _custom(monkeypatch, [
        ("DC-UNDER", {"bac_usd": 99999999.0, "eac_usd": 99999999.0, "bcws_usd": 1.0, "bcwp_usd": 1.0,
                      "acwp_usd": 1.0, "dcma_evms_verified": 0}),
        ("DC-EXACT", {"bac_usd": 100000000.0, "eac_usd": 100000000.0, "bcws_usd": 1.0, "bcwp_usd": 1.0,
                      "acwp_usd": 1.0, "dcma_evms_verified": 0}),
        ("DC-OK", {"bac_usd": 150000000.0, "eac_usd": 150000000.0, "bcws_usd": 1.0, "bcwp_usd": 1.0,
                   "acwp_usd": 1.0, "dcma_evms_verified": 1}),
    ])
    d = _get(client)
    assert _one(d, "DC-UNDER")["status"] == "compliant"
    assert _one(d, "DC-UNDER")["dcma_evms_verification_missing_100m"] is False
    assert _one(d, "DC-EXACT")["status"] == "non_compliant"
    assert _codes(_one(d, "DC-EXACT")) == {"dcma_evms_verification_missing_100m"}
    assert _one(d, "DC-OK")["status"] == "compliant"
    assert d["summary"]["missing_dcma_evms_count"] == 1


def test_cpi_spi_boundaries(monkeypatch):
    client = _custom(monkeypatch, [
        ("B-0899", {"bcwp_usd": 8990.0, "acwp_usd": 10000.0, "bcws_usd": 10000.0}),
        ("B-0900", {"bcwp_usd": 9000.0, "acwp_usd": 10000.0, "bcws_usd": 10000.0}),
        ("B-0949", {"bcwp_usd": 9490.0, "acwp_usd": 10000.0, "bcws_usd": 10000.0}),
        ("B-0950", {"bcwp_usd": 9500.0, "acwp_usd": 10000.0, "bcws_usd": 10000.0}),
    ])
    d = _get(client)
    assert _one(d, "B-0899")["status"] == "non_compliant"
    assert _codes(_one(d, "B-0899")) == {"cpi_critical_below_090", "spi_critical_below_090"}
    assert _one(d, "B-0900")["status"] == "at_risk"
    assert _codes(_one(d, "B-0900")) == {"cpi_watch_below_095", "spi_watch_below_095"}
    assert _codes(_one(d, "B-0949")) == {"cpi_watch_below_095", "spi_watch_below_095"}
    assert _one(d, "B-0950")["status"] == "compliant"


def test_zero_divisor_defaults_to_one(monkeypatch):
    client = _custom(monkeypatch, [
        ("Z-01", {"bcws_usd": 0.0, "bcwp_usd": 0.0, "acwp_usd": 0.0, "bac_usd": 0.0, "eac_usd": 5000.0}),
    ])
    d = _get(client)
    x = _one(d, "Z-01")
    assert x["cpi"] == 1.0 and x["spi"] == 1.0
    assert x["eac_overrun_pct"] == 0.0 and x["vac_usd"] == -5000.0
    assert x["status"] == "compliant"
    assert d["summary"]["portfolio_cpi"] == 1.0 and d["summary"]["portfolio_spi"] == 1.0


def test_overrun_and_reserve_boundaries(monkeypatch):
    client = _custom(monkeypatch, [
        ("OV-10", {"bac_usd": 1000000.0, "eac_usd": 1100000.0}),
        ("OV-1001", {"bac_usd": 1000000.0, "eac_usd": 1100100.0}),
        ("MR-50", {"mgmt_reserve_pct": 5.0}),
        ("MR-49", {"mgmt_reserve_pct": 4.9}),
    ])
    d = _get(client)
    assert _one(d, "OV-10")["eac_overrun_pct"] == 10.0
    assert _one(d, "OV-10")["status"] == "compliant"
    assert _one(d, "OV-1001")["status"] == "non_compliant"
    assert _codes(_one(d, "OV-1001")) == {"eac_overrun_above_10pct"}
    assert _one(d, "MR-50")["status"] == "compliant"
    assert _one(d, "MR-49")["status"] == "at_risk"
    assert _codes(_one(d, "MR-49")) == {"management_reserve_below_5pct"}


def test_filter_contract_type(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, contract_type="cpaf")
    assert _refs(d) == ["EVM-04", "EVM-01"]
    assert d["filters"]["contract_type"] == "cpaf"
    assert d["summary"]["total_programs"] == 2
    d = _get(client, contract_type="CPIF")
    assert _refs(d) == ["EVM-06", "EVM-03"]
    d = _get(client, contract_type="fpif")
    assert _refs(d) == ["EVM-02"]
    d = _get(client, contract_type="cpff")
    assert _refs(d) == ["EVM-05"]
    d = _get(client, contract_type="bogus")
    assert len(d["programs"]) == 6 and d["filters"]["contract_type"] is None


def test_filter_status(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, status="compliant")
    assert _refs(d) == ["EVM-01", "EVM-02"]
    assert d["summary"]["evm_readiness_pct"] == 100.0
    assert d["summary"]["at_risk_or_non_compliant_bac_usd"] == 0.0
    assert d["summary"]["total_bac_usd"] == 195000000.0
    d = _get(client, status="at_risk")
    assert _refs(d) == ["EVM-03"]
    d = _get(client, status="non_compliant")
    assert _refs(d) == ["EVM-04", "EVM-05", "EVM-06"]
    assert d["summary"]["at_risk_or_non_compliant_bac_usd"] == 325000000.0
    d = _get(client, status="non-compliant", contract_type="cpaf")
    assert _refs(d) == ["EVM-04"]
    assert d["filters"] == {"contract_type": "cpaf", "status": "non_compliant"}


def test_multi_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    with conn() as c:
        _row(c, "ORG2-01", org_id=2, bac_usd=500000.0, eac_usd=500000.0, unapproved_otb_flag=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert _refs(d) == ["ORG2-01"] and d["org_id"] == 2
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["total_bac_usd"] == 500000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert sorted(_refs(d)) == SEED_REFS
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["programs"] == []
    _auth(monkeypatch, org=None)
    assert _get(TestClient(fastapi_app))["programs"] == []


def test_scope_is_compliance_read(monkeypatch):
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_auth_required_and_wrong_scope_rejected():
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
                  (hashlib.sha256(b"v2700-evm-wrong-scope").hexdigest(), "v2700-test", 1, "assets:read",
                   time.time() + 3600))
    r = client.get(URL, headers={"Authorization": "Bearer not-a-real-token"})
    assert r.status_code == 401, r.text
    r = client.get(URL, headers={"Authorization": "Bearer v2700-evm-wrong-scope"})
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
    assert len(d["findings"]) == 10
    for f in d["findings"]:
        assert set(f) == {"code", "severity", "evm_ref", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["evm_ref"] for f in d["findings"]} == {"EVM-03", "EVM-04", "EVM-05", "EVM-06"}
    assert d["findings"][0]["evm_ref"] == "EVM-04"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_in_kcontracts():
    import re
    src = (ROOT / "app/p4/kcontracts.py").read_text()
    assert not re.search(r"#\s*nosec\b", src)
