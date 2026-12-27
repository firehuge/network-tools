"""Tests for v28.40 GovCon GSA MAS / GWAC Industrial Funding Fee (0.75% IFF), Price Reductions Clause (GSAR 552.238-81 PRC), Transactional Data Reporting (GSAR 552.238-80 TDR) & Basis-of-Award (BOA) Commercial-Sales-Practice Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2840_gsa_iff_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_gsa_mas_iff_prc_audits"

URL = "/api/v1/contracts/govcon-gsa-mas-iff-prc-audit"
OLD_URL = "/api/v1/contracts/govcon-gsa-mas-prc-iff-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_gsa_mas_iff_prc_audits"
COLUMNS = (
    "id", "org_id", "schedule_key", "contract_id", "vehicle_name", "vehicle_type", "tdr_enrolled",
    "quarterly_reportable_sales_usd", "iff_rate_pct", "iff_remitted_usd", "iff_remittance_overdue",
    "prc_boa_trigger_events", "prc_exposure_usd", "gsa_advantage_catalog_current", "last_ioa_cav_audit_date",
    "contract_ceiling_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_gsa_mas_iff_prc_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_vehicles", "compliant", "at_risk", "non_compliant", "tdr_enrolled_count", "iff_overdue_count",
    "iff_shortfall_count", "total_iff_shortfall_usd", "prc_trigger_vehicles", "total_prc_exposure_usd",
    "stale_catalog_count", "stale_ioa_cav_count", "total_contract_ceiling_usd", "at_risk_or_non_compliant_usd",
    "readiness_pct",
)
CLAUSE_REFS = ["GSAR 552.238-80", "GSAR 552.238-81", "GSAR 552.238-77"]
SEED_KEYS = ["GSA-01", "GSA-02", "GSA-03", "GSA-04", "GSA-05", "GSA-06"]
SEVERITY_SORTED = ["GSA-05", "GSA-06", "GSA-03", "GSA-04", "GSA-01", "GSA-02"]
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
    kcontracts.ensure_govcon_gsa_mas_iff_prc_audits_table()
    c.execute("DELETE FROM k_govcon_gsa_mas_iff_prc_audits")


def _row(c, key, **kw):
    # Default: healthy PRC-basis GSA MAS IT vehicle, 1,000,000 USD quarterly sales, 0.75% IFF of 7,500 USD
    # remitted in full, not overdue, no BOA triggers, catalog current, IOA CAV 30 days ago, 1,000,000 USD ceiling.
    row = dict(
        org_id=1, schedule_key=key, contract_id=None, vehicle_name="Test GSA Vehicle", vehicle_type="gsa_mas_it",
        tdr_enrolled=0, quarterly_reportable_sales_usd=1000000.0, iff_rate_pct=0.75, iff_remitted_usd=7500.0,
        iff_remittance_overdue=0, prc_boa_trigger_events=0, prc_exposure_usd=0.0, gsa_advantage_catalog_current=1,
        last_ioa_cav_audit_date=_ago(30), contract_ceiling_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["vehicles"] if x["schedule_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["schedule_key"] for x in d["vehicles"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2840_gsa_iff", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_gsa_mas_iff_prc_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_gsa_mas_iff_prc_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_gsa_mas_iff_prc_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        assert float(defaults["iff_rate_pct"]) == 0.75
        assert float(defaults["gsa_advantage_catalog_current"]) == 1.0
        for col in ("tdr_enrolled", "quarterly_reportable_sales_usd", "iff_remitted_usd", "iff_remittance_overdue",
                    "prc_boa_trigger_events", "prc_exposure_usd", "contract_ceiling_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "schedule_key", "vehicle_name", "vehicle_type"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_gsa_mas_iff_prc_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_gsa_mas_iff_prc_audits")
    kcontracts.ensure_govcon_gsa_mas_iff_prc_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_gsa_mas_iff_prc_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["vehicles"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_gsa_mas_iff_prc_audits_table()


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
    assert d["vehicles"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"vehicle_type": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "vehicles", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT schedule_key, vehicle_type, contract_ceiling_usd FROM k_govcon_gsa_mas_iff_prc_audits "
                         "WHERE org_id=1 ORDER BY schedule_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["gsa_mas_it", "oasis_plus", "gsa_mas_prof", "sewp_gwac", "gsa_mas_it", "ciosp_gwac"]
    assert sum(r[2] for r in rows) == 940000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_vehicles"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["tdr_enrolled_count"] == 2
    assert sm["iff_overdue_count"] == 1
    assert sm["iff_shortfall_count"] == 1
    assert sm["total_iff_shortfall_usd"] == 12500.0
    assert sm["prc_trigger_vehicles"] == 1
    assert sm["total_prc_exposure_usd"] == 420000.0
    assert sm["stale_catalog_count"] == 1
    assert sm["stale_ioa_cav_count"] == 1
    assert sm["total_contract_ceiling_usd"] == 940000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 510000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_gsa01_tdr_and_gsa02_prc_basis(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "GSA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["vehicle_type"] == "gsa_mas_it" and a["tdr_enrolled"] == 1
    assert a["quarterly_reportable_sales_usd"] == 12000000.0 and a["iff_rate_pct"] == 0.75
    assert a["expected_iff_usd"] == 90000.0 and a["iff_remitted_usd"] == 90000.0 and a["iff_shortfall_usd"] == 0.0
    assert a["ioa_cav_age_days"] == 180 and a["contract_ceiling_usd"] == 250000000.0
    b = _one(d, "GSA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["vehicle_type"] == "oasis_plus" and b["tdr_enrolled"] == 0
    assert b["expected_iff_usd"] == 60000.0 and b["iff_remitted_usd"] == 60000.0
    assert b["prc_boa_trigger_events"] == 0 and b["ioa_cav_age_days"] == 300
    assert b["contract_ceiling_usd"] == 180000000.0


def test_seeded_at_risk_gsa03_stale_catalog(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GSA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_catalog"}
    assert x["findings"][0]["clause_ref"] == "GSAR 552.238-77"
    assert x["vehicle_type"] == "gsa_mas_prof" and x["gsa_advantage_catalog_current"] == 0
    assert x["expected_iff_usd"] == 30000.0 and x["iff_shortfall_usd"] == 0.0
    assert x["ioa_cav_age_days"] == 200 and x["contract_ceiling_usd"] == 95000000.0


def test_seeded_at_risk_gsa04_sewp_stale_ioa_cav(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GSA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ioa_cav"}
    assert x["findings"][0]["clause_ref"] == "GSAR 552.238-80"
    assert x["vehicle_type"] == "sewp_gwac" and x["tdr_enrolled"] == 1
    assert x["iff_rate_pct"] == 0.34 and x["expected_iff_usd"] == 20400.0
    assert x["iff_remitted_usd"] == 20400.0 and x["iff_shortfall_usd"] == 0.0
    assert x["ioa_cav_age_days"] == 800 and x["contract_ceiling_usd"] == 140000000.0


def test_seeded_non_compliant_gsa05_iff_shortfall_and_overdue(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GSA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"iff_overdue", "iff_shortfall"}
    assert {f["clause_ref"] for f in x["findings"]} == {"GSAR 552.238-80"}
    assert x["expected_iff_usd"] == 75000.0 and x["iff_remitted_usd"] == 62500.0
    assert x["iff_shortfall_usd"] == 12500.0 and x["iff_remittance_overdue"] == 1
    assert x["stale_ioa_cav"] is False and x["contract_ceiling_usd"] == 160000000.0


def test_seeded_non_compliant_gsa06_prc_boa_triggers(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "GSA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"prc_trigger", "prc_exposure"}
    assert {f["clause_ref"] for f in x["findings"]} == {"GSAR 552.238-81"}
    assert x["vehicle_type"] == "ciosp_gwac" and x["tdr_enrolled"] == 0
    assert x["prc_boa_trigger_events"] == 3 and x["prc_exposure_usd"] == 420000.0
    assert x["expected_iff_usd"] == 37500.0 and x["iff_shortfall_usd"] == 0.0
    assert x["contract_ceiling_usd"] == 115000000.0


def test_iff_expected_math_uses_rate(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("RATE-075", {"quarterly_reportable_sales_usd": 2345678.9, "iff_remitted_usd": 17592.59}),
        ("RATE-034", {"quarterly_reportable_sales_usd": 6000000.0, "iff_rate_pct": 0.34, "iff_remitted_usd": 20400.0}),
        ("RATE-NULL", {"iff_rate_pct": None}),
    ]))
    a = _one(d, "RATE-075")
    assert a["expected_iff_usd"] == round(2345678.9 * 0.0075, 2) == 17592.59
    assert a["iff_shortfall_usd"] == 0.0 and a["status"] == "compliant"
    b = _one(d, "RATE-034")
    assert b["expected_iff_usd"] == 20400.0 and b["status"] == "compliant"
    c = _one(d, "RATE-NULL")
    assert c["iff_rate_pct"] == 0.75 and c["expected_iff_usd"] == 7500.0 and c["status"] == "compliant"


def test_iff_shortfall_tolerance_one_dollar(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("EXACT", {"iff_remitted_usd": 7500.0}),
        ("UNDER-1", {"iff_remitted_usd": 7499.0}),
        ("UNDER-101", {"iff_remitted_usd": 7498.99}),
        ("OVER", {"iff_remitted_usd": 8000.0}),
        ("NONE", {"iff_remitted_usd": 0.0}),
    ]))
    for k in ("EXACT", "UNDER-1", "OVER"):
        x = _one(d, k)
        assert x["status"] == "compliant" and x["iff_shortfall"] is False, k
    assert _one(d, "UNDER-1")["iff_shortfall_usd"] == 1.0
    assert _one(d, "OVER")["iff_shortfall_usd"] == 0.0
    y = _one(d, "UNDER-101")
    assert y["status"] == "non_compliant" and _codes(y) == {"iff_shortfall"}
    assert y["iff_shortfall_usd"] == 1.01
    z = _one(d, "NONE")
    assert z["status"] == "non_compliant" and z["iff_shortfall_usd"] == 7500.0
    assert d["summary"]["iff_shortfall_count"] == 2
    assert d["summary"]["total_iff_shortfall_usd"] == 7502.01


def test_iff_remittance_overdue_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("LATE", {"iff_remittance_overdue": 1}), ("ONTIME", {})]))
    x = _one(d, "LATE")
    assert x["status"] == "non_compliant" and _codes(x) == {"iff_overdue"}
    assert x["findings"][0]["clause_ref"] == "GSAR 552.238-80"
    assert _one(d, "ONTIME")["status"] == "compliant"
    assert d["summary"]["iff_overdue_count"] == 1


def test_prc_boa_triggers_apply_when_not_tdr_enrolled(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("PRC-TRIG", {"prc_boa_trigger_events": 2}),
        ("PRC-EXP", {"prc_exposure_usd": 1500.25}),
        ("PRC-OK", {}),
    ]))
    a = _one(d, "PRC-TRIG")
    assert a["status"] == "non_compliant" and _codes(a) == {"prc_trigger"}
    assert a["findings"][0]["clause_ref"] == "GSAR 552.238-81"
    b = _one(d, "PRC-EXP")
    assert b["status"] == "non_compliant" and _codes(b) == {"prc_exposure"}
    assert _one(d, "PRC-OK")["status"] == "compliant"
    assert d["summary"]["prc_trigger_vehicles"] == 2
    assert d["summary"]["total_prc_exposure_usd"] == 1500.25


def test_prc_boa_exempt_when_tdr_enrolled(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("TDR-PRC", {"tdr_enrolled": 1, "prc_boa_trigger_events": 4, "prc_exposure_usd": 99000.0}),
        ("PRC-BASIS", {"tdr_enrolled": 0, "prc_boa_trigger_events": 4, "prc_exposure_usd": 99000.0}),
    ]))
    a = _one(d, "TDR-PRC")
    assert a["status"] == "compliant" and a["findings"] == []
    assert a["prc_trigger"] is False and a["prc_exposure"] is False and a["prc_exempt_tdr"] is True
    b = _one(d, "PRC-BASIS")
    assert b["status"] == "non_compliant" and _codes(b) == {"prc_trigger", "prc_exposure"}
    assert d["summary"]["tdr_enrolled_count"] == 1
    assert d["summary"]["prc_trigger_vehicles"] == 1
    assert d["summary"]["total_prc_exposure_usd"] == 99000.0


def test_tdr_enrolled_still_owes_iff(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("TDR-SHORT", {"tdr_enrolled": 1, "iff_remitted_usd": 7000.0, "prc_boa_trigger_events": 1}),
    ]))
    x = _one(d, "TDR-SHORT")
    assert x["status"] == "non_compliant" and _codes(x) == {"iff_shortfall"}
    assert x["iff_shortfall_usd"] == 500.0


def test_stale_catalog_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("CAT-OLD", {"gsa_advantage_catalog_current": 0}), ("CAT-OK", {})]))
    x = _one(d, "CAT-OLD")
    assert x["status"] == "at_risk" and _codes(x) == {"stale_catalog"}
    assert x["findings"][0]["clause_ref"] == "GSAR 552.238-77"
    assert _one(d, "CAT-OK")["status"] == "compliant"
    assert d["summary"]["stale_catalog_count"] == 1


def test_ioa_cav_staleness_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D730", {"last_ioa_cav_audit_date": _ago(730)}),
        ("D731", {"last_ioa_cav_audit_date": _ago(731)}),
        ("MISSING", {"last_ioa_cav_audit_date": None}),
        ("BAD", {"last_ioa_cav_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "D730")["status"] == "compliant" and _one(d, "D730")["stale_ioa_cav"] is False
    for k in ("D731", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ioa_cav"}, k
        assert x["findings"][0]["clause_ref"] == "GSAR 552.238-80"
    assert _one(d, "MISSING")["ioa_cav_age_days"] is None
    assert d["summary"]["stale_ioa_cav_count"] == 3


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"iff_remittance_overdue": 1, "gsa_advantage_catalog_current": 0, "last_ioa_cav_audit_date": None}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"iff_overdue", "stale_catalog", "stale_ioa_cav"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_vehicle_type_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, vehicle_type="gsa_mas_it")
    assert sorted(_keys(d)) == ["GSA-01", "GSA-05"]
    assert d["summary"]["total_vehicles"] == 2 and d["filters"]["vehicle_type"] == "gsa_mas_it"
    assert d["summary"]["total_contract_ceiling_usd"] == 410000000.0
    assert _keys(_get(client, vehicle_type="oasis_plus")) == ["GSA-02"]
    assert _keys(_get(client, vehicle_type="sewp_gwac")) == ["GSA-04"]
    assert _keys(_get(client, vehicle_type="ciosp_gwac")) == ["GSA-06"]
    assert _keys(_get(client, vehicle_type="GSA-MAS-PROF")) == ["GSA-03"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["GSA-05", "GSA-06"]
    assert _keys(_get(client, status="at_risk")) == ["GSA-03", "GSA-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["GSA-01", "GSA-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", vehicle_type="gsa_mas_it")["summary"]["total_vehicles"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", vehicle_type="nope")
    assert d["summary"]["total_vehicles"] == 6
    assert d["filters"] == {"vehicle_type": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_ceiling_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_ceiling_usd=6000.0, iff_remittance_overdue=1)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_ceiling_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_vehicles"] == 0


def test_earlier_gsa_prc_iff_table_untouched(monkeypatch):
    with conn() as c:
        _reset(c)
        exists = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='k_govcon_gsa_mas_prc_iff_records'").fetchone()
        before = c.execute("SELECT COUNT(*) FROM k_govcon_gsa_mas_prc_iff_records").fetchone()[0] if exists else None
    _seed_demo_rows()
    with conn() as c:
        after = c.execute("SELECT COUNT(*) FROM k_govcon_gsa_mas_prc_iff_records").fetchone()[0] if exists else None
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
        assert set(f) == {"code", "severity", "schedule_key", "vehicle_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["schedule_key"] for f in d["findings"]} == {"GSA-03", "GSA-04", "GSA-05", "GSA-06"}
    assert d["findings"][0]["schedule_key"] == "GSA-05"
    assert set(CLAUSE_REFS) <= {f["clause_ref"] for f in d["findings"]}
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py",
                "tests/test_v2840_govcon_gsa_mas_iff_prc_audit.py"):
        src = (ROOT / rel).read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_gsa_mas_iff_prc_audit)
    assert "FROM k_govcon_gsa_mas_iff_prc_audits WHERE org_id = ?" in src
    assert "ensure_govcon_gsa_mas_iff_prc_audits_table()" not in src
