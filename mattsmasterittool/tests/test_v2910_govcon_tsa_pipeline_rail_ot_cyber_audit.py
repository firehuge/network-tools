"""Tests for v29.10 GovCon TSA Pipeline (SD02E) & Freight/Passenger Rail (SD 1580/82-2022-01) Surface-Transport OT Cyber Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2910_tsa_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_tsa_pipeline_rail_ot_cyber_audits"

URL = "/api/v1/contracts/govcon-tsa-pipeline-rail-ot-cyber-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_tsa_pipeline_rail_ot_cyber_audits"
COLUMNS = (
    "id", "org_id", "transport_key", "contract_id", "corridor_name", "transport_mode",
    "cip_tsa_approved", "it_ot_dmz_enforced", "access_mfa_least_priv", "continuous_ot_monitoring",
    "last_cap_annual_audit_date", "unreported_cisa_24h_incidents", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_tsa_pipeline_rail_ot_cyber_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_corridors", "compliant", "at_risk", "non_compliant", "unapproved_cip_count",
    "unsegmented_it_ot_dmz_count", "missing_mfa_count", "missing_ot_monitoring_count", "stale_cap_audit_count",
    "total_unreported_cisa_24h_incidents", "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["TSA SD02E II", "TSA SD02E III.A", "TSA SD02E III.B", "TSA SD02E III.C", "TSA SD02E III.D",
               "TSA SD02E IV", "TSA SD 1580/82-2022-01"]
MODES = ["hazardous_pipeline", "natural_gas_pipeline", "freight_rail", "passenger_rail", "transit_signal"]
SEED_KEYS = ["TSA-01", "TSA-02", "TSA-03", "TSA-04", "TSA-05", "TSA-06"]
SEVERITY_SORTED = ["TSA-05", "TSA-06", "TSA-03", "TSA-04", "TSA-01", "TSA-02"]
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
    kcontracts.ensure_govcon_tsa_pipeline_rail_ot_cyber_audits_table()
    c.execute("DELETE FROM k_govcon_tsa_pipeline_rail_ot_cyber_audits")


def _row(c, key, **kw):
    # Default: healthy hazardous liquid pipeline corridor, TSA-approved CIP, IT/OT DMZ enforced, MFA and least
    # privilege enforced, continuous OT monitoring, CAP annual audit 30 days ago, no unreported incidents, 1,000,000 USD.
    row = dict(
        org_id=1, transport_key=key, contract_id=None, corridor_name="Test Surface Transport Corridor",
        transport_mode="hazardous_pipeline", cip_tsa_approved=1, it_ot_dmz_enforced=1,
        access_mfa_least_priv=1, continuous_ot_monitoring=1, last_cap_annual_audit_date=_ago(30),
        unreported_cisa_24h_incidents=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["corridors"] if x["transport_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["transport_key"] for x in d["corridors"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2910_tsa", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_tsa_pipeline_rail_ot_cyber_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_tsa_pipeline_rail_ot_cyber_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_tsa_pipeline_rail_ot_cyber_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("cip_tsa_approved", "it_ot_dmz_enforced", "access_mfa_least_priv", "continuous_ot_monitoring"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_cisa_24h_incidents"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "transport_key", "corridor_name", "transport_mode"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_tsa_pipeline_rail_ot_cyber_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_tsa_pipeline_rail_ot_cyber_audits")
    kcontracts.ensure_govcon_tsa_pipeline_rail_ot_cyber_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_tsa_pipeline_rail_ot_cyber_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["corridors"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_tsa_pipeline_rail_ot_cyber_audits_table()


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
    assert d["corridors"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"transport_mode": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "corridors", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT transport_key, transport_mode, contract_value_usd "
                         "FROM k_govcon_tsa_pipeline_rail_ot_cyber_audits WHERE org_id=1 ORDER BY transport_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["hazardous_pipeline", "freight_rail", "natural_gas_pipeline", "passenger_rail",
                                    "hazardous_pipeline", "transit_signal"]
    assert sum(r[2] for r in rows) == 660000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_corridors"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["unapproved_cip_count"] == 1
    assert sm["unsegmented_it_ot_dmz_count"] == 1
    assert sm["missing_mfa_count"] == 1
    assert sm["missing_ot_monitoring_count"] == 1
    assert sm["stale_cap_audit_count"] == 2
    assert sm["total_unreported_cisa_24h_incidents"] == 2
    assert sm["total_contract_value_usd"] == 660000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 385000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_tsa01_fuel_pipeline_and_tsa02_freight_rail(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "TSA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["transport_mode"] == "hazardous_pipeline" and a["cip_tsa_approved"] == 1
    assert a["cap_annual_audit_age_days"] == 100 and a["contract_value_usd"] == 155000000.0
    assert "Refined Fuel Pipeline" in a["corridor_name"]
    b = _one(d, "TSA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["transport_mode"] == "freight_rail" and b["cap_annual_audit_age_days"] == 145
    assert b["it_ot_dmz_enforced"] == 1 and b["contract_value_usd"] == 120000000.0
    assert "Freight Rail Dispatch" in b["corridor_name"]


def test_seeded_at_risk_tsa03_stale_cap_gas_trunkline(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TSA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cap_audit"}
    assert x["findings"][0]["clause_ref"] == "TSA SD02E IV"
    assert x["findings"][0]["severity"] == "medium"
    assert "405 days ago" in x["findings"][0]["message"]
    assert x["transport_mode"] == "natural_gas_pipeline"
    assert x["cap_annual_audit_age_days"] == 405 and x["stale_cap_audit"] is True
    assert "Natural Gas Trunkline" in x["corridor_name"]
    assert x["contract_value_usd"] == 90000000.0


def test_seeded_at_risk_tsa04_stale_cap_commuter_rail_ptc(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TSA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cap_audit"}
    assert x["findings"][0]["clause_ref"] == "TSA SD02E IV"
    assert x["transport_mode"] == "passenger_rail"
    assert x["cap_annual_audit_age_days"] == 390 and x["stale_cap_audit"] is True
    assert "PTC Signaling" in x["corridor_name"]
    assert x["contract_value_usd"] == 75000000.0


def test_seeded_non_compliant_tsa05_cip_and_dmz(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TSA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unapproved_cip", "unsegmented_it_ot_dmz"}
    assert {f["clause_ref"] for f in x["findings"]} == {"TSA SD02E III.A", "TSA SD02E III.B"}
    assert x["cip_tsa_approved"] == 0 and x["it_ot_dmz_enforced"] == 0
    assert x["access_mfa_least_priv"] == 1 and x["continuous_ot_monitoring"] == 1
    assert x["cap_annual_audit_age_days"] == 90 and x["contract_value_usd"] == 135000000.0
    assert "Crude Gathering SCADA" in x["corridor_name"]


def test_seeded_non_compliant_tsa06_mfa_monitoring_and_incidents(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TSA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_mfa", "missing_ot_monitoring", "unreported_cisa_24h_incidents"}
    assert {f["clause_ref"] for f in x["findings"]} == {"TSA SD02E III.C", "TSA SD02E III.D", "TSA SD02E II"}
    assert x["access_mfa_least_priv"] == 0 and x["continuous_ot_monitoring"] == 0
    assert x["unreported_cisa_24h_incidents"] == 2 and x["cip_tsa_approved"] == 1
    assert x["transport_mode"] == "transit_signal"
    assert x["cap_annual_audit_age_days"] == 110 and x["contract_value_usd"] == 85000000.0


def test_cip_not_approved_by_tsa_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CIP-BAD", {"cip_tsa_approved": 0}), ("CIP-OK", {})]))
    x = _one(d, "CIP-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unapproved_cip"}
    assert x["findings"][0]["clause_ref"] == "TSA SD02E III.A"
    assert x["findings"][0]["severity"] == "high"
    assert _one(d, "CIP-OK")["status"] == "compliant"
    assert d["summary"]["unapproved_cip_count"] == 1


def test_it_ot_dmz_not_enforced_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("DMZ-BAD", {"it_ot_dmz_enforced": 0, "transport_mode": "freight_rail"}),
                                   ("DMZ-OK", {})]))
    x = _one(d, "DMZ-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unsegmented_it_ot_dmz"}
    assert x["findings"][0]["clause_ref"] == "TSA SD02E III.B"
    assert "DMZ" in x["findings"][0]["message"]
    assert _one(d, "DMZ-OK")["status"] == "compliant"
    assert d["summary"]["unsegmented_it_ot_dmz_count"] == 1


def test_mfa_least_privilege_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MFA-BAD", {"access_mfa_least_priv": 0}), ("MFA-OK", {})]))
    x = _one(d, "MFA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_mfa"}
    assert x["findings"][0]["clause_ref"] == "TSA SD02E III.C"
    assert "least-privilege" in x["findings"][0]["message"]
    assert _one(d, "MFA-OK")["status"] == "compliant"
    assert d["summary"]["missing_mfa_count"] == 1


def test_continuous_ot_monitoring_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MON-BAD", {"continuous_ot_monitoring": 0, "transport_mode": "passenger_rail"}),
                                   ("MON-OK", {})]))
    x = _one(d, "MON-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_ot_monitoring"}
    assert x["findings"][0]["clause_ref"] == "TSA SD02E III.D"
    assert _one(d, "MON-OK")["status"] == "compliant"
    assert d["summary"]["missing_ot_monitoring_count"] == 1


def test_unreported_cisa_24h_incidents_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("INC-1", {"unreported_cisa_24h_incidents": 1}),
        ("INC-3", {"unreported_cisa_24h_incidents": 3, "transport_mode": "transit_signal"}),
        ("INC-0", {}),
    ]))
    x = _one(d, "INC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_cisa_24h_incidents"}
    assert "1 cyber incident(s)" in x["findings"][0]["message"]
    assert "24 hours" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "TSA SD02E II"
    assert _one(d, "INC-3")["status"] == "non_compliant"
    assert _one(d, "INC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_cisa_24h_incidents"] == 4


def test_cap_annual_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_cap_annual_audit_date": _ago(365)}),
        ("C366", {"last_cap_annual_audit_date": _ago(366)}),
        ("MISSING", {"last_cap_annual_audit_date": None}),
        ("BAD", {"last_cap_annual_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_cap_audit"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cap_audit"}, k
        assert x["findings"][0]["clause_ref"] == "TSA SD02E IV"
    assert _one(d, "MISSING")["cap_annual_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "C366")["cap_annual_audit_age_days"] == 366
    assert d["summary"]["stale_cap_audit_count"] == 3


def test_invalid_transport_mode_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("MODE-BAD", {"transport_mode": "air_cargo"}), ("MODE-OK", {})]))
    x = _one(d, "MODE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_transport_mode"}
    assert x["findings"][0]["clause_ref"] == "TSA SD 1580/82-2022-01"
    assert _one(d, "MODE-OK")["status"] == "compliant"


def test_all_recognized_transport_modes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"MODE-{i}", {"transport_mode": m}) for i, m in enumerate(MODES)]
                     + [("MODE-ALT", {"transport_mode": "Freight-Rail"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_corridors"] == 6
    assert _one(d, "MODE-ALT")["transport_mode"] == "freight_rail"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cip_tsa_approved": 0, "last_cap_annual_audit_date": None, "transport_mode": "pipeline_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unapproved_cip", "stale_cap_audit", "invalid_transport_mode"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"cip_tsa_approved": None, "it_ot_dmz_enforced": None, "access_mfa_least_priv": None,
                   "continuous_ot_monitoring": None, "unreported_cisa_24h_incidents": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["cip_tsa_approved"] == 1 and x["it_ot_dmz_enforced"] == 1
    assert x["access_mfa_least_priv"] == 1 and x["continuous_ot_monitoring"] == 1
    assert x["unreported_cisa_24h_incidents"] == 0


def test_transport_mode_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, transport_mode="hazardous_pipeline")
    assert sorted(_keys(d)) == ["TSA-01", "TSA-05"]
    assert d["summary"]["total_corridors"] == 2 and d["filters"]["transport_mode"] == "hazardous_pipeline"
    assert d["summary"]["total_contract_value_usd"] == 290000000.0
    assert _keys(_get(client, transport_mode="FREIGHT-RAIL")) == ["TSA-02"]
    assert _keys(_get(client, transport_mode="natural_gas_pipeline")) == ["TSA-03"]
    assert _keys(_get(client, transport_mode="passenger_rail")) == ["TSA-04"]
    assert _keys(_get(client, transport_mode="transit_signal")) == ["TSA-06"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["TSA-05", "TSA-06"]
    assert _keys(_get(client, status="at_risk")) == ["TSA-03", "TSA-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["TSA-01", "TSA-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", transport_mode="hazardous_pipeline")["summary"]["total_corridors"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", transport_mode="air_cargo")
    assert d["summary"]["total_corridors"] == 6
    assert d["filters"] == {"transport_mode": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, cip_tsa_approved=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_corridors"] == 0


def test_missing_org_claim_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"client_id": "test", "scopes": [scope]})
    d = _get(TestClient(fastapi_app))
    assert d["corridors"] == [] and d["summary"]["total_corridors"] == 0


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
        assert set(f) == {"code", "severity", "transport_key", "corridor_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["transport_key"] for f in d["findings"]} == {"TSA-03", "TSA-04", "TSA-05", "TSA-06"}
    assert d["findings"][0]["transport_key"] == "TSA-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2910_govcon_tsa_pipeline_rail_ot_cyber_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_tsa_pipeline_rail_ot_cyber_audit)
    assert "FROM k_govcon_tsa_pipeline_rail_ot_cyber_audits WHERE org_id = ?" in src
    assert "ensure_govcon_tsa_pipeline_rail_ot_cyber_audits_table()" not in src
