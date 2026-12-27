"""Tests for v28.50 GovCon FAA / EASA AS9100D, RTCA DO-178C (DAL A-E) & DO-326A / ED-202A Aerospace & Avionics Cyber Assurance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2850_avn_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_as9100d_do178c_aviation_audits"

URL = "/api/v1/contracts/govcon-as9100d-do178c-aviation-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_as9100d_do178c_aviation_audits"
COLUMNS = (
    "id", "org_id", "avionics_key", "contract_id", "system_name", "dal_level", "as9100d_cert_valid",
    "as9100d_surveillance_date", "do178c_mcdc_pct", "do326a_threat_assessment_done", "open_airworthiness_findings",
    "counterfeit_as5553_screened", "program_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_as9100d_do178c_aviation_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_systems", "compliant", "at_risk", "non_compliant", "dal_a_count", "invalid_as9100d_certs",
    "stale_surveillance_count", "mcdc_deficiency_count", "missing_do326a_count", "unscreened_as5553_count",
    "total_open_airworthiness_findings", "total_program_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["AS9100D", "RTCA DO-178C", "DO-326A / ED-202A", "SAE AS5553"]
SEED_KEYS = ["AVN-01", "AVN-02", "AVN-03", "AVN-04", "AVN-05", "AVN-06"]
SEVERITY_SORTED = ["AVN-05", "AVN-06", "AVN-03", "AVN-04", "AVN-01", "AVN-02"]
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
    kcontracts.ensure_govcon_as9100d_do178c_aviation_audits_table()
    c.execute("DELETE FROM k_govcon_as9100d_do178c_aviation_audits")


def _row(c, key, **kw):
    # Default: healthy DAL-A system, AS9100D valid, surveillance 30 days ago, MC/DC 100.0%, DO-326A done,
    # no open airworthiness findings, SAE AS5553 screened, 1,000,000 USD program value.
    row = dict(
        org_id=1, avionics_key=key, contract_id=None, system_name="Test Avionics System", dal_level="DAL-A",
        as9100d_cert_valid=1, as9100d_surveillance_date=_ago(30), do178c_mcdc_pct=100.0,
        do326a_threat_assessment_done=1, open_airworthiness_findings=0, counterfeit_as5553_screened=1,
        program_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["systems"] if x["avionics_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["avionics_key"] for x in d["systems"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2850_avn", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_as9100d_do178c_aviation_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_as9100d_do178c_aviation_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_as9100d_do178c_aviation_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        assert float(defaults["as9100d_cert_valid"]) == 1.0
        assert float(defaults["do178c_mcdc_pct"]) == 100.0
        assert float(defaults["do326a_threat_assessment_done"]) == 1.0
        assert float(defaults["counterfeit_as5553_screened"]) == 1.0
        assert float(defaults["open_airworthiness_findings"]) == 0.0
        assert float(defaults["program_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "avionics_key", "system_name", "dal_level"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_as9100d_do178c_aviation_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_as9100d_do178c_aviation_audits")
    kcontracts.ensure_govcon_as9100d_do178c_aviation_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_as9100d_do178c_aviation_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["systems"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_as9100d_do178c_aviation_audits_table()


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
    assert d["systems"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"dal_level": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "systems", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT avionics_key, dal_level, program_value_usd FROM k_govcon_as9100d_do178c_aviation_audits "
                         "WHERE org_id=1 ORDER BY avionics_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["DAL-A", "DAL-B", "DAL-B", "DAL-C", "DAL-A", "DAL-C"]
    assert sum(r[2] for r in rows) == 470000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_systems"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["dal_a_count"] == 2
    assert sm["invalid_as9100d_certs"] == 1
    assert sm["stale_surveillance_count"] == 1
    assert sm["mcdc_deficiency_count"] == 2
    assert sm["missing_do326a_count"] == 2
    assert sm["unscreened_as5553_count"] == 1
    assert sm["total_open_airworthiness_findings"] == 3
    assert sm["total_program_value_usd"] == 470000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 240000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_avn01_dal_a_and_avn02_dal_b(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "AVN-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["dal_level"] == "DAL-A" and a["as9100d_cert_valid"] == 1
    assert a["do178c_mcdc_pct"] == 100.0 and a["do326a_threat_assessment_done"] == 1
    assert a["surveillance_age_days"] == 60 and a["program_value_usd"] == 145000000.0
    assert "Primary Flight Control Computer" in a["system_name"]
    b = _one(d, "AVN-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["dal_level"] == "DAL-B" and b["do178c_mcdc_pct"] == 98.5
    assert b["mcdc_deficiency"] is False and b["surveillance_age_days"] == 90
    assert b["program_value_usd"] == 85000000.0


def test_seeded_at_risk_avn03_stale_surveillance_and_dal_b_mcdc(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AVN-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_surveillance", "dal_b_mcdc_below_95"}
    assert {f["clause_ref"] for f in x["findings"]} == {"AS9100D", "RTCA DO-178C"}
    assert x["dal_level"] == "DAL-B" and x["do178c_mcdc_pct"] == 91.0
    assert x["surveillance_age_days"] == 400 and x["stale_surveillance"] is True
    assert x["mcdc_deficiency"] is True and x["program_value_usd"] == 52000000.0


def test_seeded_at_risk_avn04_dal_c_missing_do326a(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AVN-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"missing_do326a"}
    assert x["findings"][0]["clause_ref"] == "DO-326A / ED-202A"
    assert x["findings"][0]["severity"] == "medium"
    assert x["dal_level"] == "DAL-C" and x["do326a_threat_assessment_done"] == 0
    assert x["do178c_mcdc_pct"] == 88.0 and x["mcdc_deficiency"] is False
    assert x["surveillance_age_days"] == 120 and x["program_value_usd"] == 38000000.0


def test_seeded_non_compliant_avn05_dal_a_mcdc_do326a_and_open_findings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AVN-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dal_a_mcdc_below_100", "missing_do326a", "open_airworthiness_findings"}
    assert {f["clause_ref"] for f in x["findings"]} == {"RTCA DO-178C", "DO-326A / ED-202A", "AS9100D"}
    assert x["dal_level"] == "DAL-A" and x["do178c_mcdc_pct"] == 96.4
    assert x["do326a_threat_assessment_done"] == 0 and x["open_airworthiness_findings"] == 2
    assert x["surveillance_age_days"] == 50 and x["program_value_usd"] == 110000000.0


def test_seeded_non_compliant_avn06_invalid_cert_as5553_and_open_finding(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "AVN-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"invalid_as9100d_cert", "unscreened_as5553", "open_airworthiness_findings"}
    assert {f["clause_ref"] for f in x["findings"]} == {"AS9100D", "SAE AS5553"}
    assert x["dal_level"] == "DAL-C" and x["as9100d_cert_valid"] == 0
    assert x["counterfeit_as5553_screened"] == 0 and x["open_airworthiness_findings"] == 1
    assert x["do178c_mcdc_pct"] == 92.0 and x["mcdc_deficiency"] is False
    assert x["surveillance_age_days"] == 80 and x["program_value_usd"] == 40000000.0


def test_dal_a_requires_full_mcdc(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A-FULL", {"dal_level": "DAL-A", "do178c_mcdc_pct": 100.0}),
        ("A-LOW", {"dal_level": "DAL-A", "do178c_mcdc_pct": 99.9}),
        ("A-SPELL", {"dal_level": "dal_a", "do178c_mcdc_pct": 96.4}),
    ]))
    assert _one(d, "A-FULL")["status"] == "compliant"
    x = _one(d, "A-LOW")
    assert x["status"] == "non_compliant" and _codes(x) == {"dal_a_mcdc_below_100"}
    assert x["findings"][0]["clause_ref"] == "RTCA DO-178C"
    y = _one(d, "A-SPELL")
    assert y["dal_level"] == "DAL-A" and y["status"] == "non_compliant"
    assert d["summary"]["mcdc_deficiency_count"] == 2 and d["summary"]["dal_a_count"] == 3


def test_dal_b_mcdc_95_boundary_is_at_risk_below(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B-95", {"dal_level": "DAL-B", "do178c_mcdc_pct": 95.0}),
        ("B-949", {"dal_level": "DAL-B", "do178c_mcdc_pct": 94.9}),
        ("B-985", {"dal_level": "DAL-B", "do178c_mcdc_pct": 98.5}),
        ("B-LOW-A-RULE", {"dal_level": "DAL-B", "do178c_mcdc_pct": 99.0}),
    ]))
    assert _one(d, "B-95")["status"] == "compliant"
    assert _one(d, "B-985")["status"] == "compliant"
    assert _one(d, "B-LOW-A-RULE")["status"] == "compliant"
    x = _one(d, "B-949")
    assert x["status"] == "at_risk" and _codes(x) == {"dal_b_mcdc_below_95"}
    assert x["findings"][0]["severity"] == "medium"
    assert d["summary"]["mcdc_deficiency_count"] == 1


def test_dal_c_d_e_mcdc_below_thresholds_not_a_deficiency(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C-LOW", {"dal_level": "DAL-C", "do178c_mcdc_pct": 80.0}),
        ("D-LOW", {"dal_level": "DAL-D", "do178c_mcdc_pct": 50.0}),
        ("E-LOW", {"dal_level": "DAL-E", "do178c_mcdc_pct": 10.0}),
    ]))
    for k in ("C-LOW", "D-LOW", "E-LOW"):
        x = _one(d, k)
        assert x["status"] == "compliant" and x["findings"] == [], k
        assert x["mcdc_deficiency"] is False
    assert d["summary"]["mcdc_deficiency_count"] == 0
    assert d["summary"]["readiness_pct"] == 100.0


def test_do326a_missing_high_dal_non_compliant_lower_dal_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("TA-A", {"dal_level": "DAL-A", "do326a_threat_assessment_done": 0}),
        ("TA-B", {"dal_level": "DAL-B", "do326a_threat_assessment_done": 0}),
        ("TA-C", {"dal_level": "DAL-C", "do326a_threat_assessment_done": 0}),
        ("TA-D", {"dal_level": "DAL-D", "do326a_threat_assessment_done": 0}),
        ("TA-E", {"dal_level": "DAL-E", "do326a_threat_assessment_done": 0}),
        ("TA-OK", {"dal_level": "DAL-A"}),
    ]))
    for k in ("TA-A", "TA-B"):
        x = _one(d, k)
        assert x["status"] == "non_compliant" and _codes(x) == {"missing_do326a"}, k
        assert x["findings"][0]["severity"] == "high"
        assert x["findings"][0]["clause_ref"] == "DO-326A / ED-202A"
    for k in ("TA-C", "TA-D", "TA-E"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"missing_do326a"}, k
        assert x["findings"][0]["severity"] == "medium"
    assert _one(d, "TA-OK")["status"] == "compliant"
    assert d["summary"]["missing_do326a_count"] == 5
    assert d["summary"]["non_compliant"] == 2 and d["summary"]["at_risk"] == 3


def test_invalid_as9100d_cert_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CERT-BAD", {"as9100d_cert_valid": 0}), ("CERT-OK", {})]))
    x = _one(d, "CERT-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"invalid_as9100d_cert"}
    assert x["findings"][0]["clause_ref"] == "AS9100D"
    assert _one(d, "CERT-OK")["status"] == "compliant"
    assert d["summary"]["invalid_as9100d_certs"] == 1


def test_unscreened_as5553_counterfeit_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("PARTS-BAD", {"counterfeit_as5553_screened": 0, "dal_level": "DAL-E"}),
        ("PARTS-OK", {}),
    ]))
    x = _one(d, "PARTS-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unscreened_as5553"}
    assert x["findings"][0]["clause_ref"] == "SAE AS5553"
    assert _one(d, "PARTS-OK")["status"] == "compliant"
    assert d["summary"]["unscreened_as5553_count"] == 1


def test_open_airworthiness_findings_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("OPEN-1", {"open_airworthiness_findings": 1, "dal_level": "DAL-D"}),
        ("OPEN-3", {"open_airworthiness_findings": 3}),
        ("OPEN-0", {}),
    ]))
    x = _one(d, "OPEN-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_airworthiness_findings"}
    assert "1 open airworthiness finding" in x["findings"][0]["message"]
    assert _one(d, "OPEN-3")["status"] == "non_compliant"
    assert _one(d, "OPEN-0")["status"] == "compliant"
    assert d["summary"]["total_open_airworthiness_findings"] == 4


def test_surveillance_staleness_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D365", {"as9100d_surveillance_date": _ago(365)}),
        ("D366", {"as9100d_surveillance_date": _ago(366)}),
        ("MISSING", {"as9100d_surveillance_date": None}),
        ("BAD", {"as9100d_surveillance_date": "not-a-date"}),
    ]))
    assert _one(d, "D365")["status"] == "compliant" and _one(d, "D365")["stale_surveillance"] is False
    for k in ("D366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_surveillance"}, k
        assert x["findings"][0]["clause_ref"] == "AS9100D"
    assert _one(d, "MISSING")["surveillance_age_days"] is None
    assert _one(d, "D366")["surveillance_age_days"] == 366
    assert d["summary"]["stale_surveillance_count"] == 3


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"dal_level": "DAL-B", "do178c_mcdc_pct": 90.0, "as9100d_surveillance_date": None,
                   "as9100d_cert_valid": 0}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"invalid_as9100d_cert", "dal_b_mcdc_below_95", "stale_surveillance"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"as9100d_cert_valid": None, "do178c_mcdc_pct": None, "do326a_threat_assessment_done": None,
                   "counterfeit_as5553_screened": None, "open_airworthiness_findings": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["do178c_mcdc_pct"] == 100.0 and x["as9100d_cert_valid"] == 1
    assert x["do326a_threat_assessment_done"] == 1 and x["counterfeit_as5553_screened"] == 1


def test_dal_level_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, dal_level="DAL-A")
    assert sorted(_keys(d)) == ["AVN-01", "AVN-05"]
    assert d["summary"]["total_systems"] == 2 and d["filters"]["dal_level"] == "DAL-A"
    assert d["summary"]["total_program_value_usd"] == 255000000.0
    assert sorted(_keys(_get(client, dal_level="DAL-B"))) == ["AVN-02", "AVN-03"]
    assert sorted(_keys(_get(client, dal_level="dal_c"))) == ["AVN-04", "AVN-06"]
    assert _get(client, dal_level="DAL-E")["summary"]["total_systems"] == 0


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["AVN-05", "AVN-06"]
    assert _keys(_get(client, status="at_risk")) == ["AVN-03", "AVN-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["AVN-01", "AVN-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", dal_level="DAL-A")["summary"]["total_systems"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", dal_level="DAL-Z")
    assert d["summary"]["total_systems"] == 6
    assert d["filters"] == {"dal_level": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, program_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, program_value_usd=6000.0, as9100d_cert_valid=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_program_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_systems"] == 0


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
        assert set(f) == {"code", "severity", "avionics_key", "system_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["avionics_key"] for f in d["findings"]} == {"AVN-03", "AVN-04", "AVN-05", "AVN-06"}
    assert d["findings"][0]["avionics_key"] == "AVN-05"
    assert set(CLAUSE_REFS) <= {f["clause_ref"] for f in d["findings"]}
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2850_govcon_as9100d_do178c_aviation_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_as9100d_do178c_aviation_audit)
    assert "FROM k_govcon_as9100d_do178c_aviation_audits WHERE org_id = ?" in src
    assert "ensure_govcon_as9100d_do178c_aviation_audits_table()" not in src
