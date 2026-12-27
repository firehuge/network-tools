"""Tests for v28.90 GovCon NERC CIP (CIP-002 through CIP-014) Bulk Electric System (BES) & Energy Utility Contract Cyber Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2890_nerc_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nerc_cip_bes_energy_audits"

URL = "/api/v1/contracts/govcon-nerc-cip-bes-energy-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nerc_cip_bes_energy_audits"
COLUMNS = (
    "id", "org_id", "bes_key", "contract_id", "site_name", "bes_impact_rating", "esp_segmented",
    "patch_eval_within_35d", "baseline_change_tracked", "scrm_plan_active", "last_eisac_drill_date",
    "unreported_eisac_incidents", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nerc_cip_bes_energy_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_sites", "compliant", "at_risk", "non_compliant", "unsegmented_esp_count", "overdue_35d_patch_count",
    "untracked_baseline_count", "missing_scrm_count", "stale_eisac_drill_count", "total_unreported_eisac_incidents",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["CIP-002-5.1a", "CIP-005-7", "CIP-007-6", "CIP-008-6", "CIP-010-4", "CIP-013-2"]
SEED_KEYS = ["CIP-01", "CIP-02", "CIP-03", "CIP-04", "CIP-05", "CIP-06"]
SEVERITY_SORTED = ["CIP-05", "CIP-06", "CIP-03", "CIP-04", "CIP-01", "CIP-02"]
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
    kcontracts.ensure_govcon_nerc_cip_bes_energy_audits_table()
    c.execute("DELETE FROM k_govcon_nerc_cip_bes_energy_audits")


def _row(c, key, **kw):
    # Default: healthy high impact BES site, ESP segmented, 35-day patch assessment current, baseline tracked,
    # SCRM plan active, E-ISAC drill 30 days ago, no unreported incidents, 1,000,000 USD contract value.
    row = dict(
        org_id=1, bes_key=key, contract_id=None, site_name="Test BES Substation", bes_impact_rating="high",
        esp_segmented=1, patch_eval_within_35d=1, baseline_change_tracked=1, scrm_plan_active=1,
        last_eisac_drill_date=_ago(30), unreported_eisac_incidents=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["sites"] if x["bes_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["bes_key"] for x in d["sites"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2890_nerc", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nerc_cip_bes_energy_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nerc_cip_bes_energy_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nerc_cip_bes_energy_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("esp_segmented", "patch_eval_within_35d", "baseline_change_tracked", "scrm_plan_active"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_eisac_incidents"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "bes_key", "site_name", "bes_impact_rating"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nerc_cip_bes_energy_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nerc_cip_bes_energy_audits")
    kcontracts.ensure_govcon_nerc_cip_bes_energy_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nerc_cip_bes_energy_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["sites"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nerc_cip_bes_energy_audits_table()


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
    assert d["sites"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"bes_impact_rating": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "sites", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT bes_key, bes_impact_rating, contract_value_usd FROM k_govcon_nerc_cip_bes_energy_audits "
                         "WHERE org_id=1 ORDER BY bes_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["high", "medium", "medium", "low", "high", "high"]
    assert sum(r[2] for r in rows) == 640000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_sites"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["unsegmented_esp_count"] == 1
    assert sm["overdue_35d_patch_count"] == 1
    assert sm["untracked_baseline_count"] == 1
    assert sm["missing_scrm_count"] == 2
    assert sm["stale_eisac_drill_count"] == 1
    assert sm["total_unreported_eisac_incidents"] == 1
    assert sm["total_contract_value_usd"] == 640000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 385000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_cip01_control_center_and_cip02_microgrid(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "CIP-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["bes_impact_rating"] == "high" and a["esp_segmented"] == 1
    assert a["eisac_drill_age_days"] == 90 and a["contract_value_usd"] == 160000000.0
    assert "Regional Transmission Control Center" in a["site_name"]
    b = _one(d, "CIP-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["bes_impact_rating"] == "medium" and b["eisac_drill_age_days"] == 140
    assert b["scrm_plan_active"] == 1 and b["contract_value_usd"] == 95000000.0
    assert "Microgrid" in b["site_name"]


def test_seeded_at_risk_cip03_stale_eisac_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIP-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_eisac_drill"}
    assert x["findings"][0]["clause_ref"] == "CIP-008-6"
    assert x["findings"][0]["severity"] == "medium"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["eisac_drill_age_days"] == 410 and x["stale_eisac_drill"] is True
    assert x["contract_value_usd"] == 85000000.0


def test_seeded_at_risk_cip04_low_impact_missing_scrm(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIP-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"missing_scrm"}
    assert x["findings"][0]["clause_ref"] == "CIP-013-2"
    assert x["findings"][0]["severity"] == "medium"
    assert x["bes_impact_rating"] == "low" and x["scrm_plan_active"] == 0
    assert x["eisac_drill_age_days"] == 120 and x["stale_eisac_drill"] is False
    assert x["contract_value_usd"] == 45000000.0


def test_seeded_non_compliant_cip05_unsegmented_esp_and_overdue_patch(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIP-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unsegmented_esp", "overdue_35d_patch"}
    assert {f["clause_ref"] for f in x["findings"]} == {"CIP-005-7", "CIP-007-6"}
    assert x["esp_segmented"] == 0 and x["patch_eval_within_35d"] == 0
    assert x["baseline_change_tracked"] == 1 and x["scrm_plan_active"] == 1
    assert x["eisac_drill_age_days"] == 100 and x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_cip06_baseline_scrm_and_unreported_incident(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "CIP-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"untracked_baseline", "missing_scrm", "unreported_eisac_incidents"}
    assert {f["clause_ref"] for f in x["findings"]} == {"CIP-010-4", "CIP-013-2", "CIP-008-6"}
    assert x["baseline_change_tracked"] == 0 and x["scrm_plan_active"] == 0
    assert x["unreported_eisac_incidents"] == 1
    assert x["eisac_drill_age_days"] == 80 and x["contract_value_usd"] == 115000000.0


def test_unsegmented_esp_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("ESP-BAD", {"esp_segmented": 0}), ("ESP-OK", {})]))
    x = _one(d, "ESP-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unsegmented_esp"}
    assert x["findings"][0]["clause_ref"] == "CIP-005-7"
    assert x["findings"][0]["severity"] == "high"
    assert _one(d, "ESP-OK")["status"] == "compliant"
    assert d["summary"]["unsegmented_esp_count"] == 1


def test_overdue_35d_patch_assessment_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("PATCH-BAD", {"patch_eval_within_35d": 0}), ("PATCH-OK", {})]))
    x = _one(d, "PATCH-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"overdue_35d_patch"}
    assert x["findings"][0]["clause_ref"] == "CIP-007-6"
    assert "35 days" in x["findings"][0]["message"]
    assert _one(d, "PATCH-OK")["status"] == "compliant"
    assert d["summary"]["overdue_35d_patch_count"] == 1


def test_untracked_cip010_baseline_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("BASE-BAD", {"baseline_change_tracked": 0, "bes_impact_rating": "low"}),
        ("BASE-OK", {}),
    ]))
    x = _one(d, "BASE-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"untracked_baseline"}
    assert x["findings"][0]["clause_ref"] == "CIP-010-4"
    assert _one(d, "BASE-OK")["status"] == "compliant"
    assert d["summary"]["untracked_baseline_count"] == 1


def test_cip013_scrm_high_medium_vs_low_distinction(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("SCRM-HIGH", {"scrm_plan_active": 0, "bes_impact_rating": "high"}),
        ("SCRM-MED", {"scrm_plan_active": 0, "bes_impact_rating": "Medium"}),
        ("SCRM-LOW", {"scrm_plan_active": 0, "bes_impact_rating": "low"}),
        ("SCRM-OK", {}),
    ]))
    for k in ("SCRM-HIGH", "SCRM-MED"):
        x = _one(d, k)
        assert x["status"] == "non_compliant" and _codes(x) == {"missing_scrm"}, k
        assert x["findings"][0]["severity"] == "high"
        assert x["findings"][0]["clause_ref"] == "CIP-013-2"
    low = _one(d, "SCRM-LOW")
    assert low["status"] == "at_risk" and _codes(low) == {"missing_scrm"}
    assert low["findings"][0]["severity"] == "medium"
    assert _one(d, "SCRM-OK")["status"] == "compliant"
    assert d["summary"]["missing_scrm_count"] == 3
    assert d["summary"]["non_compliant"] == 2 and d["summary"]["at_risk"] == 1


def test_unreported_eisac_incidents_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("EISAC-1", {"unreported_eisac_incidents": 1}),
        ("EISAC-3", {"unreported_eisac_incidents": 3, "bes_impact_rating": "low"}),
        ("EISAC-0", {}),
    ]))
    x = _one(d, "EISAC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_eisac_incidents"}
    assert "1 reportable cyber incident(s)" in x["findings"][0]["message"]
    assert "E-ISAC" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CIP-008-6"
    assert _one(d, "EISAC-3")["status"] == "non_compliant"
    assert _one(d, "EISAC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_eisac_incidents"] == 4


def test_eisac_drill_staleness_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D365", {"last_eisac_drill_date": _ago(365)}),
        ("D366", {"last_eisac_drill_date": _ago(366)}),
        ("MISSING", {"last_eisac_drill_date": None}),
        ("BAD", {"last_eisac_drill_date": "not-a-date"}),
    ]))
    assert _one(d, "D365")["status"] == "compliant" and _one(d, "D365")["stale_eisac_drill"] is False
    for k in ("D366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_eisac_drill"}, k
        assert x["findings"][0]["clause_ref"] == "CIP-008-6"
    assert _one(d, "MISSING")["eisac_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D366")["eisac_drill_age_days"] == 366
    assert d["summary"]["stale_eisac_drill_count"] == 3


def test_invalid_impact_rating_at_risk_cites_cip002(monkeypatch):
    d = _get(_custom(monkeypatch, [("RATE-BAD", {"bes_impact_rating": "unknown"}), ("RATE-OK", {})]))
    x = _one(d, "RATE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_impact_rating"}
    assert x["findings"][0]["clause_ref"] == "CIP-002-5.1a"
    assert _one(d, "RATE-OK")["status"] == "compliant"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"esp_segmented": 0, "last_eisac_drill_date": None, "scrm_plan_active": 0,
                   "bes_impact_rating": "low"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unsegmented_esp", "stale_eisac_drill", "missing_scrm"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"esp_segmented": None, "patch_eval_within_35d": None, "baseline_change_tracked": None,
                   "scrm_plan_active": None, "unreported_eisac_incidents": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["esp_segmented"] == 1 and x["patch_eval_within_35d"] == 1
    assert x["baseline_change_tracked"] == 1 and x["scrm_plan_active"] == 1
    assert x["unreported_eisac_incidents"] == 0


def test_bes_impact_rating_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, bes_impact_rating="high")
    assert sorted(_keys(d)) == ["CIP-01", "CIP-05", "CIP-06"]
    assert d["summary"]["total_sites"] == 3 and d["filters"]["bes_impact_rating"] == "high"
    assert d["summary"]["total_contract_value_usd"] == 415000000.0
    assert sorted(_keys(_get(client, bes_impact_rating="MEDIUM"))) == ["CIP-02", "CIP-03"]
    assert _keys(_get(client, bes_impact_rating="low")) == ["CIP-04"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["CIP-05", "CIP-06"]
    assert _keys(_get(client, status="at_risk")) == ["CIP-03", "CIP-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["CIP-01", "CIP-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", bes_impact_rating="high")["summary"]["total_sites"] == 2


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", bes_impact_rating="critical")
    assert d["summary"]["total_sites"] == 6
    assert d["filters"] == {"bes_impact_rating": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, esp_segmented=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_sites"] == 0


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
        assert set(f) == {"code", "severity", "bes_key", "site_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["bes_key"] for f in d["findings"]} == {"CIP-03", "CIP-04", "CIP-05", "CIP-06"}
    assert d["findings"][0]["bes_key"] == "CIP-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2890_govcon_nerc_cip_bes_energy_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nerc_cip_bes_energy_audit)
    assert "FROM k_govcon_nerc_cip_bes_energy_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nerc_cip_bes_energy_audits_table()" not in src
