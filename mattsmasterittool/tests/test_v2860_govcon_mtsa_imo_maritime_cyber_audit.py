"""Tests for v28.60 GovCon USCG MTSA (33 CFR Part 101 Subpart F / Part 105) & IMO MSC.428(98) Maritime & Port Facility Cyber-Risk Management Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2860_mrt_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_mtsa_imo_maritime_cyber_audits"

URL = "/api/v1/contracts/govcon-mtsa-imo-maritime-cyber-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_mtsa_imo_maritime_cyber_audits"
COLUMNS = (
    "id", "org_id", "maritime_key", "contract_id", "facility_or_vessel_name", "asset_class", "cyso_designated",
    "cyber_plan_uscg_approved", "it_ot_segmented", "mfa_enforced_privileged", "last_cyber_drill_date",
    "imo_sms_cyber_integrated", "unreported_cyber_incidents", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_mtsa_imo_maritime_cyber_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_assets", "compliant", "at_risk", "non_compliant", "missing_cyso_count", "unapproved_cyber_plan_count",
    "unsegmented_it_ot_count", "missing_mfa_count", "stale_drill_count", "missing_imo_sms_count",
    "total_unreported_incidents", "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["33 CFR 101.620", "33 CFR 101.630", "33 CFR 101.635", "33 CFR 101.650", "IMO MSC.428(98)"]
SEED_KEYS = ["MRT-01", "MRT-02", "MRT-03", "MRT-04", "MRT-05", "MRT-06"]
SEVERITY_SORTED = ["MRT-05", "MRT-06", "MRT-03", "MRT-04", "MRT-01", "MRT-02"]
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
    kcontracts.ensure_govcon_mtsa_imo_maritime_cyber_audits_table()
    c.execute("DELETE FROM k_govcon_mtsa_imo_maritime_cyber_audits")


def _row(c, key, **kw):
    # Default: healthy MTSA port facility, CySO designated, USCG plan approved, IT/OT segmented, privileged MFA,
    # drill 30 days ago, IMO SMS integrated, no unreported incidents, 1,000,000 USD contract value.
    row = dict(
        org_id=1, maritime_key=key, contract_id=None, facility_or_vessel_name="Test Port Facility",
        asset_class="mtsa_port_facility", cyso_designated=1, cyber_plan_uscg_approved=1, it_ot_segmented=1,
        mfa_enforced_privileged=1, last_cyber_drill_date=_ago(30), imo_sms_cyber_integrated=1,
        unreported_cyber_incidents=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["assets"] if x["maritime_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["maritime_key"] for x in d["assets"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2860_mrt", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_mtsa_imo_maritime_cyber_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_mtsa_imo_maritime_cyber_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_mtsa_imo_maritime_cyber_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("cyso_designated", "cyber_plan_uscg_approved", "it_ot_segmented", "mfa_enforced_privileged",
                    "imo_sms_cyber_integrated"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_cyber_incidents"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "maritime_key", "facility_or_vessel_name", "asset_class"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_mtsa_imo_maritime_cyber_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_mtsa_imo_maritime_cyber_audits")
    kcontracts.ensure_govcon_mtsa_imo_maritime_cyber_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_mtsa_imo_maritime_cyber_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["assets"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_mtsa_imo_maritime_cyber_audits_table()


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
    assert d["assets"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"asset_class": None, "status": None}
    for k in ("generated_at", "as_of_date", "org_id", "filters", "summary", "assets", "findings", "clause_refs"):
        assert k in d, k


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT maritime_key, asset_class, contract_value_usd FROM k_govcon_mtsa_imo_maritime_cyber_audits "
                         "WHERE org_id=1 ORDER BY maritime_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["mtsa_port_facility", "us_flagged_vessel", "mtsa_port_facility", "ocs_platform",
                                    "shipyard_terminal", "maritime_logistics"]
    assert sum(r[2] for r in rows) == 520000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_assets"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_cyso_count"] == 1
    assert sm["unapproved_cyber_plan_count"] == 1
    assert sm["unsegmented_it_ot_count"] == 1
    assert sm["missing_mfa_count"] == 1
    assert sm["stale_drill_count"] == 1
    assert sm["missing_imo_sms_count"] == 1
    assert sm["total_unreported_incidents"] == 2
    assert sm["total_contract_value_usd"] == 520000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 300000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_mrt01_port_and_mrt02_vessel(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "MRT-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["asset_class"] == "mtsa_port_facility" and a["cyso_designated"] == 1
    assert a["drill_age_days"] == 45 and a["contract_value_usd"] == 125000000.0
    assert "Gulf Coast Deepwater Port Terminal" in a["facility_or_vessel_name"]
    b = _one(d, "MRT-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["asset_class"] == "us_flagged_vessel" and b["drill_age_days"] == 90
    assert b["imo_sms_cyber_integrated"] == 1 and b["contract_value_usd"] == 95000000.0


def test_seeded_at_risk_mrt03_stale_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MRT-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_drill"}
    assert x["findings"][0]["clause_ref"] == "33 CFR 101.635"
    assert x["findings"][0]["severity"] == "medium"
    assert "215 days ago" in x["findings"][0]["message"]
    assert x["drill_age_days"] == 215 and x["stale_drill"] is True
    assert x["contract_value_usd"] == 70000000.0


def test_seeded_at_risk_mrt04_missing_imo_sms(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MRT-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"missing_imo_sms"}
    assert x["findings"][0]["clause_ref"] == "IMO MSC.428(98)"
    assert x["asset_class"] == "ocs_platform" and x["imo_sms_cyber_integrated"] == 0
    assert x["drill_age_days"] == 110 and x["stale_drill"] is False
    assert x["contract_value_usd"] == 55000000.0


def test_seeded_non_compliant_mrt05_missing_cyso_and_unsegmented(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MRT-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_cyso", "unsegmented_it_ot"}
    assert {f["clause_ref"] for f in x["findings"]} == {"33 CFR 101.620", "33 CFR 101.650"}
    assert x["asset_class"] == "shipyard_terminal" and x["cyso_designated"] == 0
    assert x["it_ot_segmented"] == 0 and x["mfa_enforced_privileged"] == 1
    assert x["drill_age_days"] == 80 and x["contract_value_usd"] == 110000000.0


def test_seeded_non_compliant_mrt06_plan_mfa_and_unreported_incidents(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "MRT-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unapproved_cyber_plan", "missing_mfa", "unreported_cyber_incidents"}
    assert {f["clause_ref"] for f in x["findings"]} == {"33 CFR 101.630", "33 CFR 101.650"}
    assert x["asset_class"] == "maritime_logistics" and x["cyber_plan_uscg_approved"] == 0
    assert x["mfa_enforced_privileged"] == 0 and x["unreported_cyber_incidents"] == 2
    assert x["drill_age_days"] == 60 and x["contract_value_usd"] == 65000000.0


def test_missing_cyso_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CYSO-BAD", {"cyso_designated": 0}), ("CYSO-OK", {})]))
    x = _one(d, "CYSO-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_cyso"}
    assert x["findings"][0]["clause_ref"] == "33 CFR 101.620"
    assert x["findings"][0]["severity"] == "high"
    assert _one(d, "CYSO-OK")["status"] == "compliant"
    assert d["summary"]["missing_cyso_count"] == 1


def test_unapproved_uscg_cyber_plan_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("PLAN-BAD", {"cyber_plan_uscg_approved": 0}), ("PLAN-OK", {})]))
    x = _one(d, "PLAN-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unapproved_cyber_plan"}
    assert x["findings"][0]["clause_ref"] == "33 CFR 101.630"
    assert _one(d, "PLAN-OK")["status"] == "compliant"
    assert d["summary"]["unapproved_cyber_plan_count"] == 1


def test_unsegmented_it_ot_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("SEG-BAD", {"it_ot_segmented": 0, "asset_class": "us_flagged_vessel"}),
        ("SEG-OK", {}),
    ]))
    x = _one(d, "SEG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unsegmented_it_ot"}
    assert x["findings"][0]["clause_ref"] == "33 CFR 101.650"
    assert _one(d, "SEG-OK")["status"] == "compliant"
    assert d["summary"]["unsegmented_it_ot_count"] == 1


def test_missing_privileged_mfa_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MFA-BAD", {"mfa_enforced_privileged": 0}), ("MFA-OK", {})]))
    x = _one(d, "MFA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_mfa"}
    assert x["findings"][0]["clause_ref"] == "33 CFR 101.650"
    assert _one(d, "MFA-OK")["status"] == "compliant"
    assert d["summary"]["missing_mfa_count"] == 1


def test_unreported_nrc_incidents_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NRC-1", {"unreported_cyber_incidents": 1}),
        ("NRC-3", {"unreported_cyber_incidents": 3, "asset_class": "ocs_platform"}),
        ("NRC-0", {}),
    ]))
    x = _one(d, "NRC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_cyber_incidents"}
    assert "1 cyber incident(s)" in x["findings"][0]["message"]
    assert "National Response Center" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "33 CFR 101.650"
    assert _one(d, "NRC-3")["status"] == "non_compliant"
    assert _one(d, "NRC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_incidents"] == 4


def test_drill_staleness_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_cyber_drill_date": _ago(180)}),
        ("D181", {"last_cyber_drill_date": _ago(181)}),
        ("MISSING", {"last_cyber_drill_date": None}),
        ("BAD", {"last_cyber_drill_date": "not-a-date"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_drill"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_drill"}, k
        assert x["findings"][0]["clause_ref"] == "33 CFR 101.635"
    assert _one(d, "MISSING")["drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["drill_age_days"] == 181
    assert d["summary"]["stale_drill_count"] == 3


def test_missing_imo_sms_integration_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("IMO-BAD", {"imo_sms_cyber_integrated": 0, "asset_class": "maritime_logistics"}),
        ("IMO-OK", {}),
    ]))
    x = _one(d, "IMO-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"missing_imo_sms"}
    assert x["findings"][0]["clause_ref"] == "IMO MSC.428(98)"
    assert _one(d, "IMO-OK")["status"] == "compliant"
    assert d["summary"]["missing_imo_sms_count"] == 1


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cyso_designated": 0, "last_cyber_drill_date": None, "imo_sms_cyber_integrated": 0}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_cyso", "stale_drill", "missing_imo_sms"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"cyso_designated": None, "cyber_plan_uscg_approved": None, "it_ot_segmented": None,
                   "mfa_enforced_privileged": None, "imo_sms_cyber_integrated": None,
                   "unreported_cyber_incidents": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["cyso_designated"] == 1 and x["cyber_plan_uscg_approved"] == 1
    assert x["it_ot_segmented"] == 1 and x["mfa_enforced_privileged"] == 1
    assert x["imo_sms_cyber_integrated"] == 1 and x["unreported_cyber_incidents"] == 0


def test_asset_class_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, asset_class="mtsa_port_facility")
    assert sorted(_keys(d)) == ["MRT-01", "MRT-03"]
    assert d["summary"]["total_assets"] == 2 and d["filters"]["asset_class"] == "mtsa_port_facility"
    assert d["summary"]["total_contract_value_usd"] == 195000000.0
    assert _keys(_get(client, asset_class="us_flagged_vessel")) == ["MRT-02"]
    assert _keys(_get(client, asset_class="OCS-Platform")) == ["MRT-04"]
    assert _keys(_get(client, asset_class="shipyard_terminal")) == ["MRT-05"]
    assert _keys(_get(client, asset_class="maritime logistics")) == ["MRT-06"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["MRT-05", "MRT-06"]
    assert _keys(_get(client, status="at_risk")) == ["MRT-03", "MRT-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["MRT-01", "MRT-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", asset_class="shipyard_terminal")["summary"]["total_assets"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", asset_class="space_station")
    assert d["summary"]["total_assets"] == 6
    assert d["filters"] == {"asset_class": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, cyso_designated=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_assets"] == 0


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
        assert set(f) == {"code", "severity", "maritime_key", "facility_or_vessel_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["maritime_key"] for f in d["findings"]} == {"MRT-03", "MRT-04", "MRT-05", "MRT-06"}
    assert d["findings"][0]["maritime_key"] == "MRT-05"
    assert set(CLAUSE_REFS) <= {f["clause_ref"] for f in d["findings"]}
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2860_govcon_mtsa_imo_maritime_cyber_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_mtsa_imo_maritime_cyber_audit)
    assert "FROM k_govcon_mtsa_imo_maritime_cyber_audits WHERE org_id = ?" in src
    assert "ensure_govcon_mtsa_imo_maritime_cyber_audits_table()" not in src
