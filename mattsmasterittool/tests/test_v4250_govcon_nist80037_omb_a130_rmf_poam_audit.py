"""Tests for v42.50 GovCon/Enterprise NIST SP 800-37 Rev 2 & OMB A-130 Enterprise RMF Lifecycle, Ongoing Authorization & POA&M Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4250_rmf_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v4250_govcon_nist80037_omb_a130_rmf_poam_audits"

URL = "/api/v1/contracts/govcon-nist80037-omb-a130-rmf-poam-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80037_omb_a130_rmf_poam_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "rmf_program_name", "rmf_tier",
    "contract_value_usd", "ssp_signed_current", "sar_authorization_active", "poam_overdue_high_count",
    "sig_change_review_enforced", "common_control_inheritance_verified",
    "authorized_system_count", "open_poam_count", "last_rmf_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80037_omb_a130_rmf_poam_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("ssp_signed_current", "sar_authorization_active",
             "sig_change_review_enforced", "common_control_inheritance_verified")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_CLAUSE_REFS)
CONTROLS = ["RMF-R01", "RMF-R02", "RMF-R03", "RMF-R04", "RMF-R05", "RMF-R06"]
TIERS = ["federal_civilian_rmf", "defense_mission_rmf",
         "enterprise_it_rmf", "cloud_service_rmf",
         "critical_infrastructure_rmf"]
SEED_KEYS = ["RMF-01", "RMF-02", "RMF-03", "RMF-04", "RMF-05", "RMF-06"]
SEVERITY_SORTED = ["RMF-05", "RMF-06", "RMF-03", "RMF-04", "RMF-01", "RMF-02"]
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
    kcontracts.ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()
    c.execute("DELETE FROM k_govcon_nist80037_omb_a130_rmf_poam_audits")


def _row(c, key, **kw):
    # Default: healthy federal civilian RMF tier, system security plan (SSP) and boundary diagram current and signed by authorizing official,
    # independent security assessment report (SAR) and ongoing-authorization decision active without lapse,
    # POA&M tracks zero overdue High/Critical findings past SLA,
    # significant-change impact review enforced before architecture or boundary modifications,
    # common-control inheritance agreements and decommission authorization records maintained,
    # ongoing RMF status and executive authorization package review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key,
        rmf_program_name="Test Federal Civilian RMF Program",
        rmf_tier="federal_civilian_rmf",
        contract_value_usd=1000000.0,
        ssp_signed_current=1, sar_authorization_active=1, poam_overdue_high_count=0.0,
        sig_change_review_enforced=1, common_control_inheritance_verified=1,
        authorized_system_count=120.0, open_poam_count=45.0,
        last_rmf_review_date=_ago(10),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["program_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["program_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4250_rmf", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80037_omb_a130_rmf_poam_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80037_omb_a130_rmf_poam_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80037_omb_a130_rmf_poam_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80037_omb_a130_rmf_poam_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("poam_overdue_high_count", "authorized_system_count", "open_poam_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "poam_overdue_high_count", "authorized_system_count", "open_poam_count"):
            assert notnull[col] == 1, col
        for col in ("program_code", "rmf_program_name", "rmf_tier", "last_rmf_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80037_omb_a130_rmf_poam_audits")
    kcontracts.ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()
    kcontracts.ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80037_omb_a130_rmf_poam_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80037_omb_a130_rmf_poam_audits")
    d = kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()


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
    assert d["records"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert sm["overall_status"] == "green"
    assert [c["control"] for c in sm["control_rollup"]] == CONTROLS
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"rmf_tier": None, "status": None, "program_code": None, "limit": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "System Security Plan (SSP) and Boundary Diagram Current and Signed by Authorizing Official" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-37 Rev 2"
    assert "Independent Security Assessment Report (SAR) and Ongoing-Authorization Decision Active Without Lapse" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-37 Rev 2"
    assert "Plan of Action and Milestones (POA&M) Tracks Zero Overdue High/Critical Findings Past SLA" in controls[2][1]
    assert controls[2][2] == "OMB A-130"
    assert "Significant-Change Impact Review Enforced Before Architecture or Boundary Modifications" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-37 Rev 2"
    assert "Ongoing RMF Status and Executive Authorization Package Review Within 90 Days" in controls[4][1]
    assert controls[4][2] == "OMB A-130"
    assert "Common-Control Inheritance Agreements and Decommission Authorization Records Maintained" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-37 Rev 2"
    assert tuple(kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_REVIEW_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit).parameters
    assert list(params) == ["s", "org_id", "status", "rmf_tier", "program_code", "limit"]
    for name in ("status", "rmf_tier", "program_code", "limit"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, rmf_tier, contract_value_usd "
                         "FROM k_govcon_nist80037_omb_a130_rmf_poam_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_civilian_rmf", "defense_mission_rmf",
                                    "enterprise_it_rmf", "cloud_service_rmf",
                                    "critical_infrastructure_rmf", "federal_civilian_rmf"]
    assert sum(r[2] for r in rows) == 950000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_records"] == 6
    assert sm["compliant_count"] == 2
    assert sm["at_risk_count"] == 2
    assert sm["non_compliant_count"] == 2
    assert sm["portfolio_value_usd"] == 950000000.0
    assert sm["at_risk_value_usd"] == 540000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [185000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [145000000.0, 155000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 140000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in ("RMF-R01", "RMF-R02", "RMF-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("RMF-R03", "RMF-R04"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["RMF-R05"]["failing_count"] == 0 and roll["RMF-R05"]["at_risk_count"] == 2
    assert roll["RMF-R05"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "RMF-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["rmf_tier"] == "federal_civilian_rmf"
    assert a["rmf_review_age_days"] == 15
    assert a["authorized_system_count"] == 410.0 and a["open_poam_count"] == 0.0
    assert a["ssp_signed_current"] == 1 and a["common_control_inheritance_verified"] == 1
    assert a["contract_value_usd"] == 225000000.0
    assert "Federal Civilian RMF Program" in a["rmf_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "RMF-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["rmf_tier"] == "defense_mission_rmf"
    assert b["rmf_review_age_days"] == 40
    assert b["contract_value_usd"] == 185000000.0
    assert "Defense Mission RMF Program" in b["rmf_program_name"]


def test_seeded_at_risk_stale_rmf_review_enterprise_it(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RMF-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"RMF-R05"}
    assert "ongoing RMF status and executive authorization package review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "OMB A-130"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "RMF-R05"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["rmf_tier"] == "enterprise_it_rmf"
    assert x["rmf_review_age_days"] == 140 and x["stale_rmf_review"] is True
    assert x["invalid_rmf_tier"] is False
    assert x["control_results"]["RMF-R05"] == "at_risk"
    assert x["control_results"]["RMF-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 155000000.0


def test_seeded_at_risk_stale_rmf_review_cloud_service(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RMF-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"RMF-R05"}
    assert "ongoing RMF status and executive authorization package review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "OMB A-130"
    assert x["findings"][0]["control"] == "RMF-R05"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["rmf_tier"] == "cloud_service_rmf"
    assert x["rmf_review_age_days"] == 120 and x["stale_rmf_review"] is True
    assert x["control_results"]["RMF-R05"] == "at_risk"
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_ssp_sar_and_inheritance(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RMF-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RMF-R01", "RMF-R02", "RMF-R06"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"RMF-R01", "RMF-R02", "RMF-R06"}
    assert x["rmf_tier"] == "critical_infrastructure_rmf"
    assert x["authorized_system_count"] == 90.0 and x["open_poam_count"] == 6.0
    assert x["control_results"]["RMF-R01"] == "fail"
    assert x["control_results"]["RMF-R02"] == "fail"
    assert x["control_results"]["RMF-R06"] == "fail"
    assert x["control_results"]["RMF-R03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_overdue_poam_and_sig_change(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RMF-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RMF-R03", "RMF-R04"}
    assert {f["control"] for f in x["findings"]} == {"RMF-R03", "RMF-R04"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("plan of action and milestones (POA&M) tracks 4.0 overdue High/Critical findings" in f["message"] for f in x["findings"])
    assert any("significant-change impact review" in f["message"] for f in x["findings"])
    assert x["poam_overdue_high_count"] == 4.0 and x["sig_change_review_enforced"] == 0
    assert x["ssp_signed_current"] == 1 and x["sar_authorization_active"] == 1
    assert x["common_control_inheritance_verified"] == 1
    assert x["control_results"]["RMF-R03"] == "fail"
    assert x["control_results"]["RMF-R04"] == "fail"
    assert x["rmf_tier"] == "federal_civilian_rmf"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("ssp_signed_current", "RMF-R01", "RMF-R01", "critical"),
    ("sar_authorization_active", "RMF-R02", "RMF-R02", "high"),
    ("poam_overdue_high_count", "RMF-R03", "RMF-R03", "high"),
    ("sig_change_review_enforced", "RMF-R04", "RMF-R04", "high"),
    ("common_control_inheritance_verified", "RMF-R06", "RMF-R06", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    bad = 2.0 if col == "poam_overdue_high_count" else 0
    d = _get(_custom(monkeypatch, [("BAD", {col: bad}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_authorized_system_and_open_poam_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"ssp_signed_current": 0,
                                               "authorized_system_count": 30.0, "open_poam_count": 45.0,
                                               "last_rmf_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RMF-R01", "RMF-R05"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "authorized systems 30.0" in msgs["RMF-R01"]
    assert "open POA&M items 45.0" in msgs["RMF-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-37 Rev 2", "OMB A-130"}


def test_rmf_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_rmf_review_date": _ago(90)}),
        ("D91", {"last_rmf_review_date": _ago(91)}),
        ("MISSING", {"last_rmf_review_date": None}),
        ("BAD", {"last_rmf_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_rmf_review"] is False
    assert _one(d, "D90")["rmf_review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"RMF-R05"}, k
    assert _one(d, "MISSING")["rmf_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["rmf_review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["RMF-R05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_rmf_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"rmf_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"rmf_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"RMF-R05"}
    assert x["invalid_rmf_tier"] is True
    assert x["control_results"]["RMF-R05"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_rmf_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"rmf_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"rmf_tier": "Cloud-Service-RMF"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["rmf_tier"] == "cloud_service_rmf"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"rmf_tier": "Defense-Mission-RMF"})]))
    assert _one(d2, "TIER-ALT2")["rmf_tier"] == "defense_mission_rmf"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"common_control_inheritance_verified": 0, "last_rmf_review_date": None, "rmf_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RMF-R05", "RMF-R06"}
    assert x["finding_count"] == 3
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_rmf_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, rmf_tier="federal_civilian_rmf")) == ["RMF-06", "RMF-01"]
    d = _get(client, rmf_tier="cloud_service_rmf")
    assert _keys(d) == ["RMF-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["rmf_tier"] == "cloud_service_rmf"
    assert _keys(_get(client, rmf_tier="Federal-Civilian-RMF")) == ["RMF-06", "RMF-01"]
    assert _get(client, rmf_tier="defense_mission_rmf")["summary"]["total_records"] == 1
    assert _get(client, rmf_tier="enterprise_it_rmf")["summary"]["total_records"] == 1
    assert _get(client, rmf_tier="critical_infrastructure_rmf")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["RMF-05", "RMF-06"]
    assert _keys(_get(client, status="at_risk")) == ["RMF-03", "RMF-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["RMF-01", "RMF-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", rmf_tier="critical_infrastructure_rmf")["summary"]["total_records"] == 1


def test_program_code_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, program_code="RMF-05")
    assert _keys(d) == ["RMF-05"] and d["filters"]["program_code"] == "RMF-05"
    assert d["summary"]["non_compliant_count"] == 1
    assert _keys(_get(client, program_code="rmf-02")) == ["RMF-02"]
    assert _get(client, program_code="RMF-99")["summary"]["total_records"] == 0
    d = kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit(None, 1, program_code="RMF-03")
    assert _keys(d) == ["RMF-03"] and d["summary"]["at_risk_count"] == 1


def test_limit_caps_returned_records(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, limit=2)
    assert _keys(d) == ["RMF-05", "RMF-06"]
    assert d["summary"]["total_records"] == 2 and d["summary"]["matched_records"] == 6
    assert d["filters"]["limit"] == 2
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["records"])
    d = _get(client, limit=3, status="at_risk")
    assert _keys(d) == ["RMF-03", "RMF-04"] and d["summary"]["matched_records"] == 2
    for bad in ("0", "-4", "abc"):
        d = _get(client, limit=bad)
        assert d["summary"]["total_records"] == 6 and d["filters"]["limit"] is None, bad
    d = kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit(None, 1, limit=1)
    assert _keys(d) == ["RMF-05"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", rmf_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"rmf_tier": None, "status": None, "program_code": None, "limit": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-37 Rev 2 & OMB A-130 Enterprise RMF Lifecycle, Ongoing Authorization & POA&M Governance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "RMF-01" in r2.text and "RMF-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, poam_overdue_high_count=3.0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["portfolio_value_usd"] == 10000.0
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_value_usd"] == 6000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant_count"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_records"] == 0


def test_builder_without_org_returns_empty():
    d = kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit(None, None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


def test_scope_requested_is_compliance_read(monkeypatch):
    with conn() as c:
        _reset(c)
    seen = _auth(monkeypatch, org=1)
    _get(TestClient(fastapi_app))
    assert seen == ["compliance:read"]


def test_endpoint_requires_authentication():
    r = TestClient(fastapi_app).get(URL)
    assert r.status_code in (401, 403)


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
        assert set(f) == {"code", "severity", "control", "program_code", "rmf_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"RMF-03", "RMF-04", "RMF-05", "RMF-06"}
    assert d["findings"][0]["program_code"] == "RMF-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-37 Rev 2", "OMB A-130"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4250_govcon_nist80037_omb_a130_rmf_poam_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit)
    src += inspect.getsource(kcontracts._rmf4250_rows)
    assert "FROM k_govcon_nist80037_omb_a130_rmf_poam_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80037_omb_a130_rmf_poam_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80037_omb_a130_rmf_poam_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80037_omb_a130_rmf_poam_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80037_omb_a130_rmf_poam_audit).lower()
    block += kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80037_OMB_A130_RMF_POAM_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
