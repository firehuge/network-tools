"""Tests for v36.20 GovCon/Enterprise NIST SP 800-34 & ISO/IEC 27031 ICT Contingency Planning, Failover Exercise & Cyber-Resilience Continuity Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3620_ict_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80034_iso27031_ict_continuity_audits"

URL = "/api/v1/contracts/govcon-nist80034-iso27031-ict-continuity-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80034_iso27031_ict_continuity_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "continuity_program_name", "continuity_tier",
    "contract_value_usd", "bia_current", "restore_sla_met", "alt_site_ready",
    "crisis_comms_call_tree_verified", "rto_hours", "rpo_hours",
    "last_offsite_backup_restoration_drill_date", "last_full_failover_exercise_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80034_iso27031_ict_continuity_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("bia_current", "restore_sla_met", "alt_site_ready", "crisis_comms_call_tree_verified")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_CLAUSE_REFS)
CONTROLS = ["ICT-C01", "ICT-C02", "ICT-C03", "ICT-C04", "ICT-C05", "ICT-C06"]
TIERS = ["federal_mission_essential_ict_continuity", "enterprise_datacenter_failover_continuity",
         "cloud_region_failover_continuity", "alternate_site_warm_standby_continuity",
         "saas_critical_service_continuity"]
SEED_KEYS = ["ICT-01", "ICT-02", "ICT-03", "ICT-04", "ICT-05", "ICT-06"]
SEVERITY_SORTED = ["ICT-05", "ICT-06", "ICT-03", "ICT-04", "ICT-01", "ICT-02"]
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
    kcontracts.ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()
    c.execute("DELETE FROM k_govcon_nist80034_iso27031_ict_continuity_audits")


def _row(c, key, **kw):
    # Default: healthy federal mission essential ICT continuity program, business impact analysis current,
    # RTO/RPO restoration SLA met, alternate processing site ready, crisis comms and call-tree verified,
    # immutable off-site backup restoration drill 30 days ago, full failover exercise 90 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        continuity_program_name="Test Federal Mission Essential ICT Continuity Program",
        continuity_tier="federal_mission_essential_ict_continuity",
        contract_value_usd=1000000.0,
        bia_current=1, restore_sla_met=1, alt_site_ready=1, crisis_comms_call_tree_verified=1,
        rto_hours=4.0, rpo_hours=1.0,
        last_offsite_backup_restoration_drill_date=_ago(30), last_full_failover_exercise_date=_ago(90),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["records"] if x["record_code"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["record_code"] for x in d["records"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3620_ict", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80034_iso27031_ict_continuity_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80034_iso27031_ict_continuity_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80034_iso27031_ict_continuity_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80034_iso27031_ict_continuity_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("rto_hours", "rpo_hours", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "rto_hours", "rpo_hours"):
            assert notnull[col] == 1, col
        for col in ("record_code", "continuity_program_name", "continuity_tier", "last_full_failover_exercise_date",
                    "last_offsite_backup_restoration_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80034_iso27031_ict_continuity_audits")
    kcontracts.ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()
    kcontracts.ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80034_iso27031_ict_continuity_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80034_iso27031_ict_continuity_audits")
    d = kcontracts.build_govcon_nist80034_iso27031_ict_continuity_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()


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
    assert d["filters"] == {"continuity_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Business Impact Analysis Current" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-34 Rev 1 Sec 3.2 & ISO/IEC 27031"
    assert "RTO and RPO Restoration SLA Met" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-34 Rev 1 Sec 3.2-3.4"
    assert "Alternate Processing Site Ready" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-34 Rev 1 Sec 3.4"
    assert "Out-of-Band Crisis Communications and Call-Tree Verified" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-34 Rev 1 Sec 3.5 & ISO/IEC 27031"
    assert "Immutable Off-Site Backup Restoration Drill Current" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-34 Rev 1 Sec 3.6"
    assert "Full Failover Exercise Cadence Current" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-34 Rev 1 Sec 3.6 & ISO/IEC 27031"
    assert tuple(kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_BACKUP_DRILL_MAX_AGE_DAYS == 180
    assert kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_FAILOVER_EXERCISE_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, continuity_tier, contract_value_usd "
                         "FROM k_govcon_nist80034_iso27031_ict_continuity_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_mission_essential_ict_continuity", "enterprise_datacenter_failover_continuity",
                                    "cloud_region_failover_continuity", "alternate_site_warm_standby_continuity",
                                    "saas_critical_service_continuity", "federal_mission_essential_ict_continuity"]
    assert sum(r[2] for r in rows) == 920000000.0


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
    assert sm["portfolio_value_usd"] == 920000000.0
    assert sm["at_risk_value_usd"] == 520000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 120000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["ICT-C04"]["failing_count"] == 1 and roll["ICT-C04"]["passing_count"] == 5
    for cid in ("ICT-C05", "ICT-C06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 1, cid
        assert roll[cid]["passing_count"] == 5, cid
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "ICT-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["continuity_tier"] == "federal_mission_essential_ict_continuity"
    assert a["offsite_backup_restoration_drill_age_days"] == 30 and a["full_failover_exercise_age_days"] == 90
    assert a["rto_hours"] == 4.0 and a["rpo_hours"] == 1.0
    assert a["restore_sla_met"] == 1 and a["alt_site_ready"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal Mission Essential ICT Continuity" in a["continuity_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "ICT-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["continuity_tier"] == "enterprise_datacenter_failover_continuity"
    assert b["offsite_backup_restoration_drill_age_days"] == 60 and b["full_failover_exercise_age_days"] == 150
    assert b["contract_value_usd"] == 180000000.0
    assert "Enterprise Datacenter Failover Continuity" in b["continuity_program_name"]


def test_seeded_at_risk_stale_full_failover_exercise(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICT-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_full_failover_exercise"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-34 Rev 1 Sec 3.6 & ISO/IEC 27031"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "ICT-C06"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["continuity_tier"] == "cloud_region_failover_continuity"
    assert x["full_failover_exercise_age_days"] == 400 and x["stale_full_failover_exercise"] is True
    assert x["stale_offsite_backup_restoration_drill"] is False
    assert x["control_results"]["ICT-C06"] == "at_risk"
    assert x["control_results"]["ICT-C05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_offsite_backup_restoration_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICT-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_offsite_backup_restoration_drill"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-34 Rev 1 Sec 3.6"
    assert x["findings"][0]["control"] == "ICT-C05"
    assert "220 days ago" in x["findings"][0]["message"]
    assert x["continuity_tier"] == "alternate_site_warm_standby_continuity"
    assert x["offsite_backup_restoration_drill_age_days"] == 220 and x["stale_offsite_backup_restoration_drill"] is True
    assert x["stale_full_failover_exercise"] is False
    assert x["control_results"]["ICT-C05"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_bia_restoration_sla_and_alternate_site(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICT-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"bia_not_current", "rto_rpo_restoration_sla_not_met", "alternate_processing_site_not_ready"}
    assert {f["control"] for f in x["findings"]} == {"ICT-C01", "ICT-C02", "ICT-C03"}
    assert x["continuity_tier"] == "saas_critical_service_continuity"
    assert x["rto_hours"] == 48.0 and x["rpo_hours"] == 24.0
    assert x["control_results"]["ICT-C01"] == "fail"
    assert x["control_results"]["ICT-C02"] == "fail"
    assert x["control_results"]["ICT-C03"] == "fail"
    assert x["control_results"]["ICT-C04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_crisis_comms_call_tree(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ICT-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"crisis_comms_call_tree_not_verified"}
    assert {f["control"] for f in x["findings"]} == {"ICT-C04"}
    assert x["crisis_comms_call_tree_verified"] == 0
    assert x["continuity_tier"] == "federal_mission_essential_ict_continuity"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control", [
    ("bia_current", "bia_not_current", "ICT-C01"),
    ("restore_sla_met", "rto_rpo_restoration_sla_not_met", "ICT-C02"),
    ("alt_site_ready", "alternate_processing_site_not_ready", "ICT-C03"),
    ("crisis_comms_call_tree_verified", "crisis_comms_call_tree_not_verified", "ICT-C04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_rto_rpo_hours_reported_on_restoration_sla_finding(monkeypatch):
    d = _get(_custom(monkeypatch, [("SLA", {"restore_sla_met": 0, "rto_hours": 72.0, "rpo_hours": 24.0})]))
    x = _one(d, "SLA")
    assert x["status"] == "non_compliant"
    assert "RTO 72.0 hours, RPO 24.0 hours" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-34 Rev 1 Sec 3.2-3.4"


def test_backup_restoration_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_offsite_backup_restoration_drill_date": _ago(180)}),
        ("D181", {"last_offsite_backup_restoration_drill_date": _ago(181)}),
        ("MISSING", {"last_offsite_backup_restoration_drill_date": None}),
        ("BAD", {"last_offsite_backup_restoration_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_offsite_backup_restoration_drill"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_offsite_backup_restoration_drill"}, k
    assert _one(d, "MISSING")["offsite_backup_restoration_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["offsite_backup_restoration_drill_age_days"] == 181
    assert _one(d, "D181")["control_results"]["ICT-C05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_full_failover_exercise_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_full_failover_exercise_date": _ago(365)}),
        ("E366", {"last_full_failover_exercise_date": _ago(366)}),
        ("MISSING", {"last_full_failover_exercise_date": None}),
        ("BAD", {"last_full_failover_exercise_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_full_failover_exercise"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_full_failover_exercise"}, k
    assert _one(d, "E366")["full_failover_exercise_age_days"] == 366
    assert _one(d, "E366")["control_results"]["ICT-C06"] == "at_risk"


def test_invalid_continuity_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"continuity_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"continuity_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_continuity_tier"}
    assert x["control_results"]["ICT-C06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_continuity_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"continuity_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"continuity_tier": "Cloud-Region-Failover-Continuity"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["continuity_tier"] == "cloud_region_failover_continuity"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"continuity_tier": "Alternate Site Warm Standby Continuity"})]))
    assert _one(d2, "TIER-ALT2")["continuity_tier"] == "alternate_site_warm_standby_continuity"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"alt_site_ready": 0, "last_full_failover_exercise_date": None,
                   "last_offsite_backup_restoration_drill_date": None, "continuity_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"alternate_processing_site_not_ready", "stale_full_failover_exercise",
                         "stale_offsite_backup_restoration_drill", "invalid_continuity_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_continuity_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, continuity_tier="federal_mission_essential_ict_continuity")) == ["ICT-06", "ICT-01"]
    d = _get(client, continuity_tier="alternate_site_warm_standby_continuity")
    assert _keys(d) == ["ICT-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["continuity_tier"] == "alternate_site_warm_standby_continuity"
    assert _keys(_get(client, continuity_tier="Federal-Mission-Essential-ICT-Continuity")) == ["ICT-06", "ICT-01"]
    assert _get(client, continuity_tier="enterprise_datacenter_failover_continuity")["summary"]["total_records"] == 1
    assert _get(client, continuity_tier="cloud_region_failover_continuity")["summary"]["total_records"] == 1
    assert _get(client, continuity_tier="saas_critical_service_continuity")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["ICT-05", "ICT-06"]
    assert _keys(_get(client, status="at_risk")) == ["ICT-03", "ICT-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["ICT-01", "ICT-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", continuity_tier="saas_critical_service_continuity")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", continuity_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"continuity_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_offsite_backup_restoration_drill_date": _ago(30),
                                            "last_full_failover_exercise_date": _ago(90)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=160)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_offsite_backup_restoration_drill"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80034_iso27031_ict_continuity_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    assert _codes(_one(d, "ASOF")) == {"stale_full_failover_exercise", "stale_offsite_backup_restoration_drill"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80034_iso27031_ict_continuity_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-34 & ISO/IEC 27031 ICT Contingency Planning, Failover Exercise & Cyber-Resilience Continuity Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "ICT-01" in r2.text and "ICT-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, crisis_comms_call_tree_verified=0)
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
    d = kcontracts.build_govcon_nist80034_iso27031_ict_continuity_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "continuity_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"ICT-03", "ICT-04", "ICT-05", "ICT-06"}
    assert d["findings"][0]["record_code"] == "ICT-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-34 Rev 1 Sec 3.2 & ISO/IEC 27031",
                       "NIST SP 800-34 Rev 1 Sec 3.2-3.4",
                       "NIST SP 800-34 Rev 1 Sec 3.4",
                       "NIST SP 800-34 Rev 1 Sec 3.5 & ISO/IEC 27031",
                       "NIST SP 800-34 Rev 1 Sec 3.6",
                       "NIST SP 800-34 Rev 1 Sec 3.6 & ISO/IEC 27031"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3620_govcon_nist80034_iso27031_ict_continuity_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80034_iso27031_ict_continuity_audit)
    src += inspect.getsource(kcontracts._ict3620_rows)
    assert "FROM k_govcon_nist80034_iso27031_ict_continuity_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80034_iso27031_ict_continuity_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80034_iso27031_ict_continuity_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80034_iso27031_ict_continuity_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80034_iso27031_ict_continuity_audit).lower()
    block += kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80034_ISO27031_ICT_CONTINUITY_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
