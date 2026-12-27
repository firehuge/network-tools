"""Tests for v36.30 GovCon/Enterprise NIST SP 800-40 Rev 4 & CISA BOD 19-02 Enterprise Patch Management & Vulnerability Remediation SLA Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3630_pat_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist80040_cisa_bod1902_patch_sla_audits"

URL = "/api/v1/contracts/govcon-nist80040-cisa-bod1902-patch-sla-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80040_cisa_bod1902_patch_sla_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "patch_program_name", "patch_tier",
    "contract_value_usd", "critical_vuln_sla_met", "high_vuln_sla_met", "zero_day_oob_workflow_ready",
    "patch_signature_verification_enforced", "oldest_open_critical_vuln_days", "oldest_open_high_vuln_days",
    "last_asset_inventory_patch_telemetry_date", "last_patch_rollback_canary_drill_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80040_cisa_bod1902_patch_sla_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("critical_vuln_sla_met", "high_vuln_sla_met", "zero_day_oob_workflow_ready", "patch_signature_verification_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_CLAUSE_REFS)
CONTROLS = ["PAT-C01", "PAT-C02", "PAT-C03", "PAT-C04", "PAT-C05", "PAT-C06"]
TIERS = ["federal_civilian_bod1902_patch_program", "dod_enterprise_patch_management",
         "enterprise_cloud_workload_patching", "endpoint_fleet_patch_management",
         "network_appliance_firmware_patching"]
SEED_KEYS = ["PAT-01", "PAT-02", "PAT-03", "PAT-04", "PAT-05", "PAT-06"]
SEVERITY_SORTED = ["PAT-05", "PAT-06", "PAT-03", "PAT-04", "PAT-01", "PAT-02"]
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
    kcontracts.ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()
    c.execute("DELETE FROM k_govcon_nist80040_cisa_bod1902_patch_sla_audits")


def _row(c, key, **kw):
    # Default: healthy federal civilian BOD 19-02 patch program, critical vulnerability 15-day and high
    # vulnerability 30-day remediation SLAs met, emergency zero-day out-of-band patch workflow ready,
    # cryptographic patch-signature verification enforced, asset-inventory and patch-status telemetry 2 days ago,
    # patch rollback and canary staging drill 90 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        patch_program_name="Test Federal Civilian BOD 19-02 Patch Program",
        patch_tier="federal_civilian_bod1902_patch_program",
        contract_value_usd=1000000.0,
        critical_vuln_sla_met=1, high_vuln_sla_met=1, zero_day_oob_workflow_ready=1, patch_signature_verification_enforced=1,
        oldest_open_critical_vuln_days=3.0, oldest_open_high_vuln_days=9.0,
        last_asset_inventory_patch_telemetry_date=_ago(2), last_patch_rollback_canary_drill_date=_ago(90),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3630_pat", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80040_cisa_bod1902_patch_sla_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80040_cisa_bod1902_patch_sla_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80040_cisa_bod1902_patch_sla_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80040_cisa_bod1902_patch_sla_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("oldest_open_critical_vuln_days", "oldest_open_high_vuln_days", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "oldest_open_critical_vuln_days", "oldest_open_high_vuln_days"):
            assert notnull[col] == 1, col
        for col in ("record_code", "patch_program_name", "patch_tier", "last_patch_rollback_canary_drill_date",
                    "last_asset_inventory_patch_telemetry_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80040_cisa_bod1902_patch_sla_audits")
    kcontracts.ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()
    kcontracts.ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80040_cisa_bod1902_patch_sla_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80040_cisa_bod1902_patch_sla_audits")
    d = kcontracts.build_govcon_nist80040_cisa_bod1902_patch_sla_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()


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
    assert d["filters"] == {"patch_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Critical Vulnerability 15-Day Remediation SLA Met" in controls[0][1]
    assert controls[0][2] == "CISA BOD 19-02 & NIST SP 800-40 Rev 4"
    assert "High Vulnerability 30-Day Remediation SLA Met" in controls[1][1]
    assert controls[1][2] == "CISA BOD 19-02 & NIST SP 800-40 Rev 4"
    assert "Emergency Zero-Day Out-of-Band Patch Workflow Ready" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-40 Rev 4 Sec 3"
    assert "Cryptographic Patch-Signature Verification Before Rollout Enforced" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-40 Rev 4 Sec 3"
    assert "Automated Asset-Inventory and Patch-Status Telemetry Current" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-40 Rev 4 Sec 2"
    assert "Patch Rollback and Canary Staging Drill Current" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-40 Rev 4 Sec 3"
    assert tuple(kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_TELEMETRY_MAX_AGE_DAYS == 7
    assert kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_ROLLBACK_DRILL_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, patch_tier, contract_value_usd "
                         "FROM k_govcon_nist80040_cisa_bod1902_patch_sla_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_civilian_bod1902_patch_program", "dod_enterprise_patch_management",
                                    "enterprise_cloud_workload_patching", "endpoint_fleet_patch_management",
                                    "network_appliance_firmware_patching", "federal_civilian_bod1902_patch_program"]
    assert sum(r[2] for r in rows) == 930000000.0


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
    assert sm["portfolio_value_usd"] == 930000000.0
    assert sm["at_risk_value_usd"] == 525000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [140000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 120000000.0]
    assert sum(by["compliant"]) == 405000000.0
    assert sum(by["at_risk"]) == 305000000.0
    assert sum(by["non_compliant"]) == 220000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 525000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["PAT-C04"]["failing_count"] == 1 and roll["PAT-C04"]["passing_count"] == 5
    for cid in ("PAT-C05", "PAT-C06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 1, cid
        assert roll[cid]["passing_count"] == 5, cid
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PAT-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["patch_tier"] == "federal_civilian_bod1902_patch_program"
    assert a["asset_inventory_patch_telemetry_age_days"] == 1 and a["patch_rollback_canary_drill_age_days"] == 45
    assert a["oldest_open_critical_vuln_days"] == 3.0 and a["oldest_open_high_vuln_days"] == 9.0
    assert a["high_vuln_sla_met"] == 1 and a["zero_day_oob_workflow_ready"] == 1
    assert a["contract_value_usd"] == 225000000.0
    assert "Federal Civilian BOD 19-02 Patch Program" in a["patch_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PAT-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["patch_tier"] == "dod_enterprise_patch_management"
    assert b["asset_inventory_patch_telemetry_age_days"] == 3 and b["patch_rollback_canary_drill_age_days"] == 80
    assert b["contract_value_usd"] == 180000000.0
    assert "DoD Enterprise Patch Management" in b["patch_program_name"]


def test_seeded_at_risk_stale_patch_rollback_canary_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAT-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_patch_rollback_canary_drill"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-40 Rev 4 Sec 3"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "PAT-C06"
    assert "220 days ago" in x["findings"][0]["message"]
    assert x["patch_tier"] == "enterprise_cloud_workload_patching"
    assert x["patch_rollback_canary_drill_age_days"] == 220 and x["stale_patch_rollback_canary_drill"] is True
    assert x["stale_asset_inventory_patch_telemetry"] is False
    assert x["control_results"]["PAT-C06"] == "at_risk"
    assert x["control_results"]["PAT-C05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_asset_inventory_patch_telemetry(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAT-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_asset_inventory_patch_telemetry"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-40 Rev 4 Sec 2"
    assert x["findings"][0]["control"] == "PAT-C05"
    assert "21 days ago" in x["findings"][0]["message"]
    assert x["patch_tier"] == "endpoint_fleet_patch_management"
    assert x["asset_inventory_patch_telemetry_age_days"] == 21 and x["stale_asset_inventory_patch_telemetry"] is True
    assert x["stale_patch_rollback_canary_drill"] is False
    assert x["control_results"]["PAT-C05"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_critical_high_slas_and_zero_day_workflow(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAT-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"critical_vuln_15day_sla_not_met", "high_vuln_30day_sla_not_met", "zero_day_oob_patch_workflow_not_ready"}
    assert {f["control"] for f in x["findings"]} == {"PAT-C01", "PAT-C02", "PAT-C03"}
    assert x["patch_tier"] == "network_appliance_firmware_patching"
    assert x["oldest_open_critical_vuln_days"] == 42.0 and x["oldest_open_high_vuln_days"] == 75.0
    assert x["control_results"]["PAT-C01"] == "fail"
    assert x["control_results"]["PAT-C02"] == "fail"
    assert x["control_results"]["PAT-C03"] == "fail"
    assert x["control_results"]["PAT-C04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_patch_signature_verification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAT-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"patch_signature_verification_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"PAT-C04"}
    assert x["patch_signature_verification_enforced"] == 0
    assert x["patch_tier"] == "federal_civilian_bod1902_patch_program"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control", [
    ("critical_vuln_sla_met", "critical_vuln_15day_sla_not_met", "PAT-C01"),
    ("high_vuln_sla_met", "high_vuln_30day_sla_not_met", "PAT-C02"),
    ("zero_day_oob_workflow_ready", "zero_day_oob_patch_workflow_not_ready", "PAT-C03"),
    ("patch_signature_verification_enforced", "patch_signature_verification_not_enforced", "PAT-C04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_oldest_open_vuln_days_reported_on_sla_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("SLA", {"critical_vuln_sla_met": 0, "high_vuln_sla_met": 0, "oldest_open_critical_vuln_days": 42.0, "oldest_open_high_vuln_days": 75.0})]))
    x = _one(d, "SLA")
    assert x["status"] == "non_compliant"
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "oldest open critical vulnerability 42.0 days" in msgs["critical_vuln_15day_sla_not_met"]
    assert "oldest open high vulnerability 75.0 days" in msgs["high_vuln_30day_sla_not_met"]
    assert {f["clause_ref"] for f in x["findings"]} == {"CISA BOD 19-02 & NIST SP 800-40 Rev 4"}


def test_asset_inventory_patch_telemetry_7_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D7", {"last_asset_inventory_patch_telemetry_date": _ago(7)}),
        ("D8", {"last_asset_inventory_patch_telemetry_date": _ago(8)}),
        ("MISSING", {"last_asset_inventory_patch_telemetry_date": None}),
        ("BAD", {"last_asset_inventory_patch_telemetry_date": "2026-13-01"}),
    ]))
    assert _one(d, "D7")["status"] == "compliant" and _one(d, "D7")["stale_asset_inventory_patch_telemetry"] is False
    for k in ("D8", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_asset_inventory_patch_telemetry"}, k
    assert _one(d, "MISSING")["asset_inventory_patch_telemetry_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D8")["asset_inventory_patch_telemetry_age_days"] == 8
    assert _one(d, "D8")["control_results"]["PAT-C05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_patch_rollback_canary_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E180", {"last_patch_rollback_canary_drill_date": _ago(180)}),
        ("E181", {"last_patch_rollback_canary_drill_date": _ago(181)}),
        ("MISSING", {"last_patch_rollback_canary_drill_date": None}),
        ("BAD", {"last_patch_rollback_canary_drill_date": "not-a-date"}),
    ]))
    assert _one(d, "E180")["status"] == "compliant" and _one(d, "E180")["stale_patch_rollback_canary_drill"] is False
    for k in ("E181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_patch_rollback_canary_drill"}, k
    assert _one(d, "E181")["patch_rollback_canary_drill_age_days"] == 181
    assert _one(d, "E181")["control_results"]["PAT-C06"] == "at_risk"


def test_invalid_patch_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"patch_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"patch_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_patch_tier"}
    assert x["control_results"]["PAT-C06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_patch_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"patch_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"patch_tier": "Enterprise-Cloud-Workload-Patching"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["patch_tier"] == "enterprise_cloud_workload_patching"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"patch_tier": "Endpoint Fleet Patch Management"})]))
    assert _one(d2, "TIER-ALT2")["patch_tier"] == "endpoint_fleet_patch_management"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"zero_day_oob_workflow_ready": 0, "last_patch_rollback_canary_drill_date": None,
                   "last_asset_inventory_patch_telemetry_date": None, "patch_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"zero_day_oob_patch_workflow_not_ready", "stale_patch_rollback_canary_drill",
                         "stale_asset_inventory_patch_telemetry", "invalid_patch_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_patch_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, patch_tier="federal_civilian_bod1902_patch_program")) == ["PAT-06", "PAT-01"]
    d = _get(client, patch_tier="endpoint_fleet_patch_management")
    assert _keys(d) == ["PAT-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["patch_tier"] == "endpoint_fleet_patch_management"
    assert _keys(_get(client, patch_tier="Federal-Civilian-BOD1902-Patch-Program")) == ["PAT-06", "PAT-01"]
    assert _get(client, patch_tier="dod_enterprise_patch_management")["summary"]["total_records"] == 1
    assert _get(client, patch_tier="enterprise_cloud_workload_patching")["summary"]["total_records"] == 1
    assert _get(client, patch_tier="network_appliance_firmware_patching")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PAT-05", "PAT-06"]
    assert _keys(_get(client, status="at_risk")) == ["PAT-03", "PAT-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PAT-01", "PAT-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", patch_tier="network_appliance_firmware_patching")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", patch_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"patch_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_asset_inventory_patch_telemetry_date": _ago(2),
                                            "last_patch_rollback_canary_drill_date": _ago(90)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=10)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_asset_inventory_patch_telemetry"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist80040_cisa_bod1902_patch_sla_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    assert _codes(_one(d, "ASOF")) == {"stale_patch_rollback_canary_drill", "stale_asset_inventory_patch_telemetry"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80040_cisa_bod1902_patch_sla_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-40 Rev 4 & CISA BOD 19-02 Enterprise Patch Management & Vulnerability Remediation SLA Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "930000000.0" in body and "525000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "PAT-01" in r2.text and "PAT-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, patch_signature_verification_enforced=0)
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
    d = kcontracts.build_govcon_nist80040_cisa_bod1902_patch_sla_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "patch_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"PAT-03", "PAT-04", "PAT-05", "PAT-06"}
    assert d["findings"][0]["record_code"] == "PAT-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("CISA BOD 19-02 & NIST SP 800-40 Rev 4",
                       "NIST SP 800-40 Rev 4 Sec 2",
                       "NIST SP 800-40 Rev 4 Sec 3"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3630_govcon_nist80040_cisa_bod1902_patch_sla_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80040_cisa_bod1902_patch_sla_audit)
    src += inspect.getsource(kcontracts._pat3630_rows)
    assert "FROM k_govcon_nist80040_cisa_bod1902_patch_sla_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80040_cisa_bod1902_patch_sla_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80040_cisa_bod1902_patch_sla_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80040_cisa_bod1902_patch_sla_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80040_cisa_bod1902_patch_sla_audit).lower()
    block += kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80040_CISA_BOD1902_PATCH_SLA_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
