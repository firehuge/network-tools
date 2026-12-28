"""Tests for v42.90 GovCon/Enterprise NIST SP 800-53 Rev 5 & ISO/IEC 27036 Enterprise Cloud/SaaS Exit-Strategy, Data-Portability & Vendor Offboarding Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4290_ext_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v4290_govcon_nist80053_iso27036_cloud_exit_offboard_audits"

URL = "/api/v1/contracts/govcon-nist80053-iso27036-cloud-exit-offboard-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80053_iso27036_cloud_exit_offboard_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "exit_program_name", "exit_tier",
    "contract_value_usd", "portability_sla_contracted", "cmek_crypto_shred_verified", "access_revocation_enforced",
    "destruction_attestation_required", "iac_escrow_export_archived",
    "cloud_service_count", "open_exit_finding_count", "last_exit_drill_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80053_iso27036_cloud_exit_offboard_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("portability_sla_contracted", "cmek_crypto_shred_verified", "access_revocation_enforced",
             "destruction_attestation_required", "iac_escrow_export_archived")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_CLAUSE_REFS)
CONTROLS = ["EXT-R01", "EXT-R02", "EXT-R03", "EXT-R04", "EXT-R05", "EXT-R06"]
TIERS = ["federal_civilian_cloud_exit", "defense_mission_cloud_exit",
         "enterprise_saas_cloud_exit", "managed_service_cloud_exit",
         "critical_infrastructure_cloud_exit"]
SEED_KEYS = ["EXT-01", "EXT-02", "EXT-03", "EXT-04", "EXT-05", "EXT-06"]
SEVERITY_SORTED = ["EXT-05", "EXT-06", "EXT-03", "EXT-04", "EXT-01", "EXT-02"]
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
    kcontracts.ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()
    c.execute("DELETE FROM k_govcon_nist80053_iso27036_cloud_exit_offboard_audits")


def _row(c, key, **kw):
    # Default: healthy federal civilian cloud exit tier, contractual data-portability export format and transition-assistance SLA documented in supplier agreement,
    # customer-managed encryption key (CMEK) cryptographic-shredding and tenant-key revocation procedure verified,
    # vendor access revocation, SSO federation de-provisioning and API-token invalidation checklist enforced,
    # signed certificate of data destruction and residual-backup purge attestation required on offboarding,
    # escrow-verified infrastructure-as-code and configuration export archived outside supplier boundary,
    # tabletop cloud-exit and alternate-provider migration readiness drill 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key,
        exit_program_name="Test Federal Civilian Cloud Exit Program",
        exit_tier="federal_civilian_cloud_exit",
        contract_value_usd=1000000.0,
        portability_sla_contracted=1, cmek_crypto_shred_verified=1, access_revocation_enforced=1,
        destruction_attestation_required=1, iac_escrow_export_archived=1,
        cloud_service_count=120.0, open_exit_finding_count=45.0,
        last_exit_drill_date=_ago(10),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4290_ext", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80053_iso27036_cloud_exit_offboard_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80053_iso27036_cloud_exit_offboard_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80053_iso27036_cloud_exit_offboard_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80053_iso27036_cloud_exit_offboard_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("cloud_service_count", "open_exit_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "cloud_service_count", "open_exit_finding_count"):
            assert notnull[col] == 1, col
        for col in ("program_code", "exit_program_name", "exit_tier", "last_exit_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_iso27036_cloud_exit_offboard_audits")
    kcontracts.ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()
    kcontracts.ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_iso27036_cloud_exit_offboard_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053_iso27036_cloud_exit_offboard_audits")
    d = kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()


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
    assert d["filters"] == {"exit_tier": None, "status": None, "program_code": None, "limit": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Contractual Data-Portability Export Format and Transition-Assistance SLA Documented in Supplier Agreement" in controls[0][1]
    assert controls[0][2] == "ISO/IEC 27036"
    assert "Customer-Managed Encryption Key (CMEK) Cryptographic-Shredding and Tenant-Key Revocation Procedure Verified" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-53 Rev 5"
    assert "Vendor Access Revocation, SSO Federation De-Provisioning and API-Token Invalidation Checklist Enforced" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-53 Rev 5"
    assert "Signed Certificate of Data Destruction and Residual-Backup Purge Attestation Required on Offboarding" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 Rev 5"
    assert "Tabletop Cloud-Exit and Alternate-Provider Migration Readiness Drill Completed Within 90 Days" in controls[4][1]
    assert controls[4][2] == "ISO/IEC 27036"
    assert "Escrow-Verified Infrastructure-as-Code and Configuration Export Archived Outside Supplier Boundary" in controls[5][1]
    assert controls[5][2] == "ISO/IEC 27036"
    assert tuple(kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_DRILL_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit).parameters
    assert list(params) == ["s", "org_id", "status", "exit_tier", "program_code", "limit"]
    for name in ("status", "exit_tier", "program_code", "limit"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, exit_tier, contract_value_usd "
                         "FROM k_govcon_nist80053_iso27036_cloud_exit_offboard_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_civilian_cloud_exit", "defense_mission_cloud_exit",
                                    "enterprise_saas_cloud_exit", "managed_service_cloud_exit",
                                    "critical_infrastructure_cloud_exit", "federal_civilian_cloud_exit"]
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
    assert sorted(by["compliant"]) == [180000000.0, 230000000.0]
    assert sorted(by["at_risk"]) == [145000000.0, 160000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 135000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 305000000.0
    assert sum(by["non_compliant"]) == 235000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in ("EXT-R01", "EXT-R02", "EXT-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("EXT-R03", "EXT-R04"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["EXT-R05"]["failing_count"] == 0 and roll["EXT-R05"]["at_risk_count"] == 2
    assert roll["EXT-R05"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "EXT-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["exit_tier"] == "federal_civilian_cloud_exit"
    assert a["exit_drill_age_days"] == 20
    assert a["cloud_service_count"] == 380.0 and a["open_exit_finding_count"] == 0.0
    assert a["portability_sla_contracted"] == 1 and a["iac_escrow_export_archived"] == 1
    assert a["contract_value_usd"] == 230000000.0
    assert "Federal Civilian Cloud Exit Program" in a["exit_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "EXT-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["exit_tier"] == "defense_mission_cloud_exit"
    assert b["exit_drill_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Defense Mission Cloud Exit Program" in b["exit_program_name"]


def test_seeded_at_risk_stale_exit_drill_enterprise_saas(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EXT-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"EXT-R05"}
    assert "tabletop cloud-exit and alternate-provider migration readiness drill" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 27036"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "EXT-R05"
    assert "150 days ago" in x["findings"][0]["message"]
    assert x["exit_tier"] == "enterprise_saas_cloud_exit"
    assert x["exit_drill_age_days"] == 150 and x["stale_exit_drill"] is True
    assert x["invalid_exit_tier"] is False
    assert x["control_results"]["EXT-R05"] == "at_risk"
    assert x["control_results"]["EXT-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_exit_drill_managed_service(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EXT-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"EXT-R05"}
    assert "tabletop cloud-exit and alternate-provider migration readiness drill" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 27036"
    assert x["findings"][0]["control"] == "EXT-R05"
    assert "125 days ago" in x["findings"][0]["message"]
    assert x["exit_tier"] == "managed_service_cloud_exit"
    assert x["exit_drill_age_days"] == 125 and x["stale_exit_drill"] is True
    assert x["control_results"]["EXT-R05"] == "at_risk"
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_portability_cmek_and_escrow_export(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EXT-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EXT-R01", "EXT-R02", "EXT-R06"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"EXT-R01", "EXT-R02", "EXT-R06"}
    assert x["exit_tier"] == "critical_infrastructure_cloud_exit"
    assert x["cloud_service_count"] == 85.0 and x["open_exit_finding_count"] == 7.0
    assert x["control_results"]["EXT-R01"] == "fail"
    assert x["control_results"]["EXT-R02"] == "fail"
    assert x["control_results"]["EXT-R06"] == "fail"
    assert x["control_results"]["EXT-R03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_access_revocation_and_destruction_attestation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "EXT-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EXT-R03", "EXT-R04"}
    assert {f["control"] for f in x["findings"]} == {"EXT-R03", "EXT-R04"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("vendor access revocation, SSO federation de-provisioning and API-token invalidation checklist" in f["message"] for f in x["findings"])
    assert any("signed certificate of data destruction and residual-backup purge attestation" in f["message"] for f in x["findings"])
    assert x["access_revocation_enforced"] == 0 and x["destruction_attestation_required"] == 0
    assert x["portability_sla_contracted"] == 1 and x["cmek_crypto_shred_verified"] == 1
    assert x["iac_escrow_export_archived"] == 1
    assert x["control_results"]["EXT-R03"] == "fail"
    assert x["control_results"]["EXT-R04"] == "fail"
    assert x["exit_tier"] == "federal_civilian_cloud_exit"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("portability_sla_contracted", "EXT-R01", "EXT-R01", "critical"),
    ("cmek_crypto_shred_verified", "EXT-R02", "EXT-R02", "high"),
    ("access_revocation_enforced", "EXT-R03", "EXT-R03", "high"),
    ("destruction_attestation_required", "EXT-R04", "EXT-R04", "high"),
    ("iac_escrow_export_archived", "EXT-R06", "EXT-R06", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    bad = 0
    d = _get(_custom(monkeypatch, [("BAD", {col: bad}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_cloud_service_and_open_exit_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"portability_sla_contracted": 0,
                                               "cloud_service_count": 30.0, "open_exit_finding_count": 45.0,
                                               "last_exit_drill_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EXT-R01", "EXT-R05"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "cloud services 30.0" in msgs["EXT-R01"]
    assert "open exit findings 45.0" in msgs["EXT-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"ISO/IEC 27036"}


def test_exit_drill_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_exit_drill_date": _ago(90)}),
        ("D91", {"last_exit_drill_date": _ago(91)}),
        ("MISSING", {"last_exit_drill_date": None}),
        ("BAD", {"last_exit_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_exit_drill"] is False
    assert _one(d, "D90")["exit_drill_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"EXT-R05"}, k
    assert _one(d, "MISSING")["exit_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["exit_drill_age_days"] == 91
    assert _one(d, "D91")["control_results"]["EXT-R05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_exit_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"exit_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"exit_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"EXT-R05"}
    assert x["invalid_exit_tier"] is True
    assert x["control_results"]["EXT-R05"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_exit_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"exit_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"exit_tier": "Managed-Service-Cloud-Exit"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["exit_tier"] == "managed_service_cloud_exit"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"exit_tier": "Defense-Mission-Cloud-Exit"})]))
    assert _one(d2, "TIER-ALT2")["exit_tier"] == "defense_mission_cloud_exit"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"iac_escrow_export_archived": 0, "last_exit_drill_date": None, "exit_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"EXT-R05", "EXT-R06"}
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


def test_exit_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, exit_tier="federal_civilian_cloud_exit")) == ["EXT-06", "EXT-01"]
    d = _get(client, exit_tier="managed_service_cloud_exit")
    assert _keys(d) == ["EXT-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["exit_tier"] == "managed_service_cloud_exit"
    assert _keys(_get(client, exit_tier="Federal-Civilian-Cloud-Exit")) == ["EXT-06", "EXT-01"]
    assert _get(client, exit_tier="defense_mission_cloud_exit")["summary"]["total_records"] == 1
    assert _get(client, exit_tier="enterprise_saas_cloud_exit")["summary"]["total_records"] == 1
    assert _get(client, exit_tier="critical_infrastructure_cloud_exit")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["EXT-05", "EXT-06"]
    assert _keys(_get(client, status="at_risk")) == ["EXT-03", "EXT-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["EXT-01", "EXT-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", exit_tier="critical_infrastructure_cloud_exit")["summary"]["total_records"] == 1


def test_program_code_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, program_code="EXT-05")
    assert _keys(d) == ["EXT-05"] and d["filters"]["program_code"] == "EXT-05"
    assert d["summary"]["non_compliant_count"] == 1
    assert _keys(_get(client, program_code="ext-02")) == ["EXT-02"]
    assert _get(client, program_code="EXT-99")["summary"]["total_records"] == 0
    d = kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit(None, 1, program_code="EXT-03")
    assert _keys(d) == ["EXT-03"] and d["summary"]["at_risk_count"] == 1


def test_limit_caps_returned_records(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, limit=2)
    assert _keys(d) == ["EXT-05", "EXT-06"]
    assert d["summary"]["total_records"] == 2 and d["summary"]["matched_records"] == 6
    assert d["filters"]["limit"] == 2
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["records"])
    d = _get(client, limit=3, status="at_risk")
    assert _keys(d) == ["EXT-03", "EXT-04"] and d["summary"]["matched_records"] == 2
    for bad in ("0", "-4", "abc"):
        d = _get(client, limit=bad)
        assert d["summary"]["total_records"] == 6 and d["filters"]["limit"] is None, bad
    d = kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit(None, 1, limit=1)
    assert _keys(d) == ["EXT-05"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", exit_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"exit_tier": None, "status": None, "program_code": None, "limit": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-53 Rev 5 & ISO/IEC 27036 Enterprise Cloud/SaaS Exit-Strategy, Data-Portability & Vendor Offboarding Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "EXT-01" in r2.text and "EXT-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, access_revocation_enforced=0)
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
    d = kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "program_code", "exit_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"EXT-03", "EXT-04", "EXT-05", "EXT-06"}
    assert d["findings"][0]["program_code"] == "EXT-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-53 Rev 5", "ISO/IEC 27036"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4290_govcon_nist80053_iso27036_cloud_exit_offboard_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit)
    src += inspect.getsource(kcontracts._ext4290_rows)
    assert "FROM k_govcon_nist80053_iso27036_cloud_exit_offboard_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80053_iso27036_cloud_exit_offboard_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80053_iso27036_cloud_exit_offboard_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80053_iso27036_cloud_exit_offboard_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80053_iso27036_cloud_exit_offboard_audit).lower()
    block += kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80053_ISO27036_CLOUD_EXIT_OFFBOARD_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
