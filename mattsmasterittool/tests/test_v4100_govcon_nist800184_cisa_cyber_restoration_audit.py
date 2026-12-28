"""Tests for v41.00 GovCon/Enterprise NIST SP 800-184 & CISA Enterprise Cyber Event Restoration, Immutable Cold-Vault & Bare-Metal Failover Readiness Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4100_rst_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800184_cisa_cyber_restoration_audits"

URL = "/api/v1/contracts/govcon-nist800184-cisa-cyber-restoration-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800184_cisa_cyber_restoration_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "restoration_program_name", "restoration_tier",
    "contract_value_usd", "cyber_restoration_playbook_verified", "clean_room_reconstitution_runbook_tier0_ad_pki_dns_bare_metal_rebuild_sequence_verified",
    "air_gapped_worm_immutable_cold_vault_backup_isolation_enforced", "cryptographic_integrity_hashing_enforced",
    "pre_restoration_malware_scanning_enforced", "clean_room_staging_sandbox_validation_before_production_cutover_enforced",
    "rto_rpo_target_attainment_tier0_rto_4_hours_rpo_15_minutes_verified", "out_of_band_identity_key_escrow_readiness_verified",
    "cross_region_alternate_site_bare_metal_failover_infrastructure_active", "vendor_hardware_replacement_sla_active",
    "restoration_system_count", "open_restoration_finding_count",
    "last_full_scale_bare_metal_restoration_drill_date", "last_immutable_vault_key_and_playbook_recertification_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800184_cisa_cyber_restoration_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("cyber_restoration_playbook_verified", "clean_room_reconstitution_runbook_tier0_ad_pki_dns_bare_metal_rebuild_sequence_verified",
             "air_gapped_worm_immutable_cold_vault_backup_isolation_enforced", "cryptographic_integrity_hashing_enforced",
             "pre_restoration_malware_scanning_enforced", "clean_room_staging_sandbox_validation_before_production_cutover_enforced",
             "rto_rpo_target_attainment_tier0_rto_4_hours_rpo_15_minutes_verified", "out_of_band_identity_key_escrow_readiness_verified",
             "cross_region_alternate_site_bare_metal_failover_infrastructure_active",
             "vendor_hardware_replacement_sla_active")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_CLAUSE_REFS)
CONTROLS = ["RST-01", "RST-02", "RST-03", "RST-04", "RST-05", "RST-06"]
TIERS = ["defense_mission_critical_vault", "federal_tier0_identity_rebuild",
         "enterprise_erp_cold_vault", "cloud_multi_region_failover",
         "ot_scada_bare_metal_rebuild"]
SEED_KEYS = ["RST-R01", "RST-R02", "RST-R03", "RST-R04", "RST-R05", "RST-R06"]
SEVERITY_SORTED = ["RST-R05", "RST-R06", "RST-R03", "RST-R04", "RST-R01", "RST-R02"]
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
    kcontracts.ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()
    c.execute("DELETE FROM k_govcon_nist800184_cisa_cyber_restoration_audits")


def _row(c, key, **kw):
    # Default: healthy defense mission critical vault tier, cyber restoration playbook verified
    # and clean-room reconstitution runbook (Tier-0 AD / PKI / DNS bare-metal rebuild sequence) verified, air-gapped / WORM immutable cold-vault backup isolation and cryptographic integrity hashing enforced,
    # pre-restoration malware scanning and clean-room staging sandbox validation before production cutover enforced,
    # RTO / RPO target attainment (Tier-0 RTO at most 4 hours, RPO at most 15 minutes) and out-of-band identity / key escrow readiness verified,
    # cross-region / alternate-site bare-metal failover infrastructure and vendor hardware-replacement SLA active,
    # full-scale bare-metal restoration drill 5 days ago,
    # immutable vault key and playbook recertification 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        restoration_program_name="Test Defense Mission Critical Vault",
        restoration_tier="defense_mission_critical_vault",
        contract_value_usd=1000000.0,
        cyber_restoration_playbook_verified=1, clean_room_reconstitution_runbook_tier0_ad_pki_dns_bare_metal_rebuild_sequence_verified=1,
        air_gapped_worm_immutable_cold_vault_backup_isolation_enforced=1, cryptographic_integrity_hashing_enforced=1,
        pre_restoration_malware_scanning_enforced=1, clean_room_staging_sandbox_validation_before_production_cutover_enforced=1,
        rto_rpo_target_attainment_tier0_rto_4_hours_rpo_15_minutes_verified=1, out_of_band_identity_key_escrow_readiness_verified=1,
        cross_region_alternate_site_bare_metal_failover_infrastructure_active=1,
        vendor_hardware_replacement_sla_active=1,
        restoration_system_count=120.0, open_restoration_finding_count=45.0,
        last_full_scale_bare_metal_restoration_drill_date=_ago(5), last_immutable_vault_key_and_playbook_recertification_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4100_rst", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800184_cisa_cyber_restoration_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800184_cisa_cyber_restoration_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800184_cisa_cyber_restoration_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800184_cisa_cyber_restoration_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("restoration_system_count", "open_restoration_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "restoration_system_count", "open_restoration_finding_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "restoration_program_name", "restoration_tier", "last_immutable_vault_key_and_playbook_recertification_date",
                    "last_full_scale_bare_metal_restoration_drill_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800184_cisa_cyber_restoration_audits")
    kcontracts.ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()
    kcontracts.ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800184_cisa_cyber_restoration_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800184_cisa_cyber_restoration_audits")
    d = kcontracts.build_govcon_nist800184_cisa_cyber_restoration_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()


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
    assert d["filters"] == {"restoration_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Cyber Restoration Playbook and Clean-Room Reconstitution Runbook (Tier-0 AD / PKI / DNS Bare-Metal Rebuild Sequence) Verified" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-184"
    assert "Air-Gapped / WORM Immutable Cold-Vault Backup Isolation and Cryptographic Integrity Hashing Enforced" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-53 Rev 5 CP-9"
    assert "Pre-Restoration Malware Scanning and Clean-Room Staging Sandbox Validation Before Production Cutover Enforced" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-184"
    assert "RTO / RPO Target Attainment (Tier-0 RTO At Most 4 Hours, RPO At Most 15 Minutes) and Out-of-Band Identity / Key Escrow Readiness Verified" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-34 Rev 1"
    assert "Cross-Region / Alternate-Site Bare-Metal Failover Infrastructure and Vendor Hardware-Replacement SLA Active" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-53 Rev 5 CP-7"
    assert "Periodic Full-Scale Bare-Metal Restoration Drill, Immutable Vault Key and Playbook Recertification Currency and Restoration Tier Checks" in controls[5][1]
    assert controls[5][2] == "CISA Cybersecurity Performance Goals"
    assert tuple(kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_RECERTIFICATION_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_DRILL_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, restoration_tier, contract_value_usd "
                         "FROM k_govcon_nist800184_cisa_cyber_restoration_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["defense_mission_critical_vault", "federal_tier0_identity_rebuild",
                                    "enterprise_erp_cold_vault", "cloud_multi_region_failover",
                                    "ot_scada_bare_metal_rebuild", "defense_mission_critical_vault"]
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
    assert roll["RST-04"]["failing_count"] == 1 and roll["RST-04"]["at_risk_count"] == 0
    assert roll["RST-04"]["passing_count"] == 5
    assert roll["RST-05"]["failing_count"] == 1 and roll["RST-05"]["at_risk_count"] == 0
    assert roll["RST-05"]["passing_count"] == 5
    assert roll["RST-06"]["failing_count"] == 0 and roll["RST-06"]["at_risk_count"] == 2
    assert roll["RST-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "RST-R01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["restoration_tier"] == "defense_mission_critical_vault"
    assert a["full_scale_bare_metal_restoration_drill_age_days"] == 20 and a["immutable_vault_key_and_playbook_recertification_age_days"] == 60
    assert a["restoration_system_count"] == 32.0 and a["open_restoration_finding_count"] == 0.0
    assert a["clean_room_reconstitution_runbook_tier0_ad_pki_dns_bare_metal_rebuild_sequence_verified"] == 1 and a["cryptographic_integrity_hashing_enforced"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Defense Mission Critical Vault" in a["restoration_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "RST-R02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["restoration_tier"] == "federal_tier0_identity_rebuild"
    assert b["full_scale_bare_metal_restoration_drill_age_days"] == 45 and b["immutable_vault_key_and_playbook_recertification_age_days"] == 120
    assert b["contract_value_usd"] == 180000000.0
    assert "Federal Tier-0 Identity Rebuild" in b["restoration_program_name"]


def test_seeded_at_risk_stale_immutable_vault_key_and_playbook_recertification(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RST-R03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"RST-06"}
    assert "immutable vault key and playbook recertification" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CISA Cybersecurity Performance Goals"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "RST-06"
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["restoration_tier"] == "enterprise_erp_cold_vault"
    assert x["immutable_vault_key_and_playbook_recertification_age_days"] == 420 and x["stale_immutable_vault_key_and_playbook_recertification"] is True
    assert x["stale_full_scale_bare_metal_restoration_drill"] is False
    assert x["control_results"]["RST-06"] == "at_risk"
    assert x["control_results"]["RST-05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_full_scale_bare_metal_restoration_drill(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RST-R04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"RST-06"}
    assert "full-scale bare-metal restoration drill" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CISA Cybersecurity Performance Goals"
    assert x["findings"][0]["control"] == "RST-06"
    assert "240 days ago" in x["findings"][0]["message"]
    assert x["restoration_tier"] == "cloud_multi_region_failover"
    assert x["full_scale_bare_metal_restoration_drill_age_days"] == 240 and x["stale_full_scale_bare_metal_restoration_drill"] is True
    assert x["stale_immutable_vault_key_and_playbook_recertification"] is False
    assert x["control_results"]["RST-06"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_playbook_cold_vault_and_scanning(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RST-R05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RST-01", "RST-02", "RST-03"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"RST-01", "RST-02", "RST-03"}
    assert x["restoration_tier"] == "ot_scada_bare_metal_rebuild"
    assert x["restoration_system_count"] == 8.0 and x["open_restoration_finding_count"] == 6.0
    assert x["control_results"]["RST-01"] == "fail"
    assert x["control_results"]["RST-02"] == "fail"
    assert x["control_results"]["RST-03"] == "fail"
    assert x["control_results"]["RST-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_rto_rpo_and_failover(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "RST-R06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RST-04", "RST-05"}
    assert {f["control"] for f in x["findings"]} == {"RST-04", "RST-05"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("RTO / RPO target attainment (Tier-0 RTO at most 4 hours, RPO at most 15 minutes) " in f["message"] for f in x["findings"])
    assert any("cross-region / alternate-site bare-metal failover infrastructure " in f["message"] for f in x["findings"])
    assert x["out_of_band_identity_key_escrow_readiness_verified"] == 1
    assert x["rto_rpo_target_attainment_tier0_rto_4_hours_rpo_15_minutes_verified"] == 0
    assert x["cross_region_alternate_site_bare_metal_failover_infrastructure_active"] == 0
    assert x["pre_restoration_malware_scanning_enforced"] == 1
    assert x["clean_room_staging_sandbox_validation_before_production_cutover_enforced"] == 1
    assert x["control_results"]["RST-05"] == "fail"
    assert x["control_results"]["RST-04"] == "fail"
    assert x["restoration_tier"] == "defense_mission_critical_vault"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("cyber_restoration_playbook_verified", "RST-01", "RST-01", "critical"),
    ("air_gapped_worm_immutable_cold_vault_backup_isolation_enforced", "RST-02", "RST-02", "high"),
    ("pre_restoration_malware_scanning_enforced", "RST-03", "RST-03", "high"),
    ("rto_rpo_target_attainment_tier0_rto_4_hours_rpo_15_minutes_verified", "RST-04", "RST-04", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_restoration_system_and_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"cyber_restoration_playbook_verified": 0,
                                               "restoration_system_count": 30.0, "open_restoration_finding_count": 45.0,
                                               "last_full_scale_bare_metal_restoration_drill_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RST-01", "RST-06"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "restoration systems 30.0" in msgs["RST-01"]
    assert "open restoration findings 45.0" in msgs["RST-01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-184", "CISA Cybersecurity Performance Goals"}
    d2 = _get(_custom(monkeypatch, [("ROTATE", {"clean_room_reconstitution_runbook_tier0_ad_pki_dns_bare_metal_rebuild_sequence_verified": 0}),
                                    ("RECORD", {"cross_region_alternate_site_bare_metal_failover_infrastructure_active": 0})]))
    y = _one(d2, "ROTATE")
    assert y["status"] == "non_compliant" and _codes(y) == {"RST-01"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert "clean-room reconstitution runbook (Tier-0 AD / PKI / DNS bare-metal rebuild sequence)" in y["findings"][0]["message"]
    assert y["control_results"]["RST-01"] == "fail"
    y = _one(d2, "RECORD")
    assert y["status"] == "non_compliant" and _codes(y) == {"RST-05"}
    assert y["finding_count"] == 1 and y["findings"][0]["severity"] == "high"
    assert y["control_results"]["RST-05"] == "fail"
    d3 = _get(_custom(monkeypatch, [("LEASE", {"cryptographic_integrity_hashing_enforced": 0}),
                                    ("SOCALERT", {"clean_room_staging_sandbox_validation_before_production_cutover_enforced": 0})]))
    y = _one(d3, "LEASE")
    assert y["status"] == "non_compliant" and _codes(y) == {"RST-02"}
    assert y["finding_count"] == 1 and "cryptographic integrity hashing of immutable cold-vault backups" in y["findings"][0]["message"]
    assert y["control_results"]["RST-02"] == "fail"
    y = _one(d3, "SOCALERT")
    assert y["status"] == "non_compliant" and _codes(y) == {"RST-03"}
    assert y["finding_count"] == 1 and "clean-room staging sandbox validation before production cutover" in y["findings"][0]["message"]
    assert y["control_results"]["RST-03"] == "fail"


def test_full_scale_bare_metal_restoration_drill_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D180", {"last_full_scale_bare_metal_restoration_drill_date": _ago(180)}),
        ("D181", {"last_full_scale_bare_metal_restoration_drill_date": _ago(181)}),
        ("MISSING", {"last_full_scale_bare_metal_restoration_drill_date": None}),
        ("BAD", {"last_full_scale_bare_metal_restoration_drill_date": "2026-13-01"}),
    ]))
    assert _one(d, "D180")["status"] == "compliant" and _one(d, "D180")["stale_full_scale_bare_metal_restoration_drill"] is False
    for k in ("D181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"RST-06"}, k
    assert _one(d, "MISSING")["full_scale_bare_metal_restoration_drill_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D181")["full_scale_bare_metal_restoration_drill_age_days"] == 181
    assert _one(d, "D181")["control_results"]["RST-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_immutable_vault_key_and_playbook_recertification_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E365", {"last_immutable_vault_key_and_playbook_recertification_date": _ago(365)}),
        ("E366", {"last_immutable_vault_key_and_playbook_recertification_date": _ago(366)}),
        ("MISSING", {"last_immutable_vault_key_and_playbook_recertification_date": None}),
        ("BAD", {"last_immutable_vault_key_and_playbook_recertification_date": "not-a-date"}),
    ]))
    assert _one(d, "E365")["status"] == "compliant" and _one(d, "E365")["stale_immutable_vault_key_and_playbook_recertification"] is False
    for k in ("E366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"RST-06"}, k
    assert _one(d, "E366")["immutable_vault_key_and_playbook_recertification_age_days"] == 366
    assert _one(d, "E366")["control_results"]["RST-06"] == "at_risk"


def test_invalid_restoration_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"restoration_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"restoration_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"RST-06"}
    assert x["invalid_restoration_tier"] is True
    assert x["control_results"]["RST-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_restoration_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"restoration_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"restoration_tier": "Cloud-Multi-Region-Failover"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["restoration_tier"] == "cloud_multi_region_failover"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"restoration_tier": "Federal-Tier0-Identity-Rebuild"})]))
    assert _one(d2, "TIER-ALT2")["restoration_tier"] == "federal_tier0_identity_rebuild"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cryptographic_integrity_hashing_enforced": 0, "last_immutable_vault_key_and_playbook_recertification_date": None,
                   "last_full_scale_bare_metal_restoration_drill_date": None, "restoration_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"RST-02", "RST-06"}
    assert x["finding_count"] == 4
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_restoration_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, restoration_tier="defense_mission_critical_vault")) == ["RST-R06", "RST-R01"]
    d = _get(client, restoration_tier="cloud_multi_region_failover")
    assert _keys(d) == ["RST-R04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["restoration_tier"] == "cloud_multi_region_failover"
    assert _keys(_get(client, restoration_tier="Defense-Mission-Critical-Vault")) == ["RST-R06", "RST-R01"]
    assert _get(client, restoration_tier="federal_tier0_identity_rebuild")["summary"]["total_records"] == 1
    assert _get(client, restoration_tier="enterprise_erp_cold_vault")["summary"]["total_records"] == 1
    assert _get(client, restoration_tier="ot_scada_bare_metal_rebuild")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["RST-R05", "RST-R06"]
    assert _keys(_get(client, status="at_risk")) == ["RST-R03", "RST-R04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["RST-R01", "RST-R02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", restoration_tier="ot_scada_bare_metal_rebuild")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", restoration_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"restoration_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_full_scale_bare_metal_restoration_drill_date": _ago(5),
                                            "last_immutable_vault_key_and_playbook_recertification_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=180)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"RST-06"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800184_cisa_cyber_restoration_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=400))
    y = _one(d, "ASOF")
    assert _codes(y) == {"RST-06"} and y["finding_count"] == 2
    assert y["stale_immutable_vault_key_and_playbook_recertification"] is True and y["stale_full_scale_bare_metal_restoration_drill"] is True


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800184_cisa_cyber_restoration_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-184 & CISA Enterprise Cyber Event Restoration, Immutable Cold-Vault & Bare-Metal Failover Readiness Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "RST-R01" in r2.text and "RST-R05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, pre_restoration_malware_scanning_enforced=0)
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
    d = kcontracts.build_govcon_nist800184_cisa_cyber_restoration_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "restoration_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"RST-R03", "RST-R04", "RST-R05", "RST-R06"}
    assert d["findings"][0]["record_code"] == "RST-R05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-184", "NIST SP 800-53 Rev 5 CP-9", "NIST SP 800-34 Rev 1",
                       "NIST SP 800-53 Rev 5 CP-7", "CISA Cybersecurity Performance Goals"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4100_govcon_nist800184_cisa_cyber_restoration_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800184_cisa_cyber_restoration_audit)
    src += inspect.getsource(kcontracts._rst4100_rows)
    assert "FROM k_govcon_nist800184_cisa_cyber_restoration_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800184_cisa_cyber_restoration_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800184_cisa_cyber_restoration_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800184_cisa_cyber_restoration_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800184_cisa_cyber_restoration_audit).lower()
    block += kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800184_CISA_CYBER_RESTORATION_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
