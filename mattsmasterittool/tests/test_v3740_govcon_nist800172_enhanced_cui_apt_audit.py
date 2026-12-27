"""Tests for v37.40 GovCon/Enterprise NIST SP 800-172 Enhanced Security Requirements for Protecting High-Value CUI & APT-Resilient Enclaves Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3740_ecu_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist800172_enhanced_cui_apt_audits"

URL = "/api/v1/contracts/govcon-nist800172-enhanced-cui-apt-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist800172_enhanced_cui_apt_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "cui_enclave_name", "enclave_tier",
    "contract_value_usd", "dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_enforced", "cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_enforced",
    "automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_enforced", "continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_enforced",
    "protected_high_value_cui_asset_count", "open_apt_containment_gap_count",
    "last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date", "last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist800172_enhanced_cui_apt_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_enforced", "cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_enforced",
             "automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_enforced", "continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_enforced")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_CLAUSE_REFS)
CONTROLS = ["ECU-C01", "ECU-C02", "ECU-C03", "ECU-C04", "ECU-C05", "ECU-C06"]
TIERS = ["critical_defense_cui_enclave", "high_value_asset_apt_zone",
         "dual_auth_privileged_ops_tier", "air_gapped_engineering_design_vault",
         "contractor_cmmc_level3_boundary"]
SEED_KEYS = ["ECU-01", "ECU-02", "ECU-03", "ECU-04", "ECU-05", "ECU-06"]
SEVERITY_SORTED = ["ECU-05", "ECU-06", "ECU-03", "ECU-04", "ECU-01", "ECU-02"]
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
    kcontracts.ensure_govcon_nist800172_enhanced_cui_apt_audits_table()
    c.execute("DELETE FROM k_govcon_nist800172_enhanced_cui_apt_audits")


def _row(c, key, **kw):
    # Default: healthy critical defense CUI enclave, dual-person authorization and hardware cryptographic token enforcement
    # for high-value CUI access enforced, cryptographic domain separation, non-persistent VDI/jump-host sessions
    # and hardware-enforced enclave isolation enforced,
    # automated software-integrity allowlisting, hardware root-of-trust attestation and memory-safe execution guards enforced,
    # continuous 24x7 SOC threat-hunting, cyber-deception telemetry and adversary-resilient containment playbooks enforced,
    # enhanced CUI enclave boundary and dual-authorization access audit 5 days ago,
    # adversary-emulation APT tabletop and enclave containment readiness exercise 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key,
        cui_enclave_name="Test Critical Defense CUI Enclave",
        enclave_tier="critical_defense_cui_enclave",
        contract_value_usd=1000000.0,
        dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_enforced=1, cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_enforced=1,
        automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_enforced=1, continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_enforced=1,
        protected_high_value_cui_asset_count=120.0, open_apt_containment_gap_count=45.0,
        last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date=_ago(5), last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date=_ago(40),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3740_ecu", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist800172_enhanced_cui_apt_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist800172_enhanced_cui_apt_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist800172_enhanced_cui_apt_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist800172_enhanced_cui_apt_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("protected_high_value_cui_asset_count", "open_apt_containment_gap_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "protected_high_value_cui_asset_count", "open_apt_containment_gap_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "cui_enclave_name", "enclave_tier", "last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date",
                    "last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist800172_enhanced_cui_apt_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800172_enhanced_cui_apt_audits")
    kcontracts.ensure_govcon_nist800172_enhanced_cui_apt_audits_table()
    kcontracts.ensure_govcon_nist800172_enhanced_cui_apt_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800172_enhanced_cui_apt_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800172_enhanced_cui_apt_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist800172_enhanced_cui_apt_audits")
    d = kcontracts.build_govcon_nist800172_enhanced_cui_apt_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist800172_enhanced_cui_apt_audits_table()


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
    assert d["filters"] == {"enclave_tier": None, "status": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Dual-Person Authorization and Hardware Cryptographic Token Enforcement for High-Value CUI Access" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-172 3.1.1e / 3.5.3e"
    assert "Cryptographic Domain Separation, Non-Persistent VDI/Jump-Host Sessions and Hardware-Enforced Enclave Isolation" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-172 3.13.4e"
    assert "Automated Software-Integrity Allowlisting, Hardware Root-of-Trust Attestation and Memory-Safe Execution Guards" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-172 3.4.3e"
    assert "Continuous 24x7 SOC Threat-Hunting, Cyber-Deception Telemetry and Adversary-Resilient Containment Playbooks" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-172 3.11.1e / 3.14.3e"
    assert "Enhanced CUI Enclave Boundary and Dual-Authorization Access Audit Current (30 Days or Less)" in controls[4][1]
    assert controls[4][2] == "NIST SP 800-172"
    assert "Adversary-Emulation APT Tabletop and Enclave Containment Readiness Exercise Current (90 Days or Less)" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-172"
    assert tuple(kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_APT_TABLETOP_EXERCISE_MAX_AGE_DAYS == 90
    assert kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_BOUNDARY_ACCESS_AUDIT_MAX_AGE_DAYS == 30
    assert kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_APT_TABLETOP_EXERCISE_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, enclave_tier, contract_value_usd "
                         "FROM k_govcon_nist800172_enhanced_cui_apt_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["critical_defense_cui_enclave", "high_value_asset_apt_zone",
                                    "dual_auth_privileged_ops_tier", "air_gapped_engineering_design_vault",
                                    "contractor_cmmc_level3_boundary", "critical_defense_cui_enclave"]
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
    assert sorted(by["at_risk"]) == [135000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [110000000.0, 130000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 280000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:3]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["ECU-C04"]["failing_count"] == 1 and roll["ECU-C04"]["passing_count"] == 5
    for cid in ("ECU-C05", "ECU-C06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 1, cid
        assert roll[cid]["passing_count"] == 5, cid
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "ECU-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["enclave_tier"] == "critical_defense_cui_enclave"
    assert a["enhanced_cui_enclave_boundary_dual_authorization_access_audit_age_days"] == 5 and a["adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_age_days"] == 30
    assert a["protected_high_value_cui_asset_count"] == 360.0 and a["open_apt_containment_gap_count"] == 0.0
    assert a["cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_enforced"] == 1 and a["automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_enforced"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Critical Defense CUI Enclave" in a["cui_enclave_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "ECU-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["enclave_tier"] == "high_value_asset_apt_zone"
    assert b["enhanced_cui_enclave_boundary_dual_authorization_access_audit_age_days"] == 10 and b["adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "High Value Asset APT Zone" in b["cui_enclave_name"]


def test_seeded_at_risk_stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ECU-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-172"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "ECU-C06"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["enclave_tier"] == "dual_auth_privileged_ops_tier"
    assert x["adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_age_days"] == 140 and x["stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise"] is True
    assert x["stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"] is False
    assert x["control_results"]["ECU-C06"] == "at_risk"
    assert x["control_results"]["ECU-C05"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ECU-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-172"
    assert x["findings"][0]["control"] == "ECU-C05"
    assert "75 days ago" in x["findings"][0]["message"]
    assert x["enclave_tier"] == "air_gapped_engineering_design_vault"
    assert x["enhanced_cui_enclave_boundary_dual_authorization_access_audit_age_days"] == 75 and x["stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"] is True
    assert x["stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise"] is False
    assert x["control_results"]["ECU-C05"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_dual_person_domain_separation_and_integrity_guards(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ECU-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_not_enforced", "cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_not_enforced",
                         "automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"ECU-C01", "ECU-C02", "ECU-C03"}
    assert x["enclave_tier"] == "contractor_cmmc_level3_boundary"
    assert x["protected_high_value_cui_asset_count"] == 130.0 and x["open_apt_containment_gap_count"] == 9.0
    assert x["control_results"]["ECU-C01"] == "fail"
    assert x["control_results"]["ECU-C02"] == "fail"
    assert x["control_results"]["ECU-C03"] == "fail"
    assert x["control_results"]["ECU-C04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_soc_threat_hunting_containment_playbooks(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ECU-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_not_enforced"}
    assert {f["control"] for f in x["findings"]} == {"ECU-C04"}
    assert x["continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_enforced"] == 0
    assert x["enclave_tier"] == "critical_defense_cui_enclave"
    assert x["contract_value_usd"] == 110000000.0


@pytest.mark.parametrize("col,code,control", [
    ("dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_enforced", "dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_not_enforced", "ECU-C01"),
    ("cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_enforced", "cryptographic_domain_separation_non_persistent_vdi_jump_host_sessions_hardware_enforced_enclave_isolation_not_enforced", "ECU-C02"),
    ("automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_enforced", "automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_not_enforced", "ECU-C03"),
    ("continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_enforced", "continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_not_enforced", "ECU-C04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_cui_asset_and_containment_gap_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_enforced": 0,
                                               "protected_high_value_cui_asset_count": 30.0, "open_apt_containment_gap_count": 45.0,
                                               "last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": _ago(45)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "protected high-value CUI assets 30.0" in msgs["dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_not_enforced"]
    assert "open APT containment gaps 45.0" in msgs["dual_person_authorization_hardware_cryptographic_token_high_value_cui_access_not_enforced"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-172 3.1.1e / 3.5.3e", "NIST SP 800-172"}


def test_enhanced_cui_enclave_boundary_dual_authorization_access_audit_30_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D30", {"last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": _ago(30)}),
        ("D31", {"last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": _ago(31)}),
        ("MISSING", {"last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": None}),
        ("BAD", {"last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "D30")["status"] == "compliant" and _one(d, "D30")["stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"] is False
    for k in ("D31", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"}, k
    assert _one(d, "MISSING")["enhanced_cui_enclave_boundary_dual_authorization_access_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D31")["enhanced_cui_enclave_boundary_dual_authorization_access_audit_age_days"] == 31
    assert _one(d, "D31")["control_results"]["ECU-C05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("E90", {"last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date": _ago(90)}),
        ("E91", {"last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date": _ago(91)}),
        ("MISSING", {"last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date": None}),
        ("BAD", {"last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date": "not-a-date"}),
    ]))
    assert _one(d, "E90")["status"] == "compliant" and _one(d, "E90")["stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise"] is False
    for k in ("E91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise"}, k
    assert _one(d, "E91")["adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_age_days"] == 91
    assert _one(d, "E91")["control_results"]["ECU-C06"] == "at_risk"


def test_invalid_enclave_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"enclave_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"enclave_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_enclave_tier"}
    assert x["control_results"]["ECU-C06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_enclave_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"enclave_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"enclave_tier": "Dual-Auth-Privileged-Ops-Tier"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["enclave_tier"] == "dual_auth_privileged_ops_tier"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"enclave_tier": "High-Value-Asset-APT-Zone"})]))
    assert _one(d2, "TIER-ALT2")["enclave_tier"] == "high_value_asset_apt_zone"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_enforced": 0, "last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date": None,
                   "last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": None, "enclave_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"automated_software_integrity_allowlisting_hardware_root_of_trust_attestation_memory_safe_execution_guards_not_enforced", "stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise",
                         "stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit", "invalid_enclave_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_enclave_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, enclave_tier="critical_defense_cui_enclave")) == ["ECU-06", "ECU-01"]
    d = _get(client, enclave_tier="air_gapped_engineering_design_vault")
    assert _keys(d) == ["ECU-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["enclave_tier"] == "air_gapped_engineering_design_vault"
    assert _keys(_get(client, enclave_tier="Critical-Defense-CUI-Enclave")) == ["ECU-06", "ECU-01"]
    assert _get(client, enclave_tier="high_value_asset_apt_zone")["summary"]["total_records"] == 1
    assert _get(client, enclave_tier="dual_auth_privileged_ops_tier")["summary"]["total_records"] == 1
    assert _get(client, enclave_tier="contractor_cmmc_level3_boundary")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["ECU-05", "ECU-06"]
    assert _keys(_get(client, status="at_risk")) == ["ECU-03", "ECU-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["ECU-01", "ECU-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", enclave_tier="contractor_cmmc_level3_boundary")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", enclave_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"enclave_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_enhanced_cui_enclave_boundary_dual_authorization_access_audit_date": _ago(5),
                                            "last_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_nist800172_enhanced_cui_apt_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=300))
    assert _codes(_one(d, "ASOF")) == {"stale_adversary_emulation_apt_tabletop_enclave_containment_readiness_exercise", "stale_enhanced_cui_enclave_boundary_dual_authorization_access_audit"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist800172_enhanced_cui_apt_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-172 Enhanced Security Requirements for Protecting High-Value CUI & APT-Resilient Enclaves Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "ECU-01" in r2.text and "ECU-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, continuous_24x7_soc_threat_hunting_cyber_deception_telemetry_adversary_resilient_containment_playbooks_enforced=0)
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
    d = kcontracts.build_govcon_nist800172_enhanced_cui_apt_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "cui_enclave_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"ECU-03", "ECU-04", "ECU-05", "ECU-06"}
    assert d["findings"][0]["record_code"] == "ECU-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-172 3.1.1e / 3.5.3e",
                       "NIST SP 800-172 3.13.4e",
                       "NIST SP 800-172 3.4.3e",
                       "NIST SP 800-172 3.11.1e / 3.14.3e",
                       "NIST SP 800-172"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3740_govcon_nist800172_enhanced_cui_apt_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist800172_enhanced_cui_apt_audit)
    src += inspect.getsource(kcontracts._ecu3740_rows)
    assert "FROM k_govcon_nist800172_enhanced_cui_apt_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist800172_enhanced_cui_apt_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist800172_enhanced_cui_apt_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist800172_enhanced_cui_apt_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist800172_enhanced_cui_apt_audit).lower()
    block += kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST800172_ENHANCED_CUI_APT_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
