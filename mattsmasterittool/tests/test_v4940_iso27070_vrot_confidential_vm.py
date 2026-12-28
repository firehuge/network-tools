"""Tests for v49.40 GovCon/Enterprise ISO/IEC 27070 Virtualized Root-of-Trust (vRoT) & Confidential VM Attestation Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4940_vrot_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v4940_iso27070_vrot_confidential_vm_audits"

URL = "/api/v1/kcontracts/iso27070-vrot-confidential-vm-audits"
KEY = ("GET", URL)
TABLE = "k_govcon_iso27070_vrot_confidential_vm_audits"
INDEX = "k_govcon_iso27070_vrot_confidential_vm_audits_org_key"
COLUMNS = (
    "id", "org_id", "contract_id", "audit_key", "contract_code", "system_name", "system_type",
    "contract_value_usd", "hardware_rot_vrot_binding_verified", "confidential_vm_memory_encryption_active", "remote_attestation_quote_policy_enforced",
    "vtpm_state_sealed_per_tenant_isolated", "vrot_live_migration_re_attestation_required", "measured_boot_ima_chain_verified",
    "vrot_key_rotation_revocation_tested", "vrot_attestation_audit_trail_archived",
    "cvm_node_count", "vrot_instance_count", "last_vrot_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_iso27070_vrot_confidential_vm_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("hardware_rot_vrot_binding_verified", "confidential_vm_memory_encryption_active", "remote_attestation_quote_policy_enforced",
             "vtpm_state_sealed_per_tenant_isolated", "vrot_live_migration_re_attestation_required", "measured_boot_ima_chain_verified",
             "vrot_key_rotation_revocation_tested", "vrot_attestation_audit_trail_archived")
SUMMARY_KEYS = (
    "total", "compliant", "at_risk", "non_compliant",
    "portfolio_value_usd", "at_risk_or_non_compliant_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_CLAUSE_REFS)
CONTROLS = ["VRT-R01", "VRT-R02", "VRT-R03", "VRT-R04", "VRT-R05",
            "VRT-R06", "VRT-R07", "VRT-R08", "VRT-R09"]
TYPES = ["federal_civilian_vrot_confidential_vm", "defense_mission_vrot_confidential_vm",
         "enterprise_corporate_vrot_confidential_vm", "healthcare_clinical_vrot_confidential_vm",
         "contractor_shared_service_vrot_confidential_vm"]
SEED_KEYS = ["VRT-01", "VRT-02", "VRT-03", "VRT-04", "VRT-05", "VRT-06"]
SEVERITY_SORTED = ["VRT-05", "VRT-06", "VRT-03", "VRT-04", "VRT-01", "VRT-02"]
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
    kcontracts.ensure_iso27070_vrot_confidential_vm_audits_table()
    c.execute("DELETE FROM k_govcon_iso27070_vrot_confidential_vm_audits")


def _row(c, key, **kw):
    # Default: healthy federal civilian vRoT confidential VM system type,
    # each virtualized root-of-trust instance cryptographically bound to a host TPM 2.0 / HSM hardware root,
    # confidential VMs enforce AMD SEV-SNP / Intel TDX hardware memory encryption protecting guest RAM from host admins,
    # remote attestation quotes verified against signed PCR/launch-measurement baselines before releasing secrets,
    # virtual TPM NVRAM state encrypted with per-tenant keys and strictly isolated across hypervisor guests,
    # VM live moves across hosts require encrypted state transport and fresh post-move attestation before key unseal,
    # guest UEFI Secure Boot, kernel, and initrd hashes extended into vTPM PCRs and checked at boot,
    # endorsement and attestation signing keys support scheduled rotation and rapid CRL/OCSP revocation,
    # all attestation pass/fail quotes, PCR drifts, and key-unseal denials logged to immutable SIEM storage,
    # quarterly ISO/IEC 27070 virtualized root-of-trust and confidential VM attestation review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, audit_key=key, contract_code="DEMO-C-0001",
        system_name="Test Federal Civilian vRoT Confidential VM Attestation",
        system_type="federal_civilian_vrot_confidential_vm",
        contract_value_usd=1000000.0,
        hardware_rot_vrot_binding_verified=1, confidential_vm_memory_encryption_active=1, remote_attestation_quote_policy_enforced=1,
        vtpm_state_sealed_per_tenant_isolated=1, vrot_live_migration_re_attestation_required=1, measured_boot_ima_chain_verified=1,
        vrot_key_rotation_revocation_tested=1, vrot_attestation_audit_trail_archived=1,
        cvm_node_count=120.0, vrot_instance_count=45.0,
        last_vrot_review_date=_ago(10),
        notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["items"] if x["audit_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["audit_key"] for x in d["items"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("demo seed not in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4940_vrot", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_iso27070_vrot_confidential_vm_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_iso27070_vrot_confidential_vm_audits)").fetchall() if r[2]]
        assert INDEX in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(k_govcon_iso27070_vrot_confidential_vm_audits_org_key)").fetchall()]
        assert cols == ["org_id", "audit_key"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("cvm_node_count", "vrot_instance_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "cvm_node_count", "vrot_instance_count"):
            assert notnull[col] == 1, col
        for col in ("audit_key", "contract_code", "system_name", "system_type", "last_vrot_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_iso27070_vrot_confidential_vm_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27070_vrot_confidential_vm_audits")
    kcontracts.ensure_iso27070_vrot_confidential_vm_audits_table()
    kcontracts.ensure_iso27070_vrot_confidential_vm_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27070_vrot_confidential_vm_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["items"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 9
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_iso27070_vrot_confidential_vm_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27070_vrot_confidential_vm_audits")
    d = kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits(None, 1)
    assert d["items"] == [] and d["summary"]["total"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_iso27070_vrot_confidential_vm_audits_table()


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
    assert d["items"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert sm["overall_status"] == "green"
    assert [c["control"] for c in sm["control_rollup"]] == CONTROLS
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"status": None, "severity": None, "contract_code": None,
                            "system_type": None, "search": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "items", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_nine_controls_defined():
    controls = kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Each Virtualized Root-of-Trust Instance Cryptographically Bound to a Host TPM 2.0 / HSM Hardware Root" in controls[0][1]
    assert controls[0][2] == "ISO-27070-S5"
    assert "Confidential VMs Enforce AMD SEV-SNP / Intel TDX Hardware Memory Encryption Protecting Guest RAM from Host Admins" in controls[1][1]
    assert controls[1][2] == "NIST-800-53-SC-28"
    assert "Remote Attestation Quotes Verified Against Signed PCR/Launch-Measurement Baselines Before Releasing Secrets" in controls[2][1]
    assert controls[2][2] == "ISO-27070-S6"
    assert "Virtual TPM NVRAM State Encrypted with Per-Tenant Keys and Strictly Isolated Across Hypervisor Guests" in controls[3][1]
    assert controls[3][2] == "TCG-VTPM-2.0"
    assert "VM Live Moves Across Hosts Require Encrypted State Transport and Fresh Post-Move Attestation Before Key Unseal" in controls[4][1]
    assert controls[4][2] == "ISO-27070-S7"
    assert "Guest UEFI Secure Boot, Kernel, and Initrd Hashes Extended into vTPM PCRs and Checked at Boot" in controls[5][1]
    assert controls[5][2] == "NIST-800-53-SI-7"
    assert "Endorsement and Attestation Signing Keys Support Scheduled Rotation and Rapid CRL/OCSP Revocation" in controls[6][1]
    assert controls[6][2] == "NIST-800-193"
    assert "All Attestation Pass/Fail Quotes, PCR Drifts, and Key-Unseal Denials Logged to Immutable SIEM Storage" in controls[7][1]
    assert controls[7][2] == "ISO-27070-S8"
    assert "Quarterly ISO/IEC 27070 Virtualized Root-of-Trust and Confidential VM Attestation Review Completed Within 90 Days" in controls[8][1]
    assert tuple(kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_SYSTEM_TYPES) == tuple(TYPES)
    assert kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_REVIEW_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits).parameters
    assert list(params) == ["s", "org_id", "status", "severity", "contract_code", "system_type", "search"]
    for name in ("status", "severity", "contract_code", "system_type", "search"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT audit_key, system_type, contract_value_usd, contract_code "
                         "FROM k_govcon_iso27070_vrot_confidential_vm_audits WHERE org_id=1 ORDER BY audit_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_civilian_vrot_confidential_vm", "defense_mission_vrot_confidential_vm",
                                    "enterprise_corporate_vrot_confidential_vm", "healthcare_clinical_vrot_confidential_vm",
                                    "contractor_shared_service_vrot_confidential_vm", "federal_civilian_vrot_confidential_vm"]
    assert sum(r[2] for r in rows) == 920000000.0
    assert all(r[3] for r in rows)


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["portfolio_value_usd"] == 920000000.0
    assert sm["at_risk_or_non_compliant_value_usd"] == 520000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["items"]:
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
    for cid in ("VRT-R01", "VRT-R03", "VRT-R08", "VRT-R04", "VRT-R07"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("VRT-R02", "VRT-R05", "VRT-R06"):
        assert roll[cid]["failing_count"] == 0 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 6, cid
    assert roll["VRT-R09"]["failing_count"] == 0 and roll["VRT-R09"]["at_risk_count"] == 2
    assert roll["VRT-R09"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "VRT-01")
    assert a["status"] == "compliant" and a["severity"] == "low"
    assert a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["system_type"] == "federal_civilian_vrot_confidential_vm"
    assert a["vrot_review_age_days"] == 20
    assert a["cvm_node_count"] == 240.0 and a["vrot_instance_count"] == 6200.0
    assert a["hardware_rot_vrot_binding_verified"] == 1 and a["vrot_attestation_audit_trail_archived"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert a["contract_code"] == "DEMO-C-0001"
    assert "Federal Civilian vRoT Confidential VM" in a["system_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "VRT-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["system_type"] == "defense_mission_vrot_confidential_vm"
    assert b["vrot_review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Defense Mission vRoT Confidential VM" in b["system_name"]


def test_seeded_at_risk_stale_vrot_review_enterprise_corporate_vrot_confidential_vm(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "VRT-03")
    assert x["status"] == "at_risk" and x["severity"] == "medium"
    assert _codes(x) == {"VRT-R09"}
    assert "quarterly ISO/IEC 27070 virtualized root-of-trust and confidential VM attestation review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO-27070-S5"
    assert x["findings"][0]["control"] == "VRT-R09"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["system_type"] == "enterprise_corporate_vrot_confidential_vm"
    assert x["vrot_review_age_days"] == 145 and x["stale_vrot_review"] is True
    assert x["invalid_system_type"] is False
    assert x["control_results"]["VRT-R09"] == "at_risk"
    assert x["control_results"]["VRT-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_vrot_review_healthcare_clinical_vrot_confidential_vm(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "VRT-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"VRT-R09"}
    assert "quarterly ISO/IEC 27070 virtualized root-of-trust and confidential VM attestation review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO-27070-S5"
    assert x["findings"][0]["control"] == "VRT-R09"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["system_type"] == "healthcare_clinical_vrot_confidential_vm"
    assert x["vrot_review_age_days"] == 120 and x["stale_vrot_review"] is True
    assert x["control_results"]["VRT-R09"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_hardware_binding_quote_policy_and_audit_trail(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "VRT-05")
    assert x["status"] == "non_compliant" and x["severity"] == "critical"
    assert _codes(x) == {"VRT-R01", "VRT-R03", "VRT-R08"}
    assert {f["severity"] for f in x["findings"]} == {"critical"}
    assert {f["control"] for f in x["findings"]} == {"VRT-R01", "VRT-R03", "VRT-R08"}
    assert x["system_type"] == "contractor_shared_service_vrot_confidential_vm"
    assert x["cvm_node_count"] == 60.0 and x["vrot_instance_count"] == 1500.0
    assert x["control_results"]["VRT-R01"] == "fail"
    assert x["control_results"]["VRT-R03"] == "fail"
    assert x["control_results"]["VRT-R08"] == "fail"
    assert x["control_results"]["VRT-R02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_vtpm_sealing_and_key_rotation(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "VRT-06")
    assert x["status"] == "non_compliant" and x["severity"] == "high"
    assert _codes(x) == {"VRT-R04", "VRT-R07"}
    assert {f["control"] for f in x["findings"]} == {"VRT-R04", "VRT-R07"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("virtual TPM NVRAM state is not " in f["message"]
               for f in x["findings"])
    assert any("endorsement and attestation signing keys do not " in f["message"]
               for f in x["findings"])
    assert x["vtpm_state_sealed_per_tenant_isolated"] == 0 and x["vrot_key_rotation_revocation_tested"] == 0
    assert x["hardware_rot_vrot_binding_verified"] == 1 and x["confidential_vm_memory_encryption_active"] == 1
    assert x["vrot_attestation_audit_trail_archived"] == 1
    assert x["control_results"]["VRT-R04"] == "fail"
    assert x["control_results"]["VRT-R07"] == "fail"
    assert x["system_type"] == "federal_civilian_vrot_confidential_vm"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("hardware_rot_vrot_binding_verified", "VRT-R01", "VRT-R01", "critical"),
    ("confidential_vm_memory_encryption_active", "VRT-R02", "VRT-R02", "high"),
    ("remote_attestation_quote_policy_enforced", "VRT-R03", "VRT-R03", "critical"),
    ("vtpm_state_sealed_per_tenant_isolated", "VRT-R04", "VRT-R04", "high"),
    ("vrot_attestation_audit_trail_archived", "VRT-R08", "VRT-R08", "critical"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    for extra_col, extra_code in (("vrot_live_migration_re_attestation_required", "VRT-R05"),
                                  ("measured_boot_ima_chain_verified", "VRT-R06"),
                                  ("vrot_key_rotation_revocation_tested", "VRT-R07")):
        e = _one(_get(_custom(monkeypatch, [("EXTRA", {extra_col: 0})])), "EXTRA")
        assert e["status"] == "non_compliant" and e["severity"] == "high" and _codes(e) == {extra_code}
        assert e["control_results"][extra_code] == "fail"
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == severity and x["findings"][0]["control"] == control
    assert x["severity"] == severity
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_cvm_node_and_vrot_instance_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"hardware_rot_vrot_binding_verified": 0,
                                               "cvm_node_count": 30.0, "vrot_instance_count": 45.0,
                                               "last_vrot_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"VRT-R01", "VRT-R09"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "confidential VM nodes 30.0" in msgs["VRT-R01"]
    assert "vRoT instances 45.0" in msgs["VRT-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"ISO-27070-S5"}


def test_vrot_confidential_vm_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_vrot_review_date": _ago(90)}),
        ("D91", {"last_vrot_review_date": _ago(91)}),
        ("MISSING", {"last_vrot_review_date": None}),
        ("BAD", {"last_vrot_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_vrot_review"] is False
    assert _one(d, "D90")["vrot_review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"VRT-R09"}, k
    assert _one(d, "MISSING")["vrot_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["vrot_review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["VRT-R09"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_system_type_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TYPE-BAD", {"system_type": "type_unknown"}), ("TYPE-OK", {}),
                                  ("TYPE-NONE", {"system_type": None})]))
    x = _one(d, "TYPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"VRT-R09"}
    assert x["invalid_system_type"] is True
    assert x["control_results"]["VRT-R09"] == "at_risk"
    assert _one(d, "TYPE-NONE")["status"] == "at_risk"
    assert _one(d, "TYPE-OK")["status"] == "compliant"


def test_all_recognized_system_types_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TYPE-{i}", {"system_type": m}) for i, m in enumerate(TYPES)]
                     + [("TYPE-ALT", {"system_type": "Contractor-Shared-Service-Vrot-Confidential-Vm"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total"] == 6
    assert _one(d, "TYPE-ALT")["system_type"] == "contractor_shared_service_vrot_confidential_vm"
    d2 = _get(_custom(monkeypatch, [("TYPE-ALT2", {"system_type": "Defense-Mission-Vrot-Confidential-Vm"})]))
    assert _one(d2, "TYPE-ALT2")["system_type"] == "defense_mission_vrot_confidential_vm"
    assert _one(d2, "TYPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"vrot_attestation_audit_trail_archived": 0, "last_vrot_review_date": None, "system_type": "type_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"VRT-R09", "VRT-R08"}
    assert x["finding_count"] == 3
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_system_type_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, system_type="federal_civilian_vrot_confidential_vm")) == ["VRT-06", "VRT-01"]
    d = _get(client, system_type="healthcare_clinical_vrot_confidential_vm")
    assert _keys(d) == ["VRT-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["system_type"] == "healthcare_clinical_vrot_confidential_vm"
    assert _keys(_get(client, system_type="Federal-Civilian-Vrot-Confidential-Vm")) == ["VRT-06", "VRT-01"]
    assert _get(client, system_type="defense_mission_vrot_confidential_vm")["summary"]["total"] == 1
    assert _get(client, system_type="enterprise_corporate_vrot_confidential_vm")["summary"]["total"] == 1
    assert _get(client, system_type="contractor_shared_service_vrot_confidential_vm")["summary"]["total"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["VRT-05", "VRT-06"]
    assert _keys(_get(client, status="at_risk")) == ["VRT-03", "VRT-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["VRT-01", "VRT-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", system_type="contractor_shared_service_vrot_confidential_vm")["summary"]["total"] == 1


def test_contract_code_and_severity_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, contract_code="DEMO-C-0002")
    assert _keys(d) == ["VRT-05", "VRT-02"] and d["filters"]["contract_code"] == "DEMO-C-0002"
    assert d["summary"]["non_compliant"] == 1
    assert _keys(_get(client, contract_code="demo-c-0003")) == ["VRT-06", "VRT-03"]
    assert _get(client, contract_code="DEMO-C-9999")["summary"]["total"] == 0
    d = kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits(None, 1, contract_code="DEMO-C-0001")
    assert _keys(d) == ["VRT-04", "VRT-01"] and d["summary"]["at_risk"] == 1
    assert _keys(_get(client, severity="critical")) == ["VRT-05"]
    assert _keys(_get(client, severity="high")) == ["VRT-06"]
    assert _keys(_get(client, severity="medium")) == ["VRT-03", "VRT-04"]
    d = _get(client, severity="low")
    assert _keys(d) == ["VRT-01", "VRT-02"] and d["filters"]["severity"] == "low"


def test_search_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, search="contractor")
    assert _keys(d) == ["VRT-05"] and d["filters"]["search"] == "contractor"
    assert _keys(_get(client, search="VRT-03")) == ["VRT-03"]
    assert _keys(_get(client, search="healthcare clinical")) == ["VRT-04"]
    assert _get(client, search="no-such-system")["summary"]["total"] == 0
    d = kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits(None, 1, search="defense")
    assert _keys(d) == ["VRT-02"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", system_type="type_9", severity="bogus")
    assert d["summary"]["total"] == 6
    assert d["filters"] == {"status": None, "severity": None, "contract_code": None,
                            "system_type": None, "search": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# ISO/IEC 27070 Virtualized Root-of-Trust and Confidential VM Attestation Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "VRT-01" in r2.text and "VRT-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, measured_boot_ima_chain_verified=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["portfolio_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk_or_non_compliant_value_usd"] == 6000.0
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total"] == 0
    with conn() as c:
        _reset(c)
        _row(c, "LINK-01", contract_code="DEMO-C-0001", contract_id=None)
        _row(c, "LINK-02", contract_code="NO-SUCH-CONTRACT", contract_id=None)
        _row(c, "LINK-03", contract_code="DEMO-C-0002", contract_id=77)
        try:
            hit = c.execute("SELECT id FROM fin_customer_contracts WHERE org_id=1 AND contract_no='DEMO-C-0001'").fetchone()
        except sqlite3.Error:
            hit = None
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    if hit is not None:
        assert _one(d, "LINK-01")["linked_contract_id"] == hit[0]
    assert _one(d, "LINK-02")["linked_contract_id"] is None
    assert _one(d, "LINK-03")["linked_contract_id"] == 77


def test_builder_without_org_returns_empty():
    d = kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits(None, None)
    assert d["items"] == [] and d["org_id"] is None
    assert d["summary"]["total"] == 0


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
        assert set(f) == {"code", "severity", "control", "audit_key", "contract_code", "system_name",
                          "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["audit_key"] for f in d["findings"]} == {"VRT-03", "VRT-04", "VRT-05", "VRT-06"}
    assert d["findings"][0]["audit_key"] == "VRT-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("ISO-27070-S5", "ISO-27070-S6", "ISO-27070-S7", "ISO-27070-S8",
              "NIST-800-193", "NIST-800-53-SC-28", "NIST-800-53-SI-7", "TCG-VTPM-2.0"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4940_iso27070_vrot_confidential_vm.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits)
    src += inspect.getsource(kcontracts._vrt4940_rows)
    assert "FROM k_govcon_iso27070_vrot_confidential_vm_audits WHERE org_id = ?" in src
    assert "ensure_iso27070_vrot_confidential_vm_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_v4940_iso27070_vrot_confidential_vm_audits).lower()
    block += inspect.getsource(kcontracts.render_v4940_iso27070_vrot_confidential_vm_markdown).lower()
    block += inspect.getsource(kcontracts.api_kcontracts_iso27070_vrot_confidential_vm_audits).lower()
    block += kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_SCHEMA.lower()
    block += repr(kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_CONTROLS).lower()
    block += repr(kcontracts.ISO27070_VROT_CONFIDENTIAL_VM_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
