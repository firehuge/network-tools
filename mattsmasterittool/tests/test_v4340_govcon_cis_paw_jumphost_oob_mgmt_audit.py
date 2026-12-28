"""Tests for v43.40 GovCon/Enterprise NIST SP 800-53 Rev 5 & CIS Enterprise Privileged Workstation (PAW), Jump-Host & Out-of-Band Management Enclave Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4340_paw_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v4340_govcon_cis_paw_jumphost_oob_mgmt_audits"

URL = "/api/v1/contracts/govcon-cis-paw-jumphost-oob-mgmt-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_cis_paw_jumphost_oob_mgmt_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "paw_enclave_name", "enclave_tier",
    "contract_value_usd", "hardware_isolated_paw_enforced", "phishing_resistant_mfa_enforced", "oob_network_separation_enforced",
    "session_recording_jit_enforced", "break_glass_vault_verified",
    "paw_workstation_count", "jump_host_count", "last_paw_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_cis_paw_jumphost_oob_mgmt_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("hardware_isolated_paw_enforced", "phishing_resistant_mfa_enforced", "oob_network_separation_enforced",
             "session_recording_jit_enforced", "break_glass_vault_verified")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_CLAUSE_REFS)
CONTROLS = ["PAW-R01", "PAW-R02", "PAW-R03", "PAW-R04", "PAW-R05", "PAW-R06"]
TIERS = ["federal_civilian_paw_enclave", "defense_mission_paw_enclave",
         "enterprise_core_paw_enclave", "cloud_controlplane_paw_enclave",
         "ot_scada_oob_mgmt_enclave"]
SEED_KEYS = ["PAW-01", "PAW-02", "PAW-03", "PAW-04", "PAW-05", "PAW-06"]
SEVERITY_SORTED = ["PAW-05", "PAW-06", "PAW-03", "PAW-04", "PAW-01", "PAW-02"]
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
    kcontracts.ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()
    c.execute("DELETE FROM k_govcon_cis_paw_jumphost_oob_mgmt_audits")


def _row(c, key, **kw):
    # Default: healthy federal civilian PAW enclave tier, hardware-isolated PAW with dedicated OS image, no email or web browsing, and TPM 2.0 measured boot enforced,
    # phishing-resistant FIDO2/PIV hardware MFA enforced on all jump-host and OOB management sessions,
    # dedicated OOB management network separated from production and user LANs with deny-by-default bastion ACLs,
    # full session recording, immutable audit logging, and JIT time-bound privilege elevation enforced on all jump-host and console sessions,
    # break-glass emergency console accounts sealed in dual-custody hardware vault with real-time alert-on-use and post-use secret rotation verified,
    # quarterly privileged enclave, bastion ACL, and OOB console access review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key,
        paw_enclave_name="Test Federal Civilian PAW Enclave",
        enclave_tier="federal_civilian_paw_enclave",
        contract_value_usd=1000000.0,
        hardware_isolated_paw_enforced=1, phishing_resistant_mfa_enforced=1, oob_network_separation_enforced=1,
        session_recording_jit_enforced=1, break_glass_vault_verified=1,
        paw_workstation_count=120.0, jump_host_count=45.0,
        last_paw_review_date=_ago(10),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4340_paw", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_cis_paw_jumphost_oob_mgmt_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_cis_paw_jumphost_oob_mgmt_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_cis_paw_jumphost_oob_mgmt_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_cis_paw_jumphost_oob_mgmt_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("paw_workstation_count", "jump_host_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "paw_workstation_count", "jump_host_count"):
            assert notnull[col] == 1, col
        for col in ("program_code", "paw_enclave_name", "enclave_tier", "last_paw_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cis_paw_jumphost_oob_mgmt_audits")
    kcontracts.ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()
    kcontracts.ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cis_paw_jumphost_oob_mgmt_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_cis_paw_jumphost_oob_mgmt_audits")
    d = kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()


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
    assert d["filters"] == {"enclave_tier": None, "status": None, "program_code": None, "limit": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Hardware-Isolated PAW with Dedicated OS Image, No Email or Web Browsing, and TPM 2.0 Measured Boot Enforced" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-53 Rev 5"
    assert "Phishing-Resistant FIDO2/PIV Hardware MFA Enforced on All Jump-Host and OOB Management Sessions" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-53 Rev 5"
    assert "Dedicated OOB Management Network Separated from Production and User LANs with Deny-by-Default Bastion ACLs" in controls[2][1]
    assert controls[2][2] == "CIS"
    assert "Full Session Recording, Immutable Audit Logging, and JIT Time-Bound Privilege Elevation Enforced on All Jump-Host and Console Sessions" in controls[3][1]
    assert controls[3][2] == "NIST SP 800-53 Rev 5"
    assert "Quarterly Privileged Enclave, Bastion ACL, and OOB Console Access Review Completed Within 90 Days" in controls[4][1]
    assert controls[4][2] == "CIS"
    assert "Break-Glass Emergency Console Accounts Sealed in Dual-Custody Hardware Vault with Real-Time Alert-on-Use and Post-Use Secret Rotation Verified" in controls[5][1]
    assert controls[5][2] == "CIS"
    assert tuple(kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_REVIEW_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit).parameters
    assert list(params) == ["s", "org_id", "status", "enclave_tier", "program_code", "limit"]
    for name in ("status", "enclave_tier", "program_code", "limit"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, enclave_tier, contract_value_usd "
                         "FROM k_govcon_cis_paw_jumphost_oob_mgmt_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_civilian_paw_enclave", "defense_mission_paw_enclave",
                                    "enterprise_core_paw_enclave", "cloud_controlplane_paw_enclave",
                                    "ot_scada_oob_mgmt_enclave", "federal_civilian_paw_enclave"]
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
    for cid in ("PAW-R01", "PAW-R02", "PAW-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("PAW-R03", "PAW-R04"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["PAW-R05"]["failing_count"] == 0 and roll["PAW-R05"]["at_risk_count"] == 2
    assert roll["PAW-R05"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PAW-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["enclave_tier"] == "federal_civilian_paw_enclave"
    assert a["paw_review_age_days"] == 20
    assert a["paw_workstation_count"] == 8.0 and a["jump_host_count"] == 2.0
    assert a["hardware_isolated_paw_enforced"] == 1 and a["break_glass_vault_verified"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal Civilian PAW Enclave" in a["paw_enclave_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "PAW-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["enclave_tier"] == "defense_mission_paw_enclave"
    assert b["paw_review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Defense Mission PAW Enclave" in b["paw_enclave_name"]


def test_seeded_at_risk_stale_paw_review_enterprise_datacenter(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAW-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"PAW-R05"}
    assert "quarterly privileged enclave, bastion ACL, and OOB console access review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CIS"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "PAW-R05"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["enclave_tier"] == "enterprise_core_paw_enclave"
    assert x["paw_review_age_days"] == 145 and x["stale_paw_review"] is True
    assert x["invalid_enclave_tier"] is False
    assert x["control_results"]["PAW-R05"] == "at_risk"
    assert x["control_results"]["PAW-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_paw_review_cloud_hybrid(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAW-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"PAW-R05"}
    assert "quarterly privileged enclave, bastion ACL, and OOB console access review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "CIS"
    assert x["findings"][0]["control"] == "PAW-R05"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["enclave_tier"] == "cloud_controlplane_paw_enclave"
    assert x["paw_review_age_days"] == 120 and x["stale_paw_review"] is True
    assert x["control_results"]["PAW-R05"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_paw_isolation_mfa_and_break_glass(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAW-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"PAW-R01", "PAW-R02", "PAW-R06"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"PAW-R01", "PAW-R02", "PAW-R06"}
    assert x["enclave_tier"] == "ot_scada_oob_mgmt_enclave"
    assert x["paw_workstation_count"] == 3.0 and x["jump_host_count"] == 9.0
    assert x["control_results"]["PAW-R01"] == "fail"
    assert x["control_results"]["PAW-R02"] == "fail"
    assert x["control_results"]["PAW-R06"] == "fail"
    assert x["control_results"]["PAW-R03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_oob_network_separation_and_session_recording(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PAW-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"PAW-R03", "PAW-R04"}
    assert {f["control"] for f in x["findings"]} == {"PAW-R03", "PAW-R04"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("dedicated OOB management network is not separated from production and user LANs" in f["message"] for f in x["findings"])
    assert any("full session recording, immutable audit logging, and JIT time-bound privilege" in f["message"] for f in x["findings"])
    assert x["oob_network_separation_enforced"] == 0 and x["session_recording_jit_enforced"] == 0
    assert x["hardware_isolated_paw_enforced"] == 1 and x["phishing_resistant_mfa_enforced"] == 1
    assert x["break_glass_vault_verified"] == 1
    assert x["control_results"]["PAW-R03"] == "fail"
    assert x["control_results"]["PAW-R04"] == "fail"
    assert x["enclave_tier"] == "federal_civilian_paw_enclave"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("hardware_isolated_paw_enforced", "PAW-R01", "PAW-R01", "critical"),
    ("phishing_resistant_mfa_enforced", "PAW-R02", "PAW-R02", "high"),
    ("oob_network_separation_enforced", "PAW-R03", "PAW-R03", "high"),
    ("session_recording_jit_enforced", "PAW-R04", "PAW-R04", "high"),
    ("break_glass_vault_verified", "PAW-R06", "PAW-R06", "high"),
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


def test_paw_workstation_and_jump_host_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"hardware_isolated_paw_enforced": 0,
                                               "paw_workstation_count": 30.0, "jump_host_count": 45.0,
                                               "last_paw_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"PAW-R01", "PAW-R05"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "PAW workstations 30.0" in msgs["PAW-R01"]
    assert "jump hosts 45.0" in msgs["PAW-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"CIS", "NIST SP 800-53 Rev 5"}


def test_paw_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_paw_review_date": _ago(90)}),
        ("D91", {"last_paw_review_date": _ago(91)}),
        ("MISSING", {"last_paw_review_date": None}),
        ("BAD", {"last_paw_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_paw_review"] is False
    assert _one(d, "D90")["paw_review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"PAW-R05"}, k
    assert _one(d, "MISSING")["paw_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["paw_review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["PAW-R05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_enclave_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"enclave_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"enclave_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"PAW-R05"}
    assert x["invalid_enclave_tier"] is True
    assert x["control_results"]["PAW-R05"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_enclave_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"enclave_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"enclave_tier": "Cloud-Controlplane-PAW-Enclave"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["enclave_tier"] == "cloud_controlplane_paw_enclave"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"enclave_tier": "Defense-Mission-PAW-Enclave"})]))
    assert _one(d2, "TIER-ALT2")["enclave_tier"] == "defense_mission_paw_enclave"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"break_glass_vault_verified": 0, "last_paw_review_date": None, "enclave_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"PAW-R05", "PAW-R06"}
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


def test_enclave_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, enclave_tier="federal_civilian_paw_enclave")) == ["PAW-06", "PAW-01"]
    d = _get(client, enclave_tier="cloud_controlplane_paw_enclave")
    assert _keys(d) == ["PAW-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["enclave_tier"] == "cloud_controlplane_paw_enclave"
    assert _keys(_get(client, enclave_tier="Federal-Civilian-PAW-Enclave")) == ["PAW-06", "PAW-01"]
    assert _get(client, enclave_tier="defense_mission_paw_enclave")["summary"]["total_records"] == 1
    assert _get(client, enclave_tier="enterprise_core_paw_enclave")["summary"]["total_records"] == 1
    assert _get(client, enclave_tier="ot_scada_oob_mgmt_enclave")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PAW-05", "PAW-06"]
    assert _keys(_get(client, status="at_risk")) == ["PAW-03", "PAW-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PAW-01", "PAW-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", enclave_tier="ot_scada_oob_mgmt_enclave")["summary"]["total_records"] == 1


def test_program_code_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, program_code="PAW-05")
    assert _keys(d) == ["PAW-05"] and d["filters"]["program_code"] == "PAW-05"
    assert d["summary"]["non_compliant_count"] == 1
    assert _keys(_get(client, program_code="paw-02")) == ["PAW-02"]
    assert _get(client, program_code="PAW-99")["summary"]["total_records"] == 0
    d = kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit(None, 1, program_code="PAW-03")
    assert _keys(d) == ["PAW-03"] and d["summary"]["at_risk_count"] == 1


def test_limit_caps_returned_records(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, limit=2)
    assert _keys(d) == ["PAW-05", "PAW-06"]
    assert d["summary"]["total_records"] == 2 and d["summary"]["matched_records"] == 6
    assert d["filters"]["limit"] == 2
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["records"])
    d = _get(client, limit=3, status="at_risk")
    assert _keys(d) == ["PAW-03", "PAW-04"] and d["summary"]["matched_records"] == 2
    for bad in ("0", "-4", "abc"):
        d = _get(client, limit=bad)
        assert d["summary"]["total_records"] == 6 and d["filters"]["limit"] is None, bad
    d = kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit(None, 1, limit=1)
    assert _keys(d) == ["PAW-05"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", enclave_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"enclave_tier": None, "status": None, "program_code": None, "limit": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-53 Rev 5 & CIS Enterprise Privileged Workstation (PAW), Jump-Host & Out-of-Band Management Enclave Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "PAW-01" in r2.text and "PAW-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, oob_network_separation_enforced=0)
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
    d = kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "program_code", "paw_enclave_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"PAW-03", "PAW-04", "PAW-05", "PAW-06"}
    assert d["findings"][0]["program_code"] == "PAW-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-53 Rev 5", "CIS"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4340_govcon_cis_paw_jumphost_oob_mgmt_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit)
    src += inspect.getsource(kcontracts._paw4340_rows)
    assert "FROM k_govcon_cis_paw_jumphost_oob_mgmt_audits WHERE org_id = ?" in src
    assert "ensure_govcon_cis_paw_jumphost_oob_mgmt_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_cis_paw_jumphost_oob_mgmt_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_cis_paw_jumphost_oob_mgmt_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_cis_paw_jumphost_oob_mgmt_audit).lower()
    block += kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_CIS_PAW_JUMPHOST_OOB_MGMT_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
