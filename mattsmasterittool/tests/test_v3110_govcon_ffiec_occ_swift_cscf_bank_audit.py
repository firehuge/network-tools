"""Tests for v31.10 FFIEC CAT / OCC 12 CFR Part 30 & SWIFT CSCF v2025 Banking & Critical-Payments Cyber Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3110_bnk_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3110_govcon_ffiec_occ_swift_cscf_bank_audits"

URL = "/api/v1/contracts/govcon-ffiec-occ-swift-cscf-bank-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_ffiec_occ_swift_cscf_bank_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "banking_regime",
    "ciso_lead", "contract_value_usd", "swift_cscf_independent_assessment_current",
    "kyc_sa_annual_attestation_current", "swift_secure_zone_segmented", "alliance_hsm_isolation_enforced",
    "board_cyber_oversight_current", "inherent_risk_profile_current", "incident_notification_ready",
    "third_party_fintech_risk_assessed", "core_banking_processor_risk_assessed",
    "privileged_hardware_mfa_enforced", "dual_control_wire_release_enforced", "payment_fraud_monitoring_active",
    "open_cscf_gaps", "incident_notice_sla_hours",
    "last_cscf_assessment_date", "last_bcp_resilience_test_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_ffiec_occ_swift_cscf_bank_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "swift_cscf_independent_assessment_current", "kyc_sa_annual_attestation_current",
    "swift_secure_zone_segmented", "alliance_hsm_isolation_enforced",
    "board_cyber_oversight_current", "inherent_risk_profile_current", "incident_notification_ready",
    "third_party_fintech_risk_assessed", "core_banking_processor_risk_assessed",
    "privileged_hardware_mfa_enforced", "dual_control_wire_release_enforced", "payment_fraud_monitoring_active",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_CLAUSE_REFS)
CONTROLS = ["BNK-01", "BNK-02", "BNK-03", "BNK-04", "BNK-05", "BNK-06"]
REGIMES = ["swift_cscf_v2025", "occ_part30_ffiec", "dual_ffiec_swift", "fedwire_chips_payment", "community_bank_ffiec"]
SEED_KEYS = ["BNK-A01", "BNK-A02", "BNK-A03", "BNK-A04", "BNK-A05", "BNK-A06"]
SEVERITY_SORTED = ["BNK-A05", "BNK-A06", "BNK-A03", "BNK-A04", "BNK-A01", "BNK-A02"]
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
    kcontracts.ensure_govcon_ffiec_occ_swift_cscf_bank_audits_table()
    c.execute("DELETE FROM k_govcon_ffiec_occ_swift_cscf_bank_audits")


def _row(c, key, **kw):
    # Default: healthy dual FFIEC / SWIFT bank platform, every BNK-01..BNK-06 control in place, no open
    # CSCF gaps, 24-hour incident notice SLA, CSCF assessment 90 days ago, BCP resilience test 120 days
    # ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Bank Program",
        business_unit="Test Business Unit", banking_regime="dual_ffiec_swift", ciso_lead="Test CISO Lead",
        contract_value_usd=1000000.0, swift_cscf_independent_assessment_current=1,
        kyc_sa_annual_attestation_current=1, swift_secure_zone_segmented=1, alliance_hsm_isolation_enforced=1,
        board_cyber_oversight_current=1, inherent_risk_profile_current=1, incident_notification_ready=1,
        third_party_fintech_risk_assessed=1, core_banking_processor_risk_assessed=1,
        privileged_hardware_mfa_enforced=1, dual_control_wire_release_enforced=1,
        payment_fraud_monitoring_active=1, open_cscf_gaps=0, incident_notice_sla_hours=24,
        last_cscf_assessment_date=_ago(90), last_bcp_resilience_test_date=_ago(120),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3110_bnk", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_ffiec_occ_swift_cscf_bank_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_ffiec_occ_swift_cscf_bank_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_ffiec_occ_swift_cscf_bank_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_cscf_gaps", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        assert float(defaults["incident_notice_sla_hours"]) == 24.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "banking_regime",
                    "ciso_lead", "contract_value_usd", "open_cscf_gaps", "incident_notice_sla_hours"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_cscf_assessment_date", "last_bcp_resilience_test_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_ffiec_occ_swift_cscf_bank_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_ffiec_occ_swift_cscf_bank_audits")
    kcontracts.ensure_govcon_ffiec_occ_swift_cscf_bank_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_ffiec_occ_swift_cscf_bank_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_ffiec_occ_swift_cscf_bank_audits_table()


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
    assert d["filters"] == {"banking_regime": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "SWIFT CSCF v2025 Independent Assessment" in controls[0][1]
    assert "KYC-SA Annual Attestation Currency" in controls[0][1]
    assert controls[0][2] == "SWIFT CSCF v2025"
    assert "SWIFT Secure Zone Segmentation" in controls[1][1]
    assert "Alliance/HSM Physical & Logical Isolation" in controls[1][1]
    assert controls[1][2] == "SWIFT CSCF v2025 1.1 / 1.4"
    assert "OCC 12 CFR Part 30 App. B" in controls[2][1] and "Inherent-Risk Profile" in controls[2][1]
    assert "12 CFR Part 53" in controls[3][1] and "36-Hour" in controls[3][1]
    assert controls[3][2] == "12 CFR Part 53"
    assert "Third-Party Fintech" in controls[4][1] and "BCP Resilience Testing" in controls[4][1]
    assert "Privileged-Access Hardware MFA" in controls[5][1]
    assert "Dual-Control Wire Release" in controls[5][1]
    assert controls[5][2] == "SWIFT CSCF v2025 4.2 / 6.4"
    assert tuple(kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_REGIMES) == tuple(REGIMES)
    assert kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_ASSESSMENT_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_BCP_TEST_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_INCIDENT_NOTICE_MAX_HOURS == 36


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, banking_regime, contract_value_usd "
                         "FROM k_govcon_ffiec_occ_swift_cscf_bank_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["dual_ffiec_swift", "swift_cscf_v2025", "occ_part30_ffiec",
                                    "fedwire_chips_payment", "community_bank_ffiec", "dual_ffiec_swift"]
    assert sum(r[2] for r in rows) == 940000000.0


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
    assert sm["portfolio_value_usd"] == 940000000.0
    assert sm["at_risk_value_usd"] == 530000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [185000000.0, 225000000.0]
    assert sorted(by["at_risk"]) == [120000000.0, 150000000.0]
    assert sorted(by["non_compliant"]) == [120000000.0, 140000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 270000000.0
    assert sum(by["non_compliant"]) == 260000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 530000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["BNK-01"]["failing_count"] == 1 and roll["BNK-01"]["at_risk_count"] == 1
    assert roll["BNK-02"]["failing_count"] == 1 and roll["BNK-02"]["at_risk_count"] == 0
    assert roll["BNK-03"]["failing_count"] == 1 and roll["BNK-03"]["at_risk_count"] == 0
    assert roll["BNK-04"]["failing_count"] == 1 and roll["BNK-04"]["at_risk_count"] == 0
    assert roll["BNK-05"]["failing_count"] == 1 and roll["BNK-05"]["at_risk_count"] == 1
    assert roll["BNK-06"]["failing_count"] == 1 and roll["BNK-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "BNK-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["banking_regime"] == "dual_ffiec_swift"
    assert a["cscf_assessment_age_days"] == 90 and a["bcp_resilience_test_age_days"] == 120
    assert a["open_cscf_gaps"] == 0 and a["incident_notice_sla_hours"] == 24
    assert a["contract_value_usd"] == 225000000.0
    assert "Treasury Payments Dual FFIEC and SWIFT CSCF Bank Platform" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "BNK-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["banking_regime"] == "swift_cscf_v2025"
    assert b["cscf_assessment_age_days"] == 150 and b["bcp_resilience_test_age_days"] == 200
    assert b["incident_notice_sla_hours"] == 12
    assert b["contract_value_usd"] == 185000000.0
    assert "Cross-Border Messaging Gateway" in b["program_name"]


def test_seeded_at_risk_stale_cscf_assessment(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BNK-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cscf_assessment"}
    assert x["findings"][0]["clause_ref"] == "SWIFT CSCF v2025"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "BNK-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["banking_regime"] == "occ_part30_ffiec"
    assert x["cscf_assessment_age_days"] == 400 and x["stale_cscf_assessment"] is True
    assert x["stale_bcp_resilience_test"] is False
    assert x["control_results"]["BNK-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_at_risk_stale_bcp_resilience_test(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BNK-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_bcp_resilience_test"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-53 Rev. 5 CP-4"
    assert x["findings"][0]["control"] == "BNK-05"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["banking_regime"] == "fedwire_chips_payment"
    assert x["incident_notice_sla_hours"] == 36
    assert x["bcp_resilience_test_age_days"] == 410 and x["stale_bcp_resilience_test"] is True
    assert x["stale_cscf_assessment"] is False
    assert x["control_results"]["BNK-05"] == "at_risk"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_cscf_gaps_and_board(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BNK-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"swift_cscf_independent_assessment_not_current", "kyc_sa_annual_attestation_not_current",
                         "open_cscf_gaps_present", "board_cyber_oversight_not_current",
                         "inherent_risk_profile_not_current"}
    assert x["open_cscf_gaps"] == 4
    assert x["banking_regime"] == "community_bank_ffiec"
    assert x["control_results"]["BNK-01"] == "fail" and x["control_results"]["BNK-03"] == "fail"
    assert x["control_results"]["BNK-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 140000000.0
    assert "Community Bank FFIEC Core Platform" in x["program_name"]


def test_seeded_non_compliant_zone_notice_third_party_wire(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "BNK-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"swift_secure_zone_not_segmented", "alliance_hsm_isolation_missing",
                         "incident_notification_not_ready", "incident_notice_sla_exceeds_36h",
                         "third_party_fintech_risk_not_assessed", "core_banking_processor_risk_not_assessed",
                         "privileged_hardware_mfa_missing", "dual_control_wire_release_missing",
                         "payment_fraud_monitoring_inactive"}
    assert {f["control"] for f in x["findings"]} == {"BNK-02", "BNK-04", "BNK-05", "BNK-06"}
    assert x["incident_notice_sla_hours"] == 48
    assert x["banking_regime"] == "dual_ffiec_swift"
    assert x["contract_value_usd"] == 120000000.0
    assert "Wire Release Platform" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("swift_cscf_independent_assessment_current", "swift_cscf_independent_assessment_not_current", "BNK-01"),
    ("kyc_sa_annual_attestation_current", "kyc_sa_annual_attestation_not_current", "BNK-01"),
    ("swift_secure_zone_segmented", "swift_secure_zone_not_segmented", "BNK-02"),
    ("alliance_hsm_isolation_enforced", "alliance_hsm_isolation_missing", "BNK-02"),
    ("board_cyber_oversight_current", "board_cyber_oversight_not_current", "BNK-03"),
    ("inherent_risk_profile_current", "inherent_risk_profile_not_current", "BNK-03"),
    ("incident_notification_ready", "incident_notification_not_ready", "BNK-04"),
    ("third_party_fintech_risk_assessed", "third_party_fintech_risk_not_assessed", "BNK-05"),
    ("core_banking_processor_risk_assessed", "core_banking_processor_risk_not_assessed", "BNK-05"),
    ("privileged_hardware_mfa_enforced", "privileged_hardware_mfa_missing", "BNK-06"),
    ("dual_control_wire_release_enforced", "dual_control_wire_release_missing", "BNK-06"),
    ("payment_fraud_monitoring_active", "payment_fraud_monitoring_inactive", "BNK-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_open_cscf_gaps_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("GAP-2", {"open_cscf_gaps": 2}), ("GAP-0", {})]))
    x = _one(d, "GAP-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_cscf_gaps_present"}
    assert "2 open SWIFT CSCF gap" in x["findings"][0]["message"]
    assert x["findings"][0]["control"] == "BNK-01"
    assert x["control_results"]["BNK-01"] == "fail"
    assert _one(d, "GAP-0")["status"] == "compliant"


@pytest.mark.parametrize("hours,expected", [(12, "compliant"), (24, "compliant"), (36, "compliant"),
                                            (37, "non_compliant"), (72, "non_compliant")])
def test_incident_notice_sla_36_hour_boundary(monkeypatch, hours, expected):
    d = _get(_custom(monkeypatch, [("SLA", {"incident_notice_sla_hours": hours})]))
    x = _one(d, "SLA")
    assert x["status"] == expected
    assert x["incident_notice_sla_hours"] == hours
    if expected == "non_compliant":
        assert _codes(x) == {"incident_notice_sla_exceeds_36h"}
        assert x["findings"][0]["clause_ref"] == "12 CFR Part 53"
        assert x["control_results"]["BNK-04"] == "fail"
    else:
        assert x["findings"] == []


def test_cscf_assessment_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_cscf_assessment_date": _ago(365)}),
        ("C366", {"last_cscf_assessment_date": _ago(366)}),
        ("MISSING", {"last_cscf_assessment_date": None}),
        ("BAD", {"last_cscf_assessment_date": "not-a-date"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_cscf_assessment"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cscf_assessment"}, k
    assert _one(d, "MISSING")["cscf_assessment_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "C366")["cscf_assessment_age_days"] == 366
    assert d["summary"]["overall_status"] == "amber"


def test_bcp_resilience_test_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B365", {"last_bcp_resilience_test_date": _ago(365)}),
        ("B366", {"last_bcp_resilience_test_date": _ago(366)}),
        ("MISSING", {"last_bcp_resilience_test_date": None}),
        ("BAD", {"last_bcp_resilience_test_date": "2026-13-01"}),
    ]))
    assert _one(d, "B365")["status"] == "compliant" and _one(d, "B365")["stale_bcp_resilience_test"] is False
    for k in ("B366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_bcp_resilience_test"}, k
    assert _one(d, "B366")["bcp_resilience_test_age_days"] == 366
    assert _one(d, "B366")["control_results"]["BNK-05"] == "at_risk"


def test_invalid_banking_regime_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("REG-BAD", {"banking_regime": "shadow_unknown"}), ("REG-OK", {})]))
    x = _one(d, "REG-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_banking_regime"}
    assert x["control_results"]["BNK-01"] == "at_risk"
    assert _one(d, "REG-OK")["status"] == "compliant"


def test_all_recognized_banking_regimes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"REG-{i}", {"banking_regime": m}) for i, m in enumerate(REGIMES)]
                     + [("REG-ALT", {"banking_regime": "Dual FFIEC SWIFT"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "REG-ALT")["banking_regime"] == "dual_ffiec_swift"
    d2 = _get(_custom(monkeypatch, [("REG-ALT2", {"banking_regime": "Fedwire-CHIPS-Payment"})]))
    assert _one(d2, "REG-ALT2")["banking_regime"] == "fedwire_chips_payment"
    assert _one(d2, "REG-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"privileged_hardware_mfa_enforced": 0, "last_cscf_assessment_date": None,
                   "last_bcp_resilience_test_date": None, "banking_regime": "regime_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"privileged_hardware_mfa_missing", "stale_cscf_assessment", "stale_bcp_resilience_test",
                         "invalid_banking_regime"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_banking_regime_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, banking_regime="dual_ffiec_swift")) == ["BNK-A06", "BNK-A01"]
    d = _get(client, banking_regime="community_bank_ffiec")
    assert _keys(d) == ["BNK-A05"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["banking_regime"] == "community_bank_ffiec"
    assert _keys(_get(client, banking_regime="Dual FFIEC SWIFT")) == ["BNK-A06", "BNK-A01"]
    assert _get(client, banking_regime="swift_cscf_v2025")["summary"]["total_records"] == 1
    assert _get(client, banking_regime="occ_part30_ffiec")["summary"]["total_records"] == 1
    assert _get(client, banking_regime="fedwire_chips_payment")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["BNK-A05", "BNK-A06"]
    assert _keys(_get(client, status="at_risk")) == ["BNK-A03", "BNK-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["BNK-A01", "BNK-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", banking_regime="dual_ffiec_swift")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", banking_regime="regime_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"banking_regime": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, swift_secure_zone_segmented=0)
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
    d = kcontracts.build_govcon_ffiec_occ_swift_cscf_bank_audit(org_id=None)
    assert d["records"] == [] and d["org_id"] is None
    assert d["summary"]["total_records"] == 0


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
        assert set(f) == {"code", "severity", "control", "program_code", "program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"BNK-A03", "BNK-A04", "BNK-A05", "BNK-A06"}
    assert d["findings"][0]["program_code"] == "BNK-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("SWIFT CSCF v2025", "OCC 12 CFR Part 30 App. B", "12 CFR Part 53",
                               "FFIEC IT Examination Handbook", "NIST SP 800-53 Rev. 5")), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3110_govcon_ffiec_occ_swift_cscf_bank_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_ffiec_occ_swift_cscf_bank_audit)
    assert "FROM k_govcon_ffiec_occ_swift_cscf_bank_audits WHERE org_id = ?" in src
    assert "ensure_govcon_ffiec_occ_swift_cscf_bank_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_ffiec_occ_swift_cscf_bank_audit).lower()
    block += kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_FFIEC_OCC_SWIFT_CSCF_BANK_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
