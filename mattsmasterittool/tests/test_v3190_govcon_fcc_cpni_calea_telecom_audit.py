"""Tests for v31.90 FCC 47 CFR Part 64 CPNI Telecom Carrier & CALEA (47 U.S.C. 1001) Lawful-Intercept Security Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3190_tel_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3190_govcon_fcc_cpni_calea_telecom_audits"

URL = "/api/v1/contracts/govcon-fcc-cpni-calea-telecom-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_fcc_cpni_calea_telecom_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "telecom_scope",
    "telecom_compliance_lead", "contract_value_usd", "cpni_annual_officer_filing_current",
    "cpni_customer_consent_enforced", "sim_swap_port_out_authentication_current",
    "account_pin_lock_change_alerting_current", "calea_mediation_isolation_current",
    "calea_dual_custody_audit_logging_current", "cpni_breach_notification_ready",
    "cpni_customer_notice_runbook_ready", "signaling_firewall_filtering_current",
    "stir_shaken_signing_attestation_current", "bgp_rpki_roa_prefix_signing_current",
    "core_network_zero_trust_bastion_current",
    "unreported_cpni_breaches", "unsigned_bgp_prefixes",
    "last_cpni_annual_filing_date", "last_ss7_diameter_audit_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_fcc_cpni_calea_telecom_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "cpni_annual_officer_filing_current", "cpni_customer_consent_enforced",
    "sim_swap_port_out_authentication_current", "account_pin_lock_change_alerting_current",
    "calea_mediation_isolation_current", "calea_dual_custody_audit_logging_current",
    "cpni_breach_notification_ready", "cpni_customer_notice_runbook_ready",
    "signaling_firewall_filtering_current", "stir_shaken_signing_attestation_current",
    "bgp_rpki_roa_prefix_signing_current", "core_network_zero_trust_bastion_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_CLAUSE_REFS)
CONTROLS = ["TEL-01", "TEL-02", "TEL-03", "TEL-04", "TEL-05", "TEL-06"]
SCOPES = ["fcc_mobile_wireless_carrier", "fcc_wireline_voip_provider", "fcc_federal_eis_backbone",
          "fcc_mvno_wholesale_core", "fcc_submarine_cable_landing"]
SEED_KEYS = ["TEL-S01", "TEL-S02", "TEL-S03", "TEL-S04", "TEL-S05", "TEL-S06"]
SEVERITY_SORTED = ["TEL-S05", "TEL-S06", "TEL-S03", "TEL-S04", "TEL-S01", "TEL-S02"]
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
    kcontracts.ensure_govcon_fcc_cpni_calea_telecom_audits_table()
    c.execute("DELETE FROM k_govcon_fcc_cpni_calea_telecom_audits")


def _row(c, key, **kw):
    # Default: healthy FCC mobile wireless carrier program, every TEL-01..TEL-06 control
    # in place, no unreported CPNI breaches, no unsigned BGP prefixes, CPNI annual filing 60 days ago,
    # SS7 / Diameter audit 90 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Telecom Program",
        business_unit="Test Telecom Unit", telecom_scope="fcc_mobile_wireless_carrier",
        telecom_compliance_lead="Test Telecom Compliance Lead", contract_value_usd=1000000.0,
        cpni_annual_officer_filing_current=1, cpni_customer_consent_enforced=1,
        sim_swap_port_out_authentication_current=1, account_pin_lock_change_alerting_current=1,
        calea_mediation_isolation_current=1, calea_dual_custody_audit_logging_current=1,
        cpni_breach_notification_ready=1, cpni_customer_notice_runbook_ready=1,
        signaling_firewall_filtering_current=1, stir_shaken_signing_attestation_current=1,
        bgp_rpki_roa_prefix_signing_current=1, core_network_zero_trust_bastion_current=1,
        unreported_cpni_breaches=0, unsigned_bgp_prefixes=0,
        last_cpni_annual_filing_date=_ago(60), last_ss7_diameter_audit_date=_ago(90),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3190_tel", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_fcc_cpni_calea_telecom_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_fcc_cpni_calea_telecom_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_fcc_cpni_calea_telecom_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_fcc_cpni_calea_telecom_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("unreported_cpni_breaches", "unsigned_bgp_prefixes", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "telecom_scope",
                    "telecom_compliance_lead", "contract_value_usd", "unreported_cpni_breaches", "unsigned_bgp_prefixes"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_cpni_annual_filing_date", "last_ss7_diameter_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_fcc_cpni_calea_telecom_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fcc_cpni_calea_telecom_audits")
    kcontracts.ensure_govcon_fcc_cpni_calea_telecom_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_fcc_cpni_calea_telecom_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_fcc_cpni_calea_telecom_audits_table()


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
    assert d["filters"] == {"telecom_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "FCC 47 CFR 64.2009" in controls[0][1]
    assert "Annual Officer CPNI Compliance Filing" in controls[0][1]
    assert "Customer Opt-Out / Opt-In Consent Enforcement" in controls[0][1]
    assert controls[0][2] == "FCC 47 CFR 64.2009"
    assert "47 CFR 64.2010" in controls[1][1]
    assert "SIM-Swap & Number-Port-Out Fraud Authentication" in controls[1][1]
    assert "Account PIN-Lock & Immediate Change Alerting" in controls[1][1]
    assert controls[1][2] == "47 CFR 64.2010"
    assert "CALEA (47 U.S.C. 1001 / J-STD-025)" in controls[2][1]
    assert "Lawful-Intercept Mediation Isolation" in controls[2][1]
    assert "Dual-Custody Access & Immutable Audit Logging" in controls[2][1]
    assert controls[2][2] == "CALEA 47 U.S.C. 1001"
    assert "47 CFR 64.2011" in controls[3][1]
    assert "7-Business-Day Secret Service / FBI CPNI Breach Notification" in controls[3][1]
    assert "Customer-Notice Runbook" in controls[3][1]
    assert controls[3][2] == "47 CFR 64.2011"
    assert "SS7 / Diameter / SIP Interconnect Signaling Firewall Filtering" in controls[4][1]
    assert "STIR/SHAKEN Caller-ID Signing Attestation" in controls[4][1]
    assert controls[4][2] == "STIR/SHAKEN"
    assert "BGP RPKI ROA Cryptographic Prefix Signing" in controls[5][1]
    assert "Telecom Core-Network Zero-Trust Bastion Access" in controls[5][1]
    assert controls[5][2] == "RPKI ROA"
    assert tuple(kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_CPNI_ANNUAL_FILING_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_SS7_DIAMETER_AUDIT_MAX_AGE_DAYS == 180


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, telecom_scope, contract_value_usd "
                         "FROM k_govcon_fcc_cpni_calea_telecom_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["fcc_mobile_wireless_carrier", "fcc_wireline_voip_provider",
                                    "fcc_federal_eis_backbone", "fcc_mvno_wholesale_core",
                                    "fcc_submarine_cable_landing", "fcc_mobile_wireless_carrier"]
    assert sum(r[2] for r in rows) == 890000000.0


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
    assert sm["portfolio_value_usd"] == 890000000.0
    assert sm["at_risk_value_usd"] == 505000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [175000000.0, 210000000.0]
    assert sorted(by["at_risk"]) == [120000000.0, 140000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 130000000.0]
    assert sum(by["compliant"]) == 385000000.0
    assert sum(by["at_risk"]) == 260000000.0
    assert sum(by["non_compliant"]) == 245000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 505000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["TEL-01"]["failing_count"] == 1 and roll["TEL-01"]["at_risk_count"] == 1
    assert roll["TEL-02"]["failing_count"] == 1 and roll["TEL-02"]["at_risk_count"] == 0
    assert roll["TEL-03"]["failing_count"] == 1 and roll["TEL-03"]["at_risk_count"] == 0
    assert roll["TEL-04"]["failing_count"] == 2 and roll["TEL-04"]["at_risk_count"] == 0
    assert roll["TEL-05"]["failing_count"] == 1 and roll["TEL-05"]["at_risk_count"] == 1
    assert roll["TEL-06"]["failing_count"] == 1 and roll["TEL-06"]["at_risk_count"] == 0
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "TEL-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["telecom_scope"] == "fcc_mobile_wireless_carrier"
    assert a["cpni_annual_filing_age_days"] == 60 and a["ss7_diameter_audit_age_days"] == 90
    assert a["unreported_cpni_breaches"] == 0 and a["unsigned_bgp_prefixes"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "Mobile Wireless Carrier" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "TEL-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["telecom_scope"] == "fcc_wireline_voip_provider"
    assert b["cpni_annual_filing_age_days"] == 90 and b["ss7_diameter_audit_age_days"] == 120
    assert b["contract_value_usd"] == 175000000.0
    assert "Wireline VoIP Provider" in b["program_name"]


def test_seeded_at_risk_stale_ss7_diameter_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TEL-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_ss7_diameter_audit"}
    assert x["findings"][0]["clause_ref"] == "STIR/SHAKEN"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "TEL-05"
    assert "200 days ago" in x["findings"][0]["message"]
    assert x["telecom_scope"] == "fcc_federal_eis_backbone"
    assert x["ss7_diameter_audit_age_days"] == 200 and x["stale_ss7_diameter_audit"] is True
    assert x["stale_cpni_annual_filing"] is False
    assert x["control_results"]["TEL-05"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_at_risk_stale_cpni_annual_filing(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TEL-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cpni_annual_filing"}
    assert x["findings"][0]["clause_ref"] == "FCC 47 CFR 64.2009"
    assert x["findings"][0]["control"] == "TEL-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["telecom_scope"] == "fcc_mvno_wholesale_core"
    assert x["cpni_annual_filing_age_days"] == 400 and x["stale_cpni_annual_filing"] is True
    assert x["stale_ss7_diameter_audit"] is False
    assert x["control_results"]["TEL-01"] == "at_risk"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_cpni_filing_and_breaches(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TEL-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"cpni_annual_officer_filing_not_current", "cpni_customer_consent_not_enforced",
                         "cpni_breach_notification_not_ready", "unreported_cpni_breaches_present"}
    assert x["telecom_scope"] == "fcc_submarine_cable_landing"
    assert x["control_results"]["TEL-01"] == "fail"
    assert x["control_results"]["TEL-04"] == "fail"
    assert x["control_results"]["TEL-02"] == "pass"
    assert x["unreported_cpni_breaches"] == 2
    assert "2 unreported" in next(
        f["message"] for f in x["findings"] if f["code"] == "unreported_cpni_breaches_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["contract_value_usd"] == 130000000.0
    assert "Submarine Cable Landing" in x["program_name"]


def test_seeded_non_compliant_sim_swap_calea_signaling_and_bgp(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "TEL-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"sim_swap_port_out_authentication_not_current",
                         "account_pin_lock_change_alerting_not_current",
                         "calea_mediation_isolation_not_current", "calea_dual_custody_audit_logging_not_current",
                         "cpni_customer_notice_runbook_not_ready",
                         "signaling_firewall_filtering_not_current", "stir_shaken_signing_attestation_not_current",
                         "bgp_rpki_roa_prefix_signing_not_current", "core_network_zero_trust_bastion_not_current",
                         "unsigned_bgp_prefixes_present"}
    assert {f["control"] for f in x["findings"]} == {"TEL-02", "TEL-03", "TEL-04", "TEL-05", "TEL-06"}
    assert x["unsigned_bgp_prefixes"] == 3 and x["unreported_cpni_breaches"] == 0
    assert "3 unsigned" in next(
        f["message"] for f in x["findings"] if f["code"] == "unsigned_bgp_prefixes_present")
    assert x["telecom_scope"] == "fcc_mobile_wireless_carrier"
    assert x["contract_value_usd"] == 115000000.0


@pytest.mark.parametrize("col,code,control", [
    ("cpni_annual_officer_filing_current", "cpni_annual_officer_filing_not_current", "TEL-01"),
    ("cpni_customer_consent_enforced", "cpni_customer_consent_not_enforced", "TEL-01"),
    ("sim_swap_port_out_authentication_current", "sim_swap_port_out_authentication_not_current", "TEL-02"),
    ("account_pin_lock_change_alerting_current", "account_pin_lock_change_alerting_not_current", "TEL-02"),
    ("calea_mediation_isolation_current", "calea_mediation_isolation_not_current", "TEL-03"),
    ("calea_dual_custody_audit_logging_current", "calea_dual_custody_audit_logging_not_current", "TEL-03"),
    ("cpni_breach_notification_ready", "cpni_breach_notification_not_ready", "TEL-04"),
    ("cpni_customer_notice_runbook_ready", "cpni_customer_notice_runbook_not_ready", "TEL-04"),
    ("signaling_firewall_filtering_current", "signaling_firewall_filtering_not_current", "TEL-05"),
    ("stir_shaken_signing_attestation_current", "stir_shaken_signing_attestation_not_current", "TEL-05"),
    ("bgp_rpki_roa_prefix_signing_current", "bgp_rpki_roa_prefix_signing_not_current", "TEL-06"),
    ("core_network_zero_trust_bastion_current", "core_network_zero_trust_bastion_not_current", "TEL-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("breaches,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_unreported_cpni_breaches_threshold(monkeypatch, breaches, expected):
    d = _get(_custom(monkeypatch, [("BREACH", {"unreported_cpni_breaches": breaches})]))
    x = _one(d, "BREACH")
    assert x["status"] == expected
    assert x["unreported_cpni_breaches"] == breaches
    if expected == "non_compliant":
        assert _codes(x) == {"unreported_cpni_breaches_present"}
        assert x["findings"][0]["control"] == "TEL-04"
        assert x["control_results"]["TEL-04"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("prefixes,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_unsigned_bgp_prefixes_threshold(monkeypatch, prefixes, expected):
    d = _get(_custom(monkeypatch, [("BGP", {"unsigned_bgp_prefixes": prefixes})]))
    x = _one(d, "BGP")
    assert x["status"] == expected
    assert x["unsigned_bgp_prefixes"] == prefixes
    if expected == "non_compliant":
        assert _codes(x) == {"unsigned_bgp_prefixes_present"}
        assert x["findings"][0]["control"] == "TEL-06"
        assert x["control_results"]["TEL-06"] == "fail"
    else:
        assert x["findings"] == []


def test_ss7_diameter_audit_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A180", {"last_ss7_diameter_audit_date": _ago(180)}),
        ("A181", {"last_ss7_diameter_audit_date": _ago(181)}),
        ("MISSING", {"last_ss7_diameter_audit_date": None}),
        ("BAD", {"last_ss7_diameter_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "A180")["status"] == "compliant" and _one(d, "A180")["stale_ss7_diameter_audit"] is False
    for k in ("A181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_ss7_diameter_audit"}, k
    assert _one(d, "MISSING")["ss7_diameter_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A181")["ss7_diameter_audit_age_days"] == 181
    assert _one(d, "A181")["control_results"]["TEL-05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_cpni_annual_filing_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("F365", {"last_cpni_annual_filing_date": _ago(365)}),
        ("F366", {"last_cpni_annual_filing_date": _ago(366)}),
        ("MISSING", {"last_cpni_annual_filing_date": None}),
        ("BAD", {"last_cpni_annual_filing_date": "2026-13-01"}),
    ]))
    assert _one(d, "F365")["status"] == "compliant" and _one(d, "F365")["stale_cpni_annual_filing"] is False
    for k in ("F366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cpni_annual_filing"}, k
    assert _one(d, "F366")["cpni_annual_filing_age_days"] == 366
    assert _one(d, "F366")["control_results"]["TEL-01"] == "at_risk"


def test_invalid_telecom_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"telecom_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_telecom_scope"}
    assert x["control_results"]["TEL-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_telecom_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"telecom_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"telecom_scope": "FCC-Mobile-Wireless-Carrier"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["telecom_scope"] == "fcc_mobile_wireless_carrier"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"telecom_scope": "FCC Submarine Cable Landing"})]))
    assert _one(d2, "SCOPE-ALT2")["telecom_scope"] == "fcc_submarine_cable_landing"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"sim_swap_port_out_authentication_current": 0, "last_ss7_diameter_audit_date": None,
                   "last_cpni_annual_filing_date": None, "telecom_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"sim_swap_port_out_authentication_not_current", "stale_ss7_diameter_audit",
                         "stale_cpni_annual_filing", "invalid_telecom_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["unreported_cpni_breaches"] == 0 and x["unsigned_bgp_prefixes"] == 0


def test_telecom_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, telecom_scope="fcc_mobile_wireless_carrier")) == ["TEL-S06", "TEL-S01"]
    d = _get(client, telecom_scope="fcc_federal_eis_backbone")
    assert _keys(d) == ["TEL-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["telecom_scope"] == "fcc_federal_eis_backbone"
    assert _keys(_get(client, telecom_scope="FCC-Mobile-Wireless-Carrier")) == ["TEL-S06", "TEL-S01"]
    assert _get(client, telecom_scope="fcc_wireline_voip_provider")["summary"]["total_records"] == 1
    assert _get(client, telecom_scope="fcc_mvno_wholesale_core")["summary"]["total_records"] == 1
    assert _get(client, telecom_scope="fcc_submarine_cable_landing")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["TEL-S05", "TEL-S06"]
    assert _keys(_get(client, status="at_risk")) == ["TEL-S03", "TEL-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["TEL-S01", "TEL-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", telecom_scope="fcc_mobile_wireless_carrier")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", telecom_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"telecom_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, unreported_cpni_breaches=1)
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
    d = kcontracts.build_govcon_fcc_cpni_calea_telecom_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"TEL-S03", "TEL-S04", "TEL-S05", "TEL-S06"}
    assert d["findings"][0]["program_code"] == "TEL-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("FCC 47 CFR 64.2009", "47 CFR 64.2010", "47 CFR 64.2011", "CALEA 47 U.S.C. 1001",
                       "STIR/SHAKEN", "RPKI ROA"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3190_govcon_fcc_cpni_calea_telecom_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_fcc_cpni_calea_telecom_audit)
    assert "FROM k_govcon_fcc_cpni_calea_telecom_audits WHERE org_id = ?" in src
    assert "ensure_govcon_fcc_cpni_calea_telecom_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_fcc_cpni_calea_telecom_audit).lower()
    block += kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_FCC_CPNI_CALEA_TELECOM_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
