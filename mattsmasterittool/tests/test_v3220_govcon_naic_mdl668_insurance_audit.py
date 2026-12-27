"""Tests for v32.20 NAIC Insurance Data Security Model Law (MDL-668) & State Insurance-Commissioner Cyber Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3220_ins_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3220_govcon_naic_mdl668_insurance_audits"

URL = "/api/v1/contracts/govcon-naic-mdl668-insurance-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_naic_mdl668_insurance_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "insurer_scope",
    "ciso_filing_lead", "contract_value_usd", "written_isp_current",
    "board_cyber_risk_briefing_current", "mfa_least_privilege_current",
    "npi_transit_rest_encryption_current", "tpsp_cyber_due_diligence_current",
    "tpsp_contractual_safeguards_current", "cyber_event_forensics_containment_current",
    "five_year_incident_record_retention_current", "commissioner_72h_breach_notice_current",
    "consumer_notice_runbook_current", "annual_april15_cert_filing_current",
    "evidence_binder_current",
    "unassessed_tpsp_vendors", "missed_72h_commissioner_notices",
    "last_board_cyber_briefing_date", "last_annual_cert_filing_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_naic_mdl668_insurance_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "written_isp_current", "board_cyber_risk_briefing_current",
    "mfa_least_privilege_current", "npi_transit_rest_encryption_current",
    "tpsp_cyber_due_diligence_current", "tpsp_contractual_safeguards_current",
    "cyber_event_forensics_containment_current", "five_year_incident_record_retention_current",
    "commissioner_72h_breach_notice_current", "consumer_notice_runbook_current",
    "annual_april15_cert_filing_current", "evidence_binder_current",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NAIC_MDL668_INSURANCE_CLAUSE_REFS)
CONTROLS = ["INS-01", "INS-02", "INS-03", "INS-04", "INS-05", "INS-06"]
SCOPES = ["naic_domestic_life_annuity", "naic_property_casualty_carrier", "naic_health_payer_licensee",
          "naic_reinsurance_treaty_hub", "naic_mga_third_party_claims"]
SEED_KEYS = ["INS-S01", "INS-S02", "INS-S03", "INS-S04", "INS-S05", "INS-S06"]
SEVERITY_SORTED = ["INS-S05", "INS-S06", "INS-S03", "INS-S04", "INS-S01", "INS-S02"]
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
    kcontracts.ensure_govcon_naic_mdl668_insurance_audits_table()
    c.execute("DELETE FROM k_govcon_naic_mdl668_insurance_audits")


def _row(c, key, **kw):
    # Default: healthy NAIC domestic life and annuity program, every INS-01..INS-06 control
    # in place, no unassessed TPSP vendors, no missed 72-hour commissioner notices,
    # board cyber briefing 60 days ago, annual certification filing 90 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Life and Annuity Program",
        business_unit="Test Insurance Compliance Unit", insurer_scope="naic_domestic_life_annuity",
        ciso_filing_lead="Test CISO Filing Lead", contract_value_usd=1000000.0,
        written_isp_current=1, board_cyber_risk_briefing_current=1,
        mfa_least_privilege_current=1, npi_transit_rest_encryption_current=1,
        tpsp_cyber_due_diligence_current=1, tpsp_contractual_safeguards_current=1,
        cyber_event_forensics_containment_current=1, five_year_incident_record_retention_current=1,
        commissioner_72h_breach_notice_current=1, consumer_notice_runbook_current=1,
        annual_april15_cert_filing_current=1, evidence_binder_current=1,
        unassessed_tpsp_vendors=0, missed_72h_commissioner_notices=0,
        last_board_cyber_briefing_date=_ago(60), last_annual_cert_filing_date=_ago(90),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3220_ins", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_naic_mdl668_insurance_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_naic_mdl668_insurance_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_naic_mdl668_insurance_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_naic_mdl668_insurance_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("unassessed_tpsp_vendors", "missed_72h_commissioner_notices", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "insurer_scope",
                    "ciso_filing_lead", "contract_value_usd", "unassessed_tpsp_vendors",
                    "missed_72h_commissioner_notices"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_board_cyber_briefing_date", "last_annual_cert_filing_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_naic_mdl668_insurance_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_naic_mdl668_insurance_audits")
    kcontracts.ensure_govcon_naic_mdl668_insurance_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_naic_mdl668_insurance_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_naic_mdl668_insurance_audits_table()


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
    assert d["filters"] == {"insurer_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NAIC_MDL668_INSURANCE_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "NAIC MDL-668 Sec. 4" in controls[0][1]
    assert "Written Information Security Program (ISP)" in controls[0][1]
    assert "Annual Board-of-Directors Cyber Risk Briefing" in controls[0][1]
    assert controls[0][2] == "NAIC MDL-668 Sec. 4"
    assert "Sec. 4(D)" in controls[1][1]
    assert "Multi-Factor Authentication (MFA)" in controls[1][1]
    assert "Least-Privilege Access" in controls[1][1]
    assert "Encryption of Nonpublic Policyholder Information (NPI) in Transit and at Rest" in controls[1][1]
    assert controls[1][2] == "NAIC MDL-668 Sec. 4(D)"
    assert "Sec. 4(F)" in controls[2][1]
    assert "Third-Party Service-Provider (TPSP) Cyber Due-Diligence" in controls[2][1]
    assert "Contractual Safeguards" in controls[2][1]
    assert controls[2][2] == "NAIC MDL-668 Sec. 4(F)"
    assert "Sec. 5" in controls[3][1]
    assert "Prompt Cybersecurity-Event Forensics, Containment" in controls[3][1]
    assert "5-Year Immutable Incident-Record Retention" in controls[3][1]
    assert controls[3][2] == "NAIC MDL-668 Sec. 5"
    assert "Sec. 6" in controls[4][1]
    assert "72-Hour State Insurance-Commissioner Breach Notification" in controls[4][1]
    assert "Consumer-Notice Runbook" in controls[4][1]
    assert controls[4][2] == "NAIC MDL-668 Sec. 6"
    assert "Sec. 4(I)" in controls[5][1]
    assert "Annual April 15 Domestic-Insurer Written Compliance Certification Filing" in controls[5][1]
    assert "Evidence Binder Currency" in controls[5][1]
    assert controls[5][2] == "NAIC MDL-668 Sec. 4(I)"
    assert tuple(kcontracts.GOVCON_NAIC_MDL668_INSURANCE_SCOPES) == tuple(SCOPES)
    assert kcontracts.GOVCON_NAIC_MDL668_INSURANCE_BOARD_BRIEFING_MAX_AGE_DAYS == 365
    assert kcontracts.GOVCON_NAIC_MDL668_INSURANCE_CERT_FILING_MAX_AGE_DAYS == 365


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, insurer_scope, contract_value_usd "
                         "FROM k_govcon_naic_mdl668_insurance_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["naic_domestic_life_annuity", "naic_property_casualty_carrier",
                                    "naic_health_payer_licensee", "naic_reinsurance_treaty_hub",
                                    "naic_mga_third_party_claims", "naic_property_casualty_carrier"]
    assert sum(r[2] for r in rows) == 900000000.0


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
    assert sm["portfolio_value_usd"] == 900000000.0
    assert sm["at_risk_value_usd"] == 510000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [180000000.0, 210000000.0]
    assert sorted(by["at_risk"]) == [120000000.0, 140000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 135000000.0]
    assert sum(by["compliant"]) == 390000000.0
    assert sum(by["at_risk"]) == 260000000.0
    assert sum(by["non_compliant"]) == 250000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 510000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["INS-01"]["failing_count"] == 1 and roll["INS-01"]["at_risk_count"] == 1
    assert roll["INS-02"]["failing_count"] == 1 and roll["INS-02"]["at_risk_count"] == 0
    assert roll["INS-03"]["failing_count"] == 1 and roll["INS-03"]["at_risk_count"] == 0
    assert roll["INS-04"]["failing_count"] == 1 and roll["INS-04"]["at_risk_count"] == 0
    assert roll["INS-05"]["failing_count"] == 1 and roll["INS-05"]["at_risk_count"] == 0
    assert roll["INS-06"]["failing_count"] == 1 and roll["INS-06"]["at_risk_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "INS-S01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["insurer_scope"] == "naic_domestic_life_annuity"
    assert a["board_cyber_briefing_age_days"] == 60 and a["annual_cert_filing_age_days"] == 90
    assert a["unassessed_tpsp_vendors"] == 0 and a["missed_72h_commissioner_notices"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "Domestic Life and Annuity" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "INS-S02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["insurer_scope"] == "naic_property_casualty_carrier"
    assert b["board_cyber_briefing_age_days"] == 90 and b["annual_cert_filing_age_days"] == 120
    assert b["contract_value_usd"] == 180000000.0
    assert "Property and Casualty Carrier" in b["program_name"]


def test_seeded_at_risk_stale_board_cyber_briefing(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "INS-S03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_board_cyber_briefing"}
    assert x["findings"][0]["clause_ref"] == "NAIC MDL-668 Sec. 4"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "INS-01"
    assert "400 days ago" in x["findings"][0]["message"]
    assert x["insurer_scope"] == "naic_health_payer_licensee"
    assert x["board_cyber_briefing_age_days"] == 400 and x["stale_board_cyber_briefing"] is True
    assert x["stale_annual_cert_filing"] is False
    assert x["control_results"]["INS-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_at_risk_stale_annual_cert_filing(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "INS-S04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_annual_cert_filing"}
    assert x["findings"][0]["clause_ref"] == "NAIC MDL-668 Sec. 4(I)"
    assert x["findings"][0]["control"] == "INS-06"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["insurer_scope"] == "naic_reinsurance_treaty_hub"
    assert x["annual_cert_filing_age_days"] == 410 and x["stale_annual_cert_filing"] is True
    assert x["stale_board_cyber_briefing"] is False
    assert x["control_results"]["INS-06"] == "at_risk"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_isp_and_missed_commissioner_notices(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "INS-S05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"written_isp_not_current", "board_cyber_risk_briefing_not_current",
                         "commissioner_72h_breach_notice_not_current", "consumer_notice_runbook_not_current",
                         "missed_72h_commissioner_notices_present"}
    assert x["insurer_scope"] == "naic_mga_third_party_claims"
    assert x["control_results"]["INS-01"] == "fail"
    assert x["control_results"]["INS-05"] == "fail"
    assert x["control_results"]["INS-02"] == "pass"
    assert x["missed_72h_commissioner_notices"] == 2
    assert "2 missed" in next(
        f["message"] for f in x["findings"] if f["code"] == "missed_72h_commissioner_notices_present")
    assert len(x["remediation_actions"]) == x["finding_count"] == 5
    assert x["contract_value_usd"] == 135000000.0
    assert "MGA Third-Party Claims" in x["program_name"]


def test_seeded_non_compliant_tpsp_access_forensics_and_filing(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "INS-S06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"mfa_least_privilege_not_current", "npi_transit_rest_encryption_not_current",
                         "tpsp_cyber_due_diligence_not_current", "tpsp_contractual_safeguards_not_current",
                         "unassessed_tpsp_vendors_present",
                         "cyber_event_forensics_containment_not_current",
                         "five_year_incident_record_retention_not_current",
                         "annual_april15_cert_filing_not_current", "evidence_binder_not_current"}
    assert {f["control"] for f in x["findings"]} == {"INS-02", "INS-03", "INS-04", "INS-06"}
    assert x["unassessed_tpsp_vendors"] == 3 and x["missed_72h_commissioner_notices"] == 0
    assert "3 third-party service provider" in next(
        f["message"] for f in x["findings"] if f["code"] == "unassessed_tpsp_vendors_present")
    assert x["insurer_scope"] == "naic_property_casualty_carrier"
    assert x["contract_value_usd"] == 115000000.0


@pytest.mark.parametrize("col,code,control", [
    ("written_isp_current", "written_isp_not_current", "INS-01"),
    ("board_cyber_risk_briefing_current", "board_cyber_risk_briefing_not_current", "INS-01"),
    ("mfa_least_privilege_current", "mfa_least_privilege_not_current", "INS-02"),
    ("npi_transit_rest_encryption_current", "npi_transit_rest_encryption_not_current", "INS-02"),
    ("tpsp_cyber_due_diligence_current", "tpsp_cyber_due_diligence_not_current", "INS-03"),
    ("tpsp_contractual_safeguards_current", "tpsp_contractual_safeguards_not_current", "INS-03"),
    ("cyber_event_forensics_containment_current", "cyber_event_forensics_containment_not_current", "INS-04"),
    ("five_year_incident_record_retention_current", "five_year_incident_record_retention_not_current", "INS-04"),
    ("commissioner_72h_breach_notice_current", "commissioner_72h_breach_notice_not_current", "INS-05"),
    ("consumer_notice_runbook_current", "consumer_notice_runbook_not_current", "INS-05"),
    ("annual_april15_cert_filing_current", "annual_april15_cert_filing_not_current", "INS-06"),
    ("evidence_binder_current", "evidence_binder_not_current", "INS-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("vendors,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_unassessed_tpsp_vendors_threshold(monkeypatch, vendors, expected):
    d = _get(_custom(monkeypatch, [("VENDOR", {"unassessed_tpsp_vendors": vendors})]))
    x = _one(d, "VENDOR")
    assert x["status"] == expected
    assert x["unassessed_tpsp_vendors"] == vendors
    if expected == "non_compliant":
        assert _codes(x) == {"unassessed_tpsp_vendors_present"}
        assert x["findings"][0]["control"] == "INS-03"
        assert x["control_results"]["INS-03"] == "fail"
    else:
        assert x["findings"] == []


@pytest.mark.parametrize("notices,expected", [(0, "compliant"), (1, "non_compliant"), (7, "non_compliant")])
def test_missed_72h_commissioner_notices_threshold(monkeypatch, notices, expected):
    d = _get(_custom(monkeypatch, [("NOTICE", {"missed_72h_commissioner_notices": notices})]))
    x = _one(d, "NOTICE")
    assert x["status"] == expected
    assert x["missed_72h_commissioner_notices"] == notices
    if expected == "non_compliant":
        assert _codes(x) == {"missed_72h_commissioner_notices_present"}
        assert x["findings"][0]["control"] == "INS-05"
        assert x["control_results"]["INS-05"] == "fail"
    else:
        assert x["findings"] == []


def test_board_cyber_briefing_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B365", {"last_board_cyber_briefing_date": _ago(365)}),
        ("B366", {"last_board_cyber_briefing_date": _ago(366)}),
        ("MISSING", {"last_board_cyber_briefing_date": None}),
        ("BAD", {"last_board_cyber_briefing_date": "not-a-date"}),
    ]))
    assert _one(d, "B365")["status"] == "compliant" and _one(d, "B365")["stale_board_cyber_briefing"] is False
    for k in ("B366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_board_cyber_briefing"}, k
    assert _one(d, "MISSING")["board_cyber_briefing_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "B366")["board_cyber_briefing_age_days"] == 366
    assert _one(d, "B366")["control_results"]["INS-01"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_annual_cert_filing_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("T365", {"last_annual_cert_filing_date": _ago(365)}),
        ("T366", {"last_annual_cert_filing_date": _ago(366)}),
        ("MISSING", {"last_annual_cert_filing_date": None}),
        ("BAD", {"last_annual_cert_filing_date": "2026-13-01"}),
    ]))
    assert _one(d, "T365")["status"] == "compliant" and _one(d, "T365")["stale_annual_cert_filing"] is False
    for k in ("T366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_annual_cert_filing"}, k
    assert _one(d, "T366")["annual_cert_filing_age_days"] == 366
    assert _one(d, "T366")["control_results"]["INS-06"] == "at_risk"


def test_invalid_insurer_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"insurer_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_insurer_scope"}
    assert x["control_results"]["INS-01"] == "at_risk"
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_insurer_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"insurer_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"insurer_scope": "NAIC-Domestic-Life-Annuity"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["insurer_scope"] == "naic_domestic_life_annuity"
    d2 = _get(_custom(monkeypatch, [("SCOPE-ALT2", {"insurer_scope": "NAIC MGA Third Party Claims"})]))
    assert _one(d2, "SCOPE-ALT2")["insurer_scope"] == "naic_mga_third_party_claims"
    assert _one(d2, "SCOPE-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"tpsp_cyber_due_diligence_current": 0, "last_annual_cert_filing_date": None,
                   "last_board_cyber_briefing_date": None, "insurer_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"tpsp_cyber_due_diligence_not_current", "stale_annual_cert_filing",
                         "stale_board_cyber_briefing", "invalid_insurer_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["unassessed_tpsp_vendors"] == 0 and x["missed_72h_commissioner_notices"] == 0


def test_insurer_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, insurer_scope="naic_property_casualty_carrier")) == ["INS-S06", "INS-S02"]
    d = _get(client, insurer_scope="naic_health_payer_licensee")
    assert _keys(d) == ["INS-S03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["insurer_scope"] == "naic_health_payer_licensee"
    assert _keys(_get(client, insurer_scope="NAIC-Property-Casualty-Carrier")) == ["INS-S06", "INS-S02"]
    assert _get(client, insurer_scope="naic_domestic_life_annuity")["summary"]["total_records"] == 1
    assert _get(client, insurer_scope="naic_reinsurance_treaty_hub")["summary"]["total_records"] == 1
    assert _get(client, insurer_scope="naic_mga_third_party_claims")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["INS-S05", "INS-S06"]
    assert _keys(_get(client, status="at_risk")) == ["INS-S03", "INS-S04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["INS-S01", "INS-S02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", insurer_scope="naic_property_casualty_carrier")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", insurer_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"insurer_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, missed_72h_commissioner_notices=1)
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
    d = kcontracts.build_govcon_naic_mdl668_insurance_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"INS-S03", "INS-S04", "INS-S05", "INS-S06"}
    assert d["findings"][0]["program_code"] == "INS-S05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref in ("NAIC MDL-668 Sec. 4", "NAIC MDL-668 Sec. 4(D)", "NAIC MDL-668 Sec. 4(F)",
                       "NAIC MDL-668 Sec. 5", "NAIC MDL-668 Sec. 6", "NAIC MDL-668 Sec. 4(I)"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3220_govcon_naic_mdl668_insurance_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_naic_mdl668_insurance_audit)
    assert "FROM k_govcon_naic_mdl668_insurance_audits WHERE org_id = ?" in src
    assert "ensure_govcon_naic_mdl668_insurance_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_naic_mdl668_insurance_audit).lower()
    block += kcontracts.GOVCON_NAIC_MDL668_INSURANCE_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NAIC_MDL668_INSURANCE_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NAIC_MDL668_INSURANCE_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
