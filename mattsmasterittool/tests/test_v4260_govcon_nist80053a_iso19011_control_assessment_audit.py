"""Tests for v42.60 GovCon/Enterprise NIST SP 800-53A Rev 5 & ISO/IEC 19011 Enterprise Security Control Assessment, Independent Testing & Evidence-Sampling Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v4260_sca_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v4260_govcon_nist80053a_iso19011_control_assessment_audits"

URL = "/api/v1/contracts/govcon-nist80053a-iso19011-control-assessment-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist80053a_iso19011_control_assessment_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "assessment_program_name", "assessment_tier",
    "contract_value_usd", "sap_methods_defined", "assessor_independence_verified", "evidence_sampling_verified",
    "roe_signed_active", "sar_corrective_matrix_archived",
    "scoped_control_count", "open_finding_count", "last_assessment_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist80053a_iso19011_control_assessment_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("sap_methods_defined", "assessor_independence_verified", "evidence_sampling_verified",
             "roe_signed_active", "sar_corrective_matrix_archived")
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_CLAUSE_REFS)
CONTROLS = ["SCA-R01", "SCA-R02", "SCA-R03", "SCA-R04", "SCA-R05", "SCA-R06"]
TIERS = ["federal_civilian_assessment", "defense_mission_assessment",
         "enterprise_it_assessment", "cloud_service_assessment",
         "critical_infrastructure_assessment"]
SEED_KEYS = ["SCA-01", "SCA-02", "SCA-03", "SCA-04", "SCA-05", "SCA-06"]
SEVERITY_SORTED = ["SCA-05", "SCA-06", "SCA-03", "SCA-04", "SCA-01", "SCA-02"]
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
    kcontracts.ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()
    c.execute("DELETE FROM k_govcon_nist80053a_iso19011_control_assessment_audits")


def _row(c, key, **kw):
    # Default: healthy federal civilian assessment tier, security assessment plan (SAP) defines examine, interview and test methods for every scoped control,
    # independent assessor impartiality and conflict-of-interest attestation recorded,
    # statistical evidence-sampling thresholds and hash-verified artifact chain-of-custody enforced,
    # rules of engagement (RoE) and non-disruptive test-window authorization signed before execution,
    # executive security assessment report (SAR) and corrective-action verification matrix archived,
    # assessment finding validation and control-effectiveness retest 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key,
        assessment_program_name="Test Federal Civilian Control Assessment Program",
        assessment_tier="federal_civilian_assessment",
        contract_value_usd=1000000.0,
        sap_methods_defined=1, assessor_independence_verified=1, evidence_sampling_verified=1,
        roe_signed_active=1, sar_corrective_matrix_archived=1,
        scoped_control_count=120.0, open_finding_count=45.0,
        last_assessment_review_date=_ago(10),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v4260_sca", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist80053a_iso19011_control_assessment_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist80053a_iso19011_control_assessment_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist80053a_iso19011_control_assessment_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_nist80053a_iso19011_control_assessment_audits_org_key)").fetchall()]
        assert cols == ["org_id", "program_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("scoped_control_count", "open_finding_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "scoped_control_count", "open_finding_count"):
            assert notnull[col] == 1, col
        for col in ("program_code", "assessment_program_name", "assessment_tier", "last_assessment_review_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053a_iso19011_control_assessment_audits")
    kcontracts.ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()
    kcontracts.ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053a_iso19011_control_assessment_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist80053a_iso19011_control_assessment_audits")
    d = kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit(None, 1)
    assert d["records"] == [] and d["summary"]["total_records"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()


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
    assert d["filters"] == {"assessment_tier": None, "status": None, "program_code": None, "limit": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Security Assessment Plan (SAP) Defines Examine, Interview and Test Methods for Every Scoped Control" in controls[0][1]
    assert controls[0][2] == "NIST SP 800-53A Rev 5"
    assert "Independent Assessor Impartiality and Conflict-of-Interest Attestation Recorded" in controls[1][1]
    assert controls[1][2] == "ISO/IEC 19011"
    assert "Statistical Evidence-Sampling Thresholds and Hash-Verified Artifact Chain-of-Custody Enforced" in controls[2][1]
    assert controls[2][2] == "NIST SP 800-53A Rev 5"
    assert "Rules of Engagement (RoE) and Non-Disruptive Test-Window Authorization Signed Before Execution" in controls[3][1]
    assert controls[3][2] == "ISO/IEC 19011"
    assert "Assessment Finding Validation and Control-Effectiveness Retest Completed Within 90 Days" in controls[4][1]
    assert controls[4][2] == "ISO/IEC 19011"
    assert "Executive Security Assessment Report (SAR) and Corrective-Action Verification Matrix Archived" in controls[5][1]
    assert controls[5][2] == "NIST SP 800-53A Rev 5"
    assert tuple(kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_REVIEW_MAX_AGE_DAYS == 90


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit).parameters
    assert list(params) == ["s", "org_id", "status", "assessment_tier", "program_code", "limit"]
    for name in ("status", "assessment_tier", "program_code", "limit"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, assessment_tier, contract_value_usd "
                         "FROM k_govcon_nist80053a_iso19011_control_assessment_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["federal_civilian_assessment", "defense_mission_assessment",
                                    "enterprise_it_assessment", "cloud_service_assessment",
                                    "critical_infrastructure_assessment", "federal_civilian_assessment"]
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
    assert sorted(by["at_risk"]) == [140000000.0, 150000000.0]
    assert sorted(by["non_compliant"]) == [100000000.0, 130000000.0]
    assert sum(by["compliant"]) == 400000000.0
    assert sum(by["at_risk"]) == 290000000.0
    assert sum(by["non_compliant"]) == 230000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 520000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in ("SCA-R01", "SCA-R02", "SCA-R06"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    for cid in ("SCA-R03", "SCA-R04"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["SCA-R05"]["failing_count"] == 0 and roll["SCA-R05"]["at_risk_count"] == 2
    assert roll["SCA-R05"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SCA-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["assessment_tier"] == "federal_civilian_assessment"
    assert a["assessment_review_age_days"] == 15
    assert a["scoped_control_count"] == 410.0 and a["open_finding_count"] == 0.0
    assert a["sap_methods_defined"] == 1 and a["sar_corrective_matrix_archived"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal Civilian Control Assessment Program" in a["assessment_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SCA-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["assessment_tier"] == "defense_mission_assessment"
    assert b["assessment_review_age_days"] == 40
    assert b["contract_value_usd"] == 180000000.0
    assert "Defense Mission Control Assessment Program" in b["assessment_program_name"]


def test_seeded_at_risk_stale_assessment_review_enterprise_it(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCA-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"SCA-R05"}
    assert "assessment finding validation and control-effectiveness retest" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 19011"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "SCA-R05"
    assert "140 days ago" in x["findings"][0]["message"]
    assert x["assessment_tier"] == "enterprise_it_assessment"
    assert x["assessment_review_age_days"] == 140 and x["stale_assessment_review"] is True
    assert x["invalid_assessment_tier"] is False
    assert x["control_results"]["SCA-R05"] == "at_risk"
    assert x["control_results"]["SCA-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 150000000.0


def test_seeded_at_risk_stale_assessment_review_cloud_service(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCA-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"SCA-R05"}
    assert "assessment finding validation and control-effectiveness retest" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 19011"
    assert x["findings"][0]["control"] == "SCA-R05"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["assessment_tier"] == "cloud_service_assessment"
    assert x["assessment_review_age_days"] == 120 and x["stale_assessment_review"] is True
    assert x["control_results"]["SCA-R05"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_sap_independence_and_sar_matrix(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCA-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SCA-R01", "SCA-R02", "SCA-R06"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"SCA-R01", "SCA-R02", "SCA-R06"}
    assert x["assessment_tier"] == "critical_infrastructure_assessment"
    assert x["scoped_control_count"] == 90.0 and x["open_finding_count"] == 6.0
    assert x["control_results"]["SCA-R01"] == "fail"
    assert x["control_results"]["SCA-R02"] == "fail"
    assert x["control_results"]["SCA-R06"] == "fail"
    assert x["control_results"]["SCA-R03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 130000000.0


def test_seeded_non_compliant_evidence_sampling_and_roe(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCA-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SCA-R03", "SCA-R04"}
    assert {f["control"] for f in x["findings"]} == {"SCA-R03", "SCA-R04"}
    assert x["finding_count"] == 2
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("statistical evidence-sampling thresholds and hash-verified artifact chain-of-custody" in f["message"] for f in x["findings"])
    assert any("rules of engagement (RoE) and non-disruptive test-window authorization" in f["message"] for f in x["findings"])
    assert x["evidence_sampling_verified"] == 0 and x["roe_signed_active"] == 0
    assert x["sap_methods_defined"] == 1 and x["assessor_independence_verified"] == 1
    assert x["sar_corrective_matrix_archived"] == 1
    assert x["control_results"]["SCA-R03"] == "fail"
    assert x["control_results"]["SCA-R04"] == "fail"
    assert x["assessment_tier"] == "federal_civilian_assessment"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("sap_methods_defined", "SCA-R01", "SCA-R01", "critical"),
    ("assessor_independence_verified", "SCA-R02", "SCA-R02", "high"),
    ("evidence_sampling_verified", "SCA-R03", "SCA-R03", "high"),
    ("roe_signed_active", "SCA-R04", "SCA-R04", "high"),
    ("sar_corrective_matrix_archived", "SCA-R06", "SCA-R06", "high"),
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


def test_scoped_control_and_open_finding_counts_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"sap_methods_defined": 0,
                                               "scoped_control_count": 30.0, "open_finding_count": 45.0,
                                               "last_assessment_review_date": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SCA-R01", "SCA-R05"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "scoped controls 30.0" in msgs["SCA-R01"]
    assert "open assessment findings 45.0" in msgs["SCA-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"NIST SP 800-53A Rev 5", "ISO/IEC 19011"}


def test_assessment_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_assessment_review_date": _ago(90)}),
        ("D91", {"last_assessment_review_date": _ago(91)}),
        ("MISSING", {"last_assessment_review_date": None}),
        ("BAD", {"last_assessment_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_assessment_review"] is False
    assert _one(d, "D90")["assessment_review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"SCA-R05"}, k
    assert _one(d, "MISSING")["assessment_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["assessment_review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["SCA-R05"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_assessment_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"assessment_tier": "tier_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"assessment_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"SCA-R05"}
    assert x["invalid_assessment_tier"] is True
    assert x["control_results"]["SCA-R05"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_assessment_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"assessment_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"assessment_tier": "Cloud-Service-Assessment"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["assessment_tier"] == "cloud_service_assessment"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"assessment_tier": "Defense-Mission-Assessment"})]))
    assert _one(d2, "TIER-ALT2")["assessment_tier"] == "defense_mission_assessment"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"sar_corrective_matrix_archived": 0, "last_assessment_review_date": None, "assessment_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SCA-R05", "SCA-R06"}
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


def test_assessment_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, assessment_tier="federal_civilian_assessment")) == ["SCA-06", "SCA-01"]
    d = _get(client, assessment_tier="cloud_service_assessment")
    assert _keys(d) == ["SCA-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["assessment_tier"] == "cloud_service_assessment"
    assert _keys(_get(client, assessment_tier="Federal-Civilian-Assessment")) == ["SCA-06", "SCA-01"]
    assert _get(client, assessment_tier="defense_mission_assessment")["summary"]["total_records"] == 1
    assert _get(client, assessment_tier="enterprise_it_assessment")["summary"]["total_records"] == 1
    assert _get(client, assessment_tier="critical_infrastructure_assessment")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SCA-05", "SCA-06"]
    assert _keys(_get(client, status="at_risk")) == ["SCA-03", "SCA-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SCA-01", "SCA-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", assessment_tier="critical_infrastructure_assessment")["summary"]["total_records"] == 1


def test_program_code_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, program_code="SCA-05")
    assert _keys(d) == ["SCA-05"] and d["filters"]["program_code"] == "SCA-05"
    assert d["summary"]["non_compliant_count"] == 1
    assert _keys(_get(client, program_code="sca-02")) == ["SCA-02"]
    assert _get(client, program_code="SCA-99")["summary"]["total_records"] == 0
    d = kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit(None, 1, program_code="SCA-03")
    assert _keys(d) == ["SCA-03"] and d["summary"]["at_risk_count"] == 1


def test_limit_caps_returned_records(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, limit=2)
    assert _keys(d) == ["SCA-05", "SCA-06"]
    assert d["summary"]["total_records"] == 2 and d["summary"]["matched_records"] == 6
    assert d["filters"]["limit"] == 2
    assert len(d["findings"]) == sum(x["finding_count"] for x in d["records"])
    d = _get(client, limit=3, status="at_risk")
    assert _keys(d) == ["SCA-03", "SCA-04"] and d["summary"]["matched_records"] == 2
    for bad in ("0", "-4", "abc"):
        d = _get(client, limit=bad)
        assert d["summary"]["total_records"] == 6 and d["filters"]["limit"] is None, bad
    d = kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit(None, 1, limit=1)
    assert _keys(d) == ["SCA-05"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", assessment_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"assessment_tier": None, "status": None, "program_code": None, "limit": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# NIST SP 800-53A Rev 5 & ISO/IEC 19011 Enterprise Security Control Assessment, Independent Testing & Evidence-Sampling Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "SCA-01" in r2.text and "SCA-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, evidence_sampling_verified=0)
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
    d = kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "program_code", "assessment_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["program_code"] for f in d["findings"]} == {"SCA-03", "SCA-04", "SCA-05", "SCA-06"}
    assert d["findings"][0]["program_code"] == "SCA-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("NIST SP 800-53A Rev 5", "ISO/IEC 19011"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v4260_govcon_nist80053a_iso19011_control_assessment_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit)
    src += inspect.getsource(kcontracts._sca4260_rows)
    assert "FROM k_govcon_nist80053a_iso19011_control_assessment_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist80053a_iso19011_control_assessment_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_nist80053a_iso19011_control_assessment_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_nist80053a_iso19011_control_assessment_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_nist80053a_iso19011_control_assessment_audit).lower()
    block += kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_NIST80053A_ISO19011_CONTROL_ASSESSMENT_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
