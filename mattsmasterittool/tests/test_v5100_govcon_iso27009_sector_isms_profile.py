"""Tests for v51.00 GovCon/Enterprise ISO/IEC 27009 Sector-Specific ISMS Controls & Domain Profile Governance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v5100_scp_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v5100_govcon_iso27009_sector_isms_profile_audits"

URL = "/api/v1/kcontracts/iso27009-sector-isms-profile-audits"
KEY = ("GET", URL)
TABLE = "k_govcon_iso27009_sector_isms_profile_audits"
INDEX = "k_govcon_iso27009_sector_isms_profile_audits_org_key"
COLUMNS = (
    "id", "org_id", "contract_id", "audit_key", "contract_ref", "program_name", "sector_domain",
    "contract_value_usd", "iso27001_base_aligned", "sector_controls_mapped", "soa_tailoring_approved",
    "conflict_check_passed", "sector_audit_criteria_active", "control_mapping_pct", "open_findings",
    "last_reviewed_at", "status", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_iso27009_sector_isms_profile_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = ("iso27001_base_aligned", "sector_controls_mapped", "soa_tailoring_approved",
             "conflict_check_passed", "sector_audit_criteria_active")
SUMMARY_KEYS = (
    "total", "compliant", "at_risk", "non_compliant",
    "portfolio_value_usd", "at_risk_or_non_compliant_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.ISO27009_SECTOR_ISMS_PROFILE_CLAUSE_REFS)
CONTROLS = ["SCP-R01", "SCP-R02", "SCP-R03", "SCP-R04", "SCP-R05",
            "SCP-R06", "SCP-R07", "SCP-R08"]
TYPES = ["defense_industrial", "financial_services", "healthcare_clinical",
         "energy_utilities", "telecom_carrier", "public_transport"]
SEED_KEYS = ["SCP-01", "SCP-02", "SCP-03", "SCP-04", "SCP-05", "SCP-06"]
SEVERITY_SORTED = ["SCP-05", "SCP-06", "SCP-03", "SCP-04", "SCP-01", "SCP-02"]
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
    kcontracts.ensure_iso27009_sector_isms_profile_audits_table()
    c.execute("DELETE FROM k_govcon_iso27009_sector_isms_profile_audits")


def _row(c, key, **kw):
    # Default: healthy defense-industrial sector domain,
    # sector-specific ISMS extension has zero contradiction with the ISO/IEC 27001 base clauses,
    # Annex A additions and refinements are formally mapped to sector threats,
    # Statement of Applicability sector tailoring is signed off by the executive sponsor,
    # conflict check confirms zero conflicts between sector-specific requirements and ISO/IEC 27001 core clauses,
    # sector-specific internal audit criteria and competence requirements are active,
    # control mapping 100 percent, no open findings,
    # quarterly ISO/IEC 27009 sector-specific ISMS profile review 10 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, audit_key=key, contract_ref="DEMO-C-0001",
        program_name="Test Defense-Industrial Sector ISMS Profile",
        sector_domain="defense_industrial",
        contract_value_usd=1000000.0,
        iso27001_base_aligned=1, sector_controls_mapped=1, soa_tailoring_approved=1,
        conflict_check_passed=1, sector_audit_criteria_active=1,
        control_mapping_pct=100.0, open_findings=0,
        last_reviewed_at=_ago(10),
        status="compliant",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v5100_scp", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_iso27009_sector_isms_profile_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_iso27009_sector_isms_profile_audits)").fetchall() if r[2]]
        assert INDEX in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(k_govcon_iso27009_sector_isms_profile_audits_org_key)").fetchall()]
        assert cols == ["org_id", "audit_key"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["control_mapping_pct"]) == 100.0
        for col in ("open_findings", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd"):
            assert notnull[col] == 1, col
        for col in ("audit_key", "contract_ref", "program_name", "sector_domain", "last_reviewed_at", "status", "control_mapping_pct", "open_findings"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_iso27009_sector_isms_profile_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27009_sector_isms_profile_audits")
    kcontracts.ensure_iso27009_sector_isms_profile_audits_table()
    kcontracts.ensure_iso27009_sector_isms_profile_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27009_sector_isms_profile_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["items"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 8
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_iso27009_sector_isms_profile_audits_table()


def test_builder_returns_zeros_when_table_missing():
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_iso27009_sector_isms_profile_audits")
    d = kcontracts.build_v5100_iso27009_sector_isms_profile_audits(None, 1)
    assert d["items"] == [] and d["summary"]["total"] == 0
    assert d["summary"]["portfolio_value_usd"] == 0
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_iso27009_sector_isms_profile_audits_table()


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
    assert d["filters"] == {"status": None, "severity": None, "contract_ref": None,
                            "sector_domain": None, "search": None}


def test_report_shape_uses_report_time(monkeypatch):
    d = _get(_custom(monkeypatch, [("SHAPE", {})]))
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "items", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_eight_controls_defined():
    controls = kcontracts.ISO27009_SECTOR_ISMS_PROFILE_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "Sector-Specific ISMS Extension Has Zero Contradiction With the ISO/IEC 27001 Base Clauses" in controls[0][1]
    assert controls[0][2] == "ISO-27009-4.2"
    assert "Annex A Additions and Refinements Are Formally Mapped to Sector Threats per ISO/IEC 27009" in controls[1][1]
    assert controls[1][2] == "ISO-27009-5.1"
    assert "Statement of Applicability Sector Tailoring Is Signed Off by the Executive Sponsor" in controls[2][1]
    assert controls[2][2] == "ISO-27001-6.1.3"
    assert "Conflict Check Confirms Zero Conflicts Between Sector-Specific Requirements and ISO/IEC 27001 Core Clauses" in controls[3][1]
    assert controls[3][2] == "ISO-27009-4.3"
    assert "Sector-Specific Internal Audit Criteria and Competence Requirements Are Active" in controls[4][1]
    assert controls[4][2] == "ISO-27009-6.2"
    assert "Every Sector Control Is Mapped and Verified (Control Mapping at 100 Percent)" in controls[5][1]
    assert controls[5][2] == "ISO-27009-5.2"
    assert "No Open Sector-Specific ISMS Profile Findings Remain Unresolved" in controls[6][1]
    assert controls[6][2] == "ISO-27001-10.1"
    assert "Quarterly ISO/IEC 27009 Sector-Specific ISMS Profile Review Completed Within 90 Days" in controls[7][1]
    assert controls[7][2] == "ISO-27009-4.1"
    assert tuple(kcontracts.ISO27009_SECTOR_ISMS_PROFILE_SECTOR_DOMAINS) == tuple(TYPES)
    assert kcontracts.ISO27009_SECTOR_ISMS_PROFILE_REVIEW_MAX_AGE_DAYS == 90
    assert kcontracts.ISO27009_SECTOR_ISMS_PROFILE_MIN_MAPPING_PCT == 100.0


def test_builder_signature_matches_spec():
    params = inspect.signature(kcontracts.build_v5100_iso27009_sector_isms_profile_audits).parameters
    assert list(params) == ["s", "org_id", "status", "severity", "contract_ref", "sector_domain", "search"]
    for name in ("status", "severity", "contract_ref", "sector_domain", "search"):
        assert params[name].kind == inspect.Parameter.KEYWORD_ONLY
        assert params[name].default is None


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT audit_key, sector_domain, contract_value_usd, contract_ref, status "
                         "FROM k_govcon_iso27009_sector_isms_profile_audits WHERE org_id=1 ORDER BY audit_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["Defense-Industrial", "Financial-Services",
                                    "Healthcare-Clinical", "Energy-Utilities",
                                    "Telecom-Carrier", "Public-Transport"]
    assert [r[2] for r in rows] == [220000000.0, 180000000.0, 160000000.0, 140000000.0, 120000000.0, 100000000.0]
    assert sum(r[2] for r in rows) == 920000000.0
    assert all(r[3] for r in rows)
    assert [r[4] for r in rows] == ["compliant", "compliant", "at_risk", "at_risk", "non_compliant", "non_compliant"]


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
    for cid in ("SCP-R01", "SCP-R03", "SCP-R05", "SCP-R02", "SCP-R04", "SCP-R06", "SCP-R07"):
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["SCP-R08"]["failing_count"] == 0 and roll["SCP-R08"]["at_risk_count"] == 2
    assert roll["SCP-R08"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SCP-01")
    assert a["status"] == "compliant" and a["severity"] == "low"
    assert a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["sector_domain"] == "defense_industrial"
    assert a["review_age_days"] == 20
    assert a["control_mapping_pct"] == 100.0 and a["open_findings"] == 0
    assert a["iso27001_base_aligned"] == 1 and a["sector_audit_criteria_active"] == 1
    assert a["contract_value_usd"] == 220000000.0
    assert a["contract_ref"] == "DEMO-C-0001"
    assert a["recorded_status"] == "compliant"
    assert "Defense-Industrial" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "SCP-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["sector_domain"] == "financial_services"
    assert b["review_age_days"] == 45
    assert b["contract_value_usd"] == 180000000.0
    assert "Financial-Services" in b["program_name"]


def test_seeded_at_risk_stale_sector_profile_review_healthcare_clinical(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCP-03")
    assert x["status"] == "at_risk" and x["severity"] == "medium"
    assert _codes(x) == {"SCP-R08"}
    assert "quarterly ISO/IEC 27009 sector-specific ISMS profile review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO-27009-4.1"
    assert x["findings"][0]["control"] == "SCP-R08"
    assert "145 days ago" in x["findings"][0]["message"]
    assert x["sector_domain"] == "healthcare_clinical"
    assert x["review_age_days"] == 145 and x["stale_sector_profile_review"] is True
    assert x["invalid_sector_domain"] is False
    assert x["control_results"]["SCP-R08"] == "at_risk"
    assert x["control_results"]["SCP-R04"] == "pass"
    assert len(x["remediation_actions"]) == 1
    assert x["recorded_status"] == "at_risk"
    assert x["contract_value_usd"] == 160000000.0


def test_seeded_at_risk_stale_sector_profile_review_energy_utilities(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCP-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"SCP-R08"}
    assert "quarterly ISO/IEC 27009 sector-specific ISMS profile review" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "ISO-27009-4.1"
    assert x["findings"][0]["control"] == "SCP-R08"
    assert "120 days ago" in x["findings"][0]["message"]
    assert x["sector_domain"] == "energy_utilities"
    assert x["review_age_days"] == 120 and x["stale_sector_profile_review"] is True
    assert x["control_results"]["SCP-R08"] == "at_risk"
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_non_compliant_base_alignment_soa_signoff_and_audit_criteria(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCP-05")
    assert x["status"] == "non_compliant" and x["severity"] == "critical"
    assert _codes(x) == {"SCP-R01", "SCP-R03", "SCP-R05"}
    assert {f["severity"] for f in x["findings"]} == {"critical", "high"}
    assert {f["control"] for f in x["findings"]} == {"SCP-R01", "SCP-R03", "SCP-R05"}
    assert x["sector_domain"] == "telecom_carrier"
    assert x["control_mapping_pct"] == 100.0 and x["open_findings"] == 0
    assert x["control_results"]["SCP-R01"] == "fail"
    assert x["control_results"]["SCP-R03"] == "fail"
    assert x["control_results"]["SCP-R05"] == "fail"
    assert x["control_results"]["SCP-R02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["recorded_status"] == "non_compliant"
    assert x["contract_value_usd"] == 120000000.0


def test_seeded_non_compliant_sector_mapping_conflict_check_and_open_findings(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SCP-06")
    assert x["status"] == "non_compliant" and x["severity"] == "high"
    assert _codes(x) == {"SCP-R02", "SCP-R04", "SCP-R06", "SCP-R07"}
    assert {f["control"] for f in x["findings"]} == {"SCP-R02", "SCP-R04", "SCP-R06", "SCP-R07"}
    assert x["finding_count"] == 4
    assert {f["severity"] for f in x["findings"]} == {"high"}
    assert any("Annex A additions and refinements are not formally mapped to sector threats" in f["message"]
               for f in x["findings"])
    assert any("conflict check does not confirm zero conflicts" in f["message"]
               for f in x["findings"])
    assert any("control mapping is 72.0 percent" in f["message"] for f in x["findings"])
    assert any("3 open sector-specific ISMS profile findings" in f["message"] for f in x["findings"])
    assert x["sector_controls_mapped"] == 0 and x["conflict_check_passed"] == 0
    assert x["iso27001_base_aligned"] == 1 and x["soa_tailoring_approved"] == 1
    assert x["sector_audit_criteria_active"] == 1
    assert x["control_mapping_pct"] == 72.0 and x["open_findings"] == 3
    assert x["control_results"]["SCP-R02"] == "fail"
    assert x["control_results"]["SCP-R04"] == "fail"
    assert x["sector_domain"] == "public_transport"
    assert x["contract_value_usd"] == 100000000.0


@pytest.mark.parametrize("col,code,control,severity", [
    ("iso27001_base_aligned", "SCP-R01", "SCP-R01", "critical"),
    ("sector_controls_mapped", "SCP-R02", "SCP-R02", "high"),
    ("soa_tailoring_approved", "SCP-R03", "SCP-R03", "critical"),
    ("conflict_check_passed", "SCP-R04", "SCP-R04", "high"),
    ("sector_audit_criteria_active", "SCP-R05", "SCP-R05", "high"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control, severity):
    for extra_kw, extra_code in (({"control_mapping_pct": 80.0}, "SCP-R06"),
                                 ({"open_findings": 2}, "SCP-R07")):
        e = _one(_get(_custom(monkeypatch, [("EXTRA", extra_kw)])), "EXTRA")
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


def test_control_mapping_and_open_findings_reported_on_findings(monkeypatch):
    d = _get(_custom(monkeypatch, [("METRICS", {"iso27001_base_aligned": 0,
                                               "control_mapping_pct": 30.0, "open_findings": 4,
                                               "last_reviewed_at": _ago(200)})]))
    x = _one(d, "METRICS")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SCP-R01", "SCP-R06", "SCP-R07", "SCP-R08"}
    msgs = {f["code"]: f["message"] for f in x["findings"]}
    assert "control mapping 30.0 percent" in msgs["SCP-R01"]
    assert "open findings 4" in msgs["SCP-R01"]
    assert {f["clause_ref"] for f in x["findings"]} == {"ISO-27009-4.2", "ISO-27009-5.2", "ISO-27001-10.1", "ISO-27009-4.1"}


def test_sector_profile_review_90_day_limit_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_reviewed_at": _ago(90)}),
        ("D91", {"last_reviewed_at": _ago(91)}),
        ("MISSING", {"last_reviewed_at": None}),
        ("BAD", {"last_reviewed_at": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_sector_profile_review"] is False
    assert _one(d, "D90")["review_age_days"] == 90
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"SCP-R08"}, k
    assert _one(d, "MISSING")["review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "D91")["review_age_days"] == 91
    assert _one(d, "D91")["control_results"]["SCP-R08"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_invalid_sector_domain_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TYPE-BAD", {"sector_domain": "type_unknown"}), ("TYPE-OK", {}),
                                  ("TYPE-NONE", {"sector_domain": None})]))
    x = _one(d, "TYPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"SCP-R08"}
    assert x["invalid_sector_domain"] is True
    assert x["control_results"]["SCP-R08"] == "at_risk"
    assert _one(d, "TYPE-NONE")["status"] == "at_risk"
    assert _one(d, "TYPE-OK")["status"] == "compliant"


def test_all_recognized_sector_domains_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TYPE-{i}", {"sector_domain": m}) for i, m in enumerate(TYPES)]
                     + [("TYPE-ALT", {"sector_domain": "Public-Transport"})]))
    assert d["summary"]["compliant"] == 7 and d["summary"]["total"] == 7
    assert _one(d, "TYPE-ALT")["sector_domain"] == "public_transport"
    d2 = _get(_custom(monkeypatch, [("TYPE-ALT2", {"sector_domain": "Defense-Industrial"}),
                                   ("TYPE-ALT3", {"sector_domain": "Energy Utilities"})]))
    assert _one(d2, "TYPE-ALT2")["sector_domain"] == "defense_industrial"
    assert _one(d2, "TYPE-ALT2")["status"] == "compliant"
    assert _one(d2, "TYPE-ALT3")["sector_domain"] == "energy_utilities"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"sector_audit_criteria_active": 0, "last_reviewed_at": None, "sector_domain": "type_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"SCP-R08", "SCP-R05"}
    assert x["finding_count"] == 3
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    kw.update(control_mapping_pct=None, open_findings=None)
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["control_mapping_pct"] == 100.0 and x["open_findings"] == 0


def test_sector_domain_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, sector_domain="defense_industrial")) == ["SCP-01"]
    d = _get(client, sector_domain="healthcare_clinical")
    assert _keys(d) == ["SCP-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["sector_domain"] == "healthcare_clinical"
    assert _keys(_get(client, sector_domain="Defense-Industrial")) == ["SCP-01"]
    assert _get(client, sector_domain="financial_services")["summary"]["total"] == 1
    assert _get(client, sector_domain="energy_utilities")["summary"]["total"] == 1
    assert _get(client, sector_domain="telecom_carrier")["summary"]["total"] == 1
    assert _keys(_get(client, sector_domain="Public-Transport")) == ["SCP-06"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SCP-05", "SCP-06"]
    assert _keys(_get(client, status="at_risk")) == ["SCP-03", "SCP-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SCP-01", "SCP-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", sector_domain="telecom_carrier")["summary"]["total"] == 1


def test_contract_ref_and_severity_filters(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, contract_ref="DEMO-C-0002")
    assert _keys(d) == ["SCP-05", "SCP-02"] and d["filters"]["contract_ref"] == "DEMO-C-0002"
    assert d["summary"]["non_compliant"] == 1
    assert _keys(_get(client, contract_ref="demo-c-0003")) == ["SCP-06", "SCP-03"]
    assert _get(client, contract_ref="DEMO-C-9999")["summary"]["total"] == 0
    d = kcontracts.build_v5100_iso27009_sector_isms_profile_audits(None, 1, contract_ref="DEMO-C-0001")
    assert _keys(d) == ["SCP-04", "SCP-01"] and d["summary"]["at_risk"] == 1
    assert _keys(_get(client, severity="critical")) == ["SCP-05"]
    assert _keys(_get(client, severity="high")) == ["SCP-06"]
    assert _keys(_get(client, severity="medium")) == ["SCP-03", "SCP-04"]
    d = _get(client, severity="low")
    assert _keys(d) == ["SCP-01", "SCP-02"] and d["filters"]["severity"] == "low"


def test_search_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, search="telecom")
    assert _keys(d) == ["SCP-05"] and d["filters"]["search"] == "telecom"
    assert _keys(_get(client, search="SCP-03")) == ["SCP-03"]
    assert _keys(_get(client, search="healthcare-clinical")) == ["SCP-03"]
    assert _get(client, search="no-such-program")["summary"]["total"] == 0
    d = kcontracts.build_v5100_iso27009_sector_isms_profile_audits(None, 1, search="financial")
    assert _keys(d) == ["SCP-02"]


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", sector_domain="type_9", severity="bogus")
    assert d["summary"]["total"] == 6
    assert d["filters"] == {"status": None, "severity": None, "contract_ref": None,
                            "sector_domain": None, "search": None}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_v5100_iso27009_sector_isms_profile_audits(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# ISO/IEC 27009 Sector-Specific ISMS Controls & Domain Profile Governance Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "920000000.0" in body and "520000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "SCP-01" in r2.text and "SCP-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, soa_tailoring_approved=0)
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
        _row(c, "LINK-01", contract_ref="DEMO-C-0001", contract_id=None)
        _row(c, "LINK-02", contract_ref="NO-SUCH-CONTRACT", contract_id=None)
        _row(c, "LINK-03", contract_ref="DEMO-C-0002", contract_id=77)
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
    d = kcontracts.build_v5100_iso27009_sector_isms_profile_audits(None, None)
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
        assert set(f) == {"code", "severity", "control", "audit_key", "contract_ref", "program_name",
                          "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["audit_key"] for f in d["findings"]} == {"SCP-03", "SCP-04", "SCP-05", "SCP-06"}
    assert d["findings"][0]["audit_key"] == "SCP-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("ISO-27009-4.1", "ISO-27009-4.2", "ISO-27009-4.3", "ISO-27009-5.1",
                       "ISO-27009-5.2", "ISO-27009-6.2", "ISO-27001-6.1.3", "ISO-27001-10.1"), ref


def test_grc_and_testing_matrix_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v5100_govcon_iso27009_sector_isms_profile.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_v5100_iso27009_sector_isms_profile_audits)
    src += inspect.getsource(kcontracts._scp5100_rows)
    assert "FROM k_govcon_iso27009_sector_isms_profile_audits WHERE org_id = ?" in src
    assert "ensure_iso27009_sector_isms_profile_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_v5100_iso27009_sector_isms_profile_audits).lower()
    block += inspect.getsource(kcontracts.render_v5100_iso27009_sector_isms_profile_markdown).lower()
    block += inspect.getsource(kcontracts.api_kcontracts_iso27009_sector_isms_profile_audits).lower()
    block += kcontracts.ISO27009_SECTOR_ISMS_PROFILE_SCHEMA.lower()
    block += repr(kcontracts.ISO27009_SECTOR_ISMS_PROFILE_CONTROLS).lower()
    block += repr(kcontracts.ISO27009_SECTOR_ISMS_PROFILE_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
