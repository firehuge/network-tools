"""Tests for v30.60 GovCon SOC 2 Type II (AICPA TSC) & ISO/IEC 27001:2022 ISMS Enterprise Assurance & Continuous Control Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3060_isms_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3060_govcon_soc2_iso27001_isms_audits"

URL = "/api/v1/contracts/govcon-soc2-iso27001-isms-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_soc2_iso27001_isms_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "assurance_scope",
    "isms_lead", "contract_value_usd", "soc2_unqualified_opinion", "observation_window_continuous",
    "soa_annex_a_current", "logical_access_reviews_current", "segregation_of_duties_enforced",
    "change_management_evidence_sampled", "subservice_carveout_documented", "cuec_mapped",
    "internal_isms_audit_independent", "capa_root_cause_closed", "open_audit_exceptions", "bridge_letter_days",
    "last_surveillance_audit_date", "last_mgmt_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_soc2_iso27001_isms_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "soc2_unqualified_opinion", "observation_window_continuous", "soa_annex_a_current",
    "logical_access_reviews_current", "segregation_of_duties_enforced", "change_management_evidence_sampled",
    "subservice_carveout_documented", "cuec_mapped", "internal_isms_audit_independent", "capa_root_cause_closed",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_SOC2_ISO27001_ISMS_CLAUSE_REFS)
CONTROLS = ["ISM-01", "ISM-02", "ISM-03", "ISM-04", "ISM-05", "ISM-06"]
SCOPES = ["soc2_type2", "iso27001_2022", "dual_soc2_iso27001", "soc2_plus_hipaa", "iso27001_plus_27701"]
SEED_KEYS = ["ISM-A01", "ISM-A02", "ISM-A03", "ISM-A04", "ISM-A05", "ISM-A06"]
SEVERITY_SORTED = ["ISM-A05", "ISM-A06", "ISM-A03", "ISM-A04", "ISM-A01", "ISM-A02"]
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
    kcontracts.ensure_govcon_soc2_iso27001_isms_audits_table()
    c.execute("DELETE FROM k_govcon_soc2_iso27001_isms_audits")


def _row(c, key, **kw):
    # Default: healthy dual SOC 2 / ISO 27001 program, every ISM-01..ISM-06 control in place, no open
    # exceptions, bridge letter 30 days, surveillance audit 60 days ago, management review 90 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Enterprise Assurance Program",
        business_unit="Test Business Unit", assurance_scope="dual_soc2_iso27001", isms_lead="Test ISMS Lead",
        contract_value_usd=1000000.0, soc2_unqualified_opinion=1, observation_window_continuous=1,
        soa_annex_a_current=1, logical_access_reviews_current=1, segregation_of_duties_enforced=1,
        change_management_evidence_sampled=1, subservice_carveout_documented=1, cuec_mapped=1,
        internal_isms_audit_independent=1, capa_root_cause_closed=1, open_audit_exceptions=0,
        bridge_letter_days=30, last_surveillance_audit_date=_ago(60), last_mgmt_review_date=_ago(90), notes="",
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3060_isms", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_soc2_iso27001_isms_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_soc2_iso27001_isms_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_soc2_iso27001_isms_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_audit_exceptions", "bridge_letter_days", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "assurance_scope",
                    "isms_lead", "contract_value_usd", "open_audit_exceptions", "bridge_letter_days"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_soc2_iso27001_isms_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_soc2_iso27001_isms_audits")
    kcontracts.ensure_govcon_soc2_iso27001_isms_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_soc2_iso27001_isms_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_soc2_iso27001_isms_audits_table()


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
    assert d["filters"] == {"assurance_scope": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, assurance_scope, contract_value_usd "
                         "FROM k_govcon_soc2_iso27001_isms_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["dual_soc2_iso27001", "soc2_plus_hipaa", "iso27001_2022",
                                    "iso27001_plus_27701", "soc2_type2", "dual_soc2_iso27001"]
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
    assert sm["at_risk_value_usd"] == 510000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [115000000.0, 145000000.0]
    assert sorted(by["non_compliant"]) == [115000000.0, 135000000.0]
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 510000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["ISM-01"]["failing_count"] == 1
    assert roll["ISM-02"]["failing_count"] == 1 and roll["ISM-02"]["at_risk_count"] == 1
    assert roll["ISM-03"]["failing_count"] == 1
    assert roll["ISM-04"]["failing_count"] == 1
    assert roll["ISM-05"]["failing_count"] == 0 and roll["ISM-05"]["at_risk_count"] == 1
    assert roll["ISM-06"]["failing_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "ISM-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["assurance_scope"] == "dual_soc2_iso27001"
    assert a["surveillance_audit_age_days"] == 90 and a["mgmt_review_age_days"] == 120
    assert a["bridge_letter_days"] == 30 and a["open_audit_exceptions"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "Federal Cloud Hosting Platform" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "ISM-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["assurance_scope"] == "soc2_plus_hipaa"
    assert b["surveillance_audit_age_days"] == 150 and b["mgmt_review_age_days"] == 180
    assert b["contract_value_usd"] == 190000000.0
    assert "Managed Health Claims Processing Service" in b["program_name"]


def test_seeded_at_risk_stale_surveillance_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ISM-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_surveillance_audit"}
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 27001:2022 Annex A.5-A.8"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "ISM-02"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["assurance_scope"] == "iso27001_2022"
    assert x["surveillance_audit_age_days"] == 410 and x["stale_surveillance_audit"] is True
    assert x["stale_mgmt_review"] is False
    assert x["control_results"]["ISM-02"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_at_risk_stale_mgmt_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ISM-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_mgmt_review"}
    assert x["findings"][0]["clause_ref"] == "ISO/IEC 27001:2022 Clause 9.3"
    assert x["findings"][0]["control"] == "ISM-05"
    assert "430 days ago" in x["findings"][0]["message"]
    assert x["mgmt_review_age_days"] == 430 and x["stale_mgmt_review"] is True
    assert x["stale_surveillance_audit"] is False
    assert x["control_results"]["ISM-05"] == "at_risk"
    assert x["contract_value_usd"] == 115000000.0


def test_seeded_non_compliant_opinion_and_exceptions(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ISM-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"soc2_opinion_not_unqualified", "observation_window_lapsed", "capa_root_cause_open",
                         "open_audit_exceptions_present"}
    assert x["open_audit_exceptions"] == 4
    assert x["control_results"]["ISM-01"] == "fail" and x["control_results"]["ISM-06"] == "fail"
    assert x["control_results"]["ISM-03"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["contract_value_usd"] == 135000000.0
    assert "Legacy Data Center Colocation Provider" in x["program_name"]


def test_seeded_non_compliant_soa_access_subservice_bridge(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "ISM-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"soa_not_current", "logical_access_reviews_stale", "segregation_of_duties_not_enforced",
                         "change_management_evidence_not_sampled", "subservice_carveout_undocumented",
                         "cuec_not_mapped", "bridge_letter_gap_over_90"}
    assert {f["control"] for f in x["findings"]} == {"ISM-02", "ISM-03", "ISM-04"}
    assert x["bridge_letter_days"] == 140
    assert x["contract_value_usd"] == 115000000.0
    assert "Outsourced Contact Center Platform" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("soc2_unqualified_opinion", "soc2_opinion_not_unqualified", "ISM-01"),
    ("observation_window_continuous", "observation_window_lapsed", "ISM-01"),
    ("soa_annex_a_current", "soa_not_current", "ISM-02"),
    ("logical_access_reviews_current", "logical_access_reviews_stale", "ISM-03"),
    ("segregation_of_duties_enforced", "segregation_of_duties_not_enforced", "ISM-03"),
    ("change_management_evidence_sampled", "change_management_evidence_not_sampled", "ISM-03"),
    ("subservice_carveout_documented", "subservice_carveout_undocumented", "ISM-04"),
    ("cuec_mapped", "cuec_not_mapped", "ISM-04"),
    ("internal_isms_audit_independent", "internal_isms_audit_not_independent", "ISM-05"),
    ("capa_root_cause_closed", "capa_root_cause_open", "ISM-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_open_audit_exceptions_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("EX-2", {"open_audit_exceptions": 2}), ("EX-0", {})]))
    x = _one(d, "EX-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_audit_exceptions_present"}
    assert "2 open audit exception" in x["findings"][0]["message"]
    assert x["control_results"]["ISM-06"] == "fail"
    assert _one(d, "EX-0")["status"] == "compliant"


def test_bridge_letter_90_day_boundary(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("B0", {"bridge_letter_days": 0}),
        ("B90", {"bridge_letter_days": 90}),
        ("B91", {"bridge_letter_days": 91}),
    ]))
    assert _one(d, "B0")["status"] == "compliant"
    assert _one(d, "B90")["status"] == "compliant"
    x = _one(d, "B91")
    assert x["status"] == "non_compliant" and _codes(x) == {"bridge_letter_gap_over_90"}
    assert "91 days" in x["findings"][0]["message"]
    assert x["control_results"]["ISM-04"] == "fail"


def test_surveillance_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("S365", {"last_surveillance_audit_date": _ago(365)}),
        ("S366", {"last_surveillance_audit_date": _ago(366)}),
        ("MISSING", {"last_surveillance_audit_date": None}),
        ("BAD", {"last_surveillance_audit_date": "not-a-date"}),
    ]))
    assert _one(d, "S365")["status"] == "compliant" and _one(d, "S365")["stale_surveillance_audit"] is False
    for k in ("S366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_surveillance_audit"}, k
    assert _one(d, "MISSING")["surveillance_audit_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "S366")["surveillance_audit_age_days"] == 366
    assert d["summary"]["overall_status"] == "amber"


def test_mgmt_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("M365", {"last_mgmt_review_date": _ago(365)}),
        ("M366", {"last_mgmt_review_date": _ago(366)}),
        ("MISSING", {"last_mgmt_review_date": None}),
        ("BAD", {"last_mgmt_review_date": "2026-13-01"}),
    ]))
    assert _one(d, "M365")["status"] == "compliant" and _one(d, "M365")["stale_mgmt_review"] is False
    for k in ("M366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_mgmt_review"}, k
    assert _one(d, "M366")["mgmt_review_age_days"] == 366


def test_invalid_assurance_scope_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCOPE-BAD", {"assurance_scope": "shadow_unknown"}), ("SCOPE-OK", {})]))
    x = _one(d, "SCOPE-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_assurance_scope"}
    assert _one(d, "SCOPE-OK")["status"] == "compliant"


def test_all_recognized_assurance_scopes_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"SCOPE-{i}", {"assurance_scope": m}) for i, m in enumerate(SCOPES)]
                     + [("SCOPE-ALT", {"assurance_scope": "SOC2 Type2"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "SCOPE-ALT")["assurance_scope"] == "soc2_type2"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"soa_annex_a_current": 0, "last_surveillance_audit_date": None,
                   "last_mgmt_review_date": None, "assurance_scope": "scope_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"soa_not_current", "stale_surveillance_audit", "stale_mgmt_review", "invalid_assurance_scope"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["open_audit_exceptions"] == 0 and x["bridge_letter_days"] == 30


def test_assurance_scope_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, assurance_scope="dual_soc2_iso27001")) == ["ISM-A06", "ISM-A01"]
    d = _get(client, assurance_scope="soc2_type2")
    assert _keys(d) == ["ISM-A05"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["assurance_scope"] == "soc2_type2"
    assert _keys(_get(client, assurance_scope="Dual SOC2-ISO27001")) == ["ISM-A06", "ISM-A01"]
    assert _get(client, assurance_scope="soc2_plus_hipaa")["summary"]["total_records"] == 1
    assert _get(client, assurance_scope="iso27001_plus_27701")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["ISM-A05", "ISM-A06"]
    assert _keys(_get(client, status="at_risk")) == ["ISM-A03", "ISM-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["ISM-A01", "ISM-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", assurance_scope="soc2_type2")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", assurance_scope="scope_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"assurance_scope": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, soa_annex_a_current=0)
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
    assert {f["program_code"] for f in d["findings"]} == {"ISM-A03", "ISM-A04", "ISM-A05", "ISM-A06"}
    assert d["findings"][0]["program_code"] == "ISM-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("AICPA TSC", "ISO/IEC 27001:2022", "NIST SP 800-53 Rev. 5")), ref


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3060_govcon_soc2_iso27001_isms_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_soc2_iso27001_isms_audit)
    assert "FROM k_govcon_soc2_iso27001_isms_audits WHERE org_id = ?" in src
    assert "ensure_govcon_soc2_iso27001_isms_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_soc2_iso27001_isms_audit).lower()
    block += kcontracts.GOVCON_SOC2_ISO27001_ISMS_SCHEMA.lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
