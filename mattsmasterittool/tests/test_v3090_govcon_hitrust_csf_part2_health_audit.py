"""Tests for v30.90 GovCon HITRUST CSF v11 & 42 CFR Part 2 Healthcare/Payer Assurance & Substance-Use Confidentiality Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3090_htr_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_v3090_govcon_hitrust_csf_part2_health_audits"

URL = "/api/v1/contracts/govcon-hitrust-csf-part2-health-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_hitrust_csf_part2_health_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "program_code", "program_name", "business_unit", "hitrust_tier",
    "health_lead", "contract_value_usd", "hitrust_certification_current", "external_assessor_validated",
    "sud_consent_tracking_active", "redisclosure_notice_tagging_active", "ephi_part2_segmentation_enforced",
    "role_based_access_enforced", "fips_140_3_crypto_validated", "capa_remediation_tracking_active",
    "baa_flowdown_current", "qsoa_flowdown_current", "disclosure_accounting_log_active",
    "breach_notification_ready", "open_capa_items", "untagged_part2_records",
    "last_interim_review_date", "last_consent_audit_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_hitrust_csf_part2_health_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "hitrust_certification_current", "external_assessor_validated", "sud_consent_tracking_active",
    "redisclosure_notice_tagging_active", "ephi_part2_segmentation_enforced", "role_based_access_enforced",
    "fips_140_3_crypto_validated", "capa_remediation_tracking_active", "baa_flowdown_current",
    "qsoa_flowdown_current", "disclosure_accounting_log_active", "breach_notification_ready",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_HITRUST_CSF_PART2_HEALTH_CLAUSE_REFS)
CONTROLS = ["HTR-01", "HTR-02", "HTR-03", "HTR-04", "HTR-05", "HTR-06"]
TIERS = ["hitrust_e1", "hitrust_i1", "hitrust_r2", "hitrust_r2_part2", "part2_only"]
SEED_KEYS = ["HTR-A01", "HTR-A02", "HTR-A03", "HTR-A04", "HTR-A05", "HTR-A06"]
SEVERITY_SORTED = ["HTR-A05", "HTR-A06", "HTR-A03", "HTR-A04", "HTR-A01", "HTR-A02"]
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
    kcontracts.ensure_govcon_hitrust_csf_part2_health_audits_table()
    c.execute("DELETE FROM k_govcon_hitrust_csf_part2_health_audits")


def _row(c, key, **kw):
    # Default: healthy HITRUST CSF v11 r2 health program, every HTR-01..HTR-06 control in place, no open
    # CAPA items, no untagged Part 2 records, interim review 60 days ago, consent audit 90 days ago,
    # 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, program_code=key, program_name="Test Health Program",
        business_unit="Test Business Unit", hitrust_tier="hitrust_r2", health_lead="Test Health Lead",
        contract_value_usd=1000000.0, hitrust_certification_current=1, external_assessor_validated=1,
        sud_consent_tracking_active=1, redisclosure_notice_tagging_active=1,
        ephi_part2_segmentation_enforced=1, role_based_access_enforced=1, fips_140_3_crypto_validated=1,
        capa_remediation_tracking_active=1, baa_flowdown_current=1, qsoa_flowdown_current=1,
        disclosure_accounting_log_active=1, breach_notification_ready=1, open_capa_items=0,
        untagged_part2_records=0, last_interim_review_date=_ago(60), last_consent_audit_date=_ago(90),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3090_htr", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_hitrust_csf_part2_health_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_hitrust_csf_part2_health_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_hitrust_csf_part2_health_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("open_capa_items", "untagged_part2_records", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "program_code", "program_name", "business_unit", "hitrust_tier",
                    "health_lead", "contract_value_usd", "open_capa_items", "untagged_part2_records"):
            assert notnull[col] == 1, col
        for col in ("contract_id", "last_interim_review_date", "last_consent_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_hitrust_csf_part2_health_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_hitrust_csf_part2_health_audits")
    kcontracts.ensure_govcon_hitrust_csf_part2_health_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_hitrust_csf_part2_health_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_hitrust_csf_part2_health_audits_table()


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
    assert d["filters"] == {"hitrust_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_HITRUST_CSF_PART2_HEALTH_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "HITRUST CSF v11 Certification Currency" in controls[0][1]
    assert "Accredited External Assessor" in controls[0][1]
    assert "Prohibition-of-Redisclosure Notice Tagging" in controls[1][1]
    assert "FIPS 140-3" in controls[2][1]
    assert "CAPA" in controls[3][1]
    assert "QSOA" in controls[4][1]
    assert "60-Day Breach Notification" in controls[5][1]
    assert tuple(kcontracts.GOVCON_HITRUST_CSF_PART2_HEALTH_TIERS) == tuple(TIERS)


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT program_code, hitrust_tier, contract_value_usd "
                         "FROM k_govcon_hitrust_csf_part2_health_audits WHERE org_id=1 ORDER BY program_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["hitrust_r2", "hitrust_i1", "hitrust_r2",
                                    "hitrust_r2_part2", "hitrust_e1", "part2_only"]
    assert sum(r[2] for r in rows) == 860000000.0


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
    assert sm["portfolio_value_usd"] == 860000000.0
    assert sm["at_risk_value_usd"] == 480000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [170000000.0, 210000000.0]
    assert sorted(by["at_risk"]) == [110000000.0, 140000000.0]
    assert sorted(by["non_compliant"]) == [105000000.0, 125000000.0]
    assert sum(by["compliant"]) == 380000000.0
    assert sum(by["at_risk"]) == 250000000.0
    assert sum(by["non_compliant"]) == 230000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 480000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    assert roll["HTR-01"]["failing_count"] == 1 and roll["HTR-01"]["at_risk_count"] == 1
    assert roll["HTR-02"]["failing_count"] == 1 and roll["HTR-02"]["at_risk_count"] == 1
    assert roll["HTR-03"]["failing_count"] == 1
    assert roll["HTR-04"]["failing_count"] == 1
    assert roll["HTR-05"]["failing_count"] == 1
    assert roll["HTR-06"]["failing_count"] == 1
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "HTR-A01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["hitrust_tier"] == "hitrust_r2"
    assert a["interim_review_age_days"] == 90 and a["consent_audit_age_days"] == 120
    assert a["open_capa_items"] == 0 and a["untagged_part2_records"] == 0
    assert a["contract_value_usd"] == 210000000.0
    assert "Federal Health Benefits Claims Adjudication Platform" in a["program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "HTR-A02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["hitrust_tier"] == "hitrust_i1"
    assert b["interim_review_age_days"] == 150 and b["consent_audit_age_days"] == 180
    assert b["contract_value_usd"] == 170000000.0
    assert "Regional Payer Member Care Management Portal" in b["program_name"]


def test_seeded_at_risk_stale_interim_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "HTR-A03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_interim_review"}
    assert x["findings"][0]["clause_ref"] == "HITRUST CSF v11 r2"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "HTR-01"
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["interim_review_age_days"] == 410 and x["stale_interim_review"] is True
    assert x["stale_consent_audit"] is False
    assert x["control_results"]["HTR-01"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 140000000.0


def test_seeded_at_risk_stale_consent_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "HTR-A04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_consent_audit"}
    assert x["findings"][0]["clause_ref"] == "42 CFR Part 2 section 2.31/2.32"
    assert x["findings"][0]["control"] == "HTR-02"
    assert "430 days ago" in x["findings"][0]["message"]
    assert x["hitrust_tier"] == "hitrust_r2_part2"
    assert x["consent_audit_age_days"] == 430 and x["stale_consent_audit"] is True
    assert x["stale_interim_review"] is False
    assert x["control_results"]["HTR-02"] == "at_risk"
    assert x["contract_value_usd"] == 110000000.0


def test_seeded_non_compliant_certification_and_capa(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "HTR-A05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"hitrust_certification_not_current", "external_assessor_not_validated",
                         "capa_remediation_tracking_inactive", "open_capa_items_present"}
    assert x["open_capa_items"] == 4
    assert x["hitrust_tier"] == "hitrust_e1"
    assert x["control_results"]["HTR-01"] == "fail" and x["control_results"]["HTR-04"] == "fail"
    assert x["control_results"]["HTR-02"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 4
    assert x["contract_value_usd"] == 125000000.0
    assert "Legacy Hospital EHR Interface Hub" in x["program_name"]


def test_seeded_non_compliant_part2_consent_segmentation_flowdown(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "HTR-A06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"sud_consent_tracking_inactive", "redisclosure_notice_tagging_inactive",
                         "untagged_part2_records_present", "ephi_part2_segmentation_missing",
                         "role_based_access_missing", "fips_140_3_crypto_not_validated",
                         "baa_flowdown_not_current", "qsoa_flowdown_not_current",
                         "disclosure_accounting_log_inactive", "breach_notification_not_ready"}
    assert {f["control"] for f in x["findings"]} == {"HTR-02", "HTR-03", "HTR-05", "HTR-06"}
    assert x["untagged_part2_records"] == 7
    assert x["hitrust_tier"] == "part2_only"
    assert x["contract_value_usd"] == 105000000.0
    assert "Substance Use Disorder Consent Repository" in x["program_name"]


@pytest.mark.parametrize("col,code,control", [
    ("hitrust_certification_current", "hitrust_certification_not_current", "HTR-01"),
    ("external_assessor_validated", "external_assessor_not_validated", "HTR-01"),
    ("sud_consent_tracking_active", "sud_consent_tracking_inactive", "HTR-02"),
    ("redisclosure_notice_tagging_active", "redisclosure_notice_tagging_inactive", "HTR-02"),
    ("ephi_part2_segmentation_enforced", "ephi_part2_segmentation_missing", "HTR-03"),
    ("role_based_access_enforced", "role_based_access_missing", "HTR-03"),
    ("fips_140_3_crypto_validated", "fips_140_3_crypto_not_validated", "HTR-03"),
    ("capa_remediation_tracking_active", "capa_remediation_tracking_inactive", "HTR-04"),
    ("baa_flowdown_current", "baa_flowdown_not_current", "HTR-05"),
    ("qsoa_flowdown_current", "qsoa_flowdown_not_current", "HTR-05"),
    ("disclosure_accounting_log_active", "disclosure_accounting_log_inactive", "HTR-06"),
    ("breach_notification_ready", "breach_notification_not_ready", "HTR-06"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


def test_open_capa_items_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CAPA-2", {"open_capa_items": 2}), ("CAPA-0", {})]))
    x = _one(d, "CAPA-2")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_capa_items_present"}
    assert "2 open CAPA item" in x["findings"][0]["message"]
    assert x["control_results"]["HTR-04"] == "fail"
    assert _one(d, "CAPA-0")["status"] == "compliant"


def test_untagged_part2_records_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("TAG-3", {"untagged_part2_records": 3}), ("TAG-0", {})]))
    x = _one(d, "TAG-3")
    assert x["status"] == "non_compliant" and _codes(x) == {"untagged_part2_records_present"}
    assert "3 Part 2 record" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "42 CFR Part 2 section 2.32"
    assert x["control_results"]["HTR-02"] == "fail"
    assert _one(d, "TAG-0")["status"] == "compliant"


def test_interim_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("R365", {"last_interim_review_date": _ago(365)}),
        ("R366", {"last_interim_review_date": _ago(366)}),
        ("MISSING", {"last_interim_review_date": None}),
        ("BAD", {"last_interim_review_date": "not-a-date"}),
    ]))
    assert _one(d, "R365")["status"] == "compliant" and _one(d, "R365")["stale_interim_review"] is False
    for k in ("R366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_interim_review"}, k
    assert _one(d, "MISSING")["interim_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "R366")["interim_review_age_days"] == 366
    assert d["summary"]["overall_status"] == "amber"


def test_consent_audit_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_consent_audit_date": _ago(365)}),
        ("C366", {"last_consent_audit_date": _ago(366)}),
        ("MISSING", {"last_consent_audit_date": None}),
        ("BAD", {"last_consent_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_consent_audit"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_consent_audit"}, k
    assert _one(d, "C366")["consent_audit_age_days"] == 366


def test_invalid_hitrust_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"hitrust_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_hitrust_tier"}
    assert x["control_results"]["HTR-01"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_hitrust_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"hitrust_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"hitrust_tier": "HITRUST R2-Part2"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["hitrust_tier"] == "hitrust_r2_part2"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"fips_140_3_crypto_validated": 0, "last_interim_review_date": None,
                   "last_consent_audit_date": None, "hitrust_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"fips_140_3_crypto_not_validated", "stale_interim_review", "stale_consent_audit",
                         "invalid_hitrust_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c


def test_hitrust_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, hitrust_tier="hitrust_r2")) == ["HTR-A03", "HTR-A01"]
    d = _get(client, hitrust_tier="part2_only")
    assert _keys(d) == ["HTR-A06"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["hitrust_tier"] == "part2_only"
    assert _keys(_get(client, hitrust_tier="HITRUST R2")) == ["HTR-A03", "HTR-A01"]
    assert _get(client, hitrust_tier="hitrust_i1")["summary"]["total_records"] == 1
    assert _get(client, hitrust_tier="hitrust_e1")["summary"]["total_records"] == 1
    assert _get(client, hitrust_tier="hitrust_r2_part2")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["HTR-A05", "HTR-A06"]
    assert _keys(_get(client, status="at_risk")) == ["HTR-A03", "HTR-A04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["HTR-A01", "HTR-A02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", hitrust_tier="hitrust_e1")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", hitrust_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"hitrust_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, baa_flowdown_current=0)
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
    d = kcontracts.build_govcon_hitrust_csf_part2_health_audit(org_id=None)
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
    assert {f["program_code"] for f in d["findings"]} == {"HTR-A03", "HTR-A04", "HTR-A05", "HTR-A06"}
    assert d["findings"][0]["program_code"] == "HTR-A05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 60, ref
        assert ref.startswith(("HITRUST CSF v11", "42 CFR Part 2", "HIPAA 45 CFR Part 164",
                               "45 CFR section 164", "NIST SP 800-53 Rev. 5")), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3090_govcon_hitrust_csf_part2_health_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_hitrust_csf_part2_health_audit)
    assert "FROM k_govcon_hitrust_csf_part2_health_audits WHERE org_id = ?" in src
    assert "ensure_govcon_hitrust_csf_part2_health_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_hitrust_csf_part2_health_audit).lower()
    block += kcontracts.GOVCON_HITRUST_CSF_PART2_HEALTH_SCHEMA.lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
