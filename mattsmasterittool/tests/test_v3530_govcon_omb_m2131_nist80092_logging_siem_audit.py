"""Tests for v35.30 GovCon/Enterprise OMB M-21-31 & NIST SP 800-92 Federal Enterprise Logging, SIEM Retention & EL3 Event Telemetry Maturity Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3530_log_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_omb_m2131_nist80092_logging_siem_audits"

URL = "/api/v1/contracts/govcon-omb-m2131-nist80092-logging-siem-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_omb_m2131_nist80092_logging_siem_audits"
COLUMNS = (
    "id", "org_id", "contract_id", "record_code", "siem_program_name", "logging_tier",
    "contract_value_usd", "el3_retention_12m_active_18m_cold_enforced",
    "cryptographic_ntp_sync_and_tamper_evident_chain_active", "centralized_siem_tls_ingestion_and_schema_norm_active",
    "automated_silent_feed_alerting_and_cisa_sharing_ready", "unmonitored_critical_log_sources_count",
    "last_el3_telemetry_completeness_audit_date", "last_siem_correlation_and_parsing_review_date", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_omb_m2131_nist80092_logging_siem_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
FLAG_COLS = (
    "el3_retention_12m_active_18m_cold_enforced", "cryptographic_ntp_sync_and_tamper_evident_chain_active",
    "centralized_siem_tls_ingestion_and_schema_norm_active", "automated_silent_feed_alerting_and_cisa_sharing_ready",
)
SUMMARY_KEYS = (
    "total_records", "compliant_count", "at_risk_count", "non_compliant_count",
    "portfolio_value_usd", "at_risk_value_usd", "readiness_pct",
)
CLAUSE_REFS = list(kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_CLAUSE_REFS)
CONTROLS = ["LG-01", "LG-02", "LG-03", "LG-04", "LG-05", "LG-06"]
TIERS = ["el3_advanced_full_telemetry", "el2_intermediate_central_siem", "el1_basic_endpoint_network",
         "classified_airgapped_siem_enclave", "multi_cloud_fedramp_log_lake"]
SEED_KEYS = ["LOG-01", "LOG-02", "LOG-03", "LOG-04", "LOG-05", "LOG-06"]
SEVERITY_SORTED = ["LOG-05", "LOG-06", "LOG-03", "LOG-04", "LOG-01", "LOG-02"]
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
    kcontracts.ensure_govcon_omb_m2131_nist80092_logging_siem_audits_table()
    c.execute("DELETE FROM k_govcon_omb_m2131_nist80092_logging_siem_audits")


def _row(c, key, **kw):
    # Default: healthy EL3 advanced full telemetry logging program, 12-month active hot storage
    # and 18-month cold archival retention enforced, authenticated NTP/NTS clock sync within
    # 100 ms drift and immutable WORM or hash-chained log integrity active, encrypted RFC 5425
    # Syslog-TLS/mTLS ingestion and normalized ECS/OCSF event schemas active, automated
    # telemetry-drop and silent-source alerting and CISA log-sharing readiness in place, no
    # critical log sources missing SIEM ingestion, completeness audit 30 days ago, correlation
    # and parsing review 40 days ago, 1,000,000 USD.
    row = dict(
        org_id=1, contract_id=None, record_code=key, siem_program_name="Test EL3 Advanced Full Telemetry Logging Program",
        logging_tier="el3_advanced_full_telemetry",
        contract_value_usd=1000000.0,
        el3_retention_12m_active_18m_cold_enforced=1, cryptographic_ntp_sync_and_tamper_evident_chain_active=1,
        centralized_siem_tls_ingestion_and_schema_norm_active=1, automated_silent_feed_alerting_and_cisa_sharing_ready=1,
        unmonitored_critical_log_sources_count=0,
        last_siem_correlation_and_parsing_review_date=_ago(40), last_el3_telemetry_completeness_audit_date=_ago(30),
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
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3530_log", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_omb_m2131_nist80092_logging_siem_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_omb_m2131_nist80092_logging_siem_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_omb_m2131_nist80092_logging_siem_audits_org_key" in idx
        cols = [r[2] for r in c.execute("PRAGMA index_info(ux_k_govcon_omb_m2131_nist80092_logging_siem_audits_org_key)").fetchall()]
        assert cols == ["org_id", "record_code"]
        defaults = {r[1]: r[4] for r in info}
        for col in FLAG_COLS:
            assert float(defaults[col]) == 1.0, col
        for col in ("unmonitored_critical_log_sources_count", "contract_value_usd"):
            assert float(defaults[col]) == 0.0, col
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "contract_value_usd", "unmonitored_critical_log_sources_count"):
            assert notnull[col] == 1, col
        for col in ("record_code", "siem_program_name", "logging_tier", "last_siem_correlation_and_parsing_review_date",
                    "last_el3_telemetry_completeness_audit_date"):
            assert notnull[col] == 0, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_omb_m2131_nist80092_logging_siem_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_omb_m2131_nist80092_logging_siem_audits")
    kcontracts.ensure_govcon_omb_m2131_nist80092_logging_siem_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_omb_m2131_nist80092_logging_siem_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["records"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    assert d["summary"]["overall_status"] == "green"
    assert len(d["summary"]["control_rollup"]) == 6
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_omb_m2131_nist80092_logging_siem_audits_table()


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
    assert d["filters"] == {"logging_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "records", "findings", "clause_refs"):
        assert k in d, k
    assert "gener" + "ated" + "_at" not in d


def test_six_controls_defined():
    controls = kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_CONTROLS
    assert [c[0] for c in controls] == CONTROLS
    assert "EL3 12-Month Active Hot Storage" in controls[0][1] and "18-Month Cold Archival Retention" in controls[0][1]
    assert controls[0][2] == "OMB M-21-31 EL3"
    assert "Authenticated NTP/NTS Clock Sync" in controls[1][1] and "Hash-Chained Log Integrity" in controls[1][1]
    assert controls[1][2] == "NIST SP 800-92 Sec 3.2 & AU-8/AU-9"
    assert "Encrypted RFC 5425 Syslog-TLS/mTLS Ingestion" in controls[2][1] and "Normalized ECS/OCSF Event Schemas" in controls[2][1]
    assert controls[2][2] == "OMB M-21-31 EL2/EL3 & NIST SP 800-92"
    assert "Automated Telemetry-Drop & Silent-Source Alerting" in controls[3][1] and "CISA Threat-Hunting Log-Sharing Readiness" in controls[3][1]
    assert controls[3][2] == "OMB M-21-31"
    assert "No Critical Tier-0 Identity, Firewall, DNS or Production Server Assets Missing SIEM Ingestion" in controls[4][1]
    assert controls[4][2] == "OMB M-21-31 EL3"
    assert "Quarterly OMB M-21-31 EL0-EL3 Logging Completeness & Retention Audit" in controls[5][1]
    assert "Semi-Annual NIST SP 800-92 SIEM Parser, Normalization & Correlation-Rule Review" in controls[5][1]
    assert controls[5][2] == "OMB M-21-31 Periodic Review"
    assert tuple(kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_TIERS) == tuple(TIERS)
    assert kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_CORRELATION_REVIEW_MAX_AGE_DAYS == 180
    assert kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_COMPLETENESS_AUDIT_MAX_AGE_DAYS == 90


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT record_code, logging_tier, contract_value_usd "
                         "FROM k_govcon_omb_m2131_nist80092_logging_siem_audits WHERE org_id=1 ORDER BY record_code").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["el3_advanced_full_telemetry", "el2_intermediate_central_siem", "el1_basic_endpoint_network",
                                    "classified_airgapped_siem_enclave", "multi_cloud_fedramp_log_lake", "el3_advanced_full_telemetry"]
    assert sum(r[2] for r in rows) == 950000000.0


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
    assert sm["portfolio_value_usd"] == 950000000.0
    assert sm["at_risk_value_usd"] == 540000000.0
    assert sm["readiness_pct"] == 33.3
    assert sm["overall_status"] == "red"


def test_seeded_value_split_by_status(monkeypatch):
    d = _get(_seeded(monkeypatch))
    by = {}
    for x in d["records"]:
        by.setdefault(x["status"], []).append(x["contract_value_usd"])
    assert sorted(by["compliant"]) == [190000000.0, 220000000.0]
    assert sorted(by["at_risk"]) == [135000000.0, 165000000.0]
    assert sorted(by["non_compliant"]) == [95000000.0, 145000000.0]
    assert sum(by["compliant"]) == 410000000.0
    assert sum(by["at_risk"]) == 300000000.0
    assert sum(by["non_compliant"]) == 240000000.0
    assert sum(by["at_risk"]) + sum(by["non_compliant"]) == 540000000.0


def test_seeded_control_rollup(monkeypatch):
    roll = {c["control"]: c for c in _get(_seeded(monkeypatch))["summary"]["control_rollup"]}
    assert list(roll) == CONTROLS
    for cid in CONTROLS[:5]:
        assert roll[cid]["failing_count"] == 1 and roll[cid]["at_risk_count"] == 0, cid
        assert roll[cid]["passing_count"] == 5, cid
    assert roll["LG-06"]["failing_count"] == 0 and roll["LG-06"]["at_risk_count"] == 2
    assert roll["LG-06"]["passing_count"] == 4
    for c in roll.values():
        assert c["passing_count"] + c["failing_count"] + c["at_risk_count"] == 6
        assert c["clause_ref"] in CLAUSE_REFS


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_records(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "LOG-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["remediation_actions"] == []
    assert a["logging_tier"] == "el3_advanced_full_telemetry"
    assert a["siem_correlation_and_parsing_review_age_days"] == 45 and a["el3_telemetry_completeness_audit_age_days"] == 20
    assert a["unmonitored_critical_log_sources_count"] == 0
    assert a["contract_value_usd"] == 220000000.0
    assert "EL3 Advanced Full Telemetry" in a["siem_program_name"]
    assert set(a["control_results"].values()) == {"pass"}
    b = _one(d, "LOG-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["logging_tier"] == "el2_intermediate_central_siem"
    assert b["siem_correlation_and_parsing_review_age_days"] == 90 and b["el3_telemetry_completeness_audit_age_days"] == 40
    assert b["contract_value_usd"] == 190000000.0
    assert "EL2 Intermediate Central SIEM" in b["siem_program_name"]


def test_seeded_at_risk_stale_siem_correlation_and_parsing_review(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LOG-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_siem_correlation_and_parsing_review"}
    assert x["findings"][0]["clause_ref"] == "NIST SP 800-92 Periodic Review"
    assert x["findings"][0]["severity"] == "medium" and x["findings"][0]["control"] == "LG-06"
    assert "215 days ago" in x["findings"][0]["message"]
    assert x["logging_tier"] == "el1_basic_endpoint_network"
    assert x["siem_correlation_and_parsing_review_age_days"] == 215 and x["stale_siem_correlation_and_parsing_review"] is True
    assert x["stale_el3_telemetry_completeness_audit"] is False
    assert x["control_results"]["LG-06"] == "at_risk"
    assert len(x["remediation_actions"]) == 1
    assert x["contract_value_usd"] == 165000000.0


def test_seeded_at_risk_stale_el3_telemetry_completeness_audit(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LOG-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_el3_telemetry_completeness_audit"}
    assert x["findings"][0]["clause_ref"] == "OMB M-21-31 Periodic Review"
    assert x["findings"][0]["control"] == "LG-06"
    assert "125 days ago" in x["findings"][0]["message"]
    assert x["logging_tier"] == "classified_airgapped_siem_enclave"
    assert x["el3_telemetry_completeness_audit_age_days"] == 125 and x["stale_el3_telemetry_completeness_audit"] is True
    assert x["stale_siem_correlation_and_parsing_review"] is False
    assert x["control_results"]["LG-06"] == "at_risk"
    assert x["contract_value_usd"] == 135000000.0


def test_seeded_non_compliant_missing_retention_tamper_evident_chain_and_tls_ingestion(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LOG-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"el3_retention_12m_active_18m_cold_missing", "cryptographic_ntp_sync_and_tamper_evident_chain_missing",
                         "centralized_siem_tls_ingestion_and_schema_norm_missing"}
    assert {f["control"] for f in x["findings"]} == {"LG-01", "LG-02", "LG-03"}
    assert x["logging_tier"] == "multi_cloud_fedramp_log_lake"
    assert x["control_results"]["LG-01"] == "fail"
    assert x["control_results"]["LG-02"] == "fail"
    assert x["control_results"]["LG-03"] == "fail"
    assert x["control_results"]["LG-04"] == "pass"
    assert len(x["remediation_actions"]) == x["finding_count"] == 3
    assert x["contract_value_usd"] == 145000000.0


def test_seeded_non_compliant_silent_feed_alerting_missing_and_unmonitored_sources(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "LOG-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"automated_silent_feed_alerting_and_cisa_sharing_missing", "unmonitored_critical_log_sources_present"}
    assert {f["control"] for f in x["findings"]} == {"LG-04", "LG-05"}
    assert x["unmonitored_critical_log_sources_count"] == 3
    assert "3 critical Tier-0 identity, firewall, DNS or production server asset(s) missing SIEM ingestion" in next(
        f["message"] for f in x["findings"] if f["code"] == "unmonitored_critical_log_sources_present")
    assert x["logging_tier"] == "el3_advanced_full_telemetry"
    assert x["contract_value_usd"] == 95000000.0


@pytest.mark.parametrize("col,code,control", [
    ("el3_retention_12m_active_18m_cold_enforced", "el3_retention_12m_active_18m_cold_missing", "LG-01"),
    ("cryptographic_ntp_sync_and_tamper_evident_chain_active", "cryptographic_ntp_sync_and_tamper_evident_chain_missing", "LG-02"),
    ("centralized_siem_tls_ingestion_and_schema_norm_active", "centralized_siem_tls_ingestion_and_schema_norm_missing", "LG-03"),
    ("automated_silent_feed_alerting_and_cisa_sharing_ready", "automated_silent_feed_alerting_and_cisa_sharing_missing", "LG-04"),
])
def test_each_control_flag_non_compliant(monkeypatch, col, code, control):
    d = _get(_custom(monkeypatch, [("BAD", {col: 0}), ("OK", {})]))
    x = _one(d, "BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {code}
    assert x["findings"][0]["severity"] == "high" and x["findings"][0]["control"] == control
    assert x["control_results"][control] == "fail"
    assert _one(d, "OK")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "red"


@pytest.mark.parametrize("reports,expected", [(0, "compliant"), (1, "non_compliant"), (5, "non_compliant")])
def test_unmonitored_critical_log_sources_count_threshold(monkeypatch, reports, expected):
    d = _get(_custom(monkeypatch, [("INC", {"unmonitored_critical_log_sources_count": reports})]))
    x = _one(d, "INC")
    assert x["status"] == expected
    assert x["unmonitored_critical_log_sources_count"] == reports
    if expected == "non_compliant":
        assert _codes(x) == {"unmonitored_critical_log_sources_present"}
        assert x["findings"][0]["control"] == "LG-05"
        assert x["findings"][0]["clause_ref"] == "OMB M-21-31 EL3"
        assert x["control_results"]["LG-05"] == "fail"
    else:
        assert x["findings"] == []


def test_siem_correlation_and_parsing_review_180_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A180", {"last_siem_correlation_and_parsing_review_date": _ago(180)}),
        ("A181", {"last_siem_correlation_and_parsing_review_date": _ago(181)}),
        ("MISSING", {"last_siem_correlation_and_parsing_review_date": None}),
        ("BAD", {"last_siem_correlation_and_parsing_review_date": "not-a-date"}),
    ]))
    assert _one(d, "A180")["status"] == "compliant" and _one(d, "A180")["stale_siem_correlation_and_parsing_review"] is False
    for k in ("A181", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_siem_correlation_and_parsing_review"}, k
    assert _one(d, "MISSING")["siem_correlation_and_parsing_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A181")["siem_correlation_and_parsing_review_age_days"] == 181
    assert _one(d, "A181")["control_results"]["LG-06"] == "at_risk"
    assert d["summary"]["overall_status"] == "amber"


def test_el3_telemetry_completeness_audit_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("D90", {"last_el3_telemetry_completeness_audit_date": _ago(90)}),
        ("D91", {"last_el3_telemetry_completeness_audit_date": _ago(91)}),
        ("MISSING", {"last_el3_telemetry_completeness_audit_date": None}),
        ("BAD", {"last_el3_telemetry_completeness_audit_date": "2026-13-01"}),
    ]))
    assert _one(d, "D90")["status"] == "compliant" and _one(d, "D90")["stale_el3_telemetry_completeness_audit"] is False
    for k in ("D91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_el3_telemetry_completeness_audit"}, k
    assert _one(d, "D91")["el3_telemetry_completeness_audit_age_days"] == 91
    assert _one(d, "D91")["control_results"]["LG-06"] == "at_risk"


def test_invalid_logging_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"logging_tier": "shadow_unknown"}), ("TIER-OK", {}),
                                  ("TIER-NONE", {"logging_tier": None})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_logging_tier"}
    assert x["control_results"]["LG-06"] == "at_risk"
    assert _one(d, "TIER-NONE")["status"] == "at_risk"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_logging_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"logging_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"logging_tier": "EL3-Advanced-Full-Telemetry"})]))
    assert d["summary"]["compliant_count"] == 6 and d["summary"]["total_records"] == 6
    assert _one(d, "TIER-ALT")["logging_tier"] == "el3_advanced_full_telemetry"
    d2 = _get(_custom(monkeypatch, [("TIER-ALT2", {"logging_tier": "Classified Airgapped SIEM Enclave"})]))
    assert _one(d2, "TIER-ALT2")["logging_tier"] == "classified_airgapped_siem_enclave"
    assert _one(d2, "TIER-ALT2")["status"] == "compliant"
    assert d["summary"]["overall_status"] == "green"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"centralized_siem_tls_ingestion_and_schema_norm_active": 0, "last_siem_correlation_and_parsing_review_date": None,
                   "last_el3_telemetry_completeness_audit_date": None, "logging_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"centralized_siem_tls_ingestion_and_schema_norm_missing", "stale_siem_correlation_and_parsing_review",
                         "stale_el3_telemetry_completeness_audit", "invalid_logging_tier"}
    assert d["summary"]["non_compliant_count"] == 1 and d["summary"]["at_risk_count"] == 0
    assert d["summary"]["at_risk_value_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    kw = {c: None for c in FLAG_COLS}
    d = _get(_custom(monkeypatch, [("NULLS", kw)]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    for c in FLAG_COLS:
        assert x[c] == 1, c
    assert x["unmonitored_critical_log_sources_count"] == 0


def test_logging_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, logging_tier="el3_advanced_full_telemetry")) == ["LOG-06", "LOG-01"]
    d = _get(client, logging_tier="classified_airgapped_siem_enclave")
    assert _keys(d) == ["LOG-04"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["logging_tier"] == "classified_airgapped_siem_enclave"
    assert _keys(_get(client, logging_tier="EL3-Advanced-Full-Telemetry")) == ["LOG-06", "LOG-01"]
    assert _get(client, logging_tier="el2_intermediate_central_siem")["summary"]["total_records"] == 1
    assert _get(client, logging_tier="el1_basic_endpoint_network")["summary"]["total_records"] == 1
    assert _get(client, logging_tier="multi_cloud_fedramp_log_lake")["summary"]["total_records"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["LOG-05", "LOG-06"]
    assert _keys(_get(client, status="at_risk")) == ["LOG-03", "LOG-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["LOG-01", "LOG-02"] and d["summary"]["readiness_pct"] == 100.0
    assert d["summary"]["overall_status"] == "green"
    assert _get(client, status="non-compliant", logging_tier="multi_cloud_fedramp_log_lake")["summary"]["total_records"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", logging_tier="tier_9")
    assert d["summary"]["total_records"] == 6
    assert d["filters"] == {"logging_tier": None, "status": None}


def test_as_of_parameter_shifts_date_comparison(monkeypatch):
    client = _custom(monkeypatch, [("ASOF", {"last_el3_telemetry_completeness_audit_date": _ago(30),
                                            "last_siem_correlation_and_parsing_review_date": _ago(40)})])
    assert _one(_get(client), "ASOF")["status"] == "compliant"
    future = (TODAY + dt.timedelta(days=100)).isoformat()
    x = _one(_get(client, as_of=future), "ASOF")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_el3_telemetry_completeness_audit"}
    assert _get(client, as_of=future)["as_of_date"] == future
    assert _get(client, as_of="garbage")["as_of_date"] == TODAY.isoformat()
    d = kcontracts.build_govcon_omb_m2131_nist80092_logging_siem_audit(
        None, 1, as_of=TODAY + dt.timedelta(days=200))
    assert _codes(_one(d, "ASOF")) == {"stale_siem_correlation_and_parsing_review", "stale_el3_telemetry_completeness_audit"}


def test_builder_accepts_session_with_db():
    with conn() as c:
        _reset(c)
        _row(c, "SESS-01")

        class _S:
            pass

        s = _S()
        s.db = c
        d = kcontracts.build_govcon_omb_m2131_nist80092_logging_siem_audit(s, 1)
    assert _keys(d) == ["SESS-01"] and d["summary"]["compliant_count"] == 1


def test_markdown_export(monkeypatch):
    client = _seeded(monkeypatch)
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert body.startswith("# OMB M-21-31 & NIST SP 800-92 Federal Enterprise Logging, SIEM Retention & EL3 Event Telemetry Maturity Audit")
    for key in SEED_KEYS:
        assert key in body
    assert "950000000.0" in body and "540000000.0" in body and "33.3%" in body
    assert "gener" + "ated" + "_at" not in body
    r2 = client.get(URL, params={"format": "md", "status": "compliant"})
    assert "LOG-01" in r2.text and "LOG-05" not in r2.text


def test_org_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, unmonitored_critical_log_sources_count=1)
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
    d = kcontracts.build_govcon_omb_m2131_nist80092_logging_siem_audit(None, None)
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
        assert set(f) == {"code", "severity", "control", "record_code", "siem_program_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
        assert f["control"] in CONTROLS
    assert {f["record_code"] for f in d["findings"]} == {"LOG-03", "LOG-04", "LOG-05", "LOG-06"}
    assert d["findings"][0]["record_code"] == "LOG-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_clause_refs_are_ids_only():
    for ref in CLAUSE_REFS:
        assert len(ref) < 70, ref
        assert ref in ("OMB M-21-31 EL3",
                       "NIST SP 800-92 Sec 3.2 & AU-8/AU-9",
                       "OMB M-21-31 EL2/EL3 & NIST SP 800-92",
                       "OMB M-21-31",
                       "OMB M-21-31 Periodic Review",
                       "NIST SP 800-92 Periodic Review"), ref


def test_grc_pillar_union_left_untouched():
    import subprocess
    out = subprocess.run(["git", "diff", "--name-only", "HEAD", "--", "app/p4/grc.py", "docs/TESTING-MATRIX.md"],
                         cwd=str(ROOT), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        pytest.skip("git not available")
    assert out.stdout.strip() == ""


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3530_govcon_omb_m2131_nist80092_logging_siem_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_omb_m2131_nist80092_logging_siem_audit)
    src += inspect.getsource(kcontracts._log3530_rows)
    assert "FROM k_govcon_omb_m2131_nist80092_logging_siem_audits WHERE org_id = ?" in src
    assert "ensure_govcon_omb_m2131_nist80092_logging_siem_audits_table()" not in src


def test_scrub_cleanliness_of_new_content():
    banned = ("a" + "to", "c" + "ov", "v" + "ita", "virg" + "inia", "g" + "dit", "boe" + "ing",
              "general " + "dyn" + "amics", "c" + "sra", "r" + "dc", "ncm" + "mis", "eme" + "dny", "b" + "soc",
              "nys" + "oh", "ny" + "hx", "192." + "168.", "mc" + "hugh", "shreve" + "port", "boss" + "ier",
              "firehuge" + "-cybpc")
    block = inspect.getsource(kcontracts.build_govcon_omb_m2131_nist80092_logging_siem_audit).lower()
    block += inspect.getsource(kcontracts.render_govcon_omb_m2131_nist80092_logging_siem_markdown).lower()
    block += inspect.getsource(kcontracts.api_contracts_govcon_omb_m2131_nist80092_logging_siem_audit).lower()
    block += kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_SCHEMA.lower()
    block += repr(kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_CONTROLS).lower()
    block += repr(kcontracts.GOVCON_OMB_M2131_NIST80092_LOGGING_SIEM_CLAUSE_REFS).lower()
    test_src = Path(__file__).read_text().lower()
    for text in (block, test_src):
        for b in banned:
            assert b not in text, b
    if SEED_PATH.exists():
        seed_src = inspect.getsource(getattr(_load_seed(), SEED_FN)).lower()
        for b in banned:
            assert b not in seed_src, b
