"""Tests for v29.90 GovCon NYDFS 23 NYCRR Part 500 (Second Amendment) Financial-Services & Insurer Cyber Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2990_nydfs_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nydfs_part500_finserv_audits"

URL = "/api/v1/contracts/govcon-nydfs-part500-finserv-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nydfs_part500_finserv_audits"
COLUMNS = (
    "id", "org_id", "entity_key", "contract_id", "entity_name", "entity_tier",
    "ciso_board_reporting_active", "mfa_all_accounts_enforced", "privileged_access_pam_enforced",
    "edr_siem_monitoring_active", "last_annual_cert_filing_date", "last_annual_pentest_date",
    "unreported_72h_cyber_events", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nydfs_part500_finserv_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_entities", "compliant", "at_risk", "non_compliant", "missing_ciso_board_count",
    "missing_mfa_count", "missing_pam_count", "missing_edr_siem_count",
    "stale_annual_cert_count", "stale_pentest_count", "total_unreported_cyber_events",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
S = "\u00a7"
REF_CISO = "23 NYCRR " + S + "500.4"
REF_MFA = "23 NYCRR " + S + "500.12"
REF_PAM = "23 NYCRR " + S + "500.7"
REF_EDR = "23 NYCRR " + S + "500.14(b)"
REF_CERT = "23 NYCRR " + S + "500.17(b)"
REF_PEN = "23 NYCRR " + S + "500.5(a)(1)"
REF_EVT = "23 NYCRR " + S + "500.17(a)"
CLAUSE_REFS = [REF_CISO, REF_MFA, REF_PAM, REF_EDR, REF_CERT, REF_PEN, REF_EVT]
TIERS = ["class_a_company", "standard_bank", "licensed_insurer", "virtual_currency_bitlicense", "mortgage_servicer"]
SEED_KEYS = ["NYD-01", "NYD-02", "NYD-03", "NYD-04", "NYD-05", "NYD-06"]
SEVERITY_SORTED = ["NYD-05", "NYD-06", "NYD-03", "NYD-04", "NYD-01", "NYD-02"]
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
    kcontracts.ensure_govcon_nydfs_part500_finserv_audits_table()
    c.execute("DELETE FROM k_govcon_nydfs_part500_finserv_audits")


def _row(c, key, **kw):
    # Default: healthy Class A company, CISO board reporting active, MFA for all accounts,
    # privileged access PAM enforced, EDR and SIEM monitoring active, annual certification 30 days ago,
    # annual pentest 60 days ago, no unreported cyber events, 1,000,000 USD.
    row = dict(
        org_id=1, entity_key=key, contract_id=None, entity_name="Test Financial Entity",
        entity_tier="class_a_company", ciso_board_reporting_active=1, mfa_all_accounts_enforced=1,
        privileged_access_pam_enforced=1, edr_siem_monitoring_active=1, last_annual_cert_filing_date=_ago(30),
        last_annual_pentest_date=_ago(60), unreported_72h_cyber_events=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["entities"] if x["entity_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["entity_key"] for x in d["entities"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2990_nydfs", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nydfs_part500_finserv_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nydfs_part500_finserv_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nydfs_part500_finserv_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("ciso_board_reporting_active", "mfa_all_accounts_enforced", "privileged_access_pam_enforced",
                    "edr_siem_monitoring_active"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_72h_cyber_events"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "entity_key", "entity_name", "entity_tier"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nydfs_part500_finserv_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nydfs_part500_finserv_audits")
    kcontracts.ensure_govcon_nydfs_part500_finserv_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nydfs_part500_finserv_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["entities"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nydfs_part500_finserv_audits_table()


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
    assert d["entities"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"entity_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "entities", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT entity_key, entity_tier, contract_value_usd "
                         "FROM k_govcon_nydfs_part500_finserv_audits WHERE org_id=1 ORDER BY entity_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["class_a_company", "licensed_insurer", "standard_bank",
                                    "virtual_currency_bitlicense", "mortgage_servicer", "licensed_insurer"]
    assert sum(r[2] for r in rows) == 780000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_entities"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_ciso_board_count"] == 1
    assert sm["missing_mfa_count"] == 1
    assert sm["missing_pam_count"] == 1
    assert sm["missing_edr_siem_count"] == 1
    assert sm["stale_annual_cert_count"] == 1
    assert sm["stale_pentest_count"] == 1
    assert sm["total_unreported_cyber_events"] == 2
    assert sm["total_contract_value_usd"] == 780000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 450000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_nyd01_clearing_bank_and_nyd02_pc_carrier(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "NYD-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["entity_tier"] == "class_a_company" and a["ciso_board_reporting_active"] == 1
    assert a["annual_cert_age_days"] == 100 and a["annual_pentest_age_days"] == 130
    assert a["contract_value_usd"] == 180000000.0
    assert "Tier-1 Commercial Clearing Bank Core" in a["entity_name"]
    b = _one(d, "NYD-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["entity_tier"] == "licensed_insurer"
    assert b["annual_cert_age_days"] == 140 and b["annual_pentest_age_days"] == 160
    assert b["mfa_all_accounts_enforced"] == 1 and b["contract_value_usd"] == 150000000.0
    assert "Multi-Line Property & Casualty Carrier" in b["entity_name"]


def test_seeded_at_risk_nyd03_stale_annual_cert_community_bank(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NYD-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_annual_cert"}
    assert x["findings"][0]["clause_ref"] == REF_CERT
    assert x["findings"][0]["severity"] == "medium"
    assert "405 days ago" in x["findings"][0]["message"]
    assert x["entity_tier"] == "standard_bank"
    assert x["annual_cert_age_days"] == 405 and x["stale_annual_cert"] is True
    assert x["stale_pentest"] is False
    assert "Regional Community Trust & Treasury Bank" in x["entity_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_at_risk_nyd04_stale_pentest_custody_exchange(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NYD-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_pentest"}
    assert x["findings"][0]["clause_ref"] == REF_PEN
    assert "420 days ago" in x["findings"][0]["message"]
    assert x["entity_tier"] == "virtual_currency_bitlicense"
    assert x["annual_pentest_age_days"] == 420 and x["stale_pentest"] is True
    assert x["stale_annual_cert"] is False
    assert "Institutional Digital-Asset Custody Exchange" in x["entity_name"]
    assert x["contract_value_usd"] == 105000000.0


def test_seeded_non_compliant_nyd05_missing_ciso_board_and_pam(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NYD-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_ciso_board", "missing_pam"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_CISO, REF_PAM}
    assert x["ciso_board_reporting_active"] == 0 and x["privileged_access_pam_enforced"] == 0
    assert x["mfa_all_accounts_enforced"] == 1 and x["edr_siem_monitoring_active"] == 1
    assert x["entity_tier"] == "mortgage_servicer"
    assert x["annual_pentest_age_days"] == 80 and x["contract_value_usd"] == 115000000.0
    assert "Residential Mortgage & Escrow Servicer" in x["entity_name"]


def test_seeded_non_compliant_nyd06_mfa_edr_siem_and_events(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "NYD-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_mfa", "missing_edr_siem", "unreported_cyber_events"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_MFA, REF_EDR, REF_EVT}
    assert x["mfa_all_accounts_enforced"] == 0 and x["edr_siem_monitoring_active"] == 0
    assert x["unreported_72h_cyber_events"] == 2 and x["ciso_board_reporting_active"] == 1
    assert x["entity_tier"] == "licensed_insurer"
    assert x["annual_cert_age_days"] == 90 and x["contract_value_usd"] == 135000000.0
    assert "Specialty Reinsurance Claims Platform" in x["entity_name"]


def test_missing_ciso_board_reporting_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("CISO-BAD", {"ciso_board_reporting_active": 0}), ("CISO-OK", {})]))
    x = _one(d, "CISO-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_ciso_board"}
    assert x["findings"][0]["clause_ref"] == REF_CISO
    assert x["findings"][0]["severity"] == "high"
    assert "CISO" in x["findings"][0]["message"]
    assert _one(d, "CISO-OK")["status"] == "compliant"
    assert d["summary"]["missing_ciso_board_count"] == 1


def test_missing_mfa_all_accounts_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MFA-BAD", {"mfa_all_accounts_enforced": 0, "entity_tier": "standard_bank"}),
                                   ("MFA-OK", {})]))
    x = _one(d, "MFA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_mfa"}
    assert x["findings"][0]["clause_ref"] == REF_MFA
    assert "multi-factor" in x["findings"][0]["message"]
    assert _one(d, "MFA-OK")["status"] == "compliant"
    assert d["summary"]["missing_mfa_count"] == 1


def test_missing_privileged_access_pam_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("PAM-BAD", {"privileged_access_pam_enforced": 0,
                                                "entity_tier": "mortgage_servicer"}),
                                   ("PAM-OK", {})]))
    x = _one(d, "PAM-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_pam"}
    assert x["findings"][0]["clause_ref"] == REF_PAM
    assert "PAM" in x["findings"][0]["message"]
    assert _one(d, "PAM-OK")["status"] == "compliant"
    assert d["summary"]["missing_pam_count"] == 1


def test_missing_edr_siem_monitoring_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("EDR-BAD", {"edr_siem_monitoring_active": 0}), ("EDR-OK", {})]))
    x = _one(d, "EDR-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_edr_siem"}
    assert x["findings"][0]["clause_ref"] == REF_EDR
    assert "SIEM" in x["findings"][0]["message"]
    assert _one(d, "EDR-OK")["status"] == "compliant"
    assert d["summary"]["missing_edr_siem_count"] == 1


def test_unreported_72h_cyber_events_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("EVT-1", {"unreported_72h_cyber_events": 1}),
        ("EVT-3", {"unreported_72h_cyber_events": 3, "entity_tier": "licensed_insurer"}),
        ("EVT-0", {}),
    ]))
    x = _one(d, "EVT-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_cyber_events"}
    assert "1 cyber event(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_EVT
    y = _one(d, "EVT-3")
    assert y["status"] == "non_compliant" and y["unreported_72h_cyber_events"] == 3
    assert _one(d, "EVT-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_cyber_events"] == 4


def test_annual_cert_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("C365", {"last_annual_cert_filing_date": _ago(365)}),
        ("C366", {"last_annual_cert_filing_date": _ago(366)}),
        ("MISSING", {"last_annual_cert_filing_date": None}),
        ("BAD", {"last_annual_cert_filing_date": "2026-13-01"}),
    ]))
    assert _one(d, "C365")["status"] == "compliant" and _one(d, "C365")["stale_annual_cert"] is False
    for k in ("C366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_annual_cert"}, k
        assert x["findings"][0]["clause_ref"] == REF_CERT
    assert _one(d, "MISSING")["annual_cert_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "C366")["annual_cert_age_days"] == 366
    assert d["summary"]["stale_annual_cert_count"] == 3


def test_annual_pentest_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("P365", {"last_annual_pentest_date": _ago(365)}),
        ("P366", {"last_annual_pentest_date": _ago(366)}),
        ("MISSING", {"last_annual_pentest_date": None}),
        ("BAD", {"last_annual_pentest_date": "not-a-date"}),
    ]))
    assert _one(d, "P365")["status"] == "compliant" and _one(d, "P365")["stale_pentest"] is False
    for k in ("P366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_pentest"}, k
        assert x["findings"][0]["clause_ref"] == REF_PEN
    assert _one(d, "MISSING")["annual_pentest_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "P366")["annual_pentest_age_days"] == 366
    assert d["summary"]["stale_pentest_count"] == 3


def test_invalid_entity_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"entity_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_entity_tier"}
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_entity_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"entity_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"entity_tier": "Class-A Company"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_entities"] == 6
    assert _one(d, "TIER-ALT")["entity_tier"] == "class_a_company"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"ciso_board_reporting_active": 0, "last_annual_pentest_date": None,
                   "last_annual_cert_filing_date": None, "entity_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_ciso_board", "stale_pentest", "stale_annual_cert", "invalid_entity_tier"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"ciso_board_reporting_active": None, "mfa_all_accounts_enforced": None,
                   "privileged_access_pam_enforced": None, "edr_siem_monitoring_active": None,
                   "unreported_72h_cyber_events": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["ciso_board_reporting_active"] == 1 and x["mfa_all_accounts_enforced"] == 1
    assert x["privileged_access_pam_enforced"] == 1 and x["edr_siem_monitoring_active"] == 1
    assert x["unreported_72h_cyber_events"] == 0


def test_entity_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, entity_tier="licensed_insurer")) == ["NYD-06", "NYD-02"]
    d = _get(client, entity_tier="standard_bank")
    assert _keys(d) == ["NYD-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["entity_tier"] == "standard_bank"
    assert _keys(_get(client, entity_tier="Class-A Company")) == ["NYD-01"]
    assert _get(client, entity_tier="mortgage_servicer")["summary"]["total_entities"] == 1
    assert _get(client, entity_tier="virtual_currency_bitlicense")["summary"]["total_entities"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["NYD-05", "NYD-06"]
    assert _keys(_get(client, status="at_risk")) == ["NYD-03", "NYD-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["NYD-01", "NYD-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", entity_tier="licensed_insurer")["summary"]["total_entities"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", entity_tier="tier_9")
    assert d["summary"]["total_entities"] == 6
    assert d["filters"] == {"entity_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, ciso_board_reporting_active=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_entities"] == 0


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
        assert set(f) == {"code", "severity", "entity_key", "entity_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["entity_key"] for f in d["findings"]} == {"NYD-03", "NYD-04", "NYD-05", "NYD-06"}
    assert d["findings"][0]["entity_key"] == "NYD-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2990_govcon_nydfs_part500_finserv_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nydfs_part500_finserv_audit)
    assert "FROM k_govcon_nydfs_part500_finserv_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nydfs_part500_finserv_audits_table()" not in src
