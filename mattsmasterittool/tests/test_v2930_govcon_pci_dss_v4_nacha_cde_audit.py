"""Tests for v29.30 GovCon PCI-DSS v4.0.1 & NACHA/ACH Payment Cardholder Data Environment (CDE) & Merchant-Contract Compliance Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v2930_pci_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_pci_dss_v4_nacha_cde_audits"

URL = "/api/v1/contracts/govcon-pci-dss-v4-nacha-cde-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_pci_dss_v4_nacha_cde_audits"
COLUMNS = (
    "id", "org_id", "cde_key", "contract_id", "environment_name", "merchant_tier",
    "cde_segmented", "pan_encrypted_tokenized", "cde_mfa_enforced", "script_integrity_monitored",
    "last_asv_scan_date", "last_aoc_roc_date", "unreported_card_brand_incidents", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_pci_dss_v4_nacha_cde_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_environments", "compliant", "at_risk", "non_compliant", "unsegmented_cde_count", "unencrypted_pan_count",
    "missing_cde_mfa_count", "missing_script_integrity_count", "stale_asv_scan_count", "stale_aoc_roc_count",
    "total_unreported_incidents", "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
CLAUSE_REFS = ["PCI-DSS v4.0.1 Req 1.3", "PCI-DSS v4.0.1 Req 3.5", "PCI-DSS v4.0.1 Req 6.4.3 / 11.6.1",
               "PCI-DSS v4.0.1 Req 8.4.2", "PCI-DSS v4.0.1 Req 11.3.2", "PCI-DSS v4.0.1 Req 12.10", "NACHA Art 1.6"]
TIERS = ["level_1_roc", "level_2_saq_d", "service_provider_l1", "nacha_ach_origin", "saq_a_ecom"]
SEED_KEYS = ["PCI-01", "PCI-02", "PCI-03", "PCI-04", "PCI-05", "PCI-06"]
SEVERITY_SORTED = ["PCI-05", "PCI-06", "PCI-03", "PCI-04", "PCI-01", "PCI-02"]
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
    kcontracts.ensure_govcon_pci_dss_v4_nacha_cde_audits_table()
    c.execute("DELETE FROM k_govcon_pci_dss_v4_nacha_cde_audits")


def _row(c, key, **kw):
    # Default: healthy level 1 ROC CDE, segmented, PAN encrypted or tokenized, CDE MFA enforced, payment-page script
    # integrity monitored, ASV scan 30 days ago, AOC/ROC 60 days ago, no unreported incidents, 1,000,000 USD.
    row = dict(
        org_id=1, cde_key=key, contract_id=None, environment_name="Test Cardholder Data Environment",
        merchant_tier="level_1_roc", cde_segmented=1, pan_encrypted_tokenized=1,
        cde_mfa_enforced=1, script_integrity_monitored=1, last_asv_scan_date=_ago(30), last_aoc_roc_date=_ago(60),
        unreported_card_brand_incidents=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["environments"] if x["cde_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["cde_key"] for x in d["environments"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v2930_pci", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_pci_dss_v4_nacha_cde_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_pci_dss_v4_nacha_cde_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_pci_dss_v4_nacha_cde_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("cde_segmented", "pan_encrypted_tokenized", "cde_mfa_enforced", "script_integrity_monitored"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["unreported_card_brand_incidents"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "cde_key", "environment_name", "merchant_tier"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_pci_dss_v4_nacha_cde_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_pci_dss_v4_nacha_cde_audits")
    kcontracts.ensure_govcon_pci_dss_v4_nacha_cde_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_pci_dss_v4_nacha_cde_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["environments"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_pci_dss_v4_nacha_cde_audits_table()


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
    assert d["environments"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"merchant_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "environments", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT cde_key, merchant_tier, contract_value_usd "
                         "FROM k_govcon_pci_dss_v4_nacha_cde_audits WHERE org_id=1 ORDER BY cde_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["service_provider_l1", "level_1_roc", "saq_a_ecom", "nacha_ach_origin",
                                    "level_1_roc", "level_2_saq_d"]
    assert sum(r[2] for r in rows) == 700000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_environments"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["unsegmented_cde_count"] == 1
    assert sm["unencrypted_pan_count"] == 1
    assert sm["missing_cde_mfa_count"] == 1
    assert sm["missing_script_integrity_count"] == 1
    assert sm["stale_asv_scan_count"] == 1
    assert sm["stale_aoc_roc_count"] == 1
    assert sm["total_unreported_incidents"] == 1
    assert sm["total_contract_value_usd"] == 700000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 400000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_pci01_paygov_gateway_and_pci02_pos_vault(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "PCI-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["merchant_tier"] == "service_provider_l1" and a["cde_segmented"] == 1
    assert a["asv_scan_age_days"] == 30 and a["aoc_roc_age_days"] == 120
    assert a["contract_value_usd"] == 165000000.0
    assert "Pay-Gov Card Settlement Gateway" in a["environment_name"]
    b = _one(d, "PCI-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["merchant_tier"] == "level_1_roc" and b["asv_scan_age_days"] == 45 and b["aoc_roc_age_days"] == 180
    assert b["pan_encrypted_tokenized"] == 1 and b["contract_value_usd"] == 135000000.0
    assert "Tokenization Vault" in b["environment_name"]


def test_seeded_at_risk_pci03_stale_asv_transit_fare_portal(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PCI-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_asv_scan"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 11.3.2"
    assert x["findings"][0]["severity"] == "medium"
    assert "115 days ago" in x["findings"][0]["message"]
    assert x["merchant_tier"] == "saq_a_ecom"
    assert x["asv_scan_age_days"] == 115 and x["stale_asv_scan"] is True and x["stale_aoc_roc"] is False
    assert "Transit Fare" in x["environment_name"]
    assert x["contract_value_usd"] == 85000000.0


def test_seeded_at_risk_pci04_stale_aoc_treasury_ach_hub(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PCI-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_aoc_roc"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 12.10"
    assert x["merchant_tier"] == "nacha_ach_origin"
    assert x["aoc_roc_age_days"] == 395 and x["stale_aoc_roc"] is True and x["stale_asv_scan"] is False
    assert "ACH Disbursement Hub" in x["environment_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_non_compliant_pci05_unsegmented_and_unencrypted(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PCI-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unsegmented_cde", "unencrypted_pan"}
    assert {f["clause_ref"] for f in x["findings"]} == {"PCI-DSS v4.0.1 Req 1.3", "PCI-DSS v4.0.1 Req 3.5"}
    assert x["cde_segmented"] == 0 and x["pan_encrypted_tokenized"] == 0
    assert x["cde_mfa_enforced"] == 1 and x["script_integrity_monitored"] == 1
    assert x["asv_scan_age_days"] == 40 and x["contract_value_usd"] == 140000000.0
    assert "Retail Acquiring Switch" in x["environment_name"]


def test_seeded_non_compliant_pci06_mfa_script_and_incidents(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "PCI-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_cde_mfa", "missing_script_integrity", "unreported_card_brand_incidents"}
    assert {f["clause_ref"] for f in x["findings"]} == {
        "PCI-DSS v4.0.1 Req 8.4.2", "PCI-DSS v4.0.1 Req 6.4.3 / 11.6.1", "PCI-DSS v4.0.1 Req 12.10"}
    assert x["cde_mfa_enforced"] == 0 and x["script_integrity_monitored"] == 0
    assert x["unreported_card_brand_incidents"] == 1 and x["cde_segmented"] == 1
    assert x["merchant_tier"] == "level_2_saq_d"
    assert x["asv_scan_age_days"] == 35 and x["contract_value_usd"] == 80000000.0


def test_cde_not_segmented_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("SEG-BAD", {"cde_segmented": 0}), ("SEG-OK", {})]))
    x = _one(d, "SEG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unsegmented_cde"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 1.3"
    assert x["findings"][0]["severity"] == "high"
    assert _one(d, "SEG-OK")["status"] == "compliant"
    assert d["summary"]["unsegmented_cde_count"] == 1


def test_pan_not_encrypted_or_tokenized_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("PAN-BAD", {"pan_encrypted_tokenized": 0, "merchant_tier": "saq_a_ecom"}),
                                   ("PAN-OK", {})]))
    x = _one(d, "PAN-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"unencrypted_pan"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 3.5"
    assert "PAN" in x["findings"][0]["message"]
    assert _one(d, "PAN-OK")["status"] == "compliant"
    assert d["summary"]["unencrypted_pan_count"] == 1


def test_cde_mfa_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("MFA-BAD", {"cde_mfa_enforced": 0}), ("MFA-OK", {})]))
    x = _one(d, "MFA-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_cde_mfa"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 8.4.2"
    assert "multi-factor" in x["findings"][0]["message"]
    assert _one(d, "MFA-OK")["status"] == "compliant"
    assert d["summary"]["missing_cde_mfa_count"] == 1


def test_script_integrity_missing_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCR-BAD", {"script_integrity_monitored": 0, "merchant_tier": "level_2_saq_d"}),
                                   ("SCR-OK", {})]))
    x = _one(d, "SCR-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_script_integrity"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 6.4.3 / 11.6.1"
    assert _one(d, "SCR-OK")["status"] == "compliant"
    assert d["summary"]["missing_script_integrity_count"] == 1


def test_unreported_card_brand_incidents_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("INC-1", {"unreported_card_brand_incidents": 1}),
        ("INC-3", {"unreported_card_brand_incidents": 3, "merchant_tier": "nacha_ach_origin"}),
        ("INC-0", {}),
    ]))
    x = _one(d, "INC-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"unreported_card_brand_incidents"}
    assert "1 card brand or ACH incident(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 12.10"
    y = _one(d, "INC-3")
    assert y["status"] == "non_compliant" and y["findings"][0]["clause_ref"] == "NACHA Art 1.6"
    assert _one(d, "INC-0")["status"] == "compliant"
    assert d["summary"]["total_unreported_incidents"] == 4


def test_asv_scan_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("A90", {"last_asv_scan_date": _ago(90)}),
        ("A91", {"last_asv_scan_date": _ago(91)}),
        ("MISSING", {"last_asv_scan_date": None}),
        ("BAD", {"last_asv_scan_date": "not-a-date"}),
    ]))
    assert _one(d, "A90")["status"] == "compliant" and _one(d, "A90")["stale_asv_scan"] is False
    for k in ("A91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_asv_scan"}, k
        assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 11.3.2"
    assert _one(d, "MISSING")["asv_scan_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "A91")["asv_scan_age_days"] == 91
    assert d["summary"]["stale_asv_scan_count"] == 3


def test_aoc_roc_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("R365", {"last_aoc_roc_date": _ago(365)}),
        ("R366", {"last_aoc_roc_date": _ago(366)}),
        ("MISSING", {"last_aoc_roc_date": None}),
        ("BAD", {"last_aoc_roc_date": "2026-13-01"}),
    ]))
    assert _one(d, "R365")["status"] == "compliant" and _one(d, "R365")["stale_aoc_roc"] is False
    for k in ("R366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_aoc_roc"}, k
        assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 12.10"
    assert _one(d, "MISSING")["aoc_roc_age_days"] is None
    assert _one(d, "R366")["aoc_roc_age_days"] == 366
    assert d["summary"]["stale_aoc_roc_count"] == 3


def test_invalid_merchant_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"merchant_tier": "level_4_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_merchant_tier"}
    assert x["findings"][0]["clause_ref"] == "PCI-DSS v4.0.1 Req 12.10"
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_merchant_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"merchant_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"merchant_tier": "NACHA-ACH-Origin"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_environments"] == 6
    assert _one(d, "TIER-ALT")["merchant_tier"] == "nacha_ach_origin"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cde_segmented": 0, "last_asv_scan_date": None, "last_aoc_roc_date": None,
                   "merchant_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"unsegmented_cde", "stale_asv_scan", "stale_aoc_roc", "invalid_merchant_tier"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"cde_segmented": None, "pan_encrypted_tokenized": None, "cde_mfa_enforced": None,
                   "script_integrity_monitored": None, "unreported_card_brand_incidents": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["cde_segmented"] == 1 and x["pan_encrypted_tokenized"] == 1
    assert x["cde_mfa_enforced"] == 1 and x["script_integrity_monitored"] == 1
    assert x["unreported_card_brand_incidents"] == 0


def test_merchant_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    d = _get(client, merchant_tier="level_1_roc")
    assert sorted(_keys(d)) == ["PCI-02", "PCI-05"]
    assert d["summary"]["total_environments"] == 2 and d["filters"]["merchant_tier"] == "level_1_roc"
    assert d["summary"]["total_contract_value_usd"] == 275000000.0
    assert _keys(_get(client, merchant_tier="SERVICE-PROVIDER-L1")) == ["PCI-01"]
    assert _keys(_get(client, merchant_tier="saq_a_ecom")) == ["PCI-03"]
    assert _keys(_get(client, merchant_tier="nacha_ach_origin")) == ["PCI-04"]
    assert _keys(_get(client, merchant_tier="level_2_saq_d")) == ["PCI-06"]


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["PCI-05", "PCI-06"]
    assert _keys(_get(client, status="at_risk")) == ["PCI-03", "PCI-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["PCI-01", "PCI-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", merchant_tier="level_1_roc")["summary"]["total_environments"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", merchant_tier="level_9")
    assert d["summary"]["total_environments"] == 6
    assert d["filters"] == {"merchant_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, cde_segmented=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_environments"] == 0


def test_missing_org_claim_returns_zeros(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"client_id": "test", "scopes": [scope]})
    d = _get(TestClient(fastapi_app))
    assert d["environments"] == [] and d["summary"]["total_environments"] == 0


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
        assert set(f) == {"code", "severity", "cde_key", "environment_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["cde_key"] for f in d["findings"]} == {"PCI-03", "PCI-04", "PCI-05", "PCI-06"}
    assert d["findings"][0]["cde_key"] == "PCI-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v2930_govcon_pci_dss_v4_nacha_cde_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_pci_dss_v4_nacha_cde_audit)
    assert "FROM k_govcon_pci_dss_v4_nacha_cde_audits WHERE org_id = ?" in src
    assert "ensure_govcon_pci_dss_v4_nacha_cde_audits_table()" not in src
