"""Tests for v30.30 GovCon NIST SP 800-161 Rev. 1 (C-SCRM) & EO 14028 / OMB M-22-18 Federal Software Supply-Chain & SBOM Attestation Auditor."""
import datetime as dt
import importlib.util
import inspect
import os
import re
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v3030_sbom161_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, kcontracts

ROOT = Path(__file__).resolve().parent.parent
SEED_PATH = ROOT / "scripts" / "seed_full_demo.py"
SEED_FN = "seed_govcon_nist_800_161_eo14028_sbom_audits"

URL = "/api/v1/contracts/govcon-nist-800-161-eo14028-sbom-audit"
KEY = ("GET", URL)
TABLE = "k_govcon_nist_800_161_eo14028_sbom_audits"
COLUMNS = (
    "id", "org_id", "product_key", "contract_id", "product_name", "software_tier",
    "cisa_self_attestation_signed", "sbom_cyclonedx_spdx_delivered", "provenance_builds_signed",
    "cscrm_supplier_risk_tiered", "last_sbom_refresh_date", "last_cscrm_plan_review_date",
    "open_critical_sbom_cves", "contract_value_usd", "notes", "updated_at",
)
INSERT_COLS = COLUMNS[1:-1]
INSERT_SQL = ("INSERT INTO k_govcon_nist_800_161_eo14028_sbom_audits(" + ", ".join(INSERT_COLS) + ") VALUES("
              + ",".join("?" for _ in INSERT_COLS) + ")")
SUMMARY_KEYS = (
    "total_products", "compliant", "at_risk", "non_compliant", "missing_cisa_attestation_count",
    "missing_sbom_count", "missing_signed_builds_count", "missing_cscrm_tiering_count",
    "stale_sbom_refresh_count", "stale_cscrm_review_count", "total_open_critical_sbom_cves",
    "total_contract_value_usd", "at_risk_or_non_compliant_usd", "readiness_pct",
)
REF_ATTEST = "OMB M-22-18"
REF_SBOM = "EO 14028 §4(e)(vii)"
REF_SIGNED = "NIST SSDF PO.3"
REF_TIERING = "NIST SP 800-161 SR-6"
REF_REFRESH = "EO 14028 §4(e)"
REF_REVIEW = "NIST SP 800-161 SR-2"
REF_CVES = "NIST SSDF RV.1"
CLAUSE_REFS = [REF_ATTEST, REF_SBOM, REF_SIGNED, REF_TIERING, REF_REFRESH, REF_REVIEW, REF_CVES]
TIERS = ["eo14028_critical", "agency_mission_saas", "cots_firmware", "custom_dev_app", "open_source_bundle"]
SEED_KEYS = ["SBM-01", "SBM-02", "SBM-03", "SBM-04", "SBM-05", "SBM-06"]
SEVERITY_SORTED = ["SBM-05", "SBM-06", "SBM-03", "SBM-04", "SBM-01", "SBM-02"]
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
    kcontracts.ensure_govcon_nist_800_161_eo14028_sbom_audits_table()
    c.execute("DELETE FROM k_govcon_nist_800_161_eo14028_sbom_audits")


def _row(c, key, **kw):
    # Default: healthy EO 14028 critical product, CISA self-attestation signed, CycloneDX/SPDX SBOM
    # delivered, builds and provenance signed, supplier C-SCRM risk tiering done,
    # SBOM refresh 20 days ago, C-SCRM plan review 60 days ago, no open critical SBOM CVEs, 1,000,000 USD.
    row = dict(
        org_id=1, product_key=key, contract_id=None, product_name="Test Federal Software Product",
        software_tier="eo14028_critical", cisa_self_attestation_signed=1, sbom_cyclonedx_spdx_delivered=1,
        provenance_builds_signed=1, cscrm_supplier_risk_tiered=1, last_sbom_refresh_date=_ago(20),
        last_cscrm_plan_review_date=_ago(60), open_critical_sbom_cves=0, contract_value_usd=1000000.0, notes="",
    )
    row.update(kw)
    c.execute(INSERT_SQL, tuple(row[k] for k in INSERT_COLS))


def _get(client, **params):
    r = client.get(URL, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _one(d, key):
    return next(x for x in d["products"] if x["product_key"] == key)


def _codes(x):
    return {f["code"] for f in x["findings"]}


def _keys(d):
    return [x["product_key"] for x in d["products"]]


def _load_seed():
    if not SEED_PATH.exists():
        pytest.skip("private demo seed absent in public tree")
    spec = importlib.util.spec_from_file_location("seed_full_demo_v3030_sbom161", SEED_PATH)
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
        info = c.execute("PRAGMA table_info(k_govcon_nist_800_161_eo14028_sbom_audits)").fetchall()
        assert tuple(r[1] for r in info) == COLUMNS
        idx = [r[1] for r in c.execute("PRAGMA index_list(k_govcon_nist_800_161_eo14028_sbom_audits)").fetchall() if r[2]]
        assert "ux_k_govcon_nist_800_161_eo14028_sbom_audits_org_key" in idx
        defaults = {r[1]: r[4] for r in info}
        for col in ("cisa_self_attestation_signed", "sbom_cyclonedx_spdx_delivered", "provenance_builds_signed",
                    "cscrm_supplier_risk_tiered"):
            assert float(defaults[col]) == 1.0, col
        assert float(defaults["open_critical_sbom_cves"]) == 0.0
        assert float(defaults["contract_value_usd"]) == 0.0
        notnull = {r[1]: r[3] for r in info}
        for col in ("org_id", "product_key", "product_name", "software_tier"):
            assert notnull[col] == 1, col


def test_migrate_calls_ensure_and_ensure_creates_table():
    src = inspect.getsource(kcontracts.migrate)
    assert "ensure_govcon_nist_800_161_eo14028_sbom_audits_table()" in src
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist_800_161_eo14028_sbom_audits")
    kcontracts.ensure_govcon_nist_800_161_eo14028_sbom_audits_table()
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE in names


def test_endpoint_is_read_only_when_table_missing(monkeypatch):
    with conn() as c:
        c.execute("DROP TABLE IF EXISTS k_govcon_nist_800_161_eo14028_sbom_audits")
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert d["products"] == [] and d["findings"] == []
    assert all(d["summary"][k] == 0 for k in SUMMARY_KEYS)
    with conn() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert TABLE not in names
    kcontracts.ensure_govcon_nist_800_161_eo14028_sbom_audits_table()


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
    assert d["products"] == [] and d["findings"] == []
    sm = d["summary"]
    assert set(SUMMARY_KEYS) <= set(sm)
    for k in SUMMARY_KEYS:
        assert sm[k] == 0, k
    assert d["clause_refs"] == CLAUSE_REFS
    assert d["as_of_date"] == TODAY.isoformat()
    assert d["filters"] == {"software_tier": None, "status": None}
    for k in ("report_time", "as_of_date", "org_id", "filters", "summary", "products", "findings", "clause_refs"):
        assert k in d, k
    assert "generated" + "_at" not in d


def test_seed_idempotent_six_records():
    with conn() as c:
        _reset(c)
    _seed_demo_rows()
    _seed_demo_rows()
    with conn() as c:
        rows = c.execute("SELECT product_key, software_tier, contract_value_usd "
                         "FROM k_govcon_nist_800_161_eo14028_sbom_audits WHERE org_id=1 ORDER BY product_key").fetchall()
    assert [r[0] for r in rows] == SEED_KEYS
    assert [r[1] for r in rows] == ["eo14028_critical", "agency_mission_saas", "cots_firmware",
                                    "custom_dev_app", "open_source_bundle", "eo14028_critical"]
    assert sum(r[2] for r in rows) == 790000000.0


def test_seed_function_called_from_main():
    mod = _load_seed()
    params = list(inspect.signature(getattr(mod, SEED_FN)).parameters)
    assert params == ["s", "org", "A"]
    assert SEED_FN + "(s, org, A)" in inspect.getsource(mod.main)


def test_seeded_rollup_math(monkeypatch):
    sm = _get(_seeded(monkeypatch))["summary"]
    assert sm["total_products"] == 6
    assert sm["compliant"] == 2
    assert sm["at_risk"] == 2
    assert sm["non_compliant"] == 2
    assert sm["missing_cisa_attestation_count"] == 1
    assert sm["missing_sbom_count"] == 1
    assert sm["missing_signed_builds_count"] == 1
    assert sm["missing_cscrm_tiering_count"] == 1
    assert sm["stale_sbom_refresh_count"] == 1
    assert sm["stale_cscrm_review_count"] == 1
    assert sm["total_open_critical_sbom_cves"] == 3
    assert sm["total_contract_value_usd"] == 790000000.0
    assert sm["at_risk_or_non_compliant_usd"] == 450000000.0
    assert sm["readiness_pct"] == 33.3


def test_seeded_sorted_by_severity_then_key(monkeypatch):
    assert _keys(_get(_seeded(monkeypatch))) == SEVERITY_SORTED


def test_seeded_compliant_sbm01_identity_broker_and_sbm02_case_management(monkeypatch):
    d = _get(_seeded(monkeypatch))
    a = _one(d, "SBM-01")
    assert a["status"] == "compliant" and a["findings"] == [] and a["finding_count"] == 0
    assert a["software_tier"] == "eo14028_critical" and a["cisa_self_attestation_signed"] == 1
    assert a["sbom_refresh_age_days"] == 25 and a["cscrm_plan_review_age_days"] == 110
    assert a["contract_value_usd"] == 185000000.0
    assert "Federal Zero-Trust Identity Broker" in a["product_name"]
    b = _one(d, "SBM-02")
    assert b["status"] == "compliant" and b["findings"] == []
    assert b["software_tier"] == "agency_mission_saas"
    assert b["sbom_refresh_age_days"] == 40 and b["cscrm_plan_review_age_days"] == 145
    assert b["sbom_cyclonedx_spdx_delivered"] == 1 and b["contract_value_usd"] == 155000000.0
    assert "Agency Case-Management SaaS Suite" in b["product_name"]


def test_seeded_at_risk_sbm03_stale_sbom_refresh_firmware(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SBM-03")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_sbom_refresh"}
    assert x["findings"][0]["clause_ref"] == REF_REFRESH
    assert x["findings"][0]["severity"] == "medium"
    assert "125 days ago" in x["findings"][0]["message"]
    assert x["software_tier"] == "cots_firmware"
    assert x["sbom_refresh_age_days"] == 125 and x["stale_sbom_refresh"] is True
    assert x["stale_cscrm_review"] is False
    assert "Edge Network Appliance Firmware" in x["product_name"]
    assert x["contract_value_usd"] == 105000000.0


def test_seeded_at_risk_sbm04_stale_cscrm_review_microservices(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SBM-04")
    assert x["status"] == "at_risk"
    assert _codes(x) == {"stale_cscrm_review"}
    assert x["findings"][0]["clause_ref"] == REF_REVIEW
    assert "410 days ago" in x["findings"][0]["message"]
    assert x["software_tier"] == "custom_dev_app"
    assert x["cscrm_plan_review_age_days"] == 410 and x["stale_cscrm_review"] is True
    assert x["stale_sbom_refresh"] is False
    assert "Mission Data-Pipeline Microservices" in x["product_name"]
    assert x["contract_value_usd"] == 95000000.0


def test_seeded_non_compliant_sbm05_missing_attestation_and_sbom(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SBM-05")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_cisa_attestation", "missing_sbom"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_ATTEST, REF_SBOM}
    assert x["cisa_self_attestation_signed"] == 0 and x["sbom_cyclonedx_spdx_delivered"] == 0
    assert x["provenance_builds_signed"] == 1 and x["cscrm_supplier_risk_tiered"] == 1
    assert x["software_tier"] == "open_source_bundle"
    assert x["sbom_refresh_age_days"] == 30 and x["contract_value_usd"] == 115000000.0
    assert "Legacy Reporting Analytics Bundle" in x["product_name"]


def test_seeded_non_compliant_sbm06_unsigned_builds_tiering_and_cves(monkeypatch):
    x = _one(_get(_seeded(monkeypatch)), "SBM-06")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_signed_builds", "missing_cscrm_tiering", "open_critical_sbom_cves"}
    assert {f["clause_ref"] for f in x["findings"]} == {REF_SIGNED, REF_TIERING, REF_CVES}
    assert x["provenance_builds_signed"] == 0 and x["cscrm_supplier_risk_tiered"] == 0
    assert x["open_critical_sbom_cves"] == 3 and x["cisa_self_attestation_signed"] == 1
    assert x["software_tier"] == "eo14028_critical"
    assert x["cscrm_plan_review_age_days"] == 90 and x["contract_value_usd"] == 135000000.0
    assert "Telemetry Collector Agent Fleet" in x["product_name"]


def test_missing_cisa_self_attestation_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("ATT-BAD", {"cisa_self_attestation_signed": 0}), ("ATT-OK", {})]))
    x = _one(d, "ATT-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_cisa_attestation"}
    assert x["findings"][0]["clause_ref"] == REF_ATTEST
    assert x["findings"][0]["severity"] == "high"
    assert "Self-Attestation" in x["findings"][0]["message"]
    assert _one(d, "ATT-OK")["status"] == "compliant"
    assert d["summary"]["missing_cisa_attestation_count"] == 1


def test_missing_sbom_delivery_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("SBOM-BAD", {"sbom_cyclonedx_spdx_delivered": 0, "software_tier": "cots_firmware"}),
                                   ("SBOM-OK", {})]))
    x = _one(d, "SBOM-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_sbom"}
    assert x["findings"][0]["clause_ref"] == REF_SBOM
    assert "CycloneDX or SPDX" in x["findings"][0]["message"]
    assert _one(d, "SBOM-OK")["status"] == "compliant"
    assert d["summary"]["missing_sbom_count"] == 1


def test_missing_signed_builds_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("SIG-BAD", {"provenance_builds_signed": 0, "software_tier": "custom_dev_app"}),
                                   ("SIG-OK", {})]))
    x = _one(d, "SIG-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_signed_builds"}
    assert x["findings"][0]["clause_ref"] == REF_SIGNED
    assert "provenance" in x["findings"][0]["message"]
    assert _one(d, "SIG-OK")["status"] == "compliant"
    assert d["summary"]["missing_signed_builds_count"] == 1


def test_missing_cscrm_supplier_tiering_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [("SCRM-BAD", {"cscrm_supplier_risk_tiered": 0}), ("SCRM-OK", {})]))
    x = _one(d, "SCRM-BAD")
    assert x["status"] == "non_compliant" and _codes(x) == {"missing_cscrm_tiering"}
    assert x["findings"][0]["clause_ref"] == REF_TIERING
    assert "C-SCRM risk tiering" in x["findings"][0]["message"]
    assert _one(d, "SCRM-OK")["status"] == "compliant"
    assert d["summary"]["missing_cscrm_tiering_count"] == 1


def test_open_critical_sbom_cves_non_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("CVE-1", {"open_critical_sbom_cves": 1}),
        ("CVE-4", {"open_critical_sbom_cves": 4, "software_tier": "open_source_bundle"}),
        ("CVE-0", {}),
    ]))
    x = _one(d, "CVE-1")
    assert x["status"] == "non_compliant" and _codes(x) == {"open_critical_sbom_cves"}
    assert "1 unresolved critical CVE(s)" in x["findings"][0]["message"]
    assert x["findings"][0]["clause_ref"] == REF_CVES
    y = _one(d, "CVE-4")
    assert y["status"] == "non_compliant" and y["open_critical_sbom_cves"] == 4
    assert _one(d, "CVE-0")["status"] == "compliant"
    assert d["summary"]["total_open_critical_sbom_cves"] == 5


def test_sbom_refresh_90_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("R90", {"last_sbom_refresh_date": _ago(90)}),
        ("R91", {"last_sbom_refresh_date": _ago(91)}),
        ("MISSING", {"last_sbom_refresh_date": None}),
        ("BAD", {"last_sbom_refresh_date": "2026-13-01"}),
    ]))
    assert _one(d, "R90")["status"] == "compliant" and _one(d, "R90")["stale_sbom_refresh"] is False
    for k in ("R91", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_sbom_refresh"}, k
        assert x["findings"][0]["clause_ref"] == REF_REFRESH
    assert _one(d, "MISSING")["sbom_refresh_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "R91")["sbom_refresh_age_days"] == 91
    assert d["summary"]["stale_sbom_refresh_count"] == 3


def test_cscrm_review_365_day_boundary_and_missing(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("V365", {"last_cscrm_plan_review_date": _ago(365)}),
        ("V366", {"last_cscrm_plan_review_date": _ago(366)}),
        ("MISSING", {"last_cscrm_plan_review_date": None}),
        ("BAD", {"last_cscrm_plan_review_date": "not-a-date"}),
    ]))
    assert _one(d, "V365")["status"] == "compliant" and _one(d, "V365")["stale_cscrm_review"] is False
    for k in ("V366", "MISSING", "BAD"):
        x = _one(d, k)
        assert x["status"] == "at_risk" and _codes(x) == {"stale_cscrm_review"}, k
        assert x["findings"][0]["clause_ref"] == REF_REVIEW
    assert _one(d, "MISSING")["cscrm_plan_review_age_days"] is None
    assert "no recorded date" in _one(d, "MISSING")["findings"][0]["message"]
    assert _one(d, "V366")["cscrm_plan_review_age_days"] == 366
    assert d["summary"]["stale_cscrm_review_count"] == 3


def test_invalid_software_tier_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [("TIER-BAD", {"software_tier": "shadow_unknown"}), ("TIER-OK", {})]))
    x = _one(d, "TIER-BAD")
    assert x["status"] == "at_risk" and _codes(x) == {"invalid_software_tier"}
    assert x["findings"][0]["clause_ref"] == REF_TIERING
    assert _one(d, "TIER-OK")["status"] == "compliant"


def test_all_recognized_software_tiers_compliant(monkeypatch):
    d = _get(_custom(monkeypatch, [(f"TIER-{i}", {"software_tier": m}) for i, m in enumerate(TIERS)]
                     + [("TIER-ALT", {"software_tier": "EO14028-Critical"})]))
    assert d["summary"]["compliant"] == 6 and d["summary"]["total_products"] == 6
    assert _one(d, "TIER-ALT")["software_tier"] == "eo14028_critical"


def test_non_compliant_takes_precedence_over_at_risk(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NC-AR", {"cisa_self_attestation_signed": 0, "last_sbom_refresh_date": None,
                   "last_cscrm_plan_review_date": None, "software_tier": "tier_x"}),
    ]))
    x = _one(d, "NC-AR")
    assert x["status"] == "non_compliant"
    assert _codes(x) == {"missing_cisa_attestation", "stale_sbom_refresh", "stale_cscrm_review", "invalid_software_tier"}
    assert d["summary"]["non_compliant"] == 1 and d["summary"]["at_risk"] == 0
    assert d["summary"]["at_risk_or_non_compliant_usd"] == 1000000.0


def test_null_defaults_treated_as_schema_defaults(monkeypatch):
    d = _get(_custom(monkeypatch, [
        ("NULLS", {"cisa_self_attestation_signed": None, "sbom_cyclonedx_spdx_delivered": None,
                   "provenance_builds_signed": None, "cscrm_supplier_risk_tiered": None,
                   "open_critical_sbom_cves": None}),
    ]))
    x = _one(d, "NULLS")
    assert x["status"] == "compliant"
    assert x["cisa_self_attestation_signed"] == 1 and x["sbom_cyclonedx_spdx_delivered"] == 1
    assert x["provenance_builds_signed"] == 1 and x["cscrm_supplier_risk_tiered"] == 1
    assert x["open_critical_sbom_cves"] == 0


def test_software_tier_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, software_tier="eo14028_critical")) == ["SBM-06", "SBM-01"]
    d = _get(client, software_tier="cots_firmware")
    assert _keys(d) == ["SBM-03"] and d["summary"]["readiness_pct"] == 0.0
    assert d["filters"]["software_tier"] == "cots_firmware"
    assert _keys(_get(client, software_tier="EO14028 Critical")) == ["SBM-06", "SBM-01"]
    assert _get(client, software_tier="agency_mission_saas")["summary"]["total_products"] == 1
    assert _get(client, software_tier="custom_dev_app")["summary"]["total_products"] == 1
    assert _get(client, software_tier="open_source_bundle")["summary"]["total_products"] == 1


def test_status_filter(monkeypatch):
    client = _seeded(monkeypatch)
    assert _keys(_get(client, status="non_compliant")) == ["SBM-05", "SBM-06"]
    assert _keys(_get(client, status="at_risk")) == ["SBM-03", "SBM-04"]
    d = _get(client, status="compliant")
    assert _keys(d) == ["SBM-01", "SBM-02"] and d["summary"]["readiness_pct"] == 100.0
    assert _get(client, status="non-compliant", software_tier="open_source_bundle")["summary"]["total_products"] == 1


def test_unknown_filters_ignored(monkeypatch):
    d = _get(_seeded(monkeypatch), status="bogus", software_tier="tier_9")
    assert d["summary"]["total_products"] == 6
    assert d["filters"] == {"software_tier": None, "status": None}


def test_tenant_isolation(monkeypatch):
    with conn() as c:
        _reset(c)
        _row(c, "ORGA-01", org_id=1)
        _row(c, "ORGB-01", org_id=2, contract_value_usd=4000.0)
        _row(c, "ORGB-02", org_id=2, contract_value_usd=6000.0, cisa_self_attestation_signed=0)
    _auth(monkeypatch, org=2)
    d = _get(TestClient(fastapi_app))
    assert sorted(_keys(d)) == ["ORGB-01", "ORGB-02"]
    assert d["org_id"] == 2 and d["summary"]["total_contract_value_usd"] == 10000.0
    assert d["summary"]["non_compliant"] == 1
    _auth(monkeypatch, org=1)
    d = _get(TestClient(fastapi_app))
    assert _keys(d) == ["ORGA-01"] and d["summary"]["compliant"] == 1
    _auth(monkeypatch, org=3)
    assert _get(TestClient(fastapi_app))["summary"]["total_products"] == 0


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
        assert set(f) == {"code", "severity", "product_key", "product_name", "message", "clause_ref"}
        assert f["clause_ref"] in CLAUSE_REFS
    assert {f["product_key"] for f in d["findings"]} == {"SBM-03", "SBM-04", "SBM-05", "SBM-06"}
    assert d["findings"][0]["product_key"] == "SBM-05"
    assert d["clause_refs"] == CLAUSE_REFS


def test_no_nosec_comments_and_static_sql():
    for rel in ("app/p4/kcontracts.py", "app/p4/apispec.py", "scripts/seed_full_demo.py",
                "tests/test_v3030_govcon_nist_800_161_eo14028_sbom_audit.py"):
        path = ROOT / rel
        if not path.exists():
            continue
        src = path.read_text()
        assert not re.search(r"#\s*nosec\b", src), rel
    src = inspect.getsource(kcontracts.build_govcon_nist_800_161_eo14028_sbom_audit)
    assert "FROM k_govcon_nist_800_161_eo14028_sbom_audits WHERE org_id = ?" in src
    assert "ensure_govcon_nist_800_161_eo14028_sbom_audits_table()" not in src
