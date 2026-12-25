"""Tests for the 15.5.0-beta.1 v13 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1580_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V13_TABLES = (
    "k_ndaa_889_fasc_vendors", "k_iso22301_bcms_services", "k_finops_focus_cloud_accounts",
    "k_cyber_insurance_policies", "k_ai_rmf_iso42001_systems",
)
V13_KEYS = (
    "ndaa_889_fasc_supply", "iso22301_bcms_bia_dr", "finops_focus_cloud_spend",
    "cyber_insurance_underwriting", "nist_ai_rmf_iso42001",
)
V13_PATHS = (
    "GET /api/v1/contracts/ndaa-889-fasc-ict-supply-audit",
    "GET /api/v1/contracts/iso22301-bcms-bia-dr-audit",
    "GET /api/v1/contracts/finops-focus-cloud-spend-audit",
    "GET /api/v1/contracts/cyber-insurance-underwriting-audit",
    "GET /api/v1/contracts/nist-ai-rmf-iso42001-audit",
)
V13_CROSSWALKS = [
    "NDAA-Sec-889-FAR-52.204-24-25",
    "ISO-22301-2019-BCMS",
    "FinOps-FOCUS-v1.1",
    "NAIC-Cyber-Insurance-Underwriting",
    "NIST-AI-RMF-1.0-ISO-42001",
]
SEED_FUNCS = (
    "seed_1510_ndaa_889_fasc_demo", "seed_1520_iso22301_bcms_demo", "seed_1530_finops_focus_cloud_demo",
    "seed_1540_cyber_insurance_demo", "seed_1550_nist_ai_rmf_iso42001_demo",
)
PRIOR = {
    "release_milestone": "1.0.0-beta.1",
    "suite_milestone": "2.0.0-beta.1",
    "refresh_milestone": "3.0.0-beta.1",
    "v5_milestone": "5.0.0-beta.1",
    "v6_milestone": "6.5.0-beta.1",
    "v7_milestone": "8.0.0-beta.1",
    "v8_milestone": "9.5.0-beta.1",
    "v9_milestone": "12.0.0-beta.1",
    "v10_milestone": "13.0.0-beta.1",
    "v11_milestone": "14.0.0-beta.1",
    "v12_milestone": "15.0.0-beta.1",
}
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "gd" + "it", "boe" + "ing",
    "vi" + "ta", "virgin" + "ia", "at" + "os", "cs" + "ra", "rd" + "c", "ncm" + "mis", "emed" + "ny",
    "bs" + "oc", "nys" + "oh", "ny" + "hx",
)
CYI_WHERE = (" WHERE COALESCE(policy_code, '') LIKE 'CYI-%' AND insured_entity_name IS NOT NULL "
             "AND TRIM(insured_entity_name) <> ''")


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _seed_mod():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1580", ROOT / "scripts" / "seed_full_demo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _seed_demo():
    mod = _seed_mod()
    s = mod.Seeder(db.DB_PATH)
    for fn in SEED_FUNCS:
        getattr(mod, fn)(s, 1, {})
    s.db.commit()
    s.db.close()


def _exists(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone())


def _snapshot():
    saved = {}
    with conn() as c:
        for t in V13_TABLES:
            row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            saved[t] = (row[0] if row else None,
                        [dict(r) for r in c.execute("SELECT * FROM " + t).fetchall()] if row else [])
    return saved


def _restore(saved):
    with conn() as c:
        for t, (sql, rows) in saved.items():
            c.execute("DROP TABLE IF EXISTS " + t)
            if sql:
                c.execute(sql)
                for r in rows:
                    cols = list(r)
                    c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                              [r[k] for k in cols])


def _drop_all():
    with conn() as c:
        for t in V13_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V13_TABLES:
            if _exists(c, t):
                c.execute("DELETE FROM " + t)


def _insert(t, row):
    with conn() as c:
        cols = list(row)
        c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                  [row[k] for k in cols])


def _expected_counts():
    out = {}
    with conn() as c:
        for t in V13_TABLES:
            if not _exists(c, t):
                out[t] = 0
            elif t == "k_cyber_insurance_policies":
                out[t] = c.execute("SELECT COUNT(*) FROM " + t + CYI_WHERE).fetchone()[0]
            else:
                out[t] = c.execute("SELECT COUNT(*) FROM " + t).fetchone()[0]
    return out


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v13(client):
    return _pack(client)["v13_resilience_finops_ai_rollups"]


def test_prior_milestones_preserved_and_v13_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v13_milestone"] == "15.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    assert d["v13_resilience_finops_ai_rollups"]["v13_milestone"] == "15.5.0-beta.1"
    assert d["v12_critical_infra_finance_zt_rollups"]["v12_milestone"] == "15.0.0-beta.1"
    assert d["v11_defense_supply_privacy_rollups"]["v11_milestone"] == "14.0.0-beta.1"


def test_v13_rollups_expose_five_auditors_endpoints_and_crosswalks(client):
    v13 = _v13(client)
    for key, table, path, xw in zip(V13_KEYS, V13_TABLES, V13_PATHS, V13_CROSSWALKS):
        e = v13[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert e["crosswalk_id"] == xw
        assert isinstance(e["record_count"], int) and e["record_count"] >= 0
        assert isinstance(e["table_present"], bool)
    assert v13["auditors_total"] == 5
    assert v13["v13_auditor_endpoints"] == list(V13_PATHS)
    assert v13["v13_crosswalk_ids"] == V13_CROSSWALKS
    for k in ("prohibited_vendor_count", "rto_rpo_breach_count", "budget_overrun_count",
              "mismatch_policies_count", "shadow_ai_count"):
        assert isinstance(v13[k], int) and v13[k] >= 0, k
    assert v13["ndaa_889_fasc_supply"]["prohibited_vendor_count"] == v13["prohibited_vendor_count"]
    assert v13["iso22301_bcms_bia_dr"]["rto_rpo_breach_count"] == v13["rto_rpo_breach_count"]
    assert v13["finops_focus_cloud_spend"]["budget_overrun_count"] == v13["budget_overrun_count"]
    assert v13["cyber_insurance_underwriting"]["mismatch_policies_count"] == v13["mismatch_policies_count"]
    assert v13["nist_ai_rmf_iso42001"]["shadow_ai_count"] == v13["shadow_ai_count"]


def test_seeded_demo_data_feeds_exact_v13_counts(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        exp = _expected_counts()
        d = _pack(client)
        v13 = d["v13_resilience_finops_ai_rollups"]
        for key, table in zip(V13_KEYS, V13_TABLES):
            assert v13[key]["table_present"] is True, key
            assert v13[key]["record_count"] == exp[table], key
            assert v13[key]["record_count"] > 0, key
        for table in V13_TABLES[:3] + V13_TABLES[4:]:
            assert exp[table] == 6, (table, exp[table])
        assert exp["k_cyber_insurance_policies"] >= 6
        total = sum(exp.values())
        assert v13["total_v13_tracked_records"] == total
        assert d["total_v13_tracked_records"] == total
        assert v13["v13_auditors_populated"] == 5
        with conn() as c:
            prohibited = c.execute(
                "SELECT COUNT(*) FROM k_ndaa_889_fasc_vendors WHERE COALESCE(waiver_active, 0) = 0 AND ("
                "COALESCE(part_a_does_not_provide, 0) = 0 OR COALESCE(part_b_does_not_use, 0) = 0 "
                "OR COALESCE(prohibited_oem_findings, 0) > 0)").fetchone()[0]
            breach = c.execute(
                "SELECT COUNT(*) FROM k_iso22301_bcms_services WHERE actual_rto_hours > target_rto_hours "
                "OR actual_rpo_hours > target_rpo_hours").fetchone()[0]
            over = c.execute(
                "SELECT COUNT(*) FROM k_finops_focus_cloud_accounts "
                "WHERE monthly_effective_spend_usd > monthly_budget_usd").fetchone()[0]
            mism = c.execute(
                "SELECT COUNT(*) FROM k_cyber_insurance_policies" + CYI_WHERE
                + " AND COALESCE(questionnaire_mismatch_count, 0) > 0").fetchone()[0]
            shadow = c.execute(
                "SELECT COUNT(*) FROM k_ai_rmf_iso42001_systems WHERE shadow_ai_unapproved = 1").fetchone()[0]
        assert v13["prohibited_vendor_count"] == prohibited
        assert v13["rto_rpo_breach_count"] == breach
        assert v13["budget_overrun_count"] == over
        assert v13["mismatch_policies_count"] == mism
        assert v13["shadow_ai_count"] == shadow
        assert prohibited > 0 and breach > 0 and shadow > 0
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_v13_auditor(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_ndaa_889_fasc_vendors", {"org_id": 1, "vendor_code": "V13-N", "vendor_name": "V13 vendor",
                                            "part_a_does_not_provide": 0, "part_b_does_not_use": 1,
                                            "prohibited_oem_findings": 0, "waiver_active": 0})
        _insert("k_iso22301_bcms_services", {"org_id": 1, "service_code": "V13-B", "service_name": "V13 service",
                                             "target_rto_hours": 4, "actual_rto_hours": 9,
                                             "target_rpo_hours": 1, "actual_rpo_hours": 1})
        _insert("k_finops_focus_cloud_accounts", {"org_id": 1, "account_code": "V13-F", "account_name": "V13 account",
                                                  "monthly_budget_usd": 100.0, "monthly_effective_spend_usd": 150.0})
        _insert("k_cyber_insurance_policies", {"policy_code": "CYI-V13", "carrier_name": "V13 carrier",
                                               "policy_tier": "primary", "insured_entity_name": "V13 insured",
                                               "questionnaire_mismatch_count": 2})
        _insert("k_cyber_insurance_policies", {"policy_code": "LEGACY-V13", "carrier_name": "V13 legacy carrier",
                                               "policy_tier": "primary"})
        _insert("k_ai_rmf_iso42001_systems", {"org_id": 1, "ai_system_code": "V13-A", "system_name": "V13 AI",
                                              "shadow_ai_unapproved": 1})
        v13 = _v13(client)
        for key in V13_KEYS:
            assert v13[key]["record_count"] == 1, key
        assert v13["prohibited_vendor_count"] == 1
        assert v13["rto_rpo_breach_count"] == 1
        assert v13["budget_overrun_count"] == 1
        assert v13["mismatch_policies_count"] == 1
        assert v13["shadow_ai_count"] == 1
        assert v13["total_v13_tracked_records"] == 5
    finally:
        _restore(saved)


def test_empty_v13_tables_return_zero(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v13 = r.json()["v13_resilience_finops_ai_rollups"]
        for key in V13_KEYS:
            assert v13[key]["record_count"] == 0, key
            assert v13[key]["table_present"] is True, key
        for k in ("total_v13_tracked_records", "v13_auditors_populated", "prohibited_vendor_count",
                  "rto_rpo_breach_count", "budget_overrun_count", "mismatch_policies_count", "shadow_ai_count"):
            assert v13[k] == 0, k
    finally:
        _restore(saved)


def test_missing_v13_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v13 = r.json()["v13_resilience_finops_ai_rollups"]
        for key in V13_KEYS:
            assert v13[key]["record_count"] == 0, key
            assert v13[key]["table_present"] is False, key
        assert v13["total_v13_tracked_records"] == 0
        assert v13["tables_present_count"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_markdown_includes_v13_section(client):
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert "markdown" in r.headers.get("content-type", "")
    text = r.text
    for needle in ("Certification Pack v13 Milestone:", "15.5.0-beta.1", "(Cert Pack v13)",
                   "400 Combined Posture Domains & Pillars", "Certification Pack v12 Milestone:",
                   "Total v13 tracked records", "NDAA-Sec-889-FAR-52.204-24-25", "NIST-AI-RMF-1.0-ISO-42001"):
        assert needle in text, needle
    for t in V13_TABLES:
        assert t in text, t
    assert "c" + "ov" not in text.lower()


def test_dynamic_posture_counts_meet_400_combined_milestone(client):
    v13 = _v13(client)
    net, srv = v13["network_posture_domains"], v13["server_posture_pillars"]
    assert srv >= 300, srv
    assert net >= 100, net
    assert v13["combined_posture_domains_and_pillars"] == net + srv
    assert v13["combined_posture_domains_and_pillars"] >= 400
    assert "400 Combined Posture Domains & Pillars (300 Server + 100 Network)" == v13["milestone_posture_target"]


def test_apispec_registers_v13_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v13" in entry["summary"] and "15.5.0-beta.1" in entry["summary"]
    assert "v12" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v13_milestone": True' in src and '"v13_resilience_finops_ai_rollups": True' in src
    assert '"v12_milestone": True' in src and '"v12_critical_infra_finance_zt_rollups": True' in src
    assert ("GET", URL) in apispec.SINGLE_OBJECTS
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v13 milestone" in spec


def test_buyer_docs_reflect_v13_400p_and_are_scrubbed():
    spec = importlib.util.spec_from_file_location("public_scrub_v1580", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "15.5.0-beta.1" in text, rel
        assert "400 Combined Posture Domains & Pillars (300 Server + 100 Network)" in text, rel
        for needle in ("Certification Pack v13", "NDAA", "ISO 22301", "FinOps FOCUS v1.1", "Cyber Insurance",
                       "42001", "public MMIT demo host"):
            assert needle in text, (rel, needle)
        assert "15.0.0-beta.1" in text
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    spec = importlib.util.spec_from_file_location("public_scrub_v1580b", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v1580_cert_pack_v13_400p_gtm_refresh.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V13_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")


def test_scope_enforcement_compliance_read(client, monkeypatch):
    seen = []

    def fake(req, scope):
        seen.append(scope)
        return {"org_id": 1, "client_id": "test", "scopes": [scope]}

    monkeypatch.setattr(apiq, "authenticate", fake)
    assert client.get(URL).status_code == 200
    assert client.get(URL, params={"format": "md"}).status_code == 200
    assert seen and all(x == "compliance:read" for x in seen)
