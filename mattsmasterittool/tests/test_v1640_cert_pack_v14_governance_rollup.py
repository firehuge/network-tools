"""Tests for the 16.5.0-beta.1 v14 Enterprise Certification Pack governance rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1640_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V14_TABLES = (
    "k_tprm_vendor_risk_assessments", "k_esg_csrd_it_facilities", "k_sam_license_entitlements",
    "k_ma_cyber_diligence_targets", "k_legal_hold_matters", "k_iam_jml_access_reviews",
)
V14_KEYS = (
    "tprm_vendor_risk", "esg_csrd_it_carbon", "sam_license_defense",
    "ma_cyber_diligence", "legal_hold_worm", "iam_jml_access_review",
)
V14_PATHS = (
    "GET /api/v1/contracts/tprm-sig-soc2-fourthparty-audit",
    "GET /api/v1/contracts/esg-csrd-it-carbon-pue-audit",
    "GET /api/v1/contracts/sam-license-audit-defense-audit",
    "GET /api/v1/contracts/ma-it-cyber-due-diligence-audit",
    "GET /api/v1/contracts/legal-hold-worm-retention-audit",
    "GET /api/v1/contracts/iam-jml-access-review-audit",
)
SEED_FUNCS = (
    "seed_1560_tprm_vendor_risk_demo", "seed_1570_esg_csrd_it_carbon_demo", "seed_1590_sam_license_defense_demo",
    "seed_1600_ma_cyber_diligence_demo", "seed_1610_legal_hold_worm_demo", "seed_1620_iam_jml_access_review_demo",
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
    "v13_milestone": "15.5.0-beta.1",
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
SAM_WHERE = " WHERE metric_type IS NOT NULL AND TRIM(metric_type) <> ''"


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _seed_mod():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1640", ROOT / "scripts" / "seed_full_demo.py")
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
        for t in V14_TABLES:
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
        for t in V14_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V14_TABLES:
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
        for t in V14_TABLES:
            if not _exists(c, t):
                out[t] = 0
            elif t == "k_sam_license_entitlements":
                out[t] = c.execute("SELECT COUNT(*) FROM " + t + SAM_WHERE).fetchone()[0]
            else:
                out[t] = c.execute("SELECT COUNT(*) FROM " + t).fetchone()[0]
    return out


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v14(client):
    return _pack(client)["v14_enterprise_governance_rollups"]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v1640", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v14_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v14_milestone"] == "16.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    assert d["v14_enterprise_governance_rollups"]["v14_milestone"] == "16.5.0-beta.1"
    assert d["v13_resilience_finops_ai_rollups"]["v13_milestone"] == "15.5.0-beta.1"
    assert d["v12_critical_infra_finance_zt_rollups"]["v12_milestone"] == "15.0.0-beta.1"
    assert "v13_resilience_finops_ai_rollups" in d and "v9_regulated_enterprise_rollups" in d


def test_v14_rollups_expose_six_governance_domains(client):
    v14 = _v14(client)
    for key, table, path in zip(V14_KEYS, V14_TABLES, V14_PATHS):
        e = v14[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert isinstance(e["record_count"], int) and e["record_count"] >= 0
        assert isinstance(e["table_present"], bool)
    assert v14["domains_audited"] == 6
    assert v14["auditors_total"] == 6
    assert v14["v14_auditor_endpoints"] == list(V14_PATHS)
    assert len(v14["v14_crosswalk_ids"]) == 6
    for k in ("total_records", "domains_with_data", "gaps_total"):
        assert isinstance(v14[k], int) and v14[k] >= 0, k


def test_seeded_demo_data_populates_all_six_v14_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        exp = _expected_counts()
        d = _pack(client)
        v14 = d["v14_enterprise_governance_rollups"]
        for key, table in zip(V14_KEYS, V14_TABLES):
            assert v14[key]["table_present"] is True, key
            assert v14[key]["record_count"] == exp[table], key
            assert v14[key]["record_count"] > 0, key
        total = sum(exp.values())
        assert v14["total_records"] == total
        assert v14["total_v14_tracked_records"] == total
        assert d["total_v14_tracked_records"] == total
        assert v14["domains_with_data"] == 6
        tp, eg, sm = v14["tprm_vendor_risk"], v14["esg_csrd_it_carbon"], v14["sam_license_defense"]
        mc, lw, jm = v14["ma_cyber_diligence"], v14["legal_hold_worm"], v14["iam_jml_access_review"]
        assert tp["critical_high_risk_count"] > 0 and tp["fourth_party_concentration_count"] > 0
        assert eg["high_pue_count"] > 0 and eg["ewaste_r2v3_gap_count"] > 0
        assert sm["trueup_exposure_usd"] > 0
        with conn() as c:
            exposure = c.execute(
                "SELECT COALESCE(SUM(CASE WHEN deployed_units > entitled_units THEN (deployed_units - entitled_units) "
                "* unit_list_price_usd ELSE 0 END), 0) FROM k_sam_license_entitlements" + SAM_WHERE).fetchone()[0]
            orphans = c.execute(
                "SELECT COALESCE(SUM(orphaned_active_accounts), 0) FROM k_iam_jml_access_reviews").fetchone()[0]
            active = c.execute(
                "SELECT COUNT(*) FROM k_legal_hold_matters WHERE auto_delete_suspended = 1").fetchone()[0]
            vdr = c.execute(
                "SELECT COUNT(*) FROM k_ma_cyber_diligence_targets WHERE data_room_evidence_pct < 90").fetchone()[0]
        assert sm["trueup_exposure_usd"] == round(exposure, 2)
        assert jm["orphaned_leaver_accounts"] == orphans
        assert lw["active_legal_hold_count"] == active
        assert mc["data_room_readiness_gap_count"] == vdr
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_v14_governance_domain(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_tprm_vendor_risk_assessments", {"org_id": 1, "vendor_code": "V14-T", "vendor_name": "V14 vendor",
                                                   "criticality_tier": "tier1_critical", "soc2_type2_expiry_date": "2020-01-01",
                                                   "bridge_letter_valid": 0, "fourth_party_single_region_risk": 1,
                                                   "open_critical_findings": 1})
        _insert("k_esg_csrd_it_facilities", {"org_id": 1, "facility_code": "V14-E", "facility_name": "V14 facility",
                                             "annual_pue": 1.9, "scope3_it_supply_tracked": 0, "ewaste_r2v3_certified": 0})
        _insert("k_sam_license_entitlements", {"org_id": 1, "entitlement_code": "V14-S", "vendor_name": "V14 publisher",
                                               "metric_type": "per_core", "entitled_units": 10, "deployed_units": 14,
                                               "unit_list_price_usd": 100.0})
        _insert("k_sam_license_entitlements", {"org_id": 1, "entitlement_code": "V14-LEGACY", "vendor_name": "V14 legacy"})
        _insert("k_ma_cyber_diligence_targets", {"org_id": 1, "deal_code": "V14-M", "target_entity_name": "V14 target",
                                                 "undisclosed_breach_indicators": 2, "ad_forest_trust_isolated": 1,
                                                 "data_room_evidence_pct": 40})
        _insert("k_legal_hold_matters", {"org_id": 1, "matter_code": "V14-L", "matter_name": "V14 matter",
                                         "auto_delete_suspended": 0, "worm_immutable_lock_enabled": 0,
                                         "spoliation_alerts_open": 1})
        _insert("k_iam_jml_access_reviews", {"org_id": 1, "system_code": "V14-I", "system_name": "V14 store",
                                             "orphaned_active_accounts": 3, "last_priv_recert_date": "2020-01-01",
                                             "breakglass_accounts_vaulted": 0})
        v14 = _v14(client)
        for key in V14_KEYS:
            assert v14[key]["record_count"] == 1, key
        tp = v14["tprm_vendor_risk"]
        assert tp["critical_high_risk_count"] == 1 and tp["overdue_soc2_count"] == 1
        assert tp["fourth_party_concentration_count"] == 1
        eg = v14["esg_csrd_it_carbon"]
        assert eg["high_pue_count"] == 1 and eg["unverified_scope123_count"] == 1 and eg["ewaste_r2v3_gap_count"] == 1
        sm = v14["sam_license_defense"]
        assert sm["trueup_exposure_usd"] == 400.0 and sm["noncompliant_entitlement_count"] == 1
        mc = v14["ma_cyber_diligence"]
        assert mc["unresolved_critical_cyber_count"] == 1 and mc["data_room_readiness_gap_count"] == 1
        lw = v14["legal_hold_worm"]
        assert lw["active_legal_hold_count"] == 0 and lw["spoliation_risk_count"] == 1
        assert lw["worm_immutability_gap_count"] == 1
        jm = v14["iam_jml_access_review"]
        assert jm["orphaned_leaver_accounts"] == 3 and jm["stale_privileged_recert_count"] == 1
        assert jm["breakglass_not_vaulted_count"] == 1
        assert v14["total_records"] == 6
    finally:
        _restore(saved)


def test_empty_v14_tables_return_zero(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v14 = r.json()["v14_enterprise_governance_rollups"]
        for key in V14_KEYS:
            assert v14[key]["record_count"] == 0, key
            assert v14[key]["table_present"] is True, key
        for k in ("total_records", "total_v14_tracked_records", "domains_with_data", "gaps_total",
                  "critical_high_risk_count", "orphaned_leaver_accounts"):
            assert v14[k] == 0, k
        assert v14["trueup_exposure_usd"] == 0
        assert v14["domains_audited"] == 6
    finally:
        _restore(saved)


def test_missing_v14_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v14 = r.json()["v14_enterprise_governance_rollups"]
        for key in V14_KEYS:
            assert v14[key]["record_count"] == 0, key
            assert v14[key]["table_present"] is False, key
        assert v14["total_records"] == 0
        assert v14["tables_present_count"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_markdown_includes_v14_governance_section(client):
    r = client.get(URL, params={"format": "md"})
    assert r.status_code == 200
    assert "markdown" in r.headers.get("content-type", "")
    text = r.text
    for needle in ("Certification Pack v14 Milestone:", "16.5.0-beta.1",
                   "Enterprise Governance & Assurance Rollups (v14", "420+ Combined Posture Domains & Pillars",
                   "Certification Pack v13 Milestone:", "15.5.0-beta.1", "Total v14 tracked records",
                   "Enterprise governance domains audited (v14)"):
        assert needle in text, needle
    for t in V14_TABLES:
        assert t in text, t
    assert "c" + "ov" not in text.lower()


def test_live_posture_counts_meet_420_combined_milestone(client):
    v14 = _v14(client)
    net, srv = v14["network_posture_domains"], v14["server_posture_pillars"]
    assert srv >= 320, srv
    assert net >= 100, net
    assert v14["combined_posture_domains_and_pillars"] == net + srv
    assert v14["combined_posture_domains_and_pillars"] >= 420


def test_apispec_registers_v14_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v14" in entry["summary"] and "16.5.0-beta.1" in entry["summary"]
    assert "v13" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v14_milestone": True' in src and '"v14_enterprise_governance_rollups": True' in src
    assert '"v13_milestone": True' in src and '"v13_resilience_finops_ai_rollups": True' in src
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v14 milestone" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v14_milestone" in readme and "v14_enterprise_governance_rollups" in readme


def test_buyer_docs_reflect_v14_governance_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "16.5.0-beta.1" in text, rel
        assert "420+ Combined Posture Domains & Pillars" in text, rel
        assert "Certification Pack v14" in text, rel
        for needle in ("tprm", "csrd", "sam", "m&a", "worm", "joiner-mover-leaver",
                       "public mmit demo host"):
            assert needle in text.lower(), (rel, needle)
        assert "15.5.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v1640_cert_pack_v14_governance_rollup.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V14_TABLES:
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
