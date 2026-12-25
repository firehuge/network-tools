"""Tests for the 17.5.0-beta.1 v15 Enterprise Certification Pack assurance rollup and buyer GTM refresh."""
import importlib.util
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v1730_"))

import pytest
from fastapi.testclient import TestClient
from app import db
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
V15_TABLES = (
    "k_physical_facility_pe_sites", "k_insider_threat_program_units", "k_privacy_dsar_breach_programs",
    "k_vdp_pentest_programs", "k_itgc_change_cab_systems", "k_ssdf_slsa_release_pipelines",
    "k_dr_failover_rto_rpo_tiers",
)
V15_KEYS = (
    "physical_facility_pe", "insider_threat_dlp", "privacy_dsar_breach", "vdp_pentest_sla",
    "itgc_change_cab", "ssdf_slsa_sbom", "dr_failover_rto_rpo",
)
V15_PATHS = (
    "GET /api/v1/contracts/physical-facility-scif-pe-audit",
    "GET /api/v1/contracts/insider-threat-dlp-ueba-audit",
    "GET /api/v1/contracts/privacy-dsar-gdpr-cpra-breach-audit",
    "GET /api/v1/contracts/vdp-cvd-pentest-sla-audit",
    "GET /api/v1/contracts/itgc-change-cab-sod-audit",
    "GET /api/v1/contracts/ssdf-slsa-sbom-provenance-audit",
    "GET /api/v1/contracts/dr-failover-immutable-rto-rpo-audit",
)
SEED_FUNCS = (
    "seed_1630_physical_facility_pe_demo", "seed_1650_insider_threat_dlp_ueba_demo",
    "seed_1660_privacy_dsar_breach_demo", "seed_1670_vdp_pentest_sla_demo",
    "seed_1680_itgc_change_cab_sod_demo", "seed_1690_ssdf_slsa_sbom_demo",
    "seed_1700_dr_failover_rto_rpo_demo",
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
    "v14_milestone": "16.5.0-beta.1",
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


@pytest.fixture(scope="module")
def client():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _seed_mod():
    spec = importlib.util.spec_from_file_location("seed_full_demo_v1730", ROOT / "scripts" / "seed_full_demo.py")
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
        for t in V15_TABLES:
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
        for t in V15_TABLES:
            c.execute("DROP TABLE IF EXISTS " + t)


def _clear_all():
    with conn() as c:
        for t in V15_TABLES:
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
        for t in V15_TABLES:
            out[t] = c.execute("SELECT COUNT(*) FROM " + t).fetchone()[0] if _exists(c, t) else 0
    return out


def _pack(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    return r.json()


def _v15(client):
    return _pack(client)["v15_enterprise_assurance_rollups"]


def _scrub():
    spec = importlib.util.spec_from_file_location("public_scrub_v1730", ROOT / "tests" / "public_scrub.py")
    scrub = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scrub)
    return scrub


def test_prior_milestones_preserved_and_v15_added(client):
    d = _pack(client)
    for k, v in PRIOR.items():
        assert d[k] == v, k
    assert d["v15_milestone"] == "17.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert d["summary"]["pillars_total"] == 8
    assert d["v15_enterprise_assurance_rollups"]["v15_milestone"] == "17.5.0-beta.1"
    assert d["v14_enterprise_governance_rollups"]["v14_milestone"] == "16.5.0-beta.1"
    assert "v14_enterprise_governance_rollups" in d and "v13_resilience_finops_ai_rollups" in d
    assert d["total_v15_tracked_records"] == d["v15_enterprise_assurance_rollups"]["total_records"]


def test_v15_rollups_expose_seven_assurance_domains(client):
    v15 = _v15(client)
    for key, table, path in zip(V15_KEYS, V15_TABLES, V15_PATHS):
        e = v15[key]
        assert e["table"] == table
        assert e["endpoint"] == path
        assert isinstance(e["record_count"], int) and e["record_count"] >= 0
        assert isinstance(e["table_present"], bool)
        assert e["gaps"] >= 0
    assert v15["domains_audited"] == 7
    assert v15["auditors_total"] == 7
    assert v15["v15_auditor_endpoints"] == list(V15_PATHS)
    assert len(v15["v15_crosswalk_ids"]) == 7
    for k in ("total_records", "domains_with_data", "gaps_total"):
        assert isinstance(v15[k], int) and v15[k] >= 0, k
    assert "470+ Combined Posture Domains & Pillars" in v15["milestone_posture_target"]


def test_seeded_demo_data_populates_all_seven_v15_domains(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        exp = _expected_counts()
        d = _pack(client)
        v15 = d["v15_enterprise_assurance_rollups"]
        for key, table in zip(V15_KEYS, V15_TABLES):
            assert v15[key]["table_present"] is True, key
            assert v15[key]["record_count"] == exp[table], key
            assert v15[key]["record_count"] > 0, key
        total = sum(exp.values())
        assert v15["total_records"] == total
        assert v15["total_v15_tracked_records"] == total
        assert d["total_v15_tracked_records"] == total
        assert v15["domains_with_data"] == 7
        assert v15["gaps_total"] > 0
        with conn() as c:
            exfil = c.execute("SELECT COALESCE(SUM(open_exfil_alerts), 0) FROM k_insider_threat_program_units").fetchone()[0]
            dsar = c.execute("SELECT COALESCE(SUM(overdue_dsar_count), 0) FROM k_privacy_dsar_breach_programs").fetchone()[0]
            vulns = c.execute("SELECT COALESCE(SUM(overdue_crit_high_vulns), 0) FROM k_vdp_pentest_programs").fetchone()[0]
            changes = c.execute("SELECT COALESCE(SUM(unapproved_prod_changes), 0) FROM k_itgc_change_cab_systems").fetchone()[0]
            cves = c.execute("SELECT COALESCE(SUM(open_crit_high_sca_cves), 0) FROM k_ssdf_slsa_release_pipelines").fetchone()[0]
            tail = c.execute("SELECT COUNT(*) FROM k_physical_facility_pe_sites WHERE open_tailgate_findings > 0").fetchone()[0]
            rto = c.execute("SELECT COUNT(*) FROM k_dr_failover_rto_rpo_tiers WHERE actual_rto_minutes > target_rto_minutes").fetchone()[0]
        assert v15["insider_threat_dlp"]["open_exfil_alerts"] == exfil
        assert v15["privacy_dsar_breach"]["overdue_dsars"] == dsar
        assert v15["vdp_pentest_sla"]["overdue_crit_high_vulns"] == vulns
        assert v15["itgc_change_cab"]["unapproved_prod_changes"] == changes
        assert v15["ssdf_slsa_sbom"]["open_crit_high_sca_cves"] == cves
        assert v15["physical_facility_pe"]["tailgate_gap_count"] == tail
        assert v15["dr_failover_rto_rpo"]["rto_sla_breach_count"] == rto
    finally:
        _restore(saved)


def test_gap_rows_are_counted_per_v15_assurance_domain(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_physical_facility_pe_sites", {"org_id": 1, "site_code": "V15-P", "site_name": "V15 site",
                                                 "badge_mfa_server_room": 0, "cctv_retention_days": 14,
                                                 "open_tailgate_findings": 2})
        _insert("k_insider_threat_program_units", {"org_id": 1, "unit_code": "V15-I", "unit_name": "V15 unit",
                                                   "uam_ueba_active": 0, "dlp_usb_egress_blocked": 0,
                                                   "open_exfil_alerts": 3})
        _insert("k_privacy_dsar_breach_programs", {"org_id": 1, "program_code": "V15-R", "program_name": "V15 program",
                                                   "overdue_dsar_count": 4, "open_regulator_inquiries": 2,
                                                   "scc_tia_signed": 0})
        _insert("k_vdp_pentest_programs", {"org_id": 1, "program_code": "V15-V", "program_name": "V15 vdp",
                                           "security_txt_rfc9116_valid": 0, "safe_harbor_published": 0,
                                           "overdue_crit_high_vulns": 5})
        _insert("k_itgc_change_cab_systems", {"org_id": 1, "system_code": "V15-C", "system_name": "V15 system",
                                              "dev_prod_sod_enforced": 0, "unapproved_prod_changes": 6})
        _insert("k_ssdf_slsa_release_pipelines", {"org_id": 1, "pipeline_code": "V15-S", "pipeline_name": "V15 pipeline",
                                                  "sbom_cyclonedx_spdx_archived": 0, "artifact_signing_enforced": 0,
                                                  "open_crit_high_sca_cves": 7})
        _insert("k_dr_failover_rto_rpo_tiers", {"org_id": 1, "tier_code": "V15-D", "tier_name": "V15 tier",
                                                "immutable_airgap_vault": 0, "target_rto_minutes": 60,
                                                "actual_rto_minutes": 120, "target_rpo_minutes": 15,
                                                "actual_rpo_minutes": 45})
        v15 = _v15(client)
        for key in V15_KEYS:
            assert v15[key]["record_count"] == 1, key
        ph = v15["physical_facility_pe"]
        assert ph["total_sites"] == 1 and ph["tailgate_gap_count"] == 1
        assert ph["badge_mfa_gap_count"] == 1 and ph["cctv_retention_gap_count"] == 1
        it = v15["insider_threat_dlp"]
        assert it["total_units"] == 1 and it["open_exfil_alerts"] == 3
        assert it["uam_ueba_gap_count"] == 1 and it["dlp_egress_gap_count"] == 1
        pr = v15["privacy_dsar_breach"]
        assert pr["overdue_dsars"] == 4 and pr["open_regulator_inquiries"] == 2 and pr["scc_tia_gap_count"] == 1
        vd = v15["vdp_pentest_sla"]
        assert vd["overdue_crit_high_vulns"] == 5 and vd["security_txt_gap_count"] == 1
        assert vd["safe_harbor_gap_count"] == 1
        ig = v15["itgc_change_cab"]
        assert ig["unapproved_prod_changes"] == 6 and ig["sod_gap_count"] == 1
        ss = v15["ssdf_slsa_sbom"]
        assert ss["open_crit_high_sca_cves"] == 7 and ss["signing_gap_count"] == 1 and ss["sbom_gap_count"] == 1
        df = v15["dr_failover_rto_rpo"]
        assert df["total_tiers"] == 1 and df["rto_sla_breach_count"] == 1 and df["rpo_sla_breach_count"] == 1
        assert df["immutable_vault_gap_count"] == 1
        assert v15["total_records"] == 7
        assert v15["gaps_total"] == sum(v15[k]["gaps"] for k in V15_KEYS)
    finally:
        _restore(saved)


def test_clean_rows_report_no_v15_gaps(client):
    saved = _snapshot()
    try:
        _drop_all()
        _seed_demo()
        _clear_all()
        _insert("k_physical_facility_pe_sites", {"org_id": 1, "site_code": "V15-OK", "site_name": "V15 clean site",
                                                 "badge_mfa_server_room": 1, "cctv_retention_days": 120,
                                                 "visitor_escort_log_verified": 1, "open_tailgate_findings": 0})
        _insert("k_dr_failover_rto_rpo_tiers", {"org_id": 1, "tier_code": "V15-OK", "tier_name": "V15 clean tier",
                                                "immutable_airgap_vault": 1, "target_rto_minutes": 60,
                                                "actual_rto_minutes": 30, "target_rpo_minutes": 15,
                                                "actual_rpo_minutes": 10})
        v15 = _v15(client)
        assert v15["physical_facility_pe"]["gaps"] == 0
        assert v15["dr_failover_rto_rpo"]["gaps"] == 0
        assert v15["total_records"] == 2 and v15["domains_with_data"] == 2
    finally:
        _restore(saved)


def test_empty_v15_tables_return_zero(client):
    saved = _snapshot()
    try:
        _seed_demo()
        _clear_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v15 = r.json()["v15_enterprise_assurance_rollups"]
        for key in V15_KEYS:
            assert v15[key]["record_count"] == 0, key
            assert v15[key]["table_present"] is True, key
            assert v15[key]["gaps"] == 0, key
        for k in ("total_records", "total_v15_tracked_records", "domains_with_data", "gaps_total",
                  "open_exfil_alerts", "overdue_dsars", "overdue_crit_high_vulns",
                  "unapproved_prod_changes", "open_crit_high_sca_cves"):
            assert v15[k] == 0, k
        assert r.json()["total_v15_tracked_records"] == 0
        assert v15["domains_audited"] == 7
    finally:
        _restore(saved)


def test_missing_v15_tables_return_zero_without_crash(client):
    saved = _snapshot()
    try:
        _drop_all()
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v15 = r.json()["v15_enterprise_assurance_rollups"]
        for key in V15_KEYS:
            assert v15[key]["record_count"] == 0, key
            assert v15[key]["table_present"] is False, key
        assert v15["total_records"] == 0
        assert v15["tables_present_count"] == 0
        md = client.get(URL, params={"format": "md"})
        assert md.status_code == 200
        assert "Enterprise Assurance & Resilience Rollups (v15" in md.text
        assert "not yet provisioned" in md.text
    finally:
        _restore(saved)


def test_markdown_includes_v15_assurance_section(client):
    saved = _snapshot()
    try:
        _seed_demo()
        r = client.get(URL, params={"format": "md"})
        assert r.status_code == 200
        assert "markdown" in r.headers.get("content-type", "")
        text = r.text
        for needle in ("Certification Pack v15 Milestone:", "17.5.0-beta.1",
                       "Enterprise Assurance & Resilience Rollups (v15", "470+ Combined Posture Domains & Pillars",
                       "Certification Pack v14 Milestone:", "16.5.0-beta.1", "Total v15 tracked records",
                       "Enterprise assurance domains audited (v15)", "k_dr_failover_rto_rpo_tiers",
                       "k_physical_facility_pe_sites"):
            assert needle in text, needle
    finally:
        _restore(saved)


def test_openapi_spec_registers_v15_fields():
    entry = apispec.PUBLIC[("GET", URL)]
    assert "v15" in entry["summary"] and "17.5.0-beta.1" in entry["summary"]
    assert "v14" in entry["summary"]
    assert entry["scope"] == "compliance:read"
    src = pathlib.Path(apispec.__file__).read_text()
    assert '"v15_milestone": True' in src and '"v15_enterprise_assurance_rollups": True' in src
    assert '"v14_milestone": True' in src and '"v14_enterprise_governance_rollups": True' in src
    spec = (ROOT / "docs" / "api" / "openapi-v1.json").read_text()
    assert "v15 milestone" in spec and "17.5.0-beta.1" in spec
    readme = (ROOT / "docs" / "api" / "README.md").read_text()
    assert "v15_milestone" in readme and "v15_enterprise_assurance_rollups" in readme


def test_buyer_docs_reflect_v15_assurance_and_are_scrubbed():
    scrub = _scrub()
    for rel in BUYER_DOCS:
        p = ROOT / rel
        assert p.exists(), rel
        text = p.read_text()
        assert "17.5.0-beta.1" in text, rel
        assert "470+ Combined Posture Domains & Pillars" in text, rel
        assert "Certification Pack v15" in text, rel
        low = text.lower()
        for needle in ("physical facility", "insider threat", "privacy dsar", "pentest sla", "itgc",
                       "ssdf", "dr failover", "public mmit demo host"):
            assert needle in low, (rel, needle)
        assert "16.5.0-beta.1" in text, rel
        assert not scrub.find_terms(text), rel
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_modified_sources_scrub_clean_and_use_static_sql():
    scrub = _scrub()
    for rel in ("app/p4/exec_scorecard.py", "app/p4/apispec.py", "docs/api/README.md", "docs/api/openapi-v1.json",
                "tests/test_v1730_cert_pack_v15_assurance_rollup.py"):
        text = (ROOT / rel).read_text()
        assert not scrub.find_terms(text), rel
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    for t in V15_TABLES:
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
