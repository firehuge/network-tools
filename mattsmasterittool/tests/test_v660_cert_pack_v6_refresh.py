"""Tests for the 6.5.0-beta.1 v6 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v660_"))

import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

ROOT = pathlib.Path(__file__).resolve().parents[1]
URL = "/api/v1/exec/enterprise-certification-pack"
PILLAR_IDS = [
    "govcon_financial_dcaa", "dcma_business_systems_property", "sba_small_business", "capture_proposal_protest",
    "cyber_cmmc_nist", "network_zero_trust_edge", "resilience_dr_incident_sla", "enterprise_tco_board_governance",
]
V6_ENDPOINTS = [
    "GET /api/v1/contracts/ma-novation-legal-hold-audit",
    "GET /api/v1/contracts/esg-sustainability-audit",
    "GET /api/v1/contracts/sam-license-trueup-audit",
    "GET /api/v1/contracts/cyber-insurance-liability-audit",
    "GET /api/v1/contracts/sbom-eo14028-assurance-audit",
    "GET /api/v1/contracts/nispom-fcl-physical-audit",
    "GET /api/v1/contracts/insider-threat-vetting-audit",
]
V6_TABLES = (
    "k_ma_novation_legal_holds", "k_esg_sustainability_records", "k_sam_license_entitlements",
    "k_cyber_insurance_policies", "k_sbom_software_attestations", "k_nispom_fcl_facilities",
    "k_insider_threat_programs",
)
RECORD_KEYS = (
    "ma_novation_matters", "esg_programs", "sam_entitlements", "cyber_insurance_policies",
    "sbom_artifacts", "nispom_facilities", "insider_threat_programs",
)
GAP_KEYS = (
    "ma_novation_legal_hold_gaps", "esg_gaps", "sam_gaps", "cyber_insurance_gaps",
    "sbom_gaps", "nispom_gaps", "insider_threat_gaps",
)
INSERTS = (
    "INSERT INTO k_ma_novation_legal_holds(matter_code, matter_name, matter_type, novation_pkg_complete, "
    "co_consent_status, oci_firewall_verified, legal_hold_issued, custodians_total, custodians_acked, "
    "auto_delete_suspended, spoliation_risk_flag) "
    "VALUES('V660-MA-1', 'V6 novation matter', 'FAR_42_1204_NOVATION', 0, 'pending', 0, 1, 4, 1, 0, 1)",
    "INSERT INTO k_esg_sustainability_records(program_code, program_name, scope1_tco2e, scope2_tco2e, scope3_tco2e, "
    "scope3_tracked, emission_target_tco2e, epeat_compliant_pct, far23_clause_applicable, third_party_assured, "
    "ewaste_certified_disposal) VALUES('V660-ESG-1', 'V6 ESG program', 100, 200, 50, 0, 300, 60, 1, 0, 0)",
    "INSERT INTO k_sam_license_entitlements(entitlement_code, vendor_name, entitled_units, deployed_units, "
    "active_90d_units, unit_annual_cost_usd, trueup_penalty_multiplier, vendor_audit_notice, copyleft_risk_flag, "
    "federal_esi_compliant, sbom_license_verified) VALUES('V660-SAM-1', 'V6 vendor', 100, 120, 40, 50, 1.25, 1, 1, 0, 0)",
    "INSERT INTO k_cyber_insurance_policies(policy_code, carrier_name, policy_tier, annual_premium_usd, "
    "aggregate_limit_usd, contractual_liability_cap_usd, mfa_warranty_met, edr_warranty_met, "
    "immutable_backup_warranty_met, war_exclusion_carveout_verified, far_52_228_5_coi_on_file, status) "
    "VALUES('V660-INS-1', 'V6 carrier', 'primary', 1000, 5000000, 9000000, 0, 1, 1, 0, 0, 'active')",
    "INSERT INTO k_sbom_software_attestations(artifact_code, product_name, vendor_name, release_version, "
    "component_count, kev_vuln_count, critical_cve_count, vex_statement_present, eo14028_attestation_signed, "
    "slsa_provenance_level, artifact_signature_verified, ssdf_poam_open_count) "
    "VALUES('V660-SBOM-1', 'V6 product', 'V6 vendor', '1.0', 250, 2, 1, 0, 0, 1, 0, 3)",
    "INSERT INTO k_nispom_fcl_facilities(facility_code, facility_name, cage_code, facility_type, clearance_level, "
    "fcl_status, fso_certified, kmp_vetted_complete, ul2050_alarm_certified, terminated_badge_overdue_count, "
    "unescorted_visitor_exceptions, nsa_epl_media_destruction_verified, annual_security_briefing_pct) "
    "VALUES('V660-NISPOM-1', 'V6 facility', '0V6XX', 'SCIF', 'TS', 'active', 0, 1, 1, 2, 0, 1, 80)",
    "INSERT INTO k_insider_threat_programs(program_code, unit_name, program_tier, itpso_appointed, "
    "total_cleared_or_priv_staff, cv_enrolled_count, pam_session_recorded_pct, breakglass_unreviewed_count, "
    "sead3_overdue_reports, offboarding_revocation_sla_breaches, dlp_high_alerts_open, annual_itp_training_pct) "
    "VALUES('V660-ITP-1', 'V6 unit', 'tier1', 0, 50, 30, 90, 1, 2, 1, 0, 95)",
)
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)
FORBIDDEN = (
    "mc" + "hugh", "192." + "168.", "mmit-demo.", "gd" + "it", "general dyn" + "amics", "boe" + "ing",
    "vi" + "ta", "virgin" + "ia", "at" + "os", "cs" + "ra", "rd" + "c", "ncm" + "mis", "emed" + "ny",
    "bs" + "oc", "nys" + "oh", "ny" + "hx", "firehuge-" + "cybpc",
)


@pytest.fixture(scope="module")
def client():
    """One app startup for the whole module keeps the file fast."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def _clear_v6_rows():
    with conn() as c:
        c.execute("DELETE FROM k_ma_novation_legal_holds WHERE matter_code LIKE 'V660-%'")
        c.execute("DELETE FROM k_esg_sustainability_records WHERE program_code LIKE 'V660-%'")
        c.execute("DELETE FROM k_sam_license_entitlements WHERE entitlement_code LIKE 'V660-%'")
        c.execute("DELETE FROM k_cyber_insurance_policies WHERE policy_code LIKE 'V660-%'")
        c.execute("DELETE FROM k_sbom_software_attestations WHERE artifact_code LIKE 'V660-%'")
        c.execute("DELETE FROM k_nispom_fcl_facilities WHERE facility_code LIKE 'V660-%'")
        c.execute("DELETE FROM k_insider_threat_programs WHERE program_code LIKE 'V660-%'")


def test_preserved_milestones_and_v6_fields(client):
    r = client.get(URL)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["suite_milestone"] == "2.0.0-beta.1"
    assert d["refresh_milestone"] == "3.0.0-beta.1"
    assert d["v5_milestone"] == "5.0.0-beta.1"
    assert d["v6_milestone"] == "6.5.0-beta.1"
    assert d["cert_pack_version"] == "v6"
    assert [p["id"] for p in d["pillars"]] == PILLAR_IDS
    assert d["summary"]["pillars_total"] == 8
    assert d["summary"]["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)
    assert d["v5_milestone_metrics"]["v5_milestone"] == "5.0.0-beta.1"
    v6 = d["v6_milestone_metrics"]
    assert v6["v6_milestone"] == "6.5.0-beta.1"
    assert v6["cert_pack_version"] == "v6"
    s = d["v6_summary"]
    assert s["v6_milestone"] == "6.5.0-beta.1" and s["cert_pack_version"] == "v6"
    assert len(s["governance_pillars"]) == 7
    assert s["governance_endpoints_in_catalog"] == 7
    assert s["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)
    for key in ("network_posture_domains", "server_posture_pillars", "combined_posture_domains_and_pillars",
                "governance_records_total", "governance_gaps_total"):
        assert s[key] == v6[key], key
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"


def test_dynamic_posture_counts_meet_v6_thresholds(client):
    d = client.get(URL).json()
    for block in (d["v6_milestone_metrics"], d["v6_summary"], d["v5_milestone_metrics"]):
        net, srv = block["network_posture_domains"], block["server_posture_pillars"]
        assert net >= 100, net
        assert srv >= 60, srv
        assert block["combined_posture_domains_and_pillars"] == net + srv
        assert block["combined_posture_domains_and_pillars"] >= 160
    assert d["v6_milestone_metrics"]["network_posture_domains"] == ES._network_posture_domains()
    assert d["v6_milestone_metrics"]["server_posture_pillars"] == ES._server_posture_pillars()


def test_v6_endpoints_in_attestation_catalog_live_and_unique():
    eps = [a["endpoint"] for a in ES.ATTESTATION_MANIFEST]
    assert len(eps) == len(set(eps))
    assert len(eps) >= 137
    for e in V6_ENDPOINTS:
        assert e in eps, e
        method, path = e.split(" ", 1)
        assert (method, path) in apispec.PUBLIC, e
    for e in ("GET /api/v1/contracts/finops-cloud-cost-audit", "GET /api/v1/contracts/bcp-coop-resilience-audit",
              "POST /api/v1/network/enterprise-posture/audit", "GET /api/v1/compliance/enterprise-server-posture"):
        assert e in eps, e
    for a in ES.ATTESTATION_MANIFEST:
        assert a["domain"] and a["frameworks"]


def test_live_v6_tables_feed_metrics(client):
    _clear_v6_rows()
    before = client.get(URL).json()["v6_milestone_metrics"]
    with conn() as c:
        for sql in INSERTS:
            c.execute(sql)
    try:
        after = client.get(URL).json()["v6_milestone_metrics"]
        md = client.get(URL, params={"format": "md"}).text
    finally:
        _clear_v6_rows()
    for key in RECORD_KEYS:
        assert after[key] == before[key] + 1, key
    for key in GAP_KEYS:
        assert after[key] >= before[key] + 1, key
    assert after["governance_records_total"] == before["governance_records_total"] + 7
    assert after["governance_gaps_total"] >= before["governance_gaps_total"] + 7
    assert after["ma_novation_packages_incomplete"] >= before["ma_novation_packages_incomplete"] + 1
    assert after["ma_spoliation_risk_matters"] >= before["ma_spoliation_risk_matters"] + 1
    assert after["ma_custodian_ack_gaps"] >= before["ma_custodian_ack_gaps"] + 1
    assert after["esg_scope3_untracked"] >= before["esg_scope3_untracked"] + 1
    assert after["esg_over_emission_target"] >= before["esg_over_emission_target"] + 1
    assert after["esg_far23_epeat_gaps"] >= before["esg_far23_epeat_gaps"] + 1
    assert after["sam_over_deployed_entitlements"] >= before["sam_over_deployed_entitlements"] + 1
    assert after["sam_trueup_exposure_usd"] >= before["sam_trueup_exposure_usd"] + 1250
    assert after["sam_shelfware_entitlements"] >= before["sam_shelfware_entitlements"] + 1
    assert after["sam_copyleft_risk_entitlements"] >= before["sam_copyleft_risk_entitlements"] + 1
    assert after["cyber_insurance_warranty_breaches"] >= before["cyber_insurance_warranty_breaches"] + 1
    assert after["cyber_insurance_liability_cap_exceeds_limit"] >= before["cyber_insurance_liability_cap_exceeds_limit"] + 1
    assert after["cyber_insurance_coi_missing"] >= before["cyber_insurance_coi_missing"] + 1
    assert after["sbom_kev_artifacts"] >= before["sbom_kev_artifacts"] + 1
    assert after["sbom_eo14028_unsigned"] >= before["sbom_eo14028_unsigned"] + 1
    assert after["sbom_components"] >= before["sbom_components"] + 250
    assert after["nispom_fso_uncertified"] >= before["nispom_fso_uncertified"] + 1
    assert after["nispom_terminated_badge_overdue_facilities"] >= before["nispom_terminated_badge_overdue_facilities"] + 1
    assert after["insider_threat_no_program_officer"] >= before["insider_threat_no_program_officer"] + 1
    assert after["insider_threat_cv_enrollment_gaps"] >= before["insider_threat_cv_enrollment_gaps"] + 1
    assert after["insider_threat_sead3_overdue"] >= before["insider_threat_sead3_overdue"] + 1
    assert len(after["domains"]) == 7
    for dom, key in zip(after["domains"], RECORD_KEYS):
        assert dom["records"] == after[key]
        assert dom["table"] in V6_TABLES
        assert dom["endpoint"] in V6_ENDPOINTS
    for t in V6_TABLES:
        assert f"`{t}`" in md, t


def test_empty_v6_tables_return_zero(client):
    _clear_v6_rows()
    saved_rows = {}
    with conn() as c:
        for t in V6_TABLES:
            saved_rows[t] = [dict(r) for r in c.execute("SELECT * FROM " + t).fetchall()]
            c.execute("DELETE FROM " + t)
    try:
        r = client.get(URL)
        assert r.status_code == 200, r.text
        v6 = r.json()["v6_milestone_metrics"]
        for key in RECORD_KEYS + GAP_KEYS:
            assert v6[key] == 0, key
        assert v6["governance_records_total"] == 0 and v6["governance_gaps_total"] == 0
        assert v6["combined_posture_domains_and_pillars"] >= 160
    finally:
        with conn() as c:
            for t, rows in saved_rows.items():
                for row in rows:
                    cols = list(row)
                    c.execute("INSERT INTO " + t + "(" + ", ".join(cols) + ") VALUES(" + ", ".join("?" for _ in cols) + ")",
                              [row[k] for k in cols])


def test_missing_v6_tables_return_zero(client):
    saved = {}
    with conn() as c:
        for t in V6_TABLES:
            row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
            saved[t] = row[0] if row else None
            c.execute("DROP TABLE IF EXISTS " + t)
    try:
        r = client.get(URL)
        assert r.status_code == 200, r.text
        d = r.json()
        v6 = d["v6_milestone_metrics"]
        for key in RECORD_KEYS + GAP_KEYS:
            assert v6[key] == 0, key
        assert d["v6_summary"]["governance_records_total"] == 0
        assert d["v5_milestone"] == "5.0.0-beta.1" and d["v6_milestone"] == "6.5.0-beta.1"
        assert client.get(URL, params={"format": "md"}).status_code == 200
    finally:
        with conn() as c:
            for t, sql in saved.items():
                if sql:
                    c.execute(sql)


def test_markdown_export_includes_v6_milestone(client):
    n = len(ES.ATTESTATION_MANIFEST)
    for fmt in ("md", "markdown"):
        r = client.get(URL, params={"format": fmt})
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/markdown")
        text = r.text
        assert "# MMIT 1.0.0-beta.1 Enterprise & GovCon Certification Pack" in text
        assert "**Certification Pack Refresh:** 3.0.0-beta.1" in text
        assert f"**Certification Pack v5 Milestone:** 5.0.0-beta.1 ({n} attestation endpoints)" in text
        assert f"**Certification Pack v6 Milestone:** 6.5.0-beta.1 ({n} attestation endpoints)" in text
        assert "## 5.0.0-beta.1 Milestone Live Metrics" in text
        assert "## 6.5.0-beta.1 Certification Pack v6 Enterprise & GovCon Compliance Pillars" in text
        assert "| Network & firewall posture index domains (live) |" in text
        assert "| Server & infrastructure posture index pillars (live) |" in text
        assert "| Combined enterprise security posture domains & pillars (live) |" in text
        for e in V6_ENDPOINTS:
            assert e in text, e
        for label in ("Novation", "ESG", "SAM", "Cyber Insurance", "SBOM", "NISPOM", "Insider Threat"):
            assert label in text, label
        assert "## Attestation Manifest" in text
        assert "## Executive Sign-Off" in text
        assert "c" + "ov" not in text.lower()


def test_buyer_docs_reflect_v6_and_are_scrubbed():
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("6.5.0-beta.1", "Certification Pack v6", "160", "Novation", "EPEAT", "True-Up",
                       "Cyber Insurance", "EO 14028", "NISPOM", "Insider Threat", "137"):
            assert needle in text, (rel, needle)
        low = text.lower()
        for bad in FORBIDDEN:
            assert bad not in low, (rel, bad)
        assert "c" + "ov" not in low, rel


def test_module_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{" not in src
    assert "sqlite3.OperationalError" in src
    for t in V6_TABLES:
        assert "FROM " + t in src
    tsrc = pathlib.Path(__file__).read_text()
    assert "c" + "ov" not in tsrc.lower().replace('"c" + "ov"', "")
