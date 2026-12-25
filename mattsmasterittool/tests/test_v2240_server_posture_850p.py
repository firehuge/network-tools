"""Tests for 850-Pillar / 950-Combined Enterprise Server Posture Landmark Wave (Pillars 826-850)."""
import os
from fastapi.testclient import TestClient


K850_PILLARS = [
    ("server_k_ma_cyber_diligence_targets", "/api/v1/compliance/server-k-ma-cyber-diligence-targets-audit"),
    ("server_k_ma_novation_legal_holds", "/api/v1/compliance/server-k-ma-novation-legal-holds-audit"),
    ("server_k_mods", "/api/v1/compliance/server-k-mods-audit"),
    ("server_k_nara_foia_record_schedules", "/api/v1/compliance/server-k-nara-foia-record-schedules-audit"),
    ("server_k_ndaa_889_fasc_vendors", "/api/v1/compliance/server-k-ndaa-889-fasc-vendors-audit"),
    ("server_k_nerc_cip_bes_systems", "/api/v1/compliance/server-k-nerc-cip-bes-systems-audit"),
    ("server_k_nhi_secret_vault_domains", "/api/v1/compliance/server-k-nhi-secret-vault-domains-audit"),
    ("server_k_nis2_ukcaf_entities", "/api/v1/compliance/server-k-nis2-ukcaf-entities-audit"),
    ("server_k_nispom_fcl_facilities", "/api/v1/compliance/server-k-nispom-fcl-facilities-audit"),
    ("server_k_nispom_fcl_foci_facilities", "/api/v1/compliance/server-k-nispom-fcl-foci-facilities-audit"),
    ("server_k_options", "/api/v1/compliance/server-k-options-audit"),
    ("server_k_ot_ics_iec62443_zones", "/api/v1/compliance/server-k-ot-ics-iec62443-zones-audit"),
    ("server_k_ot_ics_purdue_zones", "/api/v1/compliance/server-k-ot-ics-purdue-zones-audit"),
    ("server_k_past_perf", "/api/v1/compliance/server-k-past-perf-audit"),
    ("server_k_pci_dss_v4_environments", "/api/v1/compliance/server-k-pci-dss-v4-environments-audit"),
    ("server_k_pci_v4_cde_enclaves", "/api/v1/compliance/server-k-pci-v4-cde-enclaves-audit"),
    ("server_k_physical_facility_pe_sites", "/api/v1/compliance/server-k-physical-facility-pe-sites-audit"),
    ("server_k_pki_kms_hsm_keystores", "/api/v1/compliance/server-k-pki-kms-hsm-keystores-audit"),
    ("server_k_privacy_data_systems", "/api/v1/compliance/server-k-privacy-data-systems-audit"),
    ("server_k_privacy_dsar_breach_programs", "/api/v1/compliance/server-k-privacy-dsar-breach-programs-audit"),
    ("server_k_privacy_ropa_dsar_systems", "/api/v1/compliance/server-k-privacy-ropa-dsar-systems-audit"),
    ("server_k_ransomware_cleanroom_vaults", "/api/v1/compliance/server-k-ransomware-cleanroom-vaults-audit"),
    ("server_k_saas_sspm_tenants", "/api/v1/compliance/server-k-saas-sspm-tenants-audit"),
    ("server_k_sam_license_entitlements", "/api/v1/compliance/server-k-sam-license-entitlements-audit"),
    ("server_k_sb_subcontracting_plans", "/api/v1/compliance/server-k-sb-subcontracting-plans-audit"),
]


def test_v2240_server_posture_850p(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_850p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        for key, path in K850_PILLARS:
            r = client.get(path)
            assert r.status_code == 200, f"{path}: {r.status_code} {r.text}"
            body = r.json()
            assert body["pillar"] == key
            assert 0 <= body["score"] <= 100
            assert "findings_count" in body["summary"]
            rm = client.get(f"{path}?format=md")
            assert rm.status_code == 200
            assert "#" in rm.text

        rep = grc.audit_enterprise_server_posture(top_n=10)
        assert len(rep["pillars"]) == 1200
        pkeys = {p["key"] for p in rep["pillars"]}
        for key, _ in K850_PILLARS:
            assert key in pkeys
