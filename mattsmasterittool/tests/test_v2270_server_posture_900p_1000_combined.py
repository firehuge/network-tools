"""Tests for 900-Pillar Server / 1,000-COMBINED Historic Enterprise Posture Landmark (Pillars 877-900)."""
import os
from fastapi.testclient import TestClient


XDOM900_PILLARS = [
    ("server_xdom_zero_trust_identity_device_parity", "/api/v1/compliance/server-xdom-zero-trust-identity-device-parity-audit"),
    ("server_xdom_ransomware_dr_immutable_parity", "/api/v1/compliance/server-xdom-ransomware-dr-immutable-parity-audit"),
    ("server_xdom_cloud_sovereign_cspm_residency", "/api/v1/compliance/server-xdom-cloud-sovereign-cspm-residency-audit"),
    ("server_xdom_ai_genai_euai_governance", "/api/v1/compliance/server-xdom-ai-genai-euai-governance-audit"),
    ("server_xdom_ot_ics_purdue_nerc_airgap", "/api/v1/compliance/server-xdom-ot-ics-purdue-nerc-airgap-audit"),
    ("server_xdom_supply_chain_ssdf_sbom_ndaa889", "/api/v1/compliance/server-xdom-supply-chain-ssdf-sbom-ndaa889-audit"),
    ("server_xdom_pki_kms_hsm_db_tde_crypto", "/api/v1/compliance/server-xdom-pki-kms-hsm-db-tde-crypto-audit"),
    ("server_xdom_iam_nhi_saas_privilege_hygiene", "/api/v1/compliance/server-xdom-iam-nhi-saas-privilege-hygiene-audit"),
    ("server_xdom_federal_fedramp_cmmc_nispom", "/api/v1/compliance/server-xdom-federal-fedramp-cmmc-nispom-audit"),
    ("server_xdom_financial_sox_pci_glba_swift", "/api/v1/compliance/server-xdom-financial-sox-pci-glba-swift-audit"),
    ("server_xdom_privacy_gdpr_hipaa_ferpa_dsar", "/api/v1/compliance/server-xdom-privacy-gdpr-hipaa-ferpa-dsar-audit"),
    ("server_xdom_eu_dora_nis2_ict_resilience", "/api/v1/compliance/server-xdom-eu-dora-nis2-ict-resilience-audit"),
    ("server_xdom_k8s_api_email_perimeter_defense", "/api/v1/compliance/server-xdom-k8s-api-email-perimeter-defense-audit"),
    ("server_xdom_soc_siem_vdp_incident_readiness", "/api/v1/compliance/server-xdom-soc-siem-vdp-incident-readiness-audit"),
    ("server_xdom_tprm_fourth_party_concentration", "/api/v1/compliance/server-xdom-tprm-fourth-party-concentration-audit"),
    ("server_xdom_finops_sam_techdebt_efficiency", "/api/v1/compliance/server-xdom-finops-sam-techdebt-efficiency-audit"),
    ("server_xdom_insider_threat_dlp_physical_pe", "/api/v1/compliance/server-xdom-insider-threat-dlp-physical-pe-audit"),
    ("server_xdom_iso27001_iso22301_soc2_assurance", "/api/v1/compliance/server-xdom-iso27001-iso22301-soc2-assurance-audit"),
    ("server_xdom_export_itar_foci_cui_isolation", "/api/v1/compliance/server-xdom-export-itar-foci-cui-isolation-audit"),
    ("server_xdom_legal_hold_nara_foia_spoliation", "/api/v1/compliance/server-xdom-legal-hold-nara-foia-spoliation-audit"),
    ("server_xdom_board_sec8k_insurance_warranty", "/api/v1/compliance/server-xdom-board-sec8k-insurance-warranty-audit"),
    ("server_xdom_iot_edge_endpoint_fleet_hygiene", "/api/v1/compliance/server-xdom-iot-edge-endpoint-fleet-hygiene-audit"),
    ("server_xdom_esg_csrd_workforce8140_ethics", "/api/v1/compliance/server-xdom-esg-csrd-workforce8140-ethics-audit"),
    ("server_xdom_1000_combined_executive_meta_rollup", "/api/v1/compliance/server-xdom-1000-combined-executive-meta-rollup-audit"),
]


def test_v2270_server_posture_900p_1000_combined(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_900p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        for key, path in XDOM900_PILLARS:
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
        assert len(rep["pillars"]) == 1250
        pkeys = {p["key"] for p in rep["pillars"]}
        for key, _ in XDOM900_PILLARS:
            assert key in pkeys
