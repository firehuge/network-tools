"""Tests for 876-Pillar / 976-Combined 100% ALL-TABLES Enterprise Server Posture Completion (Pillars 851-876)."""
import os
from fastapi.testclient import TestClient


K876_PILLARS = [
    ("server_k_sbom_software_attestations", "/api/v1/compliance/server-k-sbom-software-attestations-audit"),
    ("server_k_scrm_subcontractor_flowdowns", "/api/v1/compliance/server-k-scrm-subcontractor-flowdowns-audit"),
    ("server_k_sec_awareness_board_programs", "/api/v1/compliance/server-k-sec-awareness-board-programs-audit"),
    ("server_k_sec_cyber_disclosure_programs", "/api/v1/compliance/server-k-sec-cyber-disclosure-programs-audit"),
    ("server_k_section508_vpat_products", "/api/v1/compliance/server-k-section508-vpat-products-audit"),
    ("server_k_soc2_type2_reports", "/api/v1/compliance/server-k-soc2-type2-reports-audit"),
    ("server_k_soc_siem_m2131_programs", "/api/v1/compliance/server-k-soc-siem-m2131-programs-audit"),
    ("server_k_sovereign_cloud_enclaves", "/api/v1/compliance/server-k-sovereign-cloud-enclaves-audit"),
    ("server_k_sox_itgc_financial_apps", "/api/v1/compliance/server-k-sox-itgc-financial-apps-audit"),
    ("server_k_sox_itgc_systems", "/api/v1/compliance/server-k-sox-itgc-systems-audit"),
    ("server_k_ssdf_eo14028_attestations", "/api/v1/compliance/server-k-ssdf-eo14028-attestations-audit"),
    ("server_k_ssdf_slsa_release_pipelines", "/api/v1/compliance/server-k-ssdf-slsa-release-pipelines-audit"),
    ("server_k_subs", "/api/v1/compliance/server-k-subs-audit"),
    ("server_k_supply_origin_889", "/api/v1/compliance/server-k-supply-origin-889-audit"),
    ("server_k_swift_cscf_payment_entities", "/api/v1/compliance/server-k-swift-cscf-payment-entities-audit"),
    ("server_k_tech_debt_modernization_apps", "/api/v1/compliance/server-k-tech-debt-modernization-apps-audit"),
    ("server_k_tisax_vda_csms_suppliers", "/api/v1/compliance/server-k-tisax-vda-csms-suppliers-audit"),
    ("server_k_tprm_vendor_risk_assessments", "/api/v1/compliance/server-k-tprm-vendor-risk-assessments-audit"),
    ("server_k_transition", "/api/v1/compliance/server-k-transition-audit"),
    ("server_k_vdp_pentest_programs", "/api/v1/compliance/server-k-vdp-pentest-programs-audit"),
    ("server_k_vendor_tprm_assessments", "/api/v1/compliance/server-k-vendor-tprm-assessments-audit"),
    ("server_k_workforce_8140_assignments", "/api/v1/compliance/server-k-workforce-8140-assignments-audit"),
    ("server_k_zero_trust_governance_programs", "/api/v1/compliance/server-k-zero-trust-governance-programs-audit"),
    ("server_k_zero_trust_ztmm_domains", "/api/v1/compliance/server-k-zero-trust-ztmm-domains-audit"),
    ("server_k_zta_cisa_ztmm_enclaves", "/api/v1/compliance/server-k-zta-cisa-ztmm-enclaves-audit"),
    ("server_k_ztmm_dod_m2209_programs", "/api/v1/compliance/server-k-ztmm-dod-m2209-programs-audit"),
]


def test_v2260_server_posture_876p_all_k(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_876p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        for key, path in K876_PILLARS:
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
        assert len(rep["pillars"]) == 1175
        pkeys = {p["key"] for p in rep["pillars"]}
        for key, _ in K876_PILLARS:
            assert key in pkeys
