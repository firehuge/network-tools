"""Tests for 825-Pillar / 925-Combined Enterprise Server Posture Wave (Pillars 801-825)."""
import os
from fastapi.testclient import TestClient


K825_PILLARS = [
    ("server_k_fedramp_conmon_packages", "/api/v1/compliance/server-k-fedramp-conmon-packages-audit"),
    ("server_k_fedreg_rules", "/api/v1/compliance/server-k-fedreg-rules-audit"),
    ("server_k_ferpa_coppa_edtech_dsas", "/api/v1/compliance/server-k-ferpa-coppa-edtech-dsas-audit"),
    ("server_k_finops_cloud_budgets", "/api/v1/compliance/server-k-finops-cloud-budgets-audit"),
    ("server_k_finops_focus_cloud_accounts", "/api/v1/compliance/server-k-finops-focus-cloud-accounts-audit"),
    ("server_k_gdpr_cpra_privacy_programs", "/api/v1/compliance/server-k-gdpr-cpra-privacy-programs-audit"),
    ("server_k_genai_llm_deployments", "/api/v1/compliance/server-k-genai-llm-deployments-audit"),
    ("server_k_gfp_property", "/api/v1/compliance/server-k-gfp-property-audit"),
    ("server_k_glba_nydfs500_programs", "/api/v1/compliance/server-k-glba-nydfs500-programs-audit"),
    ("server_k_gsa_prc_pricing_schedules", "/api/v1/compliance/server-k-gsa-prc-pricing-schedules-audit"),
    ("server_k_hipaa_baa_ephi_systems", "/api/v1/compliance/server-k-hipaa-baa-ephi-systems-audit"),
    ("server_k_hipaa_ephi_systems", "/api/v1/compliance/server-k-hipaa-ephi-systems-audit"),
    ("server_k_iam_jml_access_reviews", "/api/v1/compliance/server-k-iam-jml-access-reviews-audit"),
    ("server_k_insider_threat_program_units", "/api/v1/compliance/server-k-insider-threat-program-units-audit"),
    ("server_k_insider_threat_programs", "/api/v1/compliance/server-k-insider-threat-programs-audit"),
    ("server_k_iot_edge_device_fleets", "/api/v1/compliance/server-k-iot-edge-device-fleets-audit"),
    ("server_k_ip_data_rights", "/api/v1/compliance/server-k-ip-data-rights-audit"),
    ("server_k_iso22301_bcms_services", "/api/v1/compliance/server-k-iso22301-bcms-services-audit"),
    ("server_k_iso27001_isms_scopes", "/api/v1/compliance/server-k-iso27001-isms-scopes-audit"),
    ("server_k_iso27001_soc2_isms_programs", "/api/v1/compliance/server-k-iso27001-soc2-isms-programs-audit"),
    ("server_k_itar_ear_export_programs", "/api/v1/compliance/server-k-itar-ear-export-programs-audit"),
    ("server_k_itgc_change_cab_systems", "/api/v1/compliance/server-k-itgc-change-cab-systems-audit"),
    ("server_k_k8s_nsa_cisa_clusters", "/api/v1/compliance/server-k-k8s-nsa-cisa-clusters-audit"),
    ("server_k_labor_clearance_roster", "/api/v1/compliance/server-k-labor-clearance-roster-audit"),
    ("server_k_legal_hold_matters", "/api/v1/compliance/server-k-legal-hold-matters-audit"),
]


def test_v2230_server_posture_825p(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_825p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        for key, path in K825_PILLARS:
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
        for key, _ in K825_PILLARS:
            assert key in pkeys
