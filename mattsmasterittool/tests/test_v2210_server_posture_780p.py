"""Tests for 780-Pillar / 880-Combined Enterprise k_* Server Posture Milestone (Pillars 761-780)."""
import os
from fastapi.testclient import TestClient


K780_PILLARS = [
    ("server_k_ai_governance_systems", "/api/v1/compliance/server-k-ai-governance-systems-audit"),
    ("server_k_ai_rmf_iso42001_systems", "/api/v1/compliance/server-k-ai-rmf-iso42001-systems-audit"),
    ("server_k_api_security_owasp_gateways", "/api/v1/compliance/server-k-api-security-owasp-gateways-audit"),
    ("server_k_bcp_coop_plans", "/api/v1/compliance/server-k-bcp-coop-plans-audit"),
    ("server_k_circia_tsa_ci_entities", "/api/v1/compliance/server-k-circia-tsa-ci-entities-audit"),
    ("server_k_cjis_irs1075_stateramp_enclaves", "/api/v1/compliance/server-k-cjis-irs1075-stateramp-enclaves-audit"),
    ("server_k_cloud_cspm_accounts", "/api/v1/compliance/server-k-cloud-cspm-accounts-audit"),
    ("server_k_cloud_exit_portability_plans", "/api/v1/compliance/server-k-cloud-exit-portability-plans-audit"),
    ("server_k_cloud_iam_federation_accounts", "/api/v1/compliance/server-k-cloud-iam-federation-accounts-audit"),
    ("server_k_cmmc_cui_enclaves", "/api/v1/compliance/server-k-cmmc-cui-enclaves-audit"),
    ("server_k_cmmc_sprs_enclaves", "/api/v1/compliance/server-k-cmmc-sprs-enclaves-audit"),
    ("server_k_cscrm_hardware_lots", "/api/v1/compliance/server-k-cscrm-hardware-lots-audit"),
    ("server_k_cyber_incident_reports", "/api/v1/compliance/server-k-cyber-incident-reports-audit"),
    ("server_k_cyber_insurance_policies", "/api/v1/compliance/server-k-cyber-insurance-policies-audit"),
    ("server_k_data_residency_sovereign_zones", "/api/v1/compliance/server-k-data-residency-sovereign-zones-audit"),
    ("server_k_db_security_tde_clusters", "/api/v1/compliance/server-k-db-security-tde-clusters-audit"),
    ("server_k_dcaa_timekeeping_audits", "/api/v1/compliance/server-k-dcaa-timekeeping-audits-audit"),
    ("server_k_dora_ict_resilience_services", "/api/v1/compliance/server-k-dora-ict-resilience-services-audit"),
    ("server_k_dora_ict_tp_arrangements", "/api/v1/compliance/server-k-dora-ict-tp-arrangements-audit"),
    ("server_k_dr_failover_rto_rpo_tiers", "/api/v1/compliance/server-k-dr-failover-rto-rpo-tiers-audit"),
]


def test_v2210_server_posture_780p_k_infra(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_780p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        for key, path in K780_PILLARS:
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
        assert len(rep["pillars"]) == 1125
        pkeys = {p["key"] for p in rep["pillars"]}
        for key, _ in K780_PILLARS:
            assert key in pkeys
