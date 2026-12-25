"""Tests for 800-Pillar / 900-Combined Enterprise Server Posture Landmark Milestone (Pillars 781-800)."""
import os
from fastapi.testclient import TestClient


K800_PILLARS = [
    ("server_k_alerts", "/api/v1/compliance/server-k-alerts-audit"),
    ("server_k_burn", "/api/v1/compliance/server-k-burn-audit"),
    ("server_k_cas_ics_filings", "/api/v1/compliance/server-k-cas-ics-filings-audit"),
    ("server_k_clause_text", "/api/v1/compliance/server-k-clause-text-audit"),
    ("server_k_clauses", "/api/v1/compliance/server-k-clauses-audit"),
    ("server_k_clins", "/api/v1/compliance/server-k-clins-audit"),
    ("server_k_contract_clauses", "/api/v1/compliance/server-k-contract-clauses-audit"),
    ("server_k_contract_closeout_pkg", "/api/v1/compliance/server-k-contract-closeout-pkg-audit"),
    ("server_k_cpars", "/api/v1/compliance/server-k-cpars-audit"),
    ("server_k_ecfr_parts", "/api/v1/compliance/server-k-ecfr-parts-audit"),
    ("server_k_ecfr_titles", "/api/v1/compliance/server-k-ecfr-titles-audit"),
    ("server_k_email_dmarc_phishing_domains", "/api/v1/compliance/server-k-email-dmarc-phishing-domains-audit"),
    ("server_k_endpoint_edr_mdm_fleets", "/api/v1/compliance/server-k-endpoint-edr-mdm-fleets-audit"),
    ("server_k_esg_csrd_it_facilities", "/api/v1/compliance/server-k-esg-csrd-it-facilities-audit"),
    ("server_k_esg_sustainability_records", "/api/v1/compliance/server-k-esg-sustainability-records-audit"),
    ("server_k_ethics_compliance_controls", "/api/v1/compliance/server-k-ethics-compliance-controls-audit"),
    ("server_k_eu_ai_act_systems", "/api/v1/compliance/server-k-eu-ai-act-systems-audit"),
    ("server_k_evm", "/api/v1/compliance/server-k-evm-audit"),
    ("server_k_export_foci_controls", "/api/v1/compliance/server-k-export-foci-controls-audit"),
    ("server_k_fda_21cfr11_gxp_systems", "/api/v1/compliance/server-k-fda-21cfr11-gxp-systems-audit"),
]


def test_v2220_server_posture_800p_landmark(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_800p.db"

    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        for key, path in K800_PILLARS:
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
        assert len(rep["pillars"]) == 1050
        pkeys = {p["key"] for p in rep["pillars"]}
        for key, _ in K800_PILLARS:
            assert key in pkeys
