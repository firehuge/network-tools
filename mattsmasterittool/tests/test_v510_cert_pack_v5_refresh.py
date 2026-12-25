"""Tests for the 5.0.0-beta.1 v5 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import os
import pathlib
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v510_"))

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
LEGACY_KEYS = {
    "generated_at", "release_milestone", "org_label", "certification_score", "grade", "certification_tier",
    "summary", "pillars", "attestation_manifest", "frameworks", "blockers", "executive_next_actions",
    "suite_milestone", "govcon_suite_metrics", "refresh_milestone", "milestone_suite_metrics",
}
NEW_ENDPOINTS = [
    "GET /api/v1/contracts/vendor-tprm-soc2-audit",
    "POST /api/v1/network/cdn-edge-bot-shield/audit",
    "POST /api/v1/network/email-gateway-dmarc/audit",
    "POST /api/v1/network/dhcp-ipam-security/audit",
    "POST /api/v1/network/macsec-link-encryption/audit",
    "POST /api/v1/network/api-gateway-mtls/audit",
    "POST /api/v1/network/snmp-telemetry-security/audit",
    "GET /api/v1/compliance/mfa-passkey-session-audit",
    "GET /api/v1/compliance/ir-runbook-readiness-audit",
    "GET /api/v1/contracts/finops-cloud-cost-audit",
    "GET /api/v1/contracts/ai-governance-rmf-audit",
    "POST /api/v1/network/bgp-rpki-manrs/audit",
    "POST /api/v1/network/packet-broker-tap/audit",
    "POST /api/v1/network/sase-casb-dlp/audit",
    "POST /api/v1/network/ssl-vpn-edge/audit",
    "POST /api/v1/network/post-quantum-tls-vpn/audit",
    "POST /api/v1/network/zero-trust-segmentation-policy/audit",
    "POST /api/v1/network/igp-ospf-isis-security/audit",
    "POST /api/v1/network/wireguard-mesh-vpn/audit",
    "GET /api/v1/compliance/password-policy-hygiene-audit",
    "GET /api/v1/compliance/siem-syslog-forwarding-audit",
    "GET /api/v1/compliance/encryption-at-rest-audit",
    "GET /api/v1/compliance/ntp-time-sync-audit",
    "GET /api/v1/contracts/privacy-data-governance-audit",
    "GET /api/v1/contracts/bcp-coop-resilience-audit",
    "POST /api/v1/network/multicast-pim-igmp/audit",
    "POST /api/v1/network/netdevops-gitops-security/audit",
    "POST /api/v1/network/mpls-vrf-l3vpn/audit",
    "POST /api/v1/network/private-5g-gtp-firewall/audit",
    "POST /api/v1/network/anycast-gslb-resilience/audit",
    "POST /api/v1/network/sdn-fabric-controller/audit",
    "POST /api/v1/network/deception-honeypot/audit",
    "POST /api/v1/network/satellite-wan-security/audit",
    "GET /api/v1/compliance/agent-update-integrity-audit",
    "GET /api/v1/compliance/self-backup-resilience-audit",
    "GET /api/v1/compliance/kev-patch-sla-audit",
    "GET /api/v1/compliance/inbound-webhook-security-audit",
    "GET /api/v1/compliance/service-dependency-spof-audit",
    "GET /api/v1/compliance/ad-directory-hygiene-audit",
    "GET /api/v1/compliance/sso-federation-security-audit",
    "GET /api/v1/compliance/eol-lifecycle-risk-audit",
]
V5_TABLES = ("k_finops_cloud_budgets", "k_ai_governance_systems", "k_privacy_data_systems", "k_bcp_coop_plans")
BUYER_DOCS = (
    "docs/GOVCON-CAPTURE-TO-DELIVERY.md",
    "docs/EXECUTIVE-OVERVIEW.md",
    "docs/COMPETITIVE-BATTLECARD.md",
    "docs/TESTING-MATRIX.md",
)


@pytest.fixture(scope="module")
def client():
    """One app startup for the whole module keeps the file fast."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})
        with TestClient(fastapi_app) as cl:
            yield cl


def test_backward_compatible_shape_and_v5_milestone(client):
    cl = client
    r = cl.get(URL)
    assert r.status_code == 200, r.text
    d = r.json()
    assert LEGACY_KEYS <= set(d)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["suite_milestone"] == "2.0.0-beta.1"
    assert d["refresh_milestone"] == "3.0.0-beta.1"
    assert d["v5_milestone"] == "5.0.0-beta.1"
    assert [p["id"] for p in d["pillars"]] == PILLAR_IDS
    assert d["summary"]["pillars_total"] == 8
    assert d["summary"]["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)
    v5 = d["v5_milestone_metrics"]
    assert v5["v5_milestone"] == "5.0.0-beta.1"
    assert v5["network_posture_domains"] >= 60
    assert v5["server_posture_pillars"] >= 40
    assert v5["combined_posture_domains_and_pillars"] == v5["network_posture_domains"] + v5["server_posture_pillars"] and v5["combined_posture_domains_and_pillars"] >= 100
    assert v5["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)
    ms = d["milestone_suite_metrics"]
    for key in ("finops_cloud_accounts", "finops_budget_records", "ai_governance_systems", "privacy_data_systems",
                "bcp_coop_plans", "network_posture_domains", "server_posture_pillars",
                "combined_posture_domains_and_pillars"):
        assert key in ms, key
        assert key in v5, key
        assert ms[key] == v5[key]
    assert ms["refresh_milestone"] == "3.0.0-beta.1"
    assert ms["v5_milestone"] == "5.0.0-beta.1"
    assert apispec.PUBLIC[("GET", URL)]["scope"] == "compliance:read"


def test_attestation_manifest_expanded_live_and_unique():
    eps = [a["endpoint"] for a in ES.ATTESTATION_MANIFEST]
    assert len(eps) == len(set(eps))
    assert len(eps) >= 137
    for e in NEW_ENDPOINTS:
        assert e in eps, e
    for e in ("GET /api/v1/contracts/evm-dcaa-audit", "GET /api/v1/contracts/labor-clearance-audit",
              "GET /api/v1/contracts/dcaa-timekeeping-audit", "POST /api/v1/network/enterprise-posture/audit",
              "GET /api/v1/compliance/enterprise-server-posture", "GET /api/v1/exec/buyer-readiness-dossier"):
        assert e in eps
    for e in eps:
        method, path = e.split(" ", 1)
        assert (method, path) in apispec.PUBLIC, e
    for a in ES.ATTESTATION_MANIFEST:
        assert a["domain"] and a["frameworks"]


def test_live_v5_tables_feed_metrics(client):
    cl = client
    if True:
        before = cl.get(URL).json()
        with conn() as c:
            c.execute(
                "INSERT INTO k_finops_cloud_budgets(org_id, account_code, account_name, provider, environment, billing_period, "
                "monthly_budget_usd, actual_spend_usd, idle_waste_usd, rightsizing_savings_usd, clin_chargeback_reconciled) "
                "VALUES(1, 'V510-ACCT-1', 'V5 account', 'aws', 'prod', '2026-12', 1000, 1500, 250, 100, 0)")
            c.execute(
                "INSERT INTO k_ai_governance_systems(org_id, system_code, system_name, model_provider, risk_tier, approval_status) "
                "VALUES(1, 'V510-AI-1', 'V5 model', 'internal', 'RIGHTS_IMPACTING', 'SHADOW_UNAPPROVED')")
            c.execute(
                "INSERT INTO k_privacy_data_systems(org_id, system_code, system_name, residency_compliant, pia_required, pia_status) "
                "VALUES(1, 'V510-PRIV-1', 'V5 privacy system', 0, 1, 'overdue')")
            c.execute(
                "INSERT INTO k_bcp_coop_plans(org_id, plan_code, plan_name, exercise_passed, alternate_site_ready) "
                "VALUES(1, 'V510-BCP-1', 'V5 continuity plan', 0, 0)")
        after = cl.get(URL).json()
        md = cl.get(URL, params={"format": "md"}).text
    bv, av = before["v5_milestone_metrics"], after["v5_milestone_metrics"]
    bm, am = before["milestone_suite_metrics"], after["milestone_suite_metrics"]
    assert av["finops_budget_records"] == bv["finops_budget_records"] + 1
    assert av["finops_cloud_accounts"] == bv["finops_cloud_accounts"] + 1
    assert av["finops_idle_waste_savings_usd"] >= bv["finops_idle_waste_savings_usd"] + 250
    assert av["finops_clin_chargeback_unreconciled"] >= bv["finops_clin_chargeback_unreconciled"] + 1
    assert av["ai_governance_systems"] == bv["ai_governance_systems"] + 1
    assert av["ai_shadow_ai_systems"] >= bv["ai_shadow_ai_systems"] + 1
    assert av["privacy_data_systems"] == bv["privacy_data_systems"] + 1
    assert av["privacy_gaps"] >= bv["privacy_gaps"] + 1
    assert av["bcp_coop_plans"] == bv["bcp_coop_plans"] + 1
    assert av["bcp_coop_gaps"] >= bv["bcp_coop_gaps"] + 1
    for key in ("finops_budget_records", "ai_governance_systems", "privacy_data_systems", "bcp_coop_plans"):
        assert am[key] == bm[key] + 1, key
    # Earlier metric blocks stay independent of the v5 tables.
    assert after["govcon_suite_metrics"]["records_total"] == before["govcon_suite_metrics"]["records_total"]
    assert am["records_total"] == bm["records_total"]
    assert f"| Privacy / PIA / SORN data systems (`k_privacy_data_systems`) | {av['privacy_data_systems']} |" in md
    assert f"| BCP / COOP plans (`k_bcp_coop_plans`) | {av['bcp_coop_plans']} |" in md
    assert f"| AI governance systems (`k_ai_governance_systems`) | {av['ai_governance_systems']} |" in md
    assert f"| FinOps FOCUS 1.0 cloud accounts (`k_finops_cloud_budgets`) | {av['finops_cloud_accounts']} |" in md


def test_missing_v5_tables_return_zero(client):
    cl = client
    if True:
        saved = {}
        with conn() as c:
            for t in V5_TABLES:
                row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
                saved[t] = row[0] if row else None
                c.execute("DROP TABLE IF EXISTS " + t)
        try:
            r = cl.get(URL)
            assert r.status_code == 200, r.text
            d = r.json()
            for block in (d["v5_milestone_metrics"], d["milestone_suite_metrics"]):
                assert block["finops_budget_records"] == 0
                assert block["finops_cloud_accounts"] == 0
                assert block["ai_governance_systems"] == 0
                assert block["privacy_data_systems"] == 0
                assert block["bcp_coop_plans"] == 0
            assert d["v5_milestone_metrics"]["combined_posture_domains_and_pillars"] >= 100
            assert cl.get(URL, params={"format": "md"}).status_code == 200
        finally:
            with conn() as c:
                for t, sql in saved.items():
                    if sql:
                        c.execute(sql)


def test_markdown_export_includes_v5_milestone(client):
    cl = client
    if True:
        for fmt in ("md", "markdown"):
            r = cl.get(URL, params={"format": fmt})
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/markdown")
            text = r.text
            assert "# MMIT 1.0.0-beta.1 Enterprise & GovCon Certification Pack" in text
            assert "## GovCon Suite Live Metrics (2.0.0-beta.1)" in text
            assert "**Certification Pack Refresh:** 3.0.0-beta.1" in text
            n = len(ES.ATTESTATION_MANIFEST)
            assert f"**Certification Pack v5 Milestone:** 5.0.0-beta.1 ({n} attestation endpoints)" in text
            assert "## 5.0.0-beta.1 Milestone Live Metrics" in text
            assert "| Combined enterprise security posture domains & pillars |" in text
            assert "| Network & firewall posture index domains |" in text
            assert "| Server & infrastructure posture index pillars |" in text
            assert "## Attestation Manifest" in text
            assert "## Executive Sign-Off" in text
            for e in NEW_ENDPOINTS:
                assert e in text, e
            assert "c" + "ov" not in text.lower()


def test_buyer_docs_reflect_v5_milestone_and_are_scrubbed():
    for rel in BUYER_DOCS:
        text = (ROOT / rel).read_text()
        for needle in ("5.0.0-beta.1", "60-Domain", "40-Pillar", "100 Combined", "FinOps", "130"):
            assert needle in text, (rel, needle)
        low = text.lower()
        assert "mc" + "hugh" not in low
        assert "192." + "168." not in text
        assert "mmit-demo." not in low
        if rel != "docs/TESTING-MATRIX.md":
            assert "c" + "ov" not in low


def test_module_source_has_no_banned_substring_and_uses_static_sql():
    src = pathlib.Path(ES.__file__).read_text()
    assert "c" + "ov" not in src.lower()
    assert "FROM " + "{{" not in src
    assert "sqlite3.OperationalError" in src
    for t in V5_TABLES:
        assert "FROM " + t in src
