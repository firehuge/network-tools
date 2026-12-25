"""Tests for the 3.0.0-beta.1 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v300_"))

from fastapi.testclient import TestClient
from app.main import app as fastapi_app
from app.db import conn
from app.p4 import apiq, apispec, exec_scorecard as ES

URL = "/api/v1/exec/enterprise-certification-pack"
PILLAR_IDS = [
    "govcon_financial_dcaa", "dcma_business_systems_property", "sba_small_business", "capture_proposal_protest",
    "cyber_cmmc_nist", "network_zero_trust_edge", "resilience_dr_incident_sla", "enterprise_tco_board_governance",
]
LEGACY_KEYS = {
    "generated_at", "release_milestone", "org_label", "certification_score", "grade", "certification_tier",
    "summary", "pillars", "attestation_manifest", "frameworks", "blockers", "executive_next_actions",
    "suite_milestone", "govcon_suite_metrics",
}
NEW_ENDPOINTS = [
    "GET /api/v1/contracts/cyber-incident-sla-audit",
    "GET /api/v1/contracts/dcaa-timekeeping-audit",
    "POST /api/v1/network/evpn-vxlan-fabric/audit",
    "POST /api/v1/network/change-blast-radius/audit",
    "POST /api/v1/network/config-backup-dr/audit",
    "POST /api/v1/network/voip-sip-sbc/audit",
    "POST /api/v1/network/dnssec-zone-security/audit",
    "POST /api/v1/network/wan-cloud-interconnect/audit",
    "POST /api/v1/network/rule-decommission/audit",
    "POST /api/v1/network/ntp-time-security/audit",
    "POST /api/v1/network/oob-bastion-console/audit",
    "POST /api/v1/network/iot-nac-profiling/audit",
    "POST /api/v1/network/san-storage-network/audit",
    "GET /api/v1/sbom/endpoint-agent-hygiene-audit",
    "GET /api/v1/compliance/api-token-webhook-audit",
    "GET /api/v1/sbom/cloud-posture-evidence-audit",
    "GET /api/v1/sbom/acr-cert-automation-audit",
    "GET /api/v1/compliance/vuln-scan-hostkey-audit",
    "GET /api/v1/compliance/tenancy-rbac-isolation-audit",
    "GET /api/v1/sbom/supply-chain-provenance-audit",
    "GET /api/v1/compliance/backup-restore-resilience-audit",
    "GET /api/v1/compliance/enterprise-server-posture",
]


def _auth(monkeypatch):
    monkeypatch.setattr(apiq, "authenticate", lambda req, scope: {"org_id": 1, "client_id": "test", "scopes": [scope]})


def _pillar(d, pid):
    return next(p for p in d["pillars"] if p["id"] == pid)


def test_backward_compatible_shape(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        d = cl.get(URL).json()
    assert LEGACY_KEYS <= set(d)
    assert d["release_milestone"] == "1.0.0-beta.1"
    assert d["suite_milestone"] == "2.0.0-beta.1"
    assert d["refresh_milestone"] == "3.0.0-beta.1"
    assert [p["id"] for p in d["pillars"]] == PILLAR_IDS
    assert d["summary"]["pillars_total"] == 8
    assert d["summary"]["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)


def test_attestation_manifest_expanded_live_and_unique():
    eps = [a["endpoint"] for a in ES.ATTESTATION_MANIFEST]
    assert len(eps) == len(set(eps))
    assert len(eps) >= 80
    for e in NEW_ENDPOINTS:
        assert e in eps, e
    for e in ("GET /api/v1/contracts/evm-dcaa-audit", "GET /api/v1/contracts/labor-clearance-audit",
              "POST /api/v1/network/enterprise-posture/audit", "GET /api/v1/exec/buyer-readiness-dossier"):
        assert e in eps
    for e in eps:
        method, path = e.split(" ", 1)
        assert (method, path) in apispec.PUBLIC, e
    for a in ES.ATTESTATION_MANIFEST:
        assert a["domain"] and a["frameworks"]
        assert "c" + "ov" not in (a["domain"] + " ".join(a["frameworks"])).lower()


def test_live_milestone_tables_feed_metrics_and_pillars(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        before = cl.get(URL).json()
        with conn() as c:
            c.execute(
                "INSERT INTO k_cyber_incident_reports(org_id, incident_code, title, regime, severity, status, cui_involved, detected_at, estimated_exposure_usd) "
                "VALUES(1, 'V300-INC-1', 'CUI exfiltration', 'DFARS', 'HIGH', 'OPEN', 1, '2026-01-01 00:00:00', 12000)")
            c.execute(
                "INSERT INTO k_dcaa_timekeeping_audits(org_id, record_code, employee_code, labor_category, charge_type, pay_period, "
                "hours_recorded, floor_check_passed, questioned_cost_usd, audit_status) "
                "VALUES(1, 'V300-TK-1', 'E-1', 'Analyst', 'DIRECT', '2026-01', 40, 0, 850, 'EXCEPTION')")
        after = cl.get(URL).json()
    bm, m = before["milestone_suite_metrics"], after["milestone_suite_metrics"]
    assert m["cyber_incident_records"] == bm["cyber_incident_records"] + 1
    assert m["dcaa_timekeeping_records"] == bm["dcaa_timekeeping_records"] + 1
    assert m["cyber_incident_gaps"] >= bm["cyber_incident_gaps"] + 1
    assert m["dibnet_72h_late"] >= bm["dibnet_72h_late"] + 1
    assert m["dcaa_timekeeping_gaps"] >= bm["dcaa_timekeeping_gaps"] + 1
    assert m["dcaa_floor_check_failures"] >= bm["dcaa_floor_check_failures"] + 1
    assert m["dcaa_questioned_cost_usd"] >= bm["dcaa_questioned_cost_usd"] + 850
    assert {d["table"] for d in m["domains"]} == {"k_cyber_incident_reports", "k_dcaa_timekeeping_audits", "k_vendor_tprm_assessments"}
    assert m["records_total"] == bm["records_total"] + 2
    # 2.0.0 suite metrics stay independent of the new tables.
    assert after["govcon_suite_metrics"]["records_total"] == before["govcon_suite_metrics"]["records_total"]
    cyber_b, cyber_a = _pillar(before, "cyber_cmmc_nist"), _pillar(after, "cyber_cmmc_nist")
    assert cyber_a["evidence_count"] >= cyber_b["evidence_count"] + 1
    assert "cyber incident reports" in cyber_a["key_metric"]
    assert any("DIBNet" in b for b in cyber_a["blockers"])
    fin_a = _pillar(after, "govcon_financial_dcaa")
    assert fin_a["evidence_count"] >= _pillar(before, "govcon_financial_dcaa")["evidence_count"] + 1
    assert "DCAA timekeeping records" in fin_a["key_metric"]


def test_missing_milestone_tables_never_fail(monkeypatch):
    _auth(monkeypatch)
    tables = ("k_cyber_incident_reports", "k_dcaa_timekeeping_audits")
    with TestClient(fastapi_app) as cl:
        saved = {}
        with conn() as c:
            for t in tables:
                row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
                saved[t] = row[0] if row else None
                c.execute("DROP TABLE IF EXISTS " + t)
        try:
            r = cl.get(URL)
            assert r.status_code == 200, r.text
            m = r.json()["milestone_suite_metrics"]
            assert m["cyber_incident_records"] == 0 and m["dcaa_timekeeping_records"] == 0
            assert cl.get(URL, params={"format": "md"}).status_code == 200
        finally:
            with conn() as c:
                for t, sql in saved.items():
                    if sql:
                        c.execute(sql)


def test_markdown_export_includes_refresh_and_manifest(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        for fmt in ("md", "markdown"):
            r = cl.get(URL, params={"format": fmt})
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/markdown")
            text = r.text
            assert "# MMIT 1.0.0-beta.1 Enterprise & GovCon Certification Pack" in text
            assert "## GovCon Suite Live Metrics (2.0.0-beta.1)" in text
            assert "**Certification Pack Refresh:** 3.0.0-beta.1" in text
            assert "GovCon Live Metrics" in text
            assert "## Attestation Manifest" in text
            assert "## Executive Sign-Off" in text
            for e in NEW_ENDPOINTS:
                assert e in text, e
            assert "c" + "ov" not in text.lower()


def test_module_source_has_no_banned_substring():
    import pathlib
    src = pathlib.Path(ES.__file__).read_text().lower()
    assert "c" + "ov" not in src
    assert "FROM " + "{{" not in src
