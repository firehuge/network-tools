"""Tests for the 2.0.0-beta.1 refresh of the Unified Enterprise & GovCon Go-Live Certification Pack."""
import os
import tempfile

os.environ.setdefault("MMIT_DATA_DIR", tempfile.mkdtemp(prefix="mmit_v200_"))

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
}
NEW_ENDPOINTS = [
    "GET /api/v1/contracts/labor-clearance-audit",
    "GET /api/v1/contracts/export-foci-audit",
    "GET /api/v1/contracts/cas-ics-audit",
    "GET /api/v1/contracts/ethics-mandatory-disclosure-audit",
    "GET /api/v1/contracts/data-rights-ip-audit",
    "GET /api/v1/contracts/supply-origin-889-audit",
    "GET /api/v1/contracts/closeout-claims-audit",
    "POST /api/v1/network/ipv6-dualstack/audit",
    "POST /api/v1/network/mgmt-plane/audit",
    "POST /api/v1/network/k8s-netpol-mesh/audit",
    "POST /api/v1/network/enterprise-posture/audit",
    "POST /api/v1/network/adc-loadbalancer/audit",
    "POST /api/v1/network/netflow-ndr/audit",
    "POST /api/v1/network/swg-egress-proxy/audit",
    "POST /api/v1/network/microseg-east-west/audit",
    "POST /api/v1/network/aaa-radius-tacacs/audit",
    "POST /api/v1/network/pki-cert-lifecycle/audit",
    "POST /api/v1/network/ips-threat-prev/audit",
    "GET /api/v1/compliance/dcim-physical-power-audit",
    "GET /api/v1/sbom/fim-hostfw-patching-audit",
    "GET /api/v1/compliance/monitoring-availability-audit",
    "GET /api/v1/sbom/pam-waiver-poam-audit",
    "GET /api/v1/compliance/privacy-training-ato-audit",
]
SUITE_TABLES = [
    "k_labor_clearance_roster", "k_export_foci_controls", "k_cas_ics_filings", "k_ethics_compliance_controls",
    "k_ip_data_rights", "k_supply_origin_889", "k_contract_closeout_pkg",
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
    assert [p["id"] for p in d["pillars"]] == PILLAR_IDS
    assert d["summary"]["pillars_total"] == 8
    for fw in ("FAR Part 15", "DCAA", "NIST SP 800-53", "CMMC 2.0", "ISO 22301"):
        assert fw in d["frameworks"]


def test_attestation_manifest_expanded_and_live():
    eps = [a["endpoint"] for a in ES.ATTESTATION_MANIFEST]
    assert len(eps) == len(set(eps))
    for e in NEW_ENDPOINTS:
        assert e in eps, e
    # Legacy 1.0.0 entries are preserved.
    for e in ("GET /api/v1/contracts/evm-dcaa-audit", "GET /api/v1/contracts/gfp-property-audit",
              "GET /api/v1/exec/buyer-readiness-dossier", "POST /api/v1/network/ztna-remote-access/audit"):
        assert e in eps
    for e in eps:
        method, path = e.split(" ", 1)
        assert (method, path) in apispec.PUBLIC, e
    for a in ES.ATTESTATION_MANIFEST:
        assert a["domain"] and a["frameworks"]


def test_live_govcon_suite_tables_feed_pillars(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        before = cl.get(URL).json()
        with conn() as c:
            kid = c.execute(
                "INSERT INTO fin_customer_contracts(org_id, name, kind, value, status) VALUES(1, 'Suite Contract', 'FFP', 500000, 'Active')"
            ).lastrowid
            c.execute(
                "INSERT INTO k_labor_clearance_roster(org_id, contract_id, lcat_name, slot_status, sca_applicable, wd_min_hourly_rate, actual_hourly_rate) "
                "VALUES(1, ?, 'Help Desk', 'filled', 1, 25.0, 20.0)", (kid,))
            c.execute(
                "INSERT INTO k_export_foci_controls(org_id, contract_id, export_regime, tcp_in_place, unscreened_foreign_access) "
                "VALUES(1, ?, 'ITAR', 0, 1)", (kid,))
            c.execute(
                "INSERT INTO k_cas_ics_filings(org_id, fiscal_year, segment_name, ics_status, questioned_costs_dollars, cas_noncompliance_open) "
                "VALUES(1, 'FY2025', 'Corporate', 'overdue', 15000, 1)")
            c.execute(
                "INSERT INTO k_ethics_compliance_controls(org_id, business_unit, code_of_ethics_current, hotline_verified, sam_active_exclusions) "
                "VALUES(1, 'Federal Services', 0, 1, 1)")
            c.execute(
                "INSERT INTO k_ip_data_rights(org_id, contract_id, asset_name, asserted_rights, preaward_7017_filed, marking_legend_verified) "
                "VALUES(1, ?, 'Analytics Module', 'restricted', 0, 0)", (kid,))
            c.execute(
                "INSERT INTO k_supply_origin_889(org_id, contract_id, item_sku, item_name, ndaa_889_part_a_hit) "
                "VALUES(1, ?, 'CAM-1', 'Camera', 1)", (kid,))
            c.execute(
                "INSERT INTO k_contract_closeout_pkg(org_id, contract_id, contract_type, physical_complete_ts, closeout_status, fee_holdback_dollars) "
                "VALUES(1, ?, 'FFP', '2024-01-15', 'in_closeout', 25000)", (kid,))
        after = cl.get(URL).json()

    m = after["govcon_suite_metrics"]
    bm = before["govcon_suite_metrics"]
    for key in ("export_foci_records", "cas_ics_records", "ethics_records", "ip_records", "supply_records",
                "closeout_records", "labor_records"):
        assert m[key] == bm[key] + 1, key
    assert m["export_foci_gaps"] >= bm["export_foci_gaps"] + 1
    assert m["cas_ics_gaps"] >= bm["cas_ics_gaps"] + 1
    assert m["ethics_gaps"] >= bm["ethics_gaps"] + 1
    assert m["ip_gaps"] >= bm["ip_gaps"] + 1
    assert m["supply_gaps"] >= bm["supply_gaps"] + 1
    assert m["labor_gaps"] >= bm["labor_gaps"] + 1
    assert m["closeout_overdue"] >= bm["closeout_overdue"] + 1
    assert m["ndaa_889_hits"] >= 1
    assert m["sam_active_exclusions"] >= 1
    assert m["fee_holdback_dollars"] >= 25000
    assert m["cas_questioned_costs_dollars"] >= 15000
    assert {d["table"] for d in m["domains"]} == set(SUITE_TABLES)
    assert m["records_total"] == bm["records_total"] + 7
    assert after["summary"]["govcon_suite_records"] == m["records_total"]
    assert after["summary"]["attestation_endpoints"] == len(ES.ATTESTATION_MANIFEST)

    fin_b, fin_a = _pillar(before, "govcon_financial_dcaa"), _pillar(after, "govcon_financial_dcaa")
    assert fin_a["evidence_count"] >= fin_b["evidence_count"] + 2
    assert "CAS/ICS filings" in fin_a["key_metric"] and "closeout packages" in fin_a["key_metric"]
    prop = _pillar(after, "dcma_business_systems_property")
    assert "supply-origin items" in prop["key_metric"]
    assert any("889" in b for b in prop["blockers"])
    assert prop["status"] == "critical_blocker"
    assert "export/FOCI controls" in _pillar(after, "cyber_cmmc_nist")["key_metric"]
    cap = _pillar(after, "capture_proposal_protest")
    assert "ethics compliance records" in cap["key_metric"]
    assert any("SAM" in b for b in cap["blockers"])
    assert _pillar(after, "cyber_cmmc_nist")["score"] <= _pillar(before, "cyber_cmmc_nist")["score"]
    assert _pillar(after, "capture_proposal_protest")["score"] <= _pillar(before, "capture_proposal_protest")["score"]


def test_missing_suite_tables_never_fail(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        saved = {}
        with conn() as c:
            for t in SUITE_TABLES:
                row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
                saved[t] = row[0] if row else None
                c.execute(f"DROP TABLE IF EXISTS {t}")
        try:
            r = cl.get(URL)
            assert r.status_code == 200, r.text
            d = r.json()
            assert d["govcon_suite_metrics"]["records_total"] == 0
            assert [p["id"] for p in d["pillars"]] == PILLAR_IDS
            md = cl.get(URL, params={"format": "md"})
            assert md.status_code == 200
        finally:
            with conn() as c:
                for t, sql in saved.items():
                    if sql:
                        c.execute(sql)


def test_markdown_export_includes_suite_and_manifest(monkeypatch):
    _auth(monkeypatch)
    with TestClient(fastapi_app) as cl:
        for fmt in ("md", "markdown"):
            r = cl.get(URL, params={"format": fmt})
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/markdown")
            text = r.text
            assert "# MMIT 1.0.0-beta.1 Enterprise & GovCon Certification Pack" in text
            assert "## Readiness Pillar Scorecard" in text
            assert "## GovCon Suite Live Metrics (2.0.0-beta.1)" in text
            assert "## Attestation Manifest" in text
            assert "## Executive Sign-Off" in text
            for e in NEW_ENDPOINTS:
                assert e in text, e
            assert "c" + "ov" not in text.lower()


def test_module_source_has_no_banned_substring():
    import pathlib
    src = pathlib.Path(ES.__file__).read_text().lower()
    assert "c" + "ov" not in src
