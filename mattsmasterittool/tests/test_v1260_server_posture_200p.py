"""Tests for the Historic 200-Pillar Enterprise Server Posture Milestone (Pillars 196-200)."""
from datetime import date, timedelta
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_200p.db"
    monkeypatch.setenv("ITOPS_DB", str(db_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    from app import db
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    from app.p4 import MODULES
    for m in MODULES:
        if hasattr(m, "init"):
            m.init()
    from app.main import app
    from app.p4 import tenancy
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope=None: {"user": "svc-ops", "role": "admin", "scopes": ["*"]})
    return TestClient(app), db


def test_v1260_server_posture_200p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)
    past = (date.today() - timedelta(days=12)).isoformat()
    soon = (date.today() + timedelta(days=20)).isoformat()

    # Pillar 196 fixtures
    db.ex("INSERT INTO subnets (id, site, vlan_id, cidr, gateway) VALUES (1, 'DC-East', 100, '', '')")
    db.ex("INSERT INTO ip_addrs (id, subnet_id, ip, hostname, asset_id, status) VALUES (1, 1, '192.0.2.44', 'orphan-srv', NULL, 'Allocated')")
    db.ex("INSERT INTO switch_ports (id, asset_id, ifname, status, vlan, description) VALUES (1, 10, 'Gi1/0/12', 'up', 100, '')")

    # Pillar 197 fixtures
    db.ex("INSERT INTO tickets (id, title, priority, status, due) VALUES (1, 'Core Storage Latency', 'critical', 'Open', ?)", (past,))
    db.ex("INSERT INTO vendor_cases (id, vendor_id, ticket_id, case_no, contact, severity, status) VALUES (1, 1, 1, '', '', 'high', 'Open')")

    # Pillar 198 fixtures
    db.ex("INSERT INTO circuits (id, carrier, circuit_id, monthly_cost, contract_id, renewal_date, status) VALUES (1, 'Carrier-A', 'CKT-9001', 1250.0, NULL, ?, 'up')", (soon,))
    db.ex("INSERT INTO metrics (id, asset_id, ts, source, cpu, mem, disk) VALUES (1, 10, '2026-12-25', 'agent', 98.5, 84.0, 72.0)")

    # Pillar 199 fixtures
    db.ex("INSERT INTO entitlements (id, vendor_id, asset_id, serial, contract_id, level, expires) VALUES (1, 1, 10, '', '', '24x7-Gold', ?)", (past,))

    # Pillar 200 fixtures
    db.ex("INSERT INTO cves (cve_id, cvss, severity, kev, kev_due) VALUES ('CVE-2026-2000', 9.9, 'Critical', 1, ?)", (past,))
    db.ex("INSERT INTO asset_cves (asset_id, cve_id, status) VALUES (10, 'CVE-2026-2000', 'Open')")
    db.ex("INSERT INTO certs (id, name, host, not_after, auto_renew) VALUES (1, 'edge-api', '192.0.2.88', ?, 0)", (past,))
    db.ex("INSERT INTO compliance (asset_id, control_pk, status) VALUES (10, 1, 'Fail')")
    db.ex("INSERT INTO alerts (kind, severity, message, delivered) VALUES ('cpu', 'critical', 'CPU 99%', 'failed')")

    endpoints = [
        ("/api/v1/compliance/subnet-ipam-asset-reconciliation-audit", "IPAM_ALLOCATED_IP_NO_CMDB_ASSET"),
        ("/api/v1/compliance/ticket-sla-vendor-escalation-hygiene-audit", "OVERDUE_CRITICAL_TICKET_NO_NOTES"),
        ("/api/v1/compliance/circuit-contract-capacity-alignment-audit", "HOST_TELEMETRY_CRITICAL_SATURATION"),
        ("/api/v1/compliance/entitlement-asset-license-trueup-audit", "ENTITLEMENT_EXPIRED_OR_EXPIRING"),
        ("/api/v1/compliance/executive-200p-server-posture-readiness-audit", "EXEC_OPEN_CISA_KEV_EXPOSURE"),
    ]
    for url, expected_code in endpoints:
        r = client.get(url)
        assert r.status_code == 200, url
        body = r.json()
        codes = {f["code"] for f in body["findings"]}
        assert expected_code in codes, (url, codes)
        assert body["score"] < 100
        rmd = client.get(url + "?format=md")
        assert rmd.status_code == 200
        assert expected_code in rmd.text

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) == 200
    keys = {p["key"] for p in data["pillars"]}
    for k in (
        "subnet_ipam_asset_reconciliation",
        "ticket_sla_vendor_escalation_hygiene",
        "circuit_contract_capacity_alignment",
        "entitlement_asset_license_trueup",
        "executive_200p_server_posture_readiness",
    ):
        assert k in keys
