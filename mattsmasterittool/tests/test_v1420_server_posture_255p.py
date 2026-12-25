"""Tests for 255-Pillar Enterprise Server Posture Milestone (Pillars 251-255)."""
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_255p.db"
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


def test_server_posture_255p_milestone(tmp_path, monkeypatch):
    client, db = _boot(tmp_path, monkeypatch)

    db.ex(
        "INSERT INTO agent_enrollments (id, name, platform, expires, max_uses, uses, revoked) "
        "VALUES (951, 'bulk-bootstrap', 'linux', '', 0, 1, 0)"
    )
    db.ex(
        "INSERT INTO asset_lifecycle (id, asset_id, org_id, scope, field, date, vendor_term, accepted_ts) "
        "VALUES (952, 952, 1, 'os', 'eol', '2025-01-01', 'End of Support', '')"
    )
    db.ex(
        "INSERT INTO asset_scan (asset_id, last_scan, os, profile, score) "
        "VALUES (953, '2025-01-01', 'Ubuntu 24.04', 'cis_l1', 55)"
    )
    db.ex(
        "INSERT INTO sp_upstream_providers (id, org_id, provider_key, provider_name, indicator, description, active_incidents, checked_at) "
        "VALUES (954, 1, 'cloud-dns', 'Upstream DNS Cloud', 'critical', 'Regional DNS outage', 2, '2026-12-25T00:00:00Z')"
    )
    db.ex(
        "INSERT INTO threat_intel_cache (id, org_id, ip, provider, risk_level, confidence_score, reports_or_pulses, summary, checked_at, expires_at) "
        "VALUES (955, 1, '198.51.100.44', 'ti-feed', 'critical', 95, 14, 'Known C2 relay', '2026-12-25T00:00:00Z', '2027-01-15T00:00:00Z')"
    )

    from app.p4 import grc
    data = grc.audit_enterprise_server_posture()
    assert len(data["pillars"]) >= 255

    paths = [
        ("/api/v1/compliance/server-agent-enrollment-token-hygiene-audit", "AGENT_ENROLL_TOKEN_NO_EXPIRY"),
        ("/api/v1/compliance/server-asset-eol-lifecycle-and-unaccepted-drift-audit", "ASSET_LIFECYCLE_PAST_EOL"),
        ("/api/v1/compliance/server-asset-compliance-scan-score-and-staleness-audit", "ASSET_COMPLIANCE_SCAN_FAILING_SCORE"),
        ("/api/v1/compliance/server-upstream-provider-outage-and-degradation-audit", "UPSTREAM_PROVIDER_MAJOR_OUTAGE"),
        ("/api/v1/compliance/server-threat-intel-high-risk-ioc-exposure-audit", "THREAT_INTEL_CRITICAL_IOC_ACTIVE"),
    ]
    for path, expected_code in paths:
        jr = client.get(path)
        assert jr.status_code == 200, f"{path} failed: {jr.text}"
        body = jr.json()
        codes = [f["code"] for f in body["findings"]]
        assert expected_code in codes, f"{path} missing {expected_code}: {codes}"
        mr = client.get(f"{path}?format=md")
        assert mr.status_code == 200
        assert "# " in mr.text
