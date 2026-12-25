"""Unit tests for Zero-Trust App Connector & Outbound-Only Tunnel Security Auditor."""
from __future__ import annotations

from app.p4.fw_zt_connector_tunnel_security import (
    audit_zt_connector_tunnel,
    render_zt_connector_markdown,
)


def test_zt_connector_tunnel_hardened_and_weak():
    hardened = """
    tunnel: app-edge-prod
    originRequest:
      caPool: /etc/cloudflared/ent-ca.pem
      mtls: true
    access-policy: oidc device-posture
    replicas: 3 multi-az active-active
    auto-update: true egress-allowlist fips-mode
    session-log: siem logpush
    """
    res_good = audit_zt_connector_tunnel(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["zt_connector_ready"] is True
    assert res_good["vendor_detected"] == "cloudflare_tunnel"
    assert res_good["findings_count"] == 0

    weak = """
    cloudflared
    originRequest:
      noTLSVerify: true
    advertise-routes: 0.0.0.0/0
    public-ip: true
    allow-inbound 22
    """
    res_bad = audit_zt_connector_tunnel(weak)
    assert res_bad["score"] < 40
    assert res_bad["zt_connector_ready"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"ZTC-001", "ZTC-002", "ZTC-003", "ZTC-004"} <= ids

    md = render_zt_connector_markdown(res_bad)
    assert "Zero-Trust App Connector" in md
    assert "ZTC-001" in md
