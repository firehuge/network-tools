"""Unit tests for Cloud Egress Firewall & FQDN NAT Gateway Auditor."""
from __future__ import annotations

from app.p4.fw_cloud_egress_fqdn_nat_gateway import (
    audit_cloud_egress_fqdn_nat_gateway,
    render_cloud_egress_markdown,
)


def test_cloud_egress_fqdn_nat_gateway_hardened_and_weak():
    hardened = """
    aws_networkfirewall
    fqdn-allowlist target-fqdns
    tls-inspection suricata-ids c2-block
    imdsv2 dns-resolver-pin
    no-public-ip centralized-egress
    flow-log siem
    """
    res_good = audit_cloud_egress_fqdn_nat_gateway(hardened)
    assert res_good["score"] == 100
    assert res_good["cloud_egress_hardened"] is True
    assert res_good["vendor_detected"] == "aws_network_firewall"

    weak = """
    direct-igw allow
    default-egress allow
    """
    res_bad = audit_cloud_egress_fqdn_nat_gateway(weak)
    assert res_bad["score"] < 40
    assert {"CEGR-001", "CEGR-002", "CEGR-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "CEGR-001" in render_cloud_egress_markdown(res_bad)
