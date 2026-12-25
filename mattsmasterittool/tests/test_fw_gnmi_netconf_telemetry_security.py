"""Unit tests for gNMI / gRPC Streaming Telemetry & NETCONF/RESTCONF Security Auditor."""
from __future__ import annotations

from app.p4.fw_gnmi_netconf_telemetry_security import (
    audit_gnmi_netconf_telemetry,
    render_gnmi_telemetry_markdown,
)


def test_gnmi_netconf_telemetry_hardened_and_weak():
    hardened = """
    management api gnmi
     transport grpc mgmt-collector
      vrf mgmt-vrf
      ssl profile GNMI-MTLS client-ca ENT-CA client-auth
      source-address 198.51.100.20
      max-connections 16
      sample-interval 30000
     nacm read-only telemetry-role
     tacacs-accounting audit-log syslog
    """
    res_good = audit_gnmi_netconf_telemetry(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["telemetry_hardened"] is True
    assert res_good["vendor_detected"] == "arista_eos"
    assert res_good["findings_count"] == 0

    weak = """
    telemetry ietf subscription 101
     protocol grpc-tcp
     no-tls
     listen 0.0.0.0
    netconf-yang
     ssh-rsa hmac-sha1 aes128-cbc
    """
    res_bad = audit_gnmi_netconf_telemetry(weak)
    assert res_bad["score"] < 40
    assert res_bad["telemetry_hardened"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"GNMI-001", "GNMI-002", "GNMI-003", "GNMI-005", "GNMI-006"} <= ids

    md = render_gnmi_telemetry_markdown(res_bad)
    assert "Model-Driven Streaming Telemetry (gNMI)" in md
    assert "GNMI-001" in md
