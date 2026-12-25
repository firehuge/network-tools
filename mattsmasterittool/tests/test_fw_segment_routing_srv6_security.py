"""Unit tests for Segment Routing (SR-MPLS / SRv6) & PCE Security Auditor."""
from __future__ import annotations

from app.p4.fw_segment_routing_srv6_security import (
    audit_segment_routing_srv6,
    render_segment_routing_markdown,
)


def test_segment_routing_srv6_hardened_and_weak():
    hardened = """
    segment-routing
     global-block 16000 23999
     srv6 locators
      locator CORE-LOC prefix 2001:db8:10::/48
     ipv6 access-list srv6-ingress-acl drop-external-sid
     srh-hmac hmac-tlv hmac-key-id 7
     traffic-eng
      pcc source-address 192.0.2.1
       pceps tls-profile PCE-MTLS
     isis core authentication hmac-sha-256
     verify unicast source reachable-via rx
     logging pcep syslog telemetry
    """
    res_good = audit_segment_routing_srv6(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["srv6_hardened"] is True
    assert res_good["vendor_detected"] == "cisco_iosxr"
    assert res_good["findings_count"] == 0

    weak = """
    segment-routing
     traffic-eng
      pcep no-tls
      clear-text pcep
    """
    res_bad = audit_segment_routing_srv6(weak)
    assert res_bad["score"] < 40
    assert res_bad["srv6_hardened"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"SRV6-001", "SRV6-002", "SRV6-003", "SRV6-004"} <= ids

    md = render_segment_routing_markdown(res_bad)
    assert "Segment Routing (SR-MPLS / SRv6)" in md
    assert "SRV6-001" in md
