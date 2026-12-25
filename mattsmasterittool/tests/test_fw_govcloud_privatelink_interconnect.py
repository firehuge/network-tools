"""Unit tests for GovCloud PrivateLink, Direct Connect & ExpressRoute Interconnect Auditor."""
from __future__ import annotations

from app.p4.fw_govcloud_privatelink_interconnect import (
    audit_govcloud_privatelink_interconnect,
    render_govcloud_interconnect_markdown,
)


def test_govcloud_privatelink_interconnect_hardened_and_weak():
    hardened = """
    aws_dx direct-connect private-vif
     macsec aes-256-gcm fips-140-3
     bgp-auth-key rotated bfd max-prefix 500
     dual-location diverse-carrier active-active
    transit-gateway inspection-vpc gwlb
    vpc-flow-logs cloudtrail siem
    """
    res_good = audit_govcloud_privatelink_interconnect(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["govcloud_interconnect_ready"] is True
    assert res_good["vendor_detected"] == "aws_direct_connect"
    assert res_good["findings_count"] == 0

    weak = """
    expressroute microsoft-peering unfiltered
    "Principal": "*"
    """
    res_bad = audit_govcloud_privatelink_interconnect(weak)
    assert res_bad["score"] < 40
    assert res_bad["govcloud_interconnect_ready"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"GCLD-001", "GCLD-002", "GCLD-003", "GCLD-004"} <= ids

    md = render_govcloud_interconnect_markdown(res_bad)
    assert "GovCloud PrivateLink" in md
    assert "GCLD-001" in md
