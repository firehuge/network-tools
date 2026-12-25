"""Unit tests for SD-WAN Overlay Crypto & Branch Segmentation Auditor."""
from __future__ import annotations

from app.p4.fw_sdwan_app_aware_overlay_security import (
    audit_sdwan_app_aware_overlay,
    render_sdwan_overlay_markdown,
)


def test_sdwan_overlay_hardened_and_weak():
    hardened = """
    vmanage vbond vsmart omp
    enterprise-ca org-name pki-auth
    service-vpn vrf-segmentation
    pairwise-keying rekey 3600 anti-replay
    dia-inspect branch-ngfw
    syslog siem ipfix
    """
    res_good = audit_sdwan_app_aware_overlay(hardened)
    assert res_good["score"] == 100
    assert res_good["sdwan_hardened"] is True
    assert res_good["vendor_detected"] == "cisco_catalyst_sdwan"

    weak = """
    encryption none
    cipher 3des
    """
    res_bad = audit_sdwan_app_aware_overlay(weak)
    assert res_bad["score"] < 40
    assert {"SDWN-001", "SDWN-002", "SDWN-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "SDWN-001" in render_sdwan_overlay_markdown(res_bad)
