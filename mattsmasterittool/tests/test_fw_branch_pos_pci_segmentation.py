"""Unit tests for Micro-Branch & Retail/POS PCI-DSS 4.0 CDE Segmentation Auditor."""
from __future__ import annotations

from app.p4.fw_branch_pos_pci_segmentation import (
    audit_branch_pos_pci_segmentation,
    render_branch_pos_pci_markdown,
)


def test_branch_pos_pci_segmentation_hardened_and_weak():
    hardened = """
    config firewall policy
     set srcintf cde-vlan
     set dstintf vpn-uplink
     deny guest cde isolate-cde
     ips-sensor PCI-STRICT
     ipsec ikev2 aes-256-gcm
    ntp server 192.0.2.123
    syslog siem log-all-deny
    """
    res_good = audit_branch_pos_pci_segmentation(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["pci_cde_ready"] is True
    assert res_good["vendor_detected"] == "fortinet_fortios"
    assert res_good["findings_count"] == 0

    weak = """
    cde to any allow
    guest to cde allow
    dnat cde 198.51.100.55
    """
    res_bad = audit_branch_pos_pci_segmentation(weak)
    assert res_bad["score"] < 40
    assert res_bad["pci_cde_ready"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"PCI-001", "PCI-002", "PCI-003", "PCI-004", "PCI-005"} <= ids

    md = render_branch_pos_pci_markdown(res_bad)
    assert "PCI-DSS 4.0 CDE Segmentation" in md
    assert "PCI-001" in md
