"""Unit tests for Data-Center Interconnect (DCI) & Multi-Site EVPN Stretch Security Auditor."""
from __future__ import annotations

from app.p4.fw_dci_multisite_stretch_security import (
    audit_dci_multisite_stretch,
    render_dci_multisite_markdown,
)


def test_dci_multisite_stretch_hardened_and_weak():
    hardened = """
    evpn multisite border-gateway 100
     dci-tracking
     fabric-tracking
     delay-restore 180
    interface nve1
     macsec aes-256-gcm
     suppress-arp
     storm-control broadcast level 1.00
     bpdufilter enable
    router bgp 65100
     neighbor 192.0.2.50 authentication keychain DCI-KEYS
     route-map DCI-RT-FILTER out
    syslog telemetry mac-move-log
    """
    res_good = audit_dci_multisite_stretch(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["dci_hardened"] is True
    assert res_good["vendor_detected"] == "cisco_nxos_bgw"
    assert res_good["findings_count"] == 0

    weak = """
    interface nve1
     dci unencrypted
     no macsec
    """
    res_bad = audit_dci_multisite_stretch(weak)
    assert res_bad["score"] < 40
    assert res_bad["dci_hardened"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"DCI-001", "DCI-002", "DCI-003", "DCI-004", "DCI-005"} <= ids

    md = render_dci_multisite_markdown(res_bad)
    assert "Data-Center Interconnect (DCI)" in md
    assert "DCI-001" in md
