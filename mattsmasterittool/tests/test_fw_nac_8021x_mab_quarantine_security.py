"""Unit tests for Enterprise NAC, 802.1X EAP-TLS & Quarantine Security Auditor."""
from __future__ import annotations

from app.p4.fw_nac_8021x_mab_quarantine_security import (
    audit_nac_8021x_mab_quarantine,
    render_nac_8021x_markdown,
)


def test_nac_8021x_mab_quarantine_hardened_and_weak():
    hardened = """
    cisco-ise dot1x pae authenticator authentication closed
    eap-tls machine-cert
    device-profiling iot-dacl
    quarantine-vlan dacl
    radsec coa enable rfc5176
    syslog siem
    """
    res_good = audit_nac_8021x_mab_quarantine(hardened)
    assert res_good["score"] == 100
    assert res_good["nac_hardened"] is True
    assert res_good["vendor_detected"] == "cisco_ise"

    weak = """
    authentication open
    eap-md5
    mab corp-vlan
    """
    res_bad = audit_nac_8021x_mab_quarantine(weak)
    assert res_bad["score"] < 40
    assert {"NAC-001", "NAC-002", "NAC-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "NAC-001" in render_nac_8021x_markdown(res_bad)
