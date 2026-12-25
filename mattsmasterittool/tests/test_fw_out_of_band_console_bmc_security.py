"""Unit tests for Out-of-Band (OOB) Console & BMC/iDRAC/iLO Isolation Auditor."""
from __future__ import annotations

from app.p4.fw_out_of_band_console_bmc_security import (
    audit_out_of_band_console_bmc,
    render_oob_bmc_markdown,
)


def test_oob_bmc_hardened_and_weak():
    hardened = """
    opengear lighthouse
    oob-vrf jump-host-only
    tacacs saml-sso
    tls1.3 sshv2 signed-firmware
    lte-ipsec encrypted-failover
    syslog siem console-log
    """
    res_good = audit_out_of_band_console_bmc(hardened)
    assert res_good["score"] == 100
    assert res_good["oob_hardened"] is True
    assert res_good["vendor_detected"] == "opengear_console"

    weak = """
    ipmi-v1.5 cipher-0
    telnet enable
    """
    res_bad = audit_out_of_band_console_bmc(weak)
    assert res_bad["score"] < 40
    assert {"OOBM-001", "OOBM-002", "OOBM-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "OOBM-001" in render_oob_bmc_markdown(res_bad)
