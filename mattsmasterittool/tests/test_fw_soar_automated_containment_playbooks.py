"""Unit tests for Firewall SOAR Automated Containment & EDL Security Auditor."""
from __future__ import annotations

from app.p4.fw_soar_automated_containment_playbooks import (
    audit_soar_automated_containment,
    render_soar_containment_markdown,
)


def test_soar_containment_hardened_and_weak():
    hardened = """
    xsoar dynamic-address-group quarantine-tag
    https-edl certificate-profile tls-verify
    safelist protected-cidrs max-block-cap
    block-ttl 4h hitl-subnet
    syslog siem soar-audit
    """
    res_good = audit_soar_automated_containment(hardened)
    assert res_good["score"] == 100
    assert res_good["soar_hardened"] is True
    assert res_good["vendor_detected"] == "paloalto_xsoar_panos"

    weak = """
    verify-cert disable
    api-role superuser
    """
    res_bad = audit_soar_automated_containment(weak)
    assert res_bad["score"] < 40
    assert {"SOAR-001", "SOAR-002", "SOAR-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "SOAR-001" in render_soar_containment_markdown(res_bad)
