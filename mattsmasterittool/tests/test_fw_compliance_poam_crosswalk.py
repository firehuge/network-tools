"""Unit tests for 100-Domain Multi-Framework Network Compliance Crosswalk & POA&M Generator."""
from __future__ import annotations

from app.p4.fw_compliance_poam_crosswalk import (
    generate_compliance_poam_crosswalk,
    render_compliance_poam_markdown,
)


def test_compliance_poam_crosswalk_100_domains():
    res = generate_compliance_poam_crosswalk("telnet enable\nno-auth\n")
    assert res["domains_evaluated"] == 100
    assert res["frameworks_mapped"] == 6
    assert res["poam_items_generated"] >= 10
    assert res["critical_poam_count"] >= 1
    md = render_compliance_poam_markdown(res)
    assert "NIST SP 800-53 Rev 5" in md
    assert "NSA CNSA 2.0" in md
    assert "POAM-NET-001" in md
