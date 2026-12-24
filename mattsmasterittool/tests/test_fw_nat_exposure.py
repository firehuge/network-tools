"""Unit tests for Multi-Vendor NAT / VIP & CISA BOD 23-02 Exposure Auditor."""
from app.p4 import fw_nat_exposure as N


def test_nat_exposure_clean_and_bod_23_02_violations():
    clean = N.audit_nat_exposure(
        "config firewall vip\n  edit web-https\n    set extip 192.0.2.10\n    set mappedip 10.10.10.10\n    set portforward enable\n    set extport 443\n    set mappedport 443\n  next\nend"
    )
    assert clean["vendor"] == "fortigate" and clean["exposure_score"] == 100 and clean["cisa_bod_23_02_ready"] is True
    assert clean["findings"] == []

    risky = N.audit_nat_exposure(
        "config firewall vip\n  edit bad-rdp\n    set extip 192.0.2.20\n    set mappedip 10.10.10.20\n    set portforward disable\n    set extport 3389\n    set mappedport 22\n  next\nend"
    )
    assert risky["cisa_bod_23_02_ready"] is False and risky["exposure_score"] < 40
    fids = {f["finding_id"] for f in risky["findings"]}
    assert {"exposed_rdp_3389", "exposed_ssh_22", "unrestricted_1to1_static_nat"}.issubset(fids)
    md = N.render_nat_exposure_markdown(risky)
    assert "CISA BOD 23-02" in md and "RDP/3389" in md
