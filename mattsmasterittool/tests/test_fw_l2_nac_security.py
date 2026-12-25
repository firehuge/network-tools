"""Unit tests for Multi-Vendor L2 Switch, 802.1X NAC & VLAN Security Auditor."""
from app.p4 import fw_l2_nac_security as L


def test_l2_nac_hardened_and_exposed():
    good = L.audit_l2_nac_security(
        "dot1x system-auth-control\n"
        "ip dhcp snooping\n"
        "ip arp inspection vlan 10\n"
        "spanning-tree portfast bpduguard default\n"
        "interface Gi1/0/1\n switchport port-security\n authentication port-control auto\n switchport trunk native vlan 999"
    )
    assert good["vendor"] == "iosxe" and good["l2_nac_score"] == 100 and good["disa_stig_l2_ready"] is True

    bad = L.audit_l2_nac_security("interface Gi1/0/1\n switchport mode trunk\n switchport trunk native vlan 1")
    assert bad["disa_stig_l2_ready"] is False and bad["l2_nac_score"] < 30
    md = L.render_l2_nac_markdown(bad)
    assert "DISA STIG L2S" in md and "no_native_vlan_1_trunks" in md
