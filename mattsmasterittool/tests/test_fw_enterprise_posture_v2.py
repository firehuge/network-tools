"""Unit tests for Unified 100-Domain Enterprise Network & Firewall Security Posture Index."""
import pytest
from app.p4 import fw_enterprise_posture_v2 as EP


def test_enterprise_posture_multi_domain_and_all_40():
    multi = EP.build_enterprise_network_posture(
        configs_by_domain={
            "mgmt_plane": (
                "aaa new-model\ntacacs server ISE-01\nip ssh version 2\nno ip http server\n"
                "line vty 0 4\n transport input ssh\n exec-timeout 10 0\n"
                "snmp-server group NETOPS v3 priv\nntp authenticate\nvrf definition Mgmt-intf\n"
            ),
            "wifi_wpa3": (
                "wlan Corp-WPA3 10 Corp-WPA3\n security wpa wpa3 enterprise 192-bit eap-tls\n"
                " security pmf mandatory\n peer-to-peer blocking drop\n wids rogue-detection enable\n"
                " radius accounting radsec\n"
            ),
            "ot_ics_purdue": (
                "set rulebase security rules ot-hist from idmz to scada application modbus action allow log-setting siem\n"
                "set rulebase security rules ot-jump from corp to ot-dmz destination jump-host action allow\n"
                "set rulebase security rules interzone-default action deny log-setting siem\n"
            ),
        }
    )
    assert multi["domains_evaluated"] == 3
    assert multi["overall_score"] == 100
    assert multi["overall_grade"] == "A"
    assert multi["enterprise_ready"] is True
    assert multi["ready_domains"] == 3
    assert multi["at_risk_domains"] == 0

    full = EP.build_enterprise_network_posture(
        "set rulebase security rules allow-https from trust to untrust service https action allow log-setting siem\n"
    )
    assert full["domains_evaluated"] == 100
    md = EP.render_enterprise_network_posture_markdown(full)
    assert "Unified 100-Domain Enterprise Network" in md
    assert "mgmt_plane" in md


def test_enterprise_posture_empty_raises():
    with pytest.raises(ValueError):
        EP.build_enterprise_network_posture("")
