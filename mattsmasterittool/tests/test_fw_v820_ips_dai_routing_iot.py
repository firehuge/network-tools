"""Tests for MMIT v8.2+ IPS/IDS Tuning, DHCP/DAI Spoof, Routing Auth/BFD & Shadow IoT suite."""
from app.p4.fw_ips_ids_signature_tuning_auditor import audit_ips_tuning, render_ips_tuning_md
from app.p4.fw_dhcp_snooping_arp_ndp_spoof_auditor import audit_first_hop_spoof, render_first_hop_spoof_md
from app.p4.fw_bgp_ospf_routing_auth_bfd_auditor import audit_routing_auth, render_routing_auth_md
from app.p4.fw_network_asset_shadow_iot_discovery_auditor import audit_shadow_iot, render_shadow_iot_md


def test_ips_ids_signature_tuning_auditor():
    res = audit_ips_tuning()
    assert res["sensors_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "NGFW IPS/IDS Signature Currency" in render_ips_tuning_md(res)


def test_dhcp_snooping_dai_spoof_auditor():
    res = audit_first_hop_spoof()
    assert res["vlans_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "DHCP Snooping, DAI" in render_first_hop_spoof_md(res)


def test_routing_protocol_auth_bfd_auditor():
    res = audit_routing_auth()
    assert res["routers_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Core Routing Protocol Auth" in render_routing_auth_md(res)


def test_shadow_iot_unmanaged_asset_auditor():
    res = audit_shadow_iot()
    assert res["zones_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Unmanaged Asset, Shadow IoT/OT" in render_shadow_iot_md(res)
