"""Tests for v1760 Firewall SWIFT/LoRaWAN/TSN/Matter Suite (FWV74A-FWV74D)."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_swift_iso20022_fix_payment_switch_fw_auditor as fw74a,
    fw_enterprise_lorawan_lpwan_ntn_satellite_backhaul_fw_auditor as fw74b,
    fw_enterprise_tsn_ieee8021qbv_qci_deterministic_ot_fw_auditor as fw74c,
    fw_enterprise_matter_thread_zigbee_ble_border_router_fw_auditor as fw74d,
)


def test_fw74a_swift_iso20022_fix_pass_and_fail():
    ok = fw74a.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "SWIFT" in fw74a.render_markdown(ok)

    bad = fw74a.evaluate_targets([{
        "name": "legacy-fix-router-02",
        "platform": "cleartext-fix",
        "cidr": "198.51.100.101/32",
        "swift_secure_zone_isolated": False,
        "hsm_mtls_and_dual_custody": False,
        "fix_order_routing_tls13_pinned": False,
        "swift_jump_host_mfa_recorded": False,
        "wire_anomaly_and_siem_streamed": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw74b_lorawan_lpwan_ntn_pass_and_fail():
    ok = fw74b.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "LoRaWAN" in fw74b.render_markdown(ok)

    bad = fw74b.evaluate_targets([{
        "name": "field-udp-pf-gw-02",
        "platform": "legacy-udp-1700",
        "cidr": "203.0.113.102/32",
        "basics_station_mtls_no_udp_pf": False,
        "otaa_join_server_key_split": False,
        "ntn_sat_backhaul_ipsec_wrapped": False,
        "rogue_gateway_cert_pinned": True,
        "lpwan_telemetry_vrf_isolated": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw74c_tsn_8021qbv_qci_pass_and_fail():
    ok = fw74c.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "802.1Qbv" in fw74c.render_markdown(ok)

    bad = fw74c.evaluate_targets([{
        "name": "plant2-unpoliced-tsn-02",
        "platform": "unmanaged-tsn",
        "cidr": "198.51.100.103/32",
        "psfp_8021qci_stream_policing": False,
        "gptp_8021as_gm_authenticated": False,
        "tas_8021qbv_gcl_signed": False,
        "cnc_cuc_netconf_mtls_locked": False,
        "tsn_ring_drop_and_jitter_siem": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 0


def test_fw74d_matter_thread_zigbee_ble_pass_and_fail():
    ok = fw74d.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "Matter" in fw74d.render_markdown(ok)

    bad = fw74d.evaluate_targets([{
        "name": "bldg3-flat-iot-br-02",
        "platform": "flat-vlan-br",
        "cidr": "203.0.113.104/32",
        "iot_vlan_vrf_zero_corp_eastwest": False,
        "matter_dac_paa_attestation_valid": False,
        "mdns_dnssd_multicast_bounded": False,
        "nat64_thread_egress_allowlisted": False,
        "signed_ota_and_rogue_ble_alert": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15
