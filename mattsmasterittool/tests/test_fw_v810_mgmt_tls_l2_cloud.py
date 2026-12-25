"""Tests for MMIT v8.1+ TLS Decryption, Mgmt Plane, L2 STP/Storm & Cloud Egress PrivateLink suite."""
from app.p4.fw_ssl_tls_decryption_privacy_auditor import audit_tls_decryption, render_tls_decryption_md
from app.p4.fw_snmp_netconf_mgmt_plane_auditor import audit_mgmt_plane, render_mgmt_plane_md
from app.p4.fw_multicast_igmp_pim_l2_storm_auditor import audit_l2_storm, render_l2_storm_md
from app.p4.fw_cloud_egress_nat_privatelink_auditor import audit_cloud_egress, render_cloud_egress_md


def test_tls_decryption_privacy_auditor():
    res = audit_tls_decryption()
    assert res["policies_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "NGFW SSL/TLS Decryption" in render_tls_decryption_md(res)


def test_mgmt_plane_snmp_netconf_auditor():
    res = audit_mgmt_plane()
    assert res["devices_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Network Management Plane" in render_mgmt_plane_md(res)


def test_l2_stp_storm_control_auditor():
    res = audit_l2_storm()
    assert res["switches_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Layer-2 STP, Storm Control" in render_l2_storm_md(res)


def test_cloud_egress_nat_privatelink_auditor():
    res = audit_cloud_egress()
    assert res["vpcs_audited"] == 3
    assert res["rows"][0]["status"] == "PASS"
    assert res["rows"][2]["status"] == "FAIL"
    assert "Cloud Egress NAT, PrivateLink" in render_cloud_egress_md(res)
