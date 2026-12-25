"""Unit tests for v15.2.0 Firewall Suite (NDR Zeek/Suricata JA4+ Beaconing, Protective DNS RPZ/DoH Guard, VoIP SIP SBC SRTP/TLS & Toll Fraud, Multi-Cloud Egress FQDN Firewall)."""
from app.p4.fw_enterprise_ndr_east_west_zeek_suricata_ja4_beaconing_sensor_auditor import audit_ndr_zeek_suricata_ja4_beaconing, render_markdown as md_ndr
from app.p4.fw_enterprise_protective_dns_rpz_doh_dot_exfil_resolver_enforcement_auditor import audit_pdns_rpz_doh_dot_exfil_guard, render_markdown as md_pdns
from app.p4.fw_enterprise_voip_sip_sbc_srtp_tls_toll_fraud_pbx_perimeter_auditor import audit_voip_sip_sbc_srtp_tls_tollfraud, render_markdown as md_sbc
from app.p4.fw_enterprise_cloud_egress_nat_gateway_fqdn_firewall_vpc_exfil_auditor import audit_cloud_egress_fqdn_fw_nat_exfil, render_markdown as md_cloud


def test_ndr_zeek_suricata_ja4_beaconing_auditor():
    rep = audit_ndr_zeek_suricata_ja4_beaconing()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise NDR (Corelight Zeek / Suricata / JA4+) East-West Sensor Audit" in md_ndr(rep)


def test_pdns_rpz_doh_dot_exfil_guard_auditor():
    rep = audit_pdns_rpz_doh_dot_exfil_guard()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Protective DNS (PDNS / RPZ / DoH-DoT Bypass Guard) Audit" in md_pdns(rep)


def test_voip_sip_sbc_srtp_tls_tollfraud_auditor():
    rep = audit_voip_sip_sbc_srtp_tls_tollfraud()
    assert rep["total_perimeters"] == 2
    assert rep["critical_perimeters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise VoIP / SIP Session Border Controller (SBC) SRTP/TLS & Toll-Fraud Audit" in md_sbc(rep)


def test_cloud_egress_fqdn_fw_nat_exfil_auditor():
    rep = audit_cloud_egress_fqdn_fw_nat_exfil()
    assert rep["total_vpcs"] == 2
    assert rep["critical_vpcs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Multi-Cloud Egress NAT Gateway & FQDN Firewall Exfiltration Audit" in md_cloud(rep)
