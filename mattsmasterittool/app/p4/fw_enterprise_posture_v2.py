"""Unified 100-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Posture Index.

Aggregates all 100 MMIT multi-vendor network and firewall security auditors into a single
boardroom-ready executive posture index (supporting either a unified config export,
a domain subset, or per-domain exports via `configs_by_domain`):
1. Zero-Trust Micro-Segmentation (NIST SP 800-207)
2. IPsec & IKEv2 FIPS 140-3 Crypto (NIST SP 800-77)
3. NAT/VIP Exposure (CISA BOD 23-02)
4. Object Hygiene (unused/duplicate/broad objects)
5. HA & DR Failover Readiness (NIST SP 800-34)
6. SIEM & Event Logging (OMB M-21-31 / NIST SP 800-92)
7. BGP Routing & RPKI Security (RFC 7454 / NIST SP 800-189)
8. Protective DNS & Egress Filtering (CISA Protective DNS / NIST SP 800-81-2)
9. TLS Decryption & Cipher Inspection (NIST SP 800-52r2)
10. L2 Switchport & 802.1X NAC Hardening (DISA STIG L2S)
11. DDoS & Flood Protection (NIST SP 800-53 SC-5)
12. SD-WAN & SASE Edge Security (NIST SP 800-207 / CISA Cloud TRA)
13. WAF & OWASP API Security (PCI-DSS 4.0 Req 6.4.2)
14. ZTNA & Remote-Access VPN (CISA ZTMM / OMB M-22-09)
15. Multi-Cloud VPC / SG / NACL / NSG (CIS Cloud / NIST SC-7)
16. OT / ICS / SCADA Purdue-Model Segmentation (IEC 62443-3-3 / NIST SP 800-82r3)
17. Enterprise Wi-Fi & WPA3-Enterprise (NIST SP 800-153 / PCI-DSS 4.0)
18. IPv6 & Dual-Stack Security (OMB M-21-07 / RFC 4890)
19. Network Management-Plane, SNMPv3, NTP & OOB (DISA STIG / NIST CM-7 & AU-8)
"""
from __future__ import annotations

from typing import Any, Callable

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import (
    apiq,
    fw_bgp_routing,
    fw_cloud_vpc_sg,
    fw_ddos_protection,
    fw_dns_egress,
    fw_ha_dr,
    fw_igp_ospf_isis_security,
    fw_ipv6_dualstack,
    fw_l2_nac_security,
    fw_mgmt_plane,
    fw_nat_exposure,
    fw_object_hygiene,
    fw_ot_ics_purdue,
    fw_sdwan_edge,
    fw_segmentation,
    fw_siem_logging,
    fw_tls_inspect,
    fw_vpn_fips,
    fw_waf_api_shield,
    fw_wireguard_mesh_vpn,
    fw_multicast_pim_igmp_security,
    fw_net_automation_gitops_drift,
    fw_mpls_vrf_l3vpn_isolation,
    fw_cellular_5g_private_apn_security,
    fw_anycast_gslb_resilience,
    fw_sdn_fabric_controller_security,
    fw_network_deception_honeypot,
    fw_satellite_starlink_wan_security,
    fw_optical_dwdm_layer1_security,
    fw_threat_intel_edl_feed_security,
    fw_cross_domain_data_diode_security,
    fw_encrypted_dns_doh_ech_control,
    fw_network_hsm_kms_transport_security,
    fw_ai_rdma_rocev2_fabric_security,
    fw_quic_http3_transport_security,
    fw_bms_pacs_poe_isolation,
    fw_ptp_ieee1588_timing_security,
    fw_ebpf_cilium_runtime_network,
    fw_cgnat_nat64_carrier_security,
    fw_split_tunnel_local_breakout,
    fw_ztp_secure_bootstrap_security,
    fw_gnmi_netconf_telemetry_security,
    fw_segment_routing_srv6_security,
    fw_zt_connector_tunnel_security,
    fw_dci_multisite_stretch_security,
    fw_tls_revocation_ocsp_crl_security,
    fw_hw_secure_boot_firmware_integrity,
    fw_branch_pos_pci_segmentation,
    fw_ipv6_transition_tunnel_security,
    fw_policy_shadow_any_governance,
    fw_govcloud_privatelink_interconnect,
    fw_ai_llm_mcp_egress_gateway,
    fw_nat_pool_session_dos_security,
    fw_appid_l7_identity_firewall,
    fw_dns_rpz_tunneling_defense,
    fw_k8s_gateway_api_ingress_security,
    fw_webrtc_turn_media_perimeter,
    fw_net_dr_golden_rollback_security,
    fw_ztna_clientless_rdp_ssh_bastion,
    fw_waf_api_schema_bot_defense,
    fw_cloud_egress_fqdn_nat_gateway,
    fw_sdwan_app_aware_overlay_security,
    fw_bgp_flowspec_rtbh_ddos_scrubbing,
    fw_nac_8021x_mab_quarantine_security,
    fw_microsegmentation_host_firewall_policy,
    fw_pqc_hybrid_tls_ipsec_readiness,
    fw_out_of_band_console_bmc_security,
    fw_soar_automated_containment_playbooks,
    fw_wifi_wpa3,
    fw_aaa_radius_tacacs,
    fw_adc_loadbalancer,
    fw_ips_threat_prev,
    fw_k8s_netpol_mesh,
    fw_microseg_east_west,
    fw_netflow_ndr,
    fw_pki_cert_lifecycle,
    fw_swg_egress_proxy,
    fw_change_blast_radius,
    fw_config_backup_dr,
    fw_dnssec_zone_security,
    fw_evpn_vxlan_fabric,
    fw_voip_sip_sbc,
    fw_ntp_time_security,
    fw_rule_decommission,
    fw_wan_cloud_interconnect,
    fw_cdn_edge_bot_shield,
    fw_email_gateway_dmarc,
    fw_dhcp_ipam_security,
    fw_macsec_link_encryption,
    fw_api_gateway_mtls,
    fw_snmp_telemetry_security,
    fw_bgp_rpki_manrs,
    fw_packet_broker_tap,
    fw_sase_casb_dlp,
    fw_ssl_vpn_edge,
    fw_post_quantum_tls_vpn,
    fw_zero_trust_segmentation_policy,
    fw_iot_nac_profiling,
    fw_oob_bastion_console,
    fw_san_storage_network,
    fw_ztna_remote_access,
)
from .apiq import ApiError

router = APIRouter()

COLS_ENTERPRISE_NET_POSTURE = (
    ("domains_evaluated", "Number of network & firewall security domains audited", "int"),
    ("overall_score", "Unified 0-100 Enterprise Network & Firewall Security Posture Score", "int"),
    ("overall_grade", "Executive letter grade (A-F)"),
    ("enterprise_ready", "Whether overall score >= 80 with zero failing (<60) domains", "bool"),
    ("ready_domains", "Count of domains passing their compliance baseline", "int"),
    ("at_risk_domains", "Count of domains scoring below 80", "int"),
    ("domains", "Per-domain scores, grades, and compliance readiness", "list"),
    ("top_recommendations", "Deduplicated top cross-domain hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


# (domain_key, human_label, runner_fn, score_key, ready_key_or_none)
_DOMAIN_REGISTRY: list[tuple[str, str, Callable[[str, str], dict[str, Any]], str, str | None]] = [
    ("segmentation", "Zero-Trust Micro-Segmentation (NIST 800-207)", lambda t, v: fw_segmentation.audit_zero_trust_segmentation(t, vendor=v), "zero_trust_score", None),
    ("vpn_fips", "IPsec/IKEv2 FIPS 140-3 Crypto (NIST 800-77)", lambda t, v: fw_vpn_fips.audit_vpn_fips(t, vendor=v), "fips_score", None),
    ("nat_exposure", "NAT/VIP Exposure (CISA BOD 23-02)", lambda t, v: fw_nat_exposure.audit_nat_exposure(t, vendor=v), "exposure_score", None),
    ("object_hygiene", "Object Hygiene & Bloat Control", lambda t, v: fw_object_hygiene.audit_object_hygiene(t, vendor=v), "hygiene_score", None),
    ("ha_dr", "HA & DR Failover Readiness (NIST 800-34)", lambda t, v: fw_ha_dr.audit_ha_dr_readiness(t, vendor=v), "ha_score", None),
    ("siem_logging", "SIEM Logging & Telemetry (OMB M-21-31)", lambda t, v: fw_siem_logging.audit_siem_logging(t, vendor=v), "logging_score", None),
    ("bgp_routing", "BGP Routing & RPKI (RFC 7454)", lambda t, v: fw_bgp_routing.audit_bgp_routing(t, vendor=v), "routing_score", None),
    ("dns_egress", "Protective DNS & Egress (CISA PDNS)", lambda t, v: fw_dns_egress.audit_dns_egress(t, vendor=v), "dns_egress_score", "protective_dns_ready"),
    ("tls_inspect", "TLS Decryption & Ciphers (NIST 800-52r2)", lambda t, v: fw_tls_inspect.audit_tls_inspect(t, vendor=v), "tls_inspect_score", "nist_800_52_ready"),
    ("l2_nac", "L2 Switchport & 802.1X NAC (DISA STIG)", lambda t, v: fw_l2_nac_security.audit_l2_nac_security(t, vendor=v), "l2_nac_score", "disa_stig_l2_ready"),
    ("ddos_protection", "DDoS & Flood Protection (NIST SC-5)", lambda t, v: fw_ddos_protection.audit_ddos_protection(t, vendor=v), "ddos_score", "sc5_ddos_ready"),
    ("sdwan_edge", "SD-WAN & SASE Edge (CISA Cloud TRA)", lambda t, v: fw_sdwan_edge.audit_sdwan_edge(t, vendor=v), "sdwan_score", "sase_edge_ready"),
    ("waf_api", "WAF & OWASP API Security (PCI-DSS 4.0)", lambda t, v: fw_waf_api_shield.audit_waf_api_shield(t, vendor=v), "waf_score", "pci_waf_ready"),
    ("ztna_remote_access", "ZTNA & Remote Access (CISA ZTMM)", lambda t, v: fw_ztna_remote_access.audit_ztna_remote_access(t, vendor=v), "ztna_score", "ztna_ready"),
    ("cloud_vpc_sg", "Multi-Cloud VPC/SG/NSG (CIS Cloud)", lambda t, v: fw_cloud_vpc_sg.audit_cloud_vpc_sg(t, provider=v), "cloud_fw_score", "cis_cloud_ready"),
    ("ot_ics_purdue", "OT/ICS Purdue Segmentation (IEC 62443)", lambda t, v: fw_ot_ics_purdue.audit_ot_ics_purdue(t, vendor=v), "ot_purdue_score", "iec62443_ready"),
    ("wifi_wpa3", "Enterprise Wi-Fi & WPA3 (NIST 800-153)", lambda t, v: fw_wifi_wpa3.audit_wifi_wpa3(t, vendor=v), "wifi_score", "nist_wifi_ready"),
    ("ipv6_dualstack", "IPv6 & Dual-Stack (OMB M-21-07)", lambda t, v: fw_ipv6_dualstack.audit_ipv6_dualstack(t, vendor=v), "ipv6_score", "omb_m2107_ready"),
    ("mgmt_plane", "Management-Plane, SNMPv3 & OOB (DISA STIG)", lambda t, v: fw_mgmt_plane.audit_mgmt_plane(t, vendor=v), "mgmt_score", "stig_mgmt_ready"),
    ("k8s_netpol_mesh", "Kubernetes NetworkPolicy & Service-Mesh mTLS (NSA/CISA)", lambda t, v: fw_k8s_netpol_mesh.audit_k8s_netpol_mesh(t), "k8s_net_score", "nsa_k8s_ready"),
    ("adc_loadbalancer", "Load Balancer, ADC & Reverse-Proxy (NIST 800-52r2)", lambda t, v: fw_adc_loadbalancer.audit_adc_loadbalancer(t, vendor=v), "adc_score", "adc_hardened_ready"),
    ("netflow_ndr", "NetFlow/IPFIX, SPAN/TAP & NDR Readiness (OMB M-21-31)", lambda t, v: fw_netflow_ndr.audit_netflow_ndr(t, vendor=v), "telemetry_score", "ndr_visibility_ready"),
    ("swg_egress_proxy", "Secure Web Gateway & Egress Proxy (CISA TIC 3.0)", lambda t, v: fw_swg_egress_proxy.audit_swg_egress_proxy(t, vendor=v), "swg_score", "tic3_egress_ready"),
    ("microseg_east_west", "East-West Microsegmentation (NIST 800-207 / ZTMM)", lambda t, v: fw_microseg_east_west.audit_microseg_east_west(t, vendor=v), "microseg_score", "zero_trust_ew_ready"),
    ("aaa_radius_tacacs", "Network AAA, TACACS+, RadSec & 802.1X (DISA STIG)", lambda t, v: fw_aaa_radius_tacacs.audit_aaa_radius_tacacs(t, vendor=v), "aaa_score", "stig_aaa_ready"),
    ("pki_cert_lifecycle", "Network PKI, ACME/EST & CNSA 2.0 PQC (NIST 800-52r2)", lambda t, v: fw_pki_cert_lifecycle.audit_pki_cert_lifecycle(t, vendor=v), "pki_score", "cert_automation_ready"),
    ("ips_threat_prev", "NGFW IDS/IPS & C2 DNS Sinkhole (PCI-DSS 4.0 / SI-4)", lambda t, v: fw_ips_threat_prev.audit_ips_threat_prev(t, vendor=v), "ips_score", "inline_prevention_ready"),
    ("evpn_vxlan_fabric", "Spine-Leaf & EVPN-VXLAN DC Fabric (RFC 7432 / SC-7)", lambda t, v: fw_evpn_vxlan_fabric.audit_evpn_vxlan_fabric(t, vendor=v), "fabric_score", "dc_fabric_ready"),
    ("change_blast_radius", "Pre-Change Blast-Radius & CAB Risk Gate (NIST CM-3)", lambda t, v: fw_change_blast_radius.audit_change_blast_radius(t, vendor=v), "change_safety_score", "safe_for_cab_approval"),
    ("config_backup_dr", "Config Backup, Drift & Ransomware DR (NIST CP-9)", lambda t, v: fw_config_backup_dr.audit_config_backup_dr(t, vendor=v), "backup_dr_score", "ransomware_recovery_ready"),
    ("voip_sip_sbc", "VoIP, SIP Trunking, SRTP & SBC Firewall (NIST 800-58)", lambda t, v: fw_voip_sip_sbc.audit_voip_sip_sbc(t, vendor=v), "voip_score", "nist_800_58_ready"),
    ("dnssec_zone_security", "Authoritative DNS, DNSSEC, TSIG & RRL (NIST 800-81-2)", lambda t, v: fw_dnssec_zone_security.audit_dnssec_zone_security(t, vendor=v), "dnssec_score", "nist_800_81_ready"),
    ("wan_cloud_interconnect", "Direct Connect, ExpressRoute & MPLS WAN (NIST SC-7/SC-8)", lambda t, v: fw_wan_cloud_interconnect.audit_wan_cloud_interconnect(t, vendor=v), "wan_interconnect_score", "tic3_wan_ready"),
    ("rule_decommission", "Rule Hit-Count & Stale-Policy Decommission (PCI 1.2.7)", lambda t, v: fw_rule_decommission.audit_rule_decommission(t, vendor=v), "lifecycle_score", "pci_recert_ready"),
    ("ntp_time_security", "NTP, NTS & Forensic Time-Sync Security (NIST AU-8)", lambda t, v: fw_ntp_time_security.audit_ntp_time_security(t, vendor=v), "time_sync_score", "nist_au8_ready"),
    ("oob_bastion_console", "OOB Console, BMC/IPMI VLAN & SSH Bastion (NIST AC-17)", lambda t, v: fw_oob_bastion_console.audit_oob_bastion_console(t, vendor=v), "oob_security_score", "nist_ac17_oob_ready"),
    ("iot_nac_profiling", "IoT, BMS & Medical-Device NAC Profiling (NIST 800-213)", lambda t, v: fw_iot_nac_profiling.audit_iot_nac_profiling(t, vendor=v), "iot_nac_score", "nist_800_213_ready"),
    ("san_storage_network", "SAN, iSCSI, Fibre Channel & NVMe-oF Fabric (NIST 800-209)", lambda t, v: fw_san_storage_network.audit_san_storage_network(t, vendor=v), "san_security_score", "nist_800_209_ready"),
    ("cdn_edge_bot_shield", "CDN Edge WAF, Bot Shield & Origin Lockdown (NIST SC-5)", lambda t, v: fw_cdn_edge_bot_shield.audit_cdn_edge_bot_shield(t, vendor=v), "cdn_edge_score", "origin_shield_ready"),
    ("email_gateway_dmarc", "Secure Email Gateway, DMARC & MTA-STS (CISA BOD 18-01)", lambda t, v: fw_email_gateway_dmarc.audit_email_gateway_dmarc(t, vendor=v), "email_sec_score", "bod_18_01_ready"),
    ("dhcp_ipam_security", "DHCP Snooping, IPAM, DAI & IPv6 RA-Guard (NIST SC-7 / RFC 6105)", lambda t, v: fw_dhcp_ipam_security.audit_dhcp_ipam_security(t, vendor=v), "dhcp_ipam_score", "stig_dhcp_ready"),
    ("macsec_link_encryption", "IEEE 802.1AE MACsec L2 Link Encryption & MKA (NIST SC-8 / CSfC)", lambda t, v: fw_macsec_link_encryption.audit_macsec_link_encryption(t, vendor=v), "macsec_score", "csfc_l2_ready"),
    ("api_gateway_mtls", "API Gateway mTLS, OAuth2/JWT & Rate Limiting (NIST 800-204B)", lambda t, v: fw_api_gateway_mtls.audit_api_gateway_mtls(t, vendor=v), "api_gw_score", "nist_800_204b_ready"),
    ("snmp_telemetry_security", "SNMPv3 authPriv & gNMI/NETCONF Streaming Telemetry (DISA STIG)", lambda t, v: fw_snmp_telemetry_security.audit_snmp_telemetry_security(t, vendor=v), "telemetry_sec_score", "stig_snmp_ready"),
    ("bgp_rpki_manrs", "BGP RPKI Route Origin Validation & MANRS Peering (RFC 6811)", lambda t, v: fw_bgp_rpki_manrs.audit_bgp_rpki_manrs(t, vendor=v), "rpki_manrs_score", "manrs_ready"),
    ("packet_broker_tap", "Network Packet Broker (NPB), Passive TAP/SPAN & Visibility (SI-4)", lambda t, v: fw_packet_broker_tap.audit_packet_broker_tap(t, vendor=v), "visibility_score", "tic3_visibility_ready"),
    ("sase_casb_dlp", "SASE, SSE, CASB & Inline Cloud-DLP Edge Security (CISA ZTMM)", lambda t, v: fw_sase_casb_dlp.audit_sase_casb_dlp(t, vendor=v), "sase_dlp_score", "ztmm_sse_ready"),
    ("ssl_vpn_edge", "SSL-VPN & Remote-Access Edge Appliance Hardening (CISA ED 24-01)", lambda t, v: fw_ssl_vpn_edge.audit_ssl_vpn_edge(t, vendor=v), "ssl_vpn_score", "cisa_ed_2401_ready"),
    ("post_quantum_tls_vpn", "Post-Quantum Hybrid TLS 1.3 & IKEv2 PPK Readiness (NSA CNSA 2.0 / FIPS 203)", lambda t, v: fw_post_quantum_tls_vpn.audit_post_quantum_tls_vpn(t, vendor=v), "pqc_cnsa_score", "cnsa_20_ready"),
    ("zero_trust_segmentation_policy", "Zero-Trust Policy-as-Code & Identity Micro-Perimeter (NIST SP 800-207 / DoD ZTRA)", lambda t, v: fw_zero_trust_segmentation_policy.audit_zero_trust_segmentation_policy(t, vendor=v), "zt_policy_score", "nist_800_207_ready"),
    ("igp_ospf_isis_security", "OSPF & IS-IS Interior Gateway Protocol (IGP) Routing Security (NIST SP 800-189 / DISA STIG)", lambda t, v: fw_igp_ospf_isis_security.audit_igp_ospf_isis_security(t, vendor=v), "igp_security_score", "stig_igp_ready"),
    ("wireguard_mesh_vpn", "WireGuard & Overlay Mesh VPN Security (NIST SP 800-77r1 / CISA ZTMM)", lambda t, v: fw_wireguard_mesh_vpn.audit_wireguard_mesh_vpn(t, vendor=v), "mesh_vpn_score", "ztmm_mesh_ready"),
    ("multicast_pim_igmp", "IP Multicast, PIM-SM/SSM & IGMP Snooping Security (DISA STIG / RFC 4607)", lambda t, v: fw_multicast_pim_igmp_security.audit_multicast_pim_igmp_security(t, vendor=v), "multicast_score", "stig_multicast_ready"),
    ("netdevops_gitops", "Network Automation, IaC/GitOps & NetDevOps Pipeline Security (NIST CM-3)", lambda t, v: fw_net_automation_gitops_drift.audit_net_automation_gitops_drift(t, vendor=v), "netdevops_score", "nist_cm3_gitops_ready"),
    ("mpls_vrf_l3vpn", "MPLS L3VPN, VRF-Lite Route-Leaking & PE-CE Isolation (NIST SC-7 / RFC 4364)", lambda t, v: fw_mpls_vrf_l3vpn_isolation.audit_mpls_vrf_l3vpn_isolation(t, vendor=v), "mpls_vrf_score", "stig_mpls_ready"),
    ("private_5g_gtp", "Private 5G / LTE APN, MEC & GTP/PFCP Firewall Security (NIST SP 1800-33 / CISA 5G)", lambda t, v: fw_cellular_5g_private_apn_security.audit_private_5g_gtp_firewall(t, vendor=v), "private_5g_score", "cisa_5g_ready"),
    ("anycast_gslb", "GSLB, Anycast BGP/DNS Failover & Multi-Region Edge Resilience (NIST CP-10 / SC-5)", lambda t, v: fw_anycast_gslb_resilience.audit_anycast_gslb_resilience(t, vendor=v), "gslb_resilience_score", "cp10_gslb_ready"),
    ("sdn_fabric_controller", "SDN Controller, Cisco ACI / NSX / Catalyst Center Fabric Security (NIST CM-7 / SC-7)", lambda t, v: fw_sdn_fabric_controller_security.audit_sdn_fabric_controller(t, vendor=v), "sdn_security_score", "stig_sdn_ready"),
    ("network_deception", "Network Deception, Canary Tokens & Internal Honeypot Containment (MITRE Engage / NIST SC-26)", lambda t, v: fw_network_deception_honeypot.audit_network_deception_honeypot(t, vendor=v), "deception_score", "mitre_engage_ready"),
    ("satellite_wan_security", "LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security (CISA / NIST SC-8)", lambda t, v: fw_satellite_starlink_wan_security.audit_satellite_starlink_wan(t, vendor=v), "satellite_wan_score", "cisa_satwan_ready"),
    ("optical_dwdm_layer1", "Optical DWDM / OTN Layer-1 Transport Encryption & Fiber-Tap Security (NIST SC-8 / CSfC)", lambda t, v: fw_optical_dwdm_layer1_security.audit_optical_dwdm_layer1(t, vendor=v), "optical_l1_score", "csfc_optical_ready"),
    ("threat_intel_edl_feeds", "NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Security (NIST SI-4 / CISA AIS)", lambda t, v: fw_threat_intel_edl_feed_security.audit_threat_intel_edl_feeds(t, vendor=v), "edl_security_score", "cisa_ais_edl_ready"),
    ("cross_domain_data_diode", "Cross-Domain Solution (CDS), Unidirectional Data Diode & Air-Gap Security (NSA RTB / NIST SC-7)", lambda t, v: fw_cross_domain_data_diode_security.audit_cross_domain_data_diode(t, vendor=v), "cds_diode_score", "nsa_rtb_ready"),
    ("encrypted_dns_doh_ech", "Encrypted DNS (DoH/DoT/DoQ) & TLS ECH Egress Visibility & Control (NSA/CISA / NIST SC-7)", lambda t, v: fw_encrypted_dns_doh_ech_control.audit_encrypted_dns_doh_ech(t, vendor=v), "encrypted_dns_score", "nsa_doh_ready"),
    ("hsm_kms_transport", "Network-Attached HSM & KMS Transport Security (FIPS 140-3 L3 / NIST SP 800-57)", lambda t, v: fw_network_hsm_kms_transport_security.audit_hsm_kms_transport(t, vendor=v), "hsm_transport_score", "fips_hsm_ready"),
    ("ai_rdma_rocev2_fabric", "AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand Fabric Security (NIST SC-7/SC-8/SC-5)", lambda t, v: fw_ai_rdma_rocev2_fabric_security.audit_ai_rdma_rocev2_fabric(t, vendor=v), "rdma_fabric_score", "ai_fabric_ready"),
    ("quic_http3_transport", "HTTP/3, QUIC (UDP/443) & Encrypted Transport Inspection Security (NSA/CISA / NIST SC-7)", lambda t, v: fw_quic_http3_transport_security.audit_quic_http3_transport(t, vendor=v), "quic_security_score", "quic_visibility_ready"),
    ("bms_pacs_poe_isolation", "Smart-Building BMS, PACS/CCTV & PoE Campus Network Isolation (NIST PE-3 / SC-7)", lambda t, v: fw_bms_pacs_poe_isolation.audit_bms_pacs_poe_isolation(t, vendor=v), "bms_poe_score", "facility_net_ready"),
    ("ptp_ieee1588_timing", "Precision Time Protocol (PTP / IEEE 1588v2) & PNT Timing Security (NIST SC-45 / CISA PNT)", lambda t, v: fw_ptp_ieee1588_timing_security.audit_ptp_ieee1588_timing(t, vendor=v), "ptp_security_score", "cisa_pnt_ready"),
    ("ebpf_cilium_runtime", "Cloud-Native eBPF / Cilium Host-Firewall & Tetragon Runtime Network Security (NIST SP 800-190)", lambda t, v: fw_ebpf_cilium_runtime_network.audit_ebpf_cilium_runtime(t, vendor=v), "ebpf_network_score", "ebpf_runtime_ready"),
    ("cgnat_nat64_carrier", "Carrier-Grade NAT (CGNAT / NAT64 / DNS64) & Subscriber Attribution (RFC 6888 / NIST AU-3)", lambda t, v: fw_cgnat_nat64_carrier_security.audit_cgnat_nat64_carrier(t, vendor=v), "cgnat_security_score", "rfc6888_ready"),
    ("split_tunnel_local_breakout", "SD-Branch & SASE Local-Breakout Split-Tunnel Security (CISA TIC 3.0 / NIST SP 800-46r2)", lambda t, v: fw_split_tunnel_local_breakout.audit_split_tunnel_local_breakout(t, vendor=v), "split_tunnel_score", "tic3_breakout_ready"),
    ("ztp_secure_bootstrap", "Zero-Touch Provisioning (ZTP / SZTP) & Secure Device Bootstrap (RFC 8572 / IEEE 802.1AR)", lambda t, v: fw_ztp_secure_bootstrap_security.audit_ztp_secure_bootstrap(t, vendor=v), "score", "sztp_ready"),
    ("gnmi_netconf_telemetry", "Model-Driven Streaming Telemetry (gNMI) & NETCONF/RESTCONF Security (RFC 6242 / 8040 / 8341)", lambda t, v: fw_gnmi_netconf_telemetry_security.audit_gnmi_netconf_telemetry(t, vendor=v), "score", "telemetry_hardened"),
    ("segment_routing_srv6", "Segment Routing (SR-MPLS / SRv6) & PCE Path-Control Security (RFC 8754 / 8253)", lambda t, v: fw_segment_routing_srv6_security.audit_segment_routing_srv6(t, vendor=v), "score", "srv6_hardened"),
    ("zt_connector_tunnel", "Zero-Trust App Connector & Outbound-Only Tunnel Security (CISA ZTMM / NIST 800-207)", lambda t, v: fw_zt_connector_tunnel_security.audit_zt_connector_tunnel(t, vendor=v), "score", "zt_connector_ready"),
    ("dci_multisite_stretch", "Data-Center Interconnect (DCI) & Multi-Site EVPN/VXLAN Stretch Security (RFC 9014)", lambda t, v: fw_dci_multisite_stretch_security.audit_dci_multisite_stretch(t, vendor=v), "score", "dci_hardened"),
    ("tls_revocation_ocsp_crl", "TLS Certificate Revocation (OCSP Stapling, CRL & CA Pinning) Enforcement (NIST 800-52r2)", lambda t, v: fw_tls_revocation_ocsp_crl_security.audit_tls_revocation_ocsp_crl(t, vendor=v), "score", "revocation_hardened"),
    ("hw_secure_boot_firmware", "Network Hardware Supply-Chain, TPM/Secure-Boot & Firmware Integrity (NIST SP 800-193)", lambda t, v: fw_hw_secure_boot_firmware_integrity.audit_hw_secure_boot_firmware(t, vendor=v), "score", "firmware_resilient"),
    ("branch_pos_pci_segmentation", "Micro-Branch, Retail/POS & PCI-DSS 4.0 CDE Network Segmentation (PCI-DSS 4.0 Req 1/10)", lambda t, v: fw_branch_pos_pci_segmentation.audit_branch_pos_pci_segmentation(t, vendor=v), "score", "pci_cde_ready"),
    ("ipv6_transition_tunnel", "IPv6 Transition-Tunneling (6to4/Teredo/ISATAP) & Extension-Header Security (RFC 6169/9098)", lambda t, v: fw_ipv6_transition_tunnel_security.audit_ipv6_transition_tunnel(t, vendor=v), "score", "ipv6_transition_hardened"),
    ("policy_shadow_any_governance", "Firewall Policy Any-Any Exposure, Shadowing & Rule-Review Governance (NIST SP 800-41r1)", lambda t, v: fw_policy_shadow_any_governance.audit_policy_shadow_any_governance(t, vendor=v), "score", "policy_governed"),
    ("govcloud_privatelink_interconnect", "GovCloud PrivateLink, Direct Connect & ExpressRoute Interconnect Security (FedRAMP High)", lambda t, v: fw_govcloud_privatelink_interconnect.audit_govcloud_privatelink_interconnect(t, vendor=v), "score", "govcloud_interconnect_ready"),
    ("ai_llm_mcp_egress_gateway", "AI / LLM Inference & MCP Egress Gateway Network Micro-Perimeter (NIST AI RMF / OWASP LLM)", lambda t, v: fw_ai_llm_mcp_egress_gateway.audit_ai_llm_mcp_egress_gateway(t, vendor=v), "score", "ai_egress_hardened"),
    ("nat_pool_session_dos", "Firewall NAT Pool Exhaustion, Port-Randomization & Session-Table DoS (RFC 6056 / SC-5)", lambda t, v: fw_nat_pool_session_dos_security.audit_nat_pool_session_dos(t, vendor=v), "score", "session_dos_hardened"),
    ("appid_l7_identity_firewall", "NGFW Layer-7 App-ID, User-ID & Identity-Aware Micro-Perimeter (NIST 800-207 / CISA ZTMM)", lambda t, v: fw_appid_l7_identity_firewall.audit_appid_l7_identity_firewall(t, vendor=v), "score", "l7_identity_hardened"),
    ("dns_rpz_tunneling_defense", "DNS Firewall, RPZ Sinkholing & DNS-Tunneling/DGA Exfiltration Defense (CISA PDNS / SP 800-81-2)", lambda t, v: fw_dns_rpz_tunneling_defense.audit_dns_rpz_tunneling_defense(t, vendor=v), "score", "dns_rpz_hardened"),
    ("k8s_gateway_api_ingress", "Kubernetes Gateway API, Ingress Controller & Service-Mesh Edge Security (NIST SP 800-190)", lambda t, v: fw_k8s_gateway_api_ingress_security.audit_k8s_gateway_api_ingress(t, vendor=v), "score", "k8s_gateway_hardened"),
    ("webrtc_turn_media_perimeter", "WebRTC TURN/STUN & Real-Time Media-Relay Perimeter Security (RFC 8656 / NIST SC-7/SC-8)", lambda t, v: fw_webrtc_turn_media_perimeter.audit_webrtc_turn_media_perimeter(t, vendor=v), "score", "turn_hardened"),
    ("net_dr_golden_rollback", "Network DR, Automated Commit-Confirmed Rollback & Golden-Baseline Attestation (NIST SP 800-34)", lambda t, v: fw_net_dr_golden_rollback_security.audit_net_dr_golden_rollback(t, vendor=v), "score", "dr_rollback_ready"),
    ("ztna_clientless_bastion", "Clientless ZTNA, Browser-Isolated RDP/SSH Bastion & Session Recording (NIST 800-207 / AC-17)", lambda t, v: fw_ztna_clientless_rdp_ssh_bastion.audit_ztna_clientless_rdp_ssh_bastion(t, vendor=v), "score", "ztna_bastion_hardened"),
    ("waf_api_schema_bot_defense", "Enterprise WAF, OpenAPI Schema Enforcement, GraphQL & Bot Defense (OWASP API / PCI 6.4.2)", lambda t, v: fw_waf_api_schema_bot_defense.audit_waf_api_schema_bot_defense(t, vendor=v), "score", "waf_hardened"),
    ("cloud_egress_fqdn_nat_gateway", "Cloud Egress Firewall, FQDN-Allowlist NAT Gateway & C2 Exfil Defense (CISA Cloud TRA / SC-7)", lambda t, v: fw_cloud_egress_fqdn_nat_gateway.audit_cloud_egress_fqdn_nat_gateway(t, vendor=v), "score", "cloud_egress_hardened"),
    ("sdwan_app_aware_overlay", "SD-WAN Overlay Crypto, Control-Plane Cert Pinning & Branch Segmentation (NIST 800-207 / RFC 7296)", lambda t, v: fw_sdwan_app_aware_overlay_security.audit_sdwan_app_aware_overlay(t, vendor=v), "score", "sdwan_hardened"),
    ("bgp_flowspec_rtbh_ddos", "BGP FlowSpec, RFC 7999 RTBH & Volumetric DDoS Scrubbing Edge (RFC 8955 / CISA DDoS)", lambda t, v: fw_bgp_flowspec_rtbh_ddos_scrubbing.audit_bgp_flowspec_rtbh_ddos(t, vendor=v), "score", "ddos_edge_hardened"),
    ("nac_8021x_mab_quarantine", "Enterprise NAC, IEEE 802.1X EAP-TLS, MAB Defense & Quarantine VLAN (NIST 800-207 / CIS 13)", lambda t, v: fw_nac_8021x_mab_quarantine_security.audit_nac_8021x_mab_quarantine(t, vendor=v), "score", "nac_hardened"),
    ("microsegmentation_host_firewall", "East-West Workload Microsegmentation & Host Firewall Policy (NIST 800-207 / CISA ZTMM)", lambda t, v: fw_microsegmentation_host_firewall_policy.audit_microsegmentation_host_firewall(t, vendor=v), "score", "microseg_hardened"),
    ("pqc_hybrid_tls_ipsec_readiness", "Post-Quantum (PQC) Hybrid TLS (ML-KEM) & IPsec IKEv2 Readiness (NSA CNSA 2.0 / FIPS 203)", lambda t, v: fw_pqc_hybrid_tls_ipsec_readiness.audit_pqc_hybrid_tls_ipsec_readiness(t, vendor=v), "score", "pqc_ready"),
    ("oob_console_bmc_security", "Out-of-Band (OOB) Management Network, Serial Console & BMC/iDRAC/iLO Isolation (NIST SC-7/AC-17)", lambda t, v: fw_out_of_band_console_bmc_security.audit_out_of_band_console_bmc(t, vendor=v), "score", "oob_hardened"),
    ("soar_automated_containment", "Firewall SOAR Automated Quarantine, Dynamic Address-Group & Threat-Feed Security (NIST IR-4)", lambda t, v: fw_soar_automated_containment_playbooks.audit_soar_automated_containment(t, vendor=v), "score", "soar_hardened"),
]

_DOMAIN_MAP = {row[0]: row for row in _DOMAIN_REGISTRY}


def build_enterprise_network_posture(
    config_text: str = "",
    *,
    vendor: str = "",
    domains: list[str] | None = None,
    configs_by_domain: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run up to 100 multi-vendor network/firewall security auditors and return a unified posture index."""
    base_text = (config_text or "").strip()
    by_dom = {str(k).strip().lower(): str(v or "").strip() for k, v in (configs_by_domain or {}).items() if str(v or "").strip()}

    if not base_text and not by_dom:
        raise ValueError("Provide non-empty config_text or configs_by_domain mapping")

    if domains:
        selected_keys = [str(d).strip().lower() for d in domains if str(d).strip().lower() in _DOMAIN_MAP]
        if not selected_keys:
            raise ValueError(f"No valid domain keys specified; available: {', '.join(_DOMAIN_MAP)}")
    elif by_dom and not base_text:
        selected_keys = [k for k in by_dom if k in _DOMAIN_MAP]
        if not selected_keys:
            raise ValueError(f"No valid domain keys in configs_by_domain; available: {', '.join(_DOMAIN_MAP)}")
    else:
        selected_keys = list(_DOMAIN_MAP.keys())

    domain_rows: list[dict[str, Any]] = []
    recs_seen: set[str] = set()
    top_recs: list[str] = []

    for key in selected_keys:
        _, label, runner, score_key, ready_key = _DOMAIN_MAP[key]
        cfg = by_dom.get(key) or base_text
        if not cfg:
            continue
        res = runner(cfg, vendor)
        sc = int(res.get(score_key, 0))
        ready = bool(res.get(ready_key)) if ready_key else (sc >= 80)
        domain_rows.append(
            {
                "domain": key,
                "label": label,
                "score": sc,
                "grade": _grade(sc),
                "ready": ready,
            }
        )
        for rec in res.get("recommendations") or []:
            r_str = str(rec).strip()
            if r_str and r_str not in recs_seen and len(top_recs) < 12:
                recs_seen.add(r_str)
                top_recs.append(f"[{key}] {r_str}")

    if not domain_rows:
        raise ValueError("No domains were evaluated")

    overall = round(sum(r["score"] for r in domain_rows) / len(domain_rows))
    ready_count = sum(1 for r in domain_rows if r["ready"])
    at_risk_count = sum(1 for r in domain_rows if r["score"] < 80)
    enterprise_ready = overall >= 80 and all(r["score"] >= 60 for r in domain_rows)

    return {
        "domains_evaluated": len(domain_rows),
        "overall_score": overall,
        "overall_grade": _grade(overall),
        "enterprise_ready": enterprise_ready,
        "ready_domains": ready_count,
        "at_risk_domains": at_risk_count,
        "domains": domain_rows,
        "top_recommendations": top_recs,
        "generated_at": now(),
    }


def render_enterprise_network_posture_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Unified 100-Domain Enterprise Network & Firewall Security Posture Index",
        "",
        f"- **Overall Posture Score:** **{res['overall_score']} / 100 ({res['overall_grade']})** across `{res['domains_evaluated']}` domains",
        f"- **Enterprise Ready:** `{'YES' if res['enterprise_ready'] else 'NO'}` | **Passing Domains:** `{res['ready_domains']}` | **At-Risk (<80):** `{res['at_risk_domains']}`",
        "",
        "| Domain | Score | Grade | Baseline Ready |",
        "| --- | ---: | :---: | :---: |",
    ]
    for d in res.get("domains") or []:
        lines.append(f"| {d['label']} (`{d['domain']}`) | {d['score']} | {d['grade']} | {'YES' if d['ready'] else 'NO'} |")
    if res.get("top_recommendations"):
        lines.extend(["", "## Top Cross-Domain Hardening Actions", ""])
        for r in res["top_recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/enterprise-posture/audit")
async def api_network_enterprise_posture_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        doms = body.get("domains")
        if doms is not None and not isinstance(doms, list):
            doms = None
        by_dom = body.get("configs_by_domain")
        if by_dom is not None and not isinstance(by_dom, dict):
            by_dom = None
        res = build_enterprise_network_posture(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
            domains=doms,
            configs_by_domain=by_dom,
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/enterprise-posture/audit.md")
async def ui_network_enterprise_posture_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = build_enterprise_network_posture(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported 100-Domain Enterprise Network Posture Index ({res['overall_score']}/100, {res['domains_evaluated']} domains)")
    return Response(
        render_enterprise_network_posture_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-enterprise-network-posture.md"'},
    )
