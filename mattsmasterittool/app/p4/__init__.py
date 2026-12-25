"""Phase 4 modules. Each module exposes SCHEMA (sql), router (APIRouter) and optionally tick() (called by the Phase 4 scheduler)."""
import os, threading, time, logging, importlib
from ..db import conn
MODULES = ["profiles", "cryptoadm", "linuxscans", "linuxevid", "linuxremed", "chgctl", "netcfg", "cfgchanges", "cfgcopy", "fwrules", "fwretrieve", "syslogd", "kb", "oncall", "pam", "backups", "statuspage", "topo", "dcim", "ntp", "grc", "conmon", "approvals", "tenancy", "rbac", "useradmin", "admgmt", "sso", "vulnscan", "selfbackup", "licenses", "flows", "fim", "dcimx", "ipamx", "sbom", "records", "stigview", "mir", "onboard", "poam", "lifecycle", "siteinfo", "ipsec", "custreport", "cveposture", "mfa", "custdir", "harden", "cisattest", "bod2604", "remedpolicy", "logretention", "auditlog", "bod2602", "cisextras", "tzdisplay", "evidencepkg", "repcatalog", "apiread", "tbm", "assetprop", "svcmon", "certauto", "certmon", "opsloop", "patching", "netpatch", "panos_upgrade", "fortigate_upgrade", "cmdb_search", "cmdbsync", "cfgexport", "agentupdate", "noc", "monv2", "itsm", "problems", "portal", "qol", "finproc", "pm", "proposals", "pii_guard", "people", "hr", "cmppack", "issorollup", "comphub", "alertdedup", "signin", "banner", "bdcapture", "kcontracts", "timekeep", "p2p", "milestones", "repsched", "apiq", "cisrollup", "csf", "compworkspace", "ctrlclass", "evidence", "capture", "aieval", "ocr", "pwpolicy", "sessions", "passkeys", "cmmcprog", "dfars", "exportctl", "supplychain", "snmptraps", "cisco_dnac", "cisco_sdwan", "juniper_mist", "meraki", "netbox", "inbound_webhooks", "apiwrite", "catfulfill", "cat_network", "catfulfill_server", "crosswalks", "auditview", "itsmpolish", "atrest", "jirapd", "awsposture", "cloudposture", "oidc", "webauthn", "junos_netconf", "servicedep", "hostfw", "exposure", "agent_telemetry", "service_restarter", "agent_scripts", "pathtrace", "container_agent", "evidence_auto", "intel", "report_builder", "execdash", "rfpshred", "propcontent", "pricing", "agency_checklists", "ui_gallery", "chatops_itsm", "enterprise_connectors", "itil_iso20k", "cloud_posture", "backup_verify", "auto_evidence", "itential", "integrations_hub", "rule_hygiene", "audit_bundle", "portfolio", "kev_priority", "policy_diff", "ir_runbooks", "eol_radar", "cert_radar", "vendor_risk", "segmentation_matrix", "access_reviews", "dr_exercises", "nat_route_audit", "risk_waivers", "security_training", "vpn_audit", "ssp_workbench", "config_baselines", "routing_audit", "pia_register", "mcp_hub", "opportunity_radar", "vendor_diag", "threat_intel", "fw_remediation", "net_intel", "fw_evidence", "fw_segmentation", "fw_vpn_fips", "fw_nat_exposure", "fw_object_hygiene", "fw_ha_dr", "fw_siem_logging", "fw_ciso_scorecard", "fw_bgp_routing", "fw_dns_egress", "fw_tls_inspect", "fw_l2_nac_security", "fw_ddos_protection", "fw_sdwan_edge", "fw_waf_api_shield", "fw_ztna_remote_access", "fw_cloud_vpc_sg", "fw_ot_ics_purdue", "exec_scorecard", "fw_wifi_wpa3", "fw_ipv6_dualstack", "fw_mgmt_plane", "fw_k8s_netpol_mesh", "fw_enterprise_posture_v2", "fw_adc_loadbalancer", "fw_netflow_ndr", "fw_swg_egress_proxy", "fw_aaa_radius_tacacs", "fw_microseg_east_west", "fw_ips_threat_prev", "fw_pki_cert_lifecycle", "fw_evpn_vxlan_fabric", "fw_change_blast_radius", "fw_config_backup_dr", "fw_dnssec_zone_security", "fw_voip_sip_sbc", "fw_wan_cloud_interconnect", "fw_ntp_time_security", "fw_rule_decommission", "fw_oob_bastion_console", "fw_iot_nac_profiling", "fw_san_storage_network", "fw_cdn_edge_bot_shield", "fw_email_gateway_dmarc", "fw_dhcp_ipam_security", "fw_api_gateway_mtls", "fw_macsec_link_encryption", "fw_snmp_telemetry_security", "fw_packet_broker_tap", "fw_bgp_rpki_manrs", "fw_sase_casb_dlp", "fw_post_quantum_tls_vpn", "fw_zero_trust_segmentation_policy", "fw_ssl_vpn_edge", "fw_igp_ospf_isis_security", "fw_wireguard_mesh_vpn", "fw_multicast_pim_igmp_security", "fw_net_automation_gitops_drift", "fw_mpls_vrf_l3vpn_isolation", "fw_cellular_5g_private_apn_security", "fw_anycast_gslb_resilience", "fw_sdn_fabric_controller_security", "fw_network_deception_honeypot", "fw_satellite_starlink_wan_security", "fw_optical_dwdm_layer1_security", "fw_threat_intel_edl_feed_security", "fw_cross_domain_data_diode_security", "fw_encrypted_dns_doh_ech_control", "fw_network_hsm_kms_transport_security", "fw_ai_rdma_rocev2_fabric_security", "fw_quic_http3_transport_security", "fw_bms_pacs_poe_isolation", "fw_ptp_ieee1588_timing_security", "fw_ebpf_cilium_runtime_network", "fw_cgnat_nat64_carrier_security", "fw_split_tunnel_local_breakout", "fw_ztp_secure_bootstrap_security", "fw_gnmi_netconf_telemetry_security", "fw_segment_routing_srv6_security", "fw_zt_connector_tunnel_security", "fw_dci_multisite_stretch_security", "fw_tls_revocation_ocsp_crl_security", "fw_hw_secure_boot_firmware_integrity", "fw_branch_pos_pci_segmentation", "fw_ipv6_transition_tunnel_security", "fw_policy_shadow_any_governance", "fw_govcloud_privatelink_interconnect", "fw_ai_llm_mcp_egress_gateway", "fw_nat_pool_session_dos_security", "fw_appid_l7_identity_firewall", "fw_dns_rpz_tunneling_defense", "fw_k8s_gateway_api_ingress_security", "fw_webrtc_turn_media_perimeter", "fw_net_dr_golden_rollback_security", "fw_ztna_clientless_rdp_ssh_bastion", "fw_waf_api_schema_bot_defense", "fw_cloud_egress_fqdn_nat_gateway", "fw_sdwan_app_aware_overlay_security", "fw_bgp_flowspec_rtbh_ddos_scrubbing", "fw_nac_8021x_mab_quarantine_security", "fw_microsegmentation_host_firewall_policy", "fw_pqc_hybrid_tls_ipsec_readiness", "fw_out_of_band_console_bmc_security", "fw_soar_automated_containment_playbooks", "fw_remediation_cli_synthesizer", "fw_compliance_poam_crosswalk", "fw_change_blast_radius_simulator", "fw_executive_boardroom_scorecard", "fw_attack_path_lateral_analyzer", "fw_cert_tls_fleet_expiry_radar", "fw_vpn_mesh_ha_failover_auditor", "fw_nat_policy_optimization_engine", "fw_vendor_migration_readiness", "fw_bgp_route_leak_rpki_guard", "fw_zero_trust_segmentation_maturity", "fw_cloud_transit_peering_auditor", "fw_ot_ics_purdue_zone_auditor", "fw_egress_dlp_c2_beaconing_auditor", "fw_ddos_rate_limit_scrubbing_auditor", "fw_dns_security_dnssec_rpz_auditor", "fw_net_compliance_evidence_packager", "fw_k8s_cni_networkpolicy_auditor", "fw_enterprise_wifi_8021x_wips_auditor", "fw_soc_netflow_siem_coverage_auditor", "fw_sase_sse_casb_swg_auditor", "fw_api_gateway_waf_owasp_auditor", "fw_pqc_crypto_agility_inventory_auditor", "fw_campus_nac_8021x_mab_auditor", "fw_sdwan_overlay_sla_ipsec_auditor", "fw_oob_bmc_console_airgap_auditor", "fw_ipv6_dual_stack_parity_auditor", "fw_service_mesh_mtls_east_west_auditor", "fw_firewall_ha_firmware_cve_lifecycle_auditor", "fw_network_resilience_dr_tabletop_scorer", "fw_microsegmentation_east_west_auditor", "fw_load_balancer_tls_waf_vip_auditor", "fw_network_time_ntp_ptp_integrity_auditor", "fw_vpn_remote_access_mfa_posture_auditor", "fw_ssl_tls_decryption_privacy_auditor", "fw_snmp_netconf_mgmt_plane_auditor", "fw_multicast_igmp_pim_l2_storm_auditor", "fw_cloud_egress_nat_privatelink_auditor", "fw_ips_ids_signature_tuning_auditor", "fw_dhcp_snooping_arp_ndp_spoof_auditor", "fw_bgp_ospf_routing_auth_bfd_auditor", "fw_network_asset_shadow_iot_discovery_auditor", "fw_email_gateway_smtp_tls_dmarc_auditor", "fw_voip_sip_tls_srtp_sbc_auditor", "fw_bastion_jumpbox_pam_session_auditor", "fw_wan_mpls_macsec_link_encryption_auditor", "fw_ztna_iap_device_trust_auditor", "fw_dns_exfiltration_dga_tunneling_auditor", "fw_network_packet_broker_ndr_tap_auditor", "fw_firewall_rule_change_governance_cab_auditor", "fw_cdn_edge_bot_ddos_waf_auditor", "fw_network_automation_gitops_drift_auditor", "fw_guest_byod_captive_portal_isolation_auditor", "fw_branch_cellular_5g_starlink_failover_auditor", "fw_edr_xdr_network_containment_auditor", "fw_cloud_k8s_egress_fqdn_cilium_auditor", "fw_vdi_daas_zero_trust_egress_auditor", "fw_third_party_vendor_b2b_extranet_vpn_auditor", "fw_managed_file_transfer_sftp_as2_gateway_auditor", "fw_cloud_serverless_vpc_connector_egress_auditor", "fw_branch_sd_branch_poe_cam_physsec_auditor", "fw_network_synthetic_probe_bgp_looking_glass_auditor", "fw_cloud_network_egress_finops_waste_auditor", "fw_healthcare_iomt_medical_vlan_hipaa_auditor", "fw_saas_tenant_restriction_ip_allowlist_auditor", "fw_reverse_proxy_ingress_smuggling_h2_auditor", "fw_multi_cloud_firewall_policy_parity_auditor", "fw_active_directory_ldaps_kerberos_perimeter_auditor", "fw_backup_immutable_airgap_network_vault_auditor", "fw_quantum_safe_bgp_macsec_ipsec_roadmap_auditor", "servicenow"]
log = logging.getLogger("mmit.p4")

def mods():
    out = []
    for m in MODULES:
        try: out.append(importlib.import_module(f".{m}", __name__))
        except ModuleNotFoundError as e:
            if e.name and e.name.endswith(m): continue
            raise
    return out

def init13():
    with conn() as c:
        for m in mods():
            if getattr(m, "SCHEMA", None): c.executescript(m.SCHEMA)
    for m in mods():
        if hasattr(m, "migrate"): m.migrate()

def start_background(interval=30):
    def loop():
        while True:
            for m in mods():
                if hasattr(m, "tick"):
                    try: m.tick()
                    except Exception: log.exception("p4 tick %s", m.__name__)
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True, name="mmit-p4").start()
    for m in mods():
        if hasattr(m, "start"):
            try: m.start()
            except Exception: log.exception("p4 start %s", m.__name__)

def register(app, templates):
    for m in mods():
        if getattr(m, "router", None): app.include_router(m.router)
        for k, v in getattr(m, "JINJA", {}).items(): templates.env.globals[k] = v
    # API quality (B-36): its /api/v{n} catch-all answers unknown versions and paths, so it must be tried after every real route,
    # whichever module registered last. Move that module's router entry to the end.
    # Static /assets/eol-radar* routes must precede /assets/{aid} in app.router.routes.
    from . import eol_radar as _eol
    _aid_idx = next((i for i, r in enumerate(app.router.routes) if getattr(r, "path", None) == "/assets/{aid}"), None)
    if _aid_idx is not None:
        _eol_routes = [r for r in app.router.routes if getattr(r, "original_router", None) is _eol.router]
        for r in _eol_routes:
            app.router.routes.remove(r)
        for offset, r in enumerate(_eol_routes):
            app.router.routes.insert(_aid_idx + offset, r)
    from . import apiq as _apiq
    for r in [r for r in app.router.routes if getattr(r, "original_router", None) is _apiq.router]:
        app.router.routes.remove(r); app.router.routes.append(r)
