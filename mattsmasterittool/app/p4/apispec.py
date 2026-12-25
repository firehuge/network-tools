"""OpenAPI 3.1 for the MMIT integrator API, generated from the real FastAPI routes (B-36).

PUBLIC maps every documented (method, path) to its summary, scope and shape; INTERNAL lists every other /api or /oauth route with the reason it is not part of the
stable API. tests/test_api_contract.py fails when a route is in neither table, when a table row has no route, and when docs/api/openapi-v1.json is stale.
Regenerate the static copy with:  python -m app.p4.apispec --write"""
from __future__ import annotations
import copy, json, os, sys
from fastapi.routing import APIRoute
from .. import main as _main   # loads every module and route first (matters when this file is run as a script)
from . import tenancy as ten
from . import apiq
from . import apiread as R
from . import repcatalog as RC
from . import atrest as AR
from . import awsposture as AWP
from . import cloudposture as CP
from . import inbound_webhooks
from . import apiwrite
from . import catfulfill
from . import crosswalks
from . import cryptoadm as CRADM
from . import agency_checklists as AGCHK
from . import auditview
from . import jirapd
from . import chatops_itsm as CIT
from . import netbox as NB
from . import oidc as OIDC
from . import webauthn as WA
from . import sessions as SESS
from . import junos_netconf as JN
from . import lifecycle as LC
from . import servicedep as SD
from . import exposure as EXP
from . import pathtrace as PT
from . import intel as INT
from . import container_agent as CA
from . import evidence_auto as EA
from . import report_builder as RB
from . import execdash as EXD
from . import rfpshred as RFP
from . import propcontent as PCL
from . import pricing as PRC
from . import proposals as PROP
from . import kcontracts as KCON
from . import aieval as AIE
from . import enterprise_connectors as EC
from . import itil_iso20k as ITIL20K, cloud_posture as CLDPOST, backup_verify as BKVER, auto_evidence as AUTOEV, integrations_hub as IHUB, conmon as CONMON, audit_bundle as AUDBND, portfolio as PORTF
from . import itential as IT
from . import rule_hygiene as RHYG
from . import fw_evidence as FWEV
from . import fw_segmentation as FWSEG
from . import fw_vpn_fips as FWVPN
from . import fw_nat_exposure as FWNAT
from . import fw_ha_dr as FWHA
from . import fw_object_hygiene as FWOBJ
from . import fw_siem_logging as FWSIEM
from . import fw_ciso_scorecard as FWCISO
from . import fw_bgp_routing as FWBGP
from . import fw_dns_egress as FWDNS
from . import fw_tls_inspect as FWTLS
from . import fw_l2_nac_security as FWL2
from . import fw_ddos_protection as FWDDOS
from . import fw_sdwan_edge as FWSDWAN
from . import fw_waf_api_shield as FWWAF
from . import fw_ztna_remote_access as FWZTNA
from . import fw_cloud_vpc_sg as FWCLOUD
from . import fw_ot_ics_purdue as FWOT
from . import fw_wifi_wpa3 as FWWIFI
from . import fw_ipv6_dualstack as FWV6
from . import fw_mgmt_plane as FWMGMT
from . import fw_k8s_netpol_mesh as FWK8S
from . import fw_enterprise_posture_v2 as FWEP
from . import fw_ssl_vpn_edge as FWSSLVPN
from . import fw_post_quantum_tls_vpn as FWPQC
from . import fw_zero_trust_segmentation_policy as FWZTP
from . import fw_bgp_rpki_manrs as FWRPKI
from . import fw_packet_broker_tap as FWNPB
from . import fw_sase_casb_dlp as FWSASE
from . import fw_post_quantum_tls_vpn as FWPQC
from . import fw_zero_trust_segmentation_policy as FWZTP
from . import fw_sase_casb_dlp as FWSASE
from . import fw_ssl_vpn_edge as FWSSLVPN
from . import fw_igp_ospf_isis_security as FWIGP
from . import fw_wireguard_mesh_vpn as FWWGM
from . import fw_multicast_pim_igmp_security as FWMCAST
from . import fw_net_automation_gitops_drift as FWNDV
from . import fw_mpls_vrf_l3vpn_isolation as FWMPLS
from . import fw_cellular_5g_private_apn_security as FW5G
from . import fw_anycast_gslb_resilience as FWGSLB
from . import fw_sdn_fabric_controller_security as FWSDN
from . import fw_network_deception_honeypot as FWDEC
from . import fw_satellite_starlink_wan_security as FWSAT
from . import fw_optical_dwdm_layer1_security as FWOPT
from . import fw_threat_intel_edl_feed_security as FWEDL
from . import fw_cross_domain_data_diode_security as FWCDS
from . import fw_encrypted_dns_doh_ech_control as FWDOH
from . import fw_network_hsm_kms_transport_security as FWHSM
from . import fw_ai_rdma_rocev2_fabric_security as FWRDMA
from . import fw_quic_http3_transport_security as FWQUIC
from . import fw_bms_pacs_poe_isolation as FWBMS
from . import fw_ptp_ieee1588_timing_security as FWPTP
from . import fw_ebpf_cilium_runtime_network as FWEBPF
from . import fw_cgnat_nat64_carrier_security as FWCGN
from . import fw_split_tunnel_local_breakout as FWST
from . import fw_ztp_secure_bootstrap_security as FWZBS
from . import fw_gnmi_netconf_telemetry_security as FWGNMI
from . import fw_segment_routing_srv6_security as FWSRV6
from . import fw_zt_connector_tunnel_security as FWZTC
from . import fw_dci_multisite_stretch_security as FWDCI
from . import fw_tls_revocation_ocsp_crl_security as FWOCSP
from . import fw_hw_secure_boot_firmware_integrity as FWHWFW
from . import fw_branch_pos_pci_segmentation as FWPCI
from . import fw_ipv6_transition_tunnel_security as FWV6TR
from . import fw_policy_shadow_any_governance as FWPOLG
from . import fw_govcloud_privatelink_interconnect as FWGCLD
from . import fw_ai_llm_mcp_egress_gateway as FWAIGW
from . import fw_nat_pool_session_dos_security as FWNDOS
from . import fw_appid_l7_identity_firewall as FWAPID
from . import fw_dns_rpz_tunneling_defense as FWDRPZ
from . import fw_k8s_gateway_api_ingress_security as FWK8GW
from . import fw_webrtc_turn_media_perimeter as FWTURN
from . import fw_net_dr_golden_rollback_security as FWNDRB
from . import fw_ztna_clientless_rdp_ssh_bastion as FWZTBAS
from . import fw_waf_api_schema_bot_defense as FWWAFB
from . import fw_cloud_egress_fqdn_nat_gateway as FWCEGR
from . import fw_sdwan_app_aware_overlay_security as FWSDWN
from . import fw_bgp_flowspec_rtbh_ddos_scrubbing as FWFLWS
from . import fw_nac_8021x_mab_quarantine_security as FWNACX
from . import fw_microsegmentation_host_firewall_policy as FWUSEG
from . import fw_pqc_hybrid_tls_ipsec_readiness as FWPQCR
from . import fw_out_of_band_console_bmc_security as FWOOBM
from . import fw_soar_automated_containment_playbooks as FWSOAR
from . import fw_remediation_cli_synthesizer as FWREMC
from . import fw_compliance_poam_crosswalk as FWPOAM
from . import fw_change_blast_radius_simulator as FWBLAS
from . import fw_executive_boardroom_scorecard as FWEXEC
from . import fw_attack_path_lateral_analyzer as FWAPTH
from . import fw_cert_tls_fleet_expiry_radar as FWCRAD
from . import fw_vpn_mesh_ha_failover_auditor as FWVPHA
from . import fw_nat_policy_optimization_engine as FWPOPT
from . import fw_vendor_migration_readiness as FWMIGR
from . import fw_bgp_route_leak_rpki_guard as FWBGPGL
from . import fw_zero_trust_segmentation_maturity as FWZTMM
from . import fw_cloud_transit_peering_auditor as FWCTGW
from . import fw_ot_ics_purdue_zone_auditor as FWOTPR
from . import fw_egress_dlp_c2_beaconing_auditor as FWEGDL
from . import fw_ddos_rate_limit_scrubbing_auditor as FWDDSR
from . import fw_dns_security_dnssec_rpz_auditor as FWDNSR
from . import fw_net_compliance_evidence_packager as FWEVPK
from . import fw_k8s_cni_networkpolicy_auditor as FWK8NP
from . import fw_enterprise_wifi_8021x_wips_auditor as FWEWIPS
from . import fw_soc_netflow_siem_coverage_auditor as FWSOCT
from . import fw_sase_sse_casb_swg_auditor as FWSSWG
from . import fw_api_gateway_waf_owasp_auditor as FWAPIG
from . import fw_pqc_crypto_agility_inventory_auditor as FWPQCI
from . import fw_campus_nac_8021x_mab_auditor as FWCNAC
from . import fw_sdwan_overlay_sla_ipsec_auditor as FWSDWO
from . import fw_oob_bmc_console_airgap_auditor as FWOOBAG
from . import fw_ipv6_dual_stack_parity_auditor as FWV6PR
from . import fw_service_mesh_mtls_east_west_auditor as FWSMMT
from . import fw_firewall_ha_firmware_cve_lifecycle_auditor as FWFWLV
from . import fw_network_resilience_dr_tabletop_scorer as FWDRTB
from . import fw_macsec_link_encryption as FWMAC
from . import fw_api_gateway_mtls as FWAGW
from . import fw_snmp_telemetry_security as FWSNMP
from . import fw_packet_broker_tap as FWNPB
from . import fw_snmp_telemetry_security as FWSNMP
from . import fw_bgp_rpki_manrs as FWRPKI
from . import fw_dhcp_ipam_security as FWDHCP
from . import fw_api_gateway_mtls as FWAGW
from . import fw_macsec_link_encryption as FWMAC
from . import fw_iot_nac_profiling as FWIOT
from . import fw_san_storage_network as FWSAN
from . import fw_cdn_edge_bot_shield as FWCDN
from . import fw_email_gateway_dmarc as FWMAIL
from . import fw_oob_bastion_console as FWOOB
from . import fw_wan_cloud_interconnect as FWWAN
from . import fw_ntp_time_security as FWNTP
from . import fw_rule_decommission as FWRD
from . import fw_dnssec_zone_security as FWDNSSEC
from . import fw_voip_sip_sbc as FWVOIP
from . import fw_evpn_vxlan_fabric as FWEVPN
from . import fw_change_blast_radius as FWCBR
from . import fw_config_backup_dr as FWBK
from . import fw_ips_threat_prev as FWIPS
from . import fw_aaa_radius_tacacs as FWAAA
from . import fw_pki_cert_lifecycle as FWPKI
from . import fw_swg_egress_proxy as FWSWG
from . import fw_microseg_east_west as FWMS
from . import fw_adc_loadbalancer as FWADC
from . import fw_netflow_ndr as FWNF
from . import kev_priority as KEVPRIO
from . import threat_intel as TI
from . import policy_diff as PDIFF
from . import fw_remediation as FWREM
from . import net_intel as NINT
from . import segmentation_matrix as SEGMAT
from . import mcp_hub as MCPH
from . import nat_route_audit as NRAUD
from . import vpn_audit as VPNAUD
from . import routing_audit as RTAUD
from . import ir_runbooks as IRRB
from . import eol_radar as EOLR
from . import cert_radar as CRADAR
from . import vendor_risk as VRISK
from . import access_reviews as ACCREV
from . import dr_exercises as DREX
from . import risk_waivers as RWAIV
from . import security_training as SECTRN
from . import ssp_workbench as SSPWB
from . import config_baselines as CFGBL
from . import pia_register as PIAREG
from . import opportunity_radar as OPPRAD
from . import grc as GRC
from . import sbom as SBOM

MACHINE = "machine endpoint with its own shared token (agents, collectors, device reports); not the integrator API"
UI = "browser JSON for MMIT's own pages (session sign-in, CSRF); not a stable integration surface"

def _L(id_, summary, scope, tag, cols, *, desc="", extra=()):
    return dict(id=id_, kind="list", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc, extra=extra)
def _P(id_, summary, scope, tag, cols, desc=""): return dict(id=id_, kind="list_py", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc)
def _I(id_, summary, scope, tag, cols, desc=""): return dict(id=id_, kind="item", summary=summary, scope=scope, tag=tag, cols=cols, desc=desc)
def _O(id_, summary, scope, tag, desc=""): return dict(id=id_, kind="object", summary=summary, scope=scope, tag=tag, desc=desc)

COLS_UPSTREAM_RADAR = [
    ("provider_key", "Upstream cloud/SaaS provider identifier", "text"),
    ("provider_name", "Upstream provider display name", "text"),
    ("indicator", "Normalized status indicator (none, minor, major, critical, maintenance)", "text"),
    ("description", "Status summary reported by provider", "text"),
    ("active_incidents", "Number of active upstream incidents", "int"),
    ("status_url", "Official public status page URL", "text"),
    ("checked_at", "UTC timestamp of last sync", "text"),
]

COLS_THREAT_IOCS = [
    ("org_id", "Owning organization ID", "int"),
    ("feed", "Source feed (urlhaus, threatfox, malwarebazaar)", "text"),
    ("ioc_type", "IOC type (url, ip:port, domain, sha256)", "text"),
    ("ioc_value", "Normalized indicator value", "text"),
    ("threat_type", "Threat category reported by feed", "text"),
    ("malware_family", "Associated malware family", "text"),
    ("confidence", "Confidence score (0-100)", "int"),
    ("first_seen", "First-seen timestamp", "text"),
    ("reference_url", "Reference URL for analyst triage", "text"),
    ("synced_at", "UTC timestamp when synced", "text"),
]

COLS_GSA_CALC = [
    ("org_id", "Owning organization ID", "int"),
    ("keyword", "Search keyword used to fetch ceiling rates", "text"),
    ("labor_category", "GSA MAS labor category title", "text"),
    ("vendor_name", "GSA Schedule vendor name", "text"),
    ("current_price", "Ceiling hourly labor rate (USD)", "text"),
    ("education_level", "Minimum education requirement", "text"),
    ("min_years_experience", "Minimum years of experience", "int"),
    ("sin", "GSA Special Item Number (SIN)", "text"),
    ("contract_number", "GSA IDV / PIID contract number", "text"),
    ("fetched_at", "UTC timestamp when synced", "text"),
]

COLS_SBOM_AGENT_OSV = [
    ("org_id", "Owning organization ID", "int"),
    ("asset_id", "Asset ID", "int"),
    ("pkg_manager", "Package manager (dpkg, rpm, etc.)", "text"),
    ("ecosystem", "OSV ecosystem identifier", "text"),
    ("pkg_name", "Package name", "text"),
    ("pkg_version", "Installed package version", "text"),
    ("vuln_count", "Number of matching OSV advisories", "int"),
    ("max_epss", "Highest FIRST.org EPSS exploitation probability (0-1)", "text"),
    ("kev_hits", "Number of CISA KEV catalog matches", "int"),
    ("cve_ids_json", "Normalized CVE IDs JSON list", "text"),
    ("osv_ids_json", "OSV advisory IDs JSON list", "text"),
    ("scanned_at", "UTC timestamp of scan", "text"),
]

PUBLIC = {
    ("GET", "/api/v1/assets"): _L("listAssets", "List assets (CMDB sync)", "assets:read", "Assets", apiq.COLS_ASSETS, extra=("changed_since",),
                                  desc="CMDB sync: hostname, serial, MAC, owner team, criticality and last_changed (moves only when a CMDB field changes, never on polling). "
                                       "Retired, wiped, disposed and deleted devices stay in the list with status retired, so a CMDB can retire them too. "
                                       "changed_since returns only devices changed on or after that date or date-time; page with limit and after_id."),
    ("GET", "/api/v1/assets/{aid}"): _I("getAsset", "Get one asset", "assets:read", "Assets", apiq.COLS_ASSETS),
    ("GET", "/api/v1/containers"): _P("listContainers", "List container and Kubernetes workloads", "assets:read", "Containers", CA.COLS_CONTAINER,
                                      desc="Read-only inventory of container and Kubernetes workloads collected by Node DaemonSet and Sidecar agents. Filter by cluster_name, namespace, mode, runtime, privileged, or state."),
    ("GET", "/api/v1/containers/{cid}"): _I("getContainer", "Get one container workload", "assets:read", "Containers", CA.COLS_CONTAINER_DETAIL,
                                            desc="Returns one container workload including exposed ports, security context flags, compliance findings, local TLS certificate metadata, health probes, and non-secret environment key names."),
    ("POST", "/api/v1/containers/checkin"): dict(id="checkinContainers", kind="public", auth=False, summary="Container and Kubernetes agent telemetry check-in (X-Agent-Token)", scope=None, tag="Containers", cols=CA.COLS_CHECKIN_RESULT,
                                                 desc="Agent-authenticated (X-Agent-Token) telemetry check-in for Node DaemonSet and Pod/Task Sidecar modes. Bounded payload size; secret-like environment keys are scrubbed server-side."),
    ("POST", "/api/v1/assets"): dict(id="createAsset", kind="create", summary="Create an asset", scope="assets:write", tag="Assets", model="AssetIn", cols=apiq.COLS_ASSETS,
                                      desc="Creates an asset for the token's customer (or a customer below it). An asset with the same name in that customer is a 409. Requires Idempotency-Key."),
    ("PATCH", "/api/v1/assets/{aid}"): dict(id="updateAsset", kind="update", summary="Update an asset (allow-listed fields)", scope="assets:write", tag="Assets", model="AssetPatchIn", cols=apiq.COLS_ASSETS,
                                            desc="Updates allow-listed asset fields. Path parameter aid accepts numeric ID, serial:<val>, hostname:<val>, external:<val>, or an identifier matched by external_id, serial or hostname within the token's customer. Requires per-tenant assets:write toggle and If-Match."),
    ("GET", "/api/v1/findings"): _L("listFindings", "List findings", "findings:read", "Findings", apiq.COLS_FINDINGS, extra=("status",),
                                    desc="status is the older exact-match filter; f_status uses the list grammar."),
    ("GET", "/api/v1/findings/{fid}"): _I("getFinding", "Get one finding", "findings:read", "Findings", apiwrite.COLS_FINDING_DETAIL),
    ("POST", "/api/v1/findings"): dict(id="pushFindings", kind="create", summary="Push scanner findings (bulk)", scope="findings:write", tag="Findings", model="FindingsBulkIn", cols=apiwrite.COLS_FINDINGS_BULK,
                                        desc="Bulk upserts 1 to 200 findings tagged with the scanner source (e.g. tenable, qualys, crowdstrike, defender). Requires per-tenant findings:write toggle and Idempotency-Key."),
    ("PATCH", "/api/v1/findings/{fid}"): dict(id="updateFinding", kind="update", summary="Mark a finding fixed or reopened", scope="findings:write", tag="Findings", model="FindingPatchIn", cols=apiwrite.COLS_FINDING_DETAIL,
                                              desc="Updates finding status to Fixed or Reopened/Open only (compliance verdicts are never writable over the API). Requires per-tenant findings:write toggle and If-Match."),
    ("GET", "/api/v1/systems"): _L("listSystems", "List RMF systems", "grc:read", "GRC", apiq.COLS_SYSTEMS),
    ("GET", "/api/v1/systems/{sid}/poam"): _O("getSystemPoam", "OSCAL POA&M for a system", "grc:read", "GRC", "An OSCAL plan-of-action-and-milestones document."),
    ("GET", "/api/v1/esign/verify"): _O("verifyEsign", "Verify the e-signature chain", "esign:read", "GRC"),
    ("GET", "/api/v1/changes"): _L("listChanges", "List changes with approvals", "changes:read", "Changes", apiq.COLS_CHANGES, extra=("since",), desc="Each change carries its approvals. since is the older filter for start >= date."),
    ("GET", "/api/v1/changes/{cid}"): _I("getChange", "Get one change", "changes:read", "Changes", apiwrite.COLS_CHANGE_DETAIL),
    ("POST", "/api/v1/changes"): dict(id="createChange", kind="create", summary="Create a change request (Draft)", scope="changes:write", tag="Changes", model="ChangeIn", cols=apiwrite.COLS_CHANGE_DETAIL,
                                       desc="Creates a Draft change request for the token's customer. Approvals remain human-only. Requires per-tenant changes:write toggle and Idempotency-Key."),
    ("PATCH", "/api/v1/changes/{cid}"): dict(id="updateChange", kind="update", summary="Update change status or implementation result", scope="changes:write", tag="Changes", model="ChangePatchIn", cols=apiwrite.COLS_CHANGE_DETAIL,
                                             desc="Updates implementation status (Approved and Rejected are human-only and never writable via API), implementation result, close code or window. Requires per-tenant changes:write toggle and If-Match."),
    ("POST", "/api/v1/changes/{cid}/evidence"): dict(id="addChangeEvidence", kind="create", summary="Attach implementation evidence to a change", scope="changes:write", tag="Changes", model="ChangeEvidenceIn", cols=apiwrite.COLS_CHANGE_EVIDENCE,
                                                     desc="Records masked implementation logs or verification results on a change. Requires per-tenant changes:write toggle and Idempotency-Key."),
    ("GET", "/api/v1/catalog"): dict(id="listCatalog", kind="keyset", summary="List service catalog items for this organization", scope="catalog:read", tag="Catalog", cols=catfulfill.COLS_CATALOG, extra=("include_disabled",),
                                     desc="Lists service catalog items with Auto-fulfilled vs Manual mode, supported vendors/OSes, and per-org enabled status. Pages with limit (100 default, 1000 max) and after_id."),
    ("PATCH", "/api/v1/catalog/{cid}/visibility"): dict(id="setCatalogVisibility", kind="update", summary="Enable or hide a service catalog item for this organization", scope="catalog:write", tag="Catalog", model="CatalogVisibilityIn", cols=catfulfill.COLS_VISIBILITY,
                                                        desc="Per-tenant toggle to show or hide a catalog item from requesters in this organization."),
    ("GET", "/api/v1/catalog/{cid}/asset-schema"): dict(id="getCatalogAssetSchema", kind="item", summary="Resolve vendor/OS form schema and push target for an asset", scope="catalog:read", tag="Catalog", cols=catfulfill.COLS_ASSET_SCHEMA, extra=("asset_id",),
                                                        desc="Detects the target asset's vendor/OS, standalone vs controller-managed push target, effective fulfillment mode, and vendor-specific form fields."),
    ("POST", "/api/v1/catalog/{cid}/order"): dict(id="orderCatalogItem", kind="create", summary="Submit a service catalog request", scope="catalog:write", tag="Catalog", model="CatalogOrderIn", cols=catfulfill.COLS_ORDER_OUT,
                                                  desc="Submits a service catalog request, opening a ticket, linked change (if required) with ITIL 4 / ISO 20000-1 approvals, and a pending/manual fulfillment record with preview. Never executes fulfillment before approval. Requires Idempotency-Key."),
    ("GET", "/api/v1/catalog/fulfillments"): dict(id="listCatalogFulfillments", kind="keyset", summary="List service catalog fulfillment records", scope="catalog:read", tag="Catalog", cols=catfulfill.COLS_FULFILLMENT, extra=("change_id", "ticket_id", "status"),
                                                  desc="Lists catalog fulfillment records scoped to this customer. Pages with limit (100 default, 1000 max) and after_id."),
    ("GET", "/api/v1/catalog/fulfillments/{fid}"): _I("getCatalogFulfillment", "Get one catalog fulfillment record with preview and output", "catalog:read", "Catalog", catfulfill.COLS_FULFILLMENT),
    ("POST", "/api/v1/catalog/fulfillments/{fid}/execute"): dict(id="executeCatalogFulfillment", kind="create", summary="Execute an already-approved catalog fulfillment", scope="catalog:write", tag="Catalog", model="CatalogExecuteIn", cols=catfulfill.COLS_FULFILLMENT,
                                                                 desc="Runs the registered fulfiller for an already-Approved fulfillment record. Strictly refuses execution (409 approval_required) before approval, and is idempotent if already succeeded."),
    ("GET", "/api/v1/tickets"): _L("listTickets", "List tickets", "tickets:read", "Tickets", apiq.COLS_TICKETS, extra=("status",), desc="No notes or attachments. status is the older exact-match filter."),
    ("GET", "/api/v1/tickets/{tid}"): _I("getTicket", "Get one ticket", "tickets:read", "Tickets", apiq.COLS_TICKETS + [("description", "Description"), ("ticket_key", "Key")]),
    ("POST", "/api/v1/tickets"): dict(id="createTicket", kind="create", summary="Create a ticket", scope="tickets:write", tag="Tickets", model="TicketIn", cols=apiq.COLS_TICKETS,
                                       desc="Creates a ticket for the token's customer (or a customer below it) as the API client. Requires Idempotency-Key."),
    ("PATCH", "/api/v1/tickets/{tid}"): dict(id="updateTicket", kind="update", summary="Update ticket status, assignee, priority or group", scope="tickets:write", tag="Tickets", model="TicketPatchIn", cols=apiq.COLS_TICKETS + [("description", "Description"), ("ticket_key", "Key")],
                                             desc="Updates allow-listed ticket fields, including close (Closed/Resolved) and reopen (Open/In Progress). Requires per-tenant tickets:write toggle and If-Match."),
    ("POST", "/api/v1/tickets/{tid}/notes"): dict(id="addTicketNote", kind="create", summary="Add a note to a ticket", scope="tickets:write", tag="Tickets", model="TicketNoteIn", cols=apiwrite.COLS_TICKET_NOTE,
                                                  desc="Adds an internal or customer-visible note to a ticket. Requires per-tenant tickets:write toggle and Idempotency-Key."),
    ("GET", "/api/v1/integrations/itential/config"): _I("getItentialConfig", "Get Itential integration configuration (off by default)", "changes:read", "Integrations", IT.COLS_ITENTIAL_CONFIG,
                                                        desc="Returns the customer Itential configuration without exposing encrypted HMAC signing secrets. Off by default."),
    ("GET", "/api/v1/integrations/itential/runs"): _P("listItentialRuns", "List Itential outbound triggers and inbound evidence callbacks", "changes:read", "Integrations", IT.COLS_ITENTIAL_RUN,
                                                      desc="Returns outbound workflow triggers and HMAC-verified inbound execution results recorded for allowed customers."),
    ("POST", "/api/v1/integrations/itential/trigger"): dict(id="triggerItentialWorkflow", kind="create", summary="Trigger an outbound Itential workflow", scope="changes:write", tag="Integrations",
                                                            model="ItentialTriggerIn", cols=IT.COLS_ITENTIAL_RUN,
                                                            desc="Dispatches an HMAC-SHA256 signed outbound webhook to Itential for an approved change or failed compliance check when enabled. Requires Idempotency-Key."),
    ("POST", "/api/v1/integrations/itential/callback"): dict(id="receiveItentialCallback", kind="create", summary="Receive an HMAC-signed Itential execution result", scope="events:write", tag="Integrations",
                                                             model="ItentialCallbackIn", cols=IT.COLS_ITENTIAL_RUN, hmac=True,
                                                             desc="Verifies X-MMIT-Signature (t=<unix>,v1=<hex>) against the customer inbound secret with replay protection and attaches redacted workflow results as change or compliance evidence. Requires Idempotency-Key."),
    ("POST", "/api/v1/events/inbound"): dict(id="ingestInboundEvent", kind="create", summary="Receive an HMAC-signed inbound event", scope="events:write", tag="Events",
                                             model="InboundEventIn", cols=inbound_webhooks.COLS_INBOUND_EVENT, hmac=True,
                                             desc="Receives an HMAC-SHA256 signed event from an external monitoring or SIEM tool (Splunk, Zabbix, PRTG) and creates an alert or incident for the target customer. Requires X-MMIT-Signature (t=<unix>,v1=<hex>) and Idempotency-Key."),
    ("GET", "/api/v1/finance"): dict(id="getFinance", kind="paged_object", summary="Contracts and budgets", scope="finance:read", tag="Finance",
                                      desc="Object with contracts and budgets, paged together: limit (100 by default, 1000 at most) and page apply to each list; next_page is null on the last page."),
    ("GET", "/api/v1/software"): _L("listSoftware", "Software inventory per device", "software:read", "Software", apiq.COLS_SOFTWARE),
    ("GET", "/api/v1/licenses"): _P("listLicenses", "License use per product", "licenses:read", "Software", R.COLS_LICENSES,
                                    desc="Installs and named users per product in this customer. Shared entitlement pools are not shown (they span customers)."),
    ("GET", "/api/v1/audit"): dict(id="listAudit", kind="keyset", summary="Audit log of this customer's people", scope="audit:read", tag="Audit", extra=("since", "until"),
                                    desc="Hash-chained audit entries by this customer's people and this API client. Pages with limit and after_id; since and until are dates."),
    ("GET", "/api/v1/audit/tokens"): dict(_P("listTokenAudit", "API token-use audit report", "audit:read", "Audit", apiq.COLS_TOKEN_AUDIT,
                                             desc="Per-key API usage summary (request counts, 2xx/401/403/4xx/5xx, last used, last direct IP, top endpoints) over the last days (1-365, default 30), scoped to this token's allowed customers. Never returns raw secrets or full hashes."),
                                          extra=("days",)),
    ("GET", "/api/v1/vulns"): _P("listVulns", "Open CVEs with BOD 26-04 due dates", "vulns:read", "Vulnerabilities", apiq.COLS_VULNS),
    ("GET", "/api/v1/edge-eos"): _P("listEdgeEos", "BOD 26-02 end-of-support edge devices", "edge:read", "Vulnerabilities", apiq.COLS_EDGE),
    ("GET", "/api/v1/alerts"): _L("listAlerts", "List alerts", "alerts:read", "Alerts", R.COLS_ALERTS, extra=("status",),
                                  desc="status=open (not resolved) or status=resolved. acked_by and assigned_to need pii:read."),
    ("GET", "/api/v1/certs"): _L("listCerts", "List certificates", "certs:read", "Certificates", R.COLS_CERTS, desc="Metadata only: private keys, CSRs and PEM are never returned."),
    ("GET", "/api/v1/certs/expiring"): _P("listExpiringCerts", "Expiring soon: certificates by days left", "certs:read", "Certificates", R.COLS_EXPIRING,
                                         desc="The Expiring soon list: status is expired, critical (7 days or less by default), warning (30 days or less by default) or healthy. Metadata only: keys and PEM are never returned. Filters use the list grammar, e.g. f_status=critical."),
    ("GET", "/api/v1/compliance/finding-controls"): _P("listFindingControls", "Finding-to-control map with owners", "compliance:read", "Compliance", R.COLS_FCTRL,
                                                       desc="Which controls each finding maps to (STIG, SCAP, CVE or manual), with the finding's owner or the device's owner team. owner needs pii:read. Control IDs only, no benchmark text."),
    ("GET", "/api/v1/compliance/export/pdf"): dict(id="exportCompliancePdf", kind="doc", media_type="application/pdf", summary="Download compliance auditor Executive Summary PDF", scope="compliance:read", tag="Compliance",
                                                   desc="Offline Executive Summary PDF built from the single compliance status rule. Optional org_id and asset_id narrow the scope (within the token's allowed customers). Personal details (prepared_by, exception/action-item owners) need pii:read."),
    ("GET", "/api/v1/compliance/export/zip"): dict(id="exportComplianceZip", kind="doc", media_type="application/zip", summary="Download compliance auditor ZIP package", scope="compliance:read", tag="Compliance",
                                                   desc="Deterministic offline auditor ZIP containing executive-summary.pdf, CSV/JSON device/control/finding/exception tables, redacted evidence proofs, SHA256SUMS, manifest.json and manifest.sig. Optional org_id and asset_id narrow the scope. Personal details need pii:read."),
    ("GET", "/api/v1/compliance/audit-windows"): _P("listAuditorAssessmentWindows", "List auditor assessment windows", "compliance:read", "Compliance", auditview.COLS_WINDOW,
                                                    desc="Time-bounded read-only assessment windows of the token's customers, with stored and effective status."),
    ("GET", "/api/v1/compliance/audit-windows/{wid}"): _I("getAuditorAssessmentWindow", "Get one auditor assessment window with in-scope frameworks, assets and action items", "compliance:read", "Compliance", auditview.COLS_WINDOW,
                                                          desc="Returns 403 window_closed when the window has expired or was closed early."),
    ("GET", "/api/v1/compliance/audit-windows/{wid}/pbc"): _P("listAuditorAssessmentPbc", "List provided-by-client (PBC) request checklist items of an assessment window", "compliance:read", "Compliance", auditview.COLS_PBC),
    ("POST", "/api/v1/compliance/audit-windows/{wid}/pbc"): dict(id="createAuditorAssessmentPbc", kind="create", summary="Add a provided-by-client (PBC) request to an assessment window", scope="compliance:write", tag="Compliance", model="PbcCreateIn", cols=auditview.COLS_PBC,
                                                                   desc="Creates a PBC item with status requested. Requires the per-tenant compliance:write toggle and Idempotency-Key."),
    ("GET", "/api/v1/compliance/crosswalks"): _P("listComplianceCrosswalks", "List compliance framework crosswalks (SOC 2, ISO 27001, HIPAA, PCI-DSS 4.0)", "compliance:read", "Compliance", crosswalks.COLS_CROSSWALK,
                                                 desc="Returns all available crosswalk frameworks with per-organization enablement and live NIST 800-53 rollup counts."),
    ("GET", "/api/v1/compliance/crosswalks/{key}"): _I("getComplianceCrosswalk", "Evaluate one compliance framework crosswalk", "compliance:read", "Compliance", crosswalks.COLS_CROSSWALK,
                                                       desc="Returns all requirements for the named crosswalk with live NIST 800-53 status and any manual attestations."),
    ("PATCH", "/api/v1/compliance/crosswalks/{key}"): dict(id="toggleComplianceCrosswalk", kind="update", summary="Enable or disable a crosswalk framework for this organization", scope="compliance:write", tag="Compliance", model="CrosswalkToggleIn", cols=crosswalks.COLS_CROSSWALK_TOGGLE,
                                                           desc="Toggles whether a crosswalk framework is active for the token's organization."),
    ("GET", "/api/v1/compliance/overlays"): _P("listComplianceOverlays", "List FedRAMP Rev 5 and DoD IL4/IL5 OSCAL 1.2.3 overlays", "compliance:read", "Compliance", crosswalks.COLS_OVERLAY,
                                               desc="Returns all available OSCAL 1.2.3 overlays with live NIST 800-53 coverage."),
    ("GET", "/api/v1/compliance/overlays/{key}"): _I("getComplianceOverlay", "Evaluate one FedRAMP/DoD overlay or export its OSCAL 1.2.3 profile", "compliance:read", "Compliance", crosswalks.COLS_OVERLAY,
                                                     desc="Pass format=oscal to retrieve an OSCAL 1.2.3 profile JSON document."),
    ("GET", "/api/v1/cloud/aws/posture"): _L("listAwsPostureRuns", "List AWS cloud posture scan runs", "compliance:read", "Compliance", AWP.COLS_POSTURE_RUNS,
                                             desc="Read-only AWS posture scan run summaries for the token's allowed organizations."),
    ("GET", "/api/v1/cloud/aws/findings"): _L("listAwsPostureFindings", "List AWS cloud posture findings", "compliance:read", "Compliance", AWP.COLS_POSTURE_FINDINGS,
                                              desc="Read-only AWS posture findings across IAM, S3, EC2, Security Groups, CloudTrail, and KMS with NIST 800-53 and CIS AWS control IDs (no licensed text)."),
    ("GET", "/api/v1/cloud/azure/posture"): _P("listAzurePostureRuns", "List Azure cloud posture scan runs", "compliance:read", "Compliance", CP.COLS_POSTURE_RUNS,
                                               desc="Read-only Azure posture scan run summaries for the token's allowed organizations."),
    ("GET", "/api/v1/cloud/azure/findings"): _P("listAzurePostureFindings", "List Azure cloud posture findings", "compliance:read", "Compliance", CP.COLS_POSTURE_FINDINGS,
                                                desc="Read-only Azure posture findings across IAM/MFA, Storage, Logging, Encryption, and Network with NIST 800-53 and CIS Azure control IDs (no licensed text)."),
    ("GET", "/api/v1/cloud/gcp/posture"): _P("listGcpPostureRuns", "List GCP cloud posture scan runs", "compliance:read", "Compliance", CP.COLS_POSTURE_RUNS,
                                             desc="Read-only GCP posture scan run summaries for the token's allowed organizations."),
    ("GET", "/api/v1/cloud/gcp/findings"): _P("listGcpPostureFindings", "List GCP cloud posture findings", "compliance:read", "Compliance", CP.COLS_POSTURE_FINDINGS,
                                              desc="Read-only GCP posture findings across IAM/MFA, Storage, Logging, Encryption, and Network with NIST 800-53 and CIS GCP control IDs (no licensed text)."),
    ("GET", "/api/v1/security/encryption-at-rest"): _I("getEncryptionAtRest", "Get host database and storage encryption-at-rest posture", "compliance:read", "Compliance", AR.COLS_ATREST,
                                                      desc="Read-only encryption-at-rest posture for the SQLite database and host storage layer. Returns posture metadata only; never exposes host paths or secrets."),
    ("GET", "/api/v1/auth/sso/status"): _I("getAuthSsoStatus", "Get enterprise OIDC SSO and mTLS authentication status (no secrets)", "admin:read", "Security", OIDC.COLS_SSO_STATUS,
                                           desc="Read-only enterprise authentication configuration status for OIDC SSO and fail-closed mTLS/PIV proxy header auth. Never returns client secrets or credentials."),
    ("GET", "/api/v1/network/junos/eol"): _P("listJunosEol", "Junos software end-of-support status", "inventory:read", "Inventory", JN.COLS_EOL,
                                            desc="Latest Junos software version and end-of-support status (supported, approaching_eol, eol, unknown) collected over NETCONF for each Juniper device the key may see. Optional asset_id filters to one device."),
    ("GET", "/api/v1/network/junos/logs"): _P("listJunosLogs", "Collected Junos logs", "inventory:read", "Inventory", JN.COLS_LOGS,
                                             desc="Junos log files collected over NETCONF (allow-listed log files only), with secrets redacted. Optional asset_id filters to one device."),
    ("GET", "/api/v1/network/junos/certs"): _P("listJunosPkiCerts", "Junos PKI certificates", "inventory:read", "Inventory", JN.COLS_CERTS,
                                              desc="Local and CA X.509 certificates collected from Junos devices over NETCONF with expiry status (valid, expiring_soon, expired, unknown). Optional asset_id filters to one device."),
    ("GET", "/api/v1/network/junos/logs/convert"): _I("convertJunosLogs", "Convert collected Junos logs to CEF, RFC 5424, JSON, or CSV", "inventory:read", "Inventory", JN.COLS_LOG_CONVERT,
                                                     desc="Converts a collected Junos log snapshot (secrets redacted) into SIEM-ready CEF, RFC 5424 syslog, JSON, or formula-safe CSV. Optional log_id, asset_id, and fmt query parameters."),
    ("GET", "/api/v1/auth/mfa/status"): _I("getAuthMfaStatus", "Get NIST 800-63B-4 password policy and WebAuthn/MFA status (no secrets)", "admin:read", "Security", WA.COLS_MFA_STATUS,
                                           desc="Read-only password policy (NIST SP 800-63B-4 profile, blocklist, history) and WebAuthn/FIDO2 enrollment status. Never returns secrets or credentials."),
    ("GET", "/api/v1/auth/sessions/policy"): _I("getAuthSessionPolicy", "Get concurrent-session and per-role timeout policy", "admin:read", "Security", SESS.COLS_SESSION_POLICY,
                                                desc="Read-only session control policy including concurrent-session limits, eviction vs reject policy, and per-role idle lock and absolute timeouts."),
    ("PUT", "/api/v1/auth/sessions/policy"): dict(id="updateAuthSessionPolicy", kind="update", summary="Update concurrent-session and per-role timeout policy", scope="admin:write", tag="Security", model="SessionPolicyUpdateIn", cols=SESS.COLS_SESSION_POLICY,
                                                  desc="Update session limit policy (evict or reject), per-role concurrent session limits, and per-role idle lock and absolute session timeouts."),
    ("GET", "/api/v1/compliance/fti"): _I("getComplianceFtiStatus", "Get IRS Pub 1075 FTI safeguard status for this organization", "compliance:read", "Compliance", crosswalks.COLS_FTI,
                                          desc="Returns data_class, mandatory MFA status, FIPS posture warning, 7-year audit retention compliance, and export marking."),
    ("GET", "/api/v1/compliance/crypto-inventory"): _I("getComplianceCryptoInventory", "Get FIPS runtime posture and cryptographic algorithm inventory", "compliance:read", "Compliance", CRADM.COLS_CRYPTO_INVENTORY,
                                                       desc="Returns live FIPS runtime posture (MMIT_FIPS, kernel FIPS, OpenSSL FIPS provider, TLS profile, active KDFs and ciphers, non-FIPS blockers, known-answer self-test), the structured cryptographic algorithm inventory (including the encryption-at-rest layers), and the additive at_rest_posture object (application secret-field encryption, SQLCipher database encryption via PRAGMA cipher_version, and host volume dm-crypt/LUKS detection)."),
    ("POST", "/api/v1/compliance/checklists/import"): dict(id="importComplianceAgencyChecklist", kind="create", summary="Import a customer-supplied SCSEM or custom agency checklist (CSV, JSON, CKLB, or XCCDF)", scope="compliance:write", tag="Compliance", model="AgencyChecklistImportIn", cols=AGCHK.COLS_CHECKLIST,
                                                           desc="Import-only checklist ingestion (zero bundled licensed text). Accepts JSON payload or multipart/form-data file upload up to 5 MiB and 5,000 items, rejects XXE/DOCTYPE XML, and returns created metadata with SHA-256 provenance. Requires Idempotency-Key."),
    ("GET", "/api/v1/compliance/checklists/imported"): _P("listImportedComplianceChecklists", "List org-scoped imported SCSEM and custom agency checklists", "compliance:read", "Compliance", AGCHK.COLS_CHECKLIST,
                                                          desc="Lists imported agency checklists scoped to the caller's organizations with pass/fail/N/A/not-reviewed rollup counts and SHA-256 provenance."),
    ("GET", "/api/v1/compliance/itil-iso20k"): _P("listComplianceItilIso20k", "List ITIL 4 practice mappings and ISO/IEC 20000-1:2018 clause crosswalks with org-scoped readiness", "compliance:read", "Compliance", ITIL20K.COLS_ITIL_ISO20K,
                                                   desc="Returns IDs, short factual topic labels, MMIT module crosswalks, NIST SP 800-53 tags, live org record counts, and optional org-scoped auditor notes (zero copyrighted prose). Supports optional framework (itil4|iso20000-1), status (evidenced|partial|gap), org_id, and q query parameters."),
    ("GET", "/api/v1/backups/restore-tests"): _P("listBackupRestoreTests", "List non-destructive backup restore verification runs (NIST CP-9)", "compliance:read", "Compliance", BKVER.COLS_BACKUP_RESTORE_TESTS,
                                                 desc="Returns organization-scoped non-destructive backup restore verification runs (PRAGMA integrity_check, table/row parity, audit hash-chain verification, scratch cleanup, and CP-9 Evidence Vault SHA-256 digest) plus a summary rollup. Supports optional status (pass|fail), org_id, and q query parameters."),
    ("GET", "/api/v1/compliance/cloud-posture"): _P("listComplianceCloudPosture", "List deterministic multi-cloud posture findings across AWS, Azure, and GCP inventory", "compliance:read", "Compliance", CLDPOST.COLS_CLOUD_POSTURE,
                                                    desc="Returns organization-scoped deterministic posture findings evaluated offline from cloud_inv_resources across IAM & MFA, Audit Logging, Encryption at Rest, and Public Exposure, plus a summary rollup and SHA-256 evidence hashes. Supports optional provider (aws|azure|gcp), domain (iam_mfa|audit_logging|encryption_at_rest|public_exposure), status (pass|fail|not_applicable), severity (critical|high|medium|low), org_id, and q query parameters."),
    ("GET", "/api/v1/compliance/auto-evidence"): _P("listComplianceAutoEvidence", "List automated SHA-256 compliance evidence events (CM-3, SI-2, CP-9)", "compliance:read", "Compliance", AUTOEV.COLS_AUTO_EVIDENCE,
                                                    desc="Returns organization-scoped SHA-256-sealed compliance evidence events automatically emitted when approved changes, host firewall pushes, service restarts, Ansible playbook runs, or backup restore verification runs complete, plus a summary rollup by workflow and control. Supports optional event_type, control, org_id, and q query parameters."),
    ("GET", "/api/v1/compliance/conmon"): _P("getComplianceConmonReadiness", "Get FedRAMP / NIST CA-7 Continuous Monitoring (ConMon) readiness rollup", "compliance:read", "Compliance", CONMON.COLS_CONMON,
                                             desc="Returns organization-scoped FedRAMP / NIST SP 800-53 CA-7 monthly continuous monitoring readiness score, status, pillar summary, and actionable items across overdue POA&Ms, expiring/stale evidence artifacts, CP-9 backup restore verification health, and open High/Critical findings. Supports optional pillar, severity, stale_days, org_id, and q query parameters."),
    ("GET", "/api/v1/compliance/audit-bundle"): _P("listComplianceAuditBundles", "List generated assessor audit bundle runs", "compliance:read", "Compliance", AUDBND.COLS_AUDIT_BUNDLE,
                                                   desc="Returns organization-scoped assessor audit bundle generation history (bundle_id, filename, sections, artifact_count, size_bytes, SHA-256 digests, Ed25519 signature status, actor, source) plus a summary rollup. Supports optional org_id query parameter."),
    ("POST", "/api/v1/compliance/audit-bundle"): dict(id="buildComplianceAuditBundle", kind="create", summary="Build a verifiable offline assessor audit bundle ZIP", scope="compliance:read", tag="Compliance",
                                                      model="AuditBundleIn", cols=AUDBND.COLS_AUDIT_BUNDLE,
                                                      desc="Packages organization-scoped assessor artifacts (ConMon JSON/PDF, Crypto & At-Rest Inventory JSON, OSCAL assessment-results, POA&M CSV/XLSX, ITIL/ISO 20000-1 crosswalk XLSX, CP-9 restore tests, Auto-Evidence index) with manifest.json, SHA256SUMS, and optional Ed25519 signature. Returns JSON metadata by default, or streams application/zip when ?format=zip or Accept: application/zip is set."),
    ("GET", "/api/v1/compliance/conmon/sla"): _O("getComplianceConmonSla", "Get FedRAMP / NIST CA-7 ConMon SLA policy, posture metrics, and POA&M link counts", "compliance:read", "Compliance",
                                                 desc="Returns organization-scoped ConMon SLA policy windows (Critical/High/Medium days and opt-in auto-promote setting), live SLA compliance metrics (within-SLA, approaching-due within 5 days, breached, average age, compliance percentage, per-severity breakdown), and active/closure-suggested POA&M promotion link counts."),
    ("POST", "/api/v1/compliance/conmon/promote-poam"): dict(id="promoteConmonFindingsToPoam", kind="create", summary="Promote open High/Critical findings into POA&M items (idempotent)", scope="compliance:write", tag="Compliance",
                                                             model="ConmonPromotePoamIn", cols=CONMON.COLS_CONMON_PROMOTE,
                                                             desc="Opt-in, idempotent promotion of open High/Critical compliance, cloud, and network findings into poam_items deduped by (org_id, source_key) with org SLA due dates. Supports dry_run preview and detects auto-closure suggestions when backing findings clear. Requires Idempotency-Key."),
    ("GET", "/api/v1/compliance/checklists/imported/{cid}"): _I("getImportedComplianceChecklist", "Get one imported agency checklist with items and rollup", "compliance:read", "Compliance", AGCHK.COLS_CHECKLIST_DETAIL,
                                                                desc="Returns checklist metadata, rollup counts, and all imported items with status, severity, NIST 800-53 crosswalks, and assessor notes."),
        ("GET", "/api/v1/compliance"): _P("listCompliance", "Control status per device", "compliance:read", "Compliance", R.COLS_COMPLIANCE,
                                      desc="Framework and control IDs with the status; no benchmark text (licensed content stays in your own MMIT). who needs pii:read."),
    ("GET", "/api/v1/integrations/mcp"): _P("listMcpServers", "List configured outbound MCP servers and MCP hub summary (no secrets)", "alerts:read", "Integrations", MCPH.COLS_MCP_SERVERS,
                                            desc="Returns organization-scoped outbound Streamable-HTTP MCP server configurations (secrets never returned) plus inbound MCP status, active token count, and pulled record summary."),
    ("POST", "/api/v1/integrations/mcp/servers"): dict(id="createMcpServer", kind="create", summary="Register an outbound Streamable-HTTP MCP server (disabled by default)", scope="alerts:write", tag="Integrations",
                                                       model="McpServerCreateIn", cols=MCPH.COLS_MCP_SERVERS,
                                                       desc="Registers an SSRF-validated outbound Streamable-HTTP MCP server for the token's organization. Supports Idempotency-Key replay."),
    ("GET", "/api/v1/mcp"): dict(id="getMcpManifest", kind="public", auth=False, summary="Get the optional MMIT MCP server capability manifest", scope=None, tag="Integrations", cols=MCPH.COLS_MCP_MANIFEST,
                                 desc="Returns public protocol version, transport, and read-only tool descriptors for the optional MMIT MCP server without exposing organization data."),
    ("POST", "/api/v1/mcp"): dict(id="invokeMcpRpc", kind="public", auth=False, summary="Invoke the optional token-scoped read-only MMIT MCP JSON-RPC 2.0 endpoint", scope=None, tag="Integrations",
                                  desc="Authenticates via SHA-256 hashed MCP Bearer token and requires per-organization inbound MCP opt-in. Supports initialize, ping, tools/list, and allowlisted read-only tools/call."),
    ("GET", "/api/v1/integrations/health"): _P("listIntegrationsHealth", "List unified health, status, ownership, and latest check results across all 12 MMIT connectors", "alerts:read", "Integrations", IHUB.COLS_INTEGRATION_HEALTH,
                                               desc="Returns organization-scoped health status for all 12 connectors in alphabetical order (all off by default) plus a summary rollup. Supports optional state (healthy|degraded|error|unconfigured), connector, org_id, and q query parameters."),
    ("GET", "/api/v1/integrations/jira-pagerduty"): _P("listJiraPagerDutyConnections", "List Jira Cloud and PagerDuty connector status (no secrets)", "alerts:read", "Integrations", jirapd.COLS_CONN),
    ("GET", "/api/v1/integrations/jira-pagerduty/items"): _P("listJiraPagerDutyItems", "List synced Jira Cloud issues and PagerDuty incidents", "alerts:read", "Integrations", jirapd.COLS_ITEM),
    ("GET", "/api/v1/integrations/chatops-itsm/targets"): _P("listChatopsItsmTargets", "List ChatOps (Slack/Teams) and ITSM (Jira/PagerDuty) targets (no secrets)", "alerts:read", "Integrations", CIT.COLS_TARGET),
    ("POST", "/api/v1/integrations/chatops-itsm/targets"): dict(id="createChatopsItsmTarget", kind="create", summary="Create a ChatOps/ITSM target (disabled by default)", scope="alerts:write", tag="Integrations", model="ChatopsTargetIn", cols=CIT.COLS_TARGET),
    ("POST", "/api/v1/integrations/chatops-itsm/targets/{tid}/test"): dict(id="testChatopsItsmTarget", kind="create", summary="Run a dry-run or live connection test for a ChatOps/ITSM target", scope="alerts:write", tag="Integrations", model="ChatopsTestIn", cols=CIT.COLS_ACTION_RESULT),
    ("POST", "/api/v1/integrations/chatops-itsm/targets/{tid}/deliver"): dict(id="deliverChatopsItsmEvent", kind="create", summary="Deliver a Slack/Teams alert, create a Jira issue, or send a PagerDuty event", scope="alerts:write", tag="Integrations", model="ChatopsDeliverIn", cols=CIT.COLS_ACTION_RESULT),
    ("POST", "/api/v1/integrations/chatops-itsm/targets/{tid}/sync"): dict(id="syncChatopsItsmTarget", kind="create", summary="Sync linked Jira issue statuses or PagerDuty incidents", scope="alerts:write", tag="Integrations", model="ChatopsSyncIn", cols=CIT.COLS_ACTION_RESULT),
    ("GET", "/api/v1/integrations/chatops-itsm/deliveries"): _P("listChatopsItsmDeliveries", "List ChatOps/ITSM outbound deliveries and inbound webhook receipts", "alerts:read", "Integrations", CIT.COLS_DELIVERY),
    ("GET", "/api/v1/integrations/chatops-itsm/links"): _P("listChatopsItsmLinks", "List MMIT-to-Jira/PagerDuty sync links", "alerts:read", "Integrations", CIT.COLS_LINK),
    ("POST", "/api/v1/integrations/chatops-itsm/pagerduty/webhook/{tid}"): dict(id="receivePagerDutyWebhook", kind="public", auth=False, summary="Receive an HMAC-verified PagerDuty v3 inbound webhook", scope=None, tag="Integrations", cols=CIT.COLS_ACTION_RESULT, desc="Validates X-PagerDuty-Signature (v1=<hex HMAC-SHA256>) with a strict 256 KiB body cap and updates linked PagerDuty incident statuses."),
    ("GET", "/api/v1/configs"): _L("listConfigs", "List configuration backups", "configs:read", "Configurations", R.COLS_CONFIGS, desc="Metadata only. who needs pii:read."),
    ("GET", "/api/v1/configs/changes"): _L("listConfigChanges", "List config change checks", "configs:read", "Configurations", R.COLS_CFGCHANGES, extra=("status",),
                                           desc="Scheduled config change checks, one row per changed backup. status is Authorized (an approved change ticket covered it), Unapproved (raises one CONFIG_UNAPPROVED_CHANGE alert) or Acknowledged. Metadata only: no configuration text. decided_by and note need pii:read."),
    ("GET", "/api/v1/configs/{vid}"): _I("getConfig", "Get one configuration backup", "configs:read", "Configurations", R.COLS_CONFIGS + [("config_text", "Configuration text (needs config_text:read; secrets redacted)")],
                                         desc="config_text is present only when the token also has config_text:read, and passwords, keys and communities are always replaced by markers."),
    ("GET", "/api/v1/inventory"): _L("listInventory", "Hardware inventory", "inventory:read", "Inventory", R.COLS_INVENTORY, desc="assigned_to needs pii:read."),
    ("GET", "/api/v1/ipam/subnets"): _L("listSubnets", "List subnets", "ipam:read", "IPAM", R.COLS_SUBNETS),
    ("GET", "/api/v1/netbox/sites"): _P("listNetboxSites", "List NetBox sites", "inventory:read", "Inventory", NB.COLS_SITES, desc="Sites synced from the read-only NetBox CMDB/IPAM connector for this customer."),
    ("GET", "/api/v1/netbox/devices"): _P("listNetboxDevices", "List NetBox devices", "inventory:read", "Inventory", NB.COLS_DEVICES, desc="Devices synced from NetBox and linked to MMIT assets for this customer."),
    ("GET", "/api/v1/netbox/prefixes"): _P("listNetboxPrefixes", "List NetBox IPAM prefixes", "ipam:read", "IPAM", NB.COLS_PREFIXES, desc="IPAM prefixes synced from NetBox and linked to MMIT subnets for this customer."),
    ("GET", "/api/v1/kb"): _L("listKb", "List knowledge base articles", "kb:read", "Knowledge", R.COLS_KB, desc="Published self-service articles only; internal runbooks are never returned."),
    ("GET", "/api/v1/problems"): _L("listProblems", "List problems", "problems:read", "Service desk", R.COLS_PROBLEMS, desc="owner needs pii:read."),
    ("GET", "/api/v1/reports"): _L("listReports", "List customer report snapshots", "reports:read", "Reports", R.COLS_REPORTS, desc="who needs pii:read."),
    ("GET", "/api/v1/reports/{rid}"): _I("getReport", "Get one report snapshot", "reports:read", "Reports", R.COLS_REPORTS + [("html", "The report (HTML)")]),
    ("GET", "/api/v1/reports/catalog"): _P("listReportCatalog", "List the report catalogue", "reports:read", "Reports", RC.COLS_CATALOG, desc="Every built-in report that can be scheduled, with its category and tags. Platform-wide reports are not listed."),
    ("GET", "/api/v1/reports/schedules"): _L("listReportSchedules", "List report schedules", "reports:read", "Reports", RC.COLS_SCHED, desc="Schedules of the customers this key may see. Schedules with no organisation are left out."),
    ("GET", "/api/v1/report-builder/schema"): dict(id="getReportBuilderSchema", kind="object", summary="Get allowlisted report builder entities, columns, safe joins, and operators", scope="reports:read", tag="Reports",
                                                   desc="Returns the hardcoded allowlist of queryable entities, safe joins, column types, operators, calculated functions, and row limits."),
    ("GET", "/api/v1/report-builder/saved"): _P("listSavedCustomReports", "List saved custom reports", "reports:read", "Reports", RB.COLS_SAVED_REPORTS,
                                                desc="Lists tenant-scoped and visibility-scoped saved custom report definitions."),
    ("GET", "/api/v1/report-builder/saved/{rid}"): dict(id="getSavedCustomReport", kind="object", summary="Get one saved custom report definition", scope="reports:read", tag="Reports",
                                                        desc="Returns one saved custom report definition if the calling token has organization and visibility access."),
    ("POST", "/api/v1/report-builder/preview"): dict(id="previewCustomReport", kind="create", summary="Execute a read-only custom report preview", scope="reports:read", tag="Reports", model="ReportPreviewIn", cols=RB.COLS_PREVIEW,
                                                     desc="Compiles and runs an allowlist-only parameterized report query capped at 100 rows."),
    ("POST", "/api/v1/report-builder/saved"): dict(id="createSavedCustomReport", kind="create", summary="Create a saved custom report definition", scope="reports:write", tag="Reports", model="SavedReportIn", cols=RB.COLS_SAVED_REPORTS,
                                                   desc="Validates and saves a tenant-scoped custom report definition with private, role, or org visibility."),
    ("DELETE", "/api/v1/report-builder/saved/{rid}"): _O("deleteSavedCustomReport", "Delete a saved custom report", "reports:write", "Reports",
                                                         desc="Deletes a saved custom report owned by the calling API client or an organization administrator."),
    ("GET", "/api/v1/reports/runs"): _P("listReportRuns", "List report run history", "reports:read", "Reports", RC.COLS_RUNS, desc="Runs of the customers this key may see: status, duration, rows, SHA-256 and error summary. Runs with no organisation are left out."),
    ("GET", "/api/v1/vpn-tunnels"): _L("listVpnTunnels", "List IPsec VPN tunnels", "vpn:read", "VPN", R.COLS_VPN,
                                       desc="Pre-shared keys are never returned. partner_contact_* need pii:read."),
    ("GET", "/api/v1/lifecycle"): _P("listLifecycle", "List asset lifecycle and end-of-life status", "inventory:read", "Inventory", LC.COLS_LIFECYCLE,
                                     desc="Resolved hardware and OS/firmware lifecycle milestones per asset, including offline Juniper Junos branch EoE/EoS resolution and NETCONF software snapshots."),
    ("GET", "/api/v1/dependencies"): _P("listDependencies", "List service dependency edges", "assets:read", "Dependencies", SD.COLS_DEPS,
                                        desc="Tenant-scoped dependency edges between devices (assets) and business services."),
    ("POST", "/api/v1/dependencies"): dict(id="createDependency", kind="create", summary="Create a service dependency edge", scope="assets:write", tag="Dependencies", model="DependencyIn", cols=SD.COLS_DEPS,
                                           desc="Creates a tenant-scoped dependency edge between two assets or services. Rejects self-loops (400) and duplicate edges (409). Requires Idempotency-Key."),
    ("DELETE", "/api/v1/dependencies/{dep_id}"): _O("deleteDependency", "Delete a service dependency edge", "assets:write", "Dependencies",
                                                    desc="Deletes a tenant-scoped service dependency edge by ID."),
    ("GET", "/api/v1/dependencies/blast-radius"): dict(id="getDependencyBlastRadius", kind="object", summary="Compute dependency blast radius for an asset or service", scope="assets:read", tag="Dependencies",
                                                       extra=("entity_type", "entity_id", "max_depth"),
                                                       desc="Cycle-safe recursive traversal returning upstream dependencies, downstream impacted assets/services, impact tier, and plain-English summary."),
    ("GET", "/api/v1/changes/{cid}/blast-radius"): dict(id="getChangeBlastRadius", kind="object", summary="Compute dependency blast radius for a change request", scope="changes:read", tag="Changes",
                                                        extra=("max_depth",),
                                                        desc="Cycle-safe recursive blast-radius traversal across all assets and services linked to a change request."),
    ("GET", "/api/v1/firewall/exposure-audit"): _P("listExposureAudit", "List perimeter vs. host exposure findings", "compliance:read", "Firewall", EXP.COLS_EXPOSURE,
                                                   desc="Read-only, tenant-scoped cross-check of PAN-OS, FortiGate and Junos perimeter allow rules against server listening ports and host firewall rules. "
                                                        "Filter with finding_type, severity, vendor and asset_id."),
    ("GET", "/api/v1/portfolio/summary"): _P("listPortfolioSummary", "List multi-org MSP / executive portfolio rollup", "compliance:read", "Compliance", PORTF.COLS_PORTFOLIO,
                                             desc="Per-tenant ConMon readiness score/status, overdue POA&Ms & SLA breaches, open High/Critical findings, CP-9 restore health, and expiring contracts/licenses strictly across the token's authorized organizations. Filter with org_id, status, expiring_days, and q."),
    ("GET", "/api/v1/assets/eol-radar"): _P("listAssetsEolRadar", "List End-of-Life (EoL) & OS/firmware lifecycle risk matches", "assets:read", "Assets", EOLR.COLS_EOL_RADAR,
                                            desc="Correlates org-scoped assets (OS/firmware/platform) and SBOM components against imported EoL catalog cycles, classifying Already EoL, <= 90d, <= 180d, and Supported with ConMon POA&M promotion state and summary rollup."),
    ("GET", "/api/v1/netcfg/{aid}/security-diff"): _I("getNetcfgSecurityDiff", "Analyze security-relevant network config drift between two versions", "assets:read", "Assets", (("asset_id", "Asset ID", "int"), ("version_a", "Baseline config version ID", "int"), ("version_b", "Candidate config version ID", "int"), ("vendor", "Normalized network vendor", "text"), ("risk", "Overall drift risk level", "text"), ("summary", "Severity count rollup", "text"), ("findings", "Semantic security drift findings list", "text")), desc="Semantic security diff highlighting newly exposed any/any rules, disabled logging, weakened crypto, and changed BGP/IPsec peers between two redacted config versions for an authorized asset."),
    ("GET", "/api/v1/security/threat-intel"): _P("listSecurityThreatIntel", "List cached threat-intel IP reputation lookups", "compliance:read", "Compliance", TI.COLS_THREAT_INTEL,
                                                    desc="Returns cached opt-in external IP reputation lookups (AbuseIPDB v2 and AlienVault OTX) scoped to the token's organizations, plus configured provider status."),
    ("GET", "/api/v1/security/kev-priority"): _P("listSecurityKevPriority", "List CISA KEV risk-based prioritized vulnerabilities", "vulns:read", "Vulnerabilities", KEVPRIO.COLS_KEV_PRIORITY,
                                                 desc="Deterministic, tenant-scoped CISA Known Exploited Vulnerabilities (KEV) prioritization correlating vs_findings, asset_cves, and SBOM components against BOD 22-01 due dates, ransomware campaign use, and asset criticality. Supports optional priority, due_state, ransomware, org_id, and q query parameters."),
    ("POST", "/api/v1/network/ha-dr/audit"): _I("auditFirewallHaDrReadiness", "Audit multi-vendor firewall HA/failover/VRRP/HSRP readiness against NIST SP 800-34 & CP-10", "compliance:read", "Firewall", FWHA.COLS_HA_DR, desc="Checks PAN-OS, FortiGate, Junos, pfSense, IOS-XE, VyOS, and MikroTik HA configs for stateful session sync, HA link encryption/auth, interface monitoring, backup heartbeat links, and preemption flap-guards."),
    ("POST", "/api/v1/network/nat-exposure/audit"): _I("auditNatExposureBod2302", "Audit multi-vendor NAT/VIP port-forwarding configs against CISA BOD 23-02", "compliance:read", "Firewall", FWNAT.COLS_NAT_EXPOSURE, desc="Audits PAN-OS, FortiGate, pfSense, Junos, IOS-XE, VyOS, and MikroTik NAT/VIP rules for internet-exposed management/DB ports (SSH, RDP, SMB, WinRM, SQL, Redis) and unrestricted 1:1 static NATs."),
    ("POST", "/api/v1/network/ciso-scorecard/audit"): _I("auditFirewallCisoScorecard", "Unified multi-vendor Firewall & Network CISO Executive Scorecard across all 6 posture auditors", "compliance:read", "Firewall", FWCISO.COLS_CISO_SCORECARD, desc="Runs NIST SP 800-207 segmentation, FIPS 140-3 IPsec, CISA BOD 23-02 NAT exposure, TCAM object hygiene, NIST SP 800-34 HA/DR readiness, and OMB M-21-31 SIEM logging in one executive rollup."),
    ("POST", "/api/v1/network/ztna-remote-access/audit"): _I("auditZtnaRemoteAccess", "Audit multi-vendor ZTNA, GlobalProtect & remote-access VPN security against CISA ZTMM & NIST SP 800-46r2", "compliance:read", "Firewall", FWZTNA.COLS_ZTNA_REMOTE, desc="Audits SAML/MFA/client-cert auth, endpoint HIP/device posture checks, portal TLS 1.2/1.3 enforcement, AC-12 session timeouts, always-on/split-tunnel guards, and least-privilege VPN rules across 5 vendors."),
    ("POST", "/api/v1/network/sdwan-edge/audit"): _I("auditSdwanEdgeSecurity", "Audit multi-vendor SD-WAN, SASE & Cloud-Edge security against NIST SP 800-207 & CISA Cloud TRA", "compliance:read", "Firewall", FWSDWAN.COLS_SDWAN_EDGE, desc="Audits encrypted overlay tunnels (IPsec/WireGuard/DTLS), multi-WAN SLA health-checks, DIA local-breakout IPS/AV/URL inspection, app-aware steering, peer cert auth, and BGP/OMP/BFD convergence across 6 vendors."),
    ("POST", "/api/v1/network/l2-nac/audit"): _I("auditL2NacSecurity", "Audit multi-vendor L2 switch, 802.1X NAC & VLAN hopping security against DISA STIG L2S", "compliance:read", "Firewall", FWL2.COLS_L2_NAC, desc="Audits 802.1X/RADIUS NAC, DHCP Snooping, Dynamic ARP Inspection, STP BPDU/Root Guard, native VLAN 1 isolation, and port-security/storm-control across 5 switch/firewall vendors."),
    ("POST", "/api/v1/network/waf-api/audit"): _I("auditWafApiSecurity", "Audit multi-vendor WAF, reverse-proxy & OWASP API security against PCI-DSS 4.0 Req 6.4.2", "compliance:read", "Firewall", FWWAF.COLS_WAF_API, desc="Audits active WAF blocking mode, OWASP CRS SQLi/XSS/RCE coverage, API schema/method enforcement, L7 bot defense/rate-limiting, security response headers, and server banner suppression across 5 WAF/ADC vendors."),
    ("POST", "/api/v1/network/cloud-vpc-sg/audit"): _I("auditCloudVpcSg", "Audit multi-cloud VPC, Security Group, NACL & NSG firewall posture against CIS Cloud & NIST SC-7", "compliance:read", "Firewall", FWCLOUD.COLS_CLOUD_VPC_SG, desc="Audits AWS Security Groups/NACLs, Azure NSGs, GCP VPC Firewalls, and OCI Security Lists for public admin/DB port exposure, wildcard ingress/egress, VPC/NSG flow logging, and default SG hygiene."),
    ("POST", "/api/v1/network/ot-ics-purdue/audit"): _I("auditOtIcsPurdue", "Audit OT/ICS/SCADA Purdue-Model & IEC 62443-3-3 firewall segmentation against NIST SP 800-82r3", "compliance:read", "Firewall", FWOT.COLS_OT_ICS_PURDUE, desc="Audits Level 3.5 IT/OT DMZ conduit enforcement, zero OT internet egress, industrial protocol DPI allow-lists (Modbus/DNP3/OPC-UA/BACnet), jump-host/data-diode access, inter-zone default-deny, and OT SIEM/IDS telemetry."),
    ("POST", "/api/v1/network/wifi-wpa3/audit"): _I("auditWifiWpa3", "Audit enterprise Wi-Fi & WPA3-Enterprise WLAN security against NIST SP 800-153 & PCI-DSS 4.0", "compliance:read", "Firewall", FWWIFI.COLS_WIFI_WPA3, desc="Audits Cisco WLC, Aruba, FortiAP, Meraki/Mist, and UniFi wireless configs for WEP/TKIP/open SSIDs, WPA3-Enterprise/802.1X EAP-TLS, mandatory 802.11w PMF, WIDS/WIPS rogue AP detection, guest client isolation, and RadSec/RADIUS accounting."),
    ("POST", "/api/v1/network/ipv6-dualstack/audit"): _I("auditIpv6Dualstack", "Audit IPv6 & dual-stack firewall security against OMB M-21-07, NIST SP 800-119 & RFC 4890", "compliance:read", "Firewall", FWV6.COLS_IPV6_DUALSTACK, desc="Audits PAN-OS, FortiGate, Cisco, pfSense, and VyOS IPv6/dual-stack policies for unrestricted ::/0 ingress, RFC 4890 ICMPv6 filtering, RA-Guard/DHCPv6-Guard first-hop security, transition tunnel blocking (6to4/Teredo/proto 41), IPv6 uRPF, and dual-stack logging parity."),
    ("POST", "/api/v1/network/mgmt-plane/audit"): _I("auditMgmtPlane", "Audit network device management-plane, SNMPv3, NTP auth & OOB hardening against DISA STIG & NIST CM-7/AU-8", "compliance:read", "Firewall", FWMGMT.COLS_MGMT_PLANE, desc="Audits PAN-OS, FortiGate, Cisco, Junos, MikroTik, and VyOS management configs for Telnet/HTTP admin disablement, SNMPv3 authPriv only, centralized AAA (TACACS+/RADIUS/SAML), SSHv2-only, authenticated NTP, and dedicated OOB management VRF/timeouts."),
    ("POST", "/api/v1/network/k8s-netpol-mesh/audit"): _I("auditK8sNetpolMesh", "Audit Kubernetes NetworkPolicy, Ingress TLS & Service-Mesh mTLS against NSA/CISA K8s & NIST SP 800-204", "compliance:read", "Firewall", FWK8S.COLS_K8S_NETPOL_MESH, desc="Audits K8s NetworkPolicy, Istio, Cilium, Calico, and Linkerd manifests for namespace default-deny, STRICT mTLS, IMDS (169.254.169.254) egress blocking, L7 AuthorizationPolicy, Ingress TLS 1.2/1.3, and Hubble/Envoy flow observability."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 32-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/ssl-vpn-edge/audit"): _I("auditSslVpnEdge", "Audit SSL-VPN & Remote-Access Edge Appliance Hardening (CISA ED 24-01 / NIST SP 800-113)", "compliance:read", "Firewall", FWSSLVPN.COLS_SSL_VPN_EDGE, desc="Audits Palo Alto GlobalProtect, FortiGate SSL-VPN, Cisco AnyConnect, Ivanti, and F5 APM remote-access gateways for phishing-resistant MFA, TLS 1.2/1.3 AEAD ciphers, full-tunnel least-privilege ACLs, HIP/EDR posture, OOB management isolation, and SIEM lockout logging."),
    ("POST", "/api/v1/network/post-quantum-tls-vpn/audit"): _I("auditPostQuantumTlsVpn", "Audit Post-Quantum Cryptography (PQC) Hybrid TLS 1.3, IKEv2 PPK & CNSA 2.0 Readiness (FIPS 203)", "compliance:read", "Firewall", FWPQC.COLS_POST_QUANTUM_TLS_VPN, desc="Audits Palo Alto, FortiGate, Cisco IOS-XE/FTD, and NGINX/Envoy edges for hybrid ML-KEM-768/1024 TLS 1.3 key exchange, IKEv2 PPK (RFC 8784), AES-256-GCM + SHA-384/512 floor, PFS HNDL defense, CBOM crypto-agility, and SIEM logging."),
    ("POST", "/api/v1/network/zero-trust-segmentation-policy/audit"): _I("auditZeroTrustSegmentationPolicy", "Audit Zero-Trust Policy-as-Code, Identity-Aware Micro-Perimeter & Continuous Verification (NIST SP 800-207)", "compliance:read", "Firewall", FWZTP.COLS_ZERO_TRUST_POLICY, desc="Audits OPA/Rego, Cilium, Palo Alto User-ID/App-ID, and GitOps network policies for explicit default-deny, identity-aware L7 rules, continuous risk verification/quarantine, Policy-as-Code GitOps CI, short-lived SPIFFE/mTLS, and SIEM/SOAR telemetry."),
    ("POST", "/api/v1/network/bgp-rpki-manrs/audit"): _I("auditBgpRpkiManrs", "Audit BGP RPKI Route Origin Validation (ROV) & MANRS Peering Security (RFC 6811 / NIST SP 800-189)", "compliance:read", "Firewall", FWRPKI.COLS_BGP_RPKI_MANRS, desc="Audits Cisco IOS-XE/XR, Juniper Junos, Arista EOS, and FRRouting eBGP edges for RPKI ROV invalid-prefix rejection, IRR prefix-lists & maximum-prefix route-leak caps, GTSM TTL-Security & TCP-AO auth, bogon/private-ASN stripping, BFD, and SIEM logging."),
    ("POST", "/api/v1/network/packet-broker-tap/audit"): _I("auditPacketBrokerTap", "Audit Network Packet Broker (NPB), Passive TAP/SPAN & Visibility Fabric (NIST SI-4 / TIC 3.0)", "compliance:read", "Firewall", FWNPB.COLS_PACKET_BROKER_TAP, desc="Audits Gigamon GigaVUE, Arista DANZ, Keysight Vision, and Cisco SPAN/ERSPAN visibility fabrics for passive TAP mirroring, deduplication & tool-farm load balancing, unidirectional rx-only tool ports, OOB TLS decryption & PII masking, OOB TACACS+/RBAC, and SIEM drop alerting."),
    ("POST", "/api/v1/network/sase-casb-dlp/audit"): _I("auditSaseCasbDlp", "Audit SASE, SSE, CASB & Inline Cloud-DLP Edge Security (NIST SC-7 / CISA ZTMM)", "compliance:read", "Firewall", FWSASE.COLS_SASE_CASB_DLP, desc="Audits Zscaler, Netskope, Palo Alto Prisma Access, and Cloudflare One SSE configs for inline CASB tenant restrictions, CUI/PII Cloud-DLP exfil blocking, IdP + managed device posture, Remote Browser Isolation, inline cloud-sandbox, and real-time SIEM streaming."),
    ("POST", "/api/v1/network/post-quantum-tls-vpn/audit"): _I("auditPostQuantumTlsVpn", "Audit Post-Quantum Cryptography (PQC) Hybrid TLS 1.3, IKEv2 PPK & CNSA 2.0 Readiness (FIPS 203)", "compliance:read", "Firewall", FWPQC.COLS_POST_QUANTUM_TLS_VPN, desc="Audits Palo Alto, FortiGate, Cisco IOS-XE/FTD, and NGINX/Envoy edges for hybrid ML-KEM-768/1024 TLS 1.3 key exchange, IKEv2 PPK (RFC 8784), AES-256-GCM + SHA-384/512 floor, PFS HNDL defense, CBOM crypto-agility, and SIEM logging."),
    ("POST", "/api/v1/network/zero-trust-segmentation-policy/audit"): _I("auditZeroTrustSegmentationPolicy", "Audit Zero-Trust Policy-as-Code, Identity-Aware Micro-Perimeter & Continuous Verification (NIST SP 800-207)", "compliance:read", "Firewall", FWZTP.COLS_ZERO_TRUST_POLICY, desc="Audits OPA/Rego, Cilium, Palo Alto User-ID/App-ID, and GitOps network policies for explicit default-deny, identity-aware L7 rules, continuous risk verification/quarantine, Policy-as-Code GitOps CI, short-lived SPIFFE/mTLS, and SIEM/SOAR telemetry."),
    ("POST", "/api/v1/network/sase-casb-dlp/audit"): _I("auditSaseCasbDlp", "Audit SASE, SSE, CASB & Inline Cloud-DLP Edge Security (NIST SC-7 / CISA ZTMM)", "compliance:read", "Firewall", FWSASE.COLS_SASE_CASB_DLP, desc="Audits Zscaler, Netskope, Palo Alto Prisma Access, and Cloudflare One SSE configs for inline CASB tenant restrictions, CUI/PII Cloud-DLP exfil blocking, IdP + managed device posture, Remote Browser Isolation, inline cloud-sandbox, and real-time SIEM streaming."),
    ("POST", "/api/v1/network/ssl-vpn-edge/audit"): _I("auditSslVpnEdge", "Audit SSL-VPN & Remote-Access Edge Appliance Hardening (CISA ED 24-01 / NIST SP 800-113)", "compliance:read", "Firewall", FWSSLVPN.COLS_SSL_VPN_EDGE, desc="Audits Palo Alto GlobalProtect, FortiGate SSL-VPN, Cisco AnyConnect, Ivanti, and F5 APM remote-access gateways for phishing-resistant MFA, TLS 1.2/1.3 AEAD ciphers, full-tunnel least-privilege ACLs, HIP/EDR posture, OOB management isolation, and SIEM lockout logging."),
    ("POST", "/api/v1/network/igp-ospf-isis-security/audit"): _I("auditIgpOspfIsisSecurity", "Audit OSPF & IS-IS Interior Gateway Protocol (IGP) Routing Security (NIST SP 800-189 / DISA STIG)", "compliance:read", "Firewall", FWIGP.COLS_IGP_OSPF_ISIS, desc="Audits Cisco IOS-XE/NX-OS, Juniper Junos, Arista EOS, Palo Alto PAN-OS, FortiGate, and FRR/VyOS IGP configs for HMAC-SHA-256 neighbor authentication, passive-interface default, BFD/GTSM TTL security, stub/NSSA max-lsa limits, key-chain rotation, and SIEM adjacency logging."),
    ("POST", "/api/v1/network/wireguard-mesh-vpn/audit"): _I("auditWireguardMeshVpn", "Audit WireGuard & Overlay Mesh VPN Security (NIST SP 800-77r1 / CISA ZTMM)", "compliance:read", "Firewall", FWWGM.COLS_WIREGUARD_MESH_VPN, desc="Audits WireGuard, Tailscale ACL, NetBird, and VyOS/MikroTik overlay mesh VPN configs for per-peer PresharedKey PQ resistance, least-privilege AllowedIPs, key-expiry/MFA re-authentication, egress kill-switch zone isolation, FIPS 140-3 boundary separation, and SIEM telemetry."),
    ("POST", "/api/v1/network/multicast-pim-igmp/audit"): _I("auditMulticastPimIgmpSecurity", "Audit IP Multicast, PIM-SM/SSM & IGMP Snooping Security (NIST SP 800-189 / DISA Router STIG)", "compliance:read", "Firewall", FWMCAST.COLS_MULTICAST_PIM_IGMP, desc="Audits Cisco IOS-XE/NX-OS, Juniper Junos, Arista EOS, Palo Alto PAN-OS, FortiGate, and FRR/VyOS multicast configs for PIM-SSM over ASM, RP/BSR candidate filtering and MSDP SA limits, IGMPv3/MLDv2 snooping and querier protection, edge multicast boundaries and TTL thresholds, RPF checks and rate limiting, cryptographic PIM register/neighbor authentication, and SIEM logging of multicast/RP changes."),
    ("POST", "/api/v1/network/netdevops-gitops-security/audit"): _I("auditNetAutomationGitopsDrift", "Audit Network Automation, IaC/GitOps & NetDevOps Pipeline Security (NIST SP 800-53 CM-3)", "compliance:read", "Firewall", FWNDV.COLS_NETDEVOPS_GITOPS, desc="Audits Ansible, Nornir, Terraform, CI/CD, and vendor controller network automation pipelines for vault/OIDC secret injection with zero hardcoded credentials, pre-merge Batfish/dry-run diff validation, signed commits and two-person PR/CAB approval, automated config-drift detection and reconciliation, scoped least-privilege RBAC with ephemeral tokens, and immutable change-audit SIEM logging."),
    ("POST", "/api/v1/network/mpls-vrf-l3vpn/audit"): _I("auditMplsVrfL3vpn", "Audit MPLS L3VPN, VRF-Lite Route-Leaking & PE-CE Isolation (NIST SC-7 / RFC 4364)", "compliance:read", "Firewall", FWMPLS.COLS_MPLS_VRF_L3VPN, desc="Audits Cisco IOS-XE/XR, Juniper Junos, Palo Alto, and FortiGate MPLS/VRF configs for strict Route-Target isolation, LDP/MP-BGP authentication, edge TTL hiding, per-VRF maximum-routes, Mgmt-VRF separation, and SIEM logging."),
    ("POST", "/api/v1/network/private-5g-gtp-firewall/audit"): _I("auditPrivate5gGtpFirewall", "Audit Private 5G / LTE APN, MEC & GTP/PFCP Firewall Security (NIST SP 1800-33 / CISA 5G)", "compliance:read", "Firewall", FW5G.COLS_PRIVATE_5G_GTP, desc="Audits Palo Alto 5G, FortiGate Carrier, and Juniper SRX 5G edges for GTP-in-GTP blocking & PFCP inspection, 5G-AKA/SUCI with zero NEA0/NIA0 null ciphers, Private APN slice VRF isolation, N2/N3/N4 IPsec/mTLS backhaul, signaling-storm rate limits, and SIEM logging."),
    ("POST", "/api/v1/network/anycast-gslb-resilience/audit"): _I("auditAnycastGslbResilience", "Audit GSLB, Anycast BGP/DNS Failover & Multi-Region Edge Resilience (NIST CP-10 / SC-5)", "compliance:read", "Firewall", FWGSLB.COLS_ANYCAST_GSLB, desc="Audits F5 BIG-IP DNS/GTM, Route 53, Cloudflare, and Anycast BGP edges for multi-POP health withdrawal, low failover TTLs (<=60s), encrypted iQuery/MEP sync & DNSSEC, DDoS scrubbing/FlowSpec, split-brain quorum, and SIEM failover logging."),
    ("POST", "/api/v1/network/sdn-fabric-controller/audit"): _I("auditSdnFabricController", "Audit SDN Controller, Cisco ACI / NSX / Catalyst Center Fabric Security (NIST CM-7 / AC-6)", "compliance:read", "Firewall", FWSDN.COLS_SDN_CONTROLLER, desc="Audits Cisco APIC/ACI, VMware NSX-T, Arista CVP, and campus SDN controllers for >=3-node HA quorum, southbound mTLS/TLS 1.3, default-deny fabric contracts (zero vzAny permit-all), OOB MFA RBAC, encrypted backups & signed firmware, and SIEM logging."),
    ("POST", "/api/v1/network/deception-honeypot/audit"): _I("auditNetworkDeceptionHoneypot", "Audit Network Deception, Canary Tokens & Internal Honeypot Containment (MITRE Engage / NIST SC-26)", "compliance:read", "Firewall", FWDEC.COLS_NETWORK_DECEPTION, desc="Audits Thinkst Canary, FortiDeceptor, Illusive, and open-source honeypot deployments for decoy egress-deny with zero internet escape, lateral-movement containment ACLs, zero real production credentials on decoys, automated NAC/SOAR quarantine on decoy touch, OOB deception management separation, and high-fidelity SIEM/webhook alerting."),
    ("POST", "/api/v1/network/satellite-wan-security/audit"): _I("auditSatelliteStarlinkWan", "Audit LEO Satellite / Starlink, Cellular Failover & Hybrid Remote WAN Security (CISA / NIST SC-8)", "compliance:read", "Firewall", FWSAT.COLS_SATELLITE_WAN, desc="Audits Starlink/LEO satellite, 4G/5G cellular failover, and hybrid remote WAN edges for mandatory end-to-end IPsec/WireGuard/SD-WAN overlay encryption, zero exposed management on WAN/CGNAT, automated BGP/SD-WAN SLA path failover, remote kit tamper and rogue-AP isolation, backup-path egress DNS/SWG inspection, and WAN failover SIEM logging."),
    ("POST", "/api/v1/network/optical-dwdm-layer1/audit"): _I("auditOpticalDwdmLayer1", "Audit Optical DWDM / OTN Layer-1 Transport Encryption & Fiber-Tap Security (NIST SC-8 / CSfC)", "compliance:read", "Firewall", FWOPT.COLS_OPTICAL_DWDM_L1, desc="Audits Ciena, Infinera, Cisco NCS, and ADVA DWDM optical transport for wire-speed AES-256-GCM L1 encryption, automated key rotation, OTDR fiber-tap detection, 1+1 diverse path protection, OOB DCN RBAC, and SIEM telemetry."),
    ("POST", "/api/v1/network/threat-intel-edl-security/audit"): _I("auditThreatIntelEdlFeeds", "Audit NGFW External Dynamic Lists (EDL) & Threat-Intel Feed Security (NIST SI-4 / CISA AIS)", "compliance:read", "Firewall", FWEDL.COLS_THREAT_INTEL_EDL, desc="Audits Palo Alto EDL, FortiGate External Connectors, and Cisco FMC TID feeds for HTTPS cert-verified transport, mTLS/TAXII auth, sub-15m refresh cadence, last-known-good cache preservation, bidirectional C2 blocking, and SIEM alerting."),
    ("POST", "/api/v1/network/cross-domain-data-diode/audit"): _I("auditCrossDomainDataDiode", "Audit Cross-Domain Solution (CDS), Unidirectional Data Diode & Air-Gap transfer configs against NSA RTB & NIST SC-7", "compliance:read", "Firewall", FWCDS.COLS_CROSS_DOMAIN_DIODE, desc="Audits Owl Cyber Defense, Waterfall Unidirectional, Fox-IT DataDiode, and BAE STOP CDS configs for hardware TX-only optical diodes, CDR sanitization, dual-proxy protocol break, payload signing, and air-gap isolation."),
    ("POST", "/api/v1/network/encrypted-dns-doh-ech/audit"): _I("auditEncryptedDnsDohEch", "Audit Encrypted DNS (DoH/DoT/DoQ) & TLS Encrypted Client Hello (ECH) egress visibility controls against NSA/CISA & NIST SC-7", "compliance:read", "Firewall", FWDOH.COLS_ENCRYPTED_DNS_DOH_ECH, desc="Audits PAN-OS, FortiGate, Cisco FTD, and Infoblox NIOS policies for blocking unauthorized public DoH/DoT/DoQ resolvers, enforcing enterprise Protective DNS, ECH egress visibility, browser canary-domain NXDOMAIN, and DNS tunneling alerts."),
    ("POST", "/api/v1/network/hsm-kms-transport/audit"): _I("auditNetworkHsmKmsTransport", "Audit Network-Attached HSM & KMS transport configs against FIPS 140-3 L3 & NIST SP 800-57", "compliance:read", "Firewall", FWHSM.COLS_HSM_KMS_TRANSPORT, desc="Audits Thales Luna, Entrust nShield, Utimaco, and CloudHSM/KMIP network configs for NTLS/KMIP mTLS 1.2+/1.3, crypto VRF isolation, FIPS Level 3 zeroization, HA sync, and signed SIEM audit logs."),
    ("POST", "/api/v1/network/ai-rdma-rocev2-fabric/audit"): _I("auditAiRdmaRocev2Fabric", "Audit AI / HPC Data-Center RDMA (RoCEv2) & InfiniBand fabric security against NIST SC-7/SC-8/SC-5", "compliance:read", "Firewall", FWRDMA.COLS_AI_RDMA_FABRIC, desc="Audits NVIDIA Spectrum-X/BlueField, Arista AI Spine, and Cisco Nexus RoCEv2/InfiniBand fabrics for PFC watchdog/ECN, per-tenant VRF/P_Key isolation, PSP/IPsec/MACsec encryption, DPU zero-trust mode, and gNMI SIEM telemetry."),
    ("POST", "/api/v1/network/quic-http3-transport/audit"): _I("auditQuicHttp3Transport", "Audit HTTP/3 & QUIC (UDP/443) NGFW inspection & downgrade policies against NSA/CISA & NIST SC-7", "compliance:read", "Firewall", FWQUIC.COLS_QUIC_HTTP3_TRANSPORT, desc="Audits PAN-OS, FortiGate, Cisco FTD, and SASE edge configs for native QUIC decryption or TCP/443 fallback, amplification retry, TLS 1.3 ALPN, 0-RTT replay protection, and DLP/URL profile parity."),
    ("POST", "/api/v1/network/bms-pacs-poe-isolation/audit"): _I("auditBmsPacsPoeIsolation", "Audit Smart-Building BMS, PACS/CCTV & PoE campus network isolation against NIST PE-3 & SC-7", "compliance:read", "Firewall", FWBMS.COLS_BMS_PACS_POE, desc="Audits Cisco Catalyst/ISE, Aruba CX/ClearPass, Juniper EX/Mist, and FortiSwitch facility configs for dedicated BMS/PACS/CCTV VLAN/VRF isolation, BACnet/SC TLS, PoE 802.1X/MACsec, CCTV egress-deny, and physical tamper SIEM alerts."),
    ("POST", "/api/v1/network/ptp-ieee1588-timing/audit"): _I("auditPtpIeee1588Timing", "Audit Precision Time Protocol (PTP / IEEE 1588v2) & PNT timing security against NIST SC-45 & CISA PNT", "compliance:read", "Firewall", FWPTP.COLS_PTP_IEEE1588_TIMING, desc="Audits Meinberg LANTIME, Microchip SyncServer, Cisco, and Arista PTP configs for IEEE 1588-2019 Prong A AUTHENTICATION TLV, BMCA role locking, GNSS anti-spoofing/holdover, dedicated PTP VLANs, and SIEM offset alerts."),
    ("POST", "/api/v1/network/ebpf-cilium-runtime/audit"): _I("auditEbpfCiliumRuntime", "Audit Cloud-Native eBPF / Cilium Host-Firewall & Tetragon runtime network security against NIST SP 800-190", "compliance:read", "Firewall", FWEBPF.COLS_EBPF_CILIUM_RUNTIME, desc="Audits Cilium, Hubble, Tetragon, and Calico eBPF configs for HostFirewall default-deny, workload-identity L7 toFQDNs egress, transparent WireGuard encryption, Tetragon TracingPolicy enforcement, Hubble mTLS, and unprivileged BPF disablement."),
    ("POST", "/api/v1/network/cgnat-nat64-carrier/audit"): _I("auditCgnatNat64Carrier", "Audit Carrier-Grade NAT (CGNAT / NAT64 / DNS64) & subscriber attribution configs against RFC 6888 & NIST AU-3", "compliance:read", "Firewall", FWCGN.COLS_CGNAT_NAT64_CARRIER, desc="Audits F5 BIG-IP CGNAT, Juniper MX MS-MPC, Cisco IOS-XR CGN, and A10 Thunder CGN configs for Port-Block Allocation, RFC 6598/uRPF anti-spoofing, per-subscriber port quotas, NAT64/DNS64 DNSSEC, ALG hardening, and high-speed IPFIX export."),
    ("POST", "/api/v1/network/split-tunnel-local-breakout/audit"): _I("auditSplitTunnelLocalBreakout", "Audit SD-Branch & SASE local-breakout split-tunnel policies against CISA TIC 3.0 & NIST SP 800-46r2", "compliance:read", "Firewall", FWST.COLS_SPLIT_TUNNEL_BREAKOUT, desc="Audits GlobalProtect/Prisma, FortiSASE, Cisco Secure Client, and Zscaler ZCC split-tunnel configs for verified SaaS-only scope, local-LAN isolation, inline CASB/DLP tenant restrictions, split-DNS leak protection, and always-on kill-switch."),
    ("POST", "/api/v1/network/ztp-secure-bootstrap/audit"): _I("auditZtpSecureBootstrap", "Audit Zero-Touch Provisioning (ZTP / SZTP) & secure device bootstrap configs against RFC 8572 & IEEE 802.1AR", "compliance:read", "Firewall", FWZBS.COLS_ZTP_BOOTSTRAP, desc="Audits Cisco PnP, Arista ZTP, Juniper ZTP, Panorama ZTP, FortiZTP, ONIE/SONiC, and DHCP Option 66/67/150/43 bootstrap configs for HTTPS/TLS SZTP, ownership vouchers, image signatures, IDevID attestation, provisioning VLAN isolation, and post-bootstrap lock."),
    ("POST", "/api/v1/network/gnmi-netconf-telemetry/audit"): _I("auditGnmiNetconfTelemetry", "Audit model-driven streaming telemetry (gNMI / gRPC) & NETCONF/RESTCONF security against RFC 6242/8040/8341", "compliance:read", "Firewall", FWGNMI.COLS_GNMI_TELEMETRY, desc="Audits Cisco MDT/NETCONF-YANG, Arista gNMI, Juniper JTI, Nokia SR Linux, and SONiC gNMI configs for TLS/mTLS enforcement, management VRF scoping, strong SSH/TLS crypto, RFC 8341 NACM read-only RBAC, session guardrails, and mutation accounting."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 74-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 74 multi-vendor network and firewall security auditors into a single boardroom posture index."),
    ("POST", "/api/v1/network/segment-routing-srv6/audit"): _I("auditSegmentRoutingSrv6", "Audit Segment Routing (SR-MPLS / SRv6) & PCE path-control configs against RFC 8754 & RFC 8253", "compliance:read", "Firewall", FWSRV6.COLS_SEGMENT_ROUTING, desc="Audits Cisco IOS-XR, Juniper Junos, Arista EOS, and FRR/SONiC SR-MPLS/SRv6 & PCEP configs for domain-edge SID ingress ACLs, SRH HMAC TLV verification, PCEPS TLS/TCP-AO, IGP/BGP-LS auth, SRGB/SRLB bounds, uRPF, and telemetry auditing."),
    ("POST", "/api/v1/network/zt-connector-tunnel/audit"): _I("auditZtConnectorTunnel", "Audit Zero-Trust App Connectors & outbound-only reverse-proxy tunnels against CISA ZTMM & NIST 800-207", "compliance:read", "Firewall", FWZTC.COLS_ZT_CONNECTOR, desc="Audits Cloudflare Tunnel, Zscaler ZPA App Connector, Prisma Access Service Connection, Netskope Publisher, and Tailscale Subnet Router configs for origin TLS validation, least-privilege app scoping, zero inbound ports, IdP/mTLS binding, HA groups, and SIEM logging."),
    ("POST", "/api/v1/network/dci-multisite-stretch/audit"): _I("auditDciMultisiteStretch", "Audit Data-Center Interconnect (DCI) & multi-site EVPN/VXLAN stretch security against RFC 9014", "compliance:read", "Firewall", FWDCI.COLS_DCI_MULTISITE, desc="Audits Cisco NX-OS EVPN Multi-Site BGW, Arista EVPN-DCI, Juniper EVPN Type-5 DCI, and NSX Federation for underlay encryption, BUM storm-control/ARP suppression, BGW VNI/RT boundary filters, BPDU isolation, BGP TCP-AO, and split-brain tracking."),
    ("POST", "/api/v1/network/tls-revocation-ocsp-crl/audit"): _I("auditTlsRevocationOcspCrl", "Audit firewall/ADC TLS certificate revocation (OCSP stapling, CRL & CA pinning) against NIST SP 800-52r2", "compliance:read", "Firewall", FWOCSP.COLS_TLS_REVOCATION, desc="Audits PAN-OS, FortiOS, F5 BIG-IP, Cisco PKI, and HAProxy/Envoy TLS profiles for active OCSP/CRL checks, fail-closed expired/unknown blocking, RFC 6961 OCSP stapling, CA pinning/CT validation, and SIEM logging."),
    ("POST", "/api/v1/network/hw-secure-boot-firmware/audit"): _I("auditHwSecureBootFirmware", "Audit network hardware Secure-Boot, TPM/TAM root-of-trust & firmware integrity against NIST SP 800-193", "compliance:read", "Firewall", FWHWFW.COLS_HW_SECURE_BOOT, desc="Audits Cisco TAM/SUDI, Juniper Verified Exec, Arista Signed SWI, PAN-OS FIPS-CC, and FortiGate BIOS Security Level for Secure Boot, TPM root-of-trust, signed firmware verification, BIOS/ROMMON password lock, anti-rollback, and boot attestation logging."),
    ("POST", "/api/v1/network/branch-pos-pci-segmentation/audit"): _I("auditBranchPosPciSegmentation", "Audit micro-branch & retail/POS Cardholder Data Environment (CDE) segmentation against PCI-DSS 4.0 Req 1 & 10", "compliance:read", "Firewall", FWPCI.COLS_BRANCH_POS_PCI, desc="Audits FortiGate, PAN-OS, Meraki MX, and pfSense/OPNsense branch configs for CDE/POS VLAN isolation from Guest/Corp, default-deny egress, zero direct inbound NAT, stateful IPS, encrypted payment uplinks, and NTP+SIEM Req 10 logging."),
    ("POST", "/api/v1/network/ipv6-transition-tunnel/audit"): _I("auditIpv6TransitionTunnel", "Audit IPv6 transition tunneling (6to4/Teredo/ISATAP) & extension-header filtering against RFC 6169/9098", "compliance:read", "Firewall", FWV6TR.COLS_IPV6_TRANSITION, desc="Audits PAN-OS, FortiGate, Cisco IOS-XE/FTD, and Juniper Junos for perimeter drops of proto 41/Teredo UDP 3544, IPv6 RH0/fragment extension-header filtering, L2 RA-Guard/DHCPv6-Guard, ICMPv6 RFC 4890 rate-limiting, and SIEM logging."),
    ("POST", "/api/v1/network/policy-shadow-any-governance/audit"): _I("auditPolicyShadowAnyGovernance", "Audit firewall rulebases for any-any exposure, shadowing & semi-annual review governance against NIST SP 800-41r1", "compliance:read", "Firewall", FWPOLG.COLS_POLICY_GOVERNANCE, desc="Audits PAN-OS, FortiGate, Cisco ASA/FTD, and Check Point policies for any-any permits, bottom cleanup default-deny rules, session hit logging, CAB ticket/owner tagging, rule expiration schedules, and shadowed/zero-hit rules."),
    ("POST", "/api/v1/network/govcloud-privatelink-interconnect/audit"): _I("auditGovcloudPrivatelinkInterconnect", "Audit GovCloud PrivateLink, Direct Connect & ExpressRoute interconnect security against FedRAMP High", "compliance:read", "Firewall", FWGCLD.COLS_GOVCLOUD_INTERCONNECT, desc="Audits AWS Direct Connect/PrivateLink, Azure ExpressRoute/vWAN, and GCP Cloud Interconnect for MACsec/IPsec encryption overlays, scoped endpoint policies, centralized GWLB/NGFW inspection hubs, BGP auth/BFD, dual-location HA, and Flow Logs."),
    ("POST", "/api/v1/network/ai-llm-mcp-egress-gateway/audit"): _I("auditAiLlmMcpEgressGateway", "Audit AI/LLM inference & MCP egress gateway micro-perimeter against NIST AI RMF & OWASP LLM Top 10", "compliance:read", "Firewall", FWAIGW.COLS_AI_MCP_EGRESS, desc="Audits Envoy AI Gateway, PAN-OS AI Runtime, Kong AI, and Cloudflare AI Gateway for default-deny AI subnet egress, FQDN/MCP allowlists & SSRF blocks, inline DLP/PII redaction, mTLS/Vault key brokering, token rate-limiting, and SIEM logging."),
    ("POST", "/api/v1/network/nat-pool-session-dos/audit"): _I("auditNatPoolSessionDos", "Audit firewall NAT pool exhaustion, RFC 6056 port randomization & session-table DoS resilience", "compliance:read", "Firewall", FWNDOS.COLS_NAT_SESSION_DOS, desc="Audits PAN-OS, FortiGate, F5 BIG-IP, and Cisco ASA/FTD for RFC 6056 source-port randomization, per-client session/embryonic caps, aggressive aging/SYN-cookies, hardened timeouts, and pool-exhaustion alerting."),
    ("POST", "/api/v1/network/appid-l7-identity-firewall/audit"): _I("auditAppidL7IdentityFirewall", "Audit NGFW Layer-7 App-ID, User-ID/SGT identity binding & evasive app blocking against CISA ZTMM", "compliance:read", "Firewall", FWAPID.COLS_APPID_IDENTITY, desc="Audits PAN-OS App-ID/User-ID, FortiGate App-Control/FSSO, and Cisco FTD AVC/ISE SGT for elimination of port-only application-any rules, User-ID/SGT binding, application-default enforcement, Tor/RMM blocking, TLS decryption, and SIEM logging."),
    ("POST", "/api/v1/network/dns-rpz-tunneling-defense/audit"): _I("auditDnsRpzTunnelingDefense", "Audit DNS firewall RPZ sinkholing, DGA/DNS-tunneling defense & RRL against CISA Protective DNS", "compliance:read", "Firewall", FWDRPZ.COLS_DNS_RPZ, desc="Audits BIND/Infoblox RPZ, Unbound, PAN-OS DNS Security, and FortiGuard DNS Filter for open-recursion/port-53 bypass prevention, RPZ malware/C2 sinkholing, DGA/tunneling/NRD blocks, RRL amplification defense, and dnstap/SIEM logging."),
    ("POST", "/api/v1/network/k8s-gateway-api-ingress/audit"): _I("auditK8sGatewayApiIngress", "Audit Kubernetes Gateway API, Ingress Controller & Service-Mesh edge security against NIST SP 800-190", "compliance:read", "Firewall", FWK8GW.COLS_K8S_GATEWAY, desc="Audits K8s Gateway API, Istio, NGINX Ingress, and Cilium Gateway for namespace-scoped allowedRoutes, snippet-injection blocks, STRICT backend mTLS, HTTPS redirects, WAF/rate-limiting, and JSON SIEM logging."),
    ("POST", "/api/v1/network/webrtc-turn-media-perimeter/audit"): _I("auditWebrtcTurnMediaPerimeter", "Audit WebRTC TURN/STUN & real-time media-relay perimeter security against RFC 8656 & NIST SC-7/SC-8", "compliance:read", "Firewall", FWTURN.COLS_WEBRTC_TURN, desc="Audits coturn, Cisco Expressway, and Ribbon SBC for open-relay prevention, RFC 8656 denied-peer-ip SSRF blocks, TURNS TLS/DTLS-SRTP encryption, ephemeral HMAC auth, per-user bandwidth quotas, and SIEM logging."),
    ("POST", "/api/v1/network/net-dr-golden-rollback/audit"): _I("auditNetDrGoldenRollback", "Audit network DR, automated commit-confirmed rollback & golden-baseline attestation against NIST SP 800-34", "compliance:read", "Firewall", FWNDRB.COLS_NET_DR_ROLLBACK, desc="Audits Cisco IOS-XE, Juniper Junos, PAN-OS Panorama, FortiGate, and Arista EOS for commit-confirmed revert timers, encrypted SCP/SFTP/HTTPS off-box backups, SHA-256 golden-baseline drift attestation, DR restore drills, and SIEM logging."),
    ("POST", "/api/v1/network/ztna-clientless-rdp-ssh-bastion/audit"): _I("auditZtnaClientlessBastion", "Audit clientless ZTNA, browser-isolated RDP/SSH bastions & session recording against NIST 800-207", "compliance:read", "Firewall", FWZTBAS.COLS_ZTNA_BASTION, desc="Audits Cloudflare Access, Zscaler ZPA, Teleport/AWS SSM, and CyberArk/Guacamole for public RDP/SSH elimination, FIDO2/PIV short-lived certs, full session recording, clipboard/file DLP, idle/posture enforcement, and SIEM logging."),
    ("POST", "/api/v1/network/waf-api-schema-bot-defense/audit"): _I("auditWafApiSchemaBotDefense", "Audit enterprise WAF, OpenAPI schema enforcement, GraphQL & bot defense against OWASP API Top 10 & PCI 4.0", "compliance:read", "Firewall", FWWAFB.COLS_WAF_API_BOT, desc="Audits F5 AWAF, Cloudflare WAF, AWS WAF, and Imperva/Akamai for active blocking mode, positive OpenAPI schema validation, GraphQL depth/introspection limits, bot/credential-stuffing defense, OWASP CRS/PII masking, and SIEM logging."),
    ("POST", "/api/v1/network/cloud-egress-fqdn-nat-gateway/audit"): _I("auditCloudEgressFqdnNatGateway", "Audit cloud egress firewalls, FQDN-allowlist NAT gateways & C2 exfiltration prevention against CISA Cloud TRA", "compliance:read", "Firewall", FWCEGR.COLS_CLOUD_EGRESS, desc="Audits AWS Network Firewall, Azure Firewall Premium, GCP Cloud NGFW, and Aviatrix for default-deny egress, FQDN/SNI allowlisting, TLS inspection/C2 blocking, IMDSv2/DNS pinning, no-public-IP enforcement, and VPC flow/SIEM logging."),
    ("POST", "/api/v1/network/sdwan-app-aware-overlay/audit"): _I("auditSdwanAppAwareOverlay", "Audit SD-WAN overlay crypto, PKI control-plane pinning & VRF branch segmentation against NIST 800-207", "compliance:read", "Firewall", FWSDWN.COLS_SDWAN_OVERLAY, desc="Audits Cisco Catalyst SD-WAN, Prisma SD-WAN, Fortinet Secure SD-WAN, and VeloCloud for AES-256-GCM overlay crypto, enterprise PKI cert pinning, end-to-end VRF segmentation, pairwise rekeying, branch DIA NGFW/SSE inspection, and SIEM telemetry."),
    ("POST", "/api/v1/network/bgp-flowspec-rtbh-ddos/audit"): _I("auditBgpFlowspecRtbhDdos", "Audit BGP FlowSpec, RFC 7999 RTBH & volumetric DDoS scrubbing edges against RFC 8955 & CISA DDoS guidance", "compliance:read", "Firewall", FWFLWS.COLS_BGP_FLOWSPEC, desc="Audits Cisco IOS-XR, Juniper Junos, Arista EOS, and scrubbing centers for RFC 8955 FlowSpec origin validation, TCAM max-prefix caps, RFC 7999 RTBH/scrubbing triggers, BCP 38 uRPF anti-spoofing, NetFlow/IPFIX anomaly detection, and SIEM logging."),
    ("POST", "/api/v1/network/nac-8021x-mab-quarantine/audit"): _I("auditNac8021xMabQuarantine", "Audit enterprise NAC, IEEE 802.1X EAP-TLS, MAB spoofing defense & quarantine VLANs against NIST 800-207", "compliance:read", "Firewall", FWNACX.COLS_NAC_8021X, desc="Audits Cisco ISE, Aruba ClearPass, Forescout, and FreeRADIUS for closed-mode 802.1X enforcement, EAP-TLS certificate auth, profiled MAB micro-dACLs, automated quarantine VLANs, RadSec/CoA transport, and SIEM logging."),
    ("POST", "/api/v1/network/microsegmentation-host-firewall/audit"): _I("auditMicrosegmentationHostFirewall", "Audit east-west workload microsegmentation & host-firewall policies against NIST 800-207 & CISA ZTMM", "compliance:read", "Firewall", FWUSEG.COLS_MICROSEG, desc="Audits Illumio, Akamai Guardicore, VMware NSX DFW, and Cilium/Calico for full enforcement mode, Tier-0 default-deny ring-fencing, workload-identity labels, SMB/WinRM lateral-movement blocks, tamper protection, and SIEM flow logging."),
    ("POST", "/api/v1/network/pqc-hybrid-tls-ipsec-readiness/audit"): _I("auditPqcHybridTlsIpsecReadiness", "Audit post-quantum hybrid TLS 1.3 (ML-KEM) & IPsec IKEv2 (RFC 8784/9370) perimeter readiness against CNSA 2.0", "compliance:read", "Firewall", FWPQCR.COLS_PQC_PERIMETER, desc="Audits TLS 1.3 proxies, NGFWs, and strongSwan/IPsec gateways for legacy non-PFS removal, hybrid ML-KEM-768/1024 TLS, RFC 8784/9370 IPsec PPK/KEM, AES-256-GCM/SHA-384 floor, CBOM/cert agility, and PQC SIEM telemetry."),
    ("POST", "/api/v1/network/oob-console-bmc-security/audit"): _I("auditOutOfBandConsoleBmc", "Audit out-of-band (OOB) management networks, serial consoles & BMC/iDRAC/iLO isolation against NIST SC-7 & CISA OOB", "compliance:read", "Firewall", FWOOBM.COLS_OOB_BMC, desc="Audits Opengear, Avocent/Digi, Dell iDRAC, and HPE iLO for IPMI v1.5/cipher-0 removal, dedicated OOB VRF & jump-host isolation, TACACS+/RADIUS/MFA auth, Redfish HTTPS/signed firmware, encrypted cellular failover, and SIEM console logging."),
    ("POST", "/api/v1/network/soar-automated-containment/audit"): _I("auditSoarAutomatedContainment", "Audit firewall SOAR automated quarantine, Dynamic Address Groups (DAG) & HTTPS EDL feeds against NIST IR-4", "compliance:read", "Firewall", FWSOAR.COLS_SOAR_CONTAINMENT, desc="Audits PAN-OS XSOAR/EDL/DAG, FortiSOAR, Cisco FMC/PxGrid, and Splunk SOAR for least-privilege API keys, cert-verified HTTPS EDLs, automated DAG/ANC quarantine, never-block safelists, TTL/HITL guardrails, and immutable SIEM logging."),
    ("POST", "/api/v1/network/remediation-cli-synthesizer/generate"): _I("generateFirewallRemediationCli", "Synthesize vendor-native Apply, Rollback & Verification CLI CAB packs from 100-Domain Network Posture findings", "compliance:read", "Firewall", FWREMC.COLS_REMEDIATION_CLI, desc="Transforms 100-Domain Network Posture findings or raw configs into vendor-native Apply CLI, Rollback CLI, Pre/Post verification commands, and CAB risk metadata across PAN-OS, FortiOS, IOS-XE, FTD, BIG-IP, pfSense, Junos, and VyOS."),
    ("POST", "/api/v1/network/compliance-poam-crosswalk/generate"): _I("generateNetworkCompliancePoamCrosswalk", "100-Domain Multi-Framework Network Compliance Crosswalk & Automated FedRAMP/CMMC POA&M Generator", "compliance:read", "Firewall", FWPOAM.COLS_COMPLIANCE_POAM, desc="Maps all 100 network posture domains across NIST 800-53r5, CMMC 2.0 L2, FedRAMP High, PCI-DSS 4.0, CISA ZTMM 2.0, and NSA CNSA 2.0, and generates SLA-prioritized POA&M remediation schedules."),
    ("POST", "/api/v1/network/change-blast-radius/simulate"): _I("simulateFirewallChangeBlastRadius", "Pre-change firewall rule & routing blast-radius regression simulator with automated CAB Go/No-Go gating", "compliance:read", "Firewall", FWBLAS.COLS_BLAST_RADIUS, desc="Evaluates proposed firewall/router config changes against current baselines to catch newly introduced any-any permits, exposed management, weak crypto, disabled enforcement/logging, and control-plane regressions before CAB approval."),
    ("POST", "/api/v1/network/executive-boardroom-scorecard/generate"): _I("generateNetworkExecutiveBoardroomScorecard", "CISO & Boardroom 100-Domain Enterprise Network Security Executive Scorecard across 8 risk categories", "compliance:read", "Firewall", FWEXEC.COLS_BOARDROOM_SCORECARD, desc="Rolls up all 100 network posture domains into 8 executive risk categories with overall letter grade, readiness counts, and top 5 remediation priorities."),
    ("POST", "/api/v1/network/attack-path-lateral/analyze"): _I("analyzeFirewallAttackPaths", "Firewall zone & east-west transitive attack-path / lateral-movement graph analyzer with Mermaid export", "compliance:read", "Firewall", FWAPTH.COLS_ATTACK_PATH, desc="Runs BFS reachability across firewall zone rules to uncover multi-hop transitive attack paths from untrusted/DMZ/guest zones to Tier-0/AD/DB/OT crown-jewel zones with lateral-port risk scoring and Mermaid diagrams."),
    ("POST", "/api/v1/network/cert-tls-fleet-radar/analyze"): _I("analyzeFirewallCertTlsFleetRadar", "Firewall & network TLS/IPsec certificate fleet expiry, weak-crypto & auto-renewal readiness radar", "compliance:read", "Firewall", FWCRAD.COLS_CERT_FLEET_RADAR, desc="Audits firewall management, VPN/IKEv2, and VIP certificates for imminent expiry, weak key lengths, SHA-1/MD5 signatures, legacy TLS < 1.2, and manual-only renewal, generating a prioritized 1-click rotation queue."),
    ("POST", "/api/v1/network/vpn-mesh-ha-failover/audit"): _I("auditVpnMeshHaFailover", "Audit multi-site IPsec/WireGuard VPN mesh redundancy, DPD/BFD failover & IKEv2 crypto resilience", "compliance:read", "Firewall", FWVPHA.COLS_VPN_HA_RESILIENCE, desc="Audits enterprise VPN tunnel inventories for single-point-of-failure peers, legacy IKEv1/weak PFS groups, missing DPD/BFD detection, stale >90d failover drills, and down/degraded tunnels."),
    ("POST", "/api/v1/network/nat-policy-optimization/analyze"): _I("analyzeFirewallPolicyOptimization", "Analyze firewall/NAT rulebases for zero-hit stale rules, expired exceptions, shadowed duplicates & missing CAB tickets", "compliance:read", "Firewall", FWPOPT.COLS_POLICY_OPTIMIZATION, desc="Audits firewall rulebases against NIST SP 800-41r1 and PCI-DSS 4.0 Req 1.2.7 to generate a prioritized Safe Decommission & Tightening Queue."),
    ("POST", "/api/v1/network/vendor-migration-readiness/assess"): _I("assessFirewallVendorMigration", "Assess multi-vendor firewall migration readiness, translation complexity & cutover effort", "compliance:read", "Firewall", FWMIGR.COLS_VENDOR_MIGRATION, desc="Evaluates migrating firewall policies across PAN-OS, FortiOS, FTD, BIG-IP, IOS-XE, pfSense, Junos, and VyOS with effort estimation and phased cutover guidance."),
    ("POST", "/api/v1/network/bgp-route-leak-rpki-guard/audit"): _I("auditBgpRouteLeakRpkiGuard", "Audit eBGP peer inventories for RPKI ROV, IRR prefix filters, max-prefix limits & MANRS compliance", "compliance:read", "Firewall", FWBGPGL.COLS_BGP_RPKI_GUARD, desc="Evaluates eBGP sessions against RFC 7454, RFC 9234, and MANRS routing security baselines."),
    ("POST", "/api/v1/network/zero-trust-segmentation-maturity/assess"): _I("assessZeroTrustNetworkMaturity", "Map 100-domain network posture onto CISA ZTMM 2.0 Network Pillar maturity stages", "compliance:read", "Firewall", FWZTMM.COLS_ZTMM_MATURITY, desc="Scores all 5 CISA Zero Trust Maturity Model 2.0 Network sub-pillars into Traditional/Initial/Advanced/Optimal stages with next-tier promotion actions."),
    ("POST", "/api/v1/network/cloud-transit-peering/audit"): _I("auditCloudTransitPeering", "Audit AWS TGW, Azure Virtual WAN & VPC peering attachments for transitive route leaks & uninspected egress", "compliance:read", "Firewall", FWCTGW.COLS_CLOUD_TRANSIT, desc="Audits multi-cloud transit gateways and VPC/VNet peering for non-prod to prod inspection bypasses, uninspected internet egress, transit encryption, and flow logs."),
    ("POST", "/api/v1/network/ot-ics-purdue-zone/audit"): _I("auditOtIcsPurdueZones", "Audit IT/OT firewall conduits against IEC 62443 & NIST SP 800-82r3 Purdue Model IDMZ boundaries", "compliance:read", "Firewall", FWOTPR.COLS_OT_PURDUE, desc="Flags direct IT-to-PLC/SCADA conduits bypassing Level 3.5 Industrial DMZ, uninspected ICS protocols (Modbus/DNP3/S7comm/OPC-UA), and unmediated remote OT access."),
    ("POST", "/api/v1/network/egress-dlp-c2-beaconing/audit"): _I("auditEgressDlpC2Containment", "Audit outbound egress zones for NIST SC-7(5) default-deny, DoH/Tor bypass, C2 EDL sinkhole & DLP", "compliance:read", "Firewall", FWEGDL.COLS_EGRESS_DLP_C2, desc="Evaluates outbound firewall zones for C2 beaconing containment, DoH/DoT & Tor bypass prevention, high-risk exfiltration ports, TLS inspection, and DLP."),
    ("POST", "/api/v1/network/ddos-rate-limit-scrubbing/audit"): _I("auditDdosRateLimitScrubbing", "Audit perimeter DDoS SYN-cookie, UDP amplification rate-limiting, BGP FlowSpec & scrubbing capacity", "compliance:read", "Firewall", FWDDSR.COLS_DDOS_SCRUBBING, desc="Evaluates perimeter edges against NIST SC-5 and CISA DDoS guidance for SYN flood protection, UDP amplification controls, BGP FlowSpec/RTBH, and 3x scrubbing headroom."),
    ("POST", "/api/v1/network/dns-security-dnssec-rpz/audit"): _I("auditDnsSecurityDnssecRpz", "Audit enterprise DNS resolvers for open recursion, DNSSEC validation, RPZ sinkholes & TSIG AXFR", "compliance:read", "Firewall", FWDNSR.COLS_DNS_SECURITY, desc="Audits DNS resolvers against NIST SP 800-81r2 and CISA Protective DNS guidance."),
    ("POST", "/api/v1/network/compliance-evidence-packager/generate"): _I("generateNetworkEvidencePackage", "Generate SHA-256-fingerprinted FedRAMP/CMMC/PCI-DSS network auditor evidence bundle", "compliance:read", "Firewall", FWEVPK.COLS_EVIDENCE_PACKAGER, desc="Combines 100-domain posture index and CISA ZTMM 2.0 maturity into a deterministic SHA-256 evidence manifest for 3PAO/C3PAO/QSA assessors."),
    ("POST", "/api/v1/network/k8s-cni-networkpolicy/audit"): _I("auditK8sCniNetworkPolicies", "Audit Kubernetes CNI NetworkPolicies, default-deny pod rules & IMDS blocking against NSA/CISA guidance", "compliance:read", "Firewall", FWK8NP.COLS_K8S_CNI_NETPOL, desc="Audits Kubernetes namespaces for CNI NetworkPolicy enforcement, default-deny ingress/egress, cloud metadata (IMDS) blocking, and kube-system isolation."),
    ("POST", "/api/v1/network/enterprise-wifi-8021x-wips/audit"): _I("auditEnterpriseWifi8021xWips", "Audit enterprise wireless SSIDs for WPA3-Enterprise/802.1X EAP-TLS, 802.11w PMF, WIPS & guest isolation", "compliance:read", "Firewall", FWEWIPS.COLS_WIFI_8021X, desc="Audits corporate and guest/IoT SSID profiles against NIST SP 800-153 and PCI-DSS 4.0 wireless requirements."),
    ("POST", "/api/v1/network/soc-netflow-siem-coverage/audit"): _I("auditSocNetworkTelemetryCoverage", "Audit firewall/network Syslog-TLS, NetFlow/IPFIX, NTP auth & OMB M-21-31 Event Logging tier", "compliance:read", "Firewall", FWSOCT.COLS_SOC_TELEMETRY, desc="Scores network device SOC telemetry readiness and classifies OMB M-21-31 Event Logging maturity (EL0-EL3)."),
    ("POST", "/api/v1/network/sase-sse-casb-swg/audit"): _I("auditSaseSseCasbSwg", "Audit SASE/SSE profiles for per-app ZTNA, SWG TLS inspection, CASB, DLP & split-tunnel blocking", "compliance:read", "Firewall", FWSSWG.COLS_SASE_SSE, desc="Audits Secure Service Edge (SSE) and SASE tenant profiles against Gartner SSE and CISA ZTMM 2.0."),
    ("POST", "/api/v1/network/api-gateway-waf-owasp/audit"): _I("auditApiGatewayWafOwasp", "Audit API gateways & WAFs against OWASP API Top 10 (2023) & PCI-DSS 4.0 Req 6.4.2", "compliance:read", "Firewall", FWAPIG.COLS_API_GW_WAF, desc="Evaluates public/partner API gateway routes for WAF blocking mode, mTLS/OAuth2 auth, OpenAPI schema validation, rate limiting, and shadow API discovery."),
    ("POST", "/api/v1/network/pqc-crypto-agility-inventory/audit"): _I("auditPqcCryptoAgilityInventory", "Audit TLS/IPsec gateways for NSA CNSA 2.0 & NIST FIPS 203/204 Post-Quantum Cryptography readiness", "compliance:read", "Firewall", FWPQCI.COLS_PQC_INVENTORY, desc="Audits firewall/VPN/TLS gateways for TLS 1.3, hybrid ML-KEM key exchange, IKEv2 RFC 8784 PPK, >=3072-bit transition keys, and ACME cert agility."),
    ("POST", "/api/v1/network/campus-nac-8021x-mab/audit"): _I("auditCampusNac8021xMab", "Audit campus switches for 802.1X closed-mode NAC, MAB quarantine, DHCP Snooping/DAI & port security", "compliance:read", "Firewall", FWCNAC.COLS_CAMPUS_NAC, desc="Audits campus access/distribution switches against NIST AC-17 and CIS Network Switch Benchmarks."),
    ("POST", "/api/v1/network/sdwan-overlay-sla-ipsec/audit"): _I("auditSdwanOverlaySlaIpsec", "Audit SD-WAN branch overlays for AES-256-GCM IPsec, VRF segmentation, DIA inspection & dual-underlay SLA", "compliance:read", "Firewall", FWSDWO.COLS_SDWAN_OVERLAY, desc="Evaluates SD-WAN branch edges for overlay crypto, VRF isolation, Direct Internet Access inspection, and sub-second failover."),
    ("POST", "/api/v1/network/oob-bmc-console-airgap/audit"): _I("auditOobBmcConsoleAirgap", "Audit OOB console, BMC/iDRAC/iLO & management-plane air-gap isolation and MFA bastion controls", "compliance:read", "Firewall", FWOOBAG.COLS_OOB_AIRGAP, desc="Audits management-plane enclaves against NIST AC-3/AC-17 and CISA Management Interface Hardening Guidance."),
    ("POST", "/api/v1/network/ipv6-dual-stack-parity/audit"): _I("auditIpv6DualStackParity", "Audit dual-stack interfaces for IPv4/IPv6 firewall parity, RA-Guard, DHCPv6-Guard & transition tunnels", "compliance:read", "Firewall", FWV6PR.COLS_IPV6_PARITY, desc="Detects IPv6 security blind spots where IPv4 ACLs exist without IPv6 parity, plus missing RFC 6105 RA-Guard/DHCPv6-Guard and unblocked 6to4/Teredo tunnels."),
    ("POST", "/api/v1/network/service-mesh-mtls-east-west/audit"): _I("auditServiceMeshMtlsEastWest", "Audit Istio/Linkerd/Cilium service meshes for strict mTLS, <=24h SPIFFE rotation & L7 default-deny", "compliance:read", "Firewall", FWSMMT.COLS_SERVICE_MESH_MTLS, desc="Evaluates service-mesh east-west security against NIST SP 800-204B."),
    ("POST", "/api/v1/network/ha-firmware-cve-lifecycle/audit"): _I("auditFirewallFirmwareKevLifecycle", "Audit firewall fleet for CISA KEV CVEs, EoL firmware/hardware, HA sync & golden backup freshness", "compliance:read", "Firewall", FWFWLV.COLS_FW_LIFECYCLE, desc="Scores firewall fleet lifecycle hygiene against CISA BOD 22-01 (KEV) and NIST SI-2/CM-3."),
    ("POST", "/api/v1/network/resilience-dr-tabletop/score"): _I("scoreNetworkDrTabletopReadiness", "Score enterprise network DR readiness, RTO failover compliance, immutable golden configs & tabletop SLA", "compliance:read", "Firewall", FWDRTB.COLS_NET_DR_SCORER, desc="Audits enterprise network sites against NIST CP-4 and CP-10 contingency recovery targets."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 100-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 100 multi-vendor network and firewall security auditors into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 70-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 70 multi-vendor network and firewall security auditors into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 68-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 68 multi-vendor network and firewall security auditors into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 66-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 66 multi-vendor network and firewall security auditors into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 64-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 64 multi-vendor network and firewall security auditors into a single boardroom posture index."),
    ("POST", "/api/v1/network/macsec-link-encryption/audit"): _I("auditMacsecLinkEncryption", "Audit IEEE 802.1AE MACsec L2 Link Encryption & MKA (NIST SC-8 / NSA CSfC)", "compliance:read", "Firewall", FWMAC.COLS_MACSEC_LINK_ENCRYPTION, desc="Audits Cisco IOS-XE/NX-OS, Arista EOS, and Juniper Junos for GCM-AES-256/XPN-256 MACsec cipher enforcement, strict MKA must-secure policy, replay protection, CAK key-chain/EAP-TLS rotation, full-frame confidentiality offset 0, and SIEM logging."),
    ("POST", "/api/v1/network/api-gateway-mtls/audit"): _I("auditApiGatewayMtls", "Audit API Gateway mTLS, OAuth2/JWT & Rate Limiting (NIST SP 800-204B / OWASP API)", "compliance:read", "Firewall", FWAGW.COLS_API_GATEWAY_MTLS, desc="Audits NGINX, Envoy, Kong, and AWS API Gateway ingress configs for client mTLS, modern TLS 1.2/1.3, OAuth2/OIDC JWT JWKS validation, per-route rate limiting, payload/schema guards, strict CORS, upstream TLS verification, and SIEM logging."),
    ("POST", "/api/v1/network/snmp-telemetry-security/audit"): _I("auditSnmpTelemetrySecurity", "Audit SNMPv3 authPriv, gNMI/NETCONF & Streaming Telemetry Security (NIST CM-7 / DISA STIG)", "compliance:read", "Firewall", FWSNMP.COLS_SNMP_TELEMETRY_SECURITY, desc="Audits Cisco IOS-XE/NX-OS, Juniper Junos, FortiGate, and PAN-OS for SNMPv3 authPriv (SHA-256/AES), removal of SNMPv1/v2c/MD5/DES, encrypted gNMI/NETCONF/RESTCONF telemetry, read-only monitoring RBAC, mgmt-VRF pinning, and SIEM logging."),
    ("POST", "/api/v1/network/packet-broker-tap/audit"): _I("auditPacketBrokerTap", "Audit Network Packet Broker (NPB), Passive TAP/SPAN & Visibility Fabric (NIST SI-4 / TIC 3.0)", "compliance:read", "Firewall", FWNPB.COLS_PACKET_BROKER_TAP, desc="Audits Gigamon GigaVUE, Arista DANZ, Keysight Vision, and Cisco SPAN/ERSPAN visibility fabrics for passive TAP mirroring, deduplication & tool-farm load balancing, unidirectional rx-only tool ports, OOB TLS decryption & PII masking, OOB TACACS+/RBAC, and SIEM drop alerting."),
    ("POST", "/api/v1/network/snmp-telemetry-security/audit"): _I("auditSnmpTelemetrySecurity", "Audit SNMPv3 authPriv, gNMI/NETCONF & Streaming Telemetry Security (NIST CM-7 / DISA STIG)", "compliance:read", "Firewall", FWSNMP.COLS_SNMP_TELEMETRY_SECURITY, desc="Audits Cisco IOS-XE/NX-OS, Juniper Junos, FortiGate, and PAN-OS for SNMPv3 authPriv (SHA-256/AES), removal of SNMPv1/v2c/MD5/DES, encrypted gNMI/NETCONF/RESTCONF telemetry, read-only monitoring RBAC, mgmt-VRF pinning, and SIEM logging."),
    ("POST", "/api/v1/network/bgp-rpki-manrs/audit"): _I("auditBgpRpkiManrs", "Audit BGP RPKI Route Origin Validation (ROV) & MANRS Peering Security (RFC 6811 / NIST SP 800-189)", "compliance:read", "Firewall", FWRPKI.COLS_BGP_RPKI_MANRS, desc="Audits Cisco IOS-XE/XR, Juniper Junos, Arista EOS, and FRRouting eBGP edges for RPKI ROV invalid-prefix rejection, IRR prefix-lists & maximum-prefix route-leak caps, GTSM TTL-Security & TCP-AO auth, bogon/private-ASN stripping, BFD, and SIEM logging."),
    ("POST", "/api/v1/network/dhcp-ipam-security/audit"): _I("auditDhcpIpamSecurity", "Audit DHCP Snooping, IPAM, DAI, IP Source Guard & IPv6 RA-Guard (NIST SC-7 / RFC 6105)", "compliance:read", "Firewall", FWDHCP.COLS_DHCP_IPAM_SECURITY, desc="Audits Cisco IOS-XE, Juniper Junos, Infoblox IPAM, and ISC Kea/DHCPd for DHCP snooping trust/rate-limits, Dynamic ARP Inspection, IP Source Guard, IPv6 RA-Guard/DHCPv6-Guard, DHCP HA failover, IPAM conflict governance, and SIEM logging."),
    ("POST", "/api/v1/network/api-gateway-mtls/audit"): _I("auditApiGatewayMtls", "Audit API Gateway mTLS, OAuth2/JWT & Rate Limiting (NIST SP 800-204B / OWASP API)", "compliance:read", "Firewall", FWAGW.COLS_API_GATEWAY_MTLS, desc="Audits NGINX, Envoy, Kong, and AWS API Gateway ingress configs for client mTLS, modern TLS 1.2/1.3, OAuth2/OIDC JWT JWKS validation, per-route rate limiting, payload/schema guards, strict CORS, upstream TLS verification, and SIEM logging."),
    ("POST", "/api/v1/network/macsec-link-encryption/audit"): _I("auditMacsecLinkEncryption", "Audit IEEE 802.1AE MACsec L2 Link Encryption & MKA (NIST SC-8 / NSA CSfC)", "compliance:read", "Firewall", FWMAC.COLS_MACSEC_LINK_ENCRYPTION, desc="Audits Cisco IOS-XE/NX-OS, Arista EOS, and Juniper Junos for GCM-AES-256/XPN-256 MACsec cipher enforcement, strict MKA must-secure policy, replay protection, CAK key-chain/EAP-TLS rotation, full-frame confidentiality offset 0, and SIEM logging."),
    ("POST", "/api/v1/network/iot-nac-profiling/audit"): _I("auditIotNacProfiling", "Audit IoT, BMS & medical-device profiling, VLAN isolation & NAC quarantine (NIST SP 800-213)", "compliance:read", "Firewall", FWIOT.COLS_IOT_NAC_PROFILING, desc="Audits Cisco ISE, Aruba ClearPass, FortiNAC, Palo Alto IoT Security, and switch/firewall configs for automated IoT profiling, MAB quarantine guards, dedicated IoT/BMS/IoMT VLAN segmentation, strict egress allowlists, dynamic RADIUS CoA containment, passive telemetry, and SIEM logging."),
    ("POST", "/api/v1/network/san-storage-network/audit"): _I("auditSanStorageNetwork", "Audit SAN, iSCSI, Fibre Channel & NVMe-oF storage network security (NIST SP 800-209)", "compliance:read", "Firewall", FWSAN.COLS_SAN_STORAGE_NETWORK, desc="Audits Cisco MDS, Brocade FOS, iSCSI, and NVMe-oF storage fabrics for dedicated VSAN/VLAN isolation, Fibre Channel default-zone deny / iSCSI mutual-CHAP, FC-SP/TLS 1.3/IPsec transit encryption, switch mgmt hardening, isolated replication, and SIEM logging."),
    ("POST", "/api/v1/network/oob-bastion-console/audit"): _I("auditOobBastionConsole", "Audit OOB console server, BMC/IPMI VLAN & SSH bastion network security (NIST AC-17 / STIG)", "compliance:read", "Firewall", FWOOB.COLS_OOB_BASTION_CONSOLE, desc="Audits Opengear, Avocent, Cisco Terminal Server, iDRAC/iLO/IPMI VLANs, and SSH jump-hosts for dedicated OOB VRF isolation, encrypted SSHv2/TLS/IPMI-17 protocols, MFA/SSO/TACACS+ auth, session recording to SIEM, source allowlisting, and cellular failover."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 37-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/cdn-edge-bot-shield/audit"): _I("auditCdnEdgeBotShield", "Audit CDN edge WAF, bot management & origin-shield lockdown (NIST SC-5/SC-7)", "compliance:read", "Firewall", FWCDN.COLS_CDN_EDGE_BOT_SHIELD, desc="Audits Cloudflare, Akamai, CloudFront, Fastly, and Azure Front Door for origin mTLS/SiteShield lockdown, Full (strict) TLS 1.2+/1.3, bot management & L7 rate limiting, managed OWASP WAF blocking, HSTS/cache-bypass, and Logpush SIEM streaming."),
    ("POST", "/api/v1/network/email-gateway-dmarc/audit"): _I("auditEmailGatewayDmarc", "Audit Secure Email Gateway, DMARC/SPF/DKIM, MTA-STS & DANE (CISA BOD 18-01)", "compliance:read", "Firewall", FWMAIL.COLS_EMAIL_GATEWAY_DMARC, desc="Audits Proofpoint, Mimecast, Cisco ESA, FortiMail, Postfix, and DNS records for DMARC p=reject enforcement, strict SPF & 2048-bit DKIM, enforced STARTTLS with MTA-STS/DANE, open-relay blocking, phishing/attachment sandboxing, and DMARC/TLS-RPT SIEM logging."),
    ("POST", "/api/v1/network/oob-bastion-console/audit"): _I("auditOobBastionConsole", "Audit OOB console server, BMC/IPMI VLAN & SSH bastion network security (NIST AC-17 / STIG)", "compliance:read", "Firewall", FWOOB.COLS_OOB_BASTION_CONSOLE, desc="Audits Opengear, Avocent, Cisco Terminal Server, iDRAC/iLO/IPMI VLANs, and SSH jump-hosts for dedicated OOB VRF isolation, encrypted SSHv2/TLS/IPMI-17 protocols, MFA/SSO/TACACS+ auth, session recording to SIEM, source allowlisting, and cellular failover."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 42-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 43-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 45-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 46-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 48-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 54-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 56-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 62-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 27-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 27 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/wan-cloud-interconnect/audit"): _I("auditWanCloudInterconnect", "Audit Direct Connect, ExpressRoute, Interconnect & MPLS WAN security (NIST SC-7/SC-8)", "compliance:read", "Firewall", FWWAN.COLS_WAN_CLOUD_INTERCONNECT, desc="Audits AWS Direct Connect, Azure ExpressRoute, GCP Cloud Interconnect, and MPLS WAN edges for 802.1AE MACsec/IPsec encryption, BGP TCP-AO/MD5 auth + BFD + max-prefix, strict route filtering, diverse dual-circuit redundancy, VRF isolation, and SIEM telemetry."),
    ("POST", "/api/v1/network/ntp-time-security/audit"): _I("auditNtpTimeSecurity", "Audit NTP, NTS & network time-synchronization security (NIST AU-8 / RFC 8915)", "compliance:read", "Firewall", FWNTP.COLS_NTP_TIME_SECURITY, desc="Audits Cisco IOS-XE, PAN-OS, FortiOS, Junos, Chrony, and ntpd configs for RFC 8915 NTS / SHA-256 authentication, redundant NTP sources, monlist/amplification protection, management VRF source binding, UTC/millisecond forensic timestamps, and drift alerting."),
    ("POST", "/api/v1/network/rule-decommission/audit"): _I("auditFirewallRuleDecommission", "Audit firewall rule hit-counts, recertification & stale-policy decommission (PCI-DSS 4.0 Req 1.2.7)", "compliance:read", "Firewall", FWRD.COLS_RULE_DECOMMISSION, desc="Audits PAN-OS, FortiOS, Cisco ASA/FTD, Juniper SRX, and Check Point policy exports for zero-hit stale rules, unmanaged temporary bypasses, broad any/any permits, disabled/shadowed clutter, rule-owner metadata, and 6-month PCI-DSS 4.0 Req 1.2.7 review readiness."),
    ("POST", "/api/v1/network/dnssec-zone-security/audit"): _I("auditDnssecZoneSecurity", "Audit authoritative DNS, DNSSEC, TSIG zone-transfer & RRL security (NIST SP 800-81-2)", "compliance:read", "Firewall", FWDNSSEC.COLS_DNSSEC_ZONE_SECURITY, desc="Audits BIND 9, Infoblox NIOS, Windows DNS, Route 53, Cloudflare DNS, and PowerDNS for modern DNSSEC signing, TSIG-restricted AXFR/IXFR transfers, open-resolver prevention, Response Rate Limiting (RRL), version hiding, and dnstap/SIEM logging."),
    ("POST", "/api/v1/network/voip-sip-sbc/audit"): _I("auditVoipSipSbc", "Audit VoIP, SIP trunking & SBC firewall security (NIST SP 800-58)", "compliance:read", "Firewall", FWVOIP.COLS_VOIP_SIP_SBC, desc="Audits Cisco CUBE, Oracle/Acme Packet, AudioCodes, Ribbon SBC, PAN-OS, and FortiGate VoIP configs for SIP-TLS/SRTP encryption, disabled perimeter SIP-ALG, Voice VLAN/DSCP QoS segmentation, toll-fraud & SIP flood rate-limiting, B2BUA topology hiding, and CDR/SIEM logging."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 19-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 19 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/evpn-vxlan-fabric/audit"): _I("auditEvpnVxlanFabric", "Audit data-center spine-leaf, EVPN-VXLAN & overlay fabric security (NIST SC-7/SC-8 / RFC 7432)", "compliance:read", "Firewall", FWEVPN.COLS_EVPN_VXLAN_FABRIC, desc="Audits Cisco NX-OS, Arista EOS, Juniper Junos, Cumulus/SONiC, and VMware NSX Geneve fabrics for authenticated BGP EVPN peering, strict VRF/L3VNI tenant isolation, MACsec/IPsec fabric encryption, VTEP ARP suppression & storm-control, Loopback VTEP/BFD failover, and CoPP/telemetry."),
    ("POST", "/api/v1/network/change-blast-radius/audit"): _I("auditChangeBlastRadius", "Audit proposed firewall/network config diff for blast radius, regressions & CAB risk (NIST CM-3/CM-4)", "compliance:read", "Firewall", FWCBR.COLS_CHANGE_BLAST_RADIUS, desc="Analyzes proposed PAN-OS, FortiGate, IOS-XE, Junos, and VyOS config diffs for high-risk WAN exposure, security-control regressions, permit-any-any shadowing, BGP/mgmt lockout without commit-confirmed rollback, CAB ticket governance, and rule logging."),
    ("POST", "/api/v1/network/config-backup-dr/audit"): _I("auditConfigBackupDr", "Audit network config backup, golden-baseline drift & ransomware recovery (NIST CP-9/CM-2)", "compliance:read", "Firewall", FWBK.COLS_CONFIG_BACKUP_DR, desc="Audits Panorama, FortiManager, IOS-XE, Junos, and Oxidized/RANCID backup policies for automated scheduled/on-commit backups, SFTP/SCP/AES encryption, immutable/offsite retention, golden-baseline drift detection, secret encryption, and verified restore drills."),
    ("POST", "/api/v1/network/ips-threat-prev/audit"): _I("auditIpsThreatPrev", "Audit NGFW IDS/IPS, threat-prevention & C2 DNS sinkhole posture (NIST SI-3/SI-4 / PCI-DSS 4.0)", "compliance:read", "Firewall", FWIPS.COLS_IPS_THREAT_PREV, desc="Audits PAN-OS Threat Prevention, FortiGate IPS, Cisco Firepower/Snort 3, Suricata, and Check Point IPS for inline Critical/High prevention, Anti-Spyware C2 DNS sinkholing, inline AV/Sandbox, automated signature updates, forensic pcap/SIEM logging, and absence of blanket IPS bypass rules."),
    ("POST", "/api/v1/network/enterprise-posture/audit"): _I("auditEnterpriseNetworkPosture", "Unified 25-Domain Enterprise Network, Perimeter, Cloud, OT & Wireless Security Posture Index", "compliance:read", "Firewall", FWEP.COLS_ENTERPRISE_NET_POSTURE, desc="Aggregates up to 25 multi-vendor network and firewall security auditors (Segmentation, FIPS VPN, NAT, Hygiene, HA/DR, SIEM, BGP, PDNS, TLS, L2/NAC, DDoS, SD-WAN, WAF, ZTNA, Cloud VPC/SG, OT/ICS Purdue, Wi-Fi WPA3, IPv6, and Mgmt-Plane) into a single boardroom posture index."),
    ("POST", "/api/v1/network/aaa-radius-tacacs/audit"): _I("auditAaaRadiusTacacs", "Audit network AAA, TACACS+, RADIUS/RadSec & 802.1X policy servers (NIST IA-2/AC-2 / DISA STIG)", "compliance:read", "Firewall", FWAAA.COLS_AAA_RADIUS_TACACS, desc="Audits Cisco IOS-XE/ISE, Aruba ClearPass, PAN-OS, FortiGate/FortiAuthenticator, Junos, and FreeRADIUS for centralized AAA, RadSec/TACACS+ TLS & strong secrets, per-command authorization/RBAC, SIEM command accounting, EAP-TLS 802.1X, and redundant AAA failover/lockout."),
    ("POST", "/api/v1/network/pki-cert-lifecycle/audit"): _I("auditPkiCertLifecycle", "Audit network PKI, TLS certificate lifecycle, ACME/EST automation & PQC readiness (NIST 800-52r2 / CNSA 2.0)", "compliance:read", "Firewall", FWPKI.COLS_PKI_CERT_LIFECYCLE, desc="Audits PAN-OS, FortiGate, F5 BIG-IP, Cisco IOS-XE, pfSense, and NGINX/HAProxy certificate configs for ACME/EST automation, ECDSA/RSA>=2048 & SHA-256+ crypto, OCSP stapling/CRL revocation, trusted CA chains, short-lived expiry alerting, and TLS 1.3/ML-KEM CNSA 2.0 readiness."),
    ("POST", "/api/v1/network/swg-egress-proxy/audit"): _I("auditSwgEgressProxy", "Audit Secure Web Gateway (SWG), egress proxy & CASB URL filtering (NIST SC-7 / CISA TIC 3.0)", "compliance:read", "Firewall", FWSWG.COLS_SWG_EGRESS_PROXY, desc="Audits Zscaler ZIA, PAN-OS/Prisma Access, Netskope, Cisco Umbrella/WSA, FortiProxy, and Squid for default-deny egress, high-risk URL category blocking, TLS forward-proxy inspection, inline sandbox/DLP/CASB controls, SAML/Kerberos attribution & SIEM logging, and QUIC/DoH bypass prevention."),
    ("POST", "/api/v1/network/microseg-east-west/audit"): _I("auditMicrosegEastWest", "Audit east-west microsegmentation & zero-trust lateral-movement policy (NIST SP 800-207 / CISA ZTMM)", "compliance:read", "Firewall", FWMS.COLS_MICROSEG_EAST_WEST, desc="Audits VMware NSX, Cisco ACI, Illumio, Akamai Guardicore, PAN-OS VM-Series, and FortiGate internal segmentation for default-deny east-west baseline, SMB/RDP/WinRM bastion restrictions, workload identity/tag policies, crown-jewel DB isolation, active enforcement mode, and east-west deny logging."),
    ("POST", "/api/v1/network/adc-loadbalancer/audit"): _I("auditAdcLoadbalancer", "Audit load balancer, ADC & reverse-proxy TLS, persistence cookie & backend security (NIST 800-52r2 / PCI-DSS 4.0)", "compliance:read", "Firewall", FWADC.COLS_ADC_LB, desc="Audits F5 BIG-IP LTM, Citrix NetScaler, HAProxy, NGINX Plus, and AWS ALB/NLB configs for TLS 1.2/1.3 cipher enforcement, HttpOnly/Secure/encrypted persistence cookies, active health monitors, end-to-end backend TLS re-encryption, XFF/HSTS hygiene, and slowloris connection limits."),
    ("POST", "/api/v1/network/netflow-ndr/audit"): _I("auditNetflowNdr", "Audit network telemetry, NetFlow/IPFIX, sFlow, SPAN/TAP & NDR sensor readiness (OMB M-21-31 / NIST SI-4)", "compliance:read", "Firewall", FWNF.COLS_NETFLOW_NDR, desc="Audits Cisco, PAN-OS, FortiGate, Junos, MikroTik, and VyOS flow telemetry for IPFIX/NetFlow v9/sFlow, bidirectional ingress/egress capture, SPAN/ERSPAN/TAP NDR mirroring, active/inactive cache timeouts, pinned collector Loopback/VRF, and protected transport/template refresh."),
    ("POST", "/api/v1/network/ddos-protection/audit"): _I("auditFirewallDdosProtection", "Audit multi-vendor firewall DDoS, zone-protection & flood rate-limiting against NIST SP 800-53 SC-5", "compliance:read", "Firewall", FWDDOS.COLS_DDOS_PROTECTION, desc="Audits SYN-cookie flood protection, UDP/ICMP flood thresholds, port-scan/sweep blocking, BCP 38 IP spoofing/uRPF, control-plane rate-limiting, and malformed fragment drops across 6 firewall/router vendors."),
    ("POST", "/api/v1/network/tls-inspect/audit"): _I("auditFirewallTlsInspection", "Audit multi-vendor firewall TLS/SSL decryption & cipher compliance against NIST SP 800-52r2", "compliance:read", "Firewall", FWTLS.COLS_TLS_INSPECT, desc="Audits TLS 1.2/1.3 minimum protocol enforcement, weak cipher blocking (RC4/3DES/MD5), outbound SSL forward-proxy inspection, untrusted/expired cert blocking, and regulated privacy no-decrypt bypass hygiene across 6 firewall/ADC vendors."),
    ("POST", "/api/v1/network/dns-egress/audit"): _I("auditDnsEgressSecurity", "Audit multi-vendor DNS security, DoT/DoH & egress filtering against CISA Protective DNS & NIST SP 800-81-2", "compliance:read", "Firewall", FWDNS.COLS_DNS_EGRESS, desc="Audits DoT/DoH encrypted upstream DNS, DNSSEC validation, direct port-53 bypass blocking, DNS sinkholing/RPZ, open WAN resolver exposure, and egress allow-list discipline across 7 firewall/router vendors."),
    ("POST", "/api/v1/network/bgp-routing/audit"): _I("auditBgpRoutingSecurity", "Audit multi-vendor BGP & routing security against RFC 7454, NIST SP 800-189 & MANRS", "compliance:read", "Firewall", FWBGP.COLS_BGP_ROUTING, desc="Audits BGP TCP-AO/MD5 peer authentication, RPKI Route Origin Validation, prefix-list/route-map leak guards, maximum-prefix limits, GTSM TTL security, and BFD across 7 router/firewall vendors."),
    ("POST", "/api/v1/network/siem-logging/audit"): _I("auditFirewallSiemLogging", "Audit multi-vendor firewall logging & SIEM telemetry against OMB M-21-31 & NIST SP 800-92", "compliance:read", "Firewall", FWSIEM.COLS_SIEM_LOGGING, desc="Audits remote syslog forwarding, TLS/6514 log encryption, NTP time sync, session/deny logging, admin audit trails, and legacy SNMPv1/v2c exposure across 7 firewall/router vendors."),
    ("POST", "/api/v1/network/object-hygiene/audit"): _I("auditFirewallObjectHygiene", "Audit unused, duplicate, and overly broad firewall address/service objects across vendors", "compliance:read", "Firewall", FWOBJ.COLS_OBJECT_HYGIENE, desc="Detects orphaned/unreferenced objects, duplicate IP/CIDR definitions, and overly broad prefixes (0.0.0.0/0) across PAN-OS, FortiGate, Junos, pfSense, IOS-XE, VyOS, and MikroTik with TCAM reclamation estimates and cleanup CLI hints."),
    ("POST", "/api/v1/network/vpn-fips/audit"): _I("auditVpnFipsCryptography", "Audit multi-vendor IPsec/IKEv2 VPN configs against NIST SP 800-77 Rev 1 & FIPS 140-3", "compliance:read", "Firewall", FWVPN.COLS_VPN_FIPS, desc="Audits PAN-OS, FortiGate, IOS-XE, Junos, pfSense, VyOS, and MikroTik IPsec/IKE VPN profiles for IKEv1 deprecation, weak ciphers (DES/3DES/RC4), MD5/SHA-1 hashes, weak DH groups (1/2/5), and missing PFS."),
    ("POST", "/api/v1/network/segmentation/audit"): _I("auditZeroTrustSegmentation", "Run NIST SP 800-207 zero-trust micro-segmentation & zone-matrix audit across 8 firewall vendors", "compliance:read", "Firewall", FWSEG.COLS_FW_SEGMENTATION, desc="Evaluates pasted multi-vendor firewall policy (PAN-OS, FortiGate, Junos, pfSense, FTD, IOS-XE, VyOS, MikroTik) for zone-to-zone exposure, lateral-movement ports (SMB/RDP/SSH/WinRM/DB), and CISA ZTMM Network Pillar maturity."),
    ("GET", "/api/v1/network/compliance/evidence-bundle"): _I("getNetworkComplianceEvidenceBundle", "Generate unified CMMC L2 & FedRAMP network/firewall compliance evidence bundle with POA&M items", "compliance:read", "Firewall", FWEV.COLS_FW_EVIDENCE_BUNDLE, desc="Aggregates live NIST SP 800-41 firewall policy scores, external perimeter BOD 18-01/NIST 800-52/OWASP scorecards, BGP/MANRS audits, and threat EDLs into a CMMC Level 2 & FedRAMP evidence bundle with auto-generated POA&M items."),
    ("GET", "/api/v1/network/rule-hygiene/nist-800-41"): _I("getFirewallNist80041Scorecard", "Compute NIST SP 800-41 Rev 1 firewall policy compliance scorecard across all adapters", "compliance:read", "Firewall", RHYG.COLS_NIST_800_41, desc="Maps shadowed, redundant, overly permissive, exposed admin port, missing logging/description, and stale/disabled firewall rules across all 8 adapters into a NIST SP 800-41 Rev 1 / SP 800-53 Rev 5 (SC-7, AU-2, CM-6, CM-7) compliance scorecard."),
    ("GET", "/api/v1/network/rule-hygiene"): _P("listNetworkRuleHygiene", "List cross-vendor firewall rule hygiene findings", "compliance:read", "Firewall", RHYG.COLS_RULE_HYGIENE,
                                                desc="Deterministic, tenant-scoped firewall rule hygiene findings across PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco FTD "
                                                     "(shadowed, redundant, disabled/stale, overly permissive any-any, exposed admin ports 22/23/80/3389, missing logging, missing descriptions). "
                                                     "Filter with vendor, finding_type, severity, org_id, and q."),
    ("GET", "/api/v1/sbom/agent-osv"): _P("listSbomAgentOsvFindings", "List Agent 2.5.0 SBOM OSV.dev findings prioritized by CISA KEV and FIRST.org EPSS", "compliance:read", "SBOM", COLS_SBOM_AGENT_OSV,
                                          "Returns org-scoped Agent 2.5.0 SBOM OSV.dev vulnerability findings enriched with CISA KEV hits and FIRST.org EPSS scores, sorted by exploit priority."),
    ("GET", "/api/v1/security/threat-intel/mitre"): _I("getThreatIntelMitreCatalog", "List cached MITRE ATT&CK STIX 2.1 collections (Enterprise, ICS, Mobile)", "compliance:read", "Threat Intel", [("collections", "Cached MITRE ATT&CK STIX 2.1 collections", "list"), ("count", "Number of collections cached", "int")],
                                                       desc="Returns locally cached MITRE ATT&CK STIX 2.1 collection metadata synced from mitre-attack/attack-stix-data."), 
    ("POST", "/api/v1/sbom/patch-sla/sync"): dict(id="syncPatchSlaAdvisories", kind="create", model="PatchSlaSyncIn", summary="Sync NIST NVD v2 and CISA ICS-CERT advisories with FedRAMP Patch SLA due dates", scope="compliance:write", tag="SBOM",
        cols=(("source", "string"), ("synced_total", "integer"), ("by_source", "object"), ("synced_at", "string")),
        desc="Opt-in live sync of NIST NVD v2 CVEs and CISA ICS-CERT advisories with automated FedRAMP / BOD 22-01 patch-SLA due dates. Requires Idempotency-Key."),
    ("GET", "/api/v1/sbom/software-license-cmdb-audit"): dict(id="auditSoftwareLicenseCmdbCm8", kind="object", summary="Audit SAM license true-up exposure, shelfware waste, prohibited software, CMDB sync freshness, and asset lifecycle EOL (NIST CM-8/SA-22, ISO 19770-1, FinOps)", scope="compliance:read", tag="SBOM & Supply Chain",
        params=[("renewal_warning_days", "integer", "License entitlement expiration warning window in days (default 60)"), ("max_sync_age_days", "integer", "Max allowed days since last CMDB sync (default 14)"), ("eol_warning_days", "integer", "Asset lifecycle EOL warning window in days (default 90)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/sbom/fim-hostfw-patching-audit"): dict(id="auditFimHostfwPatching", kind="object", summary="Audit File Integrity Monitoring (FIM), Host Firewall Enforcement & Enterprise Patch Compliance (NIST SI-2/SI-7/SC-7(12), PCI-DSS 4.0, CIS v8, SOC 2)", scope="compliance:read", tag="SBOM & Supply Chain", params=[dict(name="max_fim_age_hours", where="query", schema="int", desc="Max FIM check-in age in hours (default 48)"), dict(name="max_patch_age_days", where="query", schema="int", desc="Max patch inventory age in days (default 14)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/sbom/pam-waiver-poam-audit"): dict(id="auditPamWaiverPoam", kind="object", summary="Audit PAM Break-Glass Checkouts, Risk Waiver Expiry, POA&M Overdue SLAs & Cloud Posture Findings (NIST AC-6(2)/CA-5/RA-3, FedRAMP ConMon, SOC 2)", scope="compliance:read", tag="SBOM & Supply Chain", params=[dict(name="waiver_warning_days", where="query", schema="int", desc="Warn on waivers expiring within N days (default 14)"), dict(name="max_pam_rotation_days", where="query", schema="int", desc="Max PAM credential rotation age in days (default 90)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/sbom/endpoint-agent-hygiene-audit"): dict(id="auditEndpointAgentHygiene", kind="object", summary="Audit Endpoint Agent Hygiene, Risky Wildcard Listeners, Local Cert Expiry & Remote Script Governance (NIST CM-6/CM-7/SC-12/SI-4, CIS v8)", scope="compliance:read", tag="SBOM", params=[dict(name="cert_warn_days", where="query", schema="int", desc="Warn on local certs expiring within N days (default 30)"), dict(name="max_risky_listeners", where="query", schema="int", desc="Allowed risky wildcard listeners before flagging (default 0)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/sbom/cloud-posture-evidence-audit"): dict(id="auditCloudPostureEvidence", kind="object", summary="Audit Multi-Cloud CSPM Posture, Connector Sync/Auth Hygiene & Compliance Evidence Vault Integrity (NIST CA-7/CM-8/RA-5/AU-9, CIS Cloud, FedRAMP ConMon)", scope="compliance:read", tag="SBOM", params=[dict(name="max_sync_stale_hours", where="query", schema="int", desc="Max hours since last cloud connector sync before flagging stale (default 24)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/sbom/acr-cert-automation-audit"): dict(id="auditAcrCertAutomation", kind="object", summary="Audit Automated Certificate Renewal (ACR) Runs/Pushes, Renewal Milestones & CT Shadow-Cert Discoveries (NIST SC-12/SC-17/CM-8, CA/B Forum 47-Day Readiness)", scope="compliance:read", tag="SBOM", params=[dict(name="ct_warn_days", where="query", schema="int", desc="Warn on CT-discovered certs expiring within N days (default 30)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/sbom/supply-chain-provenance-audit"): dict(id="auditSbomSupplyChainProvenance", kind="object", summary="Audit Software Supply-Chain SBOM Provenance, NTIA PURL Completeness, Copyleft License Risk, OpenSSF Scorecard & OSV Findings (EO 14028, NIST 800-161 SR-3)", scope="compliance:read", tag="Compliance", params=[dict(name="stale_days", where="query", schema="int", desc="Max SBOM age in days before stale (default 90)"), dict(name="min_openssf_score", where="query", schema="float", desc="Minimum OpenSSF Scorecard threshold 0-10 (default 5.0)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/sbom/os-hardening-baseline-audit"): dict(id="auditOsHardeningBaselineCm6", kind="object", summary="Audit server OS hardening baselines, exposed risky listeners, host hygiene, profile drift, and compliance scan scores (NIST CM-2/CM-6/CM-7, CIS v8 #4)", scope="compliance:read", tag="SBOM & Supply Chain",
        params=[("min_scan_score", "integer", "Minimum acceptable compliance scan score 0-100 (default 80)"), ("max_scan_age_days", "integer", "Max allowed days since last compliance scan (default 30)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/sbom/crypto-posture-audit"): dict(id="auditCryptoPostureSc13", kind="object", summary="Audit encryption-at-rest key rotation, SSH host-key pinning & algorithms, local X.509 certs, and vault credential rotation (NIST SC-12/SC-13/SC-28 / FIPS 140-3)", scope="compliance:read", tag="SBOM & Supply Chain",
        params=[("max_rotation_days", "integer", "Max allowed days since last key rotation (default 180)"), ("cert_warning_days", "integer", "Local X.509 cert expiration warning window in days (default 30)"), ("max_cred_age_days", "integer", "Max allowed vault credential age in days (default 180)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/sbom/vendor-scrm-audit"): dict(id="auditVendorScrm800161", kind="object", summary="Audit third-party vendor risk, SOC 2/ISO 27001/FedRAMP attestation expiry, and exposed contract spend (NIST SP 800-161 / SR-3 / SR-6 / SOC 2 CC9.2)", scope="compliance:read", tag="SBOM & Supply Chain",
        params=[("warning_days", "integer", "Attestation expiration warning window in days (default 60)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/sbom/container-compliance-audit"): dict(id="auditContainerNist800190", kind="object", summary="Audit container workloads against NIST SP 800-190 (privileged flags, unpinned images, host network, risky ports)", scope="compliance:read", tag="SBOM & Supply Chain",
        params=[("max_restarts", "integer", "Restart threshold for crashloop flag (default 5)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/sbom/fleet-drift-audit"): dict(id="getSbomFleetDriftAudit", kind="object", summary="Run server fleet compliance & patch-posture drift scorecard (JSON or Markdown)", scope="compliance:read", tag="SBOM",
        desc="Cross-correlates CMDB assets, OS EOL status, Agent SBOM snapshots, OSV/EPSS/KEV findings into a worst-first 0-100 (A-F) fleet drift scorecard (?format=json|markdown)."),
    ("GET", "/api/v1/sbom/patch-sla"): dict(id="listPatchSlaAdvisories", kind="object", summary="List NIST NVD v2 & CISA ICS-CERT advisories with patch-SLA due dates", scope="compliance:read", tag="SBOM",
        desc="Returns cached NIST NVD v2 and CISA ICS-CERT advisories sorted by FedRAMP / BOD 22-01 remediation due date (?source=nvd|cisa_ics&severity=&limit=50)."),
    ("POST", "/api/v1/sbom/linux-advisories/sync"): dict(id="syncLinuxAdvisories", kind="create", model="LinuxAdvisorySyncIn", summary="Sync Red Hat RHSA, Ubuntu USN, and GitHub GHSA advisories", scope="compliance:write", tag="SBOM",
        cols=(("provider", "string"), ("synced_total", "integer"), ("by_provider", "object"), ("synced_at", "string")),
        desc="Opt-in live sync of enterprise Linux & OSS advisories from Red Hat Security Data, Ubuntu USN, and GitHub GHSA. Requires Idempotency-Key."),
    ("GET", "/api/v1/sbom/linux-advisories"): dict(id="listLinuxAdvisories", kind="object", summary="List cached Red Hat, Ubuntu USN, and GitHub GHSA advisories", scope="compliance:read", tag="SBOM",
        desc="Returns cached enterprise Linux & OSS security advisories filterable by ?provider=redhat|ubuntu|ghsa&severity=&limit=50."),
    ("GET", "/api/v1/sbom/deps-dev"): dict(id="getSbomDepsDev", kind="object", summary="Get Google deps.dev v3 multi-ecosystem package metadata & supply-chain cache", scope="compliance:read", tag="SBOM",
                                           desc="Queries cached or live Google deps.dev v3 package metadata (PyPI, npm, Go, Maven, Cargo) for SBOM supply-chain analysis."),
    ("POST", "/api/v1/compliance/nist-oscal-baselines/sync"): dict(id="syncNistOscalBaselines", kind="create", model="NistOscalBaselineSyncIn", summary="Sync NIST SP 800-53 Rev 5 LOW/MODERATE/HIGH OSCAL baselines", scope="compliance:write", tag="Compliance",
        cols=(("provider", "string"), ("baselines", "object"), ("synced_at", "string")),
        desc="Fetches official NIST SP 800-53 Rev 5 LOW, MODERATE, and HIGH OSCAL resolved-profile catalogs. Requires Idempotency-Key."),
    ("GET", "/api/v1/compliance/nist-oscal-baselines"): dict(id="getNistOscalBaselines", kind="object", summary="Get NIST SP 800-53 Rev 5 LOW/MODERATE/HIGH baseline summary and controls", scope="compliance:read", tag="Compliance",
        desc="Returns cached NIST SP 800-53 Rev 5 LOW, MODERATE, and HIGH baseline rollups and filterable controls (?baseline=MODERATE&family=AC&limit=100)."),
    ("POST", "/api/v1/compliance/nist-oscal-sync"): dict(id="syncNistOscalCatalog", kind="create", model="NistOscalSyncIn", summary="Sync public-domain NIST SP 800-53 Rev 5 OSCAL JSON catalog", scope="compliance:write", tag="Compliance",
        cols=(("provider", "string"), ("version", "string"), ("oscal_version", "string"), ("families_count", "integer"), ("controls_count", "integer"), ("enhancements_count", "integer"), ("synced_at", "string")),
        desc="Fetches the official NIST SP 800-53 Rev 5 OSCAL JSON catalog from usnistgov/oscal-content and caches control families, base controls, and enhancements. Requires Idempotency-Key."),
    ("POST", "/api/v1/compliance/backup-restore-tests"): dict(id="runBackupRestoreTest", kind="create", model="BackupRestoreTestIn", summary="Run automated NIST CP-9/CP-10 SQLite backup restore-verification test", scope="compliance:write", tag="Compliance",
        cols=(("target_label", "string"), ("status", "string"), ("integrity_ok", "boolean"), ("tables_verified", "integer"), ("rto_ms", "integer"), ("snapshot_sha256", "string"), ("tested_at", "string")),
        desc="Executes a non-destructive snapshot restore test with PRAGMA integrity_check, SHA-256 verification, and RTO timing for NIST SP 800-53 CP-9/CP-10 evidence. Requires Idempotency-Key."),
    ("GET", "/api/v1/compliance/identity-zero-trust-audit"): dict(id="auditIdentityZeroTrust", kind="object", summary="Audit Identity, MFA enforcement, privileged sprawl, and API token TTLs (NIST SP 800-53 AC-2/AC-6/IA-2(1), CISA ZTMM)", scope="compliance:read", tag="Compliance",
        params=[("max_token_days", "integer", "Max allowed API token TTL in days (default 90)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/enterprise-server-posture"): dict(id="auditEnterpriseServerPosture", kind="object", summary="Unified 20-Pillar Enterprise Server & Compliance Executive Posture Scorecard (NIST 800-53, FedRAMP, CMMC 2.0, SOC 2, ISO 27001/22301)", scope="compliance:read", tag="Compliance",
        params=[("top_n", "integer", "Max prioritized remediation actions to include (default 15, max 50)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/dcim-physical-power-audit"): dict(id="auditDcimPhysicalPower", kind="object", summary="NIST PE-2/PE-9/PE-14, SOC 2 CC6.4/A1.2 & Uptime Tier III/IV DCIM Physical Infrastructure, Rack Power Redundancy & Thermal Readiness Auditor", scope="compliance:read", tag="Compliance", params=[dict(name="max_poll_age_hours", where="query", schema="int", desc="Max PDU telemetry age in hours (default 24)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/monitoring-availability-audit"): dict(id="auditMonitoringAvailability", kind="object", summary="Audit Watched Critical Services, Alert Routing, Maintenance Windows & Backup RPO Resilience (NIST SI-4/AU-6/CA-7/CP-9, SOC 2 CC7.2/A1.2, ISO 27001)", scope="compliance:read", tag="Compliance", params=[dict(name="max_maint_hours", where="query", schema="int", desc="Max maintenance window duration in hours (default 72)"), dict(name="max_self_backup_age_hours", where="query", schema="int", desc="Max self-backup age in hours (default 48)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/privacy-training-ato-audit"): dict(id="auditPrivacyTrainingAto", kind="object", summary="Audit Privacy Impact Assessments (PIA), Security Awareness Training & ATO System Readiness (NIST AT-2/PT-2/CA-6, E-Gov Act, GDPR Art 35, SOC 2)", scope="compliance:read", tag="Compliance", params=[dict(name="ato_warning_days", where="query", schema="int", desc="Warn on ATO expiring within N days (default 60)"), dict(name="min_training_score_pct", where="query", schema="int", desc="Minimum passing training score percentage (default 80)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/api-token-webhook-audit"): dict(id="auditApiTokenWebhook", kind="object", summary="Audit API Token Lifecycle/Scopes & Outbound/Inbound Webhook TLS/HMAC Signing Governance (NIST IA-5/SC-8/SC-23, SOC 2, OWASP API Top 10)", scope="compliance:read", tag="Compliance", params=[dict(name="max_token_ttl_days", where="query", schema="int", desc="Maximum allowed API token TTL in days (default 90)"), dict(name="max_webhook_fail_rate_pct", where="query", schema="int", desc="Flag outbound webhooks exceeding N% failure rate (default 25)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/vuln-scan-hostkey-audit"): dict(id="auditVulnScanHostkey", kind="object", summary="Audit Vulnerability Scanner SLA (CISA KEV, Critical CVSS, High EPSS), Scan Run Coverage & SSH Host-Key Cryptographic Hygiene (NIST RA-5/SI-2/SC-13)", scope="compliance:read", tag="Compliance", params=[dict(name="epss_threshold", where="query", schema="float", desc="EPSS probability threshold 0.05..1.0 (default 0.5)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/tenancy-rbac-isolation-audit"): dict(id="auditTenancyRbacIsolation", kind="object", summary="Audit Multi-Tenant Organization Isolation, Platform/Tenant Admin Role-Sprawl & API Client Scoping (NIST AC-2/AC-4/AC-6, SOC 2 CC6.1/CC6.3)", scope="compliance:read", tag="Compliance", params=[dict(name="max_platform_admins", where="query", schema="int", desc="Max recommended global platform_admin users (default 3)"), dict(name="max_admin_ratio_pct", where="query", schema="int", desc="Max tenant_admin percentage per org with >=3 members (default 50)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/backup-restore-resilience-audit"): dict(id="auditBackupRestoreResilience", kind="object", summary="Audit Backup Transport TLS, Job Freshness, Restore Integrity, Audit-Chain Parity & Automated Drill Schedules (NIST CP-9/CP-9(1)/CP-10, ISO 27001 A.8.13, SOC 2 A1.2)", scope="compliance:read", tag="Compliance", params=[dict(name="max_job_age_hours", where="query", schema="int", desc="Max hours since last backup job run (default 48)"), dict(name="max_restore_age_days", where="query", schema="int", desc="Max days since last passing restore verification drill (default 30)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/mfa-passkey-session-audit"): dict(id="auditMfaPasskeySessionAssurance", kind="object", summary="Audit Privileged & User MFA Enrollment, FIDO2 Passkey Phishing-Resistance, Tenant MFA Enforcement & Session Lifetimes (NIST 800-63B AAL3, IA-2(1), AC-12, EO 14028)", scope="compliance:read", tag="Compliance", params=[dict(name="max_session_hours", where="query", schema="int", desc="Max active unlocked session age in hours (default 24)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/ir-runbook-readiness-audit"): dict(id="auditIrRunbookReadiness", kind="object", summary="Audit Incident Response Playbook Ownership, Annual Review Freshness, Tabletop Drill Cadence, AAR Evidence & DFARS 72h Clocks (NIST IR-3/IR-4/IR-8, DFARS 7012)", scope="compliance:read", tag="Compliance", params=[dict(name="max_runbook_age_days", where="query", schema="int", desc="Max days since IR playbook review (default 365)"), dict(name="max_drill_age_days", where="query", schema="int", desc="Max days since last completed IR exercise (default 180)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/password-policy-hygiene-audit"): dict(id="auditPasswordPolicyHygiene", kind="object", summary="Audit Password Length, Breached-Password Blocklist, Break-Glass Exemptions & Credential Age Hygiene (NIST 800-63B-4, IA-5(1), CIS)", scope="compliance:read", tag="Compliance", params=[dict(name="min_length_target", where="query", schema="int", desc="Minimum recommended password length (default 12)"), dict(name="max_break_glass", where="query", schema="int", desc="Max recommended break_glass accounts (default 2)"), dict(name="max_pw_age_days", where="query", schema="int", desc="Max days since last password change (default 365)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/siem-syslog-forwarding-audit"): dict(id="auditSiemSyslogForwarding", kind="object", summary="Audit SIEM Syslog Forwarding TLS Transport, Delivery Health & Off-Box Audit Log Backlog Lag (NIST AU-4/AU-5/AU-9(2), SC-8, OMB M-21-31)", scope="compliance:read", tag="Compliance", params=[dict(name="max_lag_rows", where="query", schema="int", desc="Max unshipped audit_log rows before flagging lag (default 500)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/siem-syslog-forwarding-audit"): dict(id="auditSiemSyslogForwarding", kind="object", summary="Audit SIEM Syslog Forwarding TLS Transport, Delivery Health & Off-Box Audit Log Backlog Lag (NIST AU-4/AU-5/AU-9(2), SC-8, OMB M-21-31)", scope="compliance:read", tag="Compliance", params=[dict(name="max_lag_rows", where="query", schema="int", desc="Max unshipped audit rows before flagging lag (default 500)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/encryption-at-rest-audit"): dict(id="auditEncryptionAtRestCustody", kind="object", summary="Audit Encryption-at-Rest, Storage Mechanism, Cloud KMS Attestation & DB Backend Key Custody (NIST SC-28/SC-12, FIPS 140-3, SOC 2 CC6.1)", scope="compliance:read", tag="Compliance", params=[dict(name="require_db_or_disk_encryption", where="query", schema="bool", desc="Require active DB, disk, or attested cloud encryption (default true)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/encryption-at-rest-audit"): dict(id="auditEncryptionAtRestCustody", kind="object", summary="Audit Encryption-at-Rest, Storage Mechanism, Cloud KMS Attestation & DB Backend Key Custody (NIST SC-28/SC-12, FIPS 140-3, SOC 2 CC6.1)", scope="compliance:read", tag="Compliance", params=[dict(name="require_db_or_disk_encryption", where="query", schema="bool", desc="Require active DB, disk, or attested cloud encryption (default true)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/ntp-time-sync-audit"): dict(id="auditNtpTimeSyncIntegrity", kind="object", summary="Audit Server NTP Time-Sync Redundancy, Authoritative Stratum Upstreams & Chrony Daemon Integrity (NIST AU-8/AU-8(1), PCI DSS 10.6, SOC 2 CC7.2)", scope="compliance:read", tag="Compliance", params=[dict(name="min_ntp_servers", where="query", schema="int", desc="Minimum independent NTP servers required (default 2)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/agent-update-integrity-audit"): dict(id="auditAgentUpdateIntegrity", kind="object", summary="Audit Endpoint Agent SHA-256 Self-Update Readiness, Legacy Scripts & Fleet Version Skew (NIST SI-7/CM-2/SR-11, CISA BOD 22-01)", scope="compliance:read", tag="Compliance", params=[dict(name="min_self_update_version", where="query", schema="str", desc="Minimum agent version supporting SHA-256 self-update (default 2.4.0)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/self-backup-resilience-audit"): dict(id="auditSelfBackupResilience", kind="object", summary="Audit Platform Self-Backup Schedule, Snapshot Retention, Artifact Size & Recent Failure Telemetry (NIST CP-9/CP-9(1), SOC 2 A1.2, ISO 27001 A.8.13)", scope="compliance:read", tag="Compliance", params=[dict(name="max_interval_hours", where="query", schema="int", desc="Max scheduled backup interval hours (default 48)"), dict(name="min_retention_copies", where="query", schema="int", desc="Min retained backup copies (default 7)"), dict(name="max_backup_age_hours", where="query", schema="int", desc="Max age in hours since last successful backup (default 72)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/kev-patch-sla-audit"): dict(id="auditKevPatchSlaCompliance", kind="object", summary="Audit CISA BOD 22-01 Known Exploited Vulnerabilities Patch-SLA, Ransomware Exposure & POA&M Promotion Gaps (NIST RA-5/SI-2/CA-5)", scope="compliance:read", tag="Compliance", params=[dict(name="org_id", where="query", schema="int", desc="Organization ID (default 1)"), dict(name="max_catalog_age_days", where="query", schema="int", desc="Max age in days for KEV catalog freshness (default 14)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/inbound-webhook-security-audit"): dict(id="auditInboundWebhookSecurity", kind="object", summary="Audit Inbound HMAC-SHA256 Webhook Secret Rotation, Dormancy, Source Attribution & Replay-Cache Health (NIST IA-3/SC-8/SI-10, OWASP API2)", scope="compliance:read", tag="Compliance", params=[dict(name="max_secret_age_days", where="query", schema="int", desc="Max days before HMAC secret rotation overdue (default 180)"), dict(name="max_unused_days", where="query", schema="int", desc="Max days an active webhook may remain unused (default 90)"), dict(name="max_stale_replays", where="query", schema="int", desc="Max expired replay-cache rows allowed (default 5000)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/service-dependency-spof-audit"): dict(id="auditServiceDependencySpof", kind="object", summary="Audit Service Dependency Single Points of Failure (SPOF), Circular Recovery Deadlocks & Unbacked Critical Nodes (NIST CP-2/CP-10, ISO 22301)", scope="compliance:read", tag="Compliance", params=[dict(name="spof_fanin_threshold", where="query", schema="int", desc="Critical/High inbound edges before flagging SPOF (default 3)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/ad-directory-hygiene-audit"): dict(id="auditAdDirectoryHygiene", kind="object", summary="Audit Active Directory LDAPS Transport, Bind Least-Privilege, OU Delegation Boundaries & Step-Up Auth Telemetry (NIST AC-6/SC-8, CIS AD)", scope="compliance:read", tag="Compliance", params=[dict(name="max_stepup_fails", where="query", schema="int", desc="Failed step-up auth threshold (default 5)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/sso-federation-security-audit"): dict(id="auditSsoFederationSecurity", kind="object", summary="Audit SSO OIDC, SAML 2.0, CAC/PIV & SCIM 2.0 Federation Security, TLS Enforcement, IdP Admin Elevation & Replay Hygiene (NIST IA-2/IA-8/SC-8)", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/eol-lifecycle-risk-audit"): dict(id="auditEolLifecycleRisk", kind="object", summary="Audit End-of-Life (EoL) & Unsupported System Lifecycle Exposure, Catalog Freshness & Feed Allowlist Integrity (NIST SA-22/CM-8/SI-2)", scope="compliance:read", tag="Compliance", params=[dict(name="warn_window_days", where="query", schema="int", desc="Approaching-EoL warning window in days (default 90)"), dict(name="max_catalog_age_days", where="query", schema="int", desc="Max EoL catalog age in days (default 90)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/ai-egress-governance-audit"): dict(id="auditAiEgressGovernance", kind="object", summary="Audit AI Provider Egress Policy, TLS Enforcement, Run Quotas, Provenance Retention & Evaluation Guardrails (NIST AI RMF 1.0 / ISO 42001)", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/pii-dlp-guardrail-audit"): dict(id="auditPiiDlpGuardrail", kind="object", summary="Audit PII/PCI Data-Loss Prevention Guardrail Telemetry & Unredacted Sensitive Data Exposure in Tickets/Notes (NIST PT-2/SI-12, GDPR Art. 32)", scope="compliance:read", tag="Compliance", params=[dict(name="max_guard_hits", where="query", schema="int", desc="PII guardrail interception burst threshold (default 10)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/export-control-itar-ear-audit"): dict(id="auditExportControlItarEar", kind="object", summary="Audit ITAR/EAR Controlled Item TCP/License Coverage, Unclassified Regimes, Open FSO Reviews & Consolidated Screening List Hits (22 CFR / 15 CFR)", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/service-restarter-sod-audit"): dict(id="auditServiceRestarterSod", kind="object", summary="Audit Service Restarter Two-Person Separation-of-Duties, Critical-Service Allowlists & Change Ticket Coverage (NIST AC-5/CM-3, SOC 2 CC8.1)", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/threat-intel-ioc-audit"): dict(id="auditThreatIntelIocHygiene", kind="object", summary="Audit Threat-Intel Provider Freshness, High-Risk IP Reputation Hits & Active Asset IOC Correlation (NIST SI-4/SI-5, CISA AIS)", scope="compliance:read", tag="Compliance", params=[dict(name="max_provider_age_days", where="query", schema="int", desc="Max threat-intel provider cache age in days (default 180)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/dfars-cui-reporting-audit"): dict(id="auditDfarsCuiReporting", kind="object", summary="Audit DFARS 252.204-7012 72-Hour DIBNet Incident Reporting SLA, 90-Day Forensic Preservation & CUI Cloud Vendor FedRAMP Moderate Equivalency", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/agent-script-guard-audit"): dict(id="auditAgentScriptGuard", kind="object", summary="Audit Signed Remote Agent Script SHA-256 Integrity, Ad-Hoc Custom Execution Flags, Timeout Caps & Two-Person SoD (NIST CM-7/AC-5/SI-7)", scope="compliance:read", tag="Compliance", params=[dict(name="max_timeout_limit", where="query", schema="int", desc="Max script timeout limit in seconds (default 600)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/bod2602-edge-eos-audit"): dict(id="auditBod2602EdgeEos", kind="object", summary="Audit CISA BOD 26-02 End-of-Support Edge Device Decommission Deadlines, Reporting Attestations & Active EoS Appliances (SA-22/CM-8)", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/cmmc-sprs-readiness-audit"): dict(id="auditCmmcSprsReadiness", kind="object", summary="Audit 32 CFR Part 170 CMMC 2.0 SSP Presence, SPRS Conditional Score Floor, 180-Day POA&M Closeout & Executive Affirmation SoD", scope="compliance:read", tag="Compliance", params=[dict(name="min_conditional_score", where="query", schema="int", desc="Min SPRS conditional score floor (default 88)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/bod2604-ssvc-sla-audit"): dict(id="auditBod2604SsvcSla", kind="object", summary="Audit CISA BOD 26-04 SSVC Vulnerability Remediation SLA Compliance & Repeated Due-Date Pushback Governance (RA-5/SI-2)", scope="compliance:read", tag="Compliance", params=[dict(name="max_due_pushbacks", where="query", schema="int", desc="Max due-date pushbacks before flagging (default 2)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/fedramp-conmon-cadence-audit"): dict(id="auditFedrampConmonCadence", kind="object", summary="Audit FedRAMP ConMon Monthly Package Cadence, 30-Day High/Critical SLA Ceilings & Deviation Request Two-Person SoD (NIST 800-137 / CA-7)", scope="compliance:read", tag="Compliance", params=[dict(name="max_dr_pending_days", where="query", schema="int", desc="Max pending Deviation Request age in days (default 30)"), dict(name="max_conmon_gap_days", where="query", schema="int", desc="Max days since last monthly ConMon run (default 45)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/disa-stig-cat1-audit"): dict(id="auditDisaStigCat1Hygiene", kind="object", summary="Audit Open DISA STIG CAT I Findings, Stale STIG/SCAP Scan Age & Unassigned Asset Hardening Baselines (DoDI 8500.01 / NIST CM-6)", scope="compliance:read", tag="Compliance", params=[dict(name="max_scan_age_days", where="query", schema="int", desc="Max STIG scan age in days (default 90)"), dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/pia-sorn-privacy-audit"): dict(id="auditPiaSornPrivacy", kind="object", summary="Audit E-Gov Act Sec 208 / GDPR Art. 35 Privacy Impact Assessment Encryption, Review Currency, Risk Mitigations & SoD", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/dr-tabletop-cadence-audit"): dict(id="auditDrTabletopCadence", kind="object", summary="Audit NIST CP-4 / ISO 22301 Disaster Recovery Target Site Coverage, Exercise Cadence & RTO/RPO SLA Breaches", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/ssp-ato-freshness-audit"): dict(id="auditSspAtoFreshness", kind="object", summary="Audit FedRAMP / NIST PL-2 System Security Plan Profile Completeness, Control Narrative Quality & POA&M Traceability", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/mcp-tool-governance-audit"): dict(id="auditMcpToolGovernance", kind="object", summary="Audit NIST AI RMF / OWASP LLM Enterprise MCP Outbound Server TLS Transport, Authentication & Sync Health", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/quarterly-access-review-audit"): dict(id="auditQuarterlyAccessReviewSod", kind="object", summary="Audit SOX / NIST AC-2(3) Quarterly Access Review Overdue Campaigns, Self-Certification SoD & Unapplied Revocations", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/config-baseline-drift-audit"): dict(id="auditConfigBaselineDrift", kind="object", summary="Audit NIST CM-2/CM-3 Golden Configuration Baseline Pinning, Unacknowledged Drift & SHA-256 Digest Integrity", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/security-training-audit"): dict(id="auditSecurityAwarenessTraining", kind="object", summary="Audit NIST AT-2/AT-3 & FedRAMP Annual Security Awareness Training Course Coverage & Expired Completions", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/risk-waiver-expiry-audit"): dict(id="auditRiskWaiverExpirySod", kind="object", summary="Audit NIST CA-5/PM-9 Risk Waiver Expiration, Self-Approval SoD & High-Risk Compensating Control Completeness", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/esign-approval-audit"): dict(id="auditEsignApprovalIntegrity", kind="object", summary="Audit 21 CFR Part 11 / NIST AU-10 Electronic Signature Hash Chain Integrity, Failed Re-Auth Bursts & Meaning Completeness", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/audit-bundle-freshness-audit"): dict(id="auditBundleFreshness", kind="object", summary="Audit SOC 2 / FedRAMP Audit Evidence Bundle Cryptographic Signing, SHA-256 Digests & Quarterly Export Freshness", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/audit-pbc-readiness-audit"): dict(id="auditPbcReadiness", kind="object", summary="Audit SOC 2 / FedRAMP External Auditor Window Expiration, Overdue PBC Requests & Evidence Digest Completeness", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/evidence-vault-custody-audit"): dict(id="auditEvidenceVaultCustody", kind="object", summary="Audit NIST AU-9 / SOC 2 Evidence Vault SHA-256 Chain of Custody, OCR Extraction Health & Class-C Capture Cadence", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/host-port-exposure-audit"): dict(id="auditHostPortExposure", kind="object", summary="Audit CIS Control 4 / NIST CM-7 Host Listening Ports for Cleartext Legacy Protocols & Wildcard-Exposed Databases/Admin Daemons", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/cert-ct-radar-audit"): dict(id="auditCertCtRadarHygiene", kind="object", summary="Audit NIST SC-17 / CA/B Forum Certificate Transparency Shadow Certificates, Expired CT Discoveries & Overdue Renewal Milestones", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/agency-checklist-audit"): dict(id="auditAgencyChecklistCompliance", kind="object", summary="Audit State & Federal Agency Custom Compliance Checklists for Open Critical/High Controls & Import SHA-256 Integrity", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/cmdb-sync-integrity-audit"): dict(id="auditCmdbSyncIntegrity", kind="object", summary="Audit CIS Control 1 / ITIL CMDB Reconciliation Run Reliability, Weekly Freshness & Per-Asset Sync Errors", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/chatops-itsm-delivery-audit"): dict(id="auditChatopsItsmDelivery", kind="object", summary="Audit NIST IR-6 / SOC 2 ChatOps & ITSM Incident Escalation Target Signing, Routing Coverage & Delivery Failures", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/vendor-risk-attestation-audit"): dict(id="auditVendorRiskAttestation", kind="object", summary="Audit NIST SP 800-161 / SOC 2 CC9.2 Third-Party Vendor SOC 2 / ISO / FedRAMP Attestation Expiration & Review Cadence", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/agent-telemetry-hygiene-audit"): dict(id="auditAgentTelemetryHygiene", kind="object", summary="Audit NIST SI-7 / CM-8 Endpoint Agent Telemetry Hygiene, Local Host Cert Expiry, SBOM Freshness & OS EOL", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/servicenow-sync-audit"): dict(id="auditServiceNowSync", kind="object", summary="Audit NIST CM-8 / IR-6 / ITIL ServiceNow CMDB & Incident Integration Transport, Auth & Sync Reliability", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/supply-chain-ndaa-taa-audit"): dict(id="auditSupplyChainNdaaTaa", kind="object", summary="Audit NDAA Section 889 / TAA / NIST SP 800-161 Supply Chain Vendor Reviews, Prohibited Hits & SCRM Waiver SoD", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/statuspage-sla-comms-audit"): dict(id="auditStatuspageSlaComms", kind="object", summary="Audit SOC 2 A1.2 / ISO 22301 Status Page Component Health, Open Incident Update Cadence & Upstream Outages", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/config-export-hygiene-audit"): dict(id="auditConfigExportHygiene", kind="object", summary="Audit NIST CP-9 / CM-3 Automated Config Export TLS Verification, SFTP Host Key Pinning & Backup Freshness", scope="compliance:read", tag="Compliance", params=[dict(name="format", where="query", schema="str", desc="json or md")]),
    ("GET", "/api/v1/compliance/access-review-policy-audit"): dict(id="auditAccessReviewPolicyAc2", kind="object", summary="Audit user access review campaigns, terminated-user retention, security policy renewals & acknowledgements, and CAPA closure (NIST AC-2(3)/CA-5/PL-1, SOC 2)", scope="compliance:read", tag="Compliance",
        params=[("default_renewal_days", "integer", "Default policy renewal window in days (default 365)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/dr-readiness-audit"): dict(id="auditDrReadinessCp4", kind="object", summary="Audit server DR service targets, failover exercises, RTO/RPO attainment, and contingency plan reviews (NIST SP 800-53 CP-2/CP-4/CP-10, ISO 22301, SOC 2 A1.3)", scope="compliance:read", tag="Compliance",
        params=[("default_cadence_days", "integer", "Default DR exercise cadence in days (default 180)"), ("default_review_days", "integer", "Default contingency plan review window in days (default 365)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/audit-log-retention-audit"): dict(id="auditLogRetentionAu11", kind="object", summary="Audit audit-log integrity, actor attribution, and retention readiness (NIST SP 800-53 AU-2/AU-3/AU-11, OMB M-21-31, IRS Pub 1075)", scope="compliance:read", tag="Compliance",
        params=[("min_active_days", "integer", "Minimum active retention target in days (default 365)"),
                ("fti_years", "integer", "FTI retention target in years when FTI orgs exist (default 7)"),
                ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/incident-sla-audit"): dict(id="auditIncidentIrSla", kind="object", summary="Audit Incident Response SLAs, DFARS 7012 / CISA CIRCIA 72-hour reporting compliance, and FedRAMP vulnerability remediation windows", scope="compliance:read", tag="Compliance",
        params=[("circia_hours", "integer", "Cyber incident reporting window in hours (default 72)"),
                ("crit_vuln_days", "integer", "Critical vulnerability remediation SLA in days (default 15)"),
                ("high_vuln_days", "integer", "High vulnerability remediation SLA in days (default 30)"),
                ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/change-control-audit"): dict(id="auditChangeControlCm3", kind="object", summary="Audit Change Management, CAB linkage, rollback plans, and Ansible automation governance (NIST CM-3/CM-4/CM-5, SOC 2 CC8.1)", scope="compliance:read", tag="Compliance",
        params=[("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/server-readiness-bundle"): dict(id="getServerReadinessBundle", kind="object", summary="Unified 5-pillar CISO/ISSO server & infrastructure audit readiness bundle (Fleet, PKI/TLS, Containers 800-190, Zero Trust Identity, CP-9 Backups)", scope="compliance:read", tag="Compliance",
        params=[("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/pki-tls-audit"): dict(id="auditPkiTlsLifecycle", kind="object", summary="Audit PKI and TLS certificate lifecycle compliance (NIST SP 800-52r2, CA/B Forum 47-day, PQC readiness)", scope="compliance:read", tag="Compliance",
        params=[("warning_days", "integer", "Expiration warning window in days (default 30)"), ("max_lifetime_days", "integer", "CA/B Forum max validity target in days (default 47)"), ("format", "string", "Response format: json (default) or markdown")]),
    ("GET", "/api/v1/compliance/backup-restore-tests"): dict(id="listBackupRestoreTests", kind="object", summary="List NIST CP-9/CP-10 automated backup restore-test compliance evidence", scope="compliance:read", tag="Compliance",
        desc="Returns backup restore-test history, CP-9 compliance status, pass rate, and latest verified snapshot SHA-256."),
    ("GET", "/api/v1/compliance/evidence-pack"): dict(id="getComplianceEvidencePack", kind="object", summary="Generate live CMMC L2 / FedRAMP SSP & POA&M auditor evidence pack", scope="compliance:read", tag="Compliance",
        desc="Aggregates live CMDB, Agent SBOM/KEV/EPSS, OS EOL, NIST OSCAL, TLS cert, firewall EDL/BGP, and POA&M evidence into an auditor-ready JSON pack (?framework=CMMC-L2|FEDRAMP-MODERATE|FEDRAMP-HIGH|NIST-800-53)."),
    ("GET", "/api/v1/compliance/nist-oscal-status"): dict(id="getNistOscalStatus", kind="object", summary="Get NIST SP 800-53 Rev 5 OSCAL catalog status and filterable control browser", scope="compliance:read", tag="Compliance",
        desc="Returns NIST SP 800-53 Rev 5 OSCAL catalog sync metadata, family rollups, and filterable controls (?family=AC&q_text=access&limit=100)."),
    ("GET", "/api/v1/sbom/kev-status"): dict(id="getSbomKevStatus", kind="object", summary="Get CISA KEV catalog sync status for SBOM prioritization", scope="compliance:read", tag="SBOM",
                                             desc="Returns live CISA KEV catalog entry count, known ransomware count, and last sync timestamp used for SBOM CVE enrichment."),
    ("GET", "/api/v1/sbom/registry-drift"): _I("getSbomRegistryDrift", "Check PyPI and npm registry version drift and SPDX license metadata for SBOM dependencies", "compliance:read", "SBOM", [("items", "Cached org-scoped PyPI/npm version drift records", "list"), ("count", "Number of drift records returned", "int")],
                                               desc="Zero-key PyPI (pypi.org) and npm (registry.npmjs.org) version drift and SPDX license checker with offline-first SQLite cache and optional ?ecosystem=pypi&pkg=fastapi&installed=0.115.0&refresh=1 live lookup."),
    ("GET", "/api/v1/sbom/openssf-scorecard"): _I("getSbomOpenssfScorecard", "Query or refresh OpenSSF Scorecard OSS supply-chain security scores for GitHub dependencies", "compliance:read", "SBOM", [("scorecards", "Cached org-scoped OpenSSF Scorecard entries", "list"), ("count", "Number of scorecards returned", "int")],
                                                  desc="Zero-key OpenSSF Scorecard OSS supply-chain risk grader (api.securityscorecards.dev) with offline-first SQLite cache and optional ?repo=owner/name&refresh=1 live lookup."),
    ("POST", "/api/v1/security/password-breach-check"): _I("checkPasswordBreachNist80063b", "Check candidate password or SHA-1 prefix against HIBP Pwned Passwords (NIST SP 800-63B k-anonymity)", "compliance:read", "Security", [("breached", "Whether password hash appears in HIBP corpus", "bool"), ("breach_count", "Number of breach sightings", "int"), ("nist_800_63b_compliant", "True when not breached", "bool"), ("prefix", "5-char SHA-1 prefix queried", "text")],
                                                         desc="Zero-key NIST SP 800-63B Section 5.1.1 breached-password k-anonymity check via api.pwnedpasswords.com/range/{prefix5} with Add-Padding: true; never transmits plaintext or full hash."),
    ("GET", "/api/v1/security/threat-intel/iocs"): _P("listThreatIntelIocs", "List cached abuse.ch IOC feed records (URLhaus, ThreatFox, MalwareBazaar)", "compliance:read", "Threat Intel", COLS_THREAT_IOCS,
                                                     "Returns org-scoped IOC records synced from abuse.ch URLhaus, ThreatFox, and MalwareBazaar."),
    ("GET", "/api/v1/executive/posture"): dict(id="getExecutiveReadinessPosture", kind="doc", media_type="application/json", summary="Executive Readiness Posture scorecard (0-100) across fleet health, SBOM/OSV vulns, certs, IOCs, cloud outages, and open tickets", scope="assets:read", tag="Observability", desc="Returns org-scoped executive readiness grade, score (0-100), and live operational KPIs for leadership dashboards."),
    ("GET", "/api/v1/metrics/prometheus"): dict(id="getPrometheusMetrics", kind="doc", media_type="text/plain", summary="Export org-scoped fleet metrics in Prometheus OpenMetrics text format", scope="assets:read", tag="Observability", desc="Returns text/plain; version=0.0.4 Prometheus exposition metrics (assets, SBOM/OSV, cert expiry, IOCs, cloud outages, open tickets)."),
    ("GET", "/api/v1/statuspage/upstream"): _P("listStatuspageUpstream", "List cached Upstream Cloud & SaaS Outage Radar statuses", "assets:read", "Status Page", COLS_UPSTREAM_RADAR,
                                               "Returns org-scoped cached status snapshots across 7 zero-key upstream cloud/SaaS status APIs (GitHub, Cloudflare, Google Cloud, Atlassian, HashiCorp, Twilio, DigitalOcean)."),
    ("GET", "/api/v1/security/cert-radar"): _P("listSecurityCertRadar", "List correlated certificate and TLS lifecycle / weak-cipher findings", "compliance:read", "Certificates", CRADAR.COLS_CERT_RADAR,
                                               "Correlates local X.509/PEM certs and network-device PKI/TLS profiles (PAN-OS, FortiGate, Juniper Junos, F5 BIG-IP) to flag expired, expiring (<=14d/30d/90d), weak key/sig, weak TLS/ciphers, and self-signed certs with renewal milestone hooks."),
    ("POST", "/api/v1/security/cert-radar/ct-sync"): _P("syncSecurityCertRadarCt", "Sync public Certificate Transparency logs (Cert Spotter / crt.sh) for shadow certificate discovery", "compliance:write", "Certificates", CRADAR.COLS_CERT_RADAR,
                                                        "Opt-in HTTPS query against Cert Spotter (primary) or crt.sh (fallback) for a domain, storing org-scoped CT discoveries and flagging shadow certificates not matched in CMDB."),
    ("GET", "/api/v1/network/routing-audit"): _P("listNetworkRoutingAudit", "List routing-protocol and control-plane hardening audit findings (NIST SC-5 / SC-7)", "compliance:read", "Firewall", RTAUD.COLS_ROUTING_AUDIT,
                                                 "Audits Cisco IOS-XE, Juniper Junos, PAN-OS, FortiGate, VyOS, and MikroTik configs for BGP TTL security (GTSM), maximum-prefix limits, prefix-list/RPKI filtering, BGP peer auth, OSPF passive-interface default & area auth, Control Plane Policing (CoPP), and edge uRPF."),
    ("GET", "/api/v1/network/vpn-audit"): _P("listNetworkVpnAudit", "List cross-vendor VPN, IPsec, and remote-access posture audit findings (NIST SC-8 / AC-17)", "compliance:read", "Firewall", VPNAUD.COLS_VPN_AUDIT,
                                             "Audits PAN-OS (GlobalProtect & IKE/IPsec), FortiGate (IPsec & SSL-VPN), Junos, pfSense, and Cisco IOS-XE/FTD configs for IKEv1/aggressive mode, weak DH groups (1/2/5), weak ciphers/hashes (DES/3DES/MD5/SHA-1), missing PFS, PSK auth, and MFA-less or split-tunnel remote access."),
    ("GET", "/api/v1/network/nat-route-audit"): _P("listNetworkNatRouteAudit", "List cross-vendor NAT, static route, and asymmetric routing audit findings", "compliance:read", "Firewall", NRAUD.COLS_NAT_ROUTE,
                                                   "Audits collected PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco IOS-XE/FTD configs for conflicting/overlapping static routes, default-route leakage, broad DNAT exposing RFC1918 admin/DB ports, and asymmetric/missing return routes."),
    ("GET", "/api/v1/network/segmentation-matrix"): _P("listNetworkSegmentationMatrix", "List network segmentation zone-pair policies and SC-7 rulebase violations", "compliance:read", "Firewall", SEGMAT.COLS_SEG_VIOLATIONS,
                                                       "Audits org-defined allowed, forbidden, and port-restricted zone-pair policies against collected PAN-OS, FortiGate, Juniper Junos, pfSense, and Cisco FTD rulebases, returning exact offending rule IDs and summary."),
    ("POST", "/api/v1/network/segmentation-matrix"): dict(id="writeNetworkSegmentationMatrix", kind="create", summary="Upsert a zone-pair segmentation policy or run an SC-7 audit with evidence emission", scope="compliance:write", tag="Firewall",
                                                        model="SegMatrixWriteIn", cols=SEGMAT.COLS_SEG_VIOLATIONS,
                                                        desc="With mode=policy, creates or updates an org-scoped zone-pair segmentation policy (forbid/allow/restrict). With mode=audit, runs an SC-7 segmentation audit and emits SHA-256 evidence into evidence_vault_artifacts. Supports Idempotency-Key."),
    ("GET", "/api/v1/network/policy-diff"): _P("listNetworkPolicyDiffs", "List firewall policy diff and pre-flight simulation runs", "compliance:read", "Firewall", PDIFF.COLS_POLICY_DIFF,
                                               desc="Returns organization-scoped firewall policy diff and pre-flight change impact simulation runs (verdict, rule diff counts, newly exposed admin/internet ports, N-07 hygiene regressions, risk delta) plus a summary rollup. Supports optional vendor, verdict, org_id, and q query parameters."),
    ("GET", "/api/v1/security/access-reviews"): _P("listPrivilegedAccessReviews", "List privileged access review campaigns and NIST AC-2/AC-6 summary", "compliance:read", "Compliance", ACCREV.COLS_ACCESS_REVIEWS,
                                                   desc="Returns organization-scoped privileged access review and entitlement campaigns covering MMIT users, API PATs, and directory/SSO role rosters with decision counts, privileged item counts, Evidence Vault artifact links, and a summary rollup. Filter with org_id, status, cadence, and q."),
    ("POST", "/api/v1/security/access-reviews"): dict(id="mutatePrivilegedAccessReviews", kind="create", summary="Create an access review campaign, add a directory roster item, or decide a non-self item", scope="compliance:write", tag="Compliance",
                                                      model="AccessReviewActionIn", cols=ACCREV.COLS_ACCESS_REVIEWS,
                                                      desc="Creates an org-scoped access review campaign snapshot (action=create_campaign), adds an external directory/SSO role roster item (action=add_directory_item), or records a per-item review decision with strict separation-of-duties enforcement (action=decide_item; rejects self-approval with 403). Final campaign completion and attestation remains human-in-UI. Supports Idempotency-Key."),
    ("GET", "/api/v1/security/ir-runbooks"): _P("listIrRunbooks", "List IR runbooks, tabletop exercises, and IR-3/IR-4 evidence", "compliance:read", "Compliance", IRRB.COLS_IR_EXERCISES,
                                                desc="Returns organization-scoped incident response exercises and live incident runs with DFARS 72-hour clock status, checklist progress, IR-3/IR-4 Evidence Vault links, a summary rollup, and the organization playbooks. Filter with org_id, run_type, status, category, and q."),
    ("POST", "/api/v1/security/ir-runbooks"): dict(id="mutateIrRunbooks", kind="create", summary="Create an IR playbook or start/complete an IR tabletop or incident run", scope="compliance:write", tag="Compliance",
                                                   model="IrRunbookActionIn", cols=IRRB.COLS_IR_EXERCISES,
                                                   desc="Creates a custom org-scoped IR playbook (action=create_runbook), starts a tabletop/live_incident run with DFARS 72h deadline calculation (action=start_exercise), or completes an exercise with After-Action Report and automatic SHA-256 IR-3/IR-4 evidence emission (action=complete_exercise). Supports Idempotency-Key."),
    ("GET", "/api/v1/compliance/dr-exercises"): _P("listComplianceDrExercises", "List BC/DR exercises and RTO/RPO SLA results (NIST CP-4 / ISO 22301)", "compliance:read", "Compliance", DREX.COLS_DR_EXERCISES,
                                                   desc="Returns organization-scoped Business Continuity & DR exercise runs with target vs. actual RTO/RPO SLA evaluation (met, rto_breach, rpo_breach, both_breach, failed), linked CP-9 backup restore tests, ConMon POA&M linkage, CP-4 SHA-256 Evidence Vault digests, and summary KPIs. Filter with tier, sla_status, exercise_type, org_id, and q."),
    ("POST", "/api/v1/compliance/dr-exercises"): dict(id="createComplianceDrExercise", kind="create", summary="Log a BC/DR exercise with RTO/RPO SLA evaluation and CP-4 SHA-256 evidence", scope="compliance:write", tag="Compliance",
                                                      model="DrExerciseCreateIn", cols=DREX.COLS_DR_EXERCISES,
                                                      desc="Logs an organization-scoped DR exercise against an existing target_id or creates an inline DR service target when service_name is supplied, evaluates actual vs. target RTO/RPO SLA, links optional CP-9 backup_restore_test_id, and emits canonical SHA-256 CP-4 evidence into evidence_vault_artifacts. Supports Idempotency-Key."),
    ("GET", "/api/v1/compliance/security-training"): _P("listComplianceSecurityTraining", "List security awareness and role-based training completions (NIST AT-2 / AT-3)", "compliance:read", "Compliance", SECTRN.COLS_SECURITY_TRAINING,
                                                        desc="Returns organization-scoped security awareness (AT-2) and role-based (AT-3) training completion records with deterministic expiry classification (overdue, due_30d, due_90d, current), severity/priority escalation, ConMon POA&M linkage, and summary KPIs. Filter with bucket, control_id, role_category, course_id, org_id, and q."),
    ("POST", "/api/v1/compliance/security-training"): dict(id="createComplianceSecurityTraining", kind="create", summary="Record a security awareness or role-based training completion (NIST AT-2 / AT-3)", scope="compliance:write", tag="Compliance",
                                                           model="TrainingCompletionCreateIn", cols=SECTRN.COLS_SECURITY_TRAINING,
                                                           desc="Records an org-scoped security training completion against an existing course_id/course_code or auto-creates a course when course_code is new, computing expires_at from renewal_days when omitted. Supports Idempotency-Key replay."),
    ("GET", "/api/v1/compliance/config-baselines"): _P("listComplianceConfigBaselines", "List golden configuration baselines and drift evaluation results (NIST CM-2 / CM-6)", "compliance:read", "Compliance", CFGBL.COLS_CONFIG_BASELINES,
                                                       desc="Returns organization-scoped golden configuration baselines for servers, containers, network devices, and golden images with automatic drift evaluation against recorded checks and live org-scoped cfg_versions snapshots, attestation cadence staleness, ConMon POA&M linkage, and summary KPIs. Filter with drift_status, target_type, org_id, and q."),
    ("POST", "/api/v1/compliance/config-baselines"): dict(id="createComplianceConfigBaseline", kind="create", summary="Pin a golden configuration baseline with optional initial SHA-256 drift check (NIST CM-2 / CM-6)", scope="compliance:write", tag="Compliance",
                                                          model="ConfigBaselineCreateIn", cols=CFGBL.COLS_CONFIG_BASELINES,
                                                          desc="Pins an org-scoped golden configuration baseline enforcing strict 64-hex SHA-256 validation, optional org-scoped asset/cfg_versions linkage, and optional initial observed_sha256 check. Supports Idempotency-Key replay."),
    ("GET", "/api/v1/compliance/ssp-workbench"): _P("listSspNarratives", "List System Security Plan control narratives, system profile, and optional OSCAL 1.2.3 preview", "compliance:read", "Compliance", SSPWB.COLS_SSP_NARRATIVES,
                                                   desc="Returns organization-scoped System Security Plan (SSP) control implementation narratives with version history metadata, inheritance details, live Evidence Vault and POA&M counts, system profile, and summary KPIs. Pass format=oscal to include an offline OSCAL 1.2.3 system-security-plan preview with SHA-256 stamp."),
    ("POST", "/api/v1/compliance/ssp-workbench"): dict(id="upsertSspNarrative", kind="create", summary="Create or update a versioned SSP control narrative and append an immutable revision", scope="compliance:write", tag="Compliance",
                                                      model="SspNarrativeUpsertIn", cols=SSPWB.COLS_SSP_NARRATIVES,
                                                      desc="Creates or updates an org-scoped System Security Plan control narrative (incrementing version atomically and recording an immutable snapshot in ssp_narrative_revisions). Validates org-scoped Evidence Vault and POA&M IDs and supports Idempotency-Key. Final PL-2 evidence publication remains human-in-UI."),
    ("GET", "/api/v1/opportunity-radar"): _P("listOpportunityRadar", "List deduplicated Federal and SLED RFI/RFP opportunities with fit scores and deadline alerts", "proposals:read", "Proposals", OPPRAD.COLS_OPPORTUNITY_RADAR,
                                             desc="Returns organization-scoped Federal (SAM.gov, USAspending) and SLED (open-data, RSS, CSV, BYOK aggregator) RFI/RFP opportunities with automated deterministic fit scores, deadline alert buckets, incumbent/recompete metadata, and summary KPIs."),
    ("POST", "/api/v1/opportunity-radar"): dict(id="ingestOpportunityRadar", kind="create", summary="Ingest or deduplicate a Federal or SLED RFI/RFP opportunity into Opportunity Radar", scope="proposals:write", tag="Proposals",
                                                model="OpportunityRadarIngestIn", cols=OPPRAD.COLS_OPPORTUNITY_RADAR,
                                                desc="Ingests and deduplicates an org-scoped Federal or SLED RFI/RFP opportunity, automatically evaluating fit score against active watchlists. Supports Idempotency-Key. Bid/no-bid governance decisions remain human-in-UI."),
    ("GET", "/api/v1/opportunity-radar/watchlists"): _P("listOpportunityWatchlists", "List saved NAICS, keyword, agency, and state opportunity watchlists", "proposals:read", "Proposals", OPPRAD.COLS_OPPORTUNITY_WATCHLISTS,
                                                        desc="Returns organization-scoped saved opportunity watchlists used for automated deterministic fit scoring."),
    ("POST", "/api/v1/opportunity-radar/watchlists"): dict(id="createOpportunityWatchlist", kind="create", summary="Create a saved NAICS, keyword, and state watchlist and rescore the radar feed", scope="proposals:write", tag="Proposals",
                                                           model="OpportunityWatchlistIn", cols=OPPRAD.COLS_OPPORTUNITY_WATCHLISTS,
                                                           desc="Creates an org-scoped opportunity watchlist (NAICS, PSC, keywords, states, agencies, set-asides, value bounds) and automatically rescores existing radar opportunities."),
    ("GET", "/api/v1/cmdb/search"): _I("cmdbDeepSearch", "Unified CMDB 360-degree deep search across 10 tenant-scoped categories with secret-redacted config snippets", "assets:read", "Assets", [("query", "str"), ("category", "str"), ("total", "int"), ("counts", "dict"), ("results", "dict")]),
    ("POST", "/api/v1/opportunity-radar/sync-usaspending"): dict(id="syncOpportunityRadarUsaSpending", kind="create", summary="Sync federal contract awards and incumbent recompete intelligence from USAspending.gov v2", scope="proposals:write", tag="Proposals", model="UsaSpendingSyncIn", cols=OPPRAD.COLS_OPPORTUNITY_RADAR),
    ("POST", "/api/v1/opportunity-radar/sync-gsa-calc"): dict(id="syncOpportunityRadarGsaCalc", kind="create", summary="Sync GSA CALC+ v3 MAS ceiling labor rates for Price-to-Win (PTW) and BOE benchmarking", scope="proposals:write", tag="Proposals", model="GsaCalcSyncIn", cols=COLS_GSA_CALC),
    ("GET", "/api/v1/opportunity-radar/gsa-calc"): _P("listGsaCalcRates", "List cached GSA CALC+ v3 federal ceiling labor rates", "proposals:read", "Business", COLS_GSA_CALC,
                                                      "Returns org-scoped cached GSA MAS labor category ceiling rates for proposal pricing and Price-to-Win analysis."),
    ("POST", "/api/v1/opportunity-radar/sync-federal-register"): dict(id="syncFederalRegisterRules", kind="create", summary="Opt-in live sync of FAR/DFARS/CMMC/NIST regulatory rule alerts from Federal Register API", scope="proposals:write", tag="Proposals", model="FederalRegisterSyncIn", cols=OPPRAD.COLS_OPPORTUNITY_RADAR),
    ("POST", "/api/v1/opportunity-radar/sync-grants-gov"): dict(id="syncGrantsGovOpportunities", kind="create", summary="Opt-in live sync of federal grant opportunities from Grants.gov search2 API", scope="proposals:write", tag="Proposals", model="GrantsGovSyncIn", cols=OPPRAD.COLS_OPPORTUNITY_RADAR),
    ("POST", "/api/v1/opportunity-radar/{item_id}/promote"): dict(id="promoteOpportunityToCapture", kind="create", summary="Promote a radar opportunity in 1 click into BD Capture, RFP Shred, Proposal Library, and Pricing/BOE", scope="proposals:write", tag="Proposals",
                                                                  model="OpportunityPromoteIn", cols=OPPRAD.COLS_OPPORTUNITY_RADAR,
                                                                  desc="Idempotently promotes an org-scoped opportunity radar item into bd_opps, bd_capture_plan, bd_documents (RFP Shred), Proposal Library matches, and draft price_models."),
    ("GET", "/api/v1/compliance/pia-register"): _P("listPiaRegister", "List Privacy Impact Assessments, regulated data inventory, and NIST PT-2/RA-8 summary", "compliance:read", "Compliance", PIAREG.COLS_PIA_REGISTER,
                                                   desc="Returns organization-scoped Privacy Impact Assessments (PIAs) and PII/PHI/CUI/FTI/PCI data inventory records with annual review expiry buckets (overdue, due_30d, due_90d, current), automatic encryption gap detection, POA&M links, Evidence Vault artifact links, and a summary rollup. Filter with org_id, status, review_bucket, data_class, risk_level, encryption_gap, and q."),
    ("POST", "/api/v1/compliance/pia-register"): dict(id="createPiaRecord", kind="create", summary="Create a Privacy Impact Assessment and regulated data inventory record", scope="compliance:write", tag="Compliance",
                                                      model="PiaRecordCreateIn", cols=PIAREG.COLS_PIA_REGISTER,
                                                      desc="Creates an org-scoped Privacy Impact Assessment (draft or in_review) mapping regulated data classes (CUI, FTI, PCI, PHI, PII), retention, encryption posture, and annual review due date. Final approval, rejection, or retirement remains human-in-UI with strict separation of duties. Supports Idempotency-Key."),
    ("GET", "/api/v1/compliance/risk-waivers"): _P("listRiskWaivers", "List policy exceptions, risk waivers, and NIST PM-9/CA-5 summary", "compliance:read", "Compliance", RWAIV.COLS_RISK_WAIVERS,
                                                   desc="Returns organization-scoped policy exceptions and risk waivers with mandatory compensating controls, hard expiration buckets (expired, expiring_14d, expiring_30d, active), POA&M links, Evidence Vault artifact links, and a summary rollup. Filter with org_id, status, expiry_bucket, severity, and q."),
    ("POST", "/api/v1/compliance/risk-waivers"): dict(id="createRiskWaiver", kind="create", summary="Create a pending policy exception or risk waiver request", scope="compliance:write", tag="Compliance",
                                                      model="RiskWaiverCreateIn", cols=RWAIV.COLS_RISK_WAIVERS,
                                                      desc="Creates an org-scoped pending policy exception / risk waiver request enforcing mandatory compensating control documentation and hard expiration date (YYYY-MM-DD). Final approval, rejection, or revocation remains human-in-UI with strict separation of duties. Supports Idempotency-Key."),
    ("GET", "/api/v1/compliance/vendor-risk"): _P("listComplianceVendorRisk", "List third-party vendor risk & TPRM register entries (NIST SR-6 / SA-9)", "compliance:read", "Compliance", VRISK.COLS_VENDOR_RISK,
                                                  desc="Returns organization-scoped third-party vendor security profiles and attestation expiry classifications (expired, expiring_30d, expiring_90d, missing_attestation, current), data sensitivity tags (PII, PHI, CUI, FTI), ConMon POA&M linkage, latest TPRM review / SR-6 & SA-9 evidence digest, and summary rollup. Filter with bucket, criticality, sensitivity, attestation_type, org_id, and q."),
    ("POST", "/api/v1/compliance/vendor-risk"): dict(id="createComplianceVendorRisk", kind="create", summary="Create a third-party vendor risk profile with optional initial attestation", scope="compliance:write", tag="Compliance",
                                                     model="VendorRiskCreateIn", cols=VRISK.COLS_VENDOR_RISK,
                                                     desc="Creates an org-scoped third-party vendor risk profile (criticality tier, data sensitivity, owner, contract reference, cadence) and optional initial security attestation. Supports Idempotency-Key for safe retries."),
    ("POST", "/api/v1/network/remediation-plan"): dict(id="generateFirewallRemediationPlan", kind="create", summary="Generate vendor-native firewall remediation and rollback CLI/API plan", scope="compliance:read", tag="Firewall", model="RemediationPlanIn", cols=FWREM.COLS_REMEDIATION_PLAN, desc="Turns N-07 firewall rule-hygiene or netcfg_secdiff drift findings into change-request-ready remediation, verification, and atomic rollback plans across all 8 network platforms (F5 BIG-IP, FortiGate, Cisco IOS-XE, Juniper Junos, MikroTik RouterOS, Palo Alto PAN-OS, pfSense, and VyOS)."),
    ("POST", "/api/v1/network/remediation-plan/pack"): dict(id="exportFirewallRemediationPack", kind="doc", media_type="application/zip", summary="Download deterministic SHA-256 verified Firewall CAB Remediation Pack (.zip)", scope="compliance:read", tag="Firewall", model="RemediationPlanIn", desc="Generates a deterministic ZIP bundle containing README-CAB.md, plan.json, 01-precheck.txt, 02-apply.txt, 03-verify.txt, 04-rollback.txt, and SHA256SUMS.txt across all 8 network platforms."),
    ("GET", "/api/v1/network/remediation-plan/samples"): _O("listFirewallRemediationSamples", "Return RFC 5737 sample firewall configurations for all 8 supported platforms", "compliance:read", "Firewall", desc="Returns deterministic RFC 5737 sample configurations across F5 BIG-IP, FortiGate, Cisco IOS-XE, Juniper Junos, MikroTik RouterOS, Palo Alto PAN-OS, pfSense, and VyOS for 1-click demos and testing."),
    ("GET", "/api/v1/network/intel/rpki"): _I("checkNetworkRpki", "Validate BGP ASN and prefix against RPKI ROAs (RIPEstat)", "compliance:read", "Firewall", NINT.COLS_RPKI, desc="Offline-first SQLite-cached RPKI ROA validation with opt-in live lookup against RIPEstat (stat.ripe.net)."),
    ("GET", "/api/v1/network/intel/cloud-match"): _I("matchCloudEgressPrefix", "Match IP or CIDR against official AWS, Google Cloud, and Cloudflare prefix feeds", "compliance:read", "Firewall", NINT.COLS_CLOUD_MATCH, desc="Offline-first SQLite-cached cloud egress prefix matcher with opt-in live sync against official AWS, Google Cloud, and Cloudflare JSON feeds."),
    ("GET", "/api/v1/network/intel/rdap"): _I("lookupNetworkRdapIp", "Look up authoritative RIR IP ownership via RDAP", "compliance:read", "Firewall", NINT.COLS_RDAP, desc="Offline-first SQLite-cached RDAP IP ownership lookup with opt-in live query against rdap.org."),
    ("GET", "/api/v1/network/intel/asn"): _I("lookupNetworkAsn", "Look up BGP ASN holder and announced prefixes via RIPEstat", "compliance:read", "Firewall", NINT.COLS_ASN, desc="Offline-first SQLite-cached BGP ASN overview and announced prefix count via RIPEstat (stat.ripe.net)."),
    ("GET", "/api/v1/network/intel/peeringdb"): _I("lookupNetworkPeeringDb", "Look up PeeringDB ASN, IXP presence, and peering policy", "compliance:read", "Firewall", NINT.COLS_PEERINGDB, desc="Offline-first SQLite-cached PeeringDB ASN/IXP profile with opt-in live query against www.peeringdb.com."),
    ("GET", "/api/v1/network/intel/urlscan"): _I("lookupNetworkUrlscanDomain", "Query zero-key urlscan.io public domain sightings, observed IPs, and ASNs", "compliance:read", "Firewall", NINT.COLS_URLSCAN, desc="Offline-first SQLite-cached zero-key urlscan.io public search (?domain=example.com&size=5&live=true) returning total sightings, recent scan URLs, observed IPs, and ASNs."),
    ("GET", "/api/v1/network/intel/mitre-attack"): _I("getNetworkMitreAttackMatrix", "Evaluate MITRE ATT&CK network/perimeter defense coverage with opt-in STIX 2.1 catalog sync", "compliance:read", "Firewall", NINT.COLS_MITRE_ATTACK, desc="Offline-first MITRE ATT&CK Enterprise network/perimeter coverage matrix (?tactic=&live=true) mapping MMIT firewall, EDL, and perimeter telemetry to ATT&CK techniques with zero-key STIX 2.1 index sync."),
    ("GET", "/api/v1/network/intel/bgp-origin-audit"): _I("auditNetworkBgpOrigin", "Run 1-click BGP Route-Hijack & MANRS / NIST SP 800-189 origin audit", "compliance:read", "Firewall", NINT.COLS_BGP_ORIGIN_AUDIT, desc="Offline-first SQLite-cached 1-click BGP routing security scorecard (?asn=AS13335&prefix=1.1.1.0/24&live=true) orchestrating RPKI ROA validation, RIPEstat ASN overview, PeeringDB IXP profile, and cloud prefix attribution."),
    ("GET", "/api/v1/network/intel/summary"): _I("getNetworkIntelSummary", "Executive rollup of all cached Network & Cyber Intelligence posture metrics", "compliance:read", "Firewall", NINT.COLS_INTEL_SUMMARY, desc="Single-call executive JSON summary of cached cloud prefixes, IOCs, perimeter federal-readiness, BGP MANRS readiness, and MITRE ATT&CK network defense coverage."),
    ("GET", "/api/v1/network/intel/perimeter-audit"): _I("auditNetworkExternalPerimeter", "Run 1-click unified external perimeter audit (CISA BOD 18-01 + NIST SP 800-52 Rev 2 + OWASP + Cloud Edge)", "compliance:read", "Firewall", NINT.COLS_PERIMETER_AUDIT, desc="Offline-first SQLite-cached 1-click executive perimeter scorecard (?domain=example.com&live=true) combining DNSSEC/CAA/SPF/DMARC, TLS/cipher/cert, HTTPS security headers, and cloud edge attribution."),
    ("GET", "/api/v1/network/intel/perimeter-scoreboard"): _I("getNetworkPerimeterScoreboard", "Rank all cached external domains worst-first with fleet federal-readiness KPIs", "compliance:read", "Firewall", NINT.COLS_PERIMETER_SCOREBOARD, desc="Offline-first executive scoreboard of all cached external perimeter audits ranked worst-first with fleet average score/grade, BOD 18-01 / NIST 800-52 / OWASP pass counts, and priority remediations."),
    ("POST", "/api/v1/network/intel/perimeter-batch"): _I("auditNetworkPerimeterBatch", "Run batch external perimeter audit across up to 10 domains", "compliance:read", "Firewall", NINT.COLS_PERIMETER_SCOREBOARD, desc="Audits up to 10 comma-separated external domains (?domains=example.com,api.example.org&live=false) and returns a ranked fleet perimeter scoreboard."),
    ("GET", "/api/v1/network/intel/tls-audit"): _I("auditNetworkTlsEndpoint", "Audit TLS protocol version, cipher suite, and certificate chain against NIST SP 800-52 Rev 2", "compliance:read", "Firewall", NINT.COLS_TLS_AUDIT, desc="Offline-first SQLite-cached TLS/cipher/certificate grader (?host=example.com&port=443&live=true) returning 0-100 score, A-F grade, and NIST SP 800-52 Rev 2 compliance."),
    ("GET", "/api/v1/network/intel/http-headers"): _I("auditNetworkHttpHeaders", "Audit HTTPS security headers against OWASP baseline (HSTS, CSP, XFO, XCTO, Referrer, Permissions)", "compliance:read", "Firewall", NINT.COLS_HTTP_HEADERS, desc="Offline-first SQLite-cached HTTPS security header grader (?host=example.com&live=true) returning 0-100 score, A-F grade, and OWASP baseline compliance."),
    ("GET", "/api/v1/network/intel/domain-posture"): _I("checkNetworkDomainPosture", "Evaluate domain and email security posture (DNSSEC, CAA, SPF, DMARC, MTA-STS, CISA BOD 18-01)", "compliance:read", "Firewall", NINT.COLS_DOMAIN_POSTURE, desc="Offline-first SQLite-cached DNS-over-HTTPS security posture check (?domain=example.com&live=true) validating DNSSEC, CAA, MX, SPF, DMARC, MTA-STS, and CISA BOD 18-01 compliance."),
    ("GET", "/api/v1/network/intel/github-release"): _I("lookupNetworkGithubRelease", "Look up latest GitHub Public Release and compare installed firmware/software version", "compliance:read", "Firewall", NINT.COLS_GITHUB_RELEASE, desc="Offline-first SQLite-cached zero-key GitHub Public Releases API tracker (?repo=netbox-community/netbox&current_version=v4.7.0&live=true) with semver drift classification (up_to_date, upgrade_available, ahead, unknown)."),
    ("POST", "/api/v1/network/intel/ioc-sync"): _I("syncNetworkIntelIocs", "Sync abuse.ch ThreatFox and URLhaus IOC feeds into local SQLite cache", "compliance:read", "Firewall", NINT.COLS_IOC_SYNC, desc="Opt-in live sync of abuse.ch ThreatFox and URLhaus IOC feeds using ABUSECH_AUTH_KEY over strict static HTTPS allow-list."),
    ("POST", "/api/v1/network/intel/public-blocklist-sync"): _I("syncNetworkPublicBlocklists", "Sync zero-key public firewall blocklists (Spamhaus DROP, Tor Exits, Emerging Threats, CINSscore) into EDL cache", "compliance:read", "Firewall", NINT.COLS_PUBLIC_BLOCKLIST_SYNC, desc="Opt-in zero-key live sync of Spamhaus DROP, Tor Bulk Exit List, Emerging Threats Compromised IPs, and CINSscore Badguys (?feed=all&limit=250) feeding the 6-vendor Firewall EDL generator."),
    ("GET", "/api/v1/network/intel/edl"): dict(id="exportNetworkIntelEdl", kind="doc", media_type="text/plain", summary="Export vendor-native Firewall External Dynamic List (EDL) or CLI blocklist", scope="compliance:read", tag="Firewall", desc="Exports cached IOC indicators as plain-text PAN-OS EDL, FortiGate External Threat Feed, pfBlockerNG list, MikroTik address-list, VyOS address-group, or Cisco IOS-XE object-group."),
    ("GET", "/api/v1/network/intel/cloud-edl"): dict(id="exportNetworkCloudEgressEdl", kind="doc", media_type="text/plain", summary="Export vendor-native Official Cloud Egress Allowlist EDL (AWS, GCP, Cloudflare, GitHub)", scope="compliance:read", tag="Firewall", desc="Exports cached official cloud provider IP ranges (?provider=aws|gcp|cloudflare|github&service=&ip_version=4&fmt=panos) as plain-text PAN-OS EDL, FortiGate External Threat Feed, pfBlockerNG list, MikroTik address-list, VyOS network-group, or Cisco IOS-XE object-group."),
    ("GET", "/api/v1/network/intel/ipinfo"): _I("lookupNetworkIpinfo", "Look up IP geolocation, ASN, and anycast status via IPinfo", "compliance:read", "Firewall", NINT.COLS_IPINFO, desc="Offline-first SQLite-cached IP geolocation, ASN, and anycast enrichment via IPinfo (uses IPINFO_API_TOKEN env var when set)."),
    ("POST", "/api/v1/network/policy-diff"): dict(id="runNetworkPolicyDiff", kind="create", summary="Run a firewall policy diff and pre-flight change impact simulation", scope="compliance:write", tag="Firewall",
                                                  model="PolicyDiffIn", cols=PDIFF.COLS_POLICY_DIFF,
                                                  desc="Compares a baseline and candidate firewall configuration (pasted PAN-OS, FortiGate, Juniper Junos, pfSense, or Cisco FTD configs, or two stored cfg_versions of an org-scoped firewall asset) and reports added/removed/modified rules, newly exposed internet/admin ports, newly introduced and resolved N-07 rule-hygiene regressions, deterministic risk delta, and pre-flight verdict (pass|warn|block). Supports Idempotency-Key."),
    ("GET", "/api/v1/evidence/artifacts"): _P("listEvidenceArtifacts", "List evidence vault artifacts", "compliance:read", "Compliance", EA.COLS_ARTIFACTS,
                                              desc="List tenant-scoped evidence vault artifacts with SHA-256 digests and offline OCR/text extraction status."),
    ("GET", "/api/v1/evidence/artifacts/{aid}"): dict(id="getEvidenceArtifact", kind="object", summary="Get one evidence vault artifact with links and extracted text", scope="compliance:read", tag="Compliance",
                                                      desc="Returns artifact metadata, SHA-256 digest, extracted text, and linked controls."),
    ("POST", "/api/v1/evidence/artifacts/{aid}/verify"): dict(id="verifyEvidenceArtifact", kind="create", summary="Verify SHA-256 integrity of a stored evidence artifact", scope="compliance:read", tag="Compliance", model="ArtifactVerifyIn", cols=(),
                                                              desc="Re-hashes the stored evidence file on disk and compares against the recorded SHA-256 digest."),
    ("GET", "/api/v1/evidence/class-c"): _P("listClassCCaptures", "List guided manual evidence capture items", "compliance:read", "Compliance", EA.COLS_CLASS_C,
                                            desc="List guided manual-control evidence capture workflows with computed Current, Due Soon, and Overdue status."),
    ("POST", "/api/v1/evidence/class-c"): dict(id="createClassCCapture", kind="create", summary="Create a guided manual evidence capture item", scope="compliance:write", tag="Compliance", model="ClassCCreateIn", cols=EA.COLS_CLASS_C,
                                               desc="Creates a tenant-scoped manual-control capture workflow with checklist, owner, and review cadence."),
    ("GET", "/api/v1/evidence/class-c/reminders"): _P("listClassCReminders", "List Due Soon and Overdue manual evidence renewal reminders", "compliance:read", "Compliance", EA.COLS_CLASS_C,
                                                      desc="Returns manual-control capture items whose renewal status is Overdue or Due Soon, sorted by next_due_ts."),
    ("GET", "/api/v1/oscal/diffs"): _P("listOscalDiffs", "List saved OSCAL assessment-results diffs", "compliance:read", "Compliance", EA.COLS_OSCAL_DIFFS,
                                       desc="List saved OSCAL assessment-results control diff summaries for allowed organizations."),
    ("POST", "/api/v1/oscal/diffs"): dict(id="createOscalDiff", kind="create", summary="Compare two OSCAL assessment-results JSON documents", scope="compliance:write", tag="Compliance", model="OscalDiffIn", cols=EA.COLS_OSCAL_DIFFS,
                                          desc="Computes and stores a deterministic control-by-control diff (newly passing, regressions, unchanged, added, removed)."),
    ("GET", "/api/v1/oscal/diffs/{did}"): dict(id="getOscalDiff", kind="object", summary="Get one saved OSCAL assessment-results diff with all control rows", scope="compliance:read", tag="Compliance",
                                               desc="Returns summary deltas and control-by-control diff buckets for a saved OSCAL assessment-results comparison."),
    ("GET", "/api/v1/pathtrace"): _P("listPathTraces", "List saved application path traces", "assets:read", "Path Tracing", PT.COLS_TRACES,
                                     desc="Lists tenant-scoped saved end-to-end application path traces with verdict, SPOF count, and HA status."),
    ("GET", "/api/v1/pathtrace/{tid}"): dict(id="getPathTrace", kind="object", summary="Get one saved path trace with all hops", scope="assets:read", tag="Path Tracing",
                                             desc="Returns one tenant-scoped path trace including ordered DNS, firewall, load balancer, host, and listener hops."),
    ("POST", "/api/v1/pathtrace/run"): dict(id="runPathTrace", kind="create", summary="Run an offline application path trace simulation", scope="assets:read", tag="Path Tracing", model="PathTraceRunIn", cols=PT.COLS_TRACES,
                                            desc="Read-only offline simulation over cached DNS, firewall, load balancer, and host snapshots (uses documentation IPs such as 198.51.100.10/32 -> 203.0.113.20). Set save=true to store the trace."),
    ("POST", "/api/v1/pathtrace/{tid}/link-service"): dict(id="linkPathTraceToServiceMap", kind="create", summary="Link traced hops into the service dependency map", scope="assets:write", tag="Path Tracing", model="PathTraceLinkIn", cols=PT.COLS_LINK,
                                                           desc="Creates or updates service dependency edges between consecutive asset hops with SPOF/HA redundancy metadata."),
    ("GET", "/api/v1/intel/awards"): _P("listIntelAwards", "List market intelligence awards", "intel:read", "Market Intelligence", INT.COLS_AWARDS,
                                        desc="Lists tenant-scoped awards imported from USAspending, SAM Contract Awards, or offline CSV/JSON."),
    ("GET", "/api/v1/intel/recompetes"): _P("listIntelRecompetes", "List expiring recompete awards", "intel:read", "Market Intelligence", INT.COLS_AWARDS,
                                            desc="Lists awards expiring within the requested recompete horizon (default 24 months), sorted soonest first."),
    ("POST", "/api/v1/intel/awards/import"): dict(id="importIntelAwards", kind="create", summary="Import normalized awards into market intelligence", scope="intel:write", tag="Market Intelligence",
                                                  model="IntelAwardsImportIn", cols=INT.COLS_IMPORT_RESULT,
                                                  desc="Upserts one or more normalized award records into tenant-scoped market intelligence. Requires Idempotency-Key."),
    ("GET", "/api/v1/intel/entities/{uei}"): _I("getIntelEntity", "Get entity profile and advisory exclusion status", "intel:read", "Market Intelligence", INT.COLS_ENTITY,
                                                desc="Returns cached SAM.gov registration metadata, advisory exclusion status, and award totals for a UEI."),
    ("GET", "/api/v1/intel/watch"): _P("listIntelWatch", "List market intelligence watchlist entries", "intel:read", "Market Intelligence", INT.COLS_WATCH,
                                       desc="Lists watched competitors, teaming partners, and agencies for this organization."),
    ("GET", "/api/v1/intel/edgar"): dict(id="getIntelEdgar", kind="object", summary="Get cached or live SEC EDGAR 10-K/10-Q/8-K company filings by ticker", scope="intel:read", tag="Market Intelligence",
                                         desc="Resolves ticker to CIK via www.sec.gov and fetches recent 10-K/10-Q/8-K filings from data.sec.gov (pass ticker= & refresh=1)."),
    ("GET", "/api/v1/intel/agencies"): dict(id="getIntelAgencies", kind="object", summary="Get federal toptier agency budget authority & outlays from USAspending.gov", scope="intel:read", tag="Market Intelligence",
                                            desc="Returns cached or live-synced federal agency budget authority and outlay rollups from api.usaspending.gov (pass q= & refresh=1)."),
    ("GET", "/api/v1/intel/fx-rates"): dict(id="getIntelFxRates", kind="object", summary="Get US Treasury Fiscal Data FX rates of exchange & FMS currency conversion", scope="intel:read", tag="Market Intelligence",
                                            desc="Returns official US Treasury rates of exchange for international/FMS contract pricing with optional amount_usd conversion (pass country=, currency=, amount_usd=, refresh=1)."),
    ("POST", "/api/v1/intel/watch"): dict(id="createIntelWatch", kind="create", summary="Add competitor, partner, or agency to watchlist", scope="intel:write", tag="Market Intelligence",
                                          model="IntelWatchIn", cols=INT.COLS_WATCH,
                                          desc="Adds or updates a competitor, teaming partner, or agency on the market intelligence watchlist. Requires Idempotency-Key."),
    ("GET", "/api/v1/exec/summary"): dict(id="getExecSummary", kind="object", summary="Get executive dashboard KPI summary", scope="exec:read", tag="Executive",
                                          desc="Tenant-scoped executive summary covering weighted pipeline, book-to-bill, funded/unfunded backlog, revenue run-rate, planning margin, department utilization, compliance posture, risks, service health, budget rollup, and 4-quarter trend."),
    ("GET", "/api/v1/exec/personas/{persona}"): dict(id="getPersonaDashboard", kind="object", summary="Get live role-tailored persona dashboard tiles", scope="exec:read", tag="Executive",
                                                     desc="Returns clickable tiles with live counts and pin/hide preferences for the requested staff persona."),
    ("GET", "/api/v1/exec/tile-prefs"): _P("listExecTilePrefs", "List saved persona tile preferences", "exec:read", "Executive", EXD.COLS_TILE_PREFS,
                                           desc="List tenant-scoped user pin/hide preferences for persona dashboard tiles."),
    ("POST", "/api/v1/exec/tile-prefs"): dict(id="saveExecTilePref", kind="create", summary="Save a persona tile pin/hide preference", scope="exec:write", tag="Executive",
                                              model="TilePrefIn", cols=EXD.COLS_TILE_PREFS, desc="Pin or hide a tile for a persona. Supports Idempotency-Key."),
    ("GET", "/api/v1/exec/board-packs"): _P("listExecBoardPacks", "List quarterly executive board pack snapshots", "exec:read", "Executive", EXD.COLS_BOARD_PACKS,
                                            desc="List tenant-scoped immutable executive board pack snapshots with SHA-256 digests."),
    ("POST", "/api/v1/exec/board-packs"): dict(id="createExecBoardPack", kind="create", summary="Create a quarterly executive board pack snapshot", scope="exec:write", tag="Executive",
                                               model="BoardPackCreateIn", cols=EXD.COLS_BOARD_PACKS, desc="Capture an immutable SHA-256 verified executive board pack snapshot. Supports Idempotency-Key."),
    ("GET", "/api/v1/exec/board-packs/{pack_id}"): dict(id="getExecBoardPack", kind="object", summary="Get one executive board pack snapshot with full payload", scope="exec:read", tag="Executive",
                                                        desc="Returns board pack metadata, SHA-256 digest, and the canonical KPI payload."),
    ("GET", "/api/v1/exec/roi/presets"): dict(id="getExecRoiPresets", kind="object", summary="Get Enterprise ROI & TCO buyer archetypes and 14 consolidated tool categories", scope="exec:read", tag="Executive",
                                              desc="Returns the 3 buyer archetype presets with computed 3-year TCO/ROI metrics and the 14 tool-consolidation categories."),
    ("GET", "/api/v1/exec/roi/scenarios"): _P("listExecRoiScenarios", "List saved Enterprise ROI & TCO scenarios", "exec:read", "Executive", EXD.COLS_ROI_SCENARIOS,
                                              desc="List tenant-scoped saved tool-consolidation ROI and 3-year TCO scenarios."),
    ("POST", "/api/v1/exec/roi/scenarios"): dict(id="createExecRoiScenario", kind="create", summary="Model and save an Enterprise ROI & TCO scenario", scope="exec:write", tag="Executive",
                                                 model="RoiScenarioCreateIn", cols=EXD.COLS_ROI_SCENARIOS, desc="Compute and save a tenant-scoped tool-consolidation ROI & 3-year TCO scenario. Supports Idempotency-Key."),
    ("GET", "/api/v1/proposals/{oid}/requirements"): _P("listProposalRequirements", "List proposal compliance matrix requirements", "proposals:read", "Proposals", RFP.COLS_REQS,
                                                        desc="Lists tenant-scoped shredded and manually added RFP requirements for an opportunity."),
    ("POST", "/api/v1/proposals/{oid}/shred"): dict(id="shredProposalRfp", kind="create", summary="Shred RFP or amendment text into requirements", scope="proposals:write", tag="Proposals",
                                                    model="ShredRequestIn", cols=RFP.COLS_SHRED_RESULT,
                                                    desc="Deterministically extracts Sections C/L/M/H/K requirements (skipping TOC) or diffs an amendment against prior requirements. Requires Idempotency-Key."),
    ("POST", "/api/v1/proposals/{oid}/requirements"): dict(id="createProposalRequirement", kind="create", summary="Add a compliance matrix requirement", scope="proposals:write", tag="Proposals",
                                                           model="RequirementCreateIn", cols=RFP.COLS_REQS,
                                                           desc="Adds a requirement row to the opportunity compliance matrix. Requires Idempotency-Key."),
    ("GET", "/api/v1/proposals/{oid}/outline"): _P("listProposalOutline", "List proposal outline sections", "proposals:read", "Proposals", RFP.COLS_OUTLINE,
                                                   desc="Lists proposal volumes, outline sections, page limits, owners, writers, and drafting statuses."),
    ("POST", "/api/v1/proposals/{oid}/outline"): dict(id="createProposalOutline", kind="create", summary="Create a proposal outline section", scope="proposals:write", tag="Proposals",
                                                      model="OutlineCreateIn", cols=RFP.COLS_OUTLINE,
                                                      desc="Adds a section to the proposal outline. Requires Idempotency-Key."),
    ("GET", "/api/v1/proposals/{oid}/reviews"): _P("listProposalReviews", "List color-team proposal reviews", "proposals:read", "Proposals", RFP.COLS_REVIEWS,
                                                   desc="Lists Blue, Pink, Red, Gold, and White glove reviews with open Must-fix comment counts."),
    ("POST", "/api/v1/proposals/{oid}/reviews"): dict(id="createProposalReview", kind="create", summary="Schedule a color-team proposal review", scope="proposals:write", tag="Proposals",
                                                      model="ReviewCreateIn", cols=RFP.COLS_REVIEWS,
                                                      desc="Schedules a color-team review and assigns scoped reviewers. Requires Idempotency-Key."),
    ("GET", "/api/v1/proposals/{oid}/readiness"): _I("getProposalReadiness", "Get proposal readiness and compliance gap rollup", "proposals:read", "Proposals", RFP.COLS_READINESS,
                                                     desc="Returns compliance percentage, gap counts, outline progress, open Must-fix blockers, and G4 readiness."),
    ("GET", "/api/v1/library/items"): _P("listLibraryItems", "List proposal content library items", "library:read", "Proposal Content Library", PCL.COLS_LIB_ITEMS,
                                         desc="Lists tenant-scoped reusable boilerplate, questionnaire answers, and proposal narratives."),
    ("POST", "/api/v1/library/items"): dict(id="createLibraryItem", kind="create", summary="Create a proposal content library item", scope="library:write", tag="Proposal Content Library",
                                            model="LibItemIn", cols=PCL.COLS_LIB_ITEMS,
                                            desc="Creates a versioned content library item in Draft status. Requires Idempotency-Key."),
    ("GET", "/api/v1/library/items/{iid}"): _I("getLibraryItem", "Get a proposal content library item with version history", "library:read", "Proposal Content Library", PCL.COLS_LIB_ITEMS,
                                               desc="Returns a library item, its tags, markdown body, and append-only version history."),
    ("GET", "/api/v1/library/past-performance"): _P("listPastPerformance", "Search past performance references", "library:read", "Proposal Content Library", PCL.COLS_PP_REFS,
                                                    desc="Searches tenant-scoped past performance references by NAICS, customer type, recency, and tags ranked by overlap."),
    ("POST", "/api/v1/library/past-performance"): dict(id="createPastPerformance", kind="create", summary="Create a past performance reference", scope="library:write", tag="Proposal Content Library",
                                                       model="PastPerfIn", cols=PCL.COLS_PP_REFS,
                                                       desc="Creates a past performance reference record. Requires Idempotency-Key."),
    ("GET", "/api/v1/library/lcat-match"): _P("matchLibraryLcat", "Run LCAT qualification match report", "library:read", "Proposal Content Library", PCL.COLS_LCAT_MATCH,
                                              desc="Evaluates staff resume profiles against LCAT experience, degree, and certification requirements."),
    ("GET", "/api/v1/library/key-personnel"): _P("listKeyPersonnel", "List proposed key personnel assignments", "library:read", "Proposal Content Library", PCL.COLS_KEY_PERSONNEL,
                                                 desc="Lists tenant-scoped key personnel commitments across opportunities and contracts."),
    ("POST", "/api/v1/library/key-personnel"): dict(id="createKeyPersonnel", kind="create", summary="Assign key personnel to an opportunity", scope="library:write", tag="Proposal Content Library",
                                                    model="KeyPersonnelIn", cols=PCL.COLS_KEY_PERSONNEL,
                                                    desc="Assigns a person to a proposed key personnel role with allocation and dates. Requires Idempotency-Key."),
    ("GET", "/api/v1/pricing/rates"): _P("listPricingRates", "List wrap-rate sets (restricted)", "pricing:rates", "Pricing & Teaming", PRC.COLS_RATES,
                                         desc="Lists tenant-scoped wrap-rate sets (fringe, overhead, G&A, fee, escalation). Restricted to pricing:rates scope."),
    ("POST", "/api/v1/pricing/rates"): dict(id="createPricingRate", kind="create", summary="Create a wrap-rate set", scope="pricing:write", tag="Pricing & Teaming",
                                            model="RateSetIn", cols=PRC.COLS_RATES,
                                            desc="Creates a tenant-scoped wrap-rate set. Requires Idempotency-Key."),
    ("GET", "/api/v1/pricing/lcats"): _P("listPricingLcats", "List labor categories and CALC+ benchmarks (restricted)", "pricing:rates", "Pricing & Teaming", PRC.COLS_LCATS,
                                         desc="Lists tenant-scoped labor categories with direct rate bands and cached GSA CALC+ ceiling benchmarks."),
    ("POST", "/api/v1/pricing/lcats"): dict(id="createPricingLcat", kind="create", summary="Create a labor category", scope="pricing:write", tag="Pricing & Teaming",
                                            model="LcatIn", cols=PRC.COLS_LCATS,
                                            desc="Creates a tenant-scoped labor category. Requires Idempotency-Key."),
    ("POST", "/api/v1/pricing/lcats/{lid}/benchmark"): dict(id="benchmarkPricingLcat", kind="create", summary="Update LCAT ceiling-rate benchmark", scope="pricing:write", tag="Pricing & Teaming",
                                                            model="LcatBenchmarkIn", cols=[("id", "LCAT ID", "int"), ("benchmark_ts", "Benchmark timestamp")],
                                                            desc="Computes min/P25/median/P75/max from manual rates or opt-in GSA CALC+ lookup. Requires Idempotency-Key."),
    ("GET", "/api/v1/proposals/{oid}/price"): dict(id="getProposalPrice", kind="object", summary="Get proposal price rollup and BOE summary", scope="pricing:read", tag="Pricing & Teaming",
                                                   desc="Returns period totals, CLIN totals, ODCs, PTW comparison, and BOE lines. Includes rate columns only when token also carries pricing:rates."),
    ("GET", "/api/v1/proposals/win-loss"): _P("listWinLossDebriefs", "List Win/Loss & FAR 15.506 debrief records", "proposals:read", "Proposals", PROP.COLS_WIN_LOSS,
                                              desc="List Win/Loss & FAR 15.505/15.506 debriefing records for capture analytics."),
    ("POST", "/api/v1/proposals/win-loss"): dict(id="createWinLossDebrief", kind="create", summary="Record a Win/Loss & FAR 15.506 debrief", scope="proposals:write", tag="Proposals",
                                                 model="WinLossIn", cols=PROP.COLS_WIN_LOSS, desc="Create a Win/Loss debriefing record."),
    ("GET", "/api/v1/proposals/win-loss/summary"): dict(id="getWinLossSummary", kind="object", summary="Get Win/Loss win-rate, B&P ROI & root-cause summary", scope="proposals:read", tag="Proposals",
                                                        desc="Aggregated win-rate by count and dollar value, B&P ROI, average PTW delta, and root-cause breakdown."),
    ("GET", "/api/v1/pricing/per-diem"): dict(id="getGsaPerDiem", kind="object", summary="Get GSA Per Diem locality rate & FAR 31.205-46 Travel ODC estimate", scope="pricing:read", tag="Pricing",
                                              desc="Offline-first SQLite-cached GSA Per Diem v2 lookup (opt-in live sync to api.gsa.gov) with 75% first/last-day M&IE Travel ODC calculation."),
    ("GET", "/api/v1/pricing/escalation"): dict(id="getPricingEscalation", kind="object", summary="Get BLS CPI-U multi-year labor escalation & US federal holidays billable calendar", scope="pricing:read", tag="Pricing",
                                                desc="Offline-first SQLite-cached BLS CPI-U (api.bls.gov) & US Federal Holidays (date.nager.at) lookup with multi-year BOE escalation schedule and DCAA net billable hours."),
    ("GET", "/api/v1/pricing/treasury"): dict(id="getPricingTreasury", kind="object", summary="Get US Treasury average interest rates, CAS 414 FCCM & Prompt Payment Act estimate", scope="pricing:read", tag="Pricing",
                                              desc="Offline-first SQLite-cached US Treasury Fiscal Data API lookup with CAS 414 / FAR 31.205-10 FCCM and FAR 32.907 Prompt Payment Act calculations."),
    ("POST", "/api/v1/proposals/{oid}/price/labor"): dict(id="addProposalLabor", kind="create", summary="Add a priced labor line to a proposal", scope="pricing:write", tag="Pricing & Teaming",
                                                          model="LaborLineIn", cols=PRC.COLS_LABOR,
                                                          desc="Adds a WBS/CLIN labor line and computes exact Decimal loaded rate and extended total. Requires Idempotency-Key."),
    ("POST", "/api/v1/proposals/{oid}/price/odcs"): dict(id="addProposalOdc", kind="create", summary="Add an ODC line to a proposal", scope="pricing:write", tag="Pricing & Teaming",
                                                         model="OdcLineIn", cols=PRC.COLS_ODCS,
                                                         desc="Adds a Travel, Materials, Subcontract, License, or Other ODC line to the proposal price model. Requires Idempotency-Key."),
    ("GET", "/api/v1/teaming"): _P("listTeaming", "List teaming agreements and NDAs with exclusion status", "pricing:read", "Pricing & Teaming", PRC.COLS_TEAMING,
                                   desc="Lists tenant-scoped teaming agreements and NDAs enriched with SAM.gov exclusion flags and workshare compliance summary."),
    ("POST", "/api/v1/teaming"): dict(id="createTeaming", kind="create", summary="Create a teaming agreement or NDA", scope="pricing:write", tag="Pricing & Teaming",
                                      model="TeamingIn", cols=PRC.COLS_TEAMING,
                                      desc="Creates a tenant-scoped teaming agreement, NDA, or subcontract plan. Requires Idempotency-Key."),
    ("GET", "/api/v1/contracts/{kid}/evm"): _P("listContractEvm", "List ANSI/EIA-748 Earned Value Management periods for a contract", "compliance:read", "Contracts & EVM", KCON.COLS_EVM,
                                               desc="Returns paginated period-by-period Earned Value Management metrics (BAC, PV/BCWS, EV/BCWP, AC/ACWP, CV, SV, CPI, SPI, EAC, ETC, VAC, TCPI) for a contract."),
    ("POST", "/api/v1/contracts/{kid}/evm"): dict(id="recordContractEvm", kind="create", summary="Record or update an ANSI/EIA-748 EVM reporting period on a contract", scope="compliance:write", tag="Contracts & EVM",
                                                  model="ContractEvmIn", cols=KCON.COLS_EVM,
                                                  desc="Records or updates a monthly Earned Value Management reporting period (BAC, PV/BCWS, EV/BCWP, AC/ACWP) and returns computed CV, SV, CPI, SPI, EAC, ETC, VAC, and TCPI."),
    ("GET", "/api/v1/contracts/{kid}/transition"): _P("listContractTransition", "List Post-Award 30/60/90-day Transition-In milestones for a contract", "compliance:read", "Contracts & EVM", KCON.COLS_TRANSITION,
                                                      desc="Returns paginated post-award transition-in milestones (Day 1-30, Day 31-60, Day 61-90) for a contract."),
    ("POST", "/api/v1/contracts/{kid}/transition"): dict(id="createContractTransition", kind="create", summary="Add a transition-in milestone or seed the 10-step 30/60/90-day federal mobilization checklist", scope="compliance:write", tag="Contracts & EVM",
                                                         model="ContractTransitionIn", cols=KCON.COLS_TRANSITION,
                                                         desc="Creates a transition-in milestone on a contract, or pass seed_template=true to seed the standard 10-step Tier-1 federal 30/60/90-day mobilization checklist."),
    ("GET", "/api/v1/contracts/past-performance"): _P("listContractPastPerformance", "List Past Performance & CPARS reference citations", "compliance:read", "Contracts", KCON.COLS_PAST_PERF,
                                                    desc="List tenant-scoped Past Performance & CPARS citations for Proposal Volume III."),
    ("POST", "/api/v1/contracts/past-performance"): dict(id="createContractPastPerformance", kind="create", summary="Create a Past Performance & CPARS citation", scope="compliance:write", tag="Contracts",
                                                         model="ContractPastPerfIn", cols=KCON.COLS_PAST_PERF, desc="Add a Past Performance & CPARS reference citation."),
    ("GET", "/api/v1/contracts/federal-register"): dict(id="listFederalRegisterRules", kind="object", summary="Live Federal Register FAR/DFARS/CMMC regulatory rule-change watch", scope="compliance:read", tag="Contracts",
                                                        desc="Returns cached and optionally live-refreshed (?refresh=1&term=FAR+DFARS+CMMC) Federal Register proposed rules, final rules, and notices from www.federalregister.gov."),
    ("GET", "/api/v1/contracts/teaming-oci-audit"): dict(id="getTeamingOciAudit", kind="object", summary="Teaming agreement, FAR 52.219-14 50% workshare limit, SAM.gov exclusion, and FAR 9.5 OCI audit (JSON or Markdown)", scope="proposals:read", tag="Contracts",
                                                         desc="Audits active teaming agreements for valid 12-char SAM UEI, 90-day exclusion currency, executed signed_date, 60-day expiry warnings, FAR 52.219-14 subcontractor workshare <=50%, and FAR 9.5 exclusive-partner OCI overlap (?opp_id=&format=markdown)."),
    ("GET", "/api/v1/contracts/burn-runway-forecast"): dict(id="getBurnRunwayForecast", kind="object", summary="DCAA monthly CLIN burn-rate, funding runway (months) & FAR 52.232-22 Limitation-of-Funds exhaustion forecaster (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                            desc="Computes trailing monthly burn per CLIN from k_burn, remaining funding runway in months, and flags >=75% funded burn or <2.0 month CO notification triggers (?contract_id=&format=markdown)."),
    ("GET", "/api/v1/contracts/wrap-rate-pricing-audit"): dict(id="getWrapRatePricingAudit", kind="object", summary="DCAA indirect wrap-rate, labor margin & FAR 15.403-4 TINA pricing sanity auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits bd_pricing BOE lines for effective wrap/markup %, gross margin %, >45% ODC TINA risk, <5% labor margin erosion, and >25% BOE-vs-est_value drift (?opp_id=&format=markdown)."),
    ("GET", "/api/v1/contracts/gfp-property-audit"): dict(id="getGfpPropertyAudit", kind="object", summary="DFARS 252.245-7003 / FAR Part 45 Government-furnished property (GFP/CAP) accountability, IUID & DCMA PMSA readiness auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_gfp_property records for missing IUID on items >= $5,000, overdue annual physical inventory, unreported loss/theft/damage/destruction, missing custodian/location, and closeout plant-clearance disposition; returns PMSA score, grade, status and DFARS 252.242-7005 withholding exposure (?contract_id=&inventory_max_age_days=365&format=md)."),
    ("GET", "/api/v1/contracts/small-business-plan-audit"): dict(id="getSmallBusinessPlanAudit", kind="object", summary="FAR Part 19 / SBA small business subcontracting plan (ISR/SSR) & socioeconomic goal compliance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_sb_subcontracting_plans for SB/SDB/WOSB/HUBZone/SDVOSB goal variance, FAR 52.219-16 liquidated damages exposure without good faith effort, eSRS ISR/SSR timeliness (FAR 52.219-9(l)), and missing SBLO; returns compliance score, grade and CPARS small business rating forecast (?contract_id=&shortfall_warn_pct=2.0&format=md)."),
    ("GET", "/api/v1/contracts/labor-clearance-audit"): dict(id="getLaborClearanceAudit", kind="object", summary="FAR 52.222-41 SCA wage determination, NISPOM/DCSA security clearance (FCL/PCL) & key personnel compliance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_labor_clearance_roster for key personnel vacancies and unapproved substitutions, clearance level mismatches, expired or soon-expiring clearances, pending clearance pipeline bottlenecks and blocked revenue, and SCA base wage and H&W fringe underpayment against the DOL wage determination; returns labor compliance score, grade, DOL back-pay exposure, monthly blocked revenue, key personnel fill rate and clearance readiness (?contract_id=&clearance_warn_days=90&format=md)."),
    ("GET", "/api/v1/contracts/export-foci-audit"): dict(id="getExportFociAudit", kind="object", summary="ITAR / EAR export control (TCP), DFARS 252.204-7012 CUI/SPRS & DCSA FOCI compliance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_export_foci_controls for missing Technology Control Plans, unscreened foreign national access, expired or soon-expiring export licenses, CUI enclaves without FedRAMP Moderate equivalency, missing/low/stale SPRS scores, unverified DIBNet 72-hour reporting, unmitigated foreign ownership >= 5%, and overdue annual FOCI reviews; returns export/FOCI score, grade, DDTC/DCSA risk level, TCP and CUI enclave readiness and average SPRS score (?contract_id=&license_warn_days=90&sprs_min_score=80&format=md)."),
    ("GET", "/api/v1/contracts/cas-ics-audit"): dict(id="getCasIcsAudit", kind="object", summary="FAR Part 30 Cost Accounting Standards (CAS 401-420), DS-1 Disclosure Statement & FAR 52.216-7 DCAA incurred cost submission (ICS) readiness auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_cas_ics_filings for delinquent, rejected, past-due or soon-due incurred cost submissions, missing, inadequate or pending DS-1 disclosure statements on full CAS segments, open CAS noncompliance notices, CAS 405 unallowable costs not segregated, FAR 31.205-6 executive compensation ceiling breaches, provisional billing rate vs actual indirect rate variance (FAR 42.704), and open DCAA questioned costs; returns CAS/ICS score, grade, DCAA audit risk level, questioned and unallowable dollar totals, ICS on-time and DS-1 compliant percentages (?fiscal_year=&pbr_variance_warn_pct=3.0&format=md)."),
    ("GET", "/api/v1/contracts/ethics-mandatory-disclosure-audit"): dict(id="getEthicsMandatoryDisclosureAudit", kind="object", summary="FAR 52.203-13 contractor code of business ethics, OIG mandatory disclosure, anti-kickback & FAR 52.209-6 SAM suspension/debarment screening auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_ethics_compliance_controls by business unit for an outdated code of business ethics, unverified ethics hotline, annual ethics and False Claims Act training below 85% or below the target, credible evidence open without OIG disclosure, unrefunded significant overpayments, active SAM.gov exclusions, incomplete SAM screening, and missing anti-kickback or Byrd Anti-Lobbying certifications; returns ethics compliance score, grade, debarment risk level, portfolio training and SAM screening percentages, active exclusions and unrefunded overpayments (?business_unit=&training_min_pct=95&format=md)."),
    ("GET", "/api/v1/contracts/data-rights-ip-audit"): dict(id="getDataRightsIpAudit", kind="object", summary="FAR 52.227 / DFARS 252.227-7013 & 7014 intellectual property, technical data rights (GPR/LR/RR), pre-award assertions & SBIR data protection auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_ip_data_rights assets for missing DFARS 252.227-7017 pre-award assertions, unverified restrictive marking legends, missing private-expense development evidence, copyleft open-source license conflicts, open DFARS 252.227-7037 government rights challenges, and expired or soon-expiring SBIR data rights protection; returns IP protection score, grade, IP forfeiture risk level, portfolio value, IP value at risk, marking compliant and pre-award 7017 percentages (?contract_id=&sbir_warn_days=180&format=md)."),
    ("GET", "/api/v1/contracts/privacy-data-governance-audit"): dict(id="getPrivacyDataGovernanceAudit", kind="object", summary="Enterprise & GovCon privacy, data governance, PIA/SORN, GDPR/CCPA/HIPAA & cross-border data residency auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_privacy_data_systems against OMB M-03-22 privacy impact assessments, Privacy Act of 1974 system of records notices, NIST Privacy Framework 1.0 / SP 800-53 PT-2/PT-3/PM-25, HIPAA Privacy/Security Rule business associate agreements and PHI safeguards, GDPR Art. 30 records of processing and Art. 46 transfer mechanisms, CCPA/CPRA 45-day data subject request SLAs, data residency and retention / auto-purge rules; flags missing or expired PIAs, missing or pending SORNs, missing HIPAA BAAs, unapproved cross-border transfers, non-compliant residency, outdated RoPA, DSAR SLA breaches and retention or auto-purge gaps; returns per-system compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall portfolio score and prioritized remediation (?classification=CUI_PII|HIPAA_PHI|GDPR_SPECIAL|COMMERCIAL_PII|FEDERAL_SORN&status=PASS|WARN|FAIL|approved|expired|missing|pending|published|not_required&residency_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/ai-governance-rmf-audit"): dict(id="getAiGovernanceRmfAudit", kind="object", summary="Enterprise & GovCon AI governance, NIST AI RMF 1.0, OMB M-24-10 impact assessment, ISO/IEC 42001, CUI zero-data-retention, red-team & shadow-AI compliance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_ai_governance_systems for CUI or PII processed without zero data retention, unapproved shadow-AI deployments, missing AI impact assessments on safety-impacting, rights-impacting and high-impact systems, missing human-in-the-loop oversight, overdue adversarial red-team testing (older than 180 days), failed bias or drift evaluations, missing model cards / AI-BOM and contract AI use cases not registered in the OMB AI inventory; retired systems are skipped; returns score, grade, risk level, annual spend and AI impact assessment completion percentage (?contract_id=&risk_tier=SAFETY_IMPACTING|RIGHTS_IMPACTING|HIGH_IMPACT|LIMITED|MINIMAL&approval_status=APPROVED|CONDITIONAL|SHADOW_UNAPPROVED|RETIRED&format=md)."),
    ("GET", "/api/v1/contracts/vendor-tprm-soc2-audit"): dict(id="getVendorTprmSoc2Audit", kind="object", summary="Enterprise & GovCon vendor third-party risk management (TPRM), SOC 2 Type II bridge-letter, FedRAMP/ISO authorization & sub-processor concentration auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_vendor_tprm_assessments for missing or expired SOC 2 Type II reports on Tier-1 and Tier-2 vendors, qualified or adverse SOC 2 opinions, missing bridge letters for the gap period, federal workloads without FedRAMP Moderate or High authorization, overdue vendor critical findings, underinsured Tier-1 cyber insurance policy limits, missing DPA/BAA agreements, unmapped Complementary User Entity Controls and fourth-party single-source or sub-processor concentration; returns score, grade, risk level, annual and at-risk spend and SOC 2 compliant percentage (?contract_id=&tier=TIER_1_CRITICAL|TIER_2_HIGH|TIER_3_STANDARD&federal_workload=1|true|0|false&format=md)."),
    ("GET", "/api/v1/contracts/bcp-coop-resilience-audit"): dict(id="getBcpCoopResilienceAudit", kind="object", summary="Enterprise & GovCon business continuity, COOP, tabletop exercise & mission-essential function (MEF) resilience auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_bcp_coop_plans against ISO 22301, NIST SP 800-34 contingency planning, FEMA FCD-1 Federal COOP / Mission-Essential Functions and DORA operational resilience; flags Tier-1 MEF RTO breaches, missing or failed Tier-1 MEF exercises, Tier-1 MEF alternate sites not ready, RTO or RPO breaches, exercises older than 365 days, missing or overdue business impact analyses, missing orders of succession, vendor SLAs not aligned, untested crisis communications trees, alternate-site gaps and tabletop-only Tier-1 MEF exercises; returns per-plan compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall portfolio resilience score and prioritized remediation (?framework_tier=FEMA_COOP_MEF|ISO_22301|DORA_CRITICAL|NIST_800_34_HIGH|ENTERPRISE_STD&mef_tier=TIER_1_MEF|TIER_2_CRITICAL|TIER_3_SUPPORT&status=PASS|WARN|FAIL&sla_breach_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/ma-novation-legal-hold-audit"): dict(id="getMaNovationLegalHoldAudit", kind="object", summary="Enterprise & GovCon M&A / novation (FAR 42.1204), divestiture, legal hold (FRCP 37(e)) & litigation ePreservation readiness auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_ma_novation_legal_holds against FAR 42.1204 novation and change-of-name agreements, FAR Subpart 9.5 OCI firewall transition, FRCP Rule 37(e) ESI preservation and spoliation prevention and the Sedona Conference legal hold guidelines; flags spoliation risk, active legal holds with automatic deletion not suspended, FAR 42.1204 novations missing Contracting Officer consent, unverified OCI firewalls on M&A or divestiture matters, incomplete novation or change-of-name packages, custodian acknowledgement below 100%, litigation collection SLA breaches, overdue preservation dates while the hold or collection is incomplete, Contracting Officer consent awaiting approval and missing counsel owners; returns per-matter compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall portfolio readiness score and prioritized remediation (?matter_type=FAR_42_1204_NOVATION|CHANGE_OF_NAME|DIVESTITURE_CARVEOUT|FRCP_37E_LEGAL_HOLD|REGULATORY_SUBPOENA&status=PASS|WARN|FAIL&spoliation_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/esg-sustainability-audit"): dict(id="getEsgSustainabilityAudit", kind="object", summary="Enterprise & federal sustainability, GHG carbon accounting (Scope 1/2/3), CSRD/ISSB & FAR Part 23 EPEAT green-IT procurement auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_esg_sustainability_records against FAR Part 23 sustainable products and the EPEAT 95% threshold, EO 14057 federal sustainability and data-center PUE, the GHG Protocol Scope 1/2/3 inventory and CSRD ESRS E1 / ISSB IFRS S2 disclosure and assurance; flags FAR 23 programs below 95% EPEAT, FAR 23 programs without certified e-waste disposal, total emissions more than 20% above target, untracked Scope 3 under CSRD/ISSB/EO 14057, missing or overdue third-party assurance under regulated regimes, data-center PUE above 1.5, total emissions above target (up to 20%), renewable energy below 50%, supplier disclosure below 60% and data-center PUE above 1.35 (up to 1.5); returns per-program compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall sustainability score and prioritized remediation (?reporting_regime=EO_14057_FEDERAL|CSRD_ESRS_E1|ISSB_IFRS_S2|SEC_CLIMATE|ENTERPRISE_VOLUNTARY&status=PASS|WARN|FAIL&far23_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/sam-license-trueup-audit"): dict(id="getSamLicenseTrueupAudit", kind="object", summary="Enterprise & GovCon software asset management (SAM), license true-up, shelfware reclamation & open-source copyleft risk auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_sam_license_entitlements against ISO/IEC 19770-1 software asset management, OMB M-16-12 category management for federal software licensing, DoD ESI / GSA SmartBUY and SPDX / OpenChain ISO/IEC 5230 open-source license governance; flags over-deployment under an active vendor audit notice, unapproved GPL/AGPL copyleft components, over-deployment with true-up exposure of $100,000 or more, any over-deployment, entitlements not compliant with DoD ESI / GSA SmartBUY, enterprise agreement renewals expired or within 60 days, unverified SBOM licenses, shelfware with 90-day utilization below 65% and renewals within 61-120 days; returns per-entitlement true-up exposure, idle shelfware units, reclaimable savings, utilization, compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall SAM score and prioritized remediation (?license_metric=PER_USER|PER_CORE|CONCURRENT|SITE_EA|OPEN_SOURCE&status=PASS|WARN|FAIL&trueup_only=1|true|0|false&shelfware_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/cyber-insurance-liability-audit"): dict(id="getCyberInsuranceLiabilityAudit", kind="object", summary="Enterprise & GovCon cyber insurance, contractual liability cap & underwriting warranty auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_cyber_insurance_policies against FAR 52.228-5 insurance certificates, DFARS 252.204-7012 cyber incident reporting, CIRCIA 72-hour cyber incident notification and NIST CSF 2.0 GV.RM-05 risk transfer; flags lapsed policies or renewal dates already passed, unmet MFA, EDR or immutable backup underwriting warranty attestations, uninsured gaps of $2,000,000 or more between the contractual liability cap and the aggregate limit, smaller uninsured gaps, unverified war exclusion carve-outs, missing FAR 52.228-5 certificates of insurance, renewals within 45 days, ransomware sublimits below 25% of the aggregate limit, breach notice windows longer than 72 hours and renewals within 46-90 days; returns per-policy uninsured gap, ransomware ratio, days to renewal, warranty drift count, compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall grade and prioritized remediation (?policy_tier=primary_cyber|excess_cyber|tech_eo|defense_special_risk|incident_retainer|saas_indemnity_pool&status=active|expiring|lapsed|under_review&warranty_drift_only=1|true|0|false&uninsured_gap_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/sbom-eo14028-assurance-audit"): dict(id="getSbomEo14028AssuranceAudit", kind="object", summary="Enterprise & GovCon supply-chain SBOM, EO 14028 / OMB M-22-18 / M-23-16 self-attestation & NIST SSDF software assurance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_sbom_software_attestations against EO 14028 Section 4 software supply chain security, OMB M-22-18 and M-23-16 software self-attestation, NIST SP 800-218 SSDF and the NTIA / CISA minimum elements for an SBOM (CycloneDX / SPDX); flags active CISA KEV vulnerabilities, missing machine-readable SBOMs, missing or expired EO 14028 self-attestations, unverified release signatures, unpatched Critical CVEs, SBOMs older than 90 days, SLSA build provenance below Level 2, self-attestations expiring within 45 days, missing VEX statements, backlogs of 5 or more High CVEs and open SSDF POA&M items; returns per-artifact SBOM age, days to attestation expiry, compliance score and PASS/WARN/FAIL grade, summary KPIs, overall grade and prioritized remediation (?deployment_tier=mission_critical|production|internal|staging&status=active|remediation|blocked|retired&sbom_format=cyclonedx_1_5|spdx_2_3|none&kev_only=1|true|0|false&unattested_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/nispom-fcl-physical-audit"): dict(id="getNispomFclPhysicalAudit", kind="object", summary="Enterprise & GovCon physical security, NISPOM (32 CFR Part 117) facility clearance (FCL), ICD 705 SCIF & badge-access auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_nispom_fcl_facilities against 32 CFR Part 117 NISPOM facility clearance and safeguarding, ICD 705 SCIF accreditation, ISO/IEC 27001 Annex A.7 physical security controls and SOC 2 CC6.4 physical access restrictions; flags suspended or pending-invalidation facility clearances and Unsatisfactory DCSA security vulnerability assessment ratings, terminated personnel badges not revoked within 24 hours, expired ICD 705 SCIF accreditations, missing UL 2050 alarm certification at classified facilities, Marginal DCSA ratings, incomplete FSO certification or Key Management Personnel vetting, unescorted visitor access log exceptions, ICD 705 accreditations expiring within 60 days, quarterly badge reconciliations missing or older than 90 days, unverified NSA/CSS Evaluated Products List media destruction, annual security briefing completion below 95% and DCSA assessments older than 12 months; returns per-facility days since assessment, days to SCIF expiry, days since badge reconciliation, compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall grade and prioritized remediation (?facility_type=hq_fcl_campus|scif_annex|datacenter|classified_lab|field_office|commercial_ops&clearance_level=top_secret_sci|top_secret|secret|confidential|unclassified_dc&status=active|remediation|restricted|decommissioned&fcl_risk_only=1|true|0|false&badge_exception_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/insider-threat-vetting-audit"): dict(id="getInsiderThreatVettingAudit", kind="object", summary="Enterprise & GovCon insider threat program, Trusted Workforce 2.0 Continuous Vetting (SEAD 3/4) & privileged offboarding auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_insider_threat_programs against 32 CFR Part 117.12 NISPOM Insider Threat Program requirements, EO 13587 structural reforms for classified networks, SEAD 3 reporting requirements and SEAD 4 adjudicative guidelines under Trusted Workforce 2.0 Continuous Vetting, and NIST SP 800-53 PS-3, PS-4 and AC-6; flags terminated privileged access not revoked within the 4-hour offboarding SLA, missing Insider Threat Program Senior Official appointments, unreviewed privileged break-glass sessions, Continuous Vetting enrollment below the 85% critical floor, overdue SEAD 3 foreign travel, foreign contact or adverse-information reports, PAM session recording below 95%, high-severity DLP alert backlogs or DLP triage SLAs above 24 hours, Continuous Vetting enrollment below the 98% target, annual insider threat training below 95%, annual self-inspections overdue by more than 365 days and open high-severity DLP alerts; returns per-program Continuous Vetting enrollment, days since self-inspection, compliance score and PASS/WARN/FAIL grade, summary KPIs, overall grade and prioritized remediation (?program_tier=cleared_defense|critical_infra|enterprise_it|finance_erp|rd_engineering|cloud_ops&status=active|remediation|escalated|archived&sla_breach_only=1|true|0|false&vetting_gap_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/scrm-subcontractor-flowdown-audit"): dict(id="getScrmSubcontractorFlowdownAudit", kind="object", summary="Enterprise & GovCon supply-chain SCRM (NIST SP 800-161), subcontractor DFARS 252.204-7012/7019/7020 flow-down, CMMC SPRS & NDAA 889 Tier-1/Tier-2 supplier assurance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_scrm_subcontractor_flowdowns against NIST SP 800-161 Rev. 1 cybersecurity supply chain risk management, DFARS 252.204-7012, 252.204-7019 and 252.204-7020 subcontractor flow-down and SPRS assessment requirements, NDAA Section 889 Part B telecommunications prohibition and FAR 52.204-21 basic safeguarding; flags CUI subcontractors missing a signed DFARS 252.204-7012 flow-down clause, expired or missing NDAA 889 representations, unmitigated foreign ownership, control or influence (FOCI) risk, CUI subcontractors with a missing SPRS score or a score below the 88 conditional CMMC floor, SPRS assessments older than the 3-year DFARS 252.204-7019 validity window, unverified Tier-2 sub-tier bill-of-materials visibility, single-source critical suppliers with unresolved SCRM POA&M items, suspended subcontractors, open SCRM POA&M items, single-source concentration risk and CUI subcontractors with SPRS scores from 88 to 99; returns per-supplier SPRS assessment age, compliance score and PASS/WARN/FAIL grade, summary KPIs, overall grade and prioritized remediation (?supplier_tier=tier1_critical|tier1_standard|tier2_component|cloud_subprocessor|managed_service&status=active|remediation|suspended|offboarding&cui_only=1|true|0|false&flowdown_gap_only=1|true|0|false&foci_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/sovereign-cloud-il5-boundary-audit"): dict(id="getSovereignCloudIl5BoundaryAudit", kind="object", summary="Enterprise & GovCon sovereign cloud data-residency, FedRAMP High / DoD IL4-IL6 boundary, BYOK/FIPS HSM & ITAR geo-fencing auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_sovereign_cloud_enclaves against the DoD Cloud Computing Security Requirements Guide (CC SRG) IL4-IL6, the FedRAMP High baseline and NIST SP 800-53 SC-7 boundary protection, ITAR 22 CFR Parts 120-130 US-person technical data controls and FIPS 140-3 Level 3 customer-managed HSM key custody; flags high-impact or ITAR workloads placed outside a verified sovereign cloud partition or in commercial cloud, non-US-person administrative access on ITAR or IL4-IL6 enclaves, unapproved cross-region or non-sovereign egress data flows, expired DoD CC SRG Provisional Authorizations or FedRAMP ATO records, missing BYOK/HYOK FIPS 140-3 Level 3 HSM key custody, DoD Cloud Access Point / BCAP egress mediation not enforced on IL4-IL6 enclaves, authorizations expiring within 60 days, annual enclave penetration tests missing or older than 365 days, authorization renewals approaching within 120 days and enclaves in active boundary remediation; returns per-enclave days to authorization expiry, days since penetration test, compliance score and PASS/WARN/FAIL risk grade, summary KPIs, overall grade and prioritized remediation (?cloud_provider=aws_govcloud|azure_gov|gcp_assured|oci_gov|eu_sovereign|commercial_cloud&impact_level=dod_il6|dod_il5|dod_il4|fedramp_high|fedramp_moderate|eu_sovereign&status=active|remediation|quarantined|decommissioned&itar_only=1|true|0|false&boundary_drift_only=1|true|0|false&contract_id=&format=md)."),
    ("GET", "/api/v1/contracts/finops-cloud-cost-audit"): dict(id="getFinopsCloudCostAudit", kind="object", summary="FinOps FOCUS 1.0 cloud-cost allocation, tagging hygiene, commitment utilization (RI/SP/CUD), idle-waste savings & GovCon CLIN chargeback auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_finops_cloud_budgets for actual spend more than 10% over the monthly budget, end-of-month forecasts above budget, untagged spend above the 5% FOCUS allocation threshold, RI/Savings Plan/CUD commitment utilization below 80%, idle or unattached resource waste, direct cloud spend not reconciled to a billable contract CLIN or DCAA cost pool, unexplained spend spikes of 25% or more, and rightsizing savings or missing FOCUS 1.0 billing exports; returns score, grade, risk level, budget variance, idle waste, rightsizing and reclaimable savings (?contract_id=&provider=AWS|AZURE|GCP|OCI|MULTI_CLOUD&environment=PROD|GOVCLOUD|STAGING|DEV&format=md)."),
    ("GET", "/api/v1/contracts/dcaa-timekeeping-audit"): dict(id="getDcaaTimekeepingAudit", kind="object", summary="DCAA timekeeping, labor distribution, floor-check & uncompensated overtime (FAR 52.237-10) compliance auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_dcaa_timekeeping_audits for pre-filled or future-dated timecards, failed unannounced DCAA floor checks, direct labor billed by employees who do not meet contract labor category minimums, timecard adjustments without a logged reason, non-daily batch time entry, missing supervisor approval, questioned labor cost, and FAR 52.237-10 uncompensated overtime dilution of 10% or more; returns score, grade, risk level, floor-check pass rate, hours, uncompensated overtime hours and questioned cost (?contract_id=&charge_type=DIRECT|INDIRECT|B_AND_P|IRAD&audit_status=PASS|EXCEPTION|PENDING&format=md)."),
    ("GET", "/api/v1/contracts/cyber-incident-sla-audit"): dict(id="getCyberIncidentSlaAudit", kind="object", summary="DFARS 252.204-7012 (72-hour DIBNet), CIRCIA/CISA (72-hour incident / 24-hour ransomware), SEC Form 8-K Item 1.05 (4-business-day materiality) & breach notification SLA auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_cyber_incident_reports for DFARS 252.204-7012 72-hour DIBNet reporting breaches, invalid DIBNet Medium Assurance Certificates, forensic media preserved under 90 days, missing DC3 malware submissions, CIRCIA 24-hour ransomware payment and 72-hour CISA incident reporting breaches, SEC Form 8-K Item 1.05 four-business-day filing breaches, stalled materiality determinations and missing subcontractor flowdown notifications; returns score, grade, risk level, SLA breach count and estimated exposure (?contract_id=&regime=DFARS_7012|CIRCIA|SEC_8K|PII_PHI&status=OPEN|CONTAINED|CLOSED&format=md)."),
    ("GET", "/api/v1/contracts/supply-origin-889-audit"): dict(id="getSupplyOrigin889Audit", kind="object", summary="Buy American Act (FAR 52.225-1), Trade Agreements Act (FAR 52.225-5), NDAA Section 889 (FAR 52.204-25) & specialty metals supply-chain origin auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_supply_origin_889 items for NDAA Section 889 Part A prohibited delivery and Part B enterprise use, missing or stale (older than 365 days) Section 889 representations, TAA non-designated country of origin without waiver, Buy American domestic content below the threshold without waiver, and noncompliant specialty metals; returns supply origin score, grade, procurement risk level, total and noncompliant order value, FCA treble-damages exposure, TAA compliant and Section 889 clean percentages (?contract_id=&baa_min_domestic_pct=65.0&format=md)."),
    ("GET", "/api/v1/contracts/closeout-claims-audit"): dict(id="getCloseoutClaimsAudit", kind="object", summary="FAR 4.804 contract closeout, fee-holdback receivables, release of claims & DCMA quick-closeout auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_contract_closeout_pkg closeout packages for FAR 4.804-1 overdue closeout (180 days FFP, 600 days T&M, 1,095 days cost-plus from physical completion), missing release of claims, missing final DD Form 882 patent report, missing final property clearance, unsettled final indirect rates or an unclaimed FAR 42.708 quick-closeout opportunity, a missing final voucher with fee holdback trapped, and open REA / CDA disputes; returns closeout readiness score, grade, closeout risk level, trapped holdback, open REA / CDA dollars, overdue closeout count and quick-closeout unlockable dollars (?contract_id=&contract_type=FFP|TM|COST_PLUS&format=md)."),
    ("GET", "/api/v1/contracts/transition-clause-audit"): dict(id="getTransitionClauseAudit", kind="object", summary="Contract transition-in/out milestone, CDRL evidence & mandatory FAR/DFARS clause flowdown auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                               desc="Audits k_transition milestones for overdue/14-day deadlines and missing completion evidence, flags unacknowledged contract alerts, and checks mandatory flowdown clauses against active subcontractors (?contract_id=&format=markdown)."),
    ("GET", "/api/v1/contracts/vehicle-ceiling-audit"): dict(id="getVehicleCeilingAudit", kind="object", summary="GWAC / IDIQ / GSA MAS vehicle ceiling burn, headroom & pending option window auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                             desc="Audits active contract vehicles for ceiling utilization %, remaining headroom, >=85% ceiling risk, and pending option exercise deadlines within 90 days (?threshold_pct=85&format=markdown)."),
    ("GET", "/api/v1/exec/enterprise-tco-pack"): dict(id="getEnterpriseTcoPack", kind="object", summary="Enterprise tool-consolidation TCO & 3-year ROI proof-pack exporter backed by live instance counts (JSON or Markdown)", scope="compliance:read", tag="Executive",
                                                      desc="Quantifies annual and 3-year savings replacing 6 enterprise/GovCon point-tool categories with MMIT (?seats=25&firewalls=10&servers=50&format=markdown)."),
    ("GET", "/api/v1/contracts/vehicle-ceiling-audit"): dict(id="getVehicleCeilingAudit", kind="object", summary="GWAC / IDIQ / GSA MAS vehicle ceiling burn, headroom & pending option window auditor (JSON or Markdown)", scope="compliance:read", tag="Contracts",
                                                             desc="Audits active contract vehicles for ceiling utilization %, remaining headroom, >=85% ceiling risk, and pending option exercise deadlines within 90 days (?threshold_pct=85&format=markdown)."),
    ("GET", "/api/v1/exec/enterprise-tco-pack"): dict(id="getEnterpriseTcoPack", kind="object", summary="Enterprise tool-consolidation TCO & 3-year ROI proof-pack exporter backed by live instance counts (JSON or Markdown)", scope="compliance:read", tag="Executive",
                                                      desc="Quantifies annual and 3-year savings replacing 6 enterprise/GovCon point-tool categories with MMIT (?seats=25&firewalls=10&servers=50&format=markdown)."),
    ("GET", "/api/v1/exec/enterprise-certification-pack"): dict(id="getEnterpriseCertificationPack", kind="object", summary="Unified Enterprise & GovCon Go-Live Certification Pack & Executive Evidence Manifest across 8 readiness pillars, refreshed for the 3.0.0-beta.1 suite, the Ed25519-signed 5.0.0-beta.1 v5 milestone and the 6.5.0-beta.1 v6 milestone (JSON or Markdown)", scope="compliance:read", tag="Executive",
                                                             desc="Rolls live instance data into 8 executive & regulatory readiness pillars with per-pillar score/status/evidence, overall certification score, grade and tier, an attestation manifest spanning the 1.1.0-3.0.0 GovCon, firewall and server audit endpoints, live 1.1.0-1.9.0 GovCon suite metrics (labor/clearance, export/FOCI, CAS/ICS, ethics, data rights, supply origin, closeout) plus live 2.1.0-3.0.0 GovCon metrics (DFARS 7012 / CIRCIA / SEC 8-K cyber incident SLAs, DCAA timekeeping and floor checks, vendor TPRM when present), v5_milestone 5.0.0-beta.1 with live v5_milestone_metrics (FinOps FOCUS 1.0 cloud accounts from k_finops_cloud_budgets, AI governance systems from k_ai_governance_systems, Privacy / PIA / SORN data systems from k_privacy_data_systems, BCP / COOP plans from k_bcp_coop_plans, 60-domain network posture, 40-pillar server posture and 100 combined posture domains and pillars) across a 130-endpoint attestation manifest, plus v6_milestone 6.5.0-beta.1, cert_pack_version v6, v6_summary and live v6_milestone_metrics (M&A / FAR 42.1204 novation & FRCP 37(e) legal holds from k_ma_novation_legal_holds, ESG / GHG Scope 1-2-3 / CSRD-ISSB / FAR Part 23 EPEAT from k_esg_sustainability_records, SAM / license true-up / shelfware & copyleft from k_sam_license_entitlements, cyber insurance & contractual liability caps from k_cyber_insurance_policies, supply-chain SBOM / EO 14028 / NIST SSDF from k_sbom_software_attestations, NISPOM 32 CFR Part 117 FCL & ICD 705 SCIF from k_nispom_fcl_facilities, insider threat & Trusted Workforce 2.0 continuous vetting from k_insider_threat_programs, live network and server posture index sizes) with the attestation manifest expanded to 137 live evidence endpoints, blockers and executive next actions (?format=md|markdown&org_label=...)."),
    ("GET", "/api/v1/exec/board-risk-register"): dict(id="getBoardRiskRegister", kind="object", summary="Unified severity-ranked Enterprise & GovCon Board Risk Register across funding, ceilings, proposals, transitions & OCI (JSON or Markdown)", scope="compliance:read", tag="Executive",
                                                      desc="Synthesizes live CRITICAL/HIGH/MEDIUM risks across 6 GovCon/executive domains with concrete remediation actions (?limit=25&format=markdown)."),
    ("GET", "/api/v1/exec/buyer-readiness-dossier"): dict(id="getBuyerReadinessDossier", kind="object", summary="Unified 1-click C-suite Executive Buyer & Audit Readiness Dossier across GovCon, Capture ROI, Vehicle Ceilings, Teaming/OCI & Enterprise TCO (JSON or Markdown)", scope="compliance:read", tag="Executive",
                                                          desc="Aggregates all 5 executive readiness pillars and federal standards coverage into a single exportable dossier (?seats=25&firewalls=10&servers=50&format=markdown)."),
    ("GET", "/api/v1/proposals/compliance-matrix-audit"): dict(id="getRfpComplianceMatrixAudit", kind="object", summary="RFP Section L/M compliance matrix shred completeness, pricing BOE check & GAO bid-protest risk auditor (JSON or Markdown)", scope="compliance:read", tag="Proposals",
                                                               desc="Audits active proposals in bd_opps/bd_requirements/bd_pricing for mandatory Shall/Must requirement coverage, unassigned owners, $0 pricing lines, and <=14d disqualification risk (?opp_id=&format=markdown)."),
    ("GET", "/api/v1/proposals/capture-roi-audit"): dict(id="getCaptureRoiAudit", kind="object", summary="Enterprise Bid/No-Bid gate scorecard, win-rate, PTW variance, and B&P Capture ROI analytics (JSON or Markdown)", scope="proposals:read", tag="Proposals",
                                                         desc="Computes win rate by count and dollar value, B&P Capture ROI multiple, FAR 15.506 PTW price variance, top loss reasons, and active >=$1M Bid/No-Bid gate-review gaps (?agency=&format=markdown)."),
    ("GET", "/api/v1/contracts/cpars-narratives"): dict(id="getCparsPastPerfNarratives", kind="object", summary="FAR 15.305 Past Performance & CPARS proposal narrative generator with rebuttal alerts (JSON or Markdown)", scope="proposals:read", tag="Contracts",
                                                        desc="Scores and formats past performance references by 3-year recency, NAICS match, dollar value, and CPARS average, plus flags open CPARS rebuttal deadlines (?naics=&min_value=&format=markdown)."),
    ("GET", "/api/v1/ops/vendor-ticket-diagnostics"): dict(id="getVendorTicketDiagnostics", kind="object", summary="Vendor ticket diagnostics, RMA tracker, entitlement gap audit, and SLA escalation matrix (JSON or Markdown)", scope="tickets:read", tag="Tickets",
                                                           desc="Correlates vendor_cases, vendors, and asset entitlements to flag vendor SLA breaches, active RMAs, and expired/missing support contracts (?vendor=&format=markdown)."),
    ("GET", "/api/v1/contracts/evm-dcaa-audit"): dict(id="getEvmDcaaAudit", kind="object", summary="DCAA provisional indirect wrap-rate, EIA-748 EVM CPI/SPI, and FAR 52.232-22 CLIN funding audit (JSON or Markdown)", scope="proposals:read", tag="Contracts",
                                                      desc="Audits price_rates indirect wrap multipliers, k_evm CPI/SPI/EAC variances, and k_clins FAR 52.232-22 75% limitation-of-funds alerts (?contract_id=&wrap_ceiling=2.8&format=markdown)."),
    ("GET", "/api/v1/contracts/subcontractor-audit"): dict(id="getSubcontractorFlowdownAudit", kind="object", summary="DCMA CPSR subcontractor cyber flowdown & FAR 52.219-9 small-business goal audit (JSON or Markdown)", scope="proposals:read", tag="Contracts",
                                                           desc="Audits active subcontractors in k_subs for valid 12-char SAM.gov UEI, mandatory FAR 52.204-21/25 & DFARS 252.204-7012/7021 flowdowns, and SBA FAR 52.219-9 small-business subcontracting goals (?contract_id=&format=markdown)."),
    ("GET", "/api/v1/contracts/renewal-cliff"): dict(id="getContractRenewalCliff", kind="object", summary="Contract-cliff revenue at risk, option deadlines, and recompete lead-time alerts", scope="proposals:read", tag="Contracts",
                                                     desc="Scans active contracts and pending option years over a configurable horizon (?days=180) for expiring revenue buckets, option exercise cutoffs, and unlinked recompete gaps."),
    ("GET", "/api/v1/exec/govcon-scorecard"): dict(id="getGovconExecScorecard", kind="object", summary="Unified CISO / CFO / Capture Executive Scorecard (JSON or Markdown board brief)", scope="exec:read", tag="Executive",
                                                   desc="Computes A-F readiness grades across CFO (backlog, renewal cliff, BLS/Treasury/FX pricing), Capture (pipeline, BOE readiness, eCFR/FedReg/EDGAR/USAspending), and CISO (NIST OSCAL, advisories, KEV, POA&M) pillars (?days=180&format=markdown)."),
    ("GET", "/api/v1/contracts/proposal-boe-pack"): dict(id="exportProposalBoeEvidencePack", kind="object", summary="Export 1-click Red-Team / DCAA Proposal & BOE Evidence Pack (JSON or Markdown)", scope="proposals:read", tag="Contracts",
                                                         desc="Aggregates capture compliance matrix, pricing/BOE models, BLS CPI-U escalation, US Treasury CAS 414 FCCM rates, past performance/CPARS, eCFR Title 48/32 currency, and Federal Register rule watch into a scored evidence pack (?opp_id=&format=markdown)."),
    ("GET", "/api/v1/contracts/ecfr"): dict(id="getContractsEcfr", kind="object", summary="Get cached or live-synced eCFR Title 48 (FAR/DFARS) and Title 32 (CMMC/DoD) regulatory structure", scope="compliance:read", tag="Contracts",
                                            desc="Returns eCFR Title 48 and Title 32 amendment dates, chapter/part structure, key GovCon/cyber parts, and local Clause Library cross-references. Pass refresh=1 to live-sync from www.ecfr.gov."),
    ("GET", "/api/v1/contracts/past-performance/match"): dict(id="matchContractPastPerformance", kind="object", summary="Match Past Performance citations against an RFP (FAR 15.305)", scope="compliance:read", tag="Contracts",
                                                              desc="Ranks citations by FAR 15.305 recency, NAICS fit, dollar magnitude, capability tags, and CPARS confidence."),
    ("GET", "/api/v1/ai/status"): dict(id="getAiStatus", kind="object", summary="Get optional AI compliance evaluator status, egress policy, kill switch, and golden-set gate", scope="ai:read", tag="AI Evaluator",
                                       desc="Returns whether optional AI review is enabled or halted by kill switch, effective egress policy, daily usage, tenant opt-in status, and golden-set gate per family. Always available even when AI is off."),
    ("GET", "/api/v1/ai/runs"): _P("listAiRuns", "List tenant-scoped advisory AI compliance evaluation runs", "ai:read", "AI Evaluator", AIE.COLS_AI_RUNS,
                                   desc="Lists advisory AI evaluation runs for assets visible to the calling token. AI output is strictly advisory; human e-signature in UI is required for attestation."),
    ("GET", "/api/v1/ai/runs/{run_id}"): dict(id="getAiRun", kind="object", summary="Get one advisory AI compliance evaluation run with verified citations and redaction summary", scope="ai:read", tag="AI Evaluator",
                                              desc="Returns the advisory proposal, verbatim-verified citations with offsets/lines, redaction category counts, and control attestation state."),
    ("POST", "/api/v1/ai/evaluate"): dict(id="evaluateAiControl", kind="create", summary="Run an optional advisory AI evaluation on a class B evidence result", scope="ai:write", tag="AI Evaluator",
                                          model="AiEvaluateIn", cols=(),
                                          desc="Runs pre-egress redaction, egress policy check, schema validation, verbatim-quote citation check, rule-conflict check, and content-hash caching. Strictly advisory: never auto-attests (human-in-UI e-signature only). Requires Idempotency-Key."),
    ("POST", "/api/v1/ai/redact-preview"): dict(id="previewAiRedaction", kind="create", summary="Preview deterministic pre-egress redaction offline (no outbound call)", scope="ai:read", tag="AI Evaluator",
                                                model="AiRedactPreviewIn", cols=(),
                                                desc="Runs deterministic secret, key, token, and PII redaction locally and returns redacted text plus category counts. Makes zero outbound network calls. Requires Idempotency-Key."),
    ("GET", "/api/v1/ai/golden"): _P("listAiGolden", "List AI golden-set quality gate status per family", "ai:read", "AI Evaluator", AIE.COLS_AI_GOLDEN,
                                     desc="Lists synthetic golden-set case counts, latest agreement rate, citation failure count, and pass/stale status for documents, linux, and network families."),
    ("POST", "/api/v1/ai/golden/{family}/run"): dict(id="runAiGolden", kind="create", summary="Run the synthetic golden-set quality gate for a family", scope="ai:write", tag="AI Evaluator",
                                                     model="AiGoldenRunIn", cols=(),
                                                     desc="Platform-scoped token only. Runs every synthetic golden case for the named family against the configured provider and records pass/fail. Requires Idempotency-Key."),
    ("POST", "/api/v1/ai/kill"): dict(id="activateAiKillSwitch", kind="create", summary="Activate the instant platform AI kill switch", scope="ai:write", tag="AI Evaluator",
                                      model="AiKillIn", cols=(),
                                      desc="Platform-scoped token only. Immediately sets ai_enabled=off and ai_killed=on, halting all UI and API AI evaluations and recording an audit event. Requires Idempotency-Key."),
    ("GET", "/api/v1/token"): dict(id="getToken", kind="whoami", summary="Describe the calling token", scope=None, tag="Auth", auth=True,
                                    desc="Any valid token. Shows the customer, scopes, expiry, allowed addresses and the rate limit."),
    ("GET", "/api/v1/openapi.json"): dict(id="getOpenapi", kind="doc", summary="This document", scope=None, tag="Docs", auth=True,
                                          desc="Needs a signed-in MMIT session or any valid API key; anonymous requests get 401."),
    ("POST", "/oauth/token"): dict(id="issueToken", kind="oauth", summary="Exchange client credentials for a 1-hour bearer token", scope=None, tag="Auth", auth=False),
}

# ---------------------------------------------------------------- field allow-lists (ruling A1)
# Each documented answer has an allow tree: key -> True (value passed, then the secret/PII/config rules) or key -> subtree (dicts, or each dict in a list).
# A field not listed here is never returned, including columns added to a table or a SELECT later. Built once at import from copies of the documented columns.
_ENV = {"count": True, "next_after_id": True, "next_page": True, "total": True}
_CONTRACT = ("asset_id", "category", "cost", "id", "kind", "name", "org_id", "owner", "renewal_date", "start", "tbm_pool", "tbm_solution", "tbm_tower", "vendor")
_EXTRA_TREES = {
    ("GET", "/api/v1/catalog"): {"items": {c[0]: True for c in catfulfill.COLS_CATALOG}, "count": True, "next_after_id": True},
    ("PATCH", "/api/v1/catalog/{cid}/visibility"): {"id": True, "org_id": True, "enabled": True},
    ("GET", "/api/v1/catalog/{cid}/asset-schema"): True,
    ("GET", "/api/v1/catalog/fulfillments"): {"items": {c[0]: True for c in catfulfill.COLS_FULFILLMENT}, "count": True, "next_after_id": True},
    ("POST", "/api/v1/containers/checkin"): {c[0]: True for c in CA.COLS_CHECKIN_RESULT},
    ("GET", "/api/v1/catalog/fulfillments/{fid}"): {**{c[0]: True for c in catfulfill.COLS_FULFILLMENT}, "preview": True, "output": True},
    ("POST", "/api/v1/catalog/fulfillments/{fid}/execute"): {**{c[0]: True for c in catfulfill.COLS_FULFILLMENT}, "preview": True, "output": True},
    ("GET", "/api/v1/audit"): {"items": {k: True for k in ("action", "hash", "id", "org_id", "prev_hash", "token_id", "ts", "who")}, "count": True, "next_after_id": True},
    ("GET", "/api/v1/esign/verify"): {k: True for k in ("active_alg", "algorithms", "head", "ok", "records", "unverifiable", "unverifiable_note")} | {"problems": {"id": True, "problem": True}},
    ("GET", "/api/v1/finance"): {"budgets": {k: True for k in ("amount", "category", "fy", "org_id")}, "contracts": {k: True for k in _CONTRACT},
                                 "limit": True, "next_page": True, "page": True, "total_budgets": True, "total_contracts": True},
    ("GET", "/api/v1/compliance/audit-windows"): {"items": {**{c[0]: True for c in auditview.COLS_WINDOW}, "framework_keys": True, "scope_asset_ids": True, "auditor_usernames": True}, **_ENV},
    ("GET", "/api/v1/compliance/audit-windows/{wid}"): {**{c[0]: True for c in auditview.COLS_WINDOW}, "framework_keys": True, "scope_asset_ids": True, "auditor_usernames": True, "assets": True, "frameworks": True, "poam": True, "classification_marking": True},
    ("GET", "/api/v1/compliance/crosswalks"): {"items": {**{c[0]: True for c in crosswalks.COLS_CROSSWALK}, "counts": True}, **_ENV},
    ("GET", "/api/v1/compliance/itil-iso20k"): {"items": {c[0]: True for c in ITIL20K.COLS_ITIL_ISO20K}, "summary": True, **_ENV},
    ("GET", "/api/v1/backups/restore-tests"): {"items": {c[0]: True for c in BKVER.COLS_BACKUP_RESTORE_TESTS}, "summary": True, **_ENV},
    ("GET", "/api/v1/compliance/cloud-posture"): {"items": {c[0]: True for c in CLDPOST.COLS_CLOUD_POSTURE}, "summary": True, **_ENV},
    ("GET", "/api/v1/compliance/auto-evidence"): {"items": {c[0]: True for c in AUTOEV.COLS_AUTO_EVIDENCE}, "summary": True, **_ENV},
    ("GET", "/api/v1/compliance/conmon"): {"items": {c[0]: True for c in CONMON.COLS_CONMON}, "readiness_score": True, "readiness_status": True, "summary": True, **_ENV},
    ("GET", "/api/v1/compliance/audit-bundle"): {"items": {c[0]: True for c in AUDBND.COLS_AUDIT_BUNDLE}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/audit-bundle"): {
        "bundle_id": True, "org_id": True, "filename": True, "artifact_count": True, "size_bytes": True,
        "bundle_sha256": True, "manifest_sha256": True, "signed": True, "signer_fingerprint": True,
        "created_at": True, "manifest": True, "sha256sums": True,
    },
    ("GET", "/api/v1/compliance/conmon/sla"): {
        "org_id": True, "org_name": True, "as_of": True,
        "policy": {"org_id": True, "critical_days": True, "high_days": True, "medium_days": True, "auto_promote_enabled": True, "updated_by": True, "updated_at": True},
        "total_tracked": True, "open_poam_count": True, "open_findings_count": True, "unlinked_findings_count": True,
        "within_sla_count": True, "approaching_due_count": True, "breached_count": True,
        "average_age_days": True, "compliance_pct": True, "by_severity": True,
        "active_links_count": True, "closure_suggestions_count": True, "closed_links_count": True,
    },
    ("POST", "/api/v1/compliance/conmon/promote-poam"): {
        "org_id": True, "dry_run": True, "severities": True,
        "promoted": True, "would_promote": True, "skipped_existing": True,
        "closure_suggestions": True, "items": True,
    },
    ("GET", "/api/v1/compliance/crosswalks/{key}"): True,
    ("GET", "/api/v1/compliance/overlays"): {"items": {**{c[0]: True for c in crosswalks.COLS_OVERLAY}, "counts": True}, **_ENV},
    ("GET", "/api/v1/integrations/health"): {"items": {c[0]: True for c in IHUB.COLS_INTEGRATION_HEALTH}, "summary": True, **_ENV},
    ("GET", "/api/v1/integrations/mcp"): {"items": {c[0]: True for c in MCPH.COLS_MCP_SERVERS}, "summary": True, **_ENV},
    ("POST", "/api/v1/integrations/mcp/servers"): {"server": True, "idempotent_replay": True},
    ("GET", "/api/v1/mcp"): {c[0]: True for c in MCPH.COLS_MCP_MANIFEST},
    ("POST", "/api/v1/mcp"): True,
    ("GET", "/api/v1/portfolio/summary"): {"items": {c[0]: True for c in PORTF.COLS_PORTFOLIO}, "summary": True, **_ENV},
    ("GET", "/api/v1/network/rule-hygiene"): {"items": {c[0]: True for c in RHYG.COLS_RULE_HYGIENE}, "summary": True, **_ENV},
    ("GET", "/api/v1/network/rule-hygiene/nist-800-41"): {c[0]: True for c in RHYG.COLS_NIST_800_41},
    ("GET", "/api/v1/network/compliance/evidence-bundle"): {c[0]: True for c in FWEV.COLS_FW_EVIDENCE_BUNDLE},
    ("POST", "/api/v1/network/segmentation/audit"): {c[0]: True for c in FWSEG.COLS_FW_SEGMENTATION},
    ("POST", "/api/v1/network/vpn-fips/audit"): {c[0]: True for c in FWVPN.COLS_VPN_FIPS},
    ("POST", "/api/v1/network/nat-exposure/audit"): {c[0]: True for c in FWNAT.COLS_NAT_EXPOSURE},
    ("POST", "/api/v1/network/ha-dr/audit"): {c[0]: True for c in FWHA.COLS_HA_DR},
    ("POST", "/api/v1/network/object-hygiene/audit"): {c[0]: True for c in FWOBJ.COLS_OBJECT_HYGIENE},
    ("POST", "/api/v1/network/siem-logging/audit"): {c[0]: True for c in FWSIEM.COLS_SIEM_LOGGING},
    ("POST", "/api/v1/network/ciso-scorecard/audit"): {c[0]: True for c in FWCISO.COLS_CISO_SCORECARD},
    ("POST", "/api/v1/network/bgp-routing/audit"): {c[0]: True for c in FWBGP.COLS_BGP_ROUTING},
    ("POST", "/api/v1/network/dns-egress/audit"): {c[0]: True for c in FWDNS.COLS_DNS_EGRESS},
    ("POST", "/api/v1/network/tls-inspect/audit"): {c[0]: True for c in FWTLS.COLS_TLS_INSPECT},
    ("POST", "/api/v1/network/l2-nac/audit"): {c[0]: True for c in FWL2.COLS_L2_NAC},
    ("POST", "/api/v1/network/ddos-protection/audit"): {c[0]: True for c in FWDDOS.COLS_DDOS_PROTECTION},
    ("POST", "/api/v1/network/sdwan-edge/audit"): {c[0]: True for c in FWSDWAN.COLS_SDWAN_EDGE},
    ("POST", "/api/v1/network/waf-api/audit"): {c[0]: True for c in FWWAF.COLS_WAF_API},
    ("POST", "/api/v1/network/ztna-remote-access/audit"): {c[0]: True for c in FWZTNA.COLS_ZTNA_REMOTE},
    ("POST", "/api/v1/network/cloud-vpc-sg/audit"): {c[0]: True for c in FWCLOUD.COLS_CLOUD_VPC_SG},
    ("POST", "/api/v1/network/ot-ics-purdue/audit"): {c[0]: True for c in FWOT.COLS_OT_ICS_PURDUE},
    ("POST", "/api/v1/network/wifi-wpa3/audit"): {c[0]: True for c in FWWIFI.COLS_WIFI_WPA3},
    ("POST", "/api/v1/network/ipv6-dualstack/audit"): {c[0]: True for c in FWV6.COLS_IPV6_DUALSTACK},
    ("POST", "/api/v1/network/mgmt-plane/audit"): {c[0]: True for c in FWMGMT.COLS_MGMT_PLANE},
    ("POST", "/api/v1/network/k8s-netpol-mesh/audit"): {c[0]: True for c in FWK8S.COLS_K8S_NETPOL_MESH},
    ("POST", "/api/v1/network/enterprise-posture/audit"): {c[0]: True for c in FWEP.COLS_ENTERPRISE_NET_POSTURE},
    ("POST", "/api/v1/network/ssl-vpn-edge/audit"): {c[0]: True for c in FWSSLVPN.COLS_SSL_VPN_EDGE},
    ("POST", "/api/v1/network/post-quantum-tls-vpn/audit"): {c[0]: True for c in FWPQC.COLS_POST_QUANTUM_TLS_VPN},
    ("POST", "/api/v1/network/zero-trust-segmentation-policy/audit"): {c[0]: True for c in FWZTP.COLS_ZERO_TRUST_POLICY},
    ("POST", "/api/v1/network/bgp-rpki-manrs/audit"): {c[0]: True for c in FWRPKI.COLS_BGP_RPKI_MANRS},
    ("POST", "/api/v1/network/packet-broker-tap/audit"): {c[0]: True for c in FWNPB.COLS_PACKET_BROKER_TAP},
    ("POST", "/api/v1/network/sase-casb-dlp/audit"): {c[0]: True for c in FWSASE.COLS_SASE_CASB_DLP},
    ("POST", "/api/v1/network/post-quantum-tls-vpn/audit"): {c[0]: True for c in FWPQC.COLS_POST_QUANTUM_TLS_VPN},
    ("POST", "/api/v1/network/zero-trust-segmentation-policy/audit"): {c[0]: True for c in FWZTP.COLS_ZERO_TRUST_POLICY},
    ("POST", "/api/v1/network/sase-casb-dlp/audit"): {c[0]: True for c in FWSASE.COLS_SASE_CASB_DLP},
    ("POST", "/api/v1/network/ssl-vpn-edge/audit"): {c[0]: True for c in FWSSLVPN.COLS_SSL_VPN_EDGE},
    ("POST", "/api/v1/network/igp-ospf-isis-security/audit"): {c[0]: True for c in FWIGP.COLS_IGP_OSPF_ISIS},
    ("POST", "/api/v1/network/wireguard-mesh-vpn/audit"): {c[0]: True for c in FWWGM.COLS_WIREGUARD_MESH_VPN},
    ("POST", "/api/v1/network/multicast-pim-igmp/audit"): {c[0]: True for c in FWMCAST.COLS_MULTICAST_PIM_IGMP},
    ("POST", "/api/v1/network/netdevops-gitops-security/audit"): {c[0]: True for c in FWNDV.COLS_NETDEVOPS_GITOPS},
    ("POST", "/api/v1/network/mpls-vrf-l3vpn/audit"): {c[0]: True for c in FWMPLS.COLS_MPLS_VRF_L3VPN},
    ("POST", "/api/v1/network/private-5g-gtp-firewall/audit"): {c[0]: True for c in FW5G.COLS_PRIVATE_5G_GTP},
    ("POST", "/api/v1/network/anycast-gslb-resilience/audit"): {c[0]: True for c in FWGSLB.COLS_ANYCAST_GSLB},
    ("POST", "/api/v1/network/sdn-fabric-controller/audit"): {c[0]: True for c in FWSDN.COLS_SDN_CONTROLLER},
    ("POST", "/api/v1/network/deception-honeypot/audit"): {c[0]: True for c in FWDEC.COLS_NETWORK_DECEPTION},
    ("POST", "/api/v1/network/satellite-wan-security/audit"): {c[0]: True for c in FWSAT.COLS_SATELLITE_WAN},
    ("POST", "/api/v1/network/optical-dwdm-layer1/audit"): {c[0]: True for c in FWOPT.COLS_OPTICAL_DWDM_L1},
    ("POST", "/api/v1/network/threat-intel-edl-security/audit"): {c[0]: True for c in FWEDL.COLS_THREAT_INTEL_EDL},
    ("POST", "/api/v1/network/cross-domain-data-diode/audit"): {c[0]: True for c in FWCDS.COLS_CROSS_DOMAIN_DIODE},
    ("POST", "/api/v1/network/encrypted-dns-doh-ech/audit"): {c[0]: True for c in FWDOH.COLS_ENCRYPTED_DNS_DOH_ECH},
    ("POST", "/api/v1/network/hsm-kms-transport/audit"): {c[0]: True for c in FWHSM.COLS_HSM_KMS_TRANSPORT},
    ("POST", "/api/v1/network/ai-rdma-rocev2-fabric/audit"): {c[0]: True for c in FWRDMA.COLS_AI_RDMA_FABRIC},
    ("POST", "/api/v1/network/quic-http3-transport/audit"): {c[0]: True for c in FWQUIC.COLS_QUIC_HTTP3_TRANSPORT},
    ("POST", "/api/v1/network/bms-pacs-poe-isolation/audit"): {c[0]: True for c in FWBMS.COLS_BMS_PACS_POE},
    ("POST", "/api/v1/network/ptp-ieee1588-timing/audit"): {c[0]: True for c in FWPTP.COLS_PTP_IEEE1588_TIMING},
    ("POST", "/api/v1/network/ebpf-cilium-runtime/audit"): {c[0]: True for c in FWEBPF.COLS_EBPF_CILIUM_RUNTIME},
    ("POST", "/api/v1/network/cgnat-nat64-carrier/audit"): {c[0]: True for c in FWCGN.COLS_CGNAT_NAT64_CARRIER},
    ("POST", "/api/v1/network/ztp-secure-bootstrap/audit"): {c[0]: True for c in FWZBS.COLS_ZTP_BOOTSTRAP},
    ("POST", "/api/v1/network/gnmi-netconf-telemetry/audit"): {c[0]: True for c in FWGNMI.COLS_GNMI_TELEMETRY},
    ("POST", "/api/v1/network/segment-routing-srv6/audit"): {c[0]: True for c in FWSRV6.COLS_SEGMENT_ROUTING},
    ("POST", "/api/v1/network/zt-connector-tunnel/audit"): {c[0]: True for c in FWZTC.COLS_ZT_CONNECTOR},
    ("POST", "/api/v1/network/dci-multisite-stretch/audit"): {c[0]: True for c in FWDCI.COLS_DCI_MULTISITE},
    ("POST", "/api/v1/network/tls-revocation-ocsp-crl/audit"): {c[0]: True for c in FWOCSP.COLS_TLS_REVOCATION},
    ("POST", "/api/v1/network/hw-secure-boot-firmware/audit"): {c[0]: True for c in FWHWFW.COLS_HW_SECURE_BOOT},
    ("POST", "/api/v1/network/branch-pos-pci-segmentation/audit"): {c[0]: True for c in FWPCI.COLS_BRANCH_POS_PCI},
    ("POST", "/api/v1/network/ipv6-transition-tunnel/audit"): {c[0]: True for c in FWV6TR.COLS_IPV6_TRANSITION},
    ("POST", "/api/v1/network/policy-shadow-any-governance/audit"): {c[0]: True for c in FWPOLG.COLS_POLICY_GOVERNANCE},
    ("POST", "/api/v1/network/govcloud-privatelink-interconnect/audit"): {c[0]: True for c in FWGCLD.COLS_GOVCLOUD_INTERCONNECT},
    ("POST", "/api/v1/network/ai-llm-mcp-egress-gateway/audit"): {c[0]: True for c in FWAIGW.COLS_AI_MCP_EGRESS},
    ("POST", "/api/v1/network/nat-pool-session-dos/audit"): {c[0]: True for c in FWNDOS.COLS_NAT_SESSION_DOS},
    ("POST", "/api/v1/network/appid-l7-identity-firewall/audit"): {c[0]: True for c in FWAPID.COLS_APPID_IDENTITY},
    ("POST", "/api/v1/network/dns-rpz-tunneling-defense/audit"): {c[0]: True for c in FWDRPZ.COLS_DNS_RPZ},
    ("POST", "/api/v1/network/k8s-gateway-api-ingress/audit"): {c[0]: True for c in FWK8GW.COLS_K8S_GATEWAY},
    ("POST", "/api/v1/network/webrtc-turn-media-perimeter/audit"): {c[0]: True for c in FWTURN.COLS_WEBRTC_TURN},
    ("POST", "/api/v1/network/net-dr-golden-rollback/audit"): {c[0]: True for c in FWNDRB.COLS_NET_DR_ROLLBACK},
    ("POST", "/api/v1/network/ztna-clientless-rdp-ssh-bastion/audit"): {c[0]: True for c in FWZTBAS.COLS_ZTNA_BASTION},
    ("POST", "/api/v1/network/waf-api-schema-bot-defense/audit"): {c[0]: True for c in FWWAFB.COLS_WAF_API_BOT},
    ("POST", "/api/v1/network/cloud-egress-fqdn-nat-gateway/audit"): {c[0]: True for c in FWCEGR.COLS_CLOUD_EGRESS},
    ("POST", "/api/v1/network/sdwan-app-aware-overlay/audit"): {c[0]: True for c in FWSDWN.COLS_SDWAN_OVERLAY},
    ("POST", "/api/v1/network/bgp-flowspec-rtbh-ddos/audit"): {c[0]: True for c in FWFLWS.COLS_BGP_FLOWSPEC},
    ("POST", "/api/v1/network/nac-8021x-mab-quarantine/audit"): {c[0]: True for c in FWNACX.COLS_NAC_8021X},
    ("POST", "/api/v1/network/microsegmentation-host-firewall/audit"): {c[0]: True for c in FWUSEG.COLS_MICROSEG},
    ("POST", "/api/v1/network/pqc-hybrid-tls-ipsec-readiness/audit"): {c[0]: True for c in FWPQCR.COLS_PQC_PERIMETER},
    ("POST", "/api/v1/network/oob-console-bmc-security/audit"): {c[0]: True for c in FWOOBM.COLS_OOB_BMC},
    ("POST", "/api/v1/network/soar-automated-containment/audit"): {c[0]: True for c in FWSOAR.COLS_SOAR_CONTAINMENT},
    ("POST", "/api/v1/network/remediation-cli-synthesizer/generate"): {c[0]: True for c in FWREMC.COLS_REMEDIATION_CLI},
    ("POST", "/api/v1/network/compliance-poam-crosswalk/generate"): {c[0]: True for c in FWPOAM.COLS_COMPLIANCE_POAM},
    ("POST", "/api/v1/network/change-blast-radius/simulate"): {c[0]: True for c in FWBLAS.COLS_BLAST_RADIUS},
    ("POST", "/api/v1/network/executive-boardroom-scorecard/generate"): {c[0]: True for c in FWEXEC.COLS_BOARDROOM_SCORECARD},
    ("POST", "/api/v1/network/attack-path-lateral/analyze"): {c[0]: True for c in FWAPTH.COLS_ATTACK_PATH},
    ("POST", "/api/v1/network/cert-tls-fleet-radar/analyze"): {c[0]: True for c in FWCRAD.COLS_CERT_FLEET_RADAR},
    ("POST", "/api/v1/network/vpn-mesh-ha-failover/audit"): {c[0]: True for c in FWVPHA.COLS_VPN_HA_RESILIENCE},
    ("POST", "/api/v1/network/nat-policy-optimization/analyze"): {c[0]: True for c in FWPOPT.COLS_POLICY_OPTIMIZATION},
    ("POST", "/api/v1/network/vendor-migration-readiness/assess"): {c[0]: True for c in FWMIGR.COLS_VENDOR_MIGRATION},
    ("POST", "/api/v1/network/bgp-route-leak-rpki-guard/audit"): {c[0]: True for c in FWBGPGL.COLS_BGP_RPKI_GUARD},
    ("POST", "/api/v1/network/zero-trust-segmentation-maturity/assess"): {c[0]: True for c in FWZTMM.COLS_ZTMM_MATURITY},
    ("POST", "/api/v1/network/cloud-transit-peering/audit"): {c[0]: True for c in FWCTGW.COLS_CLOUD_TRANSIT},
    ("POST", "/api/v1/network/ot-ics-purdue-zone/audit"): {c[0]: True for c in FWOTPR.COLS_OT_PURDUE},
    ("POST", "/api/v1/network/egress-dlp-c2-beaconing/audit"): {c[0]: True for c in FWEGDL.COLS_EGRESS_DLP_C2},
    ("POST", "/api/v1/network/ddos-rate-limit-scrubbing/audit"): {c[0]: True for c in FWDDSR.COLS_DDOS_SCRUBBING},
    ("POST", "/api/v1/network/dns-security-dnssec-rpz/audit"): {c[0]: True for c in FWDNSR.COLS_DNS_SECURITY},
    ("POST", "/api/v1/network/compliance-evidence-packager/generate"): {c[0]: True for c in FWEVPK.COLS_EVIDENCE_PACKAGER},
    ("POST", "/api/v1/network/k8s-cni-networkpolicy/audit"): {c[0]: True for c in FWK8NP.COLS_K8S_CNI_NETPOL},
    ("POST", "/api/v1/network/enterprise-wifi-8021x-wips/audit"): {c[0]: True for c in FWEWIPS.COLS_WIFI_8021X},
    ("POST", "/api/v1/network/soc-netflow-siem-coverage/audit"): {c[0]: True for c in FWSOCT.COLS_SOC_TELEMETRY},
    ("POST", "/api/v1/network/sase-sse-casb-swg/audit"): {c[0]: True for c in FWSSWG.COLS_SASE_SSE},
    ("POST", "/api/v1/network/api-gateway-waf-owasp/audit"): {c[0]: True for c in FWAPIG.COLS_API_GW_WAF},
    ("POST", "/api/v1/network/pqc-crypto-agility-inventory/audit"): {c[0]: True for c in FWPQCI.COLS_PQC_INVENTORY},
    ("POST", "/api/v1/network/campus-nac-8021x-mab/audit"): {c[0]: True for c in FWCNAC.COLS_CAMPUS_NAC},
    ("POST", "/api/v1/network/sdwan-overlay-sla-ipsec/audit"): {c[0]: True for c in FWSDWO.COLS_SDWAN_OVERLAY},
    ("POST", "/api/v1/network/oob-bmc-console-airgap/audit"): {c[0]: True for c in FWOOBAG.COLS_OOB_AIRGAP},
    ("POST", "/api/v1/network/ipv6-dual-stack-parity/audit"): {c[0]: True for c in FWV6PR.COLS_IPV6_PARITY},
    ("POST", "/api/v1/network/service-mesh-mtls-east-west/audit"): {c[0]: True for c in FWSMMT.COLS_SERVICE_MESH_MTLS},
    ("POST", "/api/v1/network/ha-firmware-cve-lifecycle/audit"): {c[0]: True for c in FWFWLV.COLS_FW_LIFECYCLE},
    ("POST", "/api/v1/network/resilience-dr-tabletop/score"): {c[0]: True for c in FWDRTB.COLS_NET_DR_SCORER},
    ("POST", "/api/v1/network/split-tunnel-local-breakout/audit"): {c[0]: True for c in FWST.COLS_SPLIT_TUNNEL_BREAKOUT},
    ("POST", "/api/v1/network/macsec-link-encryption/audit"): {c[0]: True for c in FWMAC.COLS_MACSEC_LINK_ENCRYPTION},
    ("POST", "/api/v1/network/api-gateway-mtls/audit"): {c[0]: True for c in FWAGW.COLS_API_GATEWAY_MTLS},
    ("POST", "/api/v1/network/snmp-telemetry-security/audit"): {c[0]: True for c in FWSNMP.COLS_SNMP_TELEMETRY_SECURITY},
    ("POST", "/api/v1/network/packet-broker-tap/audit"): {c[0]: True for c in FWNPB.COLS_PACKET_BROKER_TAP},
    ("POST", "/api/v1/network/snmp-telemetry-security/audit"): {c[0]: True for c in FWSNMP.COLS_SNMP_TELEMETRY_SECURITY},
    ("POST", "/api/v1/network/bgp-rpki-manrs/audit"): {c[0]: True for c in FWRPKI.COLS_BGP_RPKI_MANRS},
    ("POST", "/api/v1/network/dhcp-ipam-security/audit"): {c[0]: True for c in FWDHCP.COLS_DHCP_IPAM_SECURITY},
    ("POST", "/api/v1/network/api-gateway-mtls/audit"): {c[0]: True for c in FWAGW.COLS_API_GATEWAY_MTLS},
    ("POST", "/api/v1/network/macsec-link-encryption/audit"): {c[0]: True for c in FWMAC.COLS_MACSEC_LINK_ENCRYPTION},
    ("POST", "/api/v1/network/iot-nac-profiling/audit"): {c[0]: True for c in FWIOT.COLS_IOT_NAC_PROFILING},
    ("POST", "/api/v1/network/san-storage-network/audit"): {c[0]: True for c in FWSAN.COLS_SAN_STORAGE_NETWORK},
    ("POST", "/api/v1/network/cdn-edge-bot-shield/audit"): {c[0]: True for c in FWCDN.COLS_CDN_EDGE_BOT_SHIELD},
    ("POST", "/api/v1/network/email-gateway-dmarc/audit"): {c[0]: True for c in FWMAIL.COLS_EMAIL_GATEWAY_DMARC},
    ("POST", "/api/v1/network/oob-bastion-console/audit"): {c[0]: True for c in FWOOB.COLS_OOB_BASTION_CONSOLE},
    ("POST", "/api/v1/network/wan-cloud-interconnect/audit"): {c[0]: True for c in FWWAN.COLS_WAN_CLOUD_INTERCONNECT},
    ("POST", "/api/v1/network/ntp-time-security/audit"): {c[0]: True for c in FWNTP.COLS_NTP_TIME_SECURITY},
    ("POST", "/api/v1/network/rule-decommission/audit"): {c[0]: True for c in FWRD.COLS_RULE_DECOMMISSION},
    ("POST", "/api/v1/network/dnssec-zone-security/audit"): {c[0]: True for c in FWDNSSEC.COLS_DNSSEC_ZONE_SECURITY},
    ("POST", "/api/v1/network/voip-sip-sbc/audit"): {c[0]: True for c in FWVOIP.COLS_VOIP_SIP_SBC},
    ("POST", "/api/v1/network/evpn-vxlan-fabric/audit"): {c[0]: True for c in FWEVPN.COLS_EVPN_VXLAN_FABRIC},
    ("POST", "/api/v1/network/change-blast-radius/audit"): {c[0]: True for c in FWCBR.COLS_CHANGE_BLAST_RADIUS},
    ("POST", "/api/v1/network/config-backup-dr/audit"): {c[0]: True for c in FWBK.COLS_CONFIG_BACKUP_DR},
    ("POST", "/api/v1/network/ips-threat-prev/audit"): {c[0]: True for c in FWIPS.COLS_IPS_THREAT_PREV},
    ("POST", "/api/v1/network/aaa-radius-tacacs/audit"): {c[0]: True for c in FWAAA.COLS_AAA_RADIUS_TACACS},
    ("POST", "/api/v1/network/pki-cert-lifecycle/audit"): {c[0]: True for c in FWPKI.COLS_PKI_CERT_LIFECYCLE},
    ("POST", "/api/v1/network/swg-egress-proxy/audit"): {c[0]: True for c in FWSWG.COLS_SWG_EGRESS_PROXY},
    ("POST", "/api/v1/network/microseg-east-west/audit"): {c[0]: True for c in FWMS.COLS_MICROSEG_EAST_WEST},
    ("POST", "/api/v1/network/adc-loadbalancer/audit"): {c[0]: True for c in FWADC.COLS_ADC_LB},
    ("POST", "/api/v1/network/netflow-ndr/audit"): {c[0]: True for c in FWNF.COLS_NETFLOW_NDR},
    ("GET", "/api/v1/assets/eol-radar"): {"items": {c[0]: True for c in EOLR.COLS_EOL_RADAR}, "summary": True, **_ENV},
    ("GET", "/api/v1/netcfg/{aid}/security-diff"): {"asset_id": True, "version_a": True, "version_b": True, "findings": True, "summary": True, "risk": True, "vendor": True},
    ("GET", "/api/v1/security/threat-intel"): {"items": {c[0]: True for c in TI.COLS_THREAT_INTEL}, "providers": True, **_ENV},
    ("GET", "/api/v1/security/kev-priority"): {"items": {c[0]: True for c in KEVPRIO.COLS_KEV_PRIORITY}, "summary": True, **_ENV},
    ("GET", "/api/v1/sbom/agent-osv"): {"items": {c[0]: True for c in COLS_SBOM_AGENT_OSV}, **_ENV},
    ("GET", "/api/v1/security/threat-intel/mitre"): {"collections": True, "count": True},
    ("GET", "/api/v1/sbom/registry-drift"): {"items": True, "count": True},
    ("POST", "/api/v1/sbom/patch-sla/sync"): {"source": True, "synced_total": True, "by_source": True, "synced_at": True},
    ("GET", "/api/v1/sbom/software-license-cmdb-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/fim-hostfw-patching-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/pam-waiver-poam-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/endpoint-agent-hygiene-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/cloud-posture-evidence-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/acr-cert-automation-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/supply-chain-provenance-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/os-hardening-baseline-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/crypto-posture-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/sbom/vendor-scrm-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "vendors": True},
    ("GET", "/api/v1/sbom/container-compliance-audit"): {"audited_at": True, "frameworks": True, "summary": True, "workloads": True},
    ("GET", "/api/v1/sbom/fleet-drift-audit"): {"generated_at": True, "fleet_score": True, "fleet_grade": True, "hosts_total": True, "hosts_with_kev": True, "hosts_eol": True, "hosts": True},
    ("GET", "/api/v1/sbom/patch-sla"): {"advisories": True, "count": True, "overdue_count": True, "sla_policy": True},
    ("POST", "/api/v1/sbom/linux-advisories/sync"): {"provider": True, "synced_total": True, "by_provider": True, "synced_at": True},
    ("GET", "/api/v1/sbom/linux-advisories"): {"advisories": True, "count": True},
    ("GET", "/api/v1/sbom/deps-dev"): {"packages": True, "count": True},
    ("POST", "/api/v1/compliance/nist-oscal-baselines/sync"): {"provider": True, "baselines": True, "synced_at": True},
    ("GET", "/api/v1/compliance/nist-oscal-baselines"): {"provider": True, "baselines": True, "controls": True, "count": True},
    ("POST", "/api/v1/compliance/nist-oscal-sync"): {"provider": True, "version": True, "oscal_version": True, "families_count": True, "controls_count": True, "enhancements_count": True},
    ("POST", "/api/v1/compliance/backup-restore-tests"): {"target_label": True, "status": True, "integrity_ok": True, "tables_verified": True, "rto_ms": True, "snapshot_sha256": True, "tested_at": True},
    ("GET", "/api/v1/compliance/identity-zero-trust-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/enterprise-server-posture"): {"audited_at": True, "frameworks": True, "summary": True, "pillars": True, "top_remediation_actions": True},
    ("GET", "/api/v1/compliance/dcim-physical-power-audit"): {"audited_at": True, "frameworks": True, "summary": True, "racks": True, "circuits": True, "rooms": True, "findings": True},
    ("GET", "/api/v1/compliance/monitoring-availability-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/privacy-training-ato-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/api-token-webhook-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/vuln-scan-hostkey-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/tenancy-rbac-isolation-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/backup-restore-resilience-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/mfa-passkey-session-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/ir-runbook-readiness-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/password-policy-hygiene-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/siem-syslog-forwarding-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/encryption-at-rest-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/ntp-time-sync-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/agent-update-integrity-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/self-backup-resilience-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/kev-patch-sla-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/inbound-webhook-security-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/service-dependency-spof-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/ad-directory-hygiene-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/sso-federation-security-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/eol-lifecycle-risk-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/ai-egress-governance-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/pii-dlp-guardrail-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/export-control-itar-ear-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/service-restarter-sod-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/threat-intel-ioc-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/dfars-cui-reporting-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/agent-script-guard-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/bod2602-edge-eos-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/cmmc-sprs-readiness-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/bod2604-ssvc-sla-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/fedramp-conmon-cadence-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/disa-stig-cat1-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/pia-sorn-privacy-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/dr-tabletop-cadence-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/ssp-ato-freshness-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/mcp-tool-governance-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/quarterly-access-review-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/config-baseline-drift-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/security-training-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/risk-waiver-expiry-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/esign-approval-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/audit-bundle-freshness-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/audit-pbc-readiness-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/evidence-vault-custody-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/host-port-exposure-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/cert-ct-radar-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/agency-checklist-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/cmdb-sync-integrity-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/chatops-itsm-delivery-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/vendor-risk-attestation-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/agent-telemetry-hygiene-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/servicenow-sync-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/supply-chain-ndaa-taa-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/statuspage-sla-comms-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/config-export-hygiene-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/access-review-policy-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/dr-readiness-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/audit-log-retention-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/incident-sla-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "findings": True},
    ("GET", "/api/v1/compliance/change-control-audit"): {"audited_at": True, "frameworks": True, "summary": True, "findings": True},
    ("GET", "/api/v1/compliance/server-readiness-bundle"): {"generated_at": True, "frameworks": True, "summary": True, "pillars": True, "priorities": True},
    ("GET", "/api/v1/compliance/pki-tls-audit"): {"audited_at": True, "frameworks": True, "summary": True, "thresholds": True, "certificates": True},
    ("GET", "/api/v1/compliance/backup-restore-tests"): {"nist_controls": True, "cp9_compliant": True, "pass_rate_pct": True, "last_verified_at": True, "tests": True, "count": True},
    ("GET", "/api/v1/compliance/evidence-pack"): {"framework": True, "generated_at": True, "readiness_pct": True, "domains_with_evidence": True, "domains_total": True, "domains": True},
    ("GET", "/api/v1/compliance/nist-oscal-status"): {"provider": True, "synced": True, "version": True, "families_count": True, "controls_count": True, "families": True, "controls": True},
    ("GET", "/api/v1/sbom/kev-status"): {"provider": True, "total_entries": True, "ransomware_known": True, "last_synced_at": True},
    ("GET", "/api/v1/sbom/openssf-scorecard"): {"scorecards": True, "count": True},
    ("POST", "/api/v1/security/password-breach-check"): {"breached": True, "breach_count": True, "nist_800_63b_compliant": True, "prefix": True},
    ("GET", "/api/v1/security/threat-intel/iocs"): {"items": {c[0]: True for c in COLS_THREAT_IOCS}, **_ENV},
    ("GET", "/api/v1/opportunity-radar/gsa-calc"): {"items": {c[0]: True for c in COLS_GSA_CALC}, **_ENV},
    ("GET", "/api/v1/statuspage/upstream"): {"items": {c[0]: True for c in COLS_UPSTREAM_RADAR}, **_ENV},
    ("GET", "/api/v1/security/cert-radar"): {"items": {c[0]: True for c in CRADAR.COLS_CERT_RADAR}, "summary": True, **_ENV},
    ("POST", "/api/v1/security/cert-radar/ct-sync"): {"ok": True, "domain": True, "source": True, "discovered": True, "shadow": True, "error": True, **_ENV},
    ("GET", "/api/v1/network/routing-audit"): {"items": {c[0]: True for c in RTAUD.COLS_ROUTING_AUDIT}, "summary": True, **_ENV},
    ("GET", "/api/v1/network/vpn-audit"): {"items": {c[0]: True for c in VPNAUD.COLS_VPN_AUDIT}, "summary": True, **_ENV},
    ("GET", "/api/v1/network/nat-route-audit"): {"items": {c[0]: True for c in NRAUD.COLS_NAT_ROUTE}, "summary": True, **_ENV},
    ("GET", "/api/v1/network/segmentation-matrix"): {"items": {c[0]: True for c in SEGMAT.COLS_SEG_VIOLATIONS}, "summary": True, "policies": True, **_ENV},
    ("POST", "/api/v1/network/segmentation-matrix"): {"policy": True, "mode": True, "audit_id": True, "verdict": True, "evidence_artifact_id": True, "report_sha256": True},
    ("GET", "/api/v1/network/policy-diff"): {"items": {c[0]: True for c in PDIFF.COLS_POLICY_DIFF}, "summary": True, **_ENV},
    ("GET", "/api/v1/compliance/ssp-workbench"): {"items": {c[0]: True for c in SSPWB.COLS_SSP_NARRATIVES}, "summary": True, "system_profile": True, "oscal_preview": True, **_ENV},
    ("POST", "/api/v1/compliance/ssp-workbench"): {"item": True, "revision": True, "replayed": True},
    ("GET", "/api/v1/opportunity-radar"): {"items": {c[0]: True for c in OPPRAD.COLS_OPPORTUNITY_RADAR}, "summary": True, **_ENV},
    ("POST", "/api/v1/opportunity-radar"): {"item": True, "replayed": True},
    ("GET", "/api/v1/opportunity-radar/watchlists"): {"items": {c[0]: True for c in OPPRAD.COLS_OPPORTUNITY_WATCHLISTS}, **_ENV},
    ("POST", "/api/v1/opportunity-radar/watchlists"): {"item": True},
    ("GET", "/api/v1/cmdb/search"): {"query": True, "category": True, "total": True, "counts": True, "results": True},
    ("POST", "/api/v1/opportunity-radar/sync-federal-register"): {"term": True, "total_count": True, "fetched": True, "ingested": True, "deduped": True},
    ("POST", "/api/v1/opportunity-radar/sync-usaspending"): {"keyword": True, "fetched": True, "ingested": True, "deduped": True},
    ("POST", "/api/v1/opportunity-radar/sync-gsa-calc"): {"ok": True, "keyword": True, "fetched": True, "saved": True, "summary": True},
    ("POST", "/api/v1/opportunity-radar/sync-grants-gov"): {"keyword": True, "opp_statuses": True, "hit_count": True, "fetched": True, "ingested": True, "deduped": True},
    ("POST", "/api/v1/opportunity-radar/{item_id}/promote"): {"already_promoted": True, "item": True, "opp_id": True, "opp_number": True, "doc_id": True, "price_model_id": True, "library_matches": True, "links": True},
    ("GET", "/api/v1/compliance/pia-register"): {"items": {c[0]: True for c in PIAREG.COLS_PIA_REGISTER}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/pia-register"): {"item": True, "replayed": True},
    ("GET", "/api/v1/compliance/risk-waivers"): {"items": {c[0]: True for c in RWAIV.COLS_RISK_WAIVERS}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/risk-waivers"): {"item": True, "replayed": True},
    ("GET", "/api/v1/security/access-reviews"): {"items": {c[0]: True for c in ACCREV.COLS_ACCESS_REVIEWS}, "summary": True, **_ENV},
    ("POST", "/api/v1/security/access-reviews"): {"action": True, "campaign": True, "item": True, "idempotent_replay": True},
    ("GET", "/api/v1/security/ir-runbooks"): {"items": {c[0]: True for c in IRRB.COLS_IR_EXERCISES}, "summary": True, "playbooks": True, **_ENV},
    ("POST", "/api/v1/security/ir-runbooks"): {"action": True, "runbook": True, "exercise": True, "idempotent_replay": True},
    ("GET", "/api/v1/compliance/dr-exercises"): {"items": {c[0]: True for c in DREX.COLS_DR_EXERCISES}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/dr-exercises"): {"target": True, "exercise": True, "evidence": True, "idempotent_replay": True},
    ("GET", "/api/v1/compliance/security-training"): {"items": {c[0]: True for c in SECTRN.COLS_SECURITY_TRAINING}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/security-training"): {"completion": True, "course": True, "idempotent_replay": True},
    ("GET", "/api/v1/compliance/config-baselines"): {"items": {c[0]: True for c in CFGBL.COLS_CONFIG_BASELINES}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/config-baselines"): {"baseline": True, "initial_check": True, "idempotent_replay": True},
    ("GET", "/api/v1/compliance/vendor-risk"): {"items": {c[0]: True for c in VRISK.COLS_VENDOR_RISK}, "summary": True, **_ENV},
    ("POST", "/api/v1/compliance/vendor-risk"): {"vendor": True, "attestations": True, "idempotent_replay": True},
    ("POST", "/api/v1/network/remediation-plan"): {**{c[0]: True for c in FWREM.COLS_REMEDIATION_PLAN}, "pre_checks": True, "backup_commands": True, "remediation_steps": True, "full_apply_script": True, "full_rollback_script": True, "markdown_change_plan": True, "blast_radius": True, "compliance_scorecard": True},
    ("GET", "/api/v1/network/remediation-plan/samples"): {"vendor": True, "vendor_label": True, "sample_config": True, "vendors": True},
    ("GET", "/api/v1/network/intel/rpki"): {**{c[0]: True for c in NINT.COLS_RPKI}, "validating_roas": True},
    ("GET", "/api/v1/network/intel/cloud-match"): {**{c[0]: True for c in NINT.COLS_CLOUD_MATCH}, "matches": True, "synced": True},
    ("GET", "/api/v1/network/intel/rdap"): {**{c[0]: True for c in NINT.COLS_RDAP}, "cidrs": True},
    ("GET", "/api/v1/network/intel/asn"): {**{c[0]: True for c in NINT.COLS_ASN}, "sample_prefixes": True},
    ("GET", "/api/v1/network/intel/peeringdb"): {**{c[0]: True for c in NINT.COLS_PEERINGDB}, "aka": True, "website": True},
    ("GET", "/api/v1/network/intel/urlscan"): {c[0]: True for c in NINT.COLS_URLSCAN},
    ("GET", "/api/v1/network/intel/mitre-attack"): {c[0]: True for c in NINT.COLS_MITRE_ATTACK},
    ("GET", "/api/v1/network/intel/bgp-origin-audit"): {c[0]: True for c in NINT.COLS_BGP_ORIGIN_AUDIT},
    ("GET", "/api/v1/network/intel/summary"): {c[0]: True for c in NINT.COLS_INTEL_SUMMARY},
    ("POST", "/api/v1/network/intel/public-blocklist-sync"): {c[0]: True for c in NINT.COLS_PUBLIC_BLOCKLIST_SYNC},
    ("GET", "/api/v1/network/intel/perimeter-scoreboard"): {c[0]: True for c in NINT.COLS_PERIMETER_SCOREBOARD},
    ("POST", "/api/v1/network/intel/perimeter-batch"): {c[0]: True for c in NINT.COLS_PERIMETER_SCOREBOARD},
    ("GET", "/api/v1/network/intel/perimeter-audit"): {c[0]: True for c in NINT.COLS_PERIMETER_AUDIT},
    ("GET", "/api/v1/network/intel/tls-audit"): {c[0]: True for c in NINT.COLS_TLS_AUDIT},
    ("GET", "/api/v1/network/intel/http-headers"): {c[0]: True for c in NINT.COLS_HTTP_HEADERS},
    ("GET", "/api/v1/network/intel/domain-posture"): {c[0]: True for c in NINT.COLS_DOMAIN_POSTURE},
    ("GET", "/api/v1/network/intel/github-release"): {**{c[0]: True for c in NINT.COLS_GITHUB_RELEASE}, "prerelease": True},
    ("POST", "/api/v1/network/intel/ioc-sync"): {c[0]: True for c in NINT.COLS_IOC_SYNC},
    ("GET", "/api/v1/network/intel/ipinfo"): {**{c[0]: True for c in NINT.COLS_IPINFO}},
    ("POST", "/api/v1/network/policy-diff"): {
        **{c[0]: True for c in PDIFF.COLS_POLICY_DIFF},
        "summary": True, "rule_diff": True, "newly_exposed_ports": True,
        "resolved_exposures": True, "hygiene_regressions": True,
        "hygiene_resolved": True, "idempotent_replay": True,
    },
    ("GET", "/api/v1/integrations/jira-pagerduty"): {"items": {c[0]: True for c in jirapd.COLS_CONN}, **_ENV},
    ("GET", "/api/v1/integrations/jira-pagerduty/items"): {"items": {c[0]: True for c in jirapd.COLS_ITEM}, **_ENV},
    ("GET", "/api/v1/integrations/chatops-itsm/targets"): {"items": {c[0]: True for c in CIT.COLS_TARGET}, **_ENV},
    ("GET", "/api/v1/integrations/chatops-itsm/deliveries"): {"items": {c[0]: True for c in CIT.COLS_DELIVERY}, **_ENV},
    ("GET", "/api/v1/integrations/chatops-itsm/links"): {"items": {c[0]: True for c in CIT.COLS_LINK}, **_ENV},
    ("POST", "/api/v1/integrations/chatops-itsm/pagerduty/webhook/{tid}"): True,
    ("GET", "/api/v1/compliance/overlays/{key}"): True,
    ("GET", "/api/v1/systems/{sid}/poam"): True,   # one OSCAL document built from a fixed schema (grc.oscal_poam), not table rows
    ("GET", "/api/v1/token"): {k: True for k in ("allow_ips", "client_id", "expires_in", "kind", "name", "org_id", "rate_limit_per_minute", "scopes")},
    ("POST", "/api/v1/tickets"): {k: True for k in ("created", "due", "group_name", "id", "key", "org_id", "priority", "status", "title")},
    ("DELETE", "/api/v1/dependencies/{dep_id}"): {"deleted": True, "id": True},
    ("GET", "/api/v1/ai/status"): {
        "enabled": True, "killed": True, "kill_reason": True, "kill_ts": True, "kill_by": True,
        "provider": True, "model": True, "template_version": True, "egress_mode": True,
        "egress_ok": True, "egress_reason": True, "licensed_text_allowed": True,
        "runs_today": True, "max_runs_per_day": True, "tenant_optin_platform": True,
        "tenant_ai_enabled": True, "attestation_policy": True,
        "golden_families": {"family": True, "cases": True, "state": True, "pass": True, "agree": True, "citation_fail": True, "ts": True},
    },
    ("GET", "/api/v1/ai/runs/{run_id}"): {
        **{c[0]: True for c in AIE.COLS_AI_RUNS},
        "proposed_status": True, "reasoning": True,
        "citations": {"artifact_id": True, "quote": True, "supports": True, "start": True, "end": True, "line": True},
        "missing_evidence": True, "confidence": True, "redaction_summary": True,
        "attestation_required": True, "control_eval_state": True, "decided_by": True,
    },
    ("POST", "/api/v1/ai/evaluate"): {
        "run_id": True, "state": True, "message": True, "cached": True,
        "advisory_only": True, "attestation_required": True,
        "proposed_status": True, "citations_count": True, "redaction_summary": True,
    },
    ("POST", "/api/v1/ai/redact-preview"): {"redacted_text": True, "redaction_summary": True, "total_redacted": True},
    ("POST", "/api/v1/ai/golden/{family}/run"): {
        "id": True, "family": True, "cases": True, "agree": True, "citation_fail": True,
        "pass": True, "model": True, "model_digest": True, "template_version": True, "ts": True,
    },
    ("POST", "/api/v1/ai/kill"): {"killed": True, "enabled": True, "reason": True, "ts": True, "by": True},
    ("GET", "/api/v1/report-builder/schema"): True,
    ("GET", "/api/v1/report-builder/saved/{rid}"): True,
    ("POST", "/api/v1/report-builder/preview"): True,
    ("POST", "/api/v1/report-builder/saved"): True,
    ("DELETE", "/api/v1/report-builder/saved/{rid}"): {"deleted": True, "id": True},

    ("GET", "/api/v1/dependencies/blast-radius"): {
        "seeds": {"id": True, "name": True, "site": True, "type": True, "criticality": True},
        "upstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True},
        "downstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True, "path": True},
        "upstream_count": True, "direct_downstream_count": True, "transitive_downstream_count": True,
        "total_downstream_count": True, "impacted_assets_count": True, "impacted_services_count": True,
        "max_criticality": True, "impact_tier": True, "max_depth": True, "max_depth_reached": True,
        "cycles_detected": True, "summary": True,
    },
    ("GET", "/api/v1/evidence/artifacts/{aid}"): {**{c[0]: True for c in EA.COLS_ARTIFACTS}, "extracted_text": True, "links": {"id": True, "framework_key": True, "control_id": True, "assessment_ref": True, "linked_by": True, "linked_ts": True}},
    ("POST", "/api/v1/evidence/artifacts/{aid}/verify"): {"artifact_id": True, "org_id": True, "expected_sha256": True, "actual_sha256": True, "verified_ok": True, "reason": True, "verified_ts": True},
    ("POST", "/api/v1/evidence/class-c"): {**{c[0]: True for c in EA.COLS_CLASS_C}, "checklist": {"label": True, "checked": True}, "artifact_ids": True},
    ("POST", "/api/v1/oscal/diffs"): {**{c[0]: True for c in EA.COLS_OSCAL_DIFFS}, "summary": True, "newly_passing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "newly_failing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "unchanged": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "added": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "removed": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "rows": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}},
    ("GET", "/api/v1/oscal/diffs/{did}"): {**{c[0]: True for c in EA.COLS_OSCAL_DIFFS}, "summary": True, "newly_passing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "newly_failing": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "unchanged": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "added": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "removed": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}, "rows": {"control_id": True, "title": True, "change": True, "baseline_state": True, "current_state": True, "baseline_reason": True, "current_reason": True, "description": True}},
    ("GET", "/api/v1/pathtrace/{tid}"): {**{c[0]: True for c in PT.COLS_TRACES}, "summary": True, "hops": {"hop_order": True, "stage": True, "stage_label": True, "asset_id": True, "device_name": True, "input_tuple": True, "translated_tuple": True, "verdict": True, "matched_rule": True, "redundancy": True, "redundancy_label": True, "evidence": True}},
    ("POST", "/api/v1/pathtrace/run"): {**{c[0]: True for c in PT.COLS_TRACES}, "summary": True, "hops": {"hop_order": True, "stage": True, "stage_label": True, "asset_id": True, "device_name": True, "input_tuple": True, "translated_tuple": True, "verdict": True, "matched_rule": True, "redundancy": True, "redundancy_label": True, "evidence": True}},
    ("POST", "/api/v1/pathtrace/{tid}/link-service"): {"trace_id": True, "created_edges": True, "updated_edges": True, "edges": {"id": True, "source_id": True, "target_id": True, "redundancy": True, "action": True}},
    ("POST", "/api/v1/intel/awards/import"): {c[0]: True for c in INT.COLS_IMPORT_RESULT},
    ("GET", "/api/v1/intel/entities/{uei}"): {**{c[0]: True for c in INT.COLS_ENTITY}, "sb_types": True, "naics": True, "awards_count": True, "total_obligated": True, "total_potential": True},
    ("GET", "/api/v1/intel/edgar"): {"companies": True, "count": True, "source": True, "cached": True},
    ("GET", "/api/v1/intel/agencies"): {"agencies": True, "count": True, "source": True, "cached": True},
    ("GET", "/api/v1/intel/fx-rates"): {"rates": True, "count": True, "amount_usd": True, "source": True, "cached": True},
    ("POST", "/api/v1/intel/watch"): {c[0]: True for c in INT.COLS_WATCH},
    ("GET", "/api/v1/exec/summary"): {"as_of": True, "quarter": True, "org_id": True, "headlines": True, "pipeline_by_stage": True, "backlog_by_customer_type": True, "utilization_by_dept": True, "decisions_waiting": True, "top_risks": True, "service_health": True, "budget": True, "trend_4q": True},
    ("GET", "/api/v1/proposals/win-loss/summary"): {"total": True, "won": True, "lost": True, "no_bid": True, "decided": True, "win_rate_count_pct": True, "win_rate_value_pct": True, "won_value": True, "lost_value": True, "total_bp_cost": True, "bp_roi": True, "avg_price_delta_pct": True, "by_reason": True},
    ("GET", "/api/v1/contracts/ecfr"): {"titles": True, "summary": True, "key_parts": True, "parts": True, "source": True, "cached": True},
    ("GET", "/api/v1/contracts/federal-register"): {"rules": True, "count": True, "total_cached": True, "source": True},
    ("GET", "/api/v1/contracts/proposal-boe-pack"): {"generated_at": True, "scope": True, "readiness_score": True, "checks_passed": True, "checks_total": True, "gaps": True, "checks": True, "summary": True},
    ("GET", "/api/v1/contracts/teaming-oci-audit"): {"generated_at": True, "teaming_score": True, "teaming_grade": True, "summary": True, "workshare_alerts": True, "oci_alerts": True, "findings": True, "agreements": True},
    ("GET", "/api/v1/contracts/burn-runway-forecast"): {"generated_at": True, "funding_runway_score": True, "funding_runway_grade": True, "summary": True, "lof_alerts": True, "clins": True},
    ("GET", "/api/v1/contracts/wrap-rate-pricing-audit"): {"generated_at": True, "pricing_integrity_score": True, "pricing_integrity_grade": True, "summary": True, "flagged": True, "proposals": True},
    ("GET", "/api/v1/contracts/gfp-property-audit"): {"generated_at": True, "pmsa_score": True, "grade": True, "pmsa_status": True, "dfars_withholding_exposure_pct": True, "summary": True, "by_contract": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/small-business-plan-audit"): {"generated_at": True, "sb_compliance_score": True, "grade": True, "cpars_sb_rating_forecast": True, "liquidated_damages_exposure_dollars": True, "summary": True, "by_contract": True, "plans": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/labor-clearance-audit"): {"generated_at": True, "labor_compliance_score": True, "grade": True, "dol_backpay_exposure_dollars": True, "monthly_blocked_revenue_dollars": True, "key_personnel_fill_rate_pct": True, "clearance_ready_pct": True, "summary": True, "by_contract": True, "roster": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/ethics-mandatory-disclosure-audit"): {"generated_at": True, "ethics_compliance_score": True, "grade": True, "debarment_risk_level": True, "portfolio_training_pct": True, "sam_screening_pct": True, "total_active_exclusions": True, "total_unrefunded_overpayments_dollars": True, "summary": True, "by_unit": True, "controls": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/privacy-data-governance-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "classification_filter": True, "status_filter": True, "residency_only_filter": True, "summary": True, "by_classification": True, "systems": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/ai-governance-rmf-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "risk_tier_filter": True, "approval_status_filter": True, "summary": True, "by_risk_tier": True, "by_contract": True, "systems": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/vendor-tprm-soc2-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "tier_filter": True, "federal_workload_filter": True, "summary": True, "by_tier": True, "by_contract": True, "vendors": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/bcp-coop-resilience-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "framework_tier_filter": True, "mef_tier_filter": True, "status_filter": True, "sla_breach_only_filter": True, "summary": True, "by_framework_tier": True, "by_mef_tier": True, "plans": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/ma-novation-legal-hold-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "matter_type_filter": True, "status_filter": True, "spoliation_only_filter": True, "summary": True, "by_matter_type": True, "matters": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/esg-sustainability-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "reporting_regime_filter": True, "status_filter": True, "far23_only_filter": True, "summary": True, "by_reporting_regime": True, "programs": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/sam-license-trueup-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "license_metric_filter": True, "status_filter": True, "trueup_only_filter": True, "shelfware_only_filter": True, "summary": True, "by_license_metric": True, "entitlements": True, "findings": True, "remediation_plan": True, "references": True, "calculation_notes": True},
    ("GET", "/api/v1/contracts/cyber-insurance-liability-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "policy_tier_filter": True, "status_filter": True, "warranty_drift_only_filter": True, "uninsured_gap_only_filter": True, "summary": True, "policies": True, "findings": True, "prioritized_remediation": True, "standards_references": True, "calculation_notes": True},
    ("GET", "/api/v1/contracts/sbom-eo14028-assurance-audit"): {"generated_at": True, "as_of_date": True, "filters": True, "summary": True, "artifacts": True, "findings": True, "prioritized_remediation": True, "calculation_notes": True, "standards_references": True},
    ("GET", "/api/v1/contracts/nispom-fcl-physical-audit"): {"generated_at": True, "as_of_date": True, "contract_id_filter": True, "facility_type_filter": True, "clearance_level_filter": True, "status_filter": True, "fcl_risk_only_filter": True, "badge_exception_only_filter": True, "filters": True, "summary": True, "facilities": True, "findings": True, "prioritized_remediation": True, "standards_references": True, "calculation_notes": True},
    ("GET", "/api/v1/contracts/insider-threat-vetting-audit"): {"generated_at": True, "as_of_date": True, "filters": True, "summary": True, "programs": True, "findings": True, "prioritized_remediation": True, "calculation_notes": True, "standards_references": True},
    ("GET", "/api/v1/contracts/scrm-subcontractor-flowdown-audit"): {"generated_at": True, "as_of_date": True, "filters": True, "summary": True, "suppliers": True, "findings": True, "prioritized_remediation": True, "calculation_notes": True, "standards_references": True},
    ("GET", "/api/v1/contracts/sovereign-cloud-il5-boundary-audit"): {"generated_at": True, "as_of_date": True, "filters": True, "summary": True, "enclaves": True, "findings": True, "prioritized_remediation": True, "calculation_notes": True, "standards_references": True},
    ("GET", "/api/v1/contracts/finops-cloud-cost-audit"): {"generated_at": True, "contract_id_filter": True, "provider_filter": True, "environment_filter": True, "summary": True, "by_provider": True, "by_contract": True, "accounts": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/dcaa-timekeeping-audit"): {"generated_at": True, "contract_id_filter": True, "charge_type_filter": True, "audit_status_filter": True, "summary": True, "by_contract": True, "by_charge_type": True, "records": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/cyber-incident-sla-audit"): {"generated_at": True, "contract_id_filter": True, "regime_filter": True, "status_filter": True, "summary": True, "by_regime": True, "by_contract": True, "incidents": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/supply-origin-889-audit"): {"generated_at": True, "contract_id_filter": True, "baa_min_domestic_pct": True, "supply_origin_score": True, "grade": True, "procurement_risk_level": True, "total_order_value_dollars": True, "noncompliant_order_value_dollars": True, "fca_treble_exposure_dollars": True, "taa_compliant_pct": True, "ndaa_889_clean_pct": True, "summary": True, "by_contract": True, "items": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/export-foci-audit"): {"generated_at": True, "export_foci_score": True, "grade": True, "ddtc_dcsa_risk_level": True, "cui_enclave_ready_pct": True, "tcp_ready_pct": True, "average_sprs_score": True, "summary": True, "by_contract": True, "controls": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/cas-ics-audit"): {"generated_at": True, "cas_ics_score": True, "grade": True, "dcaa_audit_risk_level": True, "total_questioned_costs_dollars": True, "total_unallowable_flagged_dollars": True, "ics_on_time_pct": True, "ds1_compliant_pct": True, "summary": True, "by_segment": True, "filings": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/data-rights-ip-audit"): {"generated_at": True, "contract_id_filter": True, "sbir_warn_days": True, "ip_protection_score": True, "grade": True, "ip_forfeiture_risk_level": True, "total_ip_portfolio_value_dollars": True, "ip_value_at_risk_dollars": True, "marking_compliant_pct": True, "preaward_7017_pct": True, "summary": True, "by_contract": True, "assets": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/closeout-claims-audit"): {"generated_at": True, "contract_id_filter": True, "contract_type_filter": True, "closeout_windows_days": True, "closeout_readiness_score": True, "grade": True, "closeout_risk_level": True, "total_trapped_holdback_dollars": True, "total_open_rea_cda_dollars": True, "overdue_closeout_count": True, "quick_closeout_unlockable_dollars": True, "summary": True, "by_contract": True, "packages": True, "findings": True, "remediation_plan": True, "references": True},
    ("GET", "/api/v1/contracts/transition-clause-audit"): {"generated_at": True, "transition_readiness_score": True, "transition_readiness_grade": True, "summary": True, "overdue": True, "due_soon_14d": True, "missing_evidence": True, "flowdown_gaps": True},
    ("GET", "/api/v1/contracts/vehicle-ceiling-audit"): {"generated_at": True, "vehicle_health_score": True, "vehicle_health_grade": True, "summary": True, "alerts": True, "vehicles": True},
    ("GET", "/api/v1/exec/enterprise-tco-pack"): {"generated_at": True, "sizing_inputs": True, "live_instance_proof": True, "summary": True, "replaced_tool_breakdown": True},
    ("GET", "/api/v1/exec/enterprise-certification-pack"): {"generated_at": True, "release_milestone": True, "org_label": True, "certification_score": True, "grade": True, "certification_tier": True, "summary": True, "pillars": True, "attestation_manifest": True, "frameworks": True, "blockers": True, "executive_next_actions": True},
    ("GET", "/api/v1/exec/board-risk-register"): {"generated_at": True, "enterprise_risk_score": True, "enterprise_risk_grade": True, "summary": True, "risks": True},
    ("GET", "/api/v1/exec/buyer-readiness-dossier"): {"generated_at": True, "release_baseline": True, "overall_readiness_score": True, "overall_readiness_grade": True, "pillars": True, "standards_coverage": True},
    ("GET", "/api/v1/proposals/compliance-matrix-audit"): {"generated_at": True, "compliance_matrix_score": True, "compliance_matrix_grade": True, "summary": True, "critical_risks": True, "proposals": True},
    ("GET", "/api/v1/proposals/capture-roi-audit"): {"generated_at": True, "capture_roi_score": True, "capture_roi_grade": True, "summary": True, "top_loss_reasons": True, "agency_breakdown": True, "gate_gaps": True},
    ("GET", "/api/v1/contracts/cpars-narratives"): {"generated_at": True, "count": True, "total_matching": True, "portfolio_avg_cpars": True, "open_cpars_rebuttal_alerts": True, "narratives": True},
    ("GET", "/api/v1/ops/vendor-ticket-diagnostics"): {"generated_at": True, "sla_health_score": True, "sla_health_grade": True, "summary": True, "vendor_scorecard": True, "sla_breaches": True, "open_cases": True},
    ("GET", "/api/v1/contracts/evm-dcaa-audit"): {"generated_at": True, "dcaa_evm_score": True, "dcaa_evm_grade": True, "summary": True, "findings": True, "indirect_rates": True, "evm_snapshots": True, "clins": True},
    ("GET", "/api/v1/contracts/subcontractor-audit"): {"generated_at": True, "active_subcontractors": True, "compliant_subcontractors": True, "total_subcontract_value": True, "cpsr_readiness_score": True, "cpsr_grade": True, "sb_goals": True, "findings": True, "subcontractors": True},
    ("GET", "/api/v1/contracts/renewal-cliff"): {"as_of": True, "horizon_days": True, "total_active_contract_value": True, "revenue_at_risk": True, "options_value_at_risk": True, "buckets": True, "expiring_contracts": True, "pending_options": True, "recompete_gaps": True},
    ("GET", "/api/v1/exec/govcon-scorecard"): {"generated_at": True, "overall_score": True, "overall_grade": True, "pillars": True, "renewal_cliff_summary": True},
    ("GET", "/api/v1/contracts/past-performance/match"): {"query": True, "total": True, "matches": True},
    ("GET", "/api/v1/pricing/per-diem"): {"zip_code": True, "fiscal_year": True, "city": True, "state": True, "county": True, "meals": True, "lodging_by_month": True, "source": True, "cached": True, "estimate": True},
    ("GET", "/api/v1/pricing/escalation"): {"bls_cpi": True, "federal_holidays": True, "calculation": True},
    ("GET", "/api/v1/pricing/treasury"): {"record_date": True, "source": True, "cached": True, "rates": True, "calculation": True},
    ("GET", "/api/v1/exec/personas/{persona}"): {"persona": True, "title": True, "subtitle": True, "org_id": True, "tiles": True},
    ("POST", "/api/v1/exec/tile-prefs"): {c[0]: True for c in EXD.COLS_TILE_PREFS},
    ("POST", "/api/v1/exec/board-packs"): {c[0]: True for c in EXD.COLS_BOARD_PACKS},
    ("GET", "/api/v1/exec/board-packs/{pack_id}"): {**{c[0]: True for c in EXD.COLS_BOARD_PACKS}, "payload": True},
    ("GET", "/api/v1/exec/roi/presets"): {"presets": True, "categories": True},
    ("POST", "/api/v1/exec/roi/scenarios"): {**{c[0]: True for c in EXD.COLS_ROI_SCENARIOS}, "breakdown": True},
    ("POST", "/api/v1/proposals/{oid}/shred"): {c[0]: True for c in RFP.COLS_SHRED_RESULT},
    ("POST", "/api/v1/proposals/{oid}/requirements"): {c[0]: True for c in RFP.COLS_REQS},
    ("POST", "/api/v1/proposals/{oid}/outline"): {c[0]: True for c in RFP.COLS_OUTLINE},
    ("POST", "/api/v1/proposals/{oid}/reviews"): {c[0]: True for c in RFP.COLS_REVIEWS},
    ("GET", "/api/v1/proposals/{oid}/readiness"): {c[0]: True for c in RFP.COLS_READINESS},
    ("POST", "/api/v1/library/items"): {c[0]: True for c in PCL.COLS_LIB_ITEMS},
    ("GET", "/api/v1/library/items/{iid}"): {**{c[0]: True for c in PCL.COLS_LIB_ITEMS}, "body": True, "tags": True, "versions": {"version": True, "title": True, "status": True, "edited_by": True, "ts": True}},
    ("POST", "/api/v1/library/past-performance"): {c[0]: True for c in PCL.COLS_PP_REFS},
    ("POST", "/api/v1/library/key-personnel"): {c[0]: True for c in PCL.COLS_KEY_PERSONNEL},
    ("POST", "/api/v1/pricing/rates"): {c[0]: True for c in PRC.COLS_RATES},
    ("POST", "/api/v1/pricing/lcats"): {c[0]: True for c in PRC.COLS_LCATS},
    ("POST", "/api/v1/pricing/lcats/{lid}/benchmark"): {"id": True, "benchmark": True, "benchmark_ts": True},
    ("GET", "/api/v1/proposals/{oid}/price"): {
        "model": True, "periods": True, "period_totals": True, "clin_totals": True,
        "labor": True, "odcs": True, "totals": True, "ptw": True,
        "include_rates": True, "p75_warnings": True, "rate_set": True,
    },
    ("POST", "/api/v1/proposals/{oid}/price/labor"): {c[0]: True for c in PRC.COLS_LABOR},
    ("POST", "/api/v1/proposals/{oid}/price/odcs"): {c[0]: True for c in PRC.COLS_ODCS},
    ("GET", "/api/v1/teaming"): {"items": {c[0]: True for c in PRC.COLS_TEAMING}, "count": True, "summary": True},
    ("POST", "/api/v1/teaming"): {c[0]: True for c in PRC.COLS_TEAMING},
    ("GET", "/api/v1/connectors/status"): {
        "org_id": True,
        "falcon": {"enabled": True, "base_url": True, "secret_set": True, "sync_spotlight": True, "last_status": True, "last_sync_at": True},
        "ansible": {"env_enabled": True, "enabled": True, "default_timeout_sec": True},
        "cloud": {
            "aws": {"enabled": True, "auth_mode": True, "account_or_project": True, "region": True, "partition": True, "secret_set": True, "last_status": True, "last_sync_at": True},
            "azure": {"enabled": True, "auth_mode": True, "account_or_project": True, "region": True, "partition": True, "secret_set": True, "last_status": True, "last_sync_at": True},
            "gcp": {"enabled": True, "auth_mode": True, "account_or_project": True, "region": True, "partition": True, "secret_set": True, "last_status": True, "last_sync_at": True},
        },
    },
    ("GET", "/api/v1/changes/{cid}/blast-radius"): {
        "seeds": {"id": True, "name": True, "site": True, "type": True, "criticality": True},
        "upstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True},
        "downstream": {"id": True, "name": True, "site": True, "type": True, "depth": True, "criticality": True, "via_rel": True, "via_label": True, "path": True},
        "upstream_count": True, "direct_downstream_count": True, "transitive_downstream_count": True,
        "total_downstream_count": True, "impacted_assets_count": True, "impacted_services_count": True,
        "max_criticality": True, "impact_tier": True, "max_depth": True, "max_depth_reached": True,
        "cycles_detected": True, "summary": True,
    },
}
_SUB = {("GET", "/api/v1/changes"): {"approvals": {k: True for k in ("approver", "decision", "group_name", "step", "ts")}}}

def _tree(key, m):
    if key in _EXTRA_TREES: return copy.deepcopy(_EXTRA_TREES[key])
    if m["kind"] in ("doc", "oauth"): return None   # the OpenAPI document itself; the token answer (exempt)
    cols = {c[0]: True for c in m.get("cols") or ()} | _SUB.get(key, {})
    if m["kind"] in ("list", "list_py"): return {"items": cols, **_ENV}
    if m["kind"] in ("create", "item", "update"): return cols
    raise KeyError(f"no field allow-list for {key}")

PUBLIC.update({
    ("GET", "/api/v1/connectors/status"): _O("getEnterpriseConnectorsStatus", "Get enterprise connector configuration status", "assets:read", "Enterprise Connectors",
                                             desc="Returns enabled/configured status and last sync timestamps for CrowdStrike Falcon, Ansible runner, and AWS/Azure/GCP live inventory hooks. Secrets are never returned."),
    ("GET", "/api/v1/connectors/falcon/hosts"): _P("listFalconHosts", "List synced CrowdStrike Falcon hosts", "assets:read", "Enterprise Connectors", EC.COLS_FALCON_HOSTS,
                                                   desc="Lists tenant-scoped endpoints synced from CrowdStrike Falcon read-only inventory."),
    ("GET", "/api/v1/connectors/ansible/runs"): _P("listAnsibleRunnerRuns", "List Ansible runner execution history", "assets:read", "Enterprise Connectors", EC.COLS_ANSIBLE_RUNS,
                                                   desc="Lists tenant-scoped opt-in Ansible runner execution records with masked extra-vars and check-mode status."),
    ("GET", "/api/v1/connectors/cloud/resources"): _P("listCloudInventoryResources", "List synced AWS/Azure/GCP live inventory resources", "assets:read", "Enterprise Connectors", EC.COLS_CLOUD_RESOURCES,
                                                      desc="Lists tenant-scoped read-only cloud resources synced from AWS, Azure, or GCP live inventory connectors."),
})

PUBLIC.update({
    ("GET", "/api/v1/host-firewall/rules"): _P("listHostFirewallRules", "List host firewall rules", "compliance:read", "Host firewall", __import__("app.p4.hostfw", fromlist=["COLS_RULES"]).COLS_RULES,
                                              desc="Agent-managed host firewall rules requested through the Service Catalog, with approval and apply status. Scoped to the token's customers."),
    ("GET", "/api/v1/host-firewall/syncs"): _P("listHostFirewallSyncs", "List host firewall agent sync reports", "compliance:read", "Host firewall", __import__("app.p4.hostfw", fromlist=["COLS_SYNCS"]).COLS_SYNCS,
                                              desc="Reports sent by host agents: mode, detected backend, ruleset hashes, drift and command output."),
    ("GET", "/api/v1/host-firewall/inventory"): _P("listHostFirewallInventory", "List read-only host firewall inventory", "compliance:read", "Host firewall", __import__("app.p4.hostfw", fromlist=["COLS_INVENTORY"]).COLS_INVENTORY,
                                                  desc="Per-server host firewall mode (monitor_only or managed) and the latest read-only inventory reported by the agent."),
})
ALLOW = {k: _tree(k, m) for k, m in PUBLIC.items()}

def field_tree(method: str, path: str):
    """(known, tree) for a route template. known False: not a documented answer, so nothing may be returned to an API key."""
    k = (method, path)
    return (k in ALLOW, ALLOW.get(k))

def scope_fields() -> dict:
    """Fields each scope can return (union over its documented answers), for the README."""
    out = {}
    def keys(t, pre=""):
        if t is True or t is None: return set()
        r = set()
        for k, v in t.items():
            if k in _ENV and not pre: continue
            r |= {pre + k} if v is True else keys(v, (pre + k + ".") if k not in ("items",) else pre)
        return r
    for k, m in PUBLIC.items():
        if m.get("scope"): out.setdefault(m["scope"], set()).update(keys(ALLOW[k]))
    return {s: sorted(v) for s, v in sorted(out.items())}

GUARD = "version guard: answers 404 unsupported_version (or not_found) with the error envelope; documents nothing"
_UI = lambda *p: {(m, x): UI for m, x in p}
_MC = lambda *p: {(m, x): MACHINE for m, x in p}
INTERNAL = {}
INTERNAL.update(_MC(("POST", "/api/agent/enroll"), ("POST", "/api/agent/ingest"), ("POST", "/api/agent/job-result"), ("GET", "/api/agent/hostfw/desired"), ("POST", "/api/agent/hostfw/report"), ("POST", "/api/agent/telemetry"), ("GET", "/api/agent/service-restart/pending"), ("POST", "/api/agent/service-restart/report"), ("GET", "/api/agent/scripts/pending"), ("POST", "/api/agent/scripts/report"), ("GET", "/api/agent/script/{plat}"), ("GET", "/api/agent/script/{plat}/manifest"),
                    ("POST", "/api/snmp/ingest"), ("POST", "/api/backups/report"), ("POST", "/api/fim/report"), ("GET", "/api/fim/agent"), ("POST", "/api/oncall/trigger"), ("POST", "/api/topology/neighbors"), ("POST", "/api/meraki/webhook/{token}")))   # Meraki webhook receiver: URL token + sharedSecret, not the integrator API
INTERNAL.update(_UI(("GET", "/api/{name}"), ("GET", "/api/dcim/models"), ("GET", "/api/dcim/pdus/telemetry"), ("GET", "/api/vulnscan/findings"), ("GET", "/api/flows/series"), ("GET", "/api/flows/top"), ("GET", "/api/fwrules/retrievals/{rid}"),
                    ("GET", "/api/sbom/summary"), ("GET", "/api/fim/events"), ("GET", "/api/agent-telemetry/summary"), ("GET", "/api/agent-telemetry/asset/{aid}"), ("GET", "/api/service-restarter/jobs"), ("GET", "/api/agent-scripts/library"), ("GET", "/api/agent-scripts/jobs"), ("GET", "/api/assets/{aid}/interfaces"), ("GET", "/api/assets/{aid}/metrics"), ("GET", "/api/monitoring/thresholds"),
                    ("POST", "/api/monitoring/thresholds"), ("GET", "/api/monitoring/maintenance"), ("POST", "/api/monitoring/maintenance"), ("GET", "/api/views/list"), ("GET", "/api/alerts/routes"),
                    ("GET", "/api/licenses/position"), ("POST", "/api/ui/workspace"), ("GET", "/api/ui/pins"), ("POST", "/api/ui/pins"), ("GET", "/api/search/quick"), ("GET", "/api/activity/drawer"),
                    ("POST", "/api/activity/seen"), ("GET", "/api/audit/verify"), ("POST", "/api/audit/verify")))
INTERNAL.update({(m, "/api/v{ver:int}/{rest:path}"): GUARD for m in ("GET", "POST", "PUT", "PATCH", "DELETE")})

_TYPE = {"int": {"type": "integer"}, "num": {"type": "number"}, "money": {"type": "number"}, "bool": {"type": "boolean"}, "date": {"type": "string", "format": "date"},
         "datetime": {"type": "string"}, "enum": {"type": "string"}, "text": {"type": "string"}, "list_int": {"type": "array", "items": {"type": "integer"}}, "list": {"type": "array"}, "object": {"type": "object"}}
_ERR = {"400": ("BadRequest", "Malformed request or an unknown filter, sort or parameter (error.code invalid_query, invalid_filter, invalid_parameter, invalid_json)"),
        "401": ("Unauthorized", "Missing, invalid, expired or revoked token (error.code missing_token, invalid_token)"),
        "403": ("Forbidden", "Token lacks the scope, or the address is not allowed (error.code insufficient_scope, ip_not_allowed, org_not_allowed)"),
        "404": ("NotFound", "No such record in this token's customer"),
        "409": ("Conflict", "Conflict (already_exists, ambiguous_asset, idempotency_in_progress, idempotency_key_conflict: the Idempotency-Key was used by another key of this client)"),
        "412": ("PreconditionFailed", "If-Match ETag does not match the current record (error.code precondition_failed)"),
        "422": ("Unprocessable", "Body failed validation (validation_error), invalid status transition (invalid_transition), or Idempotency-Key reuse (idempotency_key_reuse)"),
        "428": ("PreconditionRequired", "If-Match header with the current ETag is required on PATCH (error.code precondition_required)"),
        "429": ("RateLimited", "Rate limit exceeded; see Retry-After (error.code rate_limited)")}
_HDR = {"X-RateLimit-Limit": "Requests allowed per minute for this API client", "X-RateLimit-Remaining": "Requests left in this minute", "X-RateLimit-Reset": "Unix time the window resets",
        "X-API-Version": "API major version that answered", "X-Request-Id": "Request id on every /api/v1 answer; a client-sent value of 1-64 characters from A-Za-z0-9._- is echoed, anything else is replaced by a fresh id. Quote it when reporting a problem"}

def _props(cols):
    return {c[0]: dict(_TYPE.get(c[2] if len(c) > 2 else "text"), description=c[1]) for c in cols}

PAGED = ("keyset", "list", "list_py", "paged_object")   # every collection kind: limit default DEFAULT_PAGE, at most MAX_PAGE
SINGLE = ("create", "doc", "item", "oauth", "object", "update", "whoami")   # one record or one document, nothing to page
SINGLE_OBJECTS = {("GET", "/api/v1/compliance/agency-checklist-audit"), ("GET", "/api/v1/compliance/cmdb-sync-integrity-audit"), ("GET", "/api/v1/compliance/chatops-itsm-delivery-audit"), ("GET", "/api/v1/compliance/vendor-risk-attestation-audit"), ("GET", "/api/v1/compliance/esign-approval-audit"), ("GET", "/api/v1/compliance/audit-bundle-freshness-audit"), ("GET", "/api/v1/compliance/audit-pbc-readiness-audit"), ("GET", "/api/v1/compliance/evidence-vault-custody-audit"), ("GET", "/api/v1/compliance/host-port-exposure-audit"), ("GET", "/api/v1/compliance/cert-ct-radar-audit"), ("GET", "/api/v1/compliance/threat-intel-ioc-audit"), ("GET", "/api/v1/compliance/dfars-cui-reporting-audit"), ("GET", "/api/v1/compliance/ai-egress-governance-audit"), ("GET", "/api/v1/compliance/pii-dlp-guardrail-audit"), ("GET", "/api/v1/compliance/sso-federation-security-audit"), ("GET", "/api/v1/compliance/eol-lifecycle-risk-audit"), ("GET", "/api/v1/compliance/ir-runbook-readiness-audit"), ("GET", "/api/v1/sbom/supply-chain-provenance-audit"), ("GET", "/api/v1/sbom/acr-cert-automation-audit"), ("GET", "/api/v1/compliance/incident-sla-audit"), ("GET", "/api/v1/compliance/server-readiness-bundle"), ("GET", "/api/v1/sbom/fleet-drift-audit"), ("GET", "/api/v1/compliance/backup-restore-tests"), ("GET", "/api/v1/sbom/linux-advisories"), ("GET", "/api/v1/contracts/ecfr"), ("GET", "/api/v1/compliance/nist-oscal-status"), ("GET", "/api/v1/sbom/deps-dev"), ("GET", "/api/v1/sbom/kev-status"), ("GET", "/api/v1/pricing/treasury"), ("GET", "/api/v1/pricing/escalation"), ("GET", "/api/v1/proposals/win-loss/summary"), ("DELETE", "/api/v1/dependencies/{dep_id}"), ("DELETE", "/api/v1/report-builder/saved/{rid}"), ("GET", "/api/v1/ai/runs/{run_id}"), ("GET", "/api/v1/ai/status"), ("GET", "/api/v1/changes/{cid}/blast-radius"), ("GET", "/api/v1/compliance/conmon/sla"), ("GET", "/api/v1/connectors/status"), ("GET", "/api/v1/contracts/past-performance/match"), ("GET", "/api/v1/dependencies/blast-radius"), ("GET", "/api/v1/esign/verify"), ("GET", "/api/v1/evidence/artifacts/{aid}"), ("GET", "/api/v1/exec/board-packs/{pack_id}"), ("GET", "/api/v1/exec/personas/{persona}"), ("GET", "/api/v1/exec/roi/presets"), ("GET", "/api/v1/exec/summary"), ("GET", "/api/v1/network/remediation-plan/samples"), ("GET", "/api/v1/oscal/diffs/{did}"), ("GET", "/api/v1/pathtrace/{tid}"), ("GET", "/api/v1/pricing/per-diem"), ("GET", "/api/v1/proposals/{oid}/price"), ("GET", "/api/v1/report-builder/saved/{rid}"), ("GET", "/api/v1/report-builder/schema"), ("GET", "/api/v1/systems/{sid}/poam"), ("GET", "/api/v1/compliance/nist-oscal-baselines"), ("GET", "/api/v1/intel/edgar"), ("GET", "/api/v1/intel/agencies"), ("GET", "/api/v1/intel/fx-rates"), ("GET", "/api/v1/compliance/evidence-pack"), ("GET", "/api/v1/contracts/federal-register"), ("GET", "/api/v1/contracts/proposal-boe-pack"), ("GET", "/api/v1/contracts/renewal-cliff"), ("GET", "/api/v1/exec/govcon-scorecard"), ("GET", "/api/v1/sbom/patch-sla"), ("GET", "/api/v1/contracts/subcontractor-audit"), ("GET", "/api/v1/contracts/evm-dcaa-audit"), ("GET", "/api/v1/contracts/cpars-narratives"), ("GET", "/api/v1/contracts/teaming-oci-audit"), ("GET", "/api/v1/ops/vendor-ticket-diagnostics"), ("GET", "/api/v1/compliance/pki-tls-audit"), ("GET", "/api/v1/proposals/capture-roi-audit"), ("GET", "/api/v1/sbom/container-compliance-audit"), ("GET", "/api/v1/contracts/vehicle-ceiling-audit"), ("GET", "/api/v1/contracts/transition-clause-audit"), ("GET", "/api/v1/exec/enterprise-tco-pack"), ("GET", "/api/v1/compliance/identity-zero-trust-audit"), ("GET", "/api/v1/exec/buyer-readiness-dossier"), ("GET", "/api/v1/compliance/change-control-audit"), ("GET", "/api/v1/proposals/compliance-matrix-audit"), ("GET", "/api/v1/contracts/burn-runway-forecast"), ("GET", "/api/v1/sbom/vendor-scrm-audit"), ("GET", "/api/v1/contracts/wrap-rate-pricing-audit"), ("GET", "/api/v1/compliance/audit-log-retention-audit"), ("GET", "/api/v1/exec/board-risk-register"), ("GET", "/api/v1/sbom/crypto-posture-audit"), ("GET", "/api/v1/compliance/dr-readiness-audit"), ("GET", "/api/v1/contracts/gfp-property-audit"), ("GET", "/api/v1/sbom/os-hardening-baseline-audit"), ("GET", "/api/v1/contracts/small-business-plan-audit"), ("GET", "/api/v1/compliance/access-review-policy-audit"), ("GET", "/api/v1/compliance/enterprise-server-posture"), ("GET", "/api/v1/contracts/labor-clearance-audit"), ("GET", "/api/v1/exec/enterprise-certification-pack"), ("GET", "/api/v1/sbom/software-license-cmdb-audit"), ("GET", "/api/v1/contracts/export-foci-audit"), ("GET", "/api/v1/contracts/cas-ics-audit"), ("GET", "/api/v1/compliance/dcim-physical-power-audit"), ("GET", "/api/v1/contracts/ethics-mandatory-disclosure-audit"), ("GET", "/api/v1/sbom/fim-hostfw-patching-audit"), ("GET", "/api/v1/contracts/data-rights-ip-audit"), ("GET", "/api/v1/compliance/monitoring-availability-audit"), ("GET", "/api/v1/sbom/pam-waiver-poam-audit"), ("GET", "/api/v1/contracts/supply-origin-889-audit"), ("GET", "/api/v1/contracts/closeout-claims-audit"), ("GET", "/api/v1/compliance/privacy-training-ato-audit"), ("GET", "/api/v1/contracts/cyber-incident-sla-audit"), ("GET", "/api/v1/sbom/endpoint-agent-hygiene-audit"), ("GET", "/api/v1/compliance/api-token-webhook-audit"), ("GET", "/api/v1/sbom/cloud-posture-evidence-audit"), ("GET", "/api/v1/compliance/vuln-scan-hostkey-audit"), ("GET", "/api/v1/contracts/dcaa-timekeeping-audit"), ("GET", "/api/v1/compliance/tenancy-rbac-isolation-audit"), ("GET", "/api/v1/compliance/backup-restore-resilience-audit"), ("GET", "/api/v1/contracts/vendor-tprm-soc2-audit"), ("GET", "/api/v1/compliance/mfa-passkey-session-audit"), ("GET", "/api/v1/compliance/password-policy-hygiene-audit"), ("GET", "/api/v1/contracts/finops-cloud-cost-audit"), ("GET", "/api/v1/contracts/ai-governance-rmf-audit"), ("GET", "/api/v1/compliance/siem-syslog-forwarding-audit"), ("GET", "/api/v1/compliance/encryption-at-rest-audit"), ("GET", "/api/v1/compliance/ntp-time-sync-audit"), ("GET", "/api/v1/contracts/privacy-data-governance-audit"), ("GET", "/api/v1/contracts/bcp-coop-resilience-audit"), ("GET", "/api/v1/contracts/ma-novation-legal-hold-audit"), ("GET", "/api/v1/compliance/agent-update-integrity-audit"), ("GET", "/api/v1/compliance/self-backup-resilience-audit"), ("GET", "/api/v1/compliance/kev-patch-sla-audit"), ("GET", "/api/v1/compliance/inbound-webhook-security-audit"), ("GET", "/api/v1/compliance/service-dependency-spof-audit"), ("GET", "/api/v1/compliance/ad-directory-hygiene-audit"), ("GET", "/api/v1/compliance/export-control-itar-ear-audit"), ("GET", "/api/v1/compliance/service-restarter-sod-audit"), ("GET", "/api/v1/contracts/esg-sustainability-audit"), ("GET", "/api/v1/compliance/agent-script-guard-audit"), ("GET", "/api/v1/compliance/bod2602-edge-eos-audit"), ("GET", "/api/v1/compliance/cmmc-sprs-readiness-audit"), ("GET", "/api/v1/compliance/bod2604-ssvc-sla-audit"), ("GET", "/api/v1/contracts/sam-license-trueup-audit"), ("GET", "/api/v1/compliance/fedramp-conmon-cadence-audit"), ("GET", "/api/v1/compliance/disa-stig-cat1-audit"), ("GET", "/api/v1/contracts/cyber-insurance-liability-audit"), ("GET", "/api/v1/contracts/sbom-eo14028-assurance-audit"), ("GET", "/api/v1/compliance/pia-sorn-privacy-audit"), ("GET", "/api/v1/compliance/dr-tabletop-cadence-audit"), ("GET", "/api/v1/compliance/ssp-ato-freshness-audit"), ("GET", "/api/v1/compliance/mcp-tool-governance-audit"), ("GET", "/api/v1/compliance/quarterly-access-review-audit"), ("GET", "/api/v1/compliance/config-baseline-drift-audit"), ("GET", "/api/v1/compliance/security-training-audit"), ("GET", "/api/v1/compliance/risk-waiver-expiry-audit"), ("GET", "/api/v1/contracts/nispom-fcl-physical-audit"), ("GET", "/api/v1/contracts/insider-threat-vetting-audit"), ("GET", "/api/v1/contracts/scrm-subcontractor-flowdown-audit"), ("GET", "/api/v1/contracts/sovereign-cloud-il5-boundary-audit"), ("GET", "/api/v1/compliance/agent-telemetry-hygiene-audit"), ("GET", "/api/v1/compliance/servicenow-sync-audit"), ("GET", "/api/v1/compliance/supply-chain-ndaa-taa-audit"), ("GET", "/api/v1/compliance/statuspage-sla-comms-audit"), ("GET", "/api/v1/compliance/config-export-hygiene-audit")}   # 'object' kinds allowed: each is one document

def _limit_param():
    return {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": apiq.MAX_PAGE, "default": apiq.DEFAULT_PAGE},
            "description": f"Page size: {apiq.DEFAULT_PAGE} by default, at most {apiq.MAX_PAGE} (larger values are reduced to {apiq.MAX_PAGE})."}

def _std_params(m):
    ps = []
    if m["kind"] in ("list", "keyset"):
        ps.append(_limit_param())
        ps.append({"name": "after_id", "in": "query", "schema": {"type": "integer", "minimum": 0}, "description": "Return rows with id greater than this (default order only). Use next_after_id from the previous page."})
    if m["kind"] == "list":
        ps.append({"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "1-based page; use with limit, required for a custom sort."})
    if m["kind"] in ("list_py", "paged_object"):
        ps.append(_limit_param())
        ps.append({"name": "page", "in": "query", "schema": {"type": "integer", "minimum": 1}, "description": "1-based page."})
    if m["kind"] in ("list", "list_py"):
        ps.append({"name": "q", "in": "query", "schema": {"type": "string"}, "description": 'Keywords across every column: words are ANDed, "quoted phrase", -word excludes.'})
        ps.append({"name": "sort", "in": "query", "schema": {"type": "string"}, "description": "Column, or -column for descending; up to 3, comma separated. Default id ascending."})
        for c in m["cols"]:
            t = c[2] if len(c) > 2 else "text"
            ps.append({"name": "f_" + c[0], "in": "query", "schema": {"type": "string"}, "description": f"Filter on {c[1]} ({t}). Grammar: abc contains, =abc equals, !=abc not equal, =a|b any of, ^abc starts, $abc ends"
                       + (", >n >=n <n <=n n..m ranges, :null :notnull" if t in ("int", "num", "money", "date", "datetime") else "") + (", :today :-7d :+30d relative dates" if t in ("date", "datetime") else "") + "."})
    return ps

def _resp(code):
    n, d = _ERR[code]; return {"$ref": "#/components/responses/" + n}

def _op(method, path, m, op):
    ps = [p for p in op.get("parameters", []) if p["name"] not in ("limit", "after_id", "page", "q", "sort")]
    for p in ps: p.pop("title", None); p.setdefault("schema", {}).pop("title", None)
    extra = {"status": "Exact match on status (older filter, kept for v1)", "since": "Only rows on or after this date (YYYY-MM-DD)", "changed_since": "Only rows whose last_changed is on or after this date or date-time (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)", "until": "Only rows on or before this date (YYYY-MM-DD)", "days": "Report window in days (1 to 365, default 30)", "entity_type": "Target entity type: asset or service", "entity_id": "Numeric ID of the target asset or service", "max_depth": "Maximum traversal depth (1 to 16, default 8)"}
    have = {p["name"] for p in ps}
    for e in m.get("extra", ()):
        if e not in have: ps.append({"name": e, "in": "query", "schema": {"type": "string"}, "description": extra[e]})
    ps = [p for p in ps if not (m["kind"] != "keyset" and p["name"] in ("since", "until") and "since" not in m.get("extra", ()) and "until" not in m.get("extra", ()))]
    ps = [dict(p, schema={"type": "string"}, description=extra.get(p["name"], p.get("description", ""))) if p["name"] in extra and p["in"] == "query" else p for p in ps]
    ps += _std_params(m)
    hdr = {k: {"$ref": "#/components/headers/" + k} for k in ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-API-Version", "X-Request-Id")}
    auth = m.get("auth", True) and m["kind"] not in ("public", "oauth")
    out = {"operationId": m["id"], "summary": m["summary"], "tags": [m["tag"]], "parameters": ps}
    if m.get("desc"): out["description"] = m["desc"]
    if auth: out["security"] = [{"oauth2": [m["scope"]] if m["scope"] else []}, {"bearer": []}]
    else: out["security"] = []
    k = m["kind"]; ok_hdr = dict(hdr, **({"ETag": {"$ref": "#/components/headers/ETag"}} if method == "GET" else {})) if auth else {"X-API-Version": hdr["X-API-Version"], "X-Request-Id": hdr["X-Request-Id"]}
    if k in ("list", "list_py", "keyset"):
        item = {"type": "object", "properties": _props(m["cols"])} if k != "keyset" else {"type": "object", "properties": {"id": {"type": "integer"}, "ts": {"type": "string"}, "who": {"type": "string"}, "action": {"type": "string"}, "org_id": {"type": ["integer", "null"], "description": "Customer the entry was recorded for"}, "token_id": {"type": ["string", "null"], "description": "First 12 characters of the API key's id"}, "prev_hash": {"type": "string"}, "hash": {"type": "string"}}}
        sch = {"type": "object", "required": ["items", "count"], "properties": {"items": {"type": "array", "items": item}, "count": {"type": "integer", "description": "Rows in this page"},
               "total": {"type": "integer", "description": "Rows matching the filters, all pages"}, "next_after_id": {"type": ["integer", "null"], "description": "Pass as after_id for the next page; null on the last page"},
               "next_page": {"type": ["integer", "null"], "description": "Pass as page for the next page; null on the last page"}}}
        out["responses"] = {"200": {"description": "A page of rows. The Link header (rel=next) carries the next page's URL.", "headers": dict(ok_hdr, **{"X-Total-Count": {"schema": {"type": "integer"}, "description": "Same as total"}, "Link": {"schema": {"type": "string"}, "description": "rel=next URL when more rows follow"}}), "content": {"application/json": {"schema": sch}}},
                            "304": {"description": "Not modified (If-None-Match matched ETag)"}}
    elif k == "item":
        out["responses"] = {"200": {"description": "The record", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}, "304": {"description": "Not modified"}}
    elif k == "create":
        _MODS = {"TicketIn": apiq.TicketIn, "IntelAwardsImportIn": INT.IntelAwardsImportIn, "IntelWatchIn": INT.IntelWatchIn,
         "AiEvaluateIn": AIE.AiEvaluateIn, "AiRedactPreviewIn": AIE.AiRedactPreviewIn, "AiKillIn": AIE.AiKillIn, "AiGoldenRunIn": AIE.AiGoldenRunIn, "TilePrefIn": EXD.TilePrefIn, "BoardPackCreateIn": EXD.BoardPackCreateIn, "RoiScenarioCreateIn": EXD.RoiScenarioCreateIn, "AssetIn": apiq.AssetIn, "InboundEventIn": inbound_webhooks.InboundEventIn, "ChatopsTargetIn": CIT.ChatopsTargetIn, "ChatopsTestIn": CIT.ChatopsTestIn, "ChatopsDeliverIn": CIT.ChatopsDeliverIn, "ChatopsSyncIn": CIT.ChatopsSyncIn,
         "TilePrefIn": EXD.TilePrefIn, "BoardPackCreateIn": EXD.BoardPackCreateIn, "RoiScenarioCreateIn": EXD.RoiScenarioCreateIn, "AssetIn": apiq.AssetIn, "InboundEventIn": inbound_webhooks.InboundEventIn, "ItentialTriggerIn": IT.ItentialTriggerIn, "ItentialCallbackIn": IT.ItentialCallbackIn,
                 "TicketPatchIn": apiwrite.TicketPatchIn, "TicketNoteIn": apiwrite.TicketNoteIn,
                 "ChangeIn": apiwrite.ChangeIn, "ChangePatchIn": apiwrite.ChangePatchIn, "ChangeEvidenceIn": apiwrite.ChangeEvidenceIn,
                 "AssetPatchIn": apiwrite.AssetPatchIn, "FindingsBulkIn": apiwrite.FindingsBulkIn, "FindingPatchIn": apiwrite.FindingPatchIn, "CatalogOrderIn": catfulfill.CatalogOrderIn, "CatalogExecuteIn": catfulfill.CatalogExecuteIn, "PbcCreateIn": auditview.PbcCreateIn, "DependencyIn": SD.DependencyIn, "PathTraceRunIn": PT.PathTraceRunIn, "PathTraceLinkIn": PT.PathTraceLinkIn, "ArtifactVerifyIn": EA.ArtifactVerifyIn, "ClassCCreateIn": EA.ClassCCreateIn, "OscalDiffIn": EA.OscalDiffIn, "ReportPreviewIn": RB.ReportPreviewIn, "SavedReportIn": RB.SavedReportIn, "ShredRequestIn": RFP.ShredRequestIn, "RequirementCreateIn": RFP.RequirementCreateIn, "OutlineCreateIn": RFP.OutlineCreateIn, "ReviewCreateIn": RFP.ReviewCreateIn, "LibItemIn": PCL.LibItemIn, "PastPerfIn": PCL.PastPerfIn, "KeyPersonnelIn": PCL.KeyPersonnelIn, "RateSetIn": PRC.RateSetIn, "LcatIn": PRC.LcatIn, "LcatBenchmarkIn": PRC.LcatBenchmarkIn, "LaborLineIn": PRC.LaborLineIn, "OdcLineIn": PRC.OdcLineIn, "TeamingIn": PRC.TeamingIn, "WinLossIn": PROP.WinLossIn, "ContractEvmIn": KCON.ContractEvmIn, "ContractTransitionIn": KCON.ContractTransitionIn, "ContractPastPerfIn": KCON.ContractPastPerfIn, "AuditBundleIn": AUDBND.AuditBundleIn, "AgencyChecklistImportIn": AGCHK.AgencyChecklistImportIn, "ConmonPromotePoamIn": CONMON.ConmonPromotePoamIn, "PolicyDiffIn": PDIFF.PolicyDiffIn, "RemediationPlanIn": FWREM.RemediationPlanIn, "IrRunbookActionIn": IRRB.IrRunbookActionIn, "VendorRiskCreateIn": VRISK.VendorRiskCreateIn,
    "DrExerciseCreateIn": DREX.DrExerciseCreateIn, "TrainingCompletionCreateIn": SECTRN.TrainingCompletionCreateIn, "SegMatrixWriteIn": SEGMAT.SegMatrixWriteIn, "AccessReviewActionIn": ACCREV.AccessReviewActionIn, "RiskWaiverCreateIn": RWAIV.RiskWaiverCreateIn, "SspNarrativeUpsertIn": SSPWB.SspNarrativeUpsertIn, "ConfigBaselineCreateIn": CFGBL.ConfigBaselineCreateIn, "PiaRecordCreateIn": PIAREG.PiaRecordCreateIn, "McpServerCreateIn": MCPH.McpServerCreateIn, "OpportunityRadarIngestIn": OPPRAD.OpportunityRadarIngestIn, "OpportunityWatchlistIn": OPPRAD.OpportunityWatchlistIn, "OpportunityPromoteIn": OPPRAD.OpportunityPromoteIn, "GrantsGovSyncIn": OPPRAD.GrantsGovSyncIn, "UsaSpendingSyncIn": OPPRAD.UsaSpendingSyncIn, "GsaCalcSyncIn": OPPRAD.GsaCalcSyncIn, "FederalRegisterSyncIn": OPPRAD.FederalRegisterSyncIn, "NistOscalSyncIn": GRC.NistOscalSyncIn, "LinuxAdvisorySyncIn": SBOM.LinuxAdvisorySyncIn, "PatchSlaSyncIn": SBOM.PatchSlaSyncIn, "NistOscalBaselineSyncIn": GRC.NistOscalBaselineSyncIn, "BackupRestoreTestIn": GRC.BackupRestoreTestIn}
        mod = _MODS[m["model"]].model_json_schema()
        if m.get("hmac"):
            ps.append({"name": "X-MMIT-Signature", "in": "header", "required": True, "schema": {"type": "string"},
                       "description": "HMAC-SHA256 signature using the customer's inbound webhook secret: t=<unix>,v1=<hex HMAC-SHA256(secret, 't.raw_body')>. Timestamp must be within 300 seconds."})
            ps.append({"name": "X-MMIT-Webhook-Id", "in": "header", "required": False, "schema": {"type": "integer"},
                       "description": "Optional inbound webhook configuration ID within the target customer."})
        mod.pop("title", None)
        for v in mod.get("properties", {}).values(): v.pop("title", None)
        ps.append({"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 8, "maxLength": 128, "pattern": "^[A-Za-z0-9._:-]{8,128}$"},
                   "description": "Unique per create. Repeating the same request with the same key returns the first answer (Idempotent-Replayed: true) and creates nothing; keys last 24 hours."})
        out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"201": {"description": "Created. Location points at the new record.", "headers": dict(ok_hdr, Location={"schema": {"type": "string"}}, **{"Idempotent-Replayed": {"schema": {"type": "string", "enum": ["true", "false"]}, "description": "true when this is a stored answer for a repeated key"}}),
                                    "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}}
    elif k == "update":
        _MODS = {"TicketPatchIn": apiwrite.TicketPatchIn, "ChangePatchIn": apiwrite.ChangePatchIn,
                 "AssetPatchIn": apiwrite.AssetPatchIn, "FindingPatchIn": apiwrite.FindingPatchIn, "CatalogVisibilityIn": catfulfill.CatalogVisibilityIn, "CrosswalkToggleIn": crosswalks.CrosswalkToggleIn, "SessionPolicyUpdateIn": SESS.SessionPolicyUpdateIn}
        mod = _MODS[m["model"]].model_json_schema()
        mod.pop("title", None)
        for v in mod.get("properties", {}).values(): v.pop("title", None)
        ps.append({"name": "If-Match", "in": "header", "required": True, "schema": {"type": "string"},
                   "description": "Current ETag from GET (quoted 32-hex). Returns 428 if missing or 412 if the record changed."})
        out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"200": {"description": "Updated record with its new ETag.", "headers": dict(ok_hdr, ETag={"$ref": "#/components/headers/ETag"}),
                                    "content": {"application/json": {"schema": {"type": "object", "properties": _props(m["cols"])}}}}}
    elif k == "whoami":
        out["responses"] = {"200": {"description": "Token details", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": {
            "kind": {"type": "string", "enum": ["oauth", "pat"]}, "name": {"type": ["string", "null"]}, "client_id": {"type": "string"}, "org_id": {"type": "integer"}, "scopes": {"type": "array", "items": {"type": "string"}},
            "expires_in": {"type": "integer", "description": "Seconds left"}, "allow_ips": {"type": "array", "items": {"type": "string"}}, "rate_limit_per_minute": {"type": "integer"}}}}}}}
    elif k == "oauth":
        out["requestBody"] = {"required": True, "content": {"application/x-www-form-urlencoded": {"schema": {"type": "object", "required": ["grant_type"], "properties": {
            "grant_type": {"type": "string", "enum": ["client_credentials"]}, "client_id": {"type": "string"}, "client_secret": {"type": "string"}, "scope": {"type": "string", "description": "Space separated; default is every scope of the client"}}}}}}
        out["description"] = "Client id and secret may also be sent as HTTP Basic. Errors keep the RFC 6749 body {\"error\": \"invalid_client\"}. For scripts, a personal access token (Authentication) avoids this step."
        out["responses"] = {"200": {"description": "Token", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object", "properties": {"access_token": {"type": "string"}, "token_type": {"const": "Bearer"}, "expires_in": {"type": "integer"}, "scope": {"type": "string"}}}}}},
                            "400": {"description": "unsupported_grant_type or invalid_scope", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OAuthError"}}}},
                            "401": {"description": "invalid_client", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/OAuthError"}}}},
                            "429": _resp("429")}
        return out
    elif m.get("media_type"):
        out["responses"] = {"200": {"description": "Binary download", "headers": ok_hdr, "content": {m["media_type"]: {"schema": {"type": "string", "format": "binary"}}}}, **({"304": {"description": "Not modified"}} if method == "GET" else {})}
    else:
        if m.get("model") == "CatalogVisibilityIn":
            mod = catfulfill.CatalogVisibilityIn.model_json_schema()
            mod.pop("title", None)
            for v in mod.get("properties", {}).values(): v.pop("title", None)
            out["requestBody"] = {"required": True, "content": {"application/json": {"schema": mod}}}
        out["responses"] = {"200": {"description": "OK", "headers": ok_hdr, "content": {"application/json": {"schema": {"type": "object"}}}}, **({"304": {"description": "Not modified"}} if method == "GET" else {})}
    codes = ["400", "401", "403", "429"] if auth else ["429"] if k == "oauth" else []
    if "{" in path or k == "object" and "{sid}" in path: codes.append("404")
    if k == "create": codes += ["409", "422"]
    if k == "public" and method == "POST":
        ps.append({"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 8, "maxLength": 128}, "description": "Optional client-supplied idempotency key; check-ins are naturally idempotent upserts."})
        codes += ["401", "422"]
    if k == "update": codes += ["409", "412", "422", "428"]
    for c in sorted(set(codes)): out["responses"][c] = _resp(c)
    return out

DESCRIPTION = """Integrator API for MMIT. Every request is limited to the customer (and the customers below it) that owns the token.

**Authentication.** Send `Authorization: Bearer <token>`. Get a token either from /oauth/token (client credentials, valid one hour) or as a personal access token created on the API tokens page (named, scoped, expiring, optional address allow-list; shown once). Tokens carry scopes; an endpoint needs the scope listed on it.

**Versioning.** The major version is in the URL (/api/v1). Inside v1 changes only add fields, endpoints, optional parameters and scopes. Removing or changing anything needs /api/v2; deprecated endpoints answer with Deprecation and Sunset headers for at least 6 months first. X-API-Version names the version that answered. See docs/api/README.md.

**Errors.** Every /api/v1 error has the status code, the older `detail` field and an `error` object with a stable code, a message, the status and a request_id (also in X-Request-Id). The body is the `ErrorEnvelope` schema; `error` is the `ErrorDetail` schema. Every /api/v1 answer, success or error, carries `X-API-Version: 1` and `X-Request-Id` (a client-sent id of 1-64 characters from A-Za-z0-9._- is echoed, anything else is replaced). /oauth/token keeps the RFC 6749 body.

**Rate limits.** Per API client per minute. Every answer carries X-RateLimit-Limit, X-RateLimit-Remaining and X-RateLimit-Reset; a 429 adds Retry-After (seconds). Repeated failed sign-ins from one address are limited separately.

**Lists.** One envelope: items, count, total, next_after_id, next_page. Filter and sort with the same grammar as the web lists (q, f_<column>, sort). An unknown column or a filter the API cannot read is a 400, never ignored. Page with limit and after_id, or limit and page. Every list returns 100 rows per page by default and at most 1000 (a larger limit is reduced to 1000; X-Page-Limit says which was used).

**Fields.** Each answer returns only its documented fields (the allow-list per scope in docs/api/README.md); a field added to MMIT later stays hidden until it is documented. Secrets are never returned, personal details need pii:read and configuration text needs config_text:read.

**Conditional requests.** Every GET returns an ETag; send it back as If-None-Match to get 304 with no body.

**Idempotency.** Create endpoints require an Idempotency-Key header. Repeating a request with the same key and body returns the first answer and creates nothing, to the same API key only; another key of the client gets 409 idempotency_key_conflict."""

_SPEC = [None]
def spec():
    if _SPEC[0] is None: _SPEC[0] = _build()
    return copy.deepcopy(_SPEC[0])

def _contexts():
    """Every real route, with include prefixes applied (newer FastAPI keeps included routers nested, older flattens them)."""
    from ..main import app
    from fastapi import routing
    if hasattr(routing, "iter_route_contexts"): return [c for c in routing.iter_route_contexts(app.routes) if isinstance(c.original_route, APIRoute)]
    return [r for r in app.routes if isinstance(r, APIRoute)]

def public_routes():
    out = {}
    for c in _contexts():
        path = c.path
        if not path or not (path.startswith("/api/") or path.startswith("/oauth/")): continue
        for m in (c.original_route.methods or set()) - {"HEAD", "OPTIONS"}: out[(m, path)] = c
    return out

def _build():
    from fastapi.openapi.utils import get_openapi
    routes = public_routes(); chosen = [r for k, r in routes.items() if k in PUBLIC]
    miss = [k for k in PUBLIC if k not in routes]
    if miss: raise KeyError(f"documented but not routed: {miss}")
    base = get_openapi(title="MMIT API", version=apiq.API_DOC_VERSION, openapi_version="3.1.0", description=DESCRIPTION, routes=chosen)
    paths = {}
    for p, ops in base["paths"].items():
        for method, op in ops.items():
            m = PUBLIC.get((method.upper(), p))
            if m: paths.setdefault(p, {})[method] = _op(method.upper(), p, m, op)
    scopes = dict(sorted(ten.SCOPES.items()))
    hdrs = {k: {"description": d, "schema": {"type": "string"}} for k, d in _HDR.items()}; hdrs["ETag"] = {"description": "Entity tag; send it as If-None-Match", "schema": {"type": "string"}}
    err_schema = {"type": "object", "required": ["detail", "error", "request_id"], "properties": {"detail": {"description": "Message (older field, kept for v1)"}, "request_id": {"type": "string"},
                  "error": {"type": "object", "required": ["code", "message", "status", "request_id"], "properties": {"code": {"type": "string", "description": "Stable machine-readable code"}, "message": {"type": "string"},
                            "status": {"type": "integer"}, "request_id": {"type": "string"}, "details": {"type": "array", "items": {"type": "object", "properties": {"loc": {"type": "array", "items": {}}, "msg": {"type": "string"}, "type": {"type": "string"}}}}}}}}
    # ErrorEnvelope is the documented name of the /api/v1 error body; Error is kept as the older name (same shape) so existing references stay valid.
    schemas = {"Error": err_schema, "ErrorEnvelope": dict(copy.deepcopy(err_schema), description="Every /api/v1 error: the older top-level detail (kept for v1 clients) plus error (ErrorDetail) and request_id."),
               "ErrorDetail": {"type": "object", "description": "Machine-readable error: stable code, human-readable message, HTTP status and the request id (same as X-Request-Id).",
                               "required": ["code", "message", "status", "request_id"], "properties": copy.deepcopy(err_schema["properties"]["error"]["properties"])},
               "OAuthError": {"type": "object", "properties": {"error": {"type": "string"}}}}
    resp = {n: {"description": d, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ErrorEnvelope"}}}} for n, d in _ERR.values()}
    resp["RateLimited"]["headers"] = {"Retry-After": {"description": "Seconds to wait", "schema": {"type": "integer"}}}
    return {"openapi": "3.1.0", "info": {"title": "MMIT API", "version": apiq.API_DOC_VERSION, "description": DESCRIPTION, "x-api-major-version": apiq.API_VERSION},
            "servers": [{"url": "/"}], "tags": [{"name": t} for t in sorted({m["tag"] for m in PUBLIC.values()})], "paths": dict(sorted(paths.items())),
            "components": {"securitySchemes": {"oauth2": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "/oauth/token", "scopes": scopes}}},
                                               "bearer": {"type": "http", "scheme": "bearer", "description": "Personal access token (mmit_pat_...) from the API tokens page, or an OAuth access token"}},
                           "headers": hdrs, "responses": resp, "schemas": schemas}}

def dumps(s=None): return json.dumps(s or spec(), indent=2, sort_keys=True) + chr(10)

def check_routes():
    """Problems between the live routes and the two tables (empty list = contract holds)."""
    live = public_routes(); bad = []
    for k in sorted(live):
        if k in PUBLIC and k in INTERNAL: bad.append(f"{k} is in both PUBLIC and INTERNAL")
        elif k not in PUBLIC and k not in INTERNAL: bad.append(f"undocumented route {k[0]} {k[1]}: add it to PUBLIC (with scope and shape) or INTERNAL (with the reason)")
    for k in sorted(set(PUBLIC) | set(INTERNAL)):
        if k not in live: bad.append(f"stale entry {k[0]} {k[1]}: no such route")
    for k, m in PUBLIC.items():
        if m.get("scope") and m["scope"] not in ten.SCOPES: bad.append(f"{k} uses unknown scope {m['scope']}")
    return bad

DOC_START, DOC_END = "<!-- api-endpoints:start -->", "<!-- api-endpoints:end -->"

def endpoints_markdown():
    """The scope and endpoint tables in docs/api/README.md (between the markers), from PUBLIC and the enforced scope list."""
    out = ["| Scope | What it reads or does |", "|---|---|"]
    for k, d in sorted(ten.SCOPES.items()): out.append(f"| `{k}` | {d} |")
    out += ["", "| Method and path | Scope | Summary |", "|---|---|---|"]
    for (m, pth), e in sorted(PUBLIC.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        out.append(f"| `{m} {pth}` | {chr(96) + e['scope'] + chr(96) if e.get('scope') else ('signed-in session or any valid token' if e['kind'] == 'doc' else 'any valid token' if e.get('auth', True) and e['kind'] not in ('public', 'oauth') else 'none (public)')} | {e['summary']} |")
    out += ["", "Fields each scope can return. Anything not listed is never returned, including fields added later; PII fields also need `pii:read`, and "
            "`config_text` also needs `config_text:read`.", "", "| Scope | Fields |", "|---|---|"]
    for sc, fs in scope_fields().items(): out.append(f"| `{sc}` | {', '.join(fs)} |")
    return chr(10).join(out)

def write_readme(path):
    t = open(path).read(); a, b = t.index(DOC_START) + len(DOC_START), t.index(DOC_END)
    new = t[:a] + chr(10) + endpoints_markdown() + chr(10) + t[b:]
    if new != t: open(path, "w").write(new)
    return new != t

if __name__ == "__main__":
    here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); dst = os.path.join(here, "docs", "api", "openapi-v1.json")
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(dst), exist_ok=True); open(dst, "w").write(dumps()); print("wrote", os.path.relpath(dst, here))
        rd = os.path.join(here, "docs", "api", "README.md")
        if write_readme(rd): print("updated", os.path.relpath(rd, here))
    else: sys.stdout.write(dumps())
