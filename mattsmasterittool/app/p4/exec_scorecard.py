"""v1.0.0-beta.1 Unified Enterprise & GovCon Go-Live Certification Pack & Executive Evidence Manifest.

GET /api/v1/exec/enterprise-certification-pack (scope compliance:read) rolls the org's live SQLite data up into
8 Executive & Regulatory Readiness Pillars, an overall certification score / grade / tier, an attestation manifest of
verifiable evidence endpoints and regulatory frameworks, blockers, and executive next actions. JSON by default;
?format=md or ?format=markdown returns a board-ready Markdown pack. Every table read is guarded, so a fresh or
partially migrated database returns a valid report instead of an error.
"""
import datetime as dt
import sqlite3

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from ..db import q
from . import apiq

router = APIRouter()

RELEASE_MILESTONE = "1.0.0-beta.1"
SUITE_MILESTONE = "2.0.0-beta.1"
REFRESH_MILESTONE = "3.0.0-beta.1"
V5_MILESTONE = "5.0.0-beta.1"
V6_MILESTONE = "6.5.0-beta.1"
V7_MILESTONE = "8.0.0-beta.1"
V8_MILESTONE = "9.5.0-beta.1"
V9_MILESTONE = "12.0.0-beta.1"
V10_MILESTONE = "13.0.0-beta.1"
V11_MILESTONE = "14.0.0-beta.1"
V12_MILESTONE = "15.0.0-beta.1"
V13_MILESTONE = "15.5.0-beta.1"
CERT_PACK_VERSION = "v6"
DEFAULT_ORG_LABEL = "MMIT Enterprise"
BT = chr(96)

PILLAR_WEIGHTS = {
    "govcon_financial_dcaa": 0.15,
    "dcma_business_systems_property": 0.125,
    "sba_small_business": 0.10,
    "capture_proposal_protest": 0.125,
    "cyber_cmmc_nist": 0.15,
    "network_zero_trust_edge": 0.125,
    "resilience_dr_incident_sla": 0.125,
    "enterprise_tco_board_governance": 0.10,
}

ATTESTATION_MANIFEST = [
    {"endpoint": "GET /api/v1/contracts/evm-dcaa-audit", "domain": "DCAA indirect rates, EIA-748 EVM & FAR 52.232-22 CLIN funding", "frameworks": ["DCAA", "EIA-748", "FAR 52.232-22"]},
    {"endpoint": "GET /api/v1/contracts/burn-runway-forecast", "domain": "CLIN burn runway & Limitation of Funds", "frameworks": ["FAR 52.232-22", "DCAA"]},
    {"endpoint": "GET /api/v1/contracts/wrap-rate-pricing-audit", "domain": "Indirect wrap-rate, labor margin & TINA pricing sanity", "frameworks": ["FAR Part 15", "FAR 15.403-4"]},
    {"endpoint": "GET /api/v1/contracts/gfp-property-audit", "domain": "GFP/CAP accountability, IUID & DCMA PMSA readiness", "frameworks": ["FAR Part 45", "DFARS 252.245-7003", "DFARS 252.211-7003", "DFARS 252.242-7005"]},
    {"endpoint": "GET /api/v1/contracts/subcontractor-audit", "domain": "DCMA CPSR subcontractor flowdowns", "frameworks": ["FAR Part 44", "DFARS 252.204-7012"]},
    {"endpoint": "GET /api/v1/contracts/transition-clause-audit", "domain": "Transition-in/out milestones & clause flowdowns", "frameworks": ["FAR Part 42", "DFARS 252.204-7012"]},
    {"endpoint": "GET /api/v1/contracts/small-business-plan-audit", "domain": "Small business subcontracting plan ISR/SSR goals", "frameworks": ["FAR Part 19", "FAR 52.219-9", "FAR 52.219-16"]},
    {"endpoint": "GET /api/v1/proposals/compliance-matrix-audit", "domain": "RFP Section L/M compliance matrix & GAO protest risk", "frameworks": ["FAR Part 15", "GAO 4 CFR 21"]},
    {"endpoint": "GET /api/v1/contracts/teaming-oci-audit", "domain": "Teaming agreements, workshare & OCI", "frameworks": ["FAR 9.5", "FAR 52.219-14"]},
    {"endpoint": "GET /api/v1/proposals/capture-roi-audit", "domain": "Bid/No-Bid gate & B&P capture ROI", "frameworks": ["FAR 15.506"]},
    {"endpoint": "GET /api/v1/sbom/crypto-posture-audit", "domain": "Cryptographic & encryption-at-rest posture", "frameworks": ["NIST SP 800-53 SC-12/SC-13/SC-28", "FIPS 140-3", "CMMC 2.0"]},
    {"endpoint": "GET /api/v1/sbom/os-hardening-baseline-audit", "domain": "Server OS hardening baseline & attack surface", "frameworks": ["NIST SP 800-53 CM-2/CM-6/CM-7", "CIS v8"]},
    {"endpoint": "GET /api/v1/compliance/access-review-policy-audit", "domain": "Access reviews, policy governance & CAPA", "frameworks": ["NIST SP 800-53 AC-2(3)/CA-5/PL-1", "SOC 2 CC6.2", "ISO 27001"]},
    {"endpoint": "GET /api/v1/compliance/audit-log-retention-audit", "domain": "Audit-log integrity & retention", "frameworks": ["NIST SP 800-53 AU-2/AU-11", "OMB M-21-31"]},
    {"endpoint": "GET /api/v1/sbom/vendor-scrm-audit", "domain": "Vendor supply-chain risk", "frameworks": ["NIST SP 800-161"]},
    {"endpoint": "GET /api/v1/sbom/container-compliance-audit", "domain": "Container supply-chain compliance", "frameworks": ["NIST SP 800-190"]},
    {"endpoint": "POST /api/v1/network/ddos-protection/audit", "domain": "Firewall DDoS & flood protection", "frameworks": ["NIST SP 800-53 SC-5", "CISA"]},
    {"endpoint": "POST /api/v1/network/sdwan-edge/audit", "domain": "SD-WAN, SASE & cloud edge", "frameworks": ["NIST SP 800-207", "CISA Cloud TRA"]},
    {"endpoint": "POST /api/v1/network/waf-api/audit", "domain": "WAF, reverse proxy & OWASP API security", "frameworks": ["PCI-DSS 4.0 Req 6.4.2", "NIST SP 800-53 SI-10"]},
    {"endpoint": "POST /api/v1/network/ztna-remote-access/audit", "domain": "ZTNA & remote-access VPN", "frameworks": ["NIST SP 800-207", "CISA ZTMM", "OMB M-22-09"]},
    {"endpoint": "POST /api/v1/network/cloud-vpc-sg/audit", "domain": "Multi-cloud VPC, security group, NACL & NSG posture", "frameworks": ["CIS Cloud Benchmarks", "NIST SP 800-53 SC-7"]},
    {"endpoint": "GET /api/v1/compliance/dr-readiness-audit", "domain": "DR plans, exercises & RTO/RPO readiness", "frameworks": ["NIST SP 800-53 CP-2/CP-4/CP-10", "ISO 22301", "SOC 2 A1.3"]},
    {"endpoint": "GET /api/v1/exec/board-risk-register", "domain": "Cross-domain board risk register", "frameworks": ["Board governance"]},
    {"endpoint": "GET /api/v1/exec/enterprise-tco-pack", "domain": "Tool-consolidation TCO & ROI", "frameworks": ["FinOps / TBM"]},
    {"endpoint": "GET /api/v1/exec/buyer-readiness-dossier", "domain": "Executive buyer & audit readiness dossier", "frameworks": ["NIST SP 800-171", "CMMC 2.0"]},
    # GovCon lane 1.1.0 - 1.9.0
    {"endpoint": "GET /api/v1/contracts/labor-clearance-audit", "domain": "FAR 52.222-41 SCA wage determination, NISPOM/DCSA clearance & key personnel", "frameworks": ["FAR 52.222-41", "NISPOM 32 CFR 117", "DCSA"]},
    {"endpoint": "GET /api/v1/contracts/export-foci-audit", "domain": "ITAR / EAR export control, DFARS 252.204-7012/7021 CUI & DCSA FOCI", "frameworks": ["ITAR", "EAR", "DFARS 252.204-7012", "DFARS 252.204-7021", "DCSA FOCI"]},
    {"endpoint": "GET /api/v1/contracts/cas-ics-audit", "domain": "FAR Part 30 CAS 401-420, DS-1 disclosure statement & DCAA incurred cost submissions", "frameworks": ["FAR Part 30", "FAR 52.216-7", "DCAA"]},
    {"endpoint": "GET /api/v1/contracts/ethics-mandatory-disclosure-audit", "domain": "Contractor ethics program, OIG mandatory disclosure & SAM exclusion screening", "frameworks": ["FAR 52.203-13", "FAR 52.209-6", "FAR 3.1003"]},
    {"endpoint": "GET /api/v1/contracts/data-rights-ip-audit", "domain": "Technical data & software rights, restrictive markings, pre-award assertions & SBIR data", "frameworks": ["FAR 52.227", "DFARS 252.227-7013", "DFARS 252.227-7014", "DFARS 252.227-7017"]},
    {"endpoint": "GET /api/v1/contracts/supply-origin-889-audit", "domain": "Buy American Act, Trade Agreements Act, NDAA Section 889 & specialty metals origin", "frameworks": ["FAR 52.225-1", "FAR 52.225-5", "FAR 52.204-25", "DFARS 252.225-7009"]},
    {"endpoint": "GET /api/v1/contracts/closeout-claims-audit", "domain": "Contract closeout timeliness, fee-holdback receivables, release of claims & quick-closeout", "frameworks": ["FAR 4.804", "FAR 42.708", "FAR 52.216-7"]},
    {"endpoint": "GET /api/v1/contracts/vehicle-ceiling-audit", "domain": "GWAC / IDIQ / GSA MAS vehicle ceiling burn, headroom & option windows", "frameworks": ["FAR Part 16", "FAR 17.207"]},
    # Firewall & network lane
    {"endpoint": "POST /api/v1/network/segmentation/audit", "domain": "Zero-trust micro-segmentation & zone matrix", "frameworks": ["NIST SP 800-207"]},
    {"endpoint": "POST /api/v1/network/vpn-fips/audit", "domain": "IPsec / IKEv2 VPN cryptography", "frameworks": ["NIST SP 800-77r1", "FIPS 140-3"]},
    {"endpoint": "POST /api/v1/network/nat-exposure/audit", "domain": "NAT / VIP port-forwarding exposure", "frameworks": ["CISA BOD 23-02"]},
    {"endpoint": "POST /api/v1/network/ha-dr/audit", "domain": "Firewall HA, failover, VRRP / HSRP readiness", "frameworks": ["NIST SP 800-34", "NIST SP 800-53 CP-10"]},
    {"endpoint": "POST /api/v1/network/siem-logging/audit", "domain": "Firewall logging & SIEM telemetry", "frameworks": ["OMB M-21-31", "NIST SP 800-92"]},
    {"endpoint": "POST /api/v1/network/tls-inspect/audit", "domain": "TLS / SSL decryption & cipher compliance", "frameworks": ["NIST SP 800-52r2"]},
    {"endpoint": "POST /api/v1/network/dns-egress/audit", "domain": "DNS security, DoT / DoH & egress filtering", "frameworks": ["CISA Protective DNS", "NIST SP 800-81-2"]},
    {"endpoint": "POST /api/v1/network/bgp-routing/audit", "domain": "BGP & routing security", "frameworks": ["RFC 7454", "NIST SP 800-189", "MANRS"]},
    {"endpoint": "POST /api/v1/network/l2-nac/audit", "domain": "L2 switch, 802.1X NAC & VLAN hopping security", "frameworks": ["DISA STIG L2S"]},
    {"endpoint": "POST /api/v1/network/ot-ics-purdue/audit", "domain": "OT / ICS / SCADA Purdue-model segmentation", "frameworks": ["NIST SP 800-82r3", "IEC 62443-3-3"]},
    {"endpoint": "POST /api/v1/network/wifi-wpa3/audit", "domain": "Enterprise Wi-Fi & WPA3-Enterprise WLAN security", "frameworks": ["NIST SP 800-153", "PCI-DSS 4.0"]},
    {"endpoint": "POST /api/v1/network/ipv6-dualstack/audit", "domain": "IPv6 & dual-stack firewall security", "frameworks": ["OMB M-21-07", "NIST SP 800-119", "RFC 4890"]},
    {"endpoint": "POST /api/v1/network/mgmt-plane/audit", "domain": "Management plane, SNMPv3, NTP authentication & out-of-band hardening", "frameworks": ["DISA STIG", "NIST SP 800-53 CM-7/AU-8"]},
    {"endpoint": "POST /api/v1/network/k8s-netpol-mesh/audit", "domain": "Kubernetes NetworkPolicy, Ingress TLS & service-mesh mTLS", "frameworks": ["NSA/CISA Kubernetes Hardening", "NIST SP 800-204"]},
    {"endpoint": "POST /api/v1/network/adc-loadbalancer/audit", "domain": "Load balancer, ADC & reverse-proxy security", "frameworks": ["NIST SP 800-52r2", "PCI-DSS 4.0"]},
    {"endpoint": "POST /api/v1/network/netflow-ndr/audit", "domain": "NetFlow / IPFIX, sFlow, SPAN / TAP & NDR sensor readiness", "frameworks": ["OMB M-21-31", "NIST SP 800-53 SI-4"]},
    {"endpoint": "POST /api/v1/network/swg-egress-proxy/audit", "domain": "Secure web gateway, egress proxy & CASB URL filtering", "frameworks": ["NIST SP 800-53 SC-7", "CISA TIC 3.0"]},
    {"endpoint": "POST /api/v1/network/microseg-east-west/audit", "domain": "East-west microsegmentation & lateral-movement policy", "frameworks": ["NIST SP 800-207", "CISA ZTMM"]},
    {"endpoint": "POST /api/v1/network/aaa-radius-tacacs/audit", "domain": "Network AAA, TACACS+, RADIUS / RadSec & 802.1X policy servers", "frameworks": ["NIST SP 800-53 IA-2/AC-2", "DISA STIG"]},
    {"endpoint": "POST /api/v1/network/ips-threat-prev/audit", "domain": "NGFW IDS / IPS, threat prevention & C2 DNS sinkhole", "frameworks": ["NIST SP 800-53 SI-3/SI-4", "PCI-DSS 4.0"]},
    {"endpoint": "POST /api/v1/network/pki-cert-lifecycle/audit", "domain": "Network PKI, TLS certificate lifecycle, ACME / EST automation & PQC readiness", "frameworks": ["NIST SP 800-52r2", "CNSA 2.0"]},
    {"endpoint": "POST /api/v1/network/ciso-scorecard/audit", "domain": "Multi-vendor firewall & network CISO executive scorecard", "frameworks": ["NIST SP 800-207", "FIPS 140-3", "OMB M-21-31"]},
    {"endpoint": "POST /api/v1/network/enterprise-posture/audit", "domain": "Unified 60-domain enterprise network, perimeter, cloud, OT & wireless posture index", "frameworks": ["NIST SP 800-53", "NIST SP 800-207", "CIS v8"]},
    # Server & compliance lane
    {"endpoint": "GET /api/v1/compliance/dcim-physical-power-audit", "domain": "DCIM physical infrastructure, rack power redundancy & thermal readiness", "frameworks": ["NIST SP 800-53 PE-2/PE-9/PE-14", "SOC 2 CC6.4/A1.2"]},
    {"endpoint": "GET /api/v1/sbom/fim-hostfw-patching-audit", "domain": "File integrity monitoring, host firewall enforcement & patch compliance", "frameworks": ["NIST SP 800-53 SI-2/SI-7/SC-7(12)", "PCI-DSS 4.0", "CIS v8"]},
    {"endpoint": "GET /api/v1/compliance/monitoring-availability-audit", "domain": "Watched critical services, alert routing, maintenance windows & backup RPO", "frameworks": ["NIST SP 800-53 SI-4/AU-6/CA-7/CP-9", "SOC 2 CC7.2"]},
    {"endpoint": "GET /api/v1/sbom/pam-waiver-poam-audit", "domain": "PAM break-glass checkouts, risk waiver expiry, POA&M SLAs & cloud posture", "frameworks": ["NIST SP 800-53 AC-6(2)/CA-5/RA-3", "FedRAMP ConMon", "SOC 2"]},
    {"endpoint": "GET /api/v1/compliance/privacy-training-ato-audit", "domain": "Privacy impact assessments, security awareness training & ATO readiness", "frameworks": ["NIST SP 800-53 AT-2/PT-2/CA-6", "SOC 2"]},
    {"endpoint": "GET /api/v1/compliance/incident-sla-audit", "domain": "Incident response SLAs, DFARS 7012 / CIRCIA 72-hour reporting & remediation windows", "frameworks": ["DFARS 252.204-7012", "CIRCIA", "FedRAMP"]},
    {"endpoint": "GET /api/v1/compliance/identity-zero-trust-audit", "domain": "Identity, MFA enforcement, privileged sprawl & API token lifetimes", "frameworks": ["NIST SP 800-53 AC-2/AC-6/IA-2(1)", "CISA ZTMM"]},
    {"endpoint": "GET /api/v1/compliance/change-control-audit", "domain": "Change management, CAB linkage & rollback plans", "frameworks": ["NIST SP 800-53 CM-3/CM-4/CM-5", "SOC 2 CC8.1"]},
    {"endpoint": "GET /api/v1/compliance/pki-tls-audit", "domain": "Server PKI and TLS certificate lifecycle", "frameworks": ["NIST SP 800-52r2", "CNSA 2.0"]},
    {"endpoint": "GET /api/v1/sbom/software-license-cmdb-audit", "domain": "Software license true-up, prohibited software, CMDB freshness & EOL", "frameworks": ["NIST SP 800-53 CM-8/SA-22", "ISO 19770-1"]},
    {"endpoint": "GET /api/v1/sbom/fleet-drift-audit", "domain": "Server fleet compliance & patch-posture drift", "frameworks": ["NIST SP 800-53 CM-6", "CIS v8"]},
    # 2.1.0 - 3.0.0 GovCon lane
    {"endpoint": "GET /api/v1/contracts/cyber-incident-sla-audit", "domain": "DFARS 252.204-7012 72-hour DIBNet, CIRCIA / CISA & SEC Form 8-K Item 1.05 cyber incident reporting SLAs", "frameworks": ["DFARS 252.204-7012", "CIRCIA", "SEC Form 8-K Item 1.05"]},
    {"endpoint": "GET /api/v1/contracts/dcaa-timekeeping-audit", "domain": "DCAA timekeeping, labor distribution, floor checks & uncompensated overtime", "frameworks": ["DCAA Contract Audit Manual 5-909", "FAR 52.237-10", "FAR 31.201-2"]},
    # 2.1.0 - 3.0.0 firewall & network lane
    {"endpoint": "POST /api/v1/network/evpn-vxlan-fabric/audit", "domain": "Data-center spine-leaf, EVPN-VXLAN & overlay fabric security", "frameworks": ["NIST SP 800-53 SC-7/SC-8", "RFC 7432"]},
    {"endpoint": "POST /api/v1/network/change-blast-radius/audit", "domain": "Pre-change blast radius, regression & CAB risk gate", "frameworks": ["NIST SP 800-53 CM-3/CM-4"]},
    {"endpoint": "POST /api/v1/network/config-backup-dr/audit", "domain": "Network config backup, golden-baseline drift & ransomware restoration", "frameworks": ["NIST SP 800-53 CP-9/CM-2"]},
    {"endpoint": "POST /api/v1/network/voip-sip-sbc/audit", "domain": "VoIP, SIP trunking, SRTP & SBC firewall security", "frameworks": ["NIST SP 800-58"]},
    {"endpoint": "POST /api/v1/network/dnssec-zone-security/audit", "domain": "Authoritative DNS, DNSSEC, TSIG zone transfer & response rate limiting", "frameworks": ["NIST SP 800-81-2"]},
    {"endpoint": "POST /api/v1/network/wan-cloud-interconnect/audit", "domain": "Cloud Direct Connect, ExpressRoute, Interconnect & MPLS WAN peering security", "frameworks": ["NIST SP 800-53 SC-7/SC-8"]},
    {"endpoint": "POST /api/v1/network/rule-decommission/audit", "domain": "Firewall rule hit-counts, recertification & stale-policy decommission", "frameworks": ["PCI-DSS 4.0 Req 1.2.7"]},
    {"endpoint": "POST /api/v1/network/ntp-time-security/audit", "domain": "NTP, NTS & network time-synchronization security", "frameworks": ["NIST SP 800-53 AU-8", "RFC 8915"]},
    {"endpoint": "POST /api/v1/network/oob-bastion-console/audit", "domain": "OOB console server, BMC / IPMI VLAN & SSH bastion network security", "frameworks": ["NIST SP 800-53 AC-17", "DISA STIG"]},
    {"endpoint": "POST /api/v1/network/iot-nac-profiling/audit", "domain": "IoT, BMS & medical-device profiling, VLAN isolation & NAC quarantine", "frameworks": ["NIST SP 800-213"]},
    {"endpoint": "POST /api/v1/network/san-storage-network/audit", "domain": "Data center storage network security (SAN, iSCSI, Fibre Channel & NVMe-oF)", "frameworks": ["NIST SP 800-209"]},
    # 2.1.0 - 3.0.0 server & compliance lane
    {"endpoint": "GET /api/v1/sbom/endpoint-agent-hygiene-audit", "domain": "Endpoint agent hygiene, risky wildcard listeners, local certificate expiry & remote script governance", "frameworks": ["NIST SP 800-53 CM-6/CM-7/SC-12/SI-4"]},
    {"endpoint": "GET /api/v1/compliance/api-token-webhook-audit", "domain": "API token lifecycle & scopes, webhook TLS & HMAC signing governance", "frameworks": ["NIST SP 800-53 IA-5/SC-8/SC-23", "SOC 2", "OWASP"]},
    {"endpoint": "GET /api/v1/sbom/cloud-posture-evidence-audit", "domain": "Multi-cloud CSPM posture, connector sync & auth hygiene, compliance evidence vault integrity", "frameworks": ["NIST SP 800-53 CA-7/CM-8/RA-5/AU-9"]},
    {"endpoint": "GET /api/v1/sbom/acr-cert-automation-audit", "domain": "Automated certificate renewal runs, renewal milestones & CT shadow-certificate detection", "frameworks": ["NIST SP 800-53 SC-12/CM-8", "CA/B Forum"]},
    {"endpoint": "GET /api/v1/compliance/vuln-scan-hostkey-audit", "domain": "Vulnerability scanner SLA (CISA KEV, critical CVSS, high EPSS), scan-run scope & SSH host-key hygiene", "frameworks": ["NIST SP 800-53 RA-5/SC-13", "CISA KEV"]},
    {"endpoint": "GET /api/v1/compliance/tenancy-rbac-isolation-audit", "domain": "Multi-tenant organization isolation, admin role sprawl & API client scoping", "frameworks": ["NIST SP 800-53 AC-2/AC-4/AC-6", "SOC 2 CC6.1/CC6.3"]},
    {"endpoint": "GET /api/v1/sbom/supply-chain-provenance-audit", "domain": "SBOM software supply-chain provenance, license risk, OpenSSF Scorecard & OSV findings", "frameworks": ["EO 14028", "NTIA SBOM", "NIST SP 800-161 SR-3"]},
    {"endpoint": "GET /api/v1/compliance/backup-restore-resilience-audit", "domain": "Backup transport TLS, job freshness, restore integrity & automated drill schedules", "frameworks": ["NIST SP 800-53 CP-9/CP-10/AU-9", "ISO 27001 A.8.13", "SOC 2 A1.2"]},
    {"endpoint": "GET /api/v1/compliance/enterprise-server-posture", "domain": "Unified 40-pillar enterprise server & infrastructure posture index", "frameworks": ["NIST SP 800-53", "FedRAMP", "CMMC 2.0", "SOC 2"]},

    # 3.1.0 - 3.4.0 lanes (live endpoints folded into the 5.0.0-beta.1 catalog)
    {"endpoint": "GET /api/v1/contracts/vendor-tprm-soc2-audit", "domain": "Vendor TPRM, SOC 2 Type II bridge letters, FedRAMP / ISO authorization & sub-processor concentration", "frameworks": ["NIST SP 800-161", "SOC 2", "FedRAMP"]},
    {"endpoint": "POST /api/v1/network/cdn-edge-bot-shield/audit", "domain": "CDN edge WAF, bot management & origin-shield lockdown", "frameworks": ["NIST SP 800-53 SC-5/SC-7"]},
    {"endpoint": "POST /api/v1/network/email-gateway-dmarc/audit", "domain": "Secure email gateway, DMARC / SPF / DKIM, MTA-STS & DANE", "frameworks": ["CISA BOD 18-01"]},
    {"endpoint": "POST /api/v1/network/dhcp-ipam-security/audit", "domain": "DHCP snooping, IPAM, DAI, IP source guard & IPv6 RA-Guard", "frameworks": ["NIST SP 800-53 SC-7", "RFC 6105"]},
    {"endpoint": "POST /api/v1/network/macsec-link-encryption/audit", "domain": "IEEE 802.1AE MACsec L2 link encryption & MKA", "frameworks": ["NIST SP 800-53 SC-8", "NSA CSfC"]},
    {"endpoint": "POST /api/v1/network/api-gateway-mtls/audit", "domain": "API gateway mTLS, OAuth2 / JWT & rate limiting", "frameworks": ["NIST SP 800-204B", "OWASP API Security"]},
    {"endpoint": "POST /api/v1/network/snmp-telemetry-security/audit", "domain": "SNMPv3 authPriv, gNMI / NETCONF & streaming telemetry security", "frameworks": ["NIST SP 800-53 CM-7", "DISA STIG"]},
    {"endpoint": "GET /api/v1/compliance/mfa-passkey-session-audit", "domain": "MFA enrollment, FIDO2 passkey phishing resistance & session lifetimes", "frameworks": ["NIST SP 800-63B AAL3", "NIST SP 800-53 IA-2(1)", "EO 14028"]},
    {"endpoint": "GET /api/v1/compliance/ir-runbook-readiness-audit", "domain": "Incident response playbook ownership, tabletop drill cadence & DFARS 72-hour clocks", "frameworks": ["NIST SP 800-53 IR-3/IR-4/IR-8", "DFARS 252.204-7012"]},
    # 3.5.0 - 4.0.0 GovCon & enterprise lane
    {"endpoint": "GET /api/v1/contracts/finops-cloud-cost-audit", "domain": "FinOps FOCUS 1.0 cloud-cost allocation, tagging hygiene, RI / SP commitment utilization, idle-waste savings & GovCon CLIN chargeback", "frameworks": ["FinOps FOCUS 1.0", "FinOps Framework", "OMB Cloud Smart", "FAR 31.201-2"]},
    {"endpoint": "GET /api/v1/contracts/ai-governance-rmf-audit", "domain": "AI governance, NIST AI RMF 1.0, OMB M-24-10 impact assessments, ISO/IEC 42001, CUI zero data retention & shadow-AI", "frameworks": ["NIST AI RMF 1.0", "OMB M-24-10", "ISO/IEC 42001"]},
    # 3.5.0 - 4.0.0 firewall & network lane
    {"endpoint": "POST /api/v1/network/bgp-rpki-manrs/audit", "domain": "BGP RPKI route origin validation & MANRS peering security", "frameworks": ["RFC 6811", "NIST SP 800-189", "MANRS"]},
    {"endpoint": "POST /api/v1/network/packet-broker-tap/audit", "domain": "Network packet broker, passive TAP / SPAN & visibility fabric", "frameworks": ["NIST SP 800-53 SI-4", "CISA TIC 3.0"]},
    {"endpoint": "POST /api/v1/network/sase-casb-dlp/audit", "domain": "SASE, SSE, CASB & inline cloud-DLP edge security", "frameworks": ["NIST SP 800-53 SC-7", "CISA ZTMM"]},
    {"endpoint": "POST /api/v1/network/ssl-vpn-edge/audit", "domain": "SSL-VPN & remote-access edge appliance hardening", "frameworks": ["CISA ED 24-01", "NIST SP 800-113"]},
    {"endpoint": "POST /api/v1/network/post-quantum-tls-vpn/audit", "domain": "Post-quantum hybrid TLS 1.3, IKEv2 PPK & CNSA 2.0 readiness", "frameworks": ["NSA CNSA 2.0", "FIPS 203"]},
    {"endpoint": "POST /api/v1/network/zero-trust-segmentation-policy/audit", "domain": "Zero-trust policy-as-code, identity-aware micro-perimeters & continuous verification", "frameworks": ["NIST SP 800-207", "DoD Zero Trust Reference Architecture"]},
    {"endpoint": "POST /api/v1/network/igp-ospf-isis-security/audit", "domain": "OSPF & IS-IS interior gateway protocol routing security", "frameworks": ["NIST SP 800-189", "DISA Router STIG"]},
    {"endpoint": "POST /api/v1/network/wireguard-mesh-vpn/audit", "domain": "WireGuard & overlay mesh VPN security", "frameworks": ["NIST SP 800-77r1", "CISA ZTMM"]},
    # 3.5.0 - 4.0.0 server & compliance lane
    {"endpoint": "GET /api/v1/compliance/password-policy-hygiene-audit", "domain": "Password length, breached-password blocklist, break-glass exemptions & credential age hygiene", "frameworks": ["NIST SP 800-63B", "NIST SP 800-53 IA-5(1)", "CIS v8"]},
    {"endpoint": "GET /api/v1/compliance/siem-syslog-forwarding-audit", "domain": "SIEM syslog forwarding TLS transport, delivery health & off-box audit backlog lag", "frameworks": ["NIST SP 800-53 AU-4/AU-5/AU-9(2)/SC-8", "OMB M-21-31"]},
    {"endpoint": "GET /api/v1/compliance/encryption-at-rest-audit", "domain": "Encryption at rest, storage mechanisms, cloud KMS attestation & database key custody", "frameworks": ["NIST SP 800-53 SC-28/SC-12", "FIPS 140-3", "SOC 2 CC6.1"]},
    {"endpoint": "GET /api/v1/compliance/ntp-time-sync-audit", "domain": "Server NTP time-sync redundancy, authoritative stratum upstreams & chrony daemon integrity", "frameworks": ["NIST SP 800-53 AU-8/AU-8(1)", "PCI-DSS 4.0", "SOC 2 CC7.2"]},
    # 4.1.0 - 4.5.0 GovCon lane
    {"endpoint": "GET /api/v1/contracts/privacy-data-governance-audit", "domain": "Privacy, data governance, PIA / SORN, GDPR / CCPA / HIPAA & cross-border data residency", "frameworks": ["NIST SP 800-53 PT-2/PT-3", "GDPR", "HIPAA", "Privacy Act SORN"]},
    {"endpoint": "GET /api/v1/contracts/bcp-coop-resilience-audit", "domain": "Business continuity, COOP, tabletop exercises & mission-essential function resilience", "frameworks": ["NIST SP 800-34", "ISO 22301", "FCD 1"]},
    # 4.1.0 - 5.0.0 firewall & network lane
    {"endpoint": "POST /api/v1/network/multicast-pim-igmp/audit", "domain": "IP multicast, PIM-SM / SSM & IGMP snooping security", "frameworks": ["NIST SP 800-189", "DISA Router STIG", "RFC 4607"]},
    {"endpoint": "POST /api/v1/network/netdevops-gitops-security/audit", "domain": "Network automation, IaC / GitOps & NetDevOps pipeline security", "frameworks": ["NIST SP 800-53 CM-3/CM-6"]},
    {"endpoint": "POST /api/v1/network/mpls-vrf-l3vpn/audit", "domain": "MPLS L3VPN, VRF-Lite route leaking & PE-CE isolation", "frameworks": ["NIST SP 800-53 SC-7", "RFC 4364", "DISA MPLS STIG"]},
    {"endpoint": "POST /api/v1/network/private-5g-gtp-firewall/audit", "domain": "Private 5G / LTE enterprise APN, MEC & GTP / PFCP firewall security", "frameworks": ["NIST SP 1800-33", "CISA 5G", "3GPP TS 33.501"]},
    {"endpoint": "POST /api/v1/network/anycast-gslb-resilience/audit", "domain": "GSLB, anycast BGP / DNS failover & multi-region edge resilience", "frameworks": ["NIST SP 800-53 CP-10/SC-5"]},
    {"endpoint": "POST /api/v1/network/sdn-fabric-controller/audit", "domain": "SDN fabric controller security (ACI, NSX, CloudVision & Catalyst Center)", "frameworks": ["NIST SP 800-53 CM-7/AC-6"]},
    {"endpoint": "POST /api/v1/network/deception-honeypot/audit", "domain": "Network deception, canary tokens & internal honeypot containment", "frameworks": ["MITRE Engage", "NIST SP 800-172", "NIST SP 800-53 SC-26"]},
    {"endpoint": "POST /api/v1/network/satellite-wan-security/audit", "domain": "LEO satellite, cellular failover & hybrid remote WAN security", "frameworks": ["NIST SP 800-53 SC-8", "CISA Space Systems"]},
    # 4.1.0 - 5.0.0 server & compliance lane
    {"endpoint": "GET /api/v1/compliance/agent-update-integrity-audit", "domain": "Endpoint agent auto-update signing, atomic self-update & fleet version skew", "frameworks": ["NIST SP 800-53 SI-7/CM-2/SR-11", "CISA BOD 22-01"]},
    {"endpoint": "GET /api/v1/compliance/self-backup-resilience-audit", "domain": "Platform self-backup schedule, snapshot retention & artifact integrity", "frameworks": ["NIST SP 800-53 CP-9/CP-6", "SOC 2 A1.2", "ISO 27001 A.8.13"]},
    {"endpoint": "GET /api/v1/compliance/kev-patch-sla-audit", "domain": "CISA BOD 22-01 KEV patch SLA, ransomware exposure & POA&M compliance", "frameworks": ["CISA BOD 22-01", "NIST SP 800-53 RA-5/SI-2/CA-5", "FedRAMP"]},
    {"endpoint": "GET /api/v1/compliance/inbound-webhook-security-audit", "domain": "Inbound HMAC webhook security, secret rotation, dormancy & replay-cache hygiene", "frameworks": ["NIST SP 800-53 IA-3/SC-8/SI-10/AU-12", "OWASP API2"]},
    {"endpoint": "GET /api/v1/compliance/service-dependency-spof-audit", "domain": "Service dependency single points of failure, blast radius & circular dependency deadlocks", "frameworks": ["NIST SP 800-53 CP-2/CP-10/SC-5", "ISO 22301", "SOC 2 A1.2"]},
    {"endpoint": "GET /api/v1/compliance/ad-directory-hygiene-audit", "domain": "Active Directory LDAPS transport, bind least privilege, OU delegation & SSO hygiene", "frameworks": ["NIST SP 800-53 AC-2/AC-6/SC-8/AU-12", "CIS AD Benchmark", "DISA AD STIG"]},
    {"endpoint": "GET /api/v1/compliance/sso-federation-security-audit", "domain": "SSO federation security for OIDC, SAML 2.0, CAC / PIV & SCIM 2.0", "frameworks": ["NIST SP 800-53 IA-2/IA-8/AC-6/SC-8", "FedRAMP IA-2", "OWASP Authentication"]},
    {"endpoint": "GET /api/v1/compliance/eol-lifecycle-risk-audit", "domain": "End-of-life & unsupported system lifecycle risk, catalog freshness & feed trust", "frameworks": ["NIST SP 800-53 SA-22/CM-8/SI-2", "CIS Controls v8"]},
    # 5.1.0 - 6.6.0 Enterprise & GovCon governance lane (folded into the 6.5.0-beta.1 v6 catalog)
    {"endpoint": "GET /api/v1/contracts/ma-novation-legal-hold-audit", "domain": "M&A integration, FAR 42.1204 novation agreements, CO consent, OCI firewalls & FRCP 37(e) legal-hold preservation", "frameworks": ["FAR 42.1204", "FRCP 37(e)", "FAR 9.5"]},
    {"endpoint": "GET /api/v1/contracts/esg-sustainability-audit", "domain": "ESG sustainability, GHG Scope 1/2/3 carbon accounting, CSRD / ISSB disclosure, third-party assurance & FAR Part 23 EPEAT procurement", "frameworks": ["GHG Protocol", "CSRD", "ISSB IFRS S2", "FAR Part 23", "EPEAT"]},
    {"endpoint": "GET /api/v1/contracts/sam-license-trueup-audit", "domain": "Software asset management, license true-up exposure, shelfware reclamation, vendor audit notices & open-source copyleft risk", "frameworks": ["ISO/IEC 19770-1", "FAR 27.405-3", "OMB M-16-12"]},
    {"endpoint": "GET /api/v1/contracts/cyber-insurance-liability-audit", "domain": "Cyber insurance limits, contractual liability caps, MFA / EDR / immutable-backup underwriting warranties & FAR 52.228-5 certificates of insurance", "frameworks": ["FAR 52.228-5", "NIST SP 800-53 IR-4", "Underwriting warranties"]},
    {"endpoint": "GET /api/v1/contracts/sbom-eo14028-assurance-audit", "domain": "Supply-chain SBOM, EO 14028 / OMB M-22-18 / M-23-16 self-attestation, VEX, SLSA provenance & NIST SSDF software assurance", "frameworks": ["EO 14028", "OMB M-22-18", "OMB M-23-16", "NIST SP 800-218 SSDF"]},
    {"endpoint": "GET /api/v1/contracts/nispom-fcl-physical-audit", "domain": "Physical security, NISPOM 32 CFR Part 117 facility clearances, ICD 705 SCIF accreditation, UL 2050 alarms & badge-access reconciliation", "frameworks": ["NISPOM 32 CFR Part 117", "ICD 705", "UL 2050", "DCSA"]},
    {"endpoint": "GET /api/v1/contracts/insider-threat-vetting-audit", "domain": "Insider threat program, Trusted Workforce 2.0 continuous vetting (SEAD 3 / SEAD 4), PAM session review & privileged offboarding revocation SLAs", "frameworks": ["NISPOM 32 CFR Part 117", "SEAD 3", "SEAD 4", "NIST SP 800-53 PS-4/AC-2", "EO 13587"]},
    # 7.4.0 - 8.1.0 GovCon & Enterprise governance lane (folded into the 8.0.0-beta.1 v7 catalog)
    {"endpoint": "GET /api/v1/contracts/scrm-subcontractor-flowdown-audit", "domain": "SCRM subcontractor DFARS 252.204-7012 / 7019 / 7020 flow-down, SPRS scores, NDAA Section 889 representations & FOCI supply-chain risk", "frameworks": ["NIST SP 800-161 Rev. 1", "DFARS 252.204-7012", "NDAA Section 889", "FAR 52.204-21"]},
    {"endpoint": "GET /api/v1/contracts/sovereign-cloud-il5-boundary-audit", "domain": "Sovereign cloud data residency, FedRAMP High / DoD IL4-IL6 boundary, BYOK FIPS 140-3 HSM & ITAR geo-fencing", "frameworks": ["FedRAMP High", "DoD CC SRG IL4-IL6", "ITAR", "FIPS 140-3"]},
    {"endpoint": "GET /api/v1/contracts/tech-debt-fitara-modernization-audit", "domain": "Technical debt, end-of-support legacy retirement, KTLO spend & FITARA / OMB A-11 modernization", "frameworks": ["FITARA", "OMB Circular A-11", "NIST SP 800-53 SA-22"]},
    {"endpoint": "GET /api/v1/contracts/workforce-8140-key-personnel-audit", "domain": "DoD 8140 / NICE cyber-workforce certification, key-personnel bench, substitution approval & CPE currency", "frameworks": ["DoD 8140", "NICE SP 800-181", "FAR 52.237"]},
    {"endpoint": "GET /api/v1/contracts/zero-trust-m2209-governance-audit", "domain": "Zero Trust governance, OMB M-22-09 milestones, CISA ZTMM 2.0 pillar maturity, phishing-resistant MFA & DoD Zero Trust FY27 targets", "frameworks": ["OMB M-22-09", "CISA ZTMM 2.0", "NIST SP 800-207", "DoD Zero Trust Strategy"]},
]

FRAMEWORKS = [
    "FAR Part 15", "FAR Part 19", "FAR Part 45", "DFARS 252.242-7005", "DFARS 252.245-7003", "DCAA", "EIA-748",
    "NIST SP 800-53", "NIST SP 800-161", "NIST SP 800-171", "NIST SP 800-190", "NIST SP 800-207", "CMMC 2.0",
    "CIS v8", "PCI-DSS 4.0", "SOC 2", "ISO 27001", "ISO 22301",
    "FAR 52.222-41", "FAR Part 30", "FAR 52.203-13", "FAR 52.227", "FAR 52.225-1", "FAR 52.204-25", "FAR 4.804",
    "ITAR", "EAR", "DFARS 252.227-7013", "CISA TIC 3.0", "CNSA 2.0",
]


def _rows(sql, args=()):
    try:
        return [dict(r) for r in q(sql, args)]
    except Exception:
        return []


def _f(v):
    try:
        return float(v or 0)
    except (TypeError, ValueError):
        return 0.0


def _s(v):
    return str(v or "").strip().lower()


def _date(v):
    s = str(v or "").strip()[:10]
    if not s:
        return None
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


_DONE = ("done", "complete", "completed", "closed", "resolved", "verified", "accepted", "pass", "passed", "success", "ok")
_SUBMITTED = ("submitted", "accepted", "filed", "complete", "completed", "approved")


def _clamp(x):
    return int(max(0, min(100, round(x))))


def _status(score, evidence, blockers):
    if blockers or score < 60:
        return "critical_blocker"
    if evidence == 0 or score < 85:
        return "remediation_required"
    return "certified_ready"


def _pillar(pid, name, score, evidence, metric, issues, blockers, frameworks):
    score = _clamp(score)
    return {
        "id": pid,
        "name": name,
        "score": score,
        "status": _status(score, evidence, blockers),
        "evidence_count": int(evidence),
        "key_metric": metric,
        "issues": issues,
        "blockers": blockers,
        "weight": PILLAR_WEIGHTS[pid],
        "frameworks": frameworks,
    }


def _grade(score):
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _tier(score):
    if score >= 85:
        return "Audit-Ready Enterprise"
    if score >= 70:
        return "Conditional Go-Live"
    return "Remediation Required"


GOVCON_SUITE_TABLES = (
    "k_labor_clearance_roster", "k_export_foci_controls", "k_cas_ics_filings", "k_ethics_compliance_controls",
    "k_ip_data_rights", "k_supply_origin_889", "k_contract_closeout_pkg",
)
MILESTONE_TABLES = ("k_cyber_incident_reports", "k_dcaa_timekeeping_audits", "k_vendor_tprm_assessments")


def _table_rows(table):
    """Read a GovCon suite table only when it exists; any failure yields no rows."""
    if table not in GOVCON_SUITE_TABLES and table not in MILESTONE_TABLES:
        return []
    if not _rows("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)):
        return []
    statements = {
        "k_labor_clearance_roster": "SELECT * FROM k_labor_clearance_roster",
        "k_export_foci_controls": "SELECT * FROM k_export_foci_controls",
        "k_cas_ics_filings": "SELECT * FROM k_cas_ics_filings",
        "k_ethics_compliance_controls": "SELECT * FROM k_ethics_compliance_controls",
        "k_ip_data_rights": "SELECT * FROM k_ip_data_rights",
        "k_supply_origin_889": "SELECT * FROM k_supply_origin_889",
        "k_contract_closeout_pkg": "SELECT * FROM k_contract_closeout_pkg",
        "k_cyber_incident_reports": "SELECT * FROM k_cyber_incident_reports",
        "k_dcaa_timekeeping_audits": "SELECT * FROM k_dcaa_timekeeping_audits",
        "k_vendor_tprm_assessments": "SELECT * FROM k_vendor_tprm_assessments",
    }
    return _rows(statements[table])


def _flag(v, default=0):
    if v is None or str(v).strip() == "":
        return default
    return 1 if _f(v) != 0 else 0


def govcon_suite_metrics(today):
    """Live metrics from the 1.1.0-1.9.0 GovCon audit tables (labor, export/FOCI, CAS/ICS, ethics, IP, supply origin, closeout)."""
    labor = _table_rows("k_labor_clearance_roster")
    foci = _table_rows("k_export_foci_controls")
    cas = _table_rows("k_cas_ics_filings")
    ethics = _table_rows("k_ethics_compliance_controls")
    ipr = _table_rows("k_ip_data_rights")
    supply = _table_rows("k_supply_origin_889")
    closeout = _table_rows("k_contract_closeout_pkg")

    labor_gaps = 0
    for r in labor:
        vacant = _s(r.get("slot_status")) in ("vacant", "open", "unfilled", "vacancy")
        exp = _date(r.get("clearance_expiry_ts"))
        expired = exp is not None and exp < today
        underpaid = (_flag(r.get("sca_applicable")) == 1 and _f(r.get("wd_min_hourly_rate")) > 0
                     and _f(r.get("actual_hourly_rate")) + 1e-9 < _f(r.get("wd_min_hourly_rate")))
        req = _s(r.get("required_clearance"))
        held = _s(r.get("held_clearance"))
        uncleared = req not in ("", "none", "n/a", "na") and held in ("", "none")
        if vacant or expired or underpaid or uncleared:
            labor_gaps += 1

    foci_gaps = 0
    for r in foci:
        regime = _s(r.get("export_regime"))
        controlled = regime not in ("", "none", "n/a", "ear99")
        no_tcp = controlled and _flag(r.get("tcp_in_place"), 1) == 0
        unscreened = _flag(r.get("unscreened_foreign_access")) == 1
        cui_gap = _flag(r.get("handles_cui_cdi")) == 1 and _flag(r.get("cui_enclave_fedramp_mod"), 1) == 0
        lic = _date(r.get("export_license_expiry_ts"))
        lic_expired = lic is not None and lic < today
        foci_open = _f(r.get("foreign_ownership_pct")) >= 5 and _s(r.get("foci_mitigation_type")) in ("", "none")
        if no_tcp or unscreened or cui_gap or lic_expired or foci_open:
            foci_gaps += 1

    cas_gaps = 0
    questioned = 0.0
    for r in cas:
        ics = _s(r.get("ics_status"))
        due = _date(r.get("ics_due_ts"))
        late = ics in ("overdue", "rejected") or (ics not in _SUBMITTED and due is not None and due < today)
        questioned += _f(r.get("questioned_costs_dollars"))
        if (late or _flag(r.get("cas_noncompliance_open")) == 1 or _flag(r.get("exec_comp_cap_breach")) == 1
                or _flag(r.get("unallowable_segregated"), 1) == 0):
            cas_gaps += 1

    ethics_gaps = 0
    exclusions = 0
    for r in ethics:
        ex = int(_f(r.get("sam_active_exclusions")))
        exclusions += ex
        oig = _s(r.get("oig_disclosure_status"))
        if (_flag(r.get("code_of_ethics_current"), 1) == 0 or _flag(r.get("hotline_verified"), 1) == 0 or ex > 0
                or oig in ("pending", "overdue", "open", "not_disclosed", "late")
                or _flag(r.get("anti_kickback_certified"), 1) == 0 or _f(r.get("overpayment_unrefunded_dollars")) > 0):
            ethics_gaps += 1

    ip_gaps = 0
    for r in ipr:
        rights = _s(r.get("asserted_rights"))
        restricted = rights not in ("", "unlimited")
        if ((restricted and _flag(r.get("preaward_7017_filed"), 1) == 0)
                or (restricted and _flag(r.get("marking_legend_verified"), 1) == 0)
                or _flag(r.get("copyleft_oss_conflict")) == 1
                or _s(r.get("challenge_status")) in ("open_challenge", "open", "challenged")):
            ip_gaps += 1

    supply_gaps = 0
    hits_889 = 0
    for r in supply:
        hit = _flag(r.get("ndaa_889_part_a_hit")) == 1 or _flag(r.get("ndaa_889_part_b_hit")) == 1
        hits_889 += 1 if hit else 0
        metals = _flag(r.get("specialty_metals_applicable")) == 1 and _flag(r.get("specialty_metals_compliant"), 1) == 0
        baa = (_flag(r.get("baa_applicable")) == 1 and _flag(r.get("baa_waiver_approved")) == 0
               and r.get("domestic_content_pct") is not None and _f(r.get("domestic_content_pct")) < 55)
        if hit or metals or baa:
            supply_gaps += 1

    closeout_overdue = 0
    holdback = 0.0
    claims = 0.0
    windows = {"ffp": 180, "fp": 180, "fixed": 180, "fixed_price": 180}
    for r in closeout:
        status = _s(r.get("closeout_status"))
        if status == "closed":
            continue
        holdback += _f(r.get("fee_holdback_dollars"))
        claims += _f(r.get("open_rea_cda_claim_dollars"))
        pc = _date(r.get("physical_complete_ts"))
        window = windows.get(_s(r.get("contract_type")).replace("-", "_").replace(" ", "_"), 1080)
        if status == "overdue" or (pc is not None and (today - pc).days > window):
            closeout_overdue += 1

    domains = [
        {"domain": "Labor, SCA wage & clearance", "table": "k_labor_clearance_roster", "records": len(labor), "gaps": labor_gaps,
         "endpoint": "GET /api/v1/contracts/labor-clearance-audit"},
        {"domain": "Export control, CUI & FOCI", "table": "k_export_foci_controls", "records": len(foci), "gaps": foci_gaps,
         "endpoint": "GET /api/v1/contracts/export-foci-audit"},
        {"domain": "CAS & incurred cost submissions", "table": "k_cas_ics_filings", "records": len(cas), "gaps": cas_gaps,
         "endpoint": "GET /api/v1/contracts/cas-ics-audit"},
        {"domain": "Ethics, mandatory disclosure & SAM", "table": "k_ethics_compliance_controls", "records": len(ethics), "gaps": ethics_gaps,
         "endpoint": "GET /api/v1/contracts/ethics-mandatory-disclosure-audit"},
        {"domain": "Data rights & intellectual property", "table": "k_ip_data_rights", "records": len(ipr), "gaps": ip_gaps,
         "endpoint": "GET /api/v1/contracts/data-rights-ip-audit"},
        {"domain": "Supply-chain origin, BAA/TAA & Section 889", "table": "k_supply_origin_889", "records": len(supply), "gaps": supply_gaps,
         "endpoint": "GET /api/v1/contracts/supply-origin-889-audit"},
        {"domain": "Contract closeout, holdback & claims", "table": "k_contract_closeout_pkg", "records": len(closeout), "gaps": closeout_overdue,
         "endpoint": "GET /api/v1/contracts/closeout-claims-audit"},
    ]
    return {
        "domains": domains,
        "records_total": sum(d["records"] for d in domains),
        "gaps_total": sum(d["gaps"] for d in domains),
        "labor_records": len(labor), "labor_gaps": labor_gaps,
        "export_foci_records": len(foci), "export_foci_gaps": foci_gaps,
        "cas_ics_records": len(cas), "cas_ics_gaps": cas_gaps, "cas_questioned_costs_dollars": round(questioned, 2),
        "ethics_records": len(ethics), "ethics_gaps": ethics_gaps, "sam_active_exclusions": exclusions,
        "ip_records": len(ipr), "ip_gaps": ip_gaps,
        "supply_records": len(supply), "supply_gaps": supply_gaps, "ndaa_889_hits": hits_889,
        "closeout_records": len(closeout), "closeout_overdue": closeout_overdue,
        "fee_holdback_dollars": round(holdback, 2), "open_claim_dollars": round(claims, 2),
    }


def _stamp(v):
    s = str(v or "").strip().replace("Z", "").replace("T", " ")
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s[:19] if len(s) >= 19 else s[:10])
    except ValueError:
        return None


def _hours_between(a, b):
    if a is None or b is None:
        return None
    return (b - a).total_seconds() / 3600.0


_CLOSED = ("closed", "resolved", "complete", "completed", "reported", "notified")


def milestone_suite_metrics(today):
    """Live metrics from the 2.1.0-3.0.0 GovCon tables (cyber incident SLA, DCAA timekeeping, vendor TPRM when present)."""
    cyber = _table_rows("k_cyber_incident_reports")
    dcaa = _table_rows("k_dcaa_timekeeping_audits")
    vendor = _table_rows("k_vendor_tprm_assessments")

    cyber_gaps = dibnet_late = circia_late = sec_late = open_incidents = 0
    exposure = 0.0
    for r in cyber:
        status = _s(r.get("status"))
        is_open = status not in _CLOSED
        open_incidents += 1 if is_open else 0
        exposure += _f(r.get("estimated_exposure_usd"))
        det = _stamp(r.get("detected_at"))
        cui = _flag(r.get("cui_involved")) == 1
        ransom = _flag(r.get("ransomware_payment_made")) == 1 or "ransomware" in _s(r.get("regime"))
        dib = _stamp(r.get("dibnet_reported_at"))
        cis = _stamp(r.get("cisa_reported_at"))
        late_d = cui and ((dib is None and is_open) or ((_hours_between(det, dib) or 0) > 72))
        late_c = ransom and ((cis is None and is_open) or ((_hours_between(det, cis) or 0) > 24))
        material = _s(r.get("material_determination")) in ("material", "yes", "determined_material")
        sec = _stamp(r.get("sec_8k_filed_at"))
        decided = _stamp(r.get("materiality_decided_at"))
        late_s = material and ((sec is None and is_open) or ((_hours_between(decided, sec) or 0) > 96))
        dibnet_late += 1 if late_d else 0
        circia_late += 1 if late_c else 0
        sec_late += 1 if late_s else 0
        if late_d or late_c or late_s or status in ("overdue", "late", "breach", "breached"):
            cyber_gaps += 1

    dcaa_gaps = floor_fail = ot_dilution = 0
    questioned = 0.0
    for r in dcaa:
        questioned += _f(r.get("questioned_cost_usd"))
        floor = _flag(r.get("floor_check_passed"), 1) == 0
        hours = _f(r.get("hours_recorded"))
        ot = _f(r.get("uncompensated_ot_hours"))
        dilution = hours > 0 and ot / hours > 0.10
        floor_fail += 1 if floor else 0
        ot_dilution += 1 if dilution else 0
        adjustments_unlogged = _f(r.get("adjustment_count")) > 0 and _flag(r.get("adjustment_reason_logged"), 1) == 0
        if (floor or dilution or _f(r.get("questioned_cost_usd")) > 0 or adjustments_unlogged
                or _flag(r.get("daily_entry_compliant"), 1) == 0 or _flag(r.get("prefilled_or_future_entry")) == 1
                or _flag(r.get("supervisor_approved"), 1) == 0 or _flag(r.get("lcat_qualified"), 1) == 0
                or _s(r.get("audit_status")) in ("exception", "fail", "failed")):
            dcaa_gaps += 1

    vendor_gaps = soc2_stale = critical_vendor = 0
    spend = 0.0
    for r in vendor:
        spend += _f(r.get("annual_spend_usd"))
        end = _date(r.get("soc2_type2_end_date"))
        stale = end is None or (today - end).days > 365
        opinion_bad = _s(r.get("soc2_opinion")) not in ("", "unqualified", "clean")
        crit = int(_f(r.get("open_critical_findings"))) > 0
        soc2_stale += 1 if stale else 0
        critical_vendor += 1 if crit else 0
        if (stale or opinion_bad or crit or _flag(r.get("dpa_baa_signed"), 1) == 0
                or _flag(r.get("cuec_mapped"), 1) == 0 or _flag(r.get("single_source_spof")) == 1):
            vendor_gaps += 1

    vendor_present = bool(_rows("SELECT name FROM sqlite_master WHERE type='table' AND name=?", ("k_vendor_tprm_assessments",)))
    domains = [
        {"domain": "Cyber incident reporting SLAs (DFARS 7012, CIRCIA, SEC 8-K)", "table": "k_cyber_incident_reports",
         "records": len(cyber), "gaps": cyber_gaps, "endpoint": "GET /api/v1/contracts/cyber-incident-sla-audit"},
        {"domain": "DCAA timekeeping, labor distribution & floor checks", "table": "k_dcaa_timekeeping_audits",
         "records": len(dcaa), "gaps": dcaa_gaps, "endpoint": "GET /api/v1/contracts/dcaa-timekeeping-audit"},
        {"domain": "Vendor TPRM, SOC 2 Type II & sub-processor concentration", "table": "k_vendor_tprm_assessments",
         "records": len(vendor), "gaps": vendor_gaps, "endpoint": "GET /api/v1/contracts/vendor-tprm-soc2-audit",
         "table_present": vendor_present},
    ]
    return {
        "refresh_milestone": REFRESH_MILESTONE,
        "domains": domains,
        "records_total": len(cyber) + len(dcaa) + len(vendor),
        "gaps_total": cyber_gaps + dcaa_gaps + vendor_gaps,
        "cyber_incident_records": len(cyber), "cyber_incident_gaps": cyber_gaps,
        "cyber_incident_open": open_incidents, "dibnet_72h_late": dibnet_late,
        "circia_ransomware_24h_late": circia_late, "sec_8k_late": sec_late,
        "cyber_incident_exposure_usd": round(exposure, 2),
        "dcaa_timekeeping_records": len(dcaa), "dcaa_timekeeping_gaps": dcaa_gaps,
        "dcaa_floor_check_failures": floor_fail, "dcaa_uncompensated_ot_dilution": ot_dilution,
        "dcaa_questioned_cost_usd": round(questioned, 2),
        "vendor_tprm_records": len(vendor), "vendor_tprm_gaps": vendor_gaps,
        "vendor_soc2_stale": soc2_stale, "vendor_open_critical": critical_vendor,
        "vendor_annual_spend_usd": round(spend, 2),
    }


def _static_rows(sql):
    """Run one fixed SELECT; a missing table yields no rows (never an error)."""
    try:
        return [dict(r) for r in q(sql)]
    except sqlite3.OperationalError:
        return []
    except Exception:
        return []


def _network_posture_domains():
    try:
        from .fw_enterprise_posture_v2 import _DOMAIN_REGISTRY
        return len(_DOMAIN_REGISTRY) or 60
    except Exception:
        return 60


def _server_posture_pillars():
    """Count the server posture pillar specs from source without running the 40 pillar audits."""
    try:
        import inspect
        from . import grc
        src = inspect.getsource(grc.audit_enterprise_server_posture)
        body = src.split("pillar_specs = [", 1)[1].split("\n    ]", 1)[0]
        n = sum(1 for line in body.splitlines() if line.strip().startswith('("'))
        return n or 40
    except Exception:
        return 40


_AI_HIGH_RISK_TIERS = ("SAFETY_IMPACTING", "RIGHTS_IMPACTING", "HIGH_IMPACT")


def v5_milestone_metrics():
    """Live 3.5.0-5.0.0 metrics: FinOps, AI governance, privacy / PIA / SORN, BCP / COOP and posture index sizes."""
    finops = _static_rows(
        "SELECT account_code, monthly_budget_usd, actual_spend_usd, untagged_spend_pct, commitment_utilization_pct, "
        "idle_waste_usd, rightsizing_savings_usd, focus_schema_compliant, clin_chargeback_reconciled FROM k_finops_cloud_budgets"
    )
    ai = _static_rows(
        "SELECT risk_tier, approval_status, processes_cui_or_pii, zero_data_retention_enforced, "
        "ai_impact_assessment_done, annual_spend_usd FROM k_ai_governance_systems"
    )
    privacy = _static_rows(
        "SELECT data_classification, residency_compliant, cross_border_transfer, pia_required, pia_status, "
        "sorn_required, sorn_status, encryption_at_rest FROM k_privacy_data_systems"
    )
    bcp = _static_rows(
        "SELECT mef_tier, bia_current, target_rto_hours, tested_rto_hours, target_rpo_hours, tested_rpo_hours, "
        "exercise_passed, alternate_site_ready FROM k_bcp_coop_plans"
    )

    idle = rightsizing = spend = budget = 0.0
    over_budget = untagged = low_commit = clin_open = focus_gaps = 0
    accounts = set()
    for r in finops:
        accounts.add(str(r.get("account_code") or ""))
        b, a = _f(r.get("monthly_budget_usd")), _f(r.get("actual_spend_usd"))
        budget += b
        spend += a
        idle += _f(r.get("idle_waste_usd"))
        rightsizing += _f(r.get("rightsizing_savings_usd"))
        over_budget += 1 if b > 0 and a > b * 1.10 else 0
        untagged += 1 if _f(r.get("untagged_spend_pct")) > 5.0 else 0
        low_commit += 1 if _f(r.get("commitment_utilization_pct")) < 80.0 else 0
        clin_open += 1 if _flag(r.get("clin_chargeback_reconciled"), 1) == 0 else 0
        focus_gaps += 1 if _flag(r.get("focus_schema_compliant"), 1) == 0 else 0

    high_risk = shadow = zdr_gaps = aia_gaps = 0
    ai_spend = 0.0
    for r in ai:
        tier = str(r.get("risk_tier") or "").strip().upper()
        status = str(r.get("approval_status") or "").strip().upper()
        retired = status == "RETIRED"
        ai_spend += _f(r.get("annual_spend_usd"))
        high_risk += 1 if tier in _AI_HIGH_RISK_TIERS and not retired else 0
        shadow += 1 if status == "SHADOW_UNAPPROVED" else 0
        zdr_gaps += 1 if _flag(r.get("processes_cui_or_pii")) == 1 and _flag(r.get("zero_data_retention_enforced"), 1) == 0 else 0
        aia_gaps += 1 if tier in _AI_HIGH_RISK_TIERS and not retired and _flag(r.get("ai_impact_assessment_done"), 1) == 0 else 0

    privacy_gaps = residency_gaps = pia_gaps = sorn_gaps = cross_border = 0
    for r in privacy:
        res = _flag(r.get("residency_compliant"), 1) == 0
        xb = _flag(r.get("cross_border_transfer")) == 1
        pia = _flag(r.get("pia_required")) == 1 and _s(r.get("pia_status")) not in ("approved", "complete", "completed", "current", "done")
        sorn = _flag(r.get("sorn_required")) == 1 and _s(r.get("sorn_status")) not in ("published", "current", "approved", "complete", "completed")
        enc = _flag(r.get("encryption_at_rest"), 1) == 0
        residency_gaps += 1 if res else 0
        cross_border += 1 if xb else 0
        pia_gaps += 1 if pia else 0
        sorn_gaps += 1 if sorn else 0
        privacy_gaps += 1 if (res or pia or sorn or enc) else 0

    bcp_gaps = bia_stale = rto_missed = exercise_failed = no_alt_site = 0
    for r in bcp:
        bia = _flag(r.get("bia_current"), 1) == 0
        rto = _f(r.get("target_rto_hours")) > 0 and _f(r.get("tested_rto_hours")) > _f(r.get("target_rto_hours"))
        rpo = _f(r.get("target_rpo_hours")) > 0 and _f(r.get("tested_rpo_hours")) > _f(r.get("target_rpo_hours"))
        ex = _flag(r.get("exercise_passed"), 1) == 0
        alt = _flag(r.get("alternate_site_ready"), 1) == 0
        bia_stale += 1 if bia else 0
        rto_missed += 1 if (rto or rpo) else 0
        exercise_failed += 1 if ex else 0
        no_alt_site += 1 if alt else 0
        bcp_gaps += 1 if (bia or rto or rpo or ex or alt) else 0

    net = _network_posture_domains()
    srv = _server_posture_pillars()
    return {
        "v5_milestone": V5_MILESTONE,
        "finops_table": "k_finops_cloud_budgets",
        "finops_cloud_accounts": len(accounts),
        "finops_budget_records": len(finops),
        "finops_monthly_budget_usd": round(budget, 2),
        "finops_actual_spend_usd": round(spend, 2),
        "finops_idle_waste_savings_usd": round(idle, 2),
        "finops_rightsizing_savings_usd": round(rightsizing, 2),
        "finops_over_budget_accounts": over_budget,
        "finops_untagged_over_threshold": untagged,
        "finops_low_commitment_utilization": low_commit,
        "finops_clin_chargeback_unreconciled": clin_open,
        "finops_focus_schema_gaps": focus_gaps,
        "finops_gaps": over_budget + untagged + low_commit + clin_open + focus_gaps,
        "ai_governance_table": "k_ai_governance_systems",
        "ai_governance_systems": len(ai),
        "ai_high_risk_systems": high_risk,
        "ai_shadow_ai_systems": shadow,
        "ai_cui_zero_retention_gaps": zdr_gaps,
        "ai_high_risk_impact_assessment_gaps": aia_gaps,
        "ai_annual_spend_usd": round(ai_spend, 2),
        "ai_governance_gaps": shadow + zdr_gaps + aia_gaps,
        "privacy_table": "k_privacy_data_systems",
        "privacy_data_systems": len(privacy),
        "privacy_residency_gaps": residency_gaps,
        "privacy_cross_border_systems": cross_border,
        "privacy_pia_gaps": pia_gaps,
        "privacy_sorn_gaps": sorn_gaps,
        "privacy_gaps": privacy_gaps,
        "bcp_coop_table": "k_bcp_coop_plans",
        "bcp_coop_plans": len(bcp),
        "bcp_bia_stale": bia_stale,
        "bcp_rto_rpo_missed": rto_missed,
        "bcp_exercise_not_passed": exercise_failed,
        "bcp_alternate_site_not_ready": no_alt_site,
        "bcp_coop_gaps": bcp_gaps,
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "attestation_endpoints": len(ATTESTATION_MANIFEST),
    }


V6_GOVERNANCE_TABLES = (
    "k_ma_novation_legal_holds", "k_esg_sustainability_records", "k_sam_license_entitlements",
    "k_cyber_insurance_policies", "k_sbom_software_attestations", "k_nispom_fcl_facilities",
    "k_insider_threat_programs",
)
V6_GOVERNANCE_ENDPOINTS = (
    "GET /api/v1/contracts/ma-novation-legal-hold-audit",
    "GET /api/v1/contracts/esg-sustainability-audit",
    "GET /api/v1/contracts/sam-license-trueup-audit",
    "GET /api/v1/contracts/cyber-insurance-liability-audit",
    "GET /api/v1/contracts/sbom-eo14028-assurance-audit",
    "GET /api/v1/contracts/nispom-fcl-physical-audit",
    "GET /api/v1/contracts/insider-threat-vetting-audit",
)


def v6_milestone_metrics():
    """Live 5.1.0-6.7.0 metrics: M&A / novation / legal hold, ESG, SAM, cyber insurance, SBOM assurance, NISPOM FCL, insider threat."""
    ma = _static_rows(
        "SELECT matter_type, novation_pkg_complete, co_consent_status, oci_firewall_verified, legal_hold_issued, "
        "custodians_total, custodians_acked, auto_delete_suspended, collection_sla_days, actual_collection_days, "
        "spoliation_risk_flag FROM k_ma_novation_legal_holds"
    )
    esg = _static_rows(
        "SELECT reporting_regime, scope1_tco2e, scope2_tco2e, scope3_tco2e, scope3_tracked, emission_target_tco2e, "
        "epeat_compliant_pct, far23_clause_applicable, third_party_assured, ewaste_certified_disposal "
        "FROM k_esg_sustainability_records"
    )
    sam = _static_rows(
        "SELECT entitled_units, deployed_units, active_90d_units, unit_annual_cost_usd, trueup_penalty_multiplier, "
        "vendor_audit_notice, copyleft_risk_flag, federal_esi_compliant, sbom_license_verified FROM k_sam_license_entitlements WHERE metric_type IS NULL OR TRIM(metric_type) = ''"
    )
    ins = _static_rows(
        "SELECT annual_premium_usd, aggregate_limit_usd, contractual_liability_cap_usd, mfa_warranty_met, edr_warranty_met, "
        "immutable_backup_warranty_met, war_exclusion_carveout_verified, far_52_228_5_coi_on_file, status "
        "FROM k_cyber_insurance_policies"
    )
    sbom = _static_rows(
        "SELECT component_count, kev_vuln_count, critical_cve_count, vex_statement_present, eo14028_attestation_signed, "
        "slsa_provenance_level, artifact_signature_verified, ssdf_poam_open_count FROM k_sbom_software_attestations"
    )
    nispom = _static_rows(
        "SELECT fcl_status, fso_certified, kmp_vetted_complete, ul2050_alarm_certified, terminated_badge_overdue_count, "
        "unescorted_visitor_exceptions, nsa_epl_media_destruction_verified, annual_security_briefing_pct "
        "FROM k_nispom_fcl_facilities"
    )
    itp = _static_rows(
        "SELECT itpso_appointed, total_cleared_or_priv_staff, cv_enrolled_count, pam_session_recorded_pct, "
        "breakglass_unreviewed_count, sead3_overdue_reports, offboarding_revocation_sla_breaches, dlp_high_alerts_open, "
        "annual_itp_training_pct, status FROM k_insider_threat_programs"
    )

    ma_novation = ma_novation_open = ma_consent_pending = ma_oci = ma_hold = ma_ack = ma_delete = 0
    ma_sla = ma_spoliation = ma_gaps = 0
    for r in ma:
        nov = "NOVATION" in str(r.get("matter_type") or "").upper()
        hold = _flag(r.get("legal_hold_issued")) == 1
        nov_open = nov and _flag(r.get("novation_pkg_complete")) == 0
        consent = nov and _s(r.get("co_consent_status")) not in (
            "approved", "granted", "consented", "complete", "completed", "not_applicable", "")
        oci = nov and _flag(r.get("oci_firewall_verified"), 1) == 0
        ack = hold and int(_f(r.get("custodians_acked"))) < int(_f(r.get("custodians_total")))
        dele = hold and _flag(r.get("auto_delete_suspended"), 1) == 0
        sla = (r.get("actual_collection_days") is not None and _f(r.get("collection_sla_days")) > 0
               and _f(r.get("actual_collection_days")) > _f(r.get("collection_sla_days")))
        spol = _flag(r.get("spoliation_risk_flag")) == 1
        ma_novation += 1 if nov else 0
        ma_novation_open += 1 if nov_open else 0
        ma_consent_pending += 1 if consent else 0
        ma_oci += 1 if oci else 0
        ma_hold += 1 if hold else 0
        ma_ack += 1 if ack else 0
        ma_delete += 1 if dele else 0
        ma_sla += 1 if sla else 0
        ma_spoliation += 1 if spol else 0
        ma_gaps += 1 if (nov_open or consent or oci or ack or dele or sla or spol) else 0

    esg_s1 = esg_s2 = esg_s3 = 0.0
    esg_s3_untracked = esg_over_target = esg_unassured = esg_epeat = esg_ewaste = esg_gaps = 0
    for r in esg:
        s1, s2, s3 = _f(r.get("scope1_tco2e")), _f(r.get("scope2_tco2e")), _f(r.get("scope3_tco2e"))
        esg_s1 += s1
        esg_s2 += s2
        esg_s3 += s3
        untracked = _flag(r.get("scope3_tracked"), 1) == 0
        target = _f(r.get("emission_target_tco2e"))
        over = target > 0 and (s1 + s2 + s3) > target
        unassured = _flag(r.get("third_party_assured"), 1) == 0
        epeat = _flag(r.get("far23_clause_applicable")) == 1 and _f(r.get("epeat_compliant_pct")) < 95.0
        ewaste = _flag(r.get("ewaste_certified_disposal"), 1) == 0
        esg_s3_untracked += 1 if untracked else 0
        esg_over_target += 1 if over else 0
        esg_unassured += 1 if unassured else 0
        esg_epeat += 1 if epeat else 0
        esg_ewaste += 1 if ewaste else 0
        esg_gaps += 1 if (untracked or over or unassured or epeat or ewaste) else 0

    sam_over = sam_shelf = sam_notice = sam_copyleft = sam_esi = sam_sbom = sam_gaps = 0
    sam_trueup = sam_shelf_usd = 0.0
    for r in sam:
        ent, dep, act = _f(r.get("entitled_units")), _f(r.get("deployed_units")), _f(r.get("active_90d_units"))
        unit = _f(r.get("unit_annual_cost_usd"))
        mult = _f(r.get("trueup_penalty_multiplier")) or 1.0
        over = dep > ent
        shelf_units = max(ent - act, 0.0) if ent > 0 and act < ent * 0.70 else 0.0
        notice = _flag(r.get("vendor_audit_notice")) == 1
        copyleft = _flag(r.get("copyleft_risk_flag")) == 1
        esi = _flag(r.get("federal_esi_compliant"), 1) == 0
        sb = _flag(r.get("sbom_license_verified"), 1) == 0
        if over:
            sam_trueup += (dep - ent) * unit * mult
        sam_shelf_usd += shelf_units * unit
        sam_over += 1 if over else 0
        sam_shelf += 1 if shelf_units else 0
        sam_notice += 1 if notice else 0
        sam_copyleft += 1 if copyleft else 0
        sam_esi += 1 if esi else 0
        sam_sbom += 1 if sb else 0
        sam_gaps += 1 if (over or shelf_units or notice or copyleft or esi or sb) else 0

    ins_premium = ins_limit = 0.0
    ins_warranty = ins_war = ins_coi = ins_cap = ins_inactive = ins_gaps = 0
    for r in ins:
        ins_premium += _f(r.get("annual_premium_usd"))
        ins_limit += _f(r.get("aggregate_limit_usd"))
        warranty = (_flag(r.get("mfa_warranty_met"), 1) == 0 or _flag(r.get("edr_warranty_met"), 1) == 0
                    or _flag(r.get("immutable_backup_warranty_met"), 1) == 0)
        war = _flag(r.get("war_exclusion_carveout_verified"), 1) == 0
        coi = _flag(r.get("far_52_228_5_coi_on_file"), 1) == 0
        cap = _f(r.get("contractual_liability_cap_usd")) > _f(r.get("aggregate_limit_usd")) > 0
        inactive = _s(r.get("status")) not in ("active", "")
        ins_warranty += 1 if warranty else 0
        ins_war += 1 if war else 0
        ins_coi += 1 if coi else 0
        ins_cap += 1 if cap else 0
        ins_inactive += 1 if inactive else 0
        ins_gaps += 1 if (warranty or war or coi or cap or inactive) else 0

    sbom_components = sbom_kev = sbom_crit = sbom_vex = sbom_unsigned = sbom_slsa = sbom_sig = sbom_poam = sbom_gaps = 0
    for r in sbom:
        sbom_components += int(_f(r.get("component_count")))
        kev = _f(r.get("kev_vuln_count")) > 0
        crit = _f(r.get("critical_cve_count")) > 0
        vex = _flag(r.get("vex_statement_present"), 1) == 0
        unsigned = _flag(r.get("eo14028_attestation_signed"), 1) == 0
        slsa = _f(r.get("slsa_provenance_level")) < 2
        sig = _flag(r.get("artifact_signature_verified"), 1) == 0
        poam = _f(r.get("ssdf_poam_open_count")) > 0
        sbom_kev += 1 if kev else 0
        sbom_crit += 1 if crit else 0
        sbom_vex += 1 if vex else 0
        sbom_unsigned += 1 if unsigned else 0
        sbom_slsa += 1 if slsa else 0
        sbom_sig += 1 if sig else 0
        sbom_poam += 1 if poam else 0
        sbom_gaps += 1 if (kev or crit or vex or unsigned or slsa or sig or poam) else 0

    nispom_fcl_bad = nispom_fso = nispom_kmp = nispom_alarm = nispom_badges = nispom_visitors = 0
    nispom_media = nispom_brief = nispom_gaps = 0
    for r in nispom:
        fcl = _s(r.get("fcl_status")) not in ("active", "")
        fso = _flag(r.get("fso_certified"), 1) == 0
        kmp = _flag(r.get("kmp_vetted_complete"), 1) == 0
        alarm = _flag(r.get("ul2050_alarm_certified"), 1) == 0
        badges = _f(r.get("terminated_badge_overdue_count")) > 0
        visitors = _f(r.get("unescorted_visitor_exceptions")) > 0
        media = _flag(r.get("nsa_epl_media_destruction_verified"), 1) == 0
        brief = _f(r.get("annual_security_briefing_pct")) < 100.0
        nispom_fcl_bad += 1 if fcl else 0
        nispom_fso += 1 if fso else 0
        nispom_kmp += 1 if kmp else 0
        nispom_alarm += 1 if alarm else 0
        nispom_badges += 1 if badges else 0
        nispom_visitors += 1 if visitors else 0
        nispom_media += 1 if media else 0
        nispom_brief += 1 if brief else 0
        nispom_gaps += 1 if (fcl or fso or kmp or alarm or badges or visitors or media or brief) else 0

    itp_staff = itp_cv = 0
    itp_no_officer = itp_cv_gap = itp_pam = itp_breakglass = itp_sead3 = itp_offboard = itp_dlp = itp_training = itp_gaps = 0
    for r in itp:
        staff, cv = int(_f(r.get("total_cleared_or_priv_staff"))), int(_f(r.get("cv_enrolled_count")))
        itp_staff += staff
        itp_cv += cv
        no_officer = _flag(r.get("itpso_appointed"), 1) == 0
        cv_gap = staff > 0 and cv < staff
        pam = _f(r.get("pam_session_recorded_pct")) < 100.0
        bg = _f(r.get("breakglass_unreviewed_count")) > 0
        sead3 = _f(r.get("sead3_overdue_reports")) > 0
        offb = _f(r.get("offboarding_revocation_sla_breaches")) > 0
        dlp = _f(r.get("dlp_high_alerts_open")) > 0
        train = _f(r.get("annual_itp_training_pct")) < 100.0
        itp_no_officer += 1 if no_officer else 0
        itp_cv_gap += 1 if cv_gap else 0
        itp_pam += 1 if pam else 0
        itp_breakglass += 1 if bg else 0
        itp_sead3 += 1 if sead3 else 0
        itp_offboard += 1 if offb else 0
        itp_dlp += 1 if dlp else 0
        itp_training += 1 if train else 0
        itp_gaps += 1 if (no_officer or cv_gap or pam or bg or sead3 or offb or dlp or train) else 0

    net = _network_posture_domains()
    srv = _server_posture_pillars()
    listed = {a["endpoint"] for a in ATTESTATION_MANIFEST}
    domains = [
        {"domain": "M&A, FAR 42.1204 Novation & FRCP 37(e) Legal Hold", "table": "k_ma_novation_legal_holds",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[0], "records": len(ma), "gaps": ma_gaps},
        {"domain": "ESG, GHG Scope 1/2/3, CSRD / ISSB & FAR Part 23 EPEAT", "table": "k_esg_sustainability_records",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[1], "records": len(esg), "gaps": esg_gaps},
        {"domain": "SAM, License True-Up, Shelfware & Copyleft Risk", "table": "k_sam_license_entitlements",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[2], "records": len(sam), "gaps": sam_gaps},
        {"domain": "Cyber Insurance, Contractual Liability Cap & Underwriting Warranties", "table": "k_cyber_insurance_policies",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[3], "records": len(ins), "gaps": ins_gaps},
        {"domain": "Supply-Chain SBOM, EO 14028 / OMB M-22-18 & NIST SSDF", "table": "k_sbom_software_attestations",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[4], "records": len(sbom), "gaps": sbom_gaps},
        {"domain": "Physical Security, NISPOM 32 CFR Part 117 FCL & ICD 705 SCIF", "table": "k_nispom_fcl_facilities",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[5], "records": len(nispom), "gaps": nispom_gaps},
        {"domain": "Insider Threat, Trusted Workforce 2.0 Continuous Vetting & Privileged Offboarding", "table": "k_insider_threat_programs",
         "endpoint": V6_GOVERNANCE_ENDPOINTS[6], "records": len(itp), "gaps": itp_gaps},
    ]
    return {
        "v6_milestone": V6_MILESTONE,
        "cert_pack_version": CERT_PACK_VERSION,
        "ma_novation_table": "k_ma_novation_legal_holds",
        "ma_novation_matters": len(ma),
        "ma_novation_agreements": ma_novation,
        "ma_novation_packages_incomplete": ma_novation_open,
        "ma_co_consent_pending": ma_consent_pending,
        "ma_oci_firewall_unverified": ma_oci,
        "ma_legal_holds_issued": ma_hold,
        "ma_custodian_ack_gaps": ma_ack,
        "ma_auto_delete_not_suspended": ma_delete,
        "ma_collection_sla_missed": ma_sla,
        "ma_spoliation_risk_matters": ma_spoliation,
        "ma_novation_legal_hold_gaps": ma_gaps,
        "esg_table": "k_esg_sustainability_records",
        "esg_programs": len(esg),
        "esg_scope1_tco2e": round(esg_s1, 2),
        "esg_scope2_tco2e": round(esg_s2, 2),
        "esg_scope3_tco2e": round(esg_s3, 2),
        "esg_scope3_untracked": esg_s3_untracked,
        "esg_over_emission_target": esg_over_target,
        "esg_third_party_unassured": esg_unassured,
        "esg_far23_epeat_gaps": esg_epeat,
        "esg_ewaste_uncertified": esg_ewaste,
        "esg_gaps": esg_gaps,
        "sam_table": "k_sam_license_entitlements",
        "sam_entitlements": len(sam),
        "sam_over_deployed_entitlements": sam_over,
        "sam_trueup_exposure_usd": round(sam_trueup, 2),
        "sam_shelfware_entitlements": sam_shelf,
        "sam_shelfware_annual_usd": round(sam_shelf_usd, 2),
        "sam_vendor_audit_notices": sam_notice,
        "sam_copyleft_risk_entitlements": sam_copyleft,
        "sam_federal_esi_gaps": sam_esi,
        "sam_sbom_license_unverified": sam_sbom,
        "sam_gaps": sam_gaps,
        "cyber_insurance_table": "k_cyber_insurance_policies",
        "cyber_insurance_policies": len(ins),
        "cyber_insurance_annual_premium_usd": round(ins_premium, 2),
        "cyber_insurance_aggregate_limit_usd": round(ins_limit, 2),
        "cyber_insurance_warranty_breaches": ins_warranty,
        "cyber_insurance_war_exclusion_unverified": ins_war,
        "cyber_insurance_coi_missing": ins_coi,
        "cyber_insurance_liability_cap_exceeds_limit": ins_cap,
        "cyber_insurance_inactive_policies": ins_inactive,
        "cyber_insurance_gaps": ins_gaps,
        "sbom_table": "k_sbom_software_attestations",
        "sbom_artifacts": len(sbom),
        "sbom_components": sbom_components,
        "sbom_kev_artifacts": sbom_kev,
        "sbom_critical_cve_artifacts": sbom_crit,
        "sbom_vex_missing": sbom_vex,
        "sbom_eo14028_unsigned": sbom_unsigned,
        "sbom_slsa_below_level2": sbom_slsa,
        "sbom_signature_unverified": sbom_sig,
        "sbom_ssdf_poam_open_artifacts": sbom_poam,
        "sbom_gaps": sbom_gaps,
        "nispom_table": "k_nispom_fcl_facilities",
        "nispom_facilities": len(nispom),
        "nispom_fcl_not_active": nispom_fcl_bad,
        "nispom_fso_uncertified": nispom_fso,
        "nispom_kmp_vetting_incomplete": nispom_kmp,
        "nispom_ul2050_alarm_uncertified": nispom_alarm,
        "nispom_terminated_badge_overdue_facilities": nispom_badges,
        "nispom_unescorted_visitor_facilities": nispom_visitors,
        "nispom_media_destruction_unverified": nispom_media,
        "nispom_briefing_incomplete_facilities": nispom_brief,
        "nispom_gaps": nispom_gaps,
        "insider_threat_table": "k_insider_threat_programs",
        "insider_threat_programs": len(itp),
        "insider_threat_cleared_or_privileged_staff": itp_staff,
        "insider_threat_cv_enrolled_staff": itp_cv,
        "insider_threat_no_program_officer": itp_no_officer,
        "insider_threat_cv_enrollment_gaps": itp_cv_gap,
        "insider_threat_pam_recording_gaps": itp_pam,
        "insider_threat_breakglass_unreviewed": itp_breakglass,
        "insider_threat_sead3_overdue": itp_sead3,
        "insider_threat_offboarding_sla_breaches": itp_offboard,
        "insider_threat_dlp_high_alerts_open": itp_dlp,
        "insider_threat_training_incomplete": itp_training,
        "insider_threat_gaps": itp_gaps,
        "domains": domains,
        "governance_records_total": len(ma) + len(esg) + len(sam) + len(ins) + len(sbom) + len(nispom) + len(itp),
        "governance_gaps_total": ma_gaps + esg_gaps + sam_gaps + ins_gaps + sbom_gaps + nispom_gaps + itp_gaps,
        "governance_endpoints_in_catalog": sum(1 for e in V6_GOVERNANCE_ENDPOINTS if e in listed),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "attestation_endpoints": len(ATTESTATION_MANIFEST),
    }


def _fold_milestone_into_pillars(pillars, m):
    by_id = {p["id"]: p for p in pillars}
    issues, blockers = [], []
    if m["dibnet_72h_late"]:
        blockers.append(f"{m['dibnet_72h_late']} CUI cyber incident(s) not reported to DIBNet within 72 hours (DFARS 252.204-7012)")
    if m["circia_ransomware_24h_late"]:
        issues.append(f"{m['circia_ransomware_24h_late']} ransomware incident(s) past the 24-hour CIRCIA / CISA reporting window")
    if m["sec_8k_late"]:
        issues.append(f"{m['sec_8k_late']} material cyber incident(s) without a timely SEC Form 8-K Item 1.05 filing")
    suffix = ""
    if m["cyber_incident_records"]:
        suffix = (f"{m['cyber_incident_records']} cyber incident reports ({m['cyber_incident_gaps']} SLA gaps, "
                  f"{m['cyber_incident_open']} open)")
    _apply_suite(by_id["cyber_cmmc_nist"], m["cyber_incident_records"], 6 * m["cyber_incident_gaps"], issues, blockers, suffix)

    issues, blockers = [], []
    if m["dcaa_floor_check_failures"]:
        issues.append(f"{m['dcaa_floor_check_failures']} DCAA timekeeping record(s) failed a floor check (DCAA Contract Audit Manual 5-909)")
    elif m["dcaa_timekeeping_gaps"]:
        issues.append(f"{m['dcaa_timekeeping_gaps']} DCAA timekeeping record(s) with daily-entry, approval, adjustment or labor-category gaps")
    suffix = ""
    if m["dcaa_timekeeping_records"]:
        suffix = (f"{m['dcaa_timekeeping_records']} DCAA timekeeping records ({m['dcaa_timekeeping_gaps']} gaps, "
                  f"${m['dcaa_questioned_cost_usd']:,.0f} questioned labor cost)")
    _apply_suite(by_id["govcon_financial_dcaa"], m["dcaa_timekeeping_records"], 5 * m["dcaa_timekeeping_gaps"], issues, blockers, suffix)

    issues, blockers = [], []
    if m["vendor_open_critical"]:
        issues.append(f"{m['vendor_open_critical']} vendor(s) with open critical TPRM findings")
    if m["vendor_soc2_stale"]:
        issues.append(f"{m['vendor_soc2_stale']} vendor(s) missing a current SOC 2 Type II report (NIST SP 800-161)")
    suffix = ""
    if m["vendor_tprm_records"]:
        suffix = f"{m['vendor_tprm_records']} vendor TPRM assessments ({m['vendor_tprm_gaps']} gaps)"
    _apply_suite(by_id["dcma_business_systems_property"], m["vendor_tprm_records"], 4 * m["vendor_tprm_gaps"], issues, blockers, suffix)


def _apply_suite(pillar, evidence_add, penalty, issues, blockers, metric_suffix):
    pillar["evidence_count"] = int(pillar["evidence_count"] + evidence_add)
    if evidence_add or penalty:
        base = pillar["score"]
        fresh = evidence_add and pillar["evidence_count"] == evidence_add and base == 70
        if fresh:
            base = 100  # pillar had no legacy records; score the suite records on their own merits
        new_score = _clamp(base - penalty)
        if fresh and penalty:
            # Suite gaps must never lift a pillar that previously had no evidence above its neutral default.
            new_score = min(new_score, 69)
        elif not fresh:
            new_score = min(new_score, pillar["score"])
        pillar["score"] = new_score
        pillar["issues"].extend(issues)
        pillar["blockers"].extend(blockers)
        pillar["status"] = _status(pillar["score"], pillar["evidence_count"], pillar["blockers"])
    if metric_suffix:
        pillar["key_metric"] = pillar["key_metric"] + "; " + metric_suffix
    return pillar


def pillar_financial(today):
    contracts = _rows("SELECT id, name, status FROM fin_customer_contracts")
    clins = _rows("SELECT id, contract_id, funded, ceiling FROM k_clins")
    burn = _rows("SELECT clin_id, amount FROM k_burn")
    evm = _rows("SELECT contract_id, period, pv, ev, ac FROM k_evm ORDER BY period")
    burned = {}
    for b in burn:
        burned[b.get("clin_id")] = burned.get(b.get("clin_id"), 0.0) + _f(b.get("amount"))
    funded_total = sum(_f(c.get("funded")) for c in clins)
    burn_total = sum(burned.values())
    hot = 0
    exhausted = 0
    for c in clins:
        f = _f(c.get("funded"))
        if f > 0:
            pct = burned.get(c.get("id"), 0.0) / f
            if pct >= 1.0:
                exhausted += 1
            elif pct >= 0.75:
                hot += 1
    unfunded = sum(1 for c in clins if _f(c.get("funded")) <= 0 and _f(c.get("ceiling")) > 0)
    latest = {}
    for e in evm:
        latest[e.get("contract_id")] = e
    cpi_bad = spi_bad = 0
    for e in latest.values():
        ac, ev, pv = _f(e.get("ac")), _f(e.get("ev")), _f(e.get("pv"))
        if ac > 0 and ev / ac < 0.9:
            cpi_bad += 1
        if pv > 0 and ev / pv < 0.9:
            spi_bad += 1
    evidence = len(contracts) + len(clins) + len(burn) + len(evm)
    score = 100 - 20 * exhausted - 8 * hot - 3 * unfunded - 10 * cpi_bad - 6 * spi_bad
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if exhausted:
        blockers.append(f"{exhausted} CLIN(s) have burned 100% or more of funded value (FAR 52.232-22 Limitation of Funds)")
    if hot:
        issues.append(f"{hot} CLIN(s) at or above 75% of funding consumed")
    if unfunded:
        issues.append(f"{unfunded} CLIN(s) with ceiling but no funding recorded")
    if cpi_bad:
        issues.append(f"{cpi_bad} contract(s) with latest EIA-748 CPI below 0.90")
    if spi_bad:
        issues.append(f"{spi_bad} contract(s) with latest EIA-748 SPI below 0.90")
    if evidence == 0:
        issues.append("No contracts, CLINs, burn or EVM records yet; load contract financials to certify DCAA controls")
    used = round(burn_total / funded_total * 100.0, 1) if funded_total > 0 else 0.0
    metric = f"{len(contracts)} contracts, {len(clins)} CLINs, {used}% of funded value burned, {len(latest)} contracts with EVM"
    return _pillar("govcon_financial_dcaa", "GovCon Financial & DCAA Controls", score, evidence, metric, issues, blockers,
                   ["DCAA", "EIA-748", "FAR Part 15", "FAR 52.232-22"])


def pillar_property(today):
    gfp = _rows("SELECT id, iuid, custodian, unit_value, last_inventory_ts, ltdd_status, disposition_status FROM k_gfp_property")
    subs = _rows("SELECT id, flowdowns, status FROM k_subs")
    trans = _rows("SELECT id, due, status, evidence FROM k_transition")
    missing_iuid = missing_cust = stale_inv = ltdd_open = 0
    active = 0
    for g in gfp:
        if _s(g.get("disposition_status")) in ("disposed", "returned", "transferred", "closed"):
            continue
        active += 1
        if not str(g.get("iuid") or "").strip() and _f(g.get("unit_value")) >= 5000:
            missing_iuid += 1
        if not str(g.get("custodian") or "").strip():
            missing_cust += 1
        d = _date(g.get("last_inventory_ts"))
        if d is None or (today - d).days > 365:
            stale_inv += 1
        if _s(g.get("ltdd_status")) in ("open", "reported", "pending", "loss", "lost", "damaged", "destroyed"):
            ltdd_open += 1
    flow_gap = sum(1 for s in subs if _s(s.get("status")) in ("", "active") and not str(s.get("flowdowns") or "").strip())
    overdue = 0
    for t in trans:
        d = _date(t.get("due"))
        if _s(t.get("status")) not in _DONE and d is not None and d < today:
            overdue += 1
    evidence = len(gfp) + len(subs) + len(trans)
    score = 100 - 10 * missing_iuid - 6 * missing_cust - 5 * stale_inv - 15 * ltdd_open - 6 * flow_gap - 5 * overdue
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if ltdd_open:
        blockers.append(f"{ltdd_open} GFP/CAP item(s) with open loss, theft, damage or destruction (LTDD) cases")
    if missing_iuid:
        issues.append(f"{missing_iuid} active GFP item(s) valued >= $5,000 without an IUID (DFARS 252.211-7003)")
    if missing_cust:
        issues.append(f"{missing_cust} active GFP item(s) without an assigned custodian")
    if stale_inv:
        issues.append(f"{stale_inv} active GFP item(s) with no physical inventory in the last 365 days")
    if flow_gap:
        issues.append(f"{flow_gap} active subcontract(s) without recorded clause flowdowns (DCMA CPSR)")
    if overdue:
        issues.append(f"{overdue} transition milestone(s) overdue")
    if evidence == 0:
        issues.append("No GFP, subcontract or transition records yet; load the property register for DCMA PMSA readiness")
    metric = f"{active} active GFP/CAP items, {len(subs)} subcontracts, {len(trans)} transition milestones"
    return _pillar("dcma_business_systems_property", "DCMA Business Systems & Property (PMSA/CPSR)", score, evidence, metric,
                   issues, blockers, ["FAR Part 45", "DFARS 252.245-7003", "DFARS 252.242-7005"])


def pillar_small_business(today):
    plans = _rows(
        "SELECT id, total_subcontract_dollars, sb_goal_pct, sb_actual_dollars, sdb_goal_pct, sdb_actual_dollars, "
        "wosb_goal_pct, wosb_actual_dollars, hubzone_goal_pct, hubzone_actual_dollars, sdvosb_goal_pct, sdvosb_actual_dollars, "
        "esrs_isr_status, esrs_ssr_status, good_faith_effort_documented FROM k_sb_subcontracting_plans"
    )
    missed = 0
    late = 0
    ld_exposure = 0
    for p in plans:
        total = _f(p.get("total_subcontract_dollars"))
        plan_missed = False
        for cat in ("sb", "sdb", "wosb", "hubzone", "sdvosb"):
            goal = _f(p.get(cat + "_goal_pct"))
            actual = (_f(p.get(cat + "_actual_dollars")) / total * 100.0) if total > 0 else 0.0
            if goal > 0 and actual + 1e-9 < goal:
                missed += 1
                plan_missed = True
        for k in ("esrs_isr_status", "esrs_ssr_status"):
            st = _s(p.get(k))
            if st and st not in _SUBMITTED:
                late += 1
        if plan_missed and not int(_f(p.get("good_faith_effort_documented"))):
            ld_exposure += 1
    evidence = len(plans)
    score = 100 - 6 * missed - 8 * late - 15 * ld_exposure
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if ld_exposure:
        blockers.append(f"{ld_exposure} subcontracting plan(s) missed goals without documented good-faith effort (FAR 52.219-16 liquidated damages)")
    if missed:
        issues.append(f"{missed} socioeconomic goal(s) below the plan target")
    if late:
        issues.append(f"{late} eSRS ISR/SSR report(s) not submitted or accepted")
    if evidence == 0:
        issues.append("No small business subcontracting plans recorded yet")
    metric = f"{len(plans)} subcontracting plans, {missed} missed goals, {late} outstanding eSRS reports"
    return _pillar("sba_small_business", "SBA Small Business & Socioeconomic Compliance", score, evidence, metric, issues,
                   blockers, ["FAR Part 19", "FAR 52.219-9", "FAR 52.219-16"])


_MANDATORY = ("mandatory", "must", "shall", "m", "required")


def pillar_capture(today):
    opps = _rows("SELECT id, stage, decision FROM bd_opps")
    reqs = _rows("SELECT id, req_type, response_status, owner FROM bd_requirements")
    team = _rows("SELECT id, expires, status, exclusion_checked_ts FROM teaming")
    wl = _rows("SELECT id, outcome FROM bd_win_loss")
    mandatory_open = unowned = 0
    for r in reqs:
        if _s(r.get("response_status")) not in _DONE and _s(r.get("req_type")) in _MANDATORY:
            mandatory_open += 1
            if not str(r.get("owner") or "").strip():
                unowned += 1
    expired = unchecked = 0
    for t in team:
        if _s(t.get("status")) in ("terminated", "expired", "closed", "inactive"):
            continue
        d = _date(t.get("expires"))
        if d is not None and d < today:
            expired += 1
        if not str(t.get("exclusion_checked_ts") or "").strip():
            unchecked += 1
    wins = sum(1 for w in wl if _s(w.get("outcome")) in ("won", "win"))
    decided = sum(1 for w in wl if _s(w.get("outcome")) in ("won", "win", "lost", "loss"))
    evidence = len(opps) + len(reqs) + len(team) + len(wl)
    mand_total = sum(1 for r in reqs if _s(r.get("req_type")) in _MANDATORY)
    score = 100.0
    if mand_total:
        score -= 40.0 * mandatory_open / mand_total
    score -= 5 * unowned + 8 * expired + 3 * unchecked
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if mandatory_open and mand_total and mandatory_open / mand_total > 0.5:
        blockers.append(f"{mandatory_open} of {mand_total} mandatory RFP requirements still open (GAO protest / non-compliance risk)")
    elif mandatory_open:
        issues.append(f"{mandatory_open} mandatory RFP requirement(s) still open")
    if unowned:
        issues.append(f"{unowned} open mandatory requirement(s) without an owner")
    if expired:
        issues.append(f"{expired} teaming agreement(s) past expiry")
    if unchecked:
        issues.append(f"{unchecked} teaming partner(s) without a SAM exclusion check")
    if evidence == 0:
        issues.append("No opportunities, RFP requirements, teaming or win/loss records yet")
    wr = round(wins / decided * 100.0, 1) if decided else 0.0
    metric = f"{len(opps)} opportunities, {mandatory_open}/{mand_total} mandatory requirements open, win rate {wr}%"
    return _pillar("capture_proposal_protest", "Capture, Proposal & Bid-Protest Governance", score, evidence, metric, issues,
                   blockers, ["FAR Part 15", "FAR 9.5", "GAO 4 CFR 21"])


def pillar_cyber(today):
    assets = _rows("SELECT id FROM assets")
    findings = _rows("SELECT id, severity, status FROM findings")
    poam = _rows("SELECT id, status, scheduled_completion FROM poam_items") + _rows("SELECT id, status, scheduled_completion FROM cmp_poam")
    scans = _rows("SELECT id, score FROM linux_scan_history") + _rows("SELECT id FROM vs_runs")
    crypto = _rows("SELECT id, status, failed FROM crypto_rotations")
    agent_certs = _rows("SELECT id, days_left FROM agent_local_certs")
    certs = _rows("SELECT id, not_after FROM certs")
    vault = _rows("SELECT id, rotation_due FROM vault_creds")
    harden = _rows("SELECT id, status FROM harden_runs")
    drift = _rows("SELECT id, status FROM profile_drift")
    reviews = _rows("SELECT id, status, due_date FROM access_review_campaigns") + _rows("SELECT id, status, due_date FROM cmp_ar_campaigns")
    policies = _rows("SELECT id, active FROM cmp_policies")
    capa = _rows("SELECT id, status, due_date FROM cmp_capa")

    open_crit = open_high = 0
    for f in findings:
        if _s(f.get("status")) in _DONE or _s(f.get("status")) in ("false_positive", "risk_accepted"):
            continue
        sev = _s(f.get("severity"))
        if sev in ("critical", "crit"):
            open_crit += 1
        elif sev == "high":
            open_high += 1

    def overdue(rows, key):
        n = 0
        for r in rows:
            d = _date(r.get(key))
            if _s(r.get("status")) not in _DONE and d is not None and d < today:
                n += 1
        return n

    poam_overdue = overdue(poam, "scheduled_completion")
    reviews_overdue = overdue(reviews, "due_date")
    capa_overdue = overdue(capa, "due_date")
    crypto_failed = sum(1 for c in crypto if _s(c.get("status")) in ("failed", "error") or _f(c.get("failed")) > 0)
    expired_certs = sum(1 for c in agent_certs if c.get("days_left") is not None and _f(c.get("days_left")) < 0)
    expired_certs += sum(1 for c in certs if (_date(c.get("not_after")) or today) < today)
    vault_due = sum(1 for v in vault if (_date(v.get("rotation_due")) or today) < today)
    harden_failed = sum(1 for h in harden if _s(h.get("status")) in ("failed", "error"))
    drift_open = sum(1 for d in drift if _s(d.get("status")) not in ("compliant", "match", "ok", "resolved", "closed", "fixed"))
    evidence = (len(assets) + len(findings) + len(poam) + len(scans) + len(crypto) + len(agent_certs) + len(certs) + len(vault)
                + len(harden) + len(drift) + len(reviews) + len(capa))
    score = (100 - 12 * open_crit - 4 * open_high - 5 * poam_overdue - 10 * crypto_failed - 4 * expired_certs
             - 3 * vault_due - 5 * harden_failed - 1 * drift_open - 6 * reviews_overdue - 4 * capa_overdue)
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if open_crit:
        blockers.append(f"{open_crit} open critical security finding(s)")
    if open_high:
        issues.append(f"{open_high} open high-severity finding(s)")
    if poam_overdue:
        issues.append(f"{poam_overdue} POA&M item(s) past scheduled completion")
    if crypto_failed:
        issues.append(f"{crypto_failed} failed key-vault rotation(s)")
    if expired_certs:
        issues.append(f"{expired_certs} expired certificate(s)")
    if vault_due:
        issues.append(f"{vault_due} vault credential(s) past rotation due date")
    if harden_failed:
        issues.append(f"{harden_failed} failed hardening run(s)")
    if drift_open:
        issues.append(f"{drift_open} configuration profile drift item(s)")
    if reviews_overdue:
        issues.append(f"{reviews_overdue} access review campaign(s) overdue")
    if capa_overdue:
        issues.append(f"{capa_overdue} CAPA item(s) overdue")
    if evidence == 0:
        issues.append("No assets, scans, findings or governance records yet")
    metric = (f"{len(assets)} assets, {open_crit} critical / {open_high} high open findings, {len(poam)} POA&M items, "
              f"{len(reviews)} access review campaigns, {len(policies)} policies")
    return _pillar("cyber_cmmc_nist", "Cybersecurity, CMMC L2 & NIST 800-53 Posture", score, evidence, metric, issues, blockers,
                   ["NIST SP 800-53", "NIST SP 800-171", "CMMC 2.0", "FIPS 140-3", "CIS v8"])


def pillar_network(today):
    fw_assets = [a for a in _rows("SELECT id, type FROM assets")
                 if any(k in _s(a.get("type")) for k in ("firewall", "fw", "palo", "forti"))]
    analyses = _rows("SELECT id FROM fw_analyses")
    retrievals = _rows("SELECT id, status FROM fw_retrievals")
    seg = _rows("SELECT id, violations_count FROM seg_matrix_audits")
    cloud = (_rows("SELECT id, status, severity FROM cloud_posture_findings")
             + _rows("SELECT id, status, severity FROM aws_posture_findings")
             + _rows("SELECT id, status, severity FROM cloud_inv_posture_findings"))
    tunnels = _rows("SELECT id, status FROM ipsec_tunnels")
    exposed = _rows("SELECT id FROM assets WHERE public_exposed=1")
    failed_ret = sum(1 for r in retrievals if _s(r.get("status")) in ("failed", "error"))
    seg_viol = sum(int(_f(s.get("violations_count"))) for s in seg)
    cloud_fail_crit = cloud_fail = 0
    for c in cloud:
        if _s(c.get("status")) in ("fail", "failed", "non_compliant", "open", "alarm"):
            cloud_fail += 1
            if _s(c.get("severity")) in ("critical", "high"):
                cloud_fail_crit += 1
    tunnels_down = sum(1 for t in tunnels if _s(t.get("status")) in ("down", "failed"))
    evidence = len(fw_assets) + len(analyses) + len(retrievals) + len(seg) + len(cloud) + len(tunnels)
    score = (100 - 3 * failed_ret - 2 * seg_viol - 6 * cloud_fail_crit - 2 * (cloud_fail - cloud_fail_crit)
             - 5 * tunnels_down - 5 * len(exposed))
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if cloud_fail_crit >= 5:
        blockers.append(f"{cloud_fail_crit} critical/high cloud posture check(s) failing")
    elif cloud_fail:
        issues.append(f"{cloud_fail} cloud posture check(s) failing ({cloud_fail_crit} critical/high)")
    if exposed:
        issues.append(f"{len(exposed)} asset(s) marked publicly exposed")
    if seg_viol:
        issues.append(f"{seg_viol} segmentation matrix violation(s)")
    if failed_ret:
        issues.append(f"{failed_ret} failed firewall config retrieval(s)")
    if tunnels_down:
        issues.append(f"{tunnels_down} IPsec tunnel(s) down")
    if evidence == 0:
        issues.append("No firewall, segmentation, cloud posture or VPN records yet")
    metric = (f"{len(fw_assets)} firewall assets, {len(analyses)} policy analyses, {len(cloud)} cloud posture checks, "
              f"{len(seg)} segmentation audits")
    return _pillar("network_zero_trust_edge", "Network, Firewall & Zero-Trust Edge Defense", score, evidence, metric, issues,
                   blockers, ["NIST SP 800-53 SC-7", "NIST SP 800-207", "PCI-DSS 4.0", "CIS v8"])


def pillar_resilience(today):
    targets = _rows("SELECT id, status FROM dr_service_targets")
    exercises = _rows("SELECT id, sla_status, outcome FROM dr_exercises")
    plans = _rows("SELECT id, review_days, last_reviewed FROM cmp_dr_plans")
    tests = _rows("SELECT id, result FROM cmp_dr_tests")
    backups = _rows("SELECT id, status FROM backup_runs")
    restores = _rows("SELECT id, status, integrity_ok FROM backup_restore_tests")
    tickets = _rows("SELECT id, status, due, closed, resolved_ts FROM tickets")
    dfars = _rows("SELECT id, status, report_due_ts, reported_ts FROM dfars_incidents")
    ir = _rows("SELECT id, status FROM ir_exercises")

    ex_fail = sum(1 for e in exercises if _s(e.get("sla_status")) in ("breach", "breached", "fail", "failed", "missed")
                  or _s(e.get("outcome")) in ("fail", "failed", "failure"))
    test_fail = sum(1 for t in tests if _s(t.get("result")) in ("fail", "failed", "failure"))
    stale_plans = 0
    for p in plans:
        d = _date(p.get("last_reviewed"))
        rd = int(_f(p.get("review_days")) or 365)
        if d is None or (today - d).days > rd:
            stale_plans += 1
    backup_fail = sum(1 for b in backups if _s(b.get("status")) in ("failed", "error", "fail"))
    restore_fail = sum(1 for r in restores if _s(r.get("status")) in ("failed", "error", "fail")
                       or (r.get("integrity_ok") is not None and not int(_f(r.get("integrity_ok")))))
    sla_breach = 0
    for t in tickets:
        d = _date(t.get("due"))
        if d is None:
            continue
        closed = _date(t.get("closed")) or _date(t.get("resolved_ts"))
        if closed is not None:
            if closed > d:
                sla_breach += 1
        elif _s(t.get("status")) not in _DONE and d < today:
            sla_breach += 1
    dfars_late = 0
    for d in dfars:
        due = _date(d.get("report_due_ts"))
        if not str(d.get("reported_ts") or "").strip() and due is not None and due < today and _s(d.get("status")) not in _DONE:
            dfars_late += 1
    evidence = (len(targets) + len(exercises) + len(plans) + len(tests) + len(backups) + len(restores) + len(tickets)
                + len(dfars) + len(ir))
    score = (100 - 12 * ex_fail - 10 * test_fail - 4 * stale_plans - 4 * backup_fail - 10 * restore_fail
             - 3 * sla_breach - 20 * dfars_late)
    if evidence == 0:
        score = 70
    issues, blockers = [], []
    if dfars_late:
        blockers.append(f"{dfars_late} DFARS 252.204-7012 cyber incident report(s) past the 72-hour deadline")
    if ex_fail:
        issues.append(f"{ex_fail} DR exercise(s) missed RTO/RPO targets or failed")
    if test_fail:
        issues.append(f"{test_fail} DR plan test(s) failed")
    if stale_plans:
        issues.append(f"{stale_plans} DR plan(s) overdue for review")
    if backup_fail:
        issues.append(f"{backup_fail} failed backup run(s)")
    if restore_fail:
        issues.append(f"{restore_fail} failed or integrity-broken backup restore test(s)")
    if sla_breach:
        issues.append(f"{sla_breach} ticket(s) past SLA due date")
    if evidence == 0:
        issues.append("No DR, backup or incident records yet")
    metric = (f"{len(targets) + len(plans)} DR targets/plans, {len(exercises) + len(tests)} DR exercises/tests, "
              f"{len(backups)} backup runs, {sla_breach} SLA breaches")
    return _pillar("resilience_dr_incident_sla", "Resilience, Backup RTO/RPO & Incident SLA", score, evidence, metric, issues,
                   blockers, ["NIST SP 800-53 CP-2/CP-4/CP-10", "ISO 22301", "SOC 2 A1.3", "DFARS 252.204-7012"])


def pillar_governance(other_pillars):
    roi = _rows("SELECT id FROM exec_roi_scenarios")
    packs = _rows("SELECT id FROM exec_board_packs")
    qbr = _rows("SELECT id FROM cmp_qbr_snapshots")
    evidence = len(roi) + len(packs) + len(qbr)
    weak = [p for p in other_pillars if p["status"] != "certified_ready"]
    crit = [p for p in other_pillars if p["status"] == "critical_blocker"]
    avg = sum(p["score"] for p in other_pillars) / len(other_pillars) if other_pillars else 70.0
    score = avg - 3 * len(weak) + (5 if evidence else 0)
    if not crit and evidence == 0:
        # Missing board artifacts alone is a remediation item, not a critical go-live blocker.
        score = max(score, 60)
    issues, blockers = [], []
    if crit:
        blockers.append(f"{len(crit)} readiness pillar(s) carry critical blockers for the board")
    if weak:
        issues.append(f"{len(weak)} of {len(other_pillars)} readiness pillars are not yet certified ready")
    if evidence == 0:
        issues.append("No saved ROI scenarios, board packs or QBR snapshots yet")
    metric = f"{len(roi)} ROI scenarios, {len(packs)} board packs, {len(qbr)} QBR snapshots, {len(weak)} pillars needing remediation"
    return _pillar("enterprise_tco_board_governance", "Enterprise TCO Consolidation & Board Governance", score, evidence, metric,
                   issues, blockers, ["FinOps / TBM", "Board governance", "SOC 2"])


def _fold_suite_into_pillars(pillars, m):
    by_id = {p["id"]: p for p in pillars}
    # Financial: CAS / ICS and closeout
    issues, blockers = [], []
    if m["cas_ics_gaps"]:
        issues.append(f"{m['cas_ics_gaps']} CAS / incurred-cost filing(s) late, noncompliant or with unallowable costs not segregated (FAR Part 30, FAR 52.216-7)")
    if m["closeout_overdue"]:
        issues.append(f"{m['closeout_overdue']} contract closeout package(s) past the FAR 4.804 closeout window")
    fin_n = m["cas_ics_records"] + m["closeout_records"]
    suffix = ""
    if fin_n:
        suffix = (f"{m['cas_ics_records']} CAS/ICS filings ({m['cas_ics_gaps']} gaps), {m['closeout_records']} closeout packages "
                  f"({m['closeout_overdue']} overdue, ${m['fee_holdback_dollars']:,.0f} fee holdback outstanding)")
    _apply_suite(by_id["govcon_financial_dcaa"], fin_n, 6 * m["cas_ics_gaps"] + 5 * m["closeout_overdue"], issues, blockers, suffix)

    # Property / business systems: labor & clearance, IP rights, supply origin
    issues, blockers = [], []
    if m["ndaa_889_hits"]:
        blockers.append(f"{m['ndaa_889_hits']} supply item(s) flagged under NDAA Section 889 (FAR 52.204-25)")
    if m["labor_gaps"]:
        issues.append(f"{m['labor_gaps']} labor roster slot(s) vacant, underpaid against the SCA wage determination, or with clearance gaps")
    if m["ip_gaps"]:
        issues.append(f"{m['ip_gaps']} data-rights asset(s) missing assertions or markings, with copyleft conflicts, or under challenge")
    if m["supply_gaps"] and not m["ndaa_889_hits"]:
        issues.append(f"{m['supply_gaps']} supply item(s) with BAA domestic-content or specialty-metals gaps")
    prop_n = m["labor_records"] + m["ip_records"] + m["supply_records"]
    suffix = ""
    if prop_n:
        suffix = (f"{m['labor_records']} labor/clearance slots ({m['labor_gaps']} gaps), {m['ip_records']} data-rights assets ({m['ip_gaps']} gaps), "
                  f"{m['supply_records']} supply-origin items ({m['supply_gaps']} gaps)")
    _apply_suite(by_id["dcma_business_systems_property"], prop_n,
                 4 * m["labor_gaps"] + 4 * m["ip_gaps"] + 5 * m["supply_gaps"], issues, blockers, suffix)

    # Cyber: export control / CUI / FOCI
    issues, blockers = [], []
    if m["export_foci_gaps"]:
        issues.append(f"{m['export_foci_gaps']} export-control / CUI / FOCI control record(s) with gaps (ITAR/EAR TCP, DFARS 252.204-7012, DCSA FOCI)")
    suffix = f"{m['export_foci_records']} export/FOCI controls ({m['export_foci_gaps']} gaps)" if m["export_foci_records"] else ""
    _apply_suite(by_id["cyber_cmmc_nist"], m["export_foci_records"], 6 * m["export_foci_gaps"], issues, blockers, suffix)

    # Capture / governance of ethics: ethics controls
    issues, blockers = [], []
    if m["sam_active_exclusions"]:
        blockers.append(f"{m['sam_active_exclusions']} active SAM suspension/debarment exclusion(s) (FAR 52.209-6)")
    elif m["ethics_gaps"]:
        issues.append(f"{m['ethics_gaps']} business unit(s) with ethics, hotline, disclosure or overpayment gaps (FAR 52.203-13)")
    suffix = f"{m['ethics_records']} ethics compliance records ({m['ethics_gaps']} gaps)" if m["ethics_records"] else ""
    _apply_suite(by_id["capture_proposal_protest"], m["ethics_records"], 6 * m["ethics_gaps"] + 10 * m["sam_active_exclusions"],
                 issues, blockers, suffix)


V7_GOVERNANCE_ENDPOINTS = (
    "GET /api/v1/contracts/scrm-subcontractor-flowdown-audit",
    "GET /api/v1/contracts/sovereign-cloud-il5-boundary-audit",
    "GET /api/v1/contracts/tech-debt-fitara-modernization-audit",
    "GET /api/v1/contracts/workforce-8140-key-personnel-audit",
    "GET /api/v1/contracts/zero-trust-m2209-governance-audit",
)
V7_TABLES = (
    "k_scrm_subcontractor_flowdowns", "k_sovereign_cloud_enclaves", "k_tech_debt_modernization_apps",
    "k_workforce_8140_assignments", "k_zero_trust_governance_programs",
)
_IL_HIGH = ("dod_il4", "dod_il5", "dod_il6", "il4", "il5", "il6")


def _table_present(table):
    return bool(_rows("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (table,)))


def v7_milestone_metrics(today=None):
    """Live 7.4.0-8.1.0 metrics: SCRM flow-downs, sovereign cloud enclaves, tech debt, 8140 workforce, ZT governance."""
    today = today or dt.datetime.now(dt.timezone.utc).date()
    scrm = _static_rows(
        "SELECT supplier_tier, handles_cui, dfars_7012_flowdown_signed, sprs_score, ndaa_889_rep_current, foci_risk_flag, "
        "single_source_critical, subtier_visibility_verified, open_scrm_poam_count, annual_subcontract_usd, status "
        "FROM k_scrm_subcontractor_flowdowns"
    )
    scb = _static_rows(
        "SELECT impact_level, handles_itar_tdp, sovereign_partition_verified, us_person_admin_only, byok_fips140_3_hsm, "
        "dod_cap_egress_enforced, unapproved_cross_region_flows, status FROM k_sovereign_cloud_enclaves"
    )
    td = _static_rows(
        "SELECT app_tier, eos_date, security_patches_available, annual_ktlo_spend_usd, annual_modernization_spend_usd, "
        "estimated_replatform_cost_usd, projected_annual_savings_usd, sme_bus_factor, retirement_plan_approved, status "
        "FROM k_tech_debt_modernization_apps"
    )
    wf = _static_rows(
        "SELECT is_key_personnel, co_substitution_approved, cert_held, cert_expiry_date, cpe_credits_completed, "
        "cpe_credits_required, backup_bench_count, status FROM k_workforce_8140_assignments"
    )
    zt_present = _table_present("k_zero_trust_governance_programs")
    zt = _static_rows(
        "SELECT framework_profile, identity_stage, devices_stage, networks_stage, apps_workloads_stage, data_stage, "
        "phishing_resistant_mfa_pct, edr_enrolled_pct, encrypted_east_west_pct, target_deadline_date, funded_budget_usd, "
        "required_budget_usd, open_zt_poam_items, executive_sponsor_assigned, status FROM k_zero_trust_governance_programs"
    )

    scrm_dfars = scrm_889 = scrm_foci = scrm_sprs = scrm_gaps = 0
    scrm_spend = 0.0
    for r in scrm:
        cui = _flag(r.get("handles_cui"), 1) == 1
        dfars = cui and _flag(r.get("dfars_7012_flowdown_signed"), 1) == 0
        n889 = _flag(r.get("ndaa_889_rep_current"), 1) == 0
        foci = _flag(r.get("foci_risk_flag")) == 1
        score = r.get("sprs_score")
        sprs = cui and (score is None or str(score).strip() == "" or _f(score) < 88)
        susp = str(r.get("status") or "").strip().lower() == "suspended"
        scrm_dfars += dfars
        scrm_889 += n889
        scrm_foci += foci
        scrm_sprs += sprs
        scrm_gaps += 1 if (dfars or n889 or foci or sprs or susp) else 0
        scrm_spend += _f(r.get("annual_subcontract_usd"))

    scb_il = scb_itar = scb_itar_gaps = scb_partition = scb_usperson = scb_hsm = scb_xregion = scb_gaps = 0
    for r in scb:
        il = str(r.get("impact_level") or "").strip().lower().replace("-", "_")
        itar = _flag(r.get("handles_itar_tdp")) == 1
        part = _flag(r.get("sovereign_partition_verified"), 1) == 0
        usp = _flag(r.get("us_person_admin_only"), 1) == 0
        hsm = _flag(r.get("byok_fips140_3_hsm"), 1) == 0
        xr = _f(r.get("unapproved_cross_region_flows")) > 0
        scb_il += 1 if il in _IL_HIGH else 0
        scb_itar += 1 if itar else 0
        scb_itar_gaps += 1 if (itar and (part or usp or xr)) else 0
        scb_partition += 1 if part else 0
        scb_usperson += 1 if usp else 0
        scb_hsm += 1 if hsm else 0
        scb_xregion += 1 if xr else 0
        scb_gaps += 1 if (part or usp or hsm or xr) else 0

    td_eos = td_unpatched = td_noplan = td_busfactor = td_gaps = 0
    ktlo = modern = replatform = savings = 0.0
    for r in td:
        eos = _date(r.get("eos_date"))
        past = bool(eos and eos <= today)
        unp = _flag(r.get("security_patches_available"), 1) == 0
        noplan = past and _flag(r.get("retirement_plan_approved")) == 0
        bus = _f(r.get("sme_bus_factor")) <= 1
        td_eos += 1 if past else 0
        td_unpatched += 1 if unp else 0
        td_noplan += 1 if noplan else 0
        td_busfactor += 1 if bus else 0
        td_gaps += 1 if (past or unp or bus) else 0
        ktlo += _f(r.get("annual_ktlo_spend_usd"))
        modern += _f(r.get("annual_modernization_spend_usd"))
        replatform += _f(r.get("estimated_replatform_cost_usd"))
        savings += _f(r.get("projected_annual_savings_usd"))

    wf_key = wf_missing = wf_expired = wf_cpe = wf_bench = wf_gaps = 0
    for r in wf:
        key = _flag(r.get("is_key_personnel")) == 1
        missing = _flag(r.get("cert_held"), 1) == 0
        exp = _date(r.get("cert_expiry_date"))
        expired = bool(exp and exp < today)
        cpe = _f(r.get("cpe_credits_completed")) < _f(r.get("cpe_credits_required"))
        bench = key and _f(r.get("backup_bench_count")) < 1
        wf_key += 1 if key else 0
        wf_missing += 1 if missing else 0
        wf_expired += 1 if expired else 0
        wf_cpe += 1 if cpe else 0
        wf_bench += 1 if bench else 0
        wf_gaps += 1 if (missing or expired or cpe or bench) else 0

    zt_gaps = zt_low = zt_mfa = zt_poam = zt_sponsor = 0
    for r in zt:
        stages = [str(r.get(k) or "").strip().lower() for k in
                  ("identity_stage", "devices_stage", "networks_stage", "apps_workloads_stage", "data_stage")]
        low = any(st in ("", "initial", "traditional") for st in stages)
        mfa = _f(r.get("phishing_resistant_mfa_pct")) < 100
        poam = _f(r.get("open_zt_poam_items")) > 0
        sponsor = _flag(r.get("executive_sponsor_assigned"), 1) == 0
        zt_low += 1 if low else 0
        zt_mfa += 1 if mfa else 0
        zt_poam += 1 if poam else 0
        zt_sponsor += 1 if sponsor else 0
        zt_gaps += 1 if (low or mfa or poam or sponsor) else 0

    net = _network_posture_domains()
    srv = _server_posture_pillars()
    listed = {a["endpoint"] for a in ATTESTATION_MANIFEST}
    domains = [
        {"domain": "SCRM Subcontractor DFARS Flow-Down, SPRS & NDAA Section 889", "table": V7_TABLES[0],
         "endpoint": V7_GOVERNANCE_ENDPOINTS[0], "records": len(scrm), "gaps": scrm_gaps},
        {"domain": "Sovereign Cloud Data Residency, DoD IL4-IL6 Boundary & ITAR Geo-Fencing", "table": V7_TABLES[1],
         "endpoint": V7_GOVERNANCE_ENDPOINTS[1], "records": len(scb), "gaps": scb_gaps},
        {"domain": "Technical Debt, End-of-Support Retirement & FITARA / OMB A-11 Modernization", "table": V7_TABLES[2],
         "endpoint": V7_GOVERNANCE_ENDPOINTS[2], "records": len(td), "gaps": td_gaps},
        {"domain": "DoD 8140 / NICE Cyber-Workforce Certification & Key-Personnel Bench", "table": V7_TABLES[3],
         "endpoint": V7_GOVERNANCE_ENDPOINTS[3], "records": len(wf), "gaps": wf_gaps},
        {"domain": "OMB M-22-09 / CISA ZTMM 2.0 Zero Trust Governance", "table": V7_TABLES[4],
         "endpoint": V7_GOVERNANCE_ENDPOINTS[4], "records": len(zt), "gaps": zt_gaps},
    ]
    return {
        "v7_milestone": V7_MILESTONE,
        "cert_pack_version": "v7",
        "scrm_subcontractor_flowdowns": len(scrm),
        "scrm_annual_subcontract_usd": round(scrm_spend, 2),
        "scrm_dfars_7012_flowdown_missing": scrm_dfars,
        "scrm_ndaa_889_rep_not_current": scrm_889,
        "scrm_foci_risk_suppliers": scrm_foci,
        "scrm_sprs_missing_or_below_floor": scrm_sprs,
        "scrm_flowdown_gaps": scrm_gaps,
        "sovereign_cloud_enclaves": len(scb),
        "sovereign_cloud_il4_il6_enclaves": scb_il,
        "sovereign_cloud_itar_enclaves": scb_itar,
        "sovereign_cloud_itar_geo_fencing_gaps": scb_itar_gaps,
        "sovereign_cloud_partition_unverified": scb_partition,
        "sovereign_cloud_us_person_admin_gaps": scb_usperson,
        "sovereign_cloud_byok_hsm_gaps": scb_hsm,
        "sovereign_cloud_unapproved_cross_region_enclaves": scb_xregion,
        "sovereign_cloud_gaps": scb_gaps,
        "tech_debt_modernization_apps": len(td),
        "tech_debt_annual_ktlo_spend_usd": round(ktlo, 2),
        "tech_debt_annual_modernization_spend_usd": round(modern, 2),
        "tech_debt_estimated_replatform_cost_usd": round(replatform, 2),
        "tech_debt_projected_annual_savings_usd": round(savings, 2),
        "tech_debt_end_of_support_apps": td_eos,
        "tech_debt_unpatched_apps": td_unpatched,
        "tech_debt_eos_without_retirement_plan": td_noplan,
        "tech_debt_single_sme_bus_factor_apps": td_busfactor,
        "tech_debt_gaps": td_gaps,
        "workforce_8140_assignments": len(wf),
        "workforce_8140_key_personnel": wf_key,
        "workforce_8140_cert_missing": wf_missing,
        "workforce_8140_cert_expired": wf_expired,
        "workforce_8140_cert_missing_or_expired": wf_missing + wf_expired,
        "workforce_8140_cpe_shortfalls": wf_cpe,
        "workforce_8140_key_personnel_without_bench": wf_bench,
        "workforce_8140_gaps": wf_gaps,
        "zero_trust_governance_table_present": zt_present,
        "zero_trust_governance_programs": len(zt),
        "zero_trust_governance_initial_stage_programs": zt_low,
        "zero_trust_governance_mfa_gaps": zt_mfa,
        "zero_trust_governance_open_poam_programs": zt_poam,
        "zero_trust_governance_no_executive_sponsor": zt_sponsor,
        "zero_trust_governance_gaps": zt_gaps,
        "domains": domains,
        "governance_records_total": len(scrm) + len(scb) + len(td) + len(wf) + len(zt),
        "governance_gaps_total": scrm_gaps + scb_gaps + td_gaps + wf_gaps + zt_gaps,
        "governance_endpoints": list(V7_GOVERNANCE_ENDPOINTS),
        "governance_endpoints_in_catalog": sum(1 for e in V7_GOVERNANCE_ENDPOINTS if e in listed),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({net} Network + {srv} Server)",
        "attestation_endpoints": len(ATTESTATION_MANIFEST),
    }



V8_TABLES = (
    "k_section508_vpat_products", "k_gsa_prc_pricing_schedules", "k_nara_foia_record_schedules",
    "k_cloud_exit_portability_plans",
)
V8_GOVERNANCE_ENDPOINTS = (
    "GET /api/v1/contracts/section508-vpat-accessibility-audit",
    "GET /api/v1/contracts/gsa-prc-mfc-pricing-audit",
    "GET /api/v1/contracts/nara-foia-records-governance-audit",    "GET /api/v1/contracts/cloud-exit-portability-audit",
)
_V8_STALE_DAYS = 365


def _v8_age_days(v, today):
    d = _date(v)
    return None if d is None else (today - d).days


def v8_milestone_metrics(today=None):
    """Live post-8.5.0 GovCon & Enterprise metrics: Section 508 / VPAT, GSA PRC / MFC / IFF, NARA / FOIA and cloud exit portability."""
    today = today or dt.date.today()
    s508 = _static_rows(
        "SELECT acr_published, acr_last_tested_date, critical_a11y_defects, serious_a11y_defects, automated_scan_pass_pct, "
        "manual_screen_reader_tested, keyboard_only_navigable, remediation_roadmap_approved, far_39203_exception_approved, status "
        "FROM k_section508_vpat_products"
    )
    gsa = _static_rows(
        "SELECT vehicle_type, tdr_enrolled, gsa_net_discount_pct, boa_tracking_discount_pct, max_commercial_discount_pct, "
        "annual_schedule_sales_usd, iff_remitted_pct, iff_days_past_due, csp_last_certified_date, gsa_advantage_catalog_synced, "
        "epa_mod_pending_days, status FROM k_gsa_prc_pricing_schedules"
    )
    nara = _static_rows(
        "SELECT regime_type, electronic_managed_pct, worm_immutable_enabled, retention_years, required_retention_years, "
        "metadata_schema_compliant, legal_hold_override_verified, overdue_disposition_items, open_foia_dsr_requests, "
        "overdue_foia_dsr_requests, avg_response_days, last_audit_date, status FROM k_nara_foia_record_schedules"
    )
    exit_present = _table_present("k_cloud_exit_portability_plans")
    exits = _static_rows(
        "SELECT exit_plan_documented, last_exit_drill_date, data_export_open_format, iac_portable_pct, proprietary_lockin_pct, "
        "stored_data_tb, estimated_egress_cost_usd, contractual_transition_days, estimated_migration_days, "
        "egress_waiver_clause_present, status FROM k_cloud_exit_portability_plans"
    ) if exit_present else []

    a_missing_acr = a_crit = a_serious = a_keyboard = a_stale = a_scan = a_sr = a_gaps = 0
    for r in s508:
        exception = _flag(r.get("far_39203_exception_approved")) == 1
        missing = _flag(r.get("acr_published"), 1) == 0 and not exception
        crit = _f(r.get("critical_a11y_defects")) > 0
        serious = _f(r.get("serious_a11y_defects")) > 0
        keyboard = _flag(r.get("keyboard_only_navigable"), 1) == 0
        age = _v8_age_days(r.get("acr_last_tested_date"), today)
        stale = age is None or age > _V8_STALE_DAYS
        scan = _f(r.get("automated_scan_pass_pct")) < 90.0
        sr = _flag(r.get("manual_screen_reader_tested"), 1) == 0
        a_missing_acr += missing
        a_crit += crit
        a_serious += serious
        a_keyboard += keyboard
        a_stale += stale
        a_scan += scan
        a_sr += sr
        a_gaps += 1 if (missing or crit or serious or keyboard or stale or scan or sr) else 0

    g_prc = g_iff_rate = g_iff_due = g_tdr = g_mas = g_unsynced = g_csp = g_gaps = 0
    g_sales = g_clawback = 0.0
    for r in gsa:
        vehicle = str(r.get("vehicle_type") or "").strip().lower()
        is_mas = vehicle.startswith("gsa_mas")
        tdr = _flag(r.get("tdr_enrolled")) == 1
        boa = _f(r.get("boa_tracking_discount_pct"))
        commercial = _f(r.get("max_commercial_discount_pct"))
        sales = max(0.0, _f(r.get("annual_schedule_sales_usd")))
        prc = (not tdr) and commercial > boa
        iff_rate = is_mas and _f(r.get("iff_remitted_pct")) < 0.75
        iff_due = is_mas and _f(r.get("iff_days_past_due")) > 0
        unsynced = _flag(r.get("gsa_advantage_catalog_synced"), 1) == 0
        age = _v8_age_days(r.get("csp_last_certified_date"), today)
        csp = (not tdr) and (age is None or age > _V8_STALE_DAYS)
        trail = _f(r.get("gsa_net_discount_pct")) < boa
        g_mas += is_mas
        g_tdr += tdr
        g_prc += prc
        g_iff_rate += iff_rate
        g_iff_due += iff_due
        g_unsynced += unsynced
        g_csp += csp
        g_sales += sales
        if prc:
            g_clawback += sales * (commercial - boa) / 100.0
        g_gaps += 1 if (prc or iff_rate or iff_due or unsynced or csp or trail) else 0

    n_worm = n_short = n_meta = n_hold = n_elec = n_overdue_sched = n_slow = n_gaps = 0
    n_open = n_overdue = n_disp = 0
    for r in nara:
        worm = _flag(r.get("worm_immutable_enabled"), 1) == 0
        short = _f(r.get("retention_years")) < _f(r.get("required_retention_years"))
        meta = _flag(r.get("metadata_schema_compliant"), 1) == 0
        hold = _flag(r.get("legal_hold_override_verified"), 1) == 0
        elec = _f(r.get("electronic_managed_pct")) < 95.0
        overdue = _f(r.get("overdue_foia_dsr_requests"))
        slow = _f(r.get("avg_response_days")) > 20.0
        n_worm += worm
        n_short += short
        n_meta += meta
        n_hold += hold
        n_elec += elec
        n_overdue_sched += overdue > 0
        n_slow += slow
        n_open += int(_f(r.get("open_foia_dsr_requests")))
        n_overdue += int(overdue)
        n_disp += int(_f(r.get("overdue_disposition_items")))
        n_gaps += 1 if (worm or short or meta or hold or elec or overdue > 0 or slow) else 0

    x_nodoc = x_closed = x_stale = x_lockin = x_iac = x_deficit = x_shock = x_gaps = 0
    x_tb = x_egress = 0.0
    for r in exits:
        nodoc = _flag(r.get("exit_plan_documented"), 1) == 0
        closed = _flag(r.get("data_export_open_format"), 1) == 0
        age = _v8_age_days(r.get("last_exit_drill_date"), today)
        stale = age is None or age > _V8_STALE_DAYS
        lockin = _f(r.get("proprietary_lockin_pct")) >= 60.0
        iac = _f(r.get("iac_portable_pct")) < 70.0
        deficit = _f(r.get("estimated_migration_days")) > _f(r.get("contractual_transition_days"))
        egress = max(0.0, _f(r.get("estimated_egress_cost_usd")))
        shock = egress >= 250000.0 and _flag(r.get("egress_waiver_clause_present")) == 0
        x_nodoc += nodoc
        x_closed += closed
        x_stale += stale
        x_lockin += lockin
        x_iac += iac
        x_deficit += deficit
        x_shock += shock
        x_tb += max(0.0, _f(r.get("stored_data_tb")))
        x_egress += egress
        x_gaps += 1 if (nodoc or closed or stale or lockin or iac or deficit or shock) else 0

    net = _network_posture_domains()
    srv = _server_posture_pillars()
    listed = {a["endpoint"] for a in ATTESTATION_MANIFEST}
    domains = [
        {"domain": "Section 508 (36 CFR Part 1194) / WCAG 2.2 AA & VPAT 2.5 / ACR Accessibility",
         "table": V8_TABLES[0], "endpoint": V8_GOVERNANCE_ENDPOINTS[0],
         "table_present": _table_present(V8_TABLES[0]), "records": len(s508), "gaps": a_gaps},
        {"domain": "GSA MAS Price Reductions Clause (GSAR 552.238-81 / PRC), MFC, IFF (0.75%) & TDR",
         "table": V8_TABLES[1], "endpoint": V8_GOVERNANCE_ENDPOINTS[1],
         "table_present": _table_present(V8_TABLES[1]), "records": len(gsa), "gaps": g_gaps},
        {"domain": "NARA M-23-07 / 36 CFR 1236, SEC 17a-4 WORM Electronic Records & FOIA / DSR SLA",
         "table": V8_TABLES[2], "endpoint": V8_GOVERNANCE_ENDPOINTS[2],
         "table_present": _table_present(V8_TABLES[2]), "records": len(nara), "gaps": n_gaps},
        {"domain": "Enterprise & Federal Cloud Exit Strategy, DORA Art. 28/30 ICT Portability & Vendor Lock-In",
         "table": V8_TABLES[3], "endpoint": V8_GOVERNANCE_ENDPOINTS[3],
         "table_present": exit_present, "records": len(exits), "gaps": x_gaps},
    ]
    return {
        "v8_milestone": V8_MILESTONE,
        "cert_pack_version": "v8",
        "section508_vpat_products": len(s508),
        "section508_missing_published_acr": a_missing_acr,
        "section508_critical_defect_products": a_crit,
        "section508_serious_defect_products": a_serious,
        "section508_keyboard_navigation_failures": a_keyboard,
        "section508_acr_evidence_missing_or_stale": a_stale,
        "section508_scan_below_threshold": a_scan,
        "section508_screen_reader_test_missing": a_sr,
        "section508_vpat_gaps": a_gaps,
        "gsa_prc_pricing_schedules": len(gsa),
        "gsa_mas_schedules": g_mas,
        "gsa_tdr_enrolled_schedules": g_tdr,
        "gsa_annual_schedule_sales_usd": round(g_sales, 2),
        "gsa_prc_breaches": g_prc,
        "gsa_prc_estimated_rebate_exposure_usd": round(g_clawback, 2),
        "gsa_iff_below_statutory_rate": g_iff_rate,
        "gsa_iff_past_due_schedules": g_iff_due,
        "gsa_catalog_out_of_sync": g_unsynced,
        "gsa_csp_certification_missing_or_stale": g_csp,
        "gsa_prc_gaps": g_gaps,
        "nara_foia_record_schedules": len(nara),
        "nara_worm_immutability_disabled": n_worm,
        "nara_retention_shortfalls": n_short,
        "nara_metadata_schema_gaps": n_meta,
        "nara_legal_hold_unverified": n_hold,
        "nara_electronic_records_below_threshold": n_elec,
        "nara_schedules_with_overdue_foia_dsr": n_overdue_sched,
        "nara_open_foia_dsr_requests": n_open,
        "nara_overdue_foia_dsr_requests": n_overdue,
        "nara_overdue_disposition_items": n_disp,
        "nara_slow_response_schedules": n_slow,
        "nara_foia_gaps": n_gaps,
        "cloud_exit_portability_table_present": exit_present,
        "cloud_exit_portability_plans": len(exits),
        "cloud_exit_plans_not_documented": x_nodoc,
        "cloud_exit_proprietary_export_plans": x_closed,
        "cloud_exit_drill_missing_or_stale": x_stale,
        "cloud_exit_high_lockin_plans": x_lockin,
        "cloud_exit_low_iac_portability_plans": x_iac,
        "cloud_exit_transition_window_deficits": x_deficit,
        "cloud_exit_unhedged_egress_cost_shock_plans": x_shock,
        "cloud_exit_stored_data_tb": round(x_tb, 2),
        "cloud_exit_estimated_egress_cost_usd": round(x_egress, 2),
        "cloud_exit_portability_gaps": x_gaps,
        "domains": domains,
        "governance_records_total": len(s508) + len(gsa) + len(nara) + len(exits),
        "governance_gaps_total": a_gaps + g_gaps + n_gaps + x_gaps,
        "governance_endpoints": list(V8_GOVERNANCE_ENDPOINTS),
        "governance_endpoints_in_catalog": sum(1 for e in V8_GOVERNANCE_ENDPOINTS if e in listed),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({net} Network + {srv} Server)",
        "attestation_endpoints": len(ATTESTATION_MANIFEST),
    }


V9_TABLES = (
    "k_sox_itgc_systems", "k_hipaa_baa_ephi_systems", "k_pci_dss_v4_environments",
    "k_fedramp_conmon_packages", "k_cmmc_sprs_enclaves", "k_iso27001_soc2_isms_programs",
)
V9_REGULATED_ENDPOINTS = (
    "GET /api/v1/contracts/sox-itgc-icfr-audit",
    "GET /api/v1/contracts/hipaa-hitech-baa-phi-audit",
    "GET /api/v1/contracts/pci-dss-v4-merchant-aoc-audit",
    "GET /api/v1/contracts/fedramp-conmon-3pao-audit",
    "GET /api/v1/contracts/cmmc-sprs-cui-enclave-audit",
    "GET /api/v1/contracts/iso27001-soc2-isms-audit",
)
V9_ROLLUP_KEYS = (
    "sox_404_itgc", "hipaa_hitech_baa", "pci_dss_v4", "fedramp_conmon", "cmmc_sprs_cui", "iso27001_soc2_isms",
)


def v9_regulated_enterprise_rollups():
    """Live 11.0.0-12.0.0 regulated-enterprise rollups: SOX 404 ITGC, HIPAA / HITECH BAA, PCI-DSS v4.0.1, FedRAMP ConMon, CMMC SPRS and ISO 27001 / SOC 2 ISMS."""
    sox = _static_rows(
        "SELECT external_auditor_scope, sod_conflict_count, unapproved_prod_changes, terminated_access_breaches, "
        "open_significant_deficiencies, material_weakness_flag, status FROM k_sox_itgc_systems"
    )
    hipaa = _static_rows(
        "SELECT baa_required, baa_executed, ephi_encrypted_at_rest, ephi_encrypted_in_transit, "
        "overdue_ocr_breach_notices, open_ephi_incidents, status FROM k_hipaa_baa_ephi_systems"
    )
    pci = _static_rows(
        "SELECT aoc_expiry_date, asv_scan_passed, cde_segmented_verified, mfa_all_cde_access, "
        "open_qsa_remediation_items, status FROM k_pci_dss_v4_environments"
    )
    fedramp = _static_rows(
        "SELECT id, overdue_high_poam_30d, overdue_moderate_poam_90d, overdue_low_poam_180d, "
        "unapproved_significant_changes, expired_deviation_requests, oscal_ssp_current, status FROM k_fedramp_conmon_packages"
    )
    # v20.10 continuous monitoring rows share this table and carry a non-empty boundary_tier; keep them out of the v9 rollup.
    fedramp_v2010_ids = {r.get("id") for r in _static_rows(
        "SELECT id FROM k_fedramp_conmon_packages WHERE TRIM(COALESCE(boundary_tier, '')) != ''")}
    if fedramp_v2010_ids:
        fedramp = [r for r in fedramp if r.get("id") not in fedramp_v2010_ids]
    cmmc = _static_rows(
        "SELECT sprs_score, conditional_poam_open, disallowed_poam_controls, fips_140_crypto_validated, "
        "esp_fedramp_mod_equiv, status FROM k_cmmc_sprs_enclaves"
    )
    iso = _static_rows(
        "SELECT soc2_opinion, open_major_ncrs, open_minor_ncrs, overdue_ncrs, soa_version "
        "FROM k_iso27001_soc2_isms_programs"
    )

    sox_mw = sum(1 for r in sox if _flag(r.get("material_weakness_flag")) == 1)
    sox_sod = sum(1 for r in sox if _f(r.get("sod_conflict_count")) > 0)
    sox_sd = sum(1 for r in sox if _f(r.get("open_significant_deficiencies")) > 0)
    sox_gaps = sum(1 for r in sox if _flag(r.get("material_weakness_flag")) == 1 or _f(r.get("sod_conflict_count")) > 0
                   or _f(r.get("open_significant_deficiencies")) > 0 or _f(r.get("unapproved_prod_changes")) > 0
                   or _f(r.get("terminated_access_breaches")) > 0)

    hip_baa = sum(1 for r in hipaa if _flag(r.get("baa_required"), 1) == 1 and _flag(r.get("baa_executed")) == 0)
    hip_enc = sum(1 for r in hipaa if _flag(r.get("ephi_encrypted_at_rest"), 1) == 0
                  or _flag(r.get("ephi_encrypted_in_transit"), 1) == 0)
    hip_ocr = sum(1 for r in hipaa if _f(r.get("overdue_ocr_breach_notices")) > 0)
    hip_gaps = sum(1 for r in hipaa if (_flag(r.get("baa_required"), 1) == 1 and _flag(r.get("baa_executed")) == 0)
                   or _flag(r.get("ephi_encrypted_at_rest"), 1) == 0 or _flag(r.get("ephi_encrypted_in_transit"), 1) == 0
                   or _f(r.get("overdue_ocr_breach_notices")) > 0 or _f(r.get("open_ephi_incidents")) > 0)

    pci_asv = sum(1 for r in pci if _flag(r.get("asv_scan_passed"), 1) == 0)
    pci_qsa = sum(1 for r in pci if _f(r.get("open_qsa_remediation_items")) > 0)
    pci_mfa = sum(1 for r in pci if _flag(r.get("mfa_all_cde_access"), 1) == 0)
    pci_gaps = sum(1 for r in pci if _flag(r.get("asv_scan_passed"), 1) == 0 or _f(r.get("open_qsa_remediation_items")) > 0
                   or _flag(r.get("mfa_all_cde_access"), 1) == 0 or _flag(r.get("cde_segmented_verified"), 1) == 0)

    fr_poam = sum(1 for r in fedramp if _f(r.get("overdue_high_poam_30d")) > 0 or _f(r.get("overdue_moderate_poam_90d")) > 0
                  or _f(r.get("overdue_low_poam_180d")) > 0)
    fr_oscal = sum(1 for r in fedramp if _flag(r.get("oscal_ssp_current"), 1) == 0)
    fr_scr = sum(1 for r in fedramp if _f(r.get("unapproved_significant_changes")) > 0)
    fr_gaps = sum(1 for r in fedramp if _f(r.get("overdue_high_poam_30d")) > 0 or _f(r.get("overdue_moderate_poam_90d")) > 0
                  or _f(r.get("overdue_low_poam_180d")) > 0 or _flag(r.get("oscal_ssp_current"), 1) == 0
                  or _f(r.get("unapproved_significant_changes")) > 0 or _f(r.get("expired_deviation_requests")) > 0)

    cm_low = sum(1 for r in cmmc if _f(r.get("sprs_score")) < 110)
    cm_poam = sum(1 for r in cmmc if _flag(r.get("conditional_poam_open")) == 1)
    cm_fips = sum(1 for r in cmmc if _flag(r.get("fips_140_crypto_validated"), 1) == 0)
    cm_gaps = sum(1 for r in cmmc if _f(r.get("sprs_score")) < 110 or _flag(r.get("conditional_poam_open")) == 1
                  or _flag(r.get("fips_140_crypto_validated"), 1) == 0 or _f(r.get("disallowed_poam_controls")) > 0
                  or _flag(r.get("esp_fedramp_mod_equiv"), 1) == 0)

    iso_major = sum(1 for r in iso if _f(r.get("open_major_ncrs")) > 0)
    iso_over = sum(1 for r in iso if _f(r.get("overdue_ncrs")) > 0)
    iso_qual = sum(1 for r in iso if str(r.get("soc2_opinion") or "").strip().lower() in ("qualified", "adverse", "disclaimer"))
    iso_gaps = sum(1 for r in iso if _f(r.get("open_major_ncrs")) > 0 or _f(r.get("overdue_ncrs")) > 0
                   or str(r.get("soc2_opinion") or "").strip().lower() in ("qualified", "adverse", "disclaimer"))

    present = [_table_present(t) for t in V9_TABLES]
    totals = [len(sox), len(hipaa), len(pci), len(fedramp), len(cmmc), len(iso)]
    gaps = [sox_gaps, hip_gaps, pci_gaps, fr_gaps, cm_gaps, iso_gaps]
    labels = (
        "SOX Section 404 ITGC / ICFR Financial Systems",
        "HIPAA / HITECH Business Associate Agreement & ePHI Safeguards",
        "PCI-DSS v4.0.1 Merchant / Service Provider AoC & CDE",
        "FedRAMP Rev 5 Continuous Monitoring, 3PAO & POA&M SLA",
        "CMMC 2.0 SPRS Score, Annual Affirmation & CUI Enclave",
        "ISO/IEC 27001:2022 ISMS & SOC 2 Type II Surveillance",
    )
    entries = [
        {"total": totals[0], "material_weakness_systems": sox_mw, "systems_with_sod_conflicts": sox_sod,
         "systems_with_open_significant_deficiencies": sox_sd, "gaps": gaps[0]},
        {"total": totals[1], "baa_required_not_executed": hip_baa, "ephi_encryption_gaps": hip_enc,
         "workloads_with_overdue_ocr_breach_notices": hip_ocr, "gaps": gaps[1]},
        {"total": totals[2], "failed_asv_scans": pci_asv, "environments_with_open_qsa_items": pci_qsa,
         "cde_mfa_gaps": pci_mfa, "gaps": gaps[2]},
        {"total": totals[3], "packages_with_overdue_poams": fr_poam, "oscal_ssp_not_current": fr_oscal,
         "packages_with_unapproved_significant_changes": fr_scr, "gaps": gaps[3]},
        {"total": totals[4], "enclaves_below_full_sprs_score": cm_low, "conditional_poam_open": cm_poam,
         "fips_140_crypto_not_validated": cm_fips, "gaps": gaps[4]},
        {"total": totals[5], "programs_with_open_major_ncrs": iso_major, "programs_with_overdue_ncrs": iso_over,
         "soc2_non_unqualified_opinions": iso_qual, "gaps": gaps[5]},
    ]
    out = {}
    for i, key in enumerate(V9_ROLLUP_KEYS):
        e = dict(entries[i])
        e.update({"domain": labels[i], "table": V9_TABLES[i], "endpoint": V9_REGULATED_ENDPOINTS[i],
                  "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out.update({
        "v9_milestone": V9_MILESTONE,
        "cert_pack_version": "v9",
        "regulated_enterprise_auditors_total": len(V9_ROLLUP_KEYS),
        "regulated_enterprise_tables_present": sum(1 for p in present if p),
        "regulated_enterprise_auditors_with_records": sum(1 for t in totals if t > 0),
        "regulated_enterprise_records_total": sum(totals),
        "regulated_enterprise_gaps_total": sum(gaps),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({net} Network + {srv} Server)",
    })
    return out


V10_TABLES = (
    "k_cjis_irs1075_stateramp_enclaves", "k_glba_nydfs500_programs", "k_nerc_cip_bes_systems",
    "k_eu_ai_act_systems", "k_fda_21cfr11_gxp_systems", "k_nis2_ukcaf_entities", "k_ferpa_coppa_edtech_dsas",
)
V10_SECTOR_ENDPOINTS = (
    "GET /api/v1/contracts/cjis-irs1075-stateramp-audit",
    "GET /api/v1/contracts/glba-nydfs500-finserv-audit",
    "GET /api/v1/contracts/nerc-cip-bes-esp-audit",
    "GET /api/v1/contracts/eu-ai-act-highrisk-audit",
    "GET /api/v1/contracts/fda-21cfr11-gxp-eres-audit",
    "GET /api/v1/contracts/nis2-ukcaf-entity-audit",
    "GET /api/v1/contracts/ferpa-coppa-edtech-dsa-audit",
)
V10_ROLLUP_KEYS = (
    "cjis_irs1075_stateramp", "glba_nydfs500_finserv", "nerc_cip_bes", "eu_ai_act_highrisk",
    "fda_21cfr11_gxp", "nis2_ukcaf_entities", "ferpa_coppa_edtech",
)
_V10_EU_AI_REG_TIERS = ("high_risk", "gpai_systemic")
_V10_FDA_BAD_VALIDATION = ("unvalidated", "quarantined")
_V10_NYDFS_BAD_CERT = ("ack_noncompliance", "noncompliant", "non_compliant", "overdue", "missing", "expired", "late")


def v10_global_sector_rollups():
    """Live 12.1.0-13.0.0 global and regulated-sector rollups: CJIS / IRS 1075 / StateRAMP, GLBA / NYDFS 500, NERC CIP, EU AI Act, FDA 21 CFR Part 11 / GxP, EU NIS2 / UK CAF and FERPA / COPPA EdTech."""
    cjis = _static_rows(
        "SELECT cjis_security_addendum_signed, cjis_fingerprint_cleared_pct, cjis_fips_140_encrypted, "
        "irs1075_cap_open_findings, irs1075_cap_overdue_findings, irs1075_us_only_personnel, stateramp_status "
        "FROM k_cjis_irs1075_stateramp_enclaves"
    )
    glba = _static_rows(
        "SELECT qualified_individual_named, ciso_cert_status, mfa_enforced_pct, npi_encrypted_at_rest_transit, "
        "open_audit_gaps FROM k_glba_nydfs500_programs"
    )
    nerc = _static_rows(
        "SELECT esp_isolated, psp_badge_logged, ira_mfa_encrypted, overdue_patch_mitigations, "
        "unrevoked_term_access_count, unapproved_tca_media_events FROM k_nerc_cip_bes_systems"
    )
    euai = _static_rows(
        "SELECT risk_tier, conformity_status, eu_db_registered, human_oversight_active, open_bias_drift_alerts "
        "FROM k_eu_ai_act_systems"
    )
    fda = _static_rows(
        "SELECT fda_nonrepudiation_letter_filed, validation_status, audit_trail_tamper_evident, "
        "esig_two_component_enforced, shared_accounts_count, alcoa_plus_verified, open_capa_count, "
        "overdue_capa_count, change_control_unapproved_count FROM k_fda_21cfr11_gxp_systems"
    )
    nis2 = _static_rows(
        "SELECT csirt_registered, art21_measures_implemented, early_warning_sla_hours, incident_notify_sla_hours, "
        "final_report_sla_days, crypto_mfa_enforced, open_supervisory_findings FROM k_nis2_ukcaf_entities"
    )
    ferpa = _static_rows(
        "SELECT dsa_signed, handles_under_13_pii, verifiable_parental_consent_active, unapproved_subprocessors_count, "
        "encryption_at_rest_transit FROM k_ferpa_coppa_edtech_dsas"
    )

    cj_unsigned = sum(1 for r in cjis if _flag(r.get("cjis_security_addendum_signed"), 1) == 0)
    cj_cap = sum(1 for r in cjis if _f(r.get("irs1075_cap_overdue_findings")) > 0)
    cj_fp = sum(1 for r in cjis if _f(r.get("cjis_fingerprint_cleared_pct")) < 100)
    cj_gaps = sum(1 for r in cjis if _flag(r.get("cjis_security_addendum_signed"), 1) == 0
                  or _f(r.get("irs1075_cap_overdue_findings")) > 0 or _f(r.get("cjis_fingerprint_cleared_pct")) < 100
                  or _flag(r.get("cjis_fips_140_encrypted"), 1) == 0 or _f(r.get("irs1075_cap_open_findings")) > 0
                  or _flag(r.get("irs1075_us_only_personnel"), 1) == 0
                  or _s(r.get("stateramp_status")) in ("expired", "revoked", "suspended"))

    gl_mfa = sum(1 for r in glba if _f(r.get("mfa_enforced_pct")) < 100)
    gl_cert = sum(1 for r in glba if _s(r.get("ciso_cert_status")) in _V10_NYDFS_BAD_CERT)
    gl_qi = sum(1 for r in glba if _flag(r.get("qualified_individual_named"), 1) == 0)
    gl_gaps = sum(1 for r in glba if _f(r.get("mfa_enforced_pct")) < 100
                  or _s(r.get("ciso_cert_status")) in _V10_NYDFS_BAD_CERT
                  or _flag(r.get("qualified_individual_named"), 1) == 0
                  or _flag(r.get("npi_encrypted_at_rest_transit"), 1) == 0 or _f(r.get("open_audit_gaps")) > 0)

    ne_patch = sum(1 for r in nerc if _f(r.get("overdue_patch_mitigations")) > 0)
    ne_tca = sum(1 for r in nerc if _f(r.get("unapproved_tca_media_events")) > 0)
    ne_esp = sum(1 for r in nerc if _flag(r.get("esp_isolated"), 1) == 0)
    ne_gaps = sum(1 for r in nerc if _f(r.get("overdue_patch_mitigations")) > 0
                  or _f(r.get("unapproved_tca_media_events")) > 0 or _flag(r.get("esp_isolated"), 1) == 0
                  or _flag(r.get("psp_badge_logged"), 1) == 0 or _flag(r.get("ira_mfa_encrypted"), 1) == 0
                  or _f(r.get("unrevoked_term_access_count")) > 0)

    ai_prohib = sum(1 for r in euai if _s(r.get("risk_tier")) == "prohibited")
    ai_unreg = sum(1 for r in euai if _s(r.get("risk_tier")) in _V10_EU_AI_REG_TIERS
                   and _flag(r.get("eu_db_registered")) == 0)
    ai_oversight = sum(1 for r in euai if _flag(r.get("human_oversight_active"), 1) == 0)
    ai_gaps = sum(1 for r in euai if _s(r.get("risk_tier")) == "prohibited"
                  or (_s(r.get("risk_tier")) in _V10_EU_AI_REG_TIERS and _flag(r.get("eu_db_registered")) == 0)
                  or _flag(r.get("human_oversight_active"), 1) == 0 or _f(r.get("open_bias_drift_alerts")) > 0
                  or _s(r.get("conformity_status")) in ("non_compliant", "noncompliant", "failed"))

    fd_unval = sum(1 for r in fda if _s(r.get("validation_status")) in _V10_FDA_BAD_VALIDATION)
    fd_capa = sum(1 for r in fda if _f(r.get("overdue_capa_count")) > 0)
    fd_shared = sum(1 for r in fda if _f(r.get("shared_accounts_count")) > 0)
    fd_gaps = sum(1 for r in fda if _s(r.get("validation_status")) in _V10_FDA_BAD_VALIDATION
                  or _f(r.get("overdue_capa_count")) > 0 or _f(r.get("shared_accounts_count")) > 0
                  or _flag(r.get("fda_nonrepudiation_letter_filed"), 1) == 0
                  or _flag(r.get("audit_trail_tamper_evident"), 1) == 0
                  or _flag(r.get("esig_two_component_enforced"), 1) == 0
                  or _flag(r.get("alcoa_plus_verified"), 1) == 0 or _f(r.get("change_control_unapproved_count")) > 0)

    def _nis2_sla(r):
        return (_f(r.get("early_warning_sla_hours")) > 24 or _f(r.get("incident_notify_sla_hours")) > 72
                or _f(r.get("final_report_sla_days")) > 30)

    ni_csirt = sum(1 for r in nis2 if _flag(r.get("csirt_registered"), 1) == 0)
    ni_sla = sum(1 for r in nis2 if _nis2_sla(r))
    ni_art21 = sum(1 for r in nis2 if _f(r.get("art21_measures_implemented")) < 8)
    ni_gaps = sum(1 for r in nis2 if _flag(r.get("csirt_registered"), 1) == 0 or _nis2_sla(r)
                  or _f(r.get("art21_measures_implemented")) < 8 or _flag(r.get("crypto_mfa_enforced"), 1) == 0
                  or _f(r.get("open_supervisory_findings")) > 0)

    fe_unsigned = sum(1 for r in ferpa if _flag(r.get("dsa_signed")) == 0)
    fe_sub = sum(1 for r in ferpa if _f(r.get("unapproved_subprocessors_count")) > 0)
    fe_consent = sum(1 for r in ferpa if _flag(r.get("handles_under_13_pii")) == 1
                     and _flag(r.get("verifiable_parental_consent_active")) == 0)
    fe_gaps = sum(1 for r in ferpa if _flag(r.get("dsa_signed")) == 0 or _f(r.get("unapproved_subprocessors_count")) > 0
                  or (_flag(r.get("handles_under_13_pii")) == 1 and _flag(r.get("verifiable_parental_consent_active")) == 0)
                  or _flag(r.get("encryption_at_rest_transit")) == 0)

    present = [_table_present(t) for t in V10_TABLES]
    totals = [len(cjis), len(glba), len(nerc), len(euai), len(fda), len(nis2), len(ferpa)]
    gaps = [cj_gaps, gl_gaps, ne_gaps, ai_gaps, fd_gaps, ni_gaps, fe_gaps]
    labels = (
        "FBI CJIS Security Policy, IRS Publication 1075 FTI & StateRAMP / GovRAMP Public-Sector Enclaves",
        "GLBA Safeguards Rule (16 CFR Part 314) & NYDFS 23 NYCRR Part 500 Financial Services Programs",
        "NERC CIP-002 through CIP-014 Bulk Electric System Cyber Systems",
        "EU AI Act (Regulation 2024/1689) High-Risk AI Systems",
        "FDA 21 CFR Part 11 & GxP Electronic Records / Signatures Life Sciences Systems",
        "EU NIS2 Directive (2022/2555) & UK NCSC CAF v3.2 Essential and Important Entities",
        "FERPA (34 CFR Part 99), COPPA (16 CFR Part 312) & EdTech Student Data-Sharing Agreements",
    )
    entries = [
        {"total": totals[0], "unsigned_cjis_addenda": cj_unsigned, "enclaves_with_overdue_irs1075_caps": cj_cap,
         "enclaves_below_full_fingerprint_clearance": cj_fp, "gaps": gaps[0]},
        {"total": totals[1], "programs_with_mfa_below_100_pct": gl_mfa,
         "nydfs_cert_overdue_or_noncompliant": gl_cert, "programs_without_qualified_individual": gl_qi, "gaps": gaps[1]},
        {"total": totals[2], "systems_with_overdue_patch_mitigations": ne_patch,
         "systems_with_unapproved_tca_events": ne_tca, "systems_with_esp_not_isolated": ne_esp, "gaps": gaps[2]},
        {"total": totals[3], "prohibited_systems": ai_prohib, "high_risk_not_registered_eu_db": ai_unreg,
         "systems_without_human_oversight": ai_oversight, "gaps": gaps[3]},
        {"total": totals[4], "unvalidated_or_quarantined_systems": fd_unval, "systems_with_overdue_capas": fd_capa,
         "systems_with_shared_accounts": fd_shared, "gaps": gaps[4]},
        {"total": totals[5], "csirt_unregistered": ni_csirt, "art23_sla_breaches": ni_sla,
         "entities_below_art21_minimum": ni_art21, "gaps": gaps[5]},
        {"total": totals[6], "unsigned_dsas": fe_unsigned, "dsas_with_unapproved_subprocessors": fe_sub,
         "under_13_without_parental_consent": fe_consent, "gaps": gaps[6]},
    ]
    out = {}
    for i, key in enumerate(V10_ROLLUP_KEYS):
        e = dict(entries[i])
        e.update({"domain": labels[i], "table": V10_TABLES[i], "endpoint": V10_SECTOR_ENDPOINTS[i],
                  "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out.update({
        "v10_milestone": V10_MILESTONE,
        "cert_pack_version": "v10",
        "global_sector_auditors_total": len(V10_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "auditors_with_records": sum(1 for t in totals if t > 0),
        "records_total": sum(totals),
        "gaps_total": sum(gaps),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({net} Network + {srv} Server)",
        "milestone_posture_target": "300+ Combined Posture Domains & Pillars (100 Network + 200+ Server)",
    })
    return out



V11_TABLES = (
    "k_dora_ict_tp_arrangements", "k_itar_ear_export_programs", "k_nispom_fcl_foci_facilities",
    "k_ssdf_eo14028_attestations", "k_gdpr_cpra_privacy_programs",
)
V11_ENDPOINTS = (
    "GET /api/v1/contracts/dora-ict-tlpt-register-audit",
    "GET /api/v1/contracts/itar-ear-export-control-audit",
    "GET /api/v1/contracts/nispom-fcl-foci-insider-audit",
    "GET /api/v1/contracts/ssdf-eo14028-sbom-attest-audit",
    "GET /api/v1/contracts/gdpr-cpra-privacy-dsar-audit",
)
V11_ROLLUP_KEYS = (
    "dora_ict_tlpt", "itar_ear_export", "nispom_fcl_foci", "ssdf_eo14028_sbom", "gdpr_cpra_privacy",
)
_V11_ITAR_REGIMES = ("itar_usml", "dual_itar_ear")
_V11_SVA_BAD = ("marginal", "unsatisfactory")
_V11_SBOM_OK = ("cyclonedx", "spdx")


def v11_defense_supply_privacy_rollups():
    """Live 13.4.0-14.0.0 defense, financial resilience, software supply-chain and global privacy rollups: EU DORA ICT third-party RoI / TLPT, ITAR / EAR export control, NISPOM FCL / FOCI / DCSA SVA, CISA SSDF / EO 14028 SBOM attestations and GDPR / CPRA privacy programs."""
    dora = _static_rows(
        "SELECT supports_cif, roi_complete, art30_contract_clauses_signed, tlpt_required, last_tlpt_date, "
        "art19_incident_sla_hours, subcontractor_chain_mapped, rto_hours, rto_target_hours "
        "FROM k_dora_ict_tp_arrangements"
    )
    itar = _static_rows(
        "SELECT regime, us_person_enclave_enforced, foreign_national_deemed_export_unauth, "
        "empowered_official_assigned, annual_training_pct, open_vsd_count FROM k_itar_ear_export_programs"
    )
    nispom = _static_rows(
        "SELECT fso_assigned, itpso_assigned, sf328_current, dcsa_sva_rating, open_sva_findings, "
        "dd254_flowdown_gaps FROM k_nispom_fcl_foci_facilities"
    )
    ssdf = _static_rows(
        "SELECT cisa_form_signed, sbom_format, vex_published, release_signed_crypto, open_cisa_kev_count, "
        "build_env_isolated FROM k_ssdf_eo14028_attestations"
    )
    gdpr = _static_rows(
        "SELECT dpo_appointed, dpia_required, dpia_completed, cross_border_transfer, scc_tia_valid, "
        "overdue_dsar_count, breach_notify_sla_hours, subprocessor_dpa_gaps FROM k_gdpr_cpra_privacy_programs"
    )

    def dora_roi(r):
        return _flag(r.get("roi_complete"), 0) == 0

    def dora_art30(r):
        return _flag(r.get("supports_cif"), 0) == 1 and _flag(r.get("art30_contract_clauses_signed"), 0) == 0

    def dora_art19(r):
        return _f(r.get("art19_incident_sla_hours")) > 4

    def dora_gap(r):
        return (dora_roi(r) or dora_art30(r) or dora_art19(r)
                or (_flag(r.get("supports_cif"), 0) == 1 and _flag(r.get("subcontractor_chain_mapped"), 0) == 0)
                or _f(r.get("rto_hours")) > _f(r.get("rto_target_hours")))

    def itar_deemed(r):
        return _f(r.get("foreign_national_deemed_export_unauth")) > 0

    def itar_enclave(r):
        return _s(r.get("regime")) in _V11_ITAR_REGIMES and _flag(r.get("us_person_enclave_enforced"), 0) == 0

    def itar_vsd(r):
        return _f(r.get("open_vsd_count")) > 0

    def itar_gap(r):
        return (itar_deemed(r) or itar_enclave(r) or itar_vsd(r)
                or (_s(r.get("regime")) in _V11_ITAR_REGIMES and _flag(r.get("empowered_official_assigned"), 0) == 0)
                or _f(r.get("annual_training_pct")) < 85)

    def ni_fso(r):
        return _flag(r.get("fso_assigned"), 0) == 0

    def ni_itpso(r):
        return _flag(r.get("itpso_assigned"), 0) == 0

    def ni_sf328(r):
        return _flag(r.get("sf328_current"), 0) == 0

    def ni_sva(r):
        return _s(r.get("dcsa_sva_rating")) in _V11_SVA_BAD

    def ni_gap(r):
        return (ni_fso(r) or ni_itpso(r) or ni_sf328(r) or ni_sva(r)
                or _f(r.get("open_sva_findings")) > 0 or _f(r.get("dd254_flowdown_gaps")) > 0)

    def ss_unsigned(r):
        return _flag(r.get("cisa_form_signed"), 0) == 0

    def ss_sbom(r):
        return _s(r.get("sbom_format")).replace("-", "") not in _V11_SBOM_OK

    def ss_kev(r):
        return _f(r.get("open_cisa_kev_count")) > 0

    def ss_build(r):
        return _flag(r.get("build_env_isolated"), 0) == 0

    def ss_gap(r):
        return (ss_unsigned(r) or ss_sbom(r) or ss_kev(r) or ss_build(r)
                or _flag(r.get("release_signed_crypto"), 0) == 0)

    def gd_dpia(r):
        return _flag(r.get("dpia_required"), 0) == 1 and _flag(r.get("dpia_completed"), 0) == 0

    def gd_xborder(r):
        return _flag(r.get("cross_border_transfer"), 0) == 1 and _flag(r.get("scc_tia_valid"), 0) == 0

    def gd_breach(r):
        return _f(r.get("breach_notify_sla_hours")) > 72

    def gd_dsar(r):
        return _f(r.get("overdue_dsar_count")) > 0

    def gd_gap(r):
        return gd_dpia(r) or gd_xborder(r) or gd_breach(r) or gd_dsar(r) or _f(r.get("subprocessor_dpa_gaps")) > 0

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    entries = [
        {"total": len(dora), "arrangements_missing_roi": n(dora, dora_roi),
         "cif_arrangements_missing_art30_clauses": n(dora, dora_art30),
         "arrangements_breaching_art19_4h_sla": n(dora, dora_art19), "gaps": n(dora, dora_gap)},
        {"total": len(itar), "programs_with_unauthorized_deemed_exports": n(itar, itar_deemed),
         "itar_programs_without_us_person_enclave": n(itar, itar_enclave),
         "programs_with_open_voluntary_disclosures": n(itar, itar_vsd), "gaps": n(itar, itar_gap)},
        {"total": len(nispom), "facilities_without_fso": n(nispom, ni_fso),
         "facilities_without_itpso": n(nispom, ni_itpso), "facilities_with_stale_sf328": n(nispom, ni_sf328),
         "facilities_with_marginal_or_unsatisfactory_sva": n(nispom, ni_sva), "gaps": n(nispom, ni_gap)},
        {"total": len(ssdf), "products_with_unsigned_cisa_attestation": n(ssdf, ss_unsigned),
         "products_without_sbom": n(ssdf, ss_sbom), "products_with_open_cisa_kev": n(ssdf, ss_kev),
         "products_with_build_env_not_isolated": n(ssdf, ss_build), "gaps": n(ssdf, ss_gap)},
        {"total": len(gdpr), "programs_missing_required_dpia": n(gdpr, gd_dpia),
         "programs_with_invalid_cross_border_transfer": n(gdpr, gd_xborder),
         "programs_breaching_72h_breach_sla": n(gdpr, gd_breach),
         "programs_with_overdue_dsars": n(gdpr, gd_dsar), "gaps": n(gdpr, gd_gap)},
    ]
    labels = (
        "EU DORA (Regulation 2022/2554) ICT Third-Party Register of Information, TLPT & Major ICT Incident Readiness",
        "ITAR (22 CFR Parts 120-130) & EAR (15 CFR Parts 730-774) Export Control & Deemed-Export Programs",
        "NISPOM (32 CFR Part 117) Facility Clearance, FOCI Mitigation, Insider Threat & DCSA SVA Facilities",
        "CISA Secure Software Development Attestation (EO 14028 / OMB M-22-18 / NIST SP 800-218 SSDF), SBOM / VEX & SLSA",
        "GDPR (EU 2016/679) & US Multi-State Privacy (CCPA / CPRA) ROPA, DPIA, Cross-Border SCC / TIA & DSAR Programs",
    )
    present = [_table_present(t) for t in V11_TABLES]
    out = {}
    for i, key in enumerate(V11_ROLLUP_KEYS):
        e = dict(entries[i])
        e.update({"domain": labels[i], "table": V11_TABLES[i], "endpoint": V11_ENDPOINTS[i],
                  "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out.update({
        "v11_milestone": V11_MILESTONE,
        "cert_pack_version": "v11",
        "auditors_total": len(V11_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "auditors_with_records": sum(1 for e in entries if e["total"] > 0),
        "records_total": sum(e["total"] for e in entries),
        "gaps_total": sum(e["gaps"] for e in entries),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({net} Network + {srv} Server)",
        "milestone_posture_target": "340+ Combined Posture Domains & Pillars (100 Network + 240+ Server)",
    })
    return out



V12_TABLES = (
    "k_sec_cyber_disclosure_programs", "k_circia_tsa_ci_entities", "k_ztmm_dod_m2209_programs",
    "k_tisax_vda_csms_suppliers", "k_swift_cscf_payment_entities",
)
V12_ENDPOINTS = (
    "GET /api/v1/contracts/sec-8k-10k-cyber-disclosure-audit",
    "GET /api/v1/contracts/circia-tsa-72h-incident-audit",
    "GET /api/v1/contracts/omb-m2209-dod-ztmm-maturity-audit",
    "GET /api/v1/contracts/tisax-vda-iso21434-csms-audit",
    "GET /api/v1/contracts/swift-cscf-iso20022-payment-audit",
)
V12_ROLLUP_KEYS = (
    "sec_cyber_disclosure", "circia_tsa_ci", "omb_m2209_dod_ztmm", "tisax_vda_csms", "swift_cscf_iso20022",
)
V12_FRAMEWORKS = (
    "SEC 17 CFR 229/249 Item 1.05 & 106",
    "CISA CIRCIA 72h/24h & TSA SD",
    "OMB M-22-09 / DoD ZT FY2027 / CISA ZTMM v2.0",
    "TISAX VDA ISA 6.0 / ISO-SAE 21434 / UNECE R155-R156",
    "SWIFT CSCF v2025 / ISO 20022 CBPR+",
)
_V12_ZT_EARLY = ("traditional", "initial")
_V12_AL_RANK = {"none": 0, "al1": 1, "al2": 2, "al3": 3}


def v12_critical_infra_finance_zt_rollups():
    """Live 14.1.0-14.8.0 critical infrastructure, finance, automotive and zero trust rollups: SEC 8-K / 10-K cyber disclosure, CISA CIRCIA 72h/24h & TSA SD, OMB M-22-09 / DoD ZT FY2027 / CISA ZTMM v2.0, TISAX VDA ISA 6.0 / ISO-SAE 21434 and SWIFT CSCF v2025 / ISO 20022. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero."""
    sec = _static_rows(
        "SELECT disclosure_committee_active, materiality_rubric_approved, form8k_sla_business_days, "
        "open_material_incidents_unfiled, item106_10k_ready, vendor_materiality_sla_gaps "
        "FROM k_sec_cyber_disclosure_programs"
    )
    circia = _static_rows(
        "SELECT tsa_directive_applicable, cisa_coordinator_designated, incident_report_sla_hours, "
        "ransom_report_sla_hours, cip_approved, unreported_substantial_incidents, unreported_ransom_payments, "
        "ot_it_segmentation_verified FROM k_circia_tsa_ci_entities"
    )
    ztmm = _static_rows(
        "SELECT ztmm_identity_stage, ztmm_devices_stage, ztmm_networks_stage, ztmm_apps_stage, ztmm_data_stage, "
        "phishing_resistant_mfa_pct, encrypted_dns_tls13_enforced, dod_fy27_target_pct, edr_endpoint_pct "
        "FROM k_ztmm_dod_m2209_programs"
    )
    tisax = _static_rows(
        "SELECT required_al_level, achieved_al_level, prototype_protection_required, prototype_protection_verified, "
        "iso21434_csms_certified, unece_r155_r156_compliant, open_major_nonconformities "
        "FROM k_tisax_vda_csms_suppliers"
    )
    swift = _static_rows(
        "SELECT independent_assessor_verified, mandatory_controls_total, mandatory_controls_met, "
        "secure_zone_isolated, operator_mfa_enforced, hsm_pki_token_verified, iso20022_mx_migrated, "
        "anomaly_payment_controls_active FROM k_swift_cscf_payment_entities"
    )

    def se_committee(r):
        return _flag(r.get("disclosure_committee_active"), 0) == 0

    def se_unfiled(r):
        return _f(r.get("open_material_incidents_unfiled")) > 0

    def se_item106(r):
        return _flag(r.get("item106_10k_ready"), 0) == 0

    def se_gap(r):
        return (se_committee(r) or se_unfiled(r) or se_item106(r)
                or _flag(r.get("materiality_rubric_approved"), 0) == 0
                or _f(r.get("form8k_sla_business_days")) > 4
                or _f(r.get("vendor_materiality_sla_gaps")) > 0)

    def ci_incident(r):
        return _f(r.get("unreported_substantial_incidents")) > 0 or _f(r.get("incident_report_sla_hours")) > 72

    def ci_ransom(r):
        return _f(r.get("unreported_ransom_payments")) > 0 or _f(r.get("ransom_report_sla_hours")) > 24

    def ci_cip(r):
        return _flag(r.get("tsa_directive_applicable"), 0) == 1 and _flag(r.get("cip_approved"), 0) == 0

    def ci_gap(r):
        return (ci_incident(r) or ci_ransom(r) or ci_cip(r)
                or _flag(r.get("cisa_coordinator_designated"), 0) == 0
                or _flag(r.get("ot_it_segmentation_verified"), 0) == 0)

    def zt_early(r):
        return any(_s(r.get(k)) in _V12_ZT_EARLY for k in (
            "ztmm_identity_stage", "ztmm_devices_stage", "ztmm_networks_stage", "ztmm_apps_stage", "ztmm_data_stage"))

    def zt_mfa(r):
        return _f(r.get("phishing_resistant_mfa_pct")) < 100

    def zt_dns(r):
        return _flag(r.get("encrypted_dns_tls13_enforced"), 0) == 0

    def zt_gap(r):
        return zt_early(r) or zt_mfa(r) or zt_dns(r) or _f(r.get("dod_fy27_target_pct")) < 100

    def ti_al(r):
        return _V12_AL_RANK.get(_s(r.get("achieved_al_level")), 0) < _V12_AL_RANK.get(_s(r.get("required_al_level")), 3)

    def ti_csms(r):
        return _flag(r.get("iso21434_csms_certified"), 0) == 0

    def ti_nc(r):
        return _f(r.get("open_major_nonconformities")) > 0

    def ti_gap(r):
        return (ti_al(r) or ti_csms(r) or ti_nc(r)
                or _flag(r.get("unece_r155_r156_compliant"), 0) == 0
                or (_flag(r.get("prototype_protection_required"), 0) == 1
                    and _flag(r.get("prototype_protection_verified"), 0) == 0))

    def sw_assessor(r):
        return _flag(r.get("independent_assessor_verified"), 0) == 0

    def sw_controls(r):
        return _f(r.get("mandatory_controls_met")) < _f(r.get("mandatory_controls_total"))

    def sw_mx(r):
        return _flag(r.get("iso20022_mx_migrated"), 0) == 0

    def sw_gap(r):
        return (sw_assessor(r) or sw_controls(r) or sw_mx(r)
                or _flag(r.get("secure_zone_isolated"), 0) == 0
                or _flag(r.get("operator_mfa_enforced"), 0) == 0
                or _flag(r.get("hsm_pki_token_verified"), 0) == 0
                or _flag(r.get("anomaly_payment_controls_active"), 0) == 0)

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    entries = [
        {"record_count": len(sec), "registrants_without_disclosure_committee": n(sec, se_committee),
         "registrants_with_unfiled_material_incidents": n(sec, se_unfiled),
         "registrants_not_ready_for_item106_10k": n(sec, se_item106), "gaps": n(sec, se_gap)},
        {"record_count": len(circia), "entities_missing_72h_incident_reporting": n(circia, ci_incident),
         "entities_missing_24h_ransom_reporting": n(circia, ci_ransom),
         "tsa_entities_without_approved_cip": n(circia, ci_cip), "gaps": n(circia, ci_gap)},
        {"record_count": len(ztmm), "programs_at_traditional_or_initial_zt_stage": n(ztmm, zt_early),
         "programs_below_full_phishing_resistant_mfa": n(ztmm, zt_mfa),
         "programs_without_encrypted_dns_tls13": n(ztmm, zt_dns), "gaps": n(ztmm, zt_gap)},
        {"record_count": len(tisax), "suppliers_below_required_tisax_al": n(tisax, ti_al),
         "suppliers_without_iso21434_csms": n(tisax, ti_csms),
         "suppliers_with_open_major_nonconformities": n(tisax, ti_nc), "gaps": n(tisax, ti_gap)},
        {"record_count": len(swift), "entities_without_independent_assessor": n(swift, sw_assessor),
         "entities_missing_mandatory_cscf_controls": n(swift, sw_controls),
         "entities_not_migrated_to_iso20022_mx": n(swift, sw_mx), "gaps": n(swift, sw_gap)},
    ]
    present = [_table_present(t) for t in V12_TABLES]
    out = {}
    for i, key in enumerate(V12_ROLLUP_KEYS):
        e = dict(entries[i])
        e.update({"total": e["record_count"], "domain": V12_FRAMEWORKS[i], "framework": V12_FRAMEWORKS[i],
                  "table": V12_TABLES[i], "endpoint": V12_ENDPOINTS[i], "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    total = sum(e["record_count"] for e in entries)
    out.update({
        "v12_milestone": V12_MILESTONE,
        "cert_pack_version": "v12",
        "auditors_total": len(V12_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "total_v12_audited_records": total,
        "v12_auditors_populated": sum(1 for e in entries if e["record_count"] > 0),
        "records_total": total,
        "gaps_total": sum(e["gaps"] for e in entries),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({net} Network + {srv} Server)",
        "milestone_posture_target": "365+ Combined Posture Domains & Pillars (100 Network + 265+ Server)",
    })
    return out


V13_TABLES = (
    "k_ndaa_889_fasc_vendors", "k_iso22301_bcms_services", "k_finops_focus_cloud_accounts",
    "k_cyber_insurance_policies", "k_ai_rmf_iso42001_systems",
)
V13_ROLLUP_KEYS = (
    "ndaa_889_fasc_supply", "iso22301_bcms_bia_dr", "finops_focus_cloud_spend",
    "cyber_insurance_underwriting", "nist_ai_rmf_iso42001",
)
V13_AUDITOR_ENDPOINTS = [
    "GET /api/v1/contracts/ndaa-889-fasc-ict-supply-audit",
    "GET /api/v1/contracts/iso22301-bcms-bia-dr-audit",
    "GET /api/v1/contracts/finops-focus-cloud-spend-audit",
    "GET /api/v1/contracts/cyber-insurance-underwriting-audit",
    "GET /api/v1/contracts/nist-ai-rmf-iso42001-audit",
]
V13_CROSSWALK_IDS = [
    "NDAA-Sec-889-FAR-52.204-24-25",
    "ISO-22301-2019-BCMS",
    "FinOps-FOCUS-v1.1",
    "NAIC-Cyber-Insurance-Underwriting",
    "NIST-AI-RMF-1.0-ISO-42001",
]
V13_FRAMEWORKS = (
    "NDAA FY2019 Section 889 / FAR 52.204-24 / 52.204-25 / FASC",
    "ISO 22301:2019 BCMS, BIA & RTO/RPO",
    "FinOps FOCUS v1.1 cloud spend governance",
    "Cyber insurance underwriting readiness & ransomware attestation",
    "NIST AI RMF 1.0 / ISO/IEC 42001:2023 AIMS / OMB M-24-10",
)


def v13_resilience_finops_ai_rollups():
    """Live 15.1.0-15.5.0 resilience, supply-chain, FinOps, cyber insurance and AI governance rollups: NDAA Section 889 / FASC prohibited ICT supply, ISO 22301:2019 BCMS BIA and RTO/RPO exercises, FinOps FOCUS v1.1 cloud spend, cyber insurance underwriting readiness and NIST AI RMF 1.0 / ISO/IEC 42001 AI governance. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero."""
    ndaa = _static_rows(
        "SELECT org_id, part_a_does_not_provide, part_b_does_not_use, prohibited_oem_findings, waiver_active, "
        "fasc_order_screened FROM k_ndaa_889_fasc_vendors"
    )
    bcms = _static_rows(
        "SELECT org_id, target_rto_hours, actual_rto_hours, target_rpo_hours, actual_rpo_hours, "
        "immutable_backup_verified FROM k_iso22301_bcms_services"
    )
    finops = _static_rows(
        "SELECT org_id, monthly_budget_usd, monthly_effective_spend_usd, focus_v11_normalized, "
        "anomaly_alerts_enabled FROM k_finops_focus_cloud_accounts"
    )
    cyi = _static_rows(
        "SELECT org_id, policy_code, insured_entity_name, questionnaire_mismatch_count, mfa_all_remote_priv_backups, "
        "immutable_offline_backups FROM k_cyber_insurance_policies "
        "WHERE COALESCE(policy_code, '') LIKE 'CYI-%' AND insured_entity_name IS NOT NULL "
        "AND TRIM(insured_entity_name) <> ''"
    )
    ai = _static_rows(
        "SELECT org_id, shadow_ai_unapproved, model_card_published, human_override_enabled "
        "FROM k_ai_rmf_iso42001_systems"
    )

    def nd_prohibited(r):
        waiver = _flag(r.get("waiver_active"), 0) == 1
        return (not waiver) and (_flag(r.get("part_a_does_not_provide"), 0) == 0
                                 or _flag(r.get("part_b_does_not_use"), 0) == 0
                                 or _f(r.get("prohibited_oem_findings")) > 0)

    def nd_fasc(r):
        return _flag(r.get("fasc_order_screened"), 0) == 0

    def bc_breach(r):
        return (_f(r.get("actual_rto_hours")) > _f(r.get("target_rto_hours"))
                or _f(r.get("actual_rpo_hours")) > _f(r.get("target_rpo_hours")))

    def bc_backup(r):
        return _flag(r.get("immutable_backup_verified"), 0) == 0

    def fo_over(r):
        return _f(r.get("monthly_effective_spend_usd")) > _f(r.get("monthly_budget_usd"))

    def fo_focus(r):
        return _flag(r.get("focus_v11_normalized"), 0) == 0

    def cy_mismatch(r):
        return _f(r.get("questionnaire_mismatch_count")) > 0

    def cy_warranty(r):
        return (_flag(r.get("mfa_all_remote_priv_backups"), 0) == 0
                or _flag(r.get("immutable_offline_backups"), 0) == 0)

    def ai_shadow(r):
        return _flag(r.get("shadow_ai_unapproved"), 0) == 1

    def ai_card(r):
        return _flag(r.get("model_card_published"), 0) == 0

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    entries = [
        {"record_count": len(ndaa), "prohibited_vendor_count": n(ndaa, nd_prohibited),
         "fasc_unscreened_count": n(ndaa, nd_fasc)},
        {"record_count": len(bcms), "rto_rpo_breach_count": n(bcms, bc_breach),
         "immutable_backup_gap_count": n(bcms, bc_backup)},
        {"record_count": len(finops), "budget_overrun_count": n(finops, fo_over),
         "focus_v11_not_normalized_count": n(finops, fo_focus)},
        {"record_count": len(cyi), "mismatch_policies_count": n(cyi, cy_mismatch),
         "warranty_gap_count": n(cyi, cy_warranty)},
        {"record_count": len(ai), "shadow_ai_count": n(ai, ai_shadow),
         "model_card_gap_count": n(ai, ai_card)},
    ]
    present = [_table_present(t) for t in V13_TABLES]
    out = {}
    for i, key in enumerate(V13_ROLLUP_KEYS):
        e = dict(entries[i])
        e.update({"total": e["record_count"], "domain": V13_FRAMEWORKS[i], "framework": V13_FRAMEWORKS[i],
                  "table": V13_TABLES[i], "endpoint": V13_AUDITOR_ENDPOINTS[i],
                  "crosswalk_id": V13_CROSSWALK_IDS[i], "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    total = sum(e["record_count"] for e in entries)
    out.update({
        "v13_milestone": V13_MILESTONE,
        "cert_pack_version": "v13",
        "auditors_total": len(V13_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "total_v13_tracked_records": total,
        "v13_auditors_populated": sum(1 for e in entries if e["record_count"] > 0),
        "records_total": total,
        "prohibited_vendor_count": entries[0]["prohibited_vendor_count"],
        "rto_rpo_breach_count": entries[1]["rto_rpo_breach_count"],
        "budget_overrun_count": entries[2]["budget_overrun_count"],
        "mismatch_policies_count": entries[3]["mismatch_policies_count"],
        "shadow_ai_count": entries[4]["shadow_ai_count"],
        "v13_auditor_endpoints": list(V13_AUDITOR_ENDPOINTS),
        "v13_crosswalk_ids": list(V13_CROSSWALK_IDS),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": "400 Combined Posture Domains & Pillars (300 Server + 100 Network)",
    })
    return out


V14_MILESTONE = "16.5.0-beta.1"

V14_TABLES = (
    "k_tprm_vendor_risk_assessments", "k_esg_csrd_it_facilities", "k_sam_license_entitlements",
    "k_ma_cyber_diligence_targets", "k_legal_hold_matters", "k_iam_jml_access_reviews",
)
V14_ROLLUP_KEYS = (
    "tprm_vendor_risk", "esg_csrd_it_carbon", "sam_license_defense",
    "ma_cyber_diligence", "legal_hold_worm", "iam_jml_access_review",
)
V14_AUDITOR_ENDPOINTS = [
    "GET /api/v1/contracts/tprm-sig-soc2-fourthparty-audit",
    "GET /api/v1/contracts/esg-csrd-it-carbon-pue-audit",
    "GET /api/v1/contracts/sam-license-audit-defense-audit",
    "GET /api/v1/contracts/ma-it-cyber-due-diligence-audit",
    "GET /api/v1/contracts/legal-hold-worm-retention-audit",
    "GET /api/v1/contracts/iam-jml-access-review-audit",
]
V14_CROSSWALK_IDS = [
    "Shared-Assessments-SIG-Lite-AICPA-SOC2-Type-II-Bridge",
    "EU-CSRD-ESRS-E1-ISO-30134-2-PUE",
    "ISO-IEC-19770-1-SAM-License-Audit-Defense",
    "NIST-CSF-2.0-GV.SC-MA-TSA-IT-Separation",
    "FRCP-Rule-37e-ESI-SEC-Rule-17a-4f-WORM",
    "NIST-SP-800-53-AC-2-ISO-27001-A5.18",
]
V14_FRAMEWORKS = (
    "TPRM SIG-Lite, SOC 2 Type II bridge letters & fourth-party concentration",
    "ESG / EU CSRD (ESRS E1) / ISSB IFRS S2 IT carbon, PUE & R2v3 e-waste",
    "SAM ISO/IEC 19770-1 mega-vendor license audit defense & true-up exposure",
    "M&A / divestiture IT & cyber due-diligence data room readiness",
    "Legal-hold preservation, spoliation risk & WORM retention",
    "Workforce IAM joiner-mover-leaver, orphaned accounts & privileged recertification",
)
_V14_TPRM_ELEVATED_TIERS = ("tier1_critical", "tier2_high")
_V14_SAM_CLUSTER_METRICS = ("per_core", "pvu_subcapacity")
_V14_ESG_PUE_TARGET = 1.40
_V14_ESG_ASSURANCE_MAX_DAYS = 365
_V14_MA_VDR_MIN_PCT = 90
_V14_IAM_RECERT_MAX_DAYS = 90
_V14_IAM_LEAVER_TARGET_HOURS = 24


def v14_enterprise_governance_rollups():
    """Live 15.6.0-16.5.0 enterprise governance and assurance rollups: TPRM SIG-Lite / SOC 2 / fourth-party vendor risk, ESG / CSRD IT carbon and PUE, SAM mega-vendor license audit defense, M&A IT and cyber due diligence, legal-hold WORM retention and workforce IAM joiner-mover-leaver access reviews. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero."""
    today = dt.datetime.now(dt.timezone.utc).date()
    tprm = _static_rows(
        "SELECT org_id, vendor_code, criticality_tier, soc2_type2_expiry_date, bridge_letter_valid, "
        "sig_lite_review_date, dpa_baa_executed, fourth_party_single_region_risk, open_critical_findings "
        "FROM k_tprm_vendor_risk_assessments"
    )
    esg = _static_rows(
        "SELECT org_id, facility_code, annual_pue, scope3_it_supply_tracked, ewaste_r2v3_certified, "
        "limited_assurance_date FROM k_esg_csrd_it_facilities"
    )
    sam = _static_rows(
        "SELECT org_id, entitlement_code, metric_type, entitled_units, deployed_units, unit_list_price_usd, "
        "virtualization_pinning_enforced, audit_clause_notice_active, trueup_renewal_date "
        "FROM k_sam_license_entitlements WHERE metric_type IS NOT NULL AND TRIM(metric_type) <> ''"
    )
    ma = _static_rows(
        "SELECT org_id, deal_code, ad_forest_trust_isolated, day1_soc_telemetry_ready, "
        "undisclosed_breach_indicators, data_room_evidence_pct FROM k_ma_cyber_diligence_targets"
    )
    lh = _static_rows(
        "SELECT org_id, matter_code, custodian_count, acknowledged_custodians, auto_delete_suspended, "
        "worm_immutable_lock_enabled, spoliation_alerts_open FROM k_legal_hold_matters"
    )
    iam = _static_rows(
        "SELECT org_id, system_code, leaver_deprovision_sla_hours, orphaned_active_accounts, "
        "sod_toxic_conflicts_open, last_priv_recert_date, breakglass_accounts_vaulted "
        "FROM k_iam_jml_access_reviews"
    )

    def tp_soc2_overdue(r):
        d = _date(r.get("soc2_type2_expiry_date"))
        return (d is None or d < today) and _flag(r.get("bridge_letter_valid"), 0) == 0

    def tp_fourth(r):
        return _flag(r.get("fourth_party_single_region_risk"), 0) == 1

    def tp_risk(r):
        return (_f(r.get("open_critical_findings")) > 0 or tp_soc2_overdue(r) or tp_fourth(r)
                or (_s(r.get("criticality_tier")) in _V14_TPRM_ELEVATED_TIERS
                    and _flag(r.get("dpa_baa_executed"), 0) == 0))

    def es_pue(r):
        return _f(r.get("annual_pue")) > _V14_ESG_PUE_TARGET

    def es_scope(r):
        d = _date(r.get("limited_assurance_date"))
        return (_flag(r.get("scope3_it_supply_tracked"), 0) == 0 or d is None
                or (today - d).days > _V14_ESG_ASSURANCE_MAX_DAYS)

    def es_ewaste(r):
        return _flag(r.get("ewaste_r2v3_certified"), 0) == 0

    def sa_exposure(r):
        over = max(0.0, _f(r.get("deployed_units")) - _f(r.get("entitled_units")))
        return over * max(0.0, _f(r.get("unit_list_price_usd")))

    def sa_noncompliant(r):
        renewal = _date(r.get("trueup_renewal_date"))
        metric = _s(r.get("metric_type"))
        return (_f(r.get("deployed_units")) > _f(r.get("entitled_units"))
                or _flag(r.get("audit_clause_notice_active"), 0) == 1
                or renewal is None or renewal < today
                or (metric in _V14_SAM_CLUSTER_METRICS
                    and _flag(r.get("virtualization_pinning_enforced"), 0) == 0))

    def ma_critical(r):
        return _f(r.get("undisclosed_breach_indicators")) > 0 or _flag(r.get("ad_forest_trust_isolated"), 0) == 0

    def ma_vdr(r):
        return _f(r.get("data_room_evidence_pct")) < _V14_MA_VDR_MIN_PCT

    def lh_active(r):
        return _flag(r.get("auto_delete_suspended"), 0) == 1

    def lh_spoliation(r):
        return _f(r.get("spoliation_alerts_open")) > 0 or _flag(r.get("auto_delete_suspended"), 0) == 0

    def lh_worm(r):
        return _flag(r.get("worm_immutable_lock_enabled"), 0) == 0

    def ia_stale(r):
        d = _date(r.get("last_priv_recert_date"))
        return d is None or (today - d).days > _V14_IAM_RECERT_MAX_DAYS

    def ia_breakglass(r):
        return _flag(r.get("breakglass_accounts_vaulted"), 0) == 0

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    entries = [
        {"record_count": len(tprm), "critical_high_risk_count": n(tprm, tp_risk),
         "overdue_soc2_count": n(tprm, tp_soc2_overdue),
         "fourth_party_concentration_count": n(tprm, tp_fourth),
         "open_critical_findings_total": int(sum(max(0.0, _f(r.get("open_critical_findings"))) for r in tprm))},
        {"record_count": len(esg), "high_pue_count": n(esg, es_pue),
         "unverified_scope123_count": n(esg, es_scope), "ewaste_r2v3_gap_count": n(esg, es_ewaste)},
        {"record_count": len(sam), "trueup_exposure_usd": round(sum(sa_exposure(r) for r in sam), 2),
         "noncompliant_entitlement_count": n(sam, sa_noncompliant),
         "active_audit_notice_count": n(sam, lambda r: _flag(r.get("audit_clause_notice_active"), 0) == 1)},
        {"record_count": len(ma), "unresolved_critical_cyber_count": n(ma, ma_critical),
         "data_room_readiness_gap_count": n(ma, ma_vdr),
         "day1_soc_telemetry_gap_count": n(ma, lambda r: _flag(r.get("day1_soc_telemetry_ready"), 0) == 0)},
        {"record_count": len(lh), "active_legal_hold_count": n(lh, lh_active),
         "spoliation_risk_count": n(lh, lh_spoliation), "worm_immutability_gap_count": n(lh, lh_worm)},
        {"record_count": len(iam),
         "orphaned_leaver_accounts": int(sum(max(0.0, _f(r.get("orphaned_active_accounts"))) for r in iam)),
         "stores_with_orphaned_accounts": n(iam, lambda r: _f(r.get("orphaned_active_accounts")) > 0),
         "stale_privileged_recert_count": n(iam, ia_stale),
         "breakglass_not_vaulted_count": n(iam, ia_breakglass)},
    ]
    gap_keys = (
        ("critical_high_risk_count",), ("high_pue_count", "unverified_scope123_count", "ewaste_r2v3_gap_count"),
        ("noncompliant_entitlement_count",), ("unresolved_critical_cyber_count", "data_room_readiness_gap_count"),
        ("spoliation_risk_count", "worm_immutability_gap_count"),
        ("stores_with_orphaned_accounts", "stale_privileged_recert_count", "breakglass_not_vaulted_count"),
    )
    present = [_table_present(t) for t in V14_TABLES]
    out = {}
    for i, key in enumerate(V14_ROLLUP_KEYS):
        e = dict(entries[i])
        e["gaps"] = sum(e[k] for k in gap_keys[i])
        e.update({"total": e["record_count"], "domain": V14_FRAMEWORKS[i], "framework": V14_FRAMEWORKS[i],
                  "table": V14_TABLES[i], "endpoint": V14_AUDITOR_ENDPOINTS[i],
                  "crosswalk_id": V14_CROSSWALK_IDS[i], "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    total = sum(e["record_count"] for e in entries)
    out.update({
        "v14_milestone": V14_MILESTONE,
        "cert_pack_version": "v14",
        "domains_audited": len(V14_ROLLUP_KEYS),
        "auditors_total": len(V14_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "total_records": total,
        "total_v14_tracked_records": total,
        "domains_with_data": sum(1 for e in entries if e["record_count"] > 0),
        "gaps_total": sum(out[k]["gaps"] for k in V14_ROLLUP_KEYS),
        "critical_high_risk_count": entries[0]["critical_high_risk_count"],
        "trueup_exposure_usd": entries[2]["trueup_exposure_usd"],
        "orphaned_leaver_accounts": entries[5]["orphaned_leaver_accounts"],
        "v14_auditor_endpoints": list(V14_AUDITOR_ENDPOINTS),
        "v14_crosswalk_ids": list(V14_CROSSWALK_IDS),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": "420+ Combined Posture Domains & Pillars (320+ Server + 100 Network)",
    })
    return out


V15_MILESTONE = "17.5.0-beta.1"

V15_TABLES = (
    "k_physical_facility_pe_sites", "k_insider_threat_program_units", "k_privacy_dsar_breach_programs",
    "k_vdp_pentest_programs", "k_itgc_change_cab_systems", "k_ssdf_slsa_release_pipelines",
    "k_dr_failover_rto_rpo_tiers",
)
V15_ROLLUP_KEYS = (
    "physical_facility_pe", "insider_threat_dlp", "privacy_dsar_breach", "vdp_pentest_sla",
    "itgc_change_cab", "ssdf_slsa_sbom", "dr_failover_rto_rpo",
)
V15_AUDITOR_ENDPOINTS = [
    "GET /api/v1/contracts/physical-facility-scif-pe-audit",
    "GET /api/v1/contracts/insider-threat-dlp-ueba-audit",
    "GET /api/v1/contracts/privacy-dsar-gdpr-cpra-breach-audit",
    "GET /api/v1/contracts/vdp-cvd-pentest-sla-audit",
    "GET /api/v1/contracts/itgc-change-cab-sod-audit",
    "GET /api/v1/contracts/ssdf-slsa-sbom-provenance-audit",
    "GET /api/v1/contracts/dr-failover-immutable-rto-rpo-audit",
]
V15_CROSSWALK_IDS = [
    "NIST-SP-800-53-PE-2-PE-3-PE-6",
    "NIST-SP-800-53-PM-12",
    "GDPR-Art-15-17-30-33-46",
    "CISA-BOD-20-01-VDP",
    "SOX-404-ITGC-Change",
    "NIST-SP-800-218-SSDF",
    "NIST-SP-800-34-CP",
]
V15_FRAMEWORKS = (
    "Physical facility / SCIF & classified-area access, visitor escort & CCTV retention (NIST PE, ICD 705)",
    "Insider threat program, privileged UEBA, DLP egress & dual-person integrity",
    "Data privacy DSAR, GDPR / CPRA / HIPAA 72h breach-notification SLA & cross-border SCC / TIA",
    "Vulnerability disclosure (CISA BOD 20-01, RFC 9116 security.txt) & external pentest SLA",
    "SOX 404 ITGC change management, CAB approval & segregation of duties",
    "NIST SSDF / SLSA provenance, artifact signing & CycloneDX / SPDX SBOM",
    "DR failover drills, immutable air-gapped vault & RTO / RPO SLA",
)
_V15_CCTV_MIN_DAYS = 90


def v15_enterprise_assurance_rollups():
    """Live 16.8.0-17.5.0 enterprise assurance rollups: physical facility / SCIF PE, insider threat DLP / UEBA, privacy DSAR and 72h breach notification, VDP / pentest SLA, SOX ITGC change / CAB / SoD, NIST SSDF / SLSA / SBOM provenance and DR failover immutable RTO / RPO. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero."""
    phy = _static_rows(
        "SELECT org_id, site_code, facility_class, badge_mfa_server_room, cctv_retention_days, "
        "visitor_escort_log_verified, open_tailgate_findings FROM k_physical_facility_pe_sites"
    )
    itp = _static_rows(
        "SELECT org_id, unit_code, program_tier, itso_designated, uam_ueba_active, dlp_usb_egress_blocked, "
        "dual_person_integrity, open_exfil_alerts FROM k_insider_threat_program_units"
    )
    prv = _static_rows(
        "SELECT org_id, program_code, jurisdiction_scope, overdue_dsar_count, scc_tia_signed, dpia_completed, "
        "open_regulator_inquiries FROM k_privacy_dsar_breach_programs"
    )
    vdp = _static_rows(
        "SELECT org_id, program_code, program_type, security_txt_rfc9116_valid, safe_harbor_published, "
        "overdue_crit_high_vulns, retest_verified FROM k_vdp_pentest_programs"
    )
    itgc = _static_rows(
        "SELECT org_id, system_code, audit_scope, dev_prod_sod_enforced, unapproved_prod_changes, "
        "emergency_retro_review_missing, signed_release_provenance FROM k_itgc_change_cab_systems"
    )
    ssdf = _static_rows(
        "SELECT org_id, pipeline_code, release_tier, sbom_cyclonedx_spdx_archived, slsa_level, "
        "artifact_signing_enforced, open_crit_high_sca_cves FROM k_ssdf_slsa_release_pipelines"
    )
    dr = _static_rows(
        "SELECT org_id, tier_code, criticality_tier, immutable_airgap_vault, target_rto_minutes, "
        "actual_rto_minutes, target_rpo_minutes, actual_rpo_minutes, open_drill_deficiencies "
        "FROM k_dr_failover_rto_rpo_tiers"
    )

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    def tot(rows, col):
        return int(sum(max(0.0, _f(r.get(col))) for r in rows))

    def off(col):
        return lambda r: _flag(r.get(col), 0) == 0

    def pos(col):
        return lambda r: _f(r.get(col)) > 0

    entries = [
        {"record_count": len(phy), "total_sites": len(phy),
         "open_tailgate_findings_total": tot(phy, "open_tailgate_findings"),
         "tailgate_gap_count": n(phy, pos("open_tailgate_findings")),
         "badge_mfa_gap_count": n(phy, off("badge_mfa_server_room")),
         "cctv_retention_gap_count": n(phy, lambda r: _f(r.get("cctv_retention_days")) < _V15_CCTV_MIN_DAYS),
         "visitor_escort_gap_count": n(phy, off("visitor_escort_log_verified"))},
        {"record_count": len(itp), "total_units": len(itp),
         "open_exfil_alerts": tot(itp, "open_exfil_alerts"),
         "units_with_open_exfil_alerts": n(itp, pos("open_exfil_alerts")),
         "uam_ueba_gap_count": n(itp, off("uam_ueba_active")),
         "dlp_egress_gap_count": n(itp, off("dlp_usb_egress_blocked")),
         "dual_person_integrity_gap_count": n(itp, off("dual_person_integrity"))},
        {"record_count": len(prv), "total_programs": len(prv),
         "overdue_dsars": tot(prv, "overdue_dsar_count"),
         "programs_with_overdue_dsars": n(prv, pos("overdue_dsar_count")),
         "open_regulator_inquiries": tot(prv, "open_regulator_inquiries"),
         "programs_with_open_regulator_inquiries": n(prv, pos("open_regulator_inquiries")),
         "scc_tia_gap_count": n(prv, off("scc_tia_signed")),
         "dpia_gap_count": n(prv, off("dpia_completed"))},
        {"record_count": len(vdp), "total_programs": len(vdp),
         "overdue_crit_high_vulns": tot(vdp, "overdue_crit_high_vulns"),
         "programs_with_overdue_crit_high_vulns": n(vdp, pos("overdue_crit_high_vulns")),
         "security_txt_gap_count": n(vdp, off("security_txt_rfc9116_valid")),
         "safe_harbor_gap_count": n(vdp, off("safe_harbor_published"))},
        {"record_count": len(itgc), "total_systems": len(itgc),
         "unapproved_prod_changes": tot(itgc, "unapproved_prod_changes"),
         "systems_with_unapproved_prod_changes": n(itgc, pos("unapproved_prod_changes")),
         "sod_gap_count": n(itgc, off("dev_prod_sod_enforced")),
         "emergency_retro_review_gap_count": n(itgc, pos("emergency_retro_review_missing"))},
        {"record_count": len(ssdf), "total_pipelines": len(ssdf),
         "open_crit_high_sca_cves": tot(ssdf, "open_crit_high_sca_cves"),
         "pipelines_with_open_crit_high_sca_cves": n(ssdf, pos("open_crit_high_sca_cves")),
         "signing_gap_count": n(ssdf, off("artifact_signing_enforced")),
         "sbom_gap_count": n(ssdf, off("sbom_cyclonedx_spdx_archived"))},
        {"record_count": len(dr), "total_tiers": len(dr),
         "rto_sla_breach_count": n(dr, lambda r: _f(r.get("actual_rto_minutes")) > _f(r.get("target_rto_minutes"))),
         "rpo_sla_breach_count": n(dr, lambda r: _f(r.get("actual_rpo_minutes")) > _f(r.get("target_rpo_minutes"))),
         "immutable_vault_gap_count": n(dr, off("immutable_airgap_vault")),
         "open_drill_deficiencies_total": tot(dr, "open_drill_deficiencies")},
    ]
    gap_keys = (
        ("tailgate_gap_count", "badge_mfa_gap_count", "cctv_retention_gap_count"),
        ("units_with_open_exfil_alerts", "uam_ueba_gap_count", "dlp_egress_gap_count"),
        ("programs_with_overdue_dsars", "programs_with_open_regulator_inquiries", "scc_tia_gap_count"),
        ("programs_with_overdue_crit_high_vulns", "security_txt_gap_count", "safe_harbor_gap_count"),
        ("systems_with_unapproved_prod_changes", "sod_gap_count"),
        ("pipelines_with_open_crit_high_sca_cves", "signing_gap_count", "sbom_gap_count"),
        ("rto_sla_breach_count", "rpo_sla_breach_count", "immutable_vault_gap_count"),
    )
    present = [_table_present(t) for t in V15_TABLES]
    out = {}
    for i, key in enumerate(V15_ROLLUP_KEYS):
        e = dict(entries[i])
        e["gaps"] = sum(e[k] for k in gap_keys[i])
        e.update({"total": e["record_count"], "domain": V15_FRAMEWORKS[i], "framework": V15_FRAMEWORKS[i],
                  "table": V15_TABLES[i], "endpoint": V15_AUDITOR_ENDPOINTS[i],
                  "crosswalk_id": V15_CROSSWALK_IDS[i], "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    total = sum(e["record_count"] for e in entries)
    out.update({
        "v15_milestone": V15_MILESTONE,
        "cert_pack_version": "v15",
        "domains_audited": len(V15_ROLLUP_KEYS),
        "auditors_total": len(V15_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "total_records": total,
        "total_v15_tracked_records": total,
        "domains_with_data": sum(1 for e in entries if e["record_count"] > 0),
        "gaps_total": sum(out[k]["gaps"] for k in V15_ROLLUP_KEYS),
        "open_exfil_alerts": entries[1]["open_exfil_alerts"],
        "overdue_dsars": entries[2]["overdue_dsars"],
        "overdue_crit_high_vulns": entries[3]["overdue_crit_high_vulns"],
        "unapproved_prod_changes": entries[4]["unapproved_prod_changes"],
        "open_crit_high_sca_cves": entries[5]["open_crit_high_sca_cves"],
        "v15_auditor_endpoints": list(V15_AUDITOR_ENDPOINTS),
        "v15_crosswalk_ids": list(V15_CROSSWALK_IDS),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": "470+ Combined Posture Domains & Pillars (370+ Server + 100 Network)",
    })
    return out


V16_MILESTONE = "18.5.0-beta.1"
V16_TABLES = (
    "k_cloud_iam_federation_accounts", "k_pki_kms_hsm_keystores", "k_soc_siem_m2131_programs",
    "k_zta_cisa_ztmm_enclaves", "k_ot_ics_iec62443_zones", "k_api_security_owasp_gateways",
)
V16_ROLLUP_KEYS = (
    "cloud_iam_oidc", "pki_kms_hsm_pqc", "soc_siem_m2131", "zta_cisa_ztmm",
    "ot_ics_iec62443", "api_security_owasp",
)
V16_AUDITOR_ENDPOINTS = [
    "GET /api/v1/contracts/cloud-iam-root-mfa-oidc-audit",
    "GET /api/v1/contracts/pki-kms-hsm-pqc-agility-audit",
    "GET /api/v1/contracts/soc-siem-omb-m2131-log-audit",
    "GET /api/v1/contracts/zta-cisa-ztmm-dod-m2209-audit",
    "GET /api/v1/contracts/ot-ics-nerc-cip-iec62443-audit",
    "GET /api/v1/contracts/api-security-owasp-shadow-oauth-audit",
]
V16_CROSSWALK_IDS = [
    "CIS-Cloud-IAM-Benchmarks",
    "NIST-SP-800-57-KeyMgmt",
    "OMB-M-21-31-Logging",
    "CISA-ZTMM-v2.0",
    "IEC-62443-Zones-Conduits",
    "OWASP-API-Top-10-2023",
]
V16_FRAMEWORKS = (
    "Multi-cloud IAM root hardware MFA, stale static access keys & OIDC workload federation (CIS Cloud IAM, NIST IA-2 / AC-6)",
    "PKI / KMS / HSM FIPS 140-3 backing, key rotation & post-quantum cryptography roadmap (NIST SP 800-57, OMB M-23-02)",
    "SOC MTTD / MTTR, SIEM log retention & SOAR governance (OMB M-21-31 EL1-EL3)",
    "Zero Trust Architecture maturity, phishing-resistant MFA & microsegmentation (CISA ZTMM v2.0, DoD ZT FY27, OMB M-22-09)",
    "OT / ICS Purdue-model segmentation, NERC CIP, IEC 62443 & safety-instrumented system isolation (NIST SP 800-82r3)",
    "API security, shadow-API inventory, OAuth2 / mTLS & rate limiting (OWASP API Security Top 10 2023)",
)
_V16_SOC_ACTIVE_MIN_MONTHS = 12
_V16_SOC_COLD_MIN_MONTHS = 18
_V16_ZTA_MFA_MIN_PCT = 90.0
_V16_ZTA_MICROSEG_MIN_PCT = 50.0
_V16_ZTA_DOD_FY27_MIN_PCT = 60.0


def v16_modern_cloud_zt_ot_api_rollups():
    """Live 17.6.0-18.5.0 modern cloud, zero-trust, OT and API assurance rollups: multi-cloud IAM root MFA / OIDC federation, PKI / KMS / HSM / PQC agility, SOC / SIEM OMB M-21-31 logging, ZTA CISA ZTMM v2.0 enclaves, OT / ICS IEC 62443 zones and OWASP API security gateways. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero."""
    iam = _static_rows(
        "SELECT org_id, account_code, cloud_provider, root_hw_mfa_no_keys, stale_static_keys_count, "
        "oidc_workload_federation, cross_acct_trust_scoped, wildcard_admin_policies_count, immutable_audit_trail "
        "FROM k_cloud_iam_federation_accounts"
    )
    pki = _static_rows(
        "SELECT org_id, keystore_code, keystore_class, hsm_fips_backed, weak_crypto_keys_count, "
        "auto_rotation_enforced, overdue_rotation_keys_count, quorum_key_ceremony, pqc_roadmap_filed "
        "FROM k_pki_kms_hsm_keystores"
    )
    soc = _static_rows(
        "SELECT org_id, program_code, m2131_target_tier, m2131_achieved_tier, active_retention_months, "
        "cold_retention_months, tamper_evident_signing, soc_24x7_staffed, mttd_target_minutes, mttd_actual_minutes, "
        "mttr_target_minutes, mttr_actual_minutes, open_crit_unacknowledged FROM k_soc_siem_m2131_programs"
    )
    zta = _static_rows(
        "SELECT org_id, enclave_code, phishing_resistant_mfa_pct, device_edr_attestation_pct, "
        "east_west_microseg_pct, tls13_mtls_enforced, data_at_rest_encrypted_pct, token_max_ttl_minutes, "
        "dod_fy27_target_pct, open_implicit_trust_exceptions FROM k_zta_cisa_ztmm_enclaves"
    )
    ot = _static_rows(
        "SELECT org_id, zone_code, purdue_level, iec62443_target_sl, iec62443_achieved_sl, esp_dmz_enforced, "
        "data_diode_unidirectional, sis_physically_isolated, vendor_remote_mfa_recorded, ot_passive_ids_enabled, "
        "unpatched_kev_ot_assets FROM k_ot_ics_iec62443_zones"
    )
    api = _static_rows(
        "SELECT org_id, gateway_code, exposure_tier, openapi_registered_pct, shadow_zombie_endpoints, "
        "unauthenticated_sensitive_endpoints, oauth2_mtls_enforced, rate_limit_waf_enforced, "
        "schema_validation_blocking, open_crit_high_api_findings FROM k_api_security_owasp_gateways"
    )

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    def tot(rows, col):
        return int(sum(max(0.0, _f(r.get(col))) for r in rows))

    def off(col):
        return lambda r: _flag(r.get(col), 0) == 0

    def pos(col):
        return lambda r: _f(r.get(col)) > 0

    def sla_miss(actual, target):
        return lambda r: _f(r.get(target)) > 0 and _f(r.get(actual)) > _f(r.get(target))

    entries = [
        {"record_count": len(iam), "total_accounts": len(iam),
         "root_mfa_gap_count": n(iam, off("root_hw_mfa_no_keys")),
         "stale_static_keys_total": tot(iam, "stale_static_keys_count"),
         "static_key_gap_count": n(iam, pos("stale_static_keys_count")),
         "oidc_federation_gap_count": n(iam, off("oidc_workload_federation")),
         "cross_account_trust_gap_count": n(iam, off("cross_acct_trust_scoped")),
         "wildcard_admin_policies_total": tot(iam, "wildcard_admin_policies_count"),
         "wildcard_admin_gap_count": n(iam, pos("wildcard_admin_policies_count")),
         "immutable_audit_trail_gap_count": n(iam, off("immutable_audit_trail"))},
        {"record_count": len(pki), "total_keystores": len(pki),
         "fips_hsm_gap_count": n(pki, off("hsm_fips_backed")),
         "rotation_gap_count": n(pki, lambda r: _flag(r.get("auto_rotation_enforced"), 0) == 0
                                 or _f(r.get("overdue_rotation_keys_count")) > 0),
         "auto_rotation_gap_count": n(pki, off("auto_rotation_enforced")),
         "overdue_rotation_keys_total": tot(pki, "overdue_rotation_keys_count"),
         "keystores_with_overdue_rotation": n(pki, pos("overdue_rotation_keys_count")),
         "pqc_plan_gap_count": n(pki, off("pqc_roadmap_filed")),
         "weak_crypto_keys_total": tot(pki, "weak_crypto_keys_count"),
         "quorum_ceremony_gap_count": n(pki, off("quorum_key_ceremony"))},
        {"record_count": len(soc), "total_programs": len(soc),
         "retention_gap_count": n(soc, lambda r: _f(r.get("active_retention_months")) < _V16_SOC_ACTIVE_MIN_MONTHS
                                  or _f(r.get("cold_retention_months")) < _V16_SOC_COLD_MIN_MONTHS),
         "mttd_gap_count": n(soc, sla_miss("mttd_actual_minutes", "mttd_target_minutes")),
         "mttr_gap_count": n(soc, sla_miss("mttr_actual_minutes", "mttr_target_minutes")),
         "unacknowledged_crit_total": tot(soc, "open_crit_unacknowledged"),
         "unacknowledged_crit_gap_count": n(soc, pos("open_crit_unacknowledged")),
         "tamper_evident_gap_count": n(soc, off("tamper_evident_signing")),
         "soc_24x7_gap_count": n(soc, off("soc_24x7_staffed"))},
        {"record_count": len(zta), "total_enclaves": len(zta),
         "phishing_mfa_gap_count": n(zta, lambda r: _f(r.get("phishing_resistant_mfa_pct")) < _V16_ZTA_MFA_MIN_PCT),
         "microseg_gap_count": n(zta, lambda r: _f(r.get("east_west_microseg_pct")) < _V16_ZTA_MICROSEG_MIN_PCT),
         "dod_fy27_at_risk_count": n(zta, lambda r: _f(r.get("dod_fy27_target_pct")) < _V16_ZTA_DOD_FY27_MIN_PCT),
         "tls13_mtls_gap_count": n(zta, off("tls13_mtls_enforced")),
         "open_implicit_trust_exceptions_total": tot(zta, "open_implicit_trust_exceptions")},
        {"record_count": len(ot), "total_zones": len(ot),
         "esp_dmz_gap_count": n(ot, off("esp_dmz_enforced")),
         "sis_isolation_gap_count": n(ot, off("sis_physically_isolated")),
         "unpatched_kev_ot_assets_total": tot(ot, "unpatched_kev_ot_assets"),
         "kev_gap_count": n(ot, pos("unpatched_kev_ot_assets")),
         "vendor_remote_mfa_gap_count": n(ot, off("vendor_remote_mfa_recorded")),
         "ot_passive_ids_gap_count": n(ot, off("ot_passive_ids_enabled"))},
        {"record_count": len(api), "total_gateways": len(api),
         "shadow_zombie_endpoints_total": tot(api, "shadow_zombie_endpoints"),
         "shadow_api_gap_count": n(api, pos("shadow_zombie_endpoints")),
         "oauth_mtls_gap_count": n(api, off("oauth2_mtls_enforced")),
         "rate_limit_gap_count": n(api, off("rate_limit_waf_enforced")),
         "unauthenticated_sensitive_endpoints_total": tot(api, "unauthenticated_sensitive_endpoints"),
         "open_crit_high_api_findings_total": tot(api, "open_crit_high_api_findings"),
         "schema_validation_gap_count": n(api, off("schema_validation_blocking"))},
    ]
    gap_keys = (
        ("root_mfa_gap_count", "static_key_gap_count", "oidc_federation_gap_count"),
        ("fips_hsm_gap_count", "rotation_gap_count", "pqc_plan_gap_count"),
        ("retention_gap_count", "mttd_gap_count", "mttr_gap_count", "unacknowledged_crit_gap_count"),
        ("phishing_mfa_gap_count", "microseg_gap_count", "dod_fy27_at_risk_count"),
        ("esp_dmz_gap_count", "sis_isolation_gap_count", "kev_gap_count"),
        ("shadow_api_gap_count", "oauth_mtls_gap_count", "rate_limit_gap_count"),
    )
    present = [_table_present(t) for t in V16_TABLES]
    out = {}
    for i, key in enumerate(V16_ROLLUP_KEYS):
        e = dict(entries[i])
        e["gaps"] = sum(e[k] for k in gap_keys[i])
        e.update({"total": e["record_count"], "domain": V16_FRAMEWORKS[i], "framework": V16_FRAMEWORKS[i],
                  "table": V16_TABLES[i], "endpoint": V16_AUDITOR_ENDPOINTS[i],
                  "crosswalk_id": V16_CROSSWALK_IDS[i], "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    total = sum(e["record_count"] for e in entries)
    out.update({
        "v16_milestone": V16_MILESTONE,
        "cert_pack_version": "v16",
        "domains_audited": len(V16_ROLLUP_KEYS),
        "auditors_total": len(V16_ROLLUP_KEYS),
        "tables_present_count": sum(1 for p in present if p),
        "total_records": total,
        "total_v16_tracked_records": total,
        "domains_with_data": sum(1 for e in entries if e["record_count"] > 0),
        "gaps_total": sum(out[k]["gaps"] for k in V16_ROLLUP_KEYS),
        "stale_static_keys_total": entries[0]["stale_static_keys_total"],
        "overdue_rotation_keys_total": entries[1]["overdue_rotation_keys_total"],
        "unacknowledged_crit_total": entries[2]["unacknowledged_crit_total"],
        "unpatched_kev_ot_assets_total": entries[4]["unpatched_kev_ot_assets_total"],
        "shadow_zombie_endpoints_total": entries[5]["shadow_zombie_endpoints_total"],
        "v16_auditor_endpoints": list(V16_AUDITOR_ENDPOINTS),
        "v16_crosswalk_ids": list(V16_CROSSWALK_IDS),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": "540+ Combined Posture Domains & Pillars (440+ Server + 100 Network)",
    })
    return out



V17_MILESTONE = "19.0.0-beta.1"
V17_TABLES = (
    "k_email_dmarc_phishing_domains", "k_saas_sspm_tenants", "k_endpoint_edr_mdm_fleets",
    "k_nhi_secret_vault_domains", "k_sec_awareness_board_programs",
)
V17_ROLLUP_KEYS = (
    "email_dmarc_phishing", "saas_sspm_oauth", "endpoint_edr_mdm_fde",
    "nhi_secrets_vault", "sec_awareness_board_gov",
)
V17_AUDITOR_ENDPOINTS = [
    "GET /api/v1/contracts/email-dmarc-mtasts-phishing-sim-audit",
    "GET /api/v1/contracts/saas-sspm-oauth-shadow-sharing-audit",
    "GET /api/v1/contracts/endpoint-edr-mdm-fde-cis-audit",
    "GET /api/v1/contracts/nhi-secrets-vault-scanning-audit",
    "GET /api/v1/contracts/sec-awareness-training-board-gov-audit",
]
V17_CROSSWALK_IDS = [
    "CISA-BOD-18-01-Email-Security",
    "CIS-SaaS-Benchmarks-SSPM",
    "CIS-Benchmarks-Endpoint-Hardening",
    "OWASP-NHI-Top-10",
    "NIST-SP-800-53-AT-2-Awareness",
]
V17_FRAMEWORKS = (
    "Email authentication DMARC reject / SPF / DKIM / MTA-STS / DANE and phishing-simulation click rates (CISA BOD 18-01)",
    "SaaS security posture, SSO with MFA, SCIM deprovisioning, high-risk OAuth grants and public share links (CIS SaaS Benchmarks)",
    "Endpoint EDR, MDM enrollment, FIPS full-disk encryption, TPM 2.0 secure boot and CIS workstation hardening (NIST SP 800-53 CM-6 / SI-3)",
    "Non-human identity vault management, static secret age, orphaned NHIs, Git secret scanning and leaked-secret alerts (OWASP NHI Top 10)",
    "Security awareness training, role-based training, IR tabletop exercises and board cybersecurity governance (NIST SP 800-53 AT-2 / AT-3)",
)
V17_POSTURE_LANDMARK = "600+ Combined Posture Domains & Pillars (520+ Server + 100 Network)"
_V17_EMAIL_CLICK_TARGET_PCT = 4.0
_V17_SAAS_OAUTH_FAIL_GRANTS = 3
_V17_SAAS_SHARE_FAIL_LINKS = 5
_V17_ENDPOINT_EDR_FAIL_PCT = 95.0
_V17_ENDPOINT_FDE_FAIL_PCT = 97.0
_V17_ENDPOINT_CIS_TARGET_PCT = 90.0
_V17_NHI_VAULT_TARGET_PCT = 95.0
_V17_AWARENESS_FAIL_PCT = 85.0
_V17_AWARENESS_BOARD_MIN_BRIEFINGS = 2


def v17_workforce_endpoint_nhi_rollups():
    """Live 18.6.0-19.4.0 workforce, endpoint, SaaS and NHI assurance rollups: email DMARC / phishing simulation domains, SaaS SSPM / OAuth tenants, endpoint EDR / MDM / FDE fleets, NHI secret-vault domains and security awareness / board governance programs. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero."""
    email = _static_rows(
        "SELECT org_id, domain_code, domain_tier, dmarc_policy, dmarc_pct, spf_hardfail_enforced, dkim_2048_rotated, "
        "mtasts_enforcing, dane_tlsa_enabled, phishing_sim_click_rate_pct, repeat_clicker_training_pct, "
        "spoofed_lookalike_alerts_open, status FROM k_email_dmarc_phishing_domains"
    )
    saas = _static_rows(
        "SELECT org_id, tenant_code, app_tier, sso_mfa_enforced, scim_auto_deprov, high_risk_oauth_grants, "
        "public_anonymous_share_links, stale_admin_accounts, audit_log_siem_streaming, sspm_cis_pass_pct, status "
        "FROM k_saas_sspm_tenants"
    )
    endpoint = _static_rows(
        "SELECT org_id, fleet_code, fleet_tier, status, total_endpoints, edr_active_pct, edr_tamper_protection_enabled, "
        "mdm_enrolled_pct, fde_fips_encrypted_pct, tpm2_secure_boot_pct, cis_benchmark_pass_pct, local_admin_removed_pct, "
        "critical_os_patch_sla_met, stale_checkin_endpoints, usb_removable_media_blocked FROM k_endpoint_edr_mdm_fleets"
    )
    nhi = _static_rows(
        "SELECT org_id, domain_code, environment_tier, status, total_nhi_identities, vault_managed_pct, "
        "dynamic_short_ttl_pct, static_secrets_over_90d, orphan_unowned_nhi_count, overprivileged_wildcard_nhi_count, "
        "git_precommit_secret_scan_enabled, open_leaked_secret_alerts, vault_audit_siem_stream_enabled, "
        "auto_rotation_enabled FROM k_nhi_secret_vault_domains"
    )
    # The security awareness / board governance register ships with a later release; check sqlite_master first.
    awareness_present = _table_present("k_sec_awareness_board_programs")
    awareness = _static_rows(
        "SELECT org_id, program_code, regulatory_tier, status, headcount, annual_awareness_complete_pct, "
        "newhire_30d_complete_pct, role_based_dev_admin_pct, overdue_learners_count, board_briefings_last_12m, "
        "sec_materiality_playbook_tested, ciso_board_charter_current FROM k_sec_awareness_board_programs"
    ) if awareness_present else []

    def n(rows, fn):
        return sum(1 for r in rows if fn(r))

    def tot(rows, col):
        return int(sum(max(0.0, _f(r.get(col))) for r in rows))

    def off(col):
        return lambda r: _flag(r.get(col), 0) == 0

    def pos(col):
        return lambda r: _f(r.get(col)) > 0

    def policy(value):
        return lambda r: str(r.get("dmarc_policy") or "none").strip().lower() == value

    entries = [
        {"record_count": len(email), "total_domains": len(email),
         "dmarc_reject_count": n(email, policy("reject")),
         "dmarc_quarantine_count": n(email, policy("quarantine")),
         "dmarc_none_count": n(email, lambda r: str(r.get("dmarc_policy") or "none").strip().lower() not in ("reject", "quarantine")),
         "dmarc_reject_gap_count": n(email, lambda r: not policy("reject")(r)),
         "spf_hardfail_gap_count": n(email, off("spf_hardfail_enforced")),
         "dkim_rotation_gap_count": n(email, off("dkim_2048_rotated")),
         "mtasts_gap_count": n(email, off("mtasts_enforcing")),
         "dane_tlsa_gap_count": n(email, off("dane_tlsa_enabled")),
         "phishing_click_gap_count": n(email, lambda r: _f(r.get("phishing_sim_click_rate_pct")) > _V17_EMAIL_CLICK_TARGET_PCT),
         "lookalike_alerts_open_total": tot(email, "spoofed_lookalike_alerts_open")},
        {"record_count": len(saas), "total_tenants": len(saas),
         "sso_mfa_gap_count": n(saas, off("sso_mfa_enforced")),
         "scim_deprov_gap_count": n(saas, off("scim_auto_deprov")),
         "high_risk_oauth_grants_total": tot(saas, "high_risk_oauth_grants"),
         "oauth_risk_gap_count": n(saas, lambda r: _f(r.get("high_risk_oauth_grants")) >= _V17_SAAS_OAUTH_FAIL_GRANTS),
         "public_share_links_total": tot(saas, "public_anonymous_share_links"),
         "public_share_gap_count": n(saas, lambda r: _f(r.get("public_anonymous_share_links")) >= _V17_SAAS_SHARE_FAIL_LINKS),
         "stale_admin_accounts_total": tot(saas, "stale_admin_accounts"),
         "siem_streaming_gap_count": n(saas, off("audit_log_siem_streaming"))},
        {"record_count": len(endpoint), "total_fleets": len(endpoint),
         "total_endpoints": tot(endpoint, "total_endpoints"),
         "edr_gap_count": n(endpoint, lambda r: _f(r.get("edr_active_pct")) < _V17_ENDPOINT_EDR_FAIL_PCT
                            or _flag(r.get("edr_tamper_protection_enabled"), 0) == 0),
         "mdm_gap_count": n(endpoint, lambda r: _f(r.get("mdm_enrolled_pct")) < _V17_ENDPOINT_EDR_FAIL_PCT),
         "fde_gap_count": n(endpoint, lambda r: _f(r.get("fde_fips_encrypted_pct")) < _V17_ENDPOINT_FDE_FAIL_PCT),
         "cis_gap_count": n(endpoint, lambda r: _f(r.get("cis_benchmark_pass_pct")) < _V17_ENDPOINT_CIS_TARGET_PCT),
         "patch_sla_gap_count": n(endpoint, off("critical_os_patch_sla_met")),
         "stale_checkin_endpoints_total": tot(endpoint, "stale_checkin_endpoints")},
        {"record_count": len(nhi), "total_domains": len(nhi),
         "total_nhi_identities": tot(nhi, "total_nhi_identities"),
         "vault_managed_gap_count": n(nhi, lambda r: _f(r.get("vault_managed_pct")) < _V17_NHI_VAULT_TARGET_PCT),
         "static_secrets_over_90d_total": tot(nhi, "static_secrets_over_90d"),
         "orphan_unowned_nhi_total": tot(nhi, "orphan_unowned_nhi_count"),
         "overprivileged_wildcard_nhi_total": tot(nhi, "overprivileged_wildcard_nhi_count"),
         "git_secret_scan_gap_count": n(nhi, off("git_precommit_secret_scan_enabled")),
         "open_leaked_secret_alerts_total": tot(nhi, "open_leaked_secret_alerts"),
         "leaked_secret_alert_gap_count": n(nhi, pos("open_leaked_secret_alerts"))},
        {"record_count": len(awareness), "total_programs": len(awareness),
         "total_headcount": tot(awareness, "headcount"),
         "annual_awareness_gap_count": n(awareness, lambda r: _f(r.get("annual_awareness_complete_pct")) < _V17_AWARENESS_FAIL_PCT),
         "overdue_learners_total": tot(awareness, "overdue_learners_count"),
         "board_briefing_gap_count": n(awareness, lambda r: _f(r.get("board_briefings_last_12m")) < _V17_AWARENESS_BOARD_MIN_BRIEFINGS),
         "ciso_board_charter_gap_count": n(awareness, off("ciso_board_charter_current"))},
    ]
    gap_keys = (
        ("dmarc_reject_gap_count", "spf_hardfail_gap_count", "dkim_rotation_gap_count", "mtasts_gap_count",
         "phishing_click_gap_count"),
        ("sso_mfa_gap_count", "scim_deprov_gap_count", "oauth_risk_gap_count", "public_share_gap_count"),
        ("edr_gap_count", "mdm_gap_count", "fde_gap_count", "cis_gap_count", "patch_sla_gap_count"),
        ("vault_managed_gap_count", "git_secret_scan_gap_count", "leaked_secret_alert_gap_count"),
        ("annual_awareness_gap_count", "board_briefing_gap_count", "ciso_board_charter_gap_count"),
    )
    present = [_table_present(t) for t in V17_TABLES]
    out = {}
    for i, key in enumerate(V17_ROLLUP_KEYS):
        e = dict(entries[i])
        e["gaps"] = sum(e[k] for k in gap_keys[i])
        e.update({"total": e["record_count"], "domain": V17_FRAMEWORKS[i], "framework": V17_FRAMEWORKS[i],
                  "table": V17_TABLES[i], "endpoint": V17_AUDITOR_ENDPOINTS[i],
                  "crosswalk_id": V17_CROSSWALK_IDS[i], "table_present": present[i]})
        out[key] = e
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    total = sum(e["record_count"] for e in entries)
    auditors_present = sum(1 for p in present if p)
    out["v17_summary"] = {
        "milestone": V17_MILESTONE,
        "cert_pack_version": "v17",
        "auditors_total": len(V17_ROLLUP_KEYS),
        "auditors_present": auditors_present,
        "total_records_tracked": total,
        "domains_with_data": sum(1 for e in entries if e["record_count"] > 0),
        "gaps_total": sum(out[k]["gaps"] for k in V17_ROLLUP_KEYS),
        "combined_posture_landmark": V17_POSTURE_LANDMARK,
    }
    out.update({
        "v17_milestone": V17_MILESTONE,
        "cert_pack_version": "v17",
        "domains_audited": len(V17_ROLLUP_KEYS),
        "auditors_total": len(V17_ROLLUP_KEYS),
        "auditors_present": auditors_present,
        "tables_present_count": auditors_present,
        "total_records": total,
        "total_v17_tracked_records": total,
        "domains_with_data": sum(1 for e in entries if e["record_count"] > 0),
        "gaps_total": sum(out[k]["gaps"] for k in V17_ROLLUP_KEYS),
        "dmarc_reject_count": entries[0]["dmarc_reject_count"],
        "total_endpoints": entries[2]["total_endpoints"],
        "total_nhi_identities": entries[3]["total_nhi_identities"],
        "open_leaked_secret_alerts_total": entries[3]["open_leaked_secret_alerts_total"],
        "v17_auditor_endpoints": list(V17_AUDITOR_ENDPOINTS),
        "v17_crosswalk_ids": list(V17_CROSSWALK_IDS),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": V17_POSTURE_LANDMARK,
    })
    return out


V18_MILESTONE = "20.5.0-beta.1"
V18_POSTURE_LANDMARK = "700+ Combined Posture Domains & Pillars (600+ Server + 100 Network)"
V18_ROLLUP_KEYS = (
    "data_residency_sovereign", "cloud_cspm_governance", "ransomware_cleanroom",
    "iot_edge_firmware", "cscrm_ndaa889_hardware",
)
V18_TABLES = (
    "k_data_residency_sovereign_zones", "k_cloud_cspm_accounts", "k_ransomware_cleanroom_vaults",
    "k_iot_edge_device_fleets", "k_cscrm_hardware_lots",
)
V18_AUDITOR_ENDPOINTS = (
    "GET /api/v1/contracts/data-residency-sovereign-cmek-audit",
    "GET /api/v1/contracts/cloud-cspm-imds-bucket-drift-audit",
    "GET /api/v1/contracts/ransomware-immutable-cleanroom-audit",
    "GET /api/v1/contracts/iot-edge-firmware-sb327-cra-audit",
    "GET /api/v1/contracts/cscrm-ndaa889-counterfeit-hw-audit",
)
V18_BUILDERS = (
    "build_data_residency_sovereign_cmek_audit",
    "build_cloud_cspm_imds_bucket_drift_audit",
    "build_ransomware_immutable_cleanroom_audit",
    "build_iot_edge_firmware_sb327_cra_audit",
    "build_cscrm_ndaa889_counterfeit_hw_audit",
)
V18_HEADINGS = (
    "Data Residency & Sovereign Cloud (ITAR / IL5 / CMEK-HYOK)",
    "Multi-Cloud CSPM Governance (CIS Benchmarks / IMDSv2 / Public Buckets / IaC Drift)",
    "Ransomware Resilience Clean-Room (3-2-1-1-0 Immutable WORM Vaults / AD Tier-0)",
    "IoT & Edge Firmware (NIST SP 800-213 / EU CRA / CA SB-327)",
    "C-SCRM Hardware Provenance (NDAA Section 889 / DFARS 252.246-7007 Counterfeit Prevention)",
)
V18_SEED_CODES = ("SOV-01..SOV-06", "CSP-01..CSP-06", "RNW-01..RNW-06", "IOT-01..IOT-06", "SCM-01..SCM-06")


def _v18_status(fail_count, warn_count):
    if fail_count:
        return "fail"
    if warn_count:
        return "warn"
    return "pass"


def v18_sovereign_cloud_resilience_cscrm_rollups():
    """Live 19.8.0-20.4.0 sovereign cloud, multi-cloud CSPM, ransomware clean-room, IoT / edge firmware and C-SCRM hardware provenance rollups. Each domain reuses the verdicts of its live auditor; a register that is not provisioned yet counts as zero and is never created here."""
    out = {}
    kc = None
    for i, key in enumerate(V18_ROLLUP_KEYS):
        present = _table_present(V18_TABLES[i])
        summ = {}
        if present:
            try:
                if kc is None:
                    from . import kcontracts as kc_mod
                    kc = kc_mod
                summ = (getattr(kc, V18_BUILDERS[i])() or {}).get("summary") or {}
            except Exception:
                summ = {}
        p = int(summ.get("pass_count") or 0)
        w = int(summ.get("warn_count") or 0)
        f = int(summ.get("fail_count") or 0)
        out[key] = {
            "heading": V18_HEADINGS[i],
            "domain": V18_HEADINGS[i],
            "endpoint": V18_AUDITOR_ENDPOINTS[i],
            "table": V18_TABLES[i],
            "demo_seed_codes": V18_SEED_CODES[i],
            "table_present": present,
            "total": p + w + f,
            "record_count": p + w + f,
            "pass_count": p,
            "warn_count": w,
            "fail_count": f,
            "overall_status": _v18_status(f, w),
        }
    total = sum(out[k]["total"] for k in V18_ROLLUP_KEYS)
    tp = sum(out[k]["pass_count"] for k in V18_ROLLUP_KEYS)
    tw = sum(out[k]["warn_count"] for k in V18_ROLLUP_KEYS)
    tf = sum(out[k]["fail_count"] for k in V18_ROLLUP_KEYS)
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out.update({
        "v18_milestone": V18_MILESTONE,
        "cert_pack_version": "v18",
        "total_auditors": len(V18_ROLLUP_KEYS),
        "auditors_present": sum(1 for k in V18_ROLLUP_KEYS if out[k]["table_present"]),
        "domains_with_data": sum(1 for k in V18_ROLLUP_KEYS if out[k]["total"] > 0),
        "total_records": total,
        "total_v18_tracked_records": total,
        "total_pass": tp,
        "total_warn": tw,
        "total_fail": tf,
        "overall_status": _v18_status(tf, tw),
        "v18_auditor_endpoints": list(V18_AUDITOR_ENDPOINTS),
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": V18_POSTURE_LANDMARK,
    })
    out["v18_summary"] = {
        "milestone": V18_MILESTONE,
        "cert_pack_version": "v18",
        "total_auditors": len(V18_ROLLUP_KEYS),
        "auditors_present": out["auditors_present"],
        "total_records": total,
        "total_pass": tp,
        "total_warn": tw,
        "total_fail": tf,
        "overall_status": out["overall_status"],
        "combined_posture_landmark": V18_POSTURE_LANDMARK,
    }
    return out


V19_MILESTONE = "21.5.0-beta.1"
V19_POSTURE_LANDMARK = "770+ Combined Posture Domains & Pillars (670+ Server + 100 Network)"
V19_ROLLUP_KEYS = (
    "genai_shadow_llm_dlp", "dora_ict_resilience", "fedramp_conmon_poam_3pao", "pci_dss_v4_cde",
    "hipaa_hitech_ephi", "iso27001_2022_isms", "soc2_type2_tsc",
)
V19_COMPLIANCE_CROSSWALK = (
    "NIST-AI-600-1", "EU-DORA-2022-2554", "NYDFS-500", "FEDRAMP-REV5-CONMON",
    "PCI-DSS-4.0.1", "HIPAA-45CFR164", "ISO-27001-2022", "AICPA-SOC2-TYPE2",
)
# One fixed SELECT per register (table names are never built at runtime). Reads go through db.q, so the
# tenant scope hook limits every row to the caller's organization.
V19_SQL = {
    "genai_shadow_llm_dlp": (
        "SELECT org_id, zero_data_retention_enforced, dlp_egress_redaction_enabled FROM k_genai_llm_deployments"
    ),
    "dora_ict_resilience": (
        "SELECT org_id, tlpt_tiber_completed, tlpt_open_critical_findings, ctpp_exit_strategy_tested "
        "FROM k_dora_ict_resilience_services"
    ),
    "fedramp_conmon_poam_3pao": (
        "SELECT org_id, overdue_high_poams, overdue_moderate_poams, overdue_low_poams FROM k_fedramp_conmon_packages "
        "WHERE TRIM(COALESCE(boundary_tier, '')) != ''"
    ),
    "pci_dss_v4_cde": (
        "SELECT org_id, asv_quarterly_scan_passed, asv_open_fail_findings, script_integrity_643_enforced "
        "FROM k_pci_v4_cde_enclaves"
    ),
    "hipaa_hitech_ephi": (
        "SELECT org_id, baa_executed_current, audit_logs_immutable_6yr FROM k_hipaa_ephi_systems"
    ),
    "iso27001_2022_isms": (
        "SELECT org_id, soa_signed_current, open_major_nonconformities FROM k_iso27001_isms_scopes"
    ),
    "soc2_type2_tsc": (
        "SELECT org_id, opinion_type, cuec_mapped_verified FROM k_soc2_type2_reports"
    ),
}
V19_TABLES = {
    "genai_shadow_llm_dlp": "k_genai_llm_deployments",
    "dora_ict_resilience": "k_dora_ict_resilience_services",
    "fedramp_conmon_poam_3pao": "k_fedramp_conmon_packages",
    "pci_dss_v4_cde": "k_pci_v4_cde_enclaves",
    "hipaa_hitech_ephi": "k_hipaa_ephi_systems",
    "iso27001_2022_isms": "k_iso27001_isms_scopes",
    "soc2_type2_tsc": "k_soc2_type2_reports",
}
V19_ENDPOINTS = {
    "genai_shadow_llm_dlp": "GET /api/v1/contracts/genai-shadow-llm-dlp-guardrail-audit",
    "dora_ict_resilience": "GET /api/v1/contracts/dora-tlpt-ict-resilience-audit",
    "fedramp_conmon_poam_3pao": "GET /api/v1/contracts/fedramp-conmon-poam-3pao-audit",
    "pci_dss_v4_cde": "GET /api/v1/contracts/pci-dss-v4-cde-asv-tokenization-audit",
    "hipaa_hitech_ephi": "GET /api/v1/contracts/hipaa-hitech-ephi-baa-breach-audit",
    "iso27001_2022_isms": "GET /api/v1/contracts/iso27001-2022-isms-soa-capa-audit",
    "soc2_type2_tsc": "GET /api/v1/contracts/soc2-type2-tsc-bridge-cuec-audit",
}
V19_HEADINGS = {
    "genai_shadow_llm_dlp": "Generative AI Shadow LLM, DLP & Guardrail Governance (NIST AI 600-1)",
    "dora_ict_resilience": "DORA ICT Resilience, TLPT / TIBER-EU & Third-Party Exit Strategy (EU DORA 2022/2554 / NYDFS 500)",
    "fedramp_conmon_poam_3pao": "FedRAMP High / DoD IL5 / CMMC L2 ConMon, POA&M SLA Aging & Annual 3PAO",
    "pci_dss_v4_cde": "PCI DSS v4.0.1 CDE, ASV Scanning & Tokenization",
    "hipaa_hitech_ephi": "HIPAA / HITECH ePHI, BAA & 60-Day Breach Notification",
    "iso27001_2022_isms": "ISO/IEC 27001:2022 ISMS, Statement of Applicability & CAPA",
    "soc2_type2_tsc": "SOC 2 Type II TSC, Bridge Letter & Subservice CUEC / CSOC",
}
V19_SEED_CODES = {
    "genai_shadow_llm_dlp": "LLM-01..LLM-06",
    "dora_ict_resilience": "DOR-01..DOR-06",
    "fedramp_conmon_poam_3pao": "CON-01..CON-06",
    "pci_dss_v4_cde": "PCI-01..PCI-06",
    "hipaa_hitech_ephi": "HIP-01..HIP-06",
    "iso27001_2022_isms": "ISO-01..ISO-06",
    "soc2_type2_tsc": "SOC-01..SOC-06",
}
V19_TOTAL_FIELDS = {
    "genai_shadow_llm_dlp": "total_deployments",
    "dora_ict_resilience": "total_services",
    "fedramp_conmon_poam_3pao": "total_packages",
    "pci_dss_v4_cde": "total_enclaves",
    "hipaa_hitech_ephi": "total_systems",
    "iso27001_2022_isms": "total_scopes",
    "soc2_type2_tsc": "total_reports",
}


def _v19_gaps(key, rows):
    """Gap tallies for one regulated-industry register."""
    off = lambda r, c: _flag(r.get(c), 0) == 0
    pos = lambda r, c: _f(r.get(c)) > 0
    if key == "genai_shadow_llm_dlp":
        return {
            "zdr_missing_count": sum(1 for r in rows if off(r, "zero_data_retention_enforced")),
            "dlp_missing_count": sum(1 for r in rows if off(r, "dlp_egress_redaction_enabled")),
        }
    if key == "dora_ict_resilience":
        return {
            "tlpt_overdue_or_missing_count": sum(
                1 for r in rows if off(r, "tlpt_tiber_completed") or pos(r, "tlpt_open_critical_findings")),
            "exit_plan_missing_count": sum(1 for r in rows if off(r, "ctpp_exit_strategy_tested")),
        }
    if key == "fedramp_conmon_poam_3pao":
        return {
            "overdue_poam_packages": sum(
                1 for r in rows if pos(r, "overdue_high_poams") or pos(r, "overdue_moderate_poams")
                or pos(r, "overdue_low_poams")),
        }
    if key == "pci_dss_v4_cde":
        return {
            "asv_unverified_count": sum(
                1 for r in rows if off(r, "asv_quarterly_scan_passed") or pos(r, "asv_open_fail_findings")),
            "script_integrity_missing_count": sum(1 for r in rows if off(r, "script_integrity_643_enforced")),
        }
    if key == "hipaa_hitech_ephi":
        return {
            "baa_missing_count": sum(1 for r in rows if off(r, "baa_executed_current")),
            "log_retention_gap_count": sum(1 for r in rows if off(r, "audit_logs_immutable_6yr")),
        }
    if key == "iso27001_2022_isms":
        return {
            "soa_unsigned_count": sum(1 for r in rows if off(r, "soa_signed_current")),
            "major_nc_scopes": sum(1 for r in rows if pos(r, "open_major_nonconformities")),
        }
    return {
        "non_unqualified_count": sum(
            1 for r in rows if str(r.get("opinion_type") or "").strip().lower() != "unqualified"),
        "cuec_unverified_count": sum(1 for r in rows if off(r, "cuec_mapped_verified")),
    }


def v19_regulated_compliance_assurance_rollups(org_id=None):
    """Live 19.8.0-20.5.0 regulated-industry assurance rollups for the caller's organization: generative AI shadow LLM / DLP guardrails, DORA ICT resilience and TLPT, FedRAMP ConMon / POA&M / 3PAO, PCI DSS v4.0.1 CDE, HIPAA / HITECH ePHI, ISO/IEC 27001:2022 ISMS and SOC 2 Type II TSC. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero and is never created here."""
    org_filter = None if org_id is None or org_id == "" else str(org_id).strip()
    out = {}
    for key in V19_ROLLUP_KEYS:
        present = _table_present(V19_TABLES[key])
        rows = _rows(V19_SQL[key]) if present else []
        if org_filter is not None:
            rows = [r for r in rows if str(r.get("org_id")).strip() == org_filter]
        gaps = _v19_gaps(key, rows)
        entry = {
            "heading": V19_HEADINGS[key],
            "domain": V19_HEADINGS[key],
            "endpoint": V19_ENDPOINTS[key],
            "table": V19_TABLES[key],
            "demo_seed_codes": V19_SEED_CODES[key],
            "table_present": present,
            V19_TOTAL_FIELDS[key]: len(rows),
            "total": len(rows),
            "record_count": len(rows),
        }
        entry.update(gaps)
        entry["gaps"] = sum(gaps.values())
        out[key] = entry
    total = sum(out[k]["total"] for k in V19_ROLLUP_KEYS)
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out.update({
        "v19_milestone": V19_MILESTONE,
        "cert_pack_version": "v19",
        "auditor_count": len(V19_ROLLUP_KEYS),
        "auditors_present": sum(1 for k in V19_ROLLUP_KEYS if out[k]["table_present"]),
        "domains_with_data": sum(1 for k in V19_ROLLUP_KEYS if out[k]["total"] > 0),
        "total_tracked_records": total,
        "total_v19_tracked_records": total,
        "gaps_total": sum(out[k]["gaps"] for k in V19_ROLLUP_KEYS),
        "compliance_crosswalk": list(V19_COMPLIANCE_CROSSWALK),
        "v19_auditor_endpoints": [V19_ENDPOINTS[k] for k in V19_ROLLUP_KEYS],
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": V19_POSTURE_LANDMARK,
    })
    out["v19_summary"] = {
        "milestone": V19_MILESTONE,
        "cert_pack_version": "v19",
        "auditor_count": len(V19_ROLLUP_KEYS),
        "auditors_present": out["auditors_present"],
        "total_tracked_records": total,
        "gaps_total": out["gaps_total"],
        "compliance_crosswalk": list(V19_COMPLIANCE_CROSSWALK),
        "combined_posture_landmark": V19_POSTURE_LANDMARK,
    }
    return out


V20_MILESTONE = "22.0.0-beta.1"
V20_POSTURE_LANDMARK = "847 Combined Posture Domains & Pillars (747 Server + 100 Network, Full 100% Server Schema Parity)"
V20_ROLLUP_KEYS = (
    "cmmc2_sprs_cui", "sox404_itgc_pcaob", "gdpr_ccpa_privacy", "ot_ics_iec62443_nerc_cip",
)
V20_COMPLIANCE_CROSSWALK = (
    "32-CFR-170-CMMC-2.0", "NIST-SP-800-171-R3", "SOX-SEC-404-ITGC", "PCAOB-AS-2201",
    "GDPR-ART30-35-46", "CCPA-CPRA-1798.105", "NIST-SP-800-82-R3", "IEC-62443-3-3", "NERC-CIP-005-010",
)
# One fixed SELECT per register (table names are never built at runtime). Rows are then limited to the
# caller's organization, and a register that is not provisioned yet counts as zero.
V20_SQL = {
    "cmmc2_sprs_cui": (
        "SELECT org_id, sprs_score, poam_180d_overdue_items FROM k_cmmc_cui_enclaves"
    ),
    "sox404_itgc_pcaob": (
        "SELECT org_id, sod_enforced, open_material_weaknesses FROM k_sox_itgc_financial_apps"
    ),
    "gdpr_ccpa_privacy": (
        "SELECT org_id, dsar_overdue_30d_count, scc_tia_transfer_valid FROM k_privacy_ropa_dsar_systems"
    ),
    "ot_ics_iec62443_nerc_cip": (
        "SELECT org_id, direct_internet_egress_paths, safety_sis_isolated FROM k_ot_ics_purdue_zones"
    ),
}
V20_TABLES = {
    "cmmc2_sprs_cui": "k_cmmc_cui_enclaves",
    "sox404_itgc_pcaob": "k_sox_itgc_financial_apps",
    "gdpr_ccpa_privacy": "k_privacy_ropa_dsar_systems",
    "ot_ics_iec62443_nerc_cip": "k_ot_ics_purdue_zones",
}
V20_ENDPOINTS = {
    "cmmc2_sprs_cui": "GET /api/v1/contracts/cmmc2-nist800171r3-sprs-cui-audit",
    "sox404_itgc_pcaob": "GET /api/v1/contracts/sox404-itgc-pcaob-sod-uar-audit",
    "gdpr_ccpa_privacy": "GET /api/v1/contracts/gdpr-ccpa-dsar-ropa-dpia-scc-audit",
    "ot_ics_iec62443_nerc_cip": "GET /api/v1/contracts/ot-ics-iec62443-nerc-cip-purdue-audit",
}
V20_HEADINGS = {
    "cmmc2_sprs_cui": "CMMC 2.0 / NIST SP 800-171 Rev. 3 SPRS Score, CUI Enclave & ESP (32 CFR 170)",
    "sox404_itgc_pcaob": "SOX 404 ITGC / PCAOB AS 2201 Change Management, UAR & Segregation of Duties",
    "gdpr_ccpa_privacy": "GDPR / CCPA-CPRA / US State Privacy DSAR, ROPA, DPIA & SCC",
    "ot_ics_iec62443_nerc_cip": "NIST SP 800-82 Rev. 3 / IEC 62443 / NERC CIP OT & ICS Purdue-Level Segmentation",
}
V20_SEED_CODES = {
    "cmmc2_sprs_cui": "CUI-01..CUI-06",
    "sox404_itgc_pcaob": "SOX-01..SOX-06",
    "gdpr_ccpa_privacy": "PRV-01..PRV-06",
    "ot_ics_iec62443_nerc_cip": "OTZ-01..OTZ-06",
}
V20_TOTAL_FIELDS = {
    "cmmc2_sprs_cui": "total_enclaves",
    "sox404_itgc_pcaob": "total_apps",
    "gdpr_ccpa_privacy": "total_systems",
    "ot_ics_iec62443_nerc_cip": "total_zones",
}
V20_GAP_FIELDS = {
    "cmmc2_sprs_cui": ("below_88_count", "poam_180d_overdue_enclaves"),
    "sox404_itgc_pcaob": ("sod_bypass_count", "material_weakness_apps"),
    "gdpr_ccpa_privacy": ("overdue_dsar_systems", "scc_invalid_count"),
    "ot_ics_iec62443_nerc_cip": ("internet_egress_zones", "sis_unisolated_count"),
}
V20_SPRS_FLOOR = 88


def _v20_gaps(key, rows):
    """Gap tallies for one defense, financial-reporting, privacy or OT / ICS register."""
    off = lambda r, c: _flag(r.get(c), 0) == 0
    pos = lambda r, c: _f(r.get(c)) > 0
    if key == "cmmc2_sprs_cui":
        return {
            "below_88_count": sum(1 for r in rows if _f(r.get("sprs_score")) < V20_SPRS_FLOOR),
            "poam_180d_overdue_enclaves": sum(1 for r in rows if pos(r, "poam_180d_overdue_items")),
        }
    if key == "sox404_itgc_pcaob":
        return {
            "sod_bypass_count": sum(1 for r in rows if off(r, "sod_enforced")),
            "material_weakness_apps": sum(1 for r in rows if pos(r, "open_material_weaknesses")),
        }
    if key == "gdpr_ccpa_privacy":
        return {
            "overdue_dsar_systems": sum(1 for r in rows if pos(r, "dsar_overdue_30d_count")),
            "scc_invalid_count": sum(1 for r in rows if off(r, "scc_tia_transfer_valid")),
        }
    return {
        "internet_egress_zones": sum(1 for r in rows if pos(r, "direct_internet_egress_paths")),
        "sis_unisolated_count": sum(1 for r in rows if off(r, "safety_sis_isolated")),
    }


def v20_defense_icfr_privacy_ot_rollups(org_id=None):
    """Live 21.6.0-22.0.0 defense, financial-reporting, privacy and OT / ICS rollups for the caller's organization: CMMC 2.0 / NIST SP 800-171 Rev. 3 SPRS and CUI enclaves, SOX 404 ITGC / PCAOB AS 2201, GDPR / CCPA-CPRA privacy DSAR / ROPA / DPIA / SCC, and NIST SP 800-82 Rev. 3 / IEC 62443 / NERC CIP OT & ICS Purdue zones. Each query is a fixed SELECT; a register that is not provisioned yet counts as zero and is never created here."""
    org_filter = None if org_id is None or org_id == "" else str(org_id).strip()
    out = {}
    for key in V20_ROLLUP_KEYS:
        present = _table_present(V20_TABLES[key])
        rows = _rows(V20_SQL[key]) if present else []
        if org_filter is not None:
            rows = [r for r in rows if str(r.get("org_id")).strip() == org_filter]
        gaps = _v20_gaps(key, rows)
        entry = {
            "heading": V20_HEADINGS[key],
            "domain": V20_HEADINGS[key],
            "endpoint": V20_ENDPOINTS[key],
            "table": V20_TABLES[key],
            "demo_seed_codes": V20_SEED_CODES[key],
            "table_present": present,
            V20_TOTAL_FIELDS[key]: len(rows),
            "total": len(rows),
            "record_count": len(rows),
        }
        entry.update(gaps)
        entry["gaps"] = sum(gaps.values())
        out[key] = entry
    total = sum(out[k]["total"] for k in V20_ROLLUP_KEYS)
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out.update({
        "v20_milestone": V20_MILESTONE,
        "cert_pack_version": "v20",
        "auditor_count": len(V20_ROLLUP_KEYS),
        "auditors_present": sum(1 for k in V20_ROLLUP_KEYS if out[k]["table_present"]),
        "domains_with_data": sum(1 for k in V20_ROLLUP_KEYS if out[k]["total"] > 0),
        "total_tracked_records": total,
        "total_v20_tracked_records": total,
        "gaps_total": sum(out[k]["gaps"] for k in V20_ROLLUP_KEYS),
        "compliance_crosswalk": list(V20_COMPLIANCE_CROSSWALK),
        "v20_auditor_endpoints": [V20_ENDPOINTS[k] for k in V20_ROLLUP_KEYS],
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
        "posture_scale_label": f"{net + srv} Combined Posture Domains & Pillars ({srv} Server + {net} Network)",
        "milestone_posture_target": V20_POSTURE_LANDMARK,
    })
    out["v20_summary"] = {
        "milestone": V20_MILESTONE,
        "cert_pack_version": "v20",
        "auditor_count": len(V20_ROLLUP_KEYS),
        "auditors_present": out["auditors_present"],
        "total_tracked_records": total,
        "gaps_total": out["gaps_total"],
        "compliance_crosswalk": list(V20_COMPLIANCE_CROSSWALK),
        "combined_posture_landmark": V20_POSTURE_LANDMARK,
    }
    return out


V21_MILESTONE = "22.5.0-beta.1"
V21_ROLLUP_KEYS = (
    "zero_trust_ztmm_domains", "ssdf_slsa_software_releases",
    "sec_cyber_disclosure_filings", "nist_csf2_function_profiles",
)
V21_TABLES = {
    "zero_trust_ztmm_domains": "k_zero_trust_ztmm_domains",
    "ssdf_slsa_software_releases": "k_ssdf_slsa_software_releases",
    "sec_cyber_disclosure_filings": "k_sec_cyber_disclosure_filings",
    "nist_csf2_function_profiles": "k_nist_csf2_function_profiles",
}
# One fixed COUNT per register (table names are never built at runtime), bound to the caller's
# organization as an INTEGER. A register that is not provisioned yet counts as zero.
V21_COUNT_SQL = {
    "zero_trust_ztmm_domains": "SELECT COUNT(*) AS n FROM k_zero_trust_ztmm_domains WHERE org_id = ?",
    "ssdf_slsa_software_releases": "SELECT COUNT(*) AS n FROM k_ssdf_slsa_software_releases WHERE org_id = ?",
    "sec_cyber_disclosure_filings": "SELECT COUNT(*) AS n FROM k_sec_cyber_disclosure_filings WHERE org_id = ?",
    "nist_csf2_function_profiles": "SELECT COUNT(*) AS n FROM k_nist_csf2_function_profiles WHERE org_id = ?",
}
V21_ALL_SQL = {
    "zero_trust_ztmm_domains": "SELECT COUNT(*) AS n FROM k_zero_trust_ztmm_domains",
    "ssdf_slsa_software_releases": "SELECT COUNT(*) AS n FROM k_ssdf_slsa_software_releases",
    "sec_cyber_disclosure_filings": "SELECT COUNT(*) AS n FROM k_sec_cyber_disclosure_filings",
    "nist_csf2_function_profiles": "SELECT COUNT(*) AS n FROM k_nist_csf2_function_profiles",
}
V21_ENDPOINTS = {
    "zero_trust_ztmm_domains": "/api/v1/contracts/zero-trust-nist800207-cisa-ztmm-audit",
    "ssdf_slsa_software_releases": "/api/v1/contracts/ssdf-slsa-cisa-attestation-sbom-audit",
    "sec_cyber_disclosure_filings": "/api/v1/contracts/sec-8k-item105-materiality-10k-governance-audit",
    "nist_csf2_function_profiles": "/api/v1/contracts/nist-csf2-six-function-tier-maturity-audit",
}


def _v21_org_int(org_id):
    """Return the caller organization as an int, None when no organization was supplied, or False when invalid."""
    if org_id is None or org_id == "":
        return None
    if isinstance(org_id, bool):
        return False
    try:
        return int(str(org_id).strip())
    except (TypeError, ValueError):
        return False


def v21_zta_ssdf_sec_rollups(org_id=None):
    """Live 22.1.0-22.5.0 Zero-Trust, software supply chain and SEC cyber disclosure rollups for the caller's organization: NIST SP 800-207 / CISA ZTMM v2.0 domains, NIST SP 800-218 SSDF / EO 14028 / SLSA software releases, SEC Form 8-K Item 1.05 and 10-K Item 1C cyber disclosure filings, and NIST CSF 2.0 function profiles. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    counts = {}
    present = {}
    for key in V21_ROLLUP_KEYS:
        present[key] = _table_present(V21_TABLES[key])
        n = 0
        if present[key] and org is not False:
            if org is None:
                rows = _rows(V21_ALL_SQL[key])
            else:
                rows = _rows(V21_COUNT_SQL[key], (org,))
            try:
                n = int(rows[0]["n"]) if rows else 0
            except (TypeError, ValueError, KeyError, IndexError):
                n = 0
        counts[key] = n
    total = sum(counts[k] for k in V21_ROLLUP_KEYS)
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out = dict(counts)
    out.update({
        "v21_milestone": V21_MILESTONE,
        "cert_pack_version": "v21",
        "org_id": org if isinstance(org, int) else None,
        "total_v21_records": total,
        "auditors_populated": sum(1 for k in V21_ROLLUP_KEYS if counts[k] > 0),
        "auditor_count": len(V21_ROLLUP_KEYS),
        "auditor_endpoints": [V21_ENDPOINTS[k] for k in V21_ROLLUP_KEYS],
        "tables_present": {k: present[k] for k in V21_ROLLUP_KEYS},
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
    })
    return out


V22_MILESTONE = "23.0.0-beta.1"
V22_ROLLUP_KEYS = (
    "cisa_kev_remediation_sla", "pqc_cnsa2_crypto_systems",
    "finops_focus_v11_governance", "cscrm_dfars7012_ndaa889_vendors",
)
V22_TABLES = {
    "cisa_kev_remediation_sla": "k_cisa_kev_remediation_sla",
    "pqc_cnsa2_crypto_systems": "k_pqc_cnsa2_crypto_systems",
    "finops_focus_v11_governance": "k_finops_focus_v11_governance",
    "cscrm_dfars7012_ndaa889_vendors": "k_cscrm_dfars7012_ndaa889_vendors",
}
# One fixed COUNT per register (table names are never built at runtime), bound to the caller's
# organization as an INTEGER. A register that is not provisioned yet counts as zero.
V22_COUNT_SQL = {
    "cisa_kev_remediation_sla": "SELECT COUNT(*) AS n FROM k_cisa_kev_remediation_sla WHERE org_id = ?",
    "pqc_cnsa2_crypto_systems": "SELECT COUNT(*) AS n FROM k_pqc_cnsa2_crypto_systems WHERE org_id = ?",
    "finops_focus_v11_governance": "SELECT COUNT(*) AS n FROM k_finops_focus_v11_governance WHERE org_id = ?",
    "cscrm_dfars7012_ndaa889_vendors": "SELECT COUNT(*) AS n FROM k_cscrm_dfars7012_ndaa889_vendors WHERE org_id = ?",
}
V22_ALL_SQL = {
    "cisa_kev_remediation_sla": "SELECT COUNT(*) AS n FROM k_cisa_kev_remediation_sla",
    "pqc_cnsa2_crypto_systems": "SELECT COUNT(*) AS n FROM k_pqc_cnsa2_crypto_systems",
    "finops_focus_v11_governance": "SELECT COUNT(*) AS n FROM k_finops_focus_v11_governance",
    "cscrm_dfars7012_ndaa889_vendors": "SELECT COUNT(*) AS n FROM k_cscrm_dfars7012_ndaa889_vendors",
}
V22_ENDPOINTS = {
    "cisa_kev_remediation_sla": "/api/v1/contracts/cisa-kev-bod2201-cve-sla-remediation-audit",
    "pqc_cnsa2_crypto_systems": "/api/v1/contracts/pqc-cnsa2-fips203-omb-m2302-crypto-audit",
    "finops_focus_v11_governance": "/api/v1/contracts/finops-focus-v11-commitment-waste-anomaly-audit",
    "cscrm_dfars7012_ndaa889_vendors": "/api/v1/contracts/dfars7012-ndaa889-fasc-cscrm-supply-chain-audit",
}


def v22_kev_pqc_finops_cscrm_rollups(org_id=None):
    """Live 22.6.0-23.0.0 CISA KEV, post-quantum, FinOps and supply-chain rollups for the caller's organization: CISA KEV / BOD 22-01 ransomware-linked CVE remediation SLA items, NSA CNSA 2.0 / NIST FIPS 203-204-205 / OMB M-23-02 post-quantum cryptographic systems, Cloud FinOps FOCUS v1.1 commitment and waste governance records, and DFARS 252.204-7012 / NDAA Section 889 / FASC C-SCRM subtier vendors. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    counts = {}
    present = {}
    for key in V22_ROLLUP_KEYS:
        present[key] = _table_present(V22_TABLES[key])
        n = 0
        if present[key] and org is not False:
            if org is None:
                rows = _rows(V22_ALL_SQL[key])
            else:
                rows = _rows(V22_COUNT_SQL[key], (org,))
            try:
                n = int(rows[0]["n"]) if rows else 0
            except (TypeError, ValueError, KeyError, IndexError):
                n = 0
        counts[key] = n
    total = sum(counts[k] for k in V22_ROLLUP_KEYS)
    net = _network_posture_domains()
    srv = _server_posture_pillars()
    out = dict(counts)
    out.update({
        "v22_milestone": V22_MILESTONE,
        "cert_pack_version": "v22",
        "org_id": org if isinstance(org, int) else None,
        "total_v22_records": total,
        "auditors_populated": sum(1 for k in V22_ROLLUP_KEYS if counts[k] > 0),
        "auditor_count": len(V22_ROLLUP_KEYS),
        "auditor_endpoints": [V22_ENDPOINTS[k] for k in V22_ROLLUP_KEYS],
        "tables_present": {k: present[k] for k in V22_ROLLUP_KEYS},
        "network_posture_domains": net,
        "server_posture_pillars": srv,
        "combined_posture_domains_and_pillars": net + srv,
    })
    return out



V23_MILESTONE = "23.5.0-beta.1"
V23_FRAMEWORKS_ADDED = [
    "Shipley Capture-to-Win / FAR Part 15 Proposal Gates",
    "FAR 52.216-7 / CAS 405 DCAA ICS & Indirect-Rate Pools",
    "31 CFR 800 CFIUS-FOCI & Enterprise M&A Cyber Diligence",
    "NIST AI RMF 1.0 / EU AI Act / OMB M-24-10 AI Governance",
]
# Fixed statements per register (table names are never built at runtime). Each entry is
# (scoped to the caller organization, whole register). A register that is not provisioned yet counts as zero.
V23_SQL = {
    "shipley_proposal_count": (
        "SELECT COUNT(*) AS n FROM k_govcon_shipley_proposal_gates WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_govcon_shipley_proposal_gates",
    ),
    "shipley_pipeline_tcv_usd": (
        "SELECT COALESCE(SUM(total_contract_value_usd), 0.0) AS n FROM k_govcon_shipley_proposal_gates WHERE org_id = ?",
        "SELECT COALESCE(SUM(total_contract_value_usd), 0.0) AS n FROM k_govcon_shipley_proposal_gates",
    ),
    "dcaa_rate_pool_count": (
        "SELECT COUNT(*) AS n FROM k_govcon_dcaa_indirect_rate_pools WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_govcon_dcaa_indirect_rate_pools",
    ),
    "dcaa_direct_cost_base_usd": (
        "SELECT COALESCE(SUM(direct_cost_base_usd), 0.0) AS n FROM k_govcon_dcaa_indirect_rate_pools WHERE org_id = ?",
        "SELECT COALESCE(SUM(direct_cost_base_usd), 0.0) AS n FROM k_govcon_dcaa_indirect_rate_pools",
    ),
    "ma_diligence_deal_count": (
        "SELECT COUNT(*) AS n FROM k_ma_cyber_due_diligence_deals WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_ma_cyber_due_diligence_deals",
    ),
    "ma_deal_value_usd": (
        "SELECT COALESCE(SUM(deal_value_usd), 0.0) AS n FROM k_ma_cyber_due_diligence_deals WHERE org_id = ?",
        "SELECT COALESCE(SUM(deal_value_usd), 0.0) AS n FROM k_ma_cyber_due_diligence_deals",
    ),
    "ai_governance_system_count": (
        "SELECT COUNT(*) AS n FROM k_ai_rmf_eu_ai_act_systems WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_ai_rmf_eu_ai_act_systems",
    ),
    "ai_monthly_inference_calls": (
        "SELECT COALESCE(SUM(monthly_inference_calls), 0) AS n FROM k_ai_rmf_eu_ai_act_systems WHERE org_id = ?",
        "SELECT COALESCE(SUM(monthly_inference_calls), 0) AS n FROM k_ai_rmf_eu_ai_act_systems",
    ),
}
V23_INT_KEYS = (
    "shipley_proposal_count", "dcaa_rate_pool_count", "ma_diligence_deal_count",
    "ai_governance_system_count", "ai_monthly_inference_calls",
)
V23_USD_KEYS = ("shipley_pipeline_tcv_usd", "dcaa_direct_cost_base_usd", "ma_deal_value_usd")


def _v23_value(key, org):
    """Run one fixed v23 rollup query; a missing register or any query error counts as zero."""
    if org is False:
        return 0
    try:
        scoped, whole = V23_SQL[key]
        rows = q(scoped, (org,)) if isinstance(org, int) else q(whole)
        rows = [dict(r) for r in rows]
        val = rows[0]["n"] if rows else 0
        if key in V23_INT_KEYS:
            return int(val or 0)
        return round(float(val or 0.0), 2)
    except Exception:
        return 0 if key in V23_INT_KEYS else 0.0


def v23_shipley_dcaa_ma_ai_rollups(org_id=None):
    """Live 23.5.0-beta.1 Ed25519-signed landmark rollups for the caller's organization: Shipley Capture-to-Win / FAR Part 15 proposal gates and pipeline contract value, FAR 52.216-7 / CAS 405 DCAA ICS indirect-rate pools and direct cost base, 31 CFR 800 CFIUS-FOCI enterprise M&A cyber due-diligence deals and deal value, and NIST AI RMF 1.0 / EU AI Act / OMB M-24-10 AI governance systems and monthly inference calls, beside the dynamic server, network and combined posture pillar counts. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    srv = _server_posture_pillars()
    net = _network_posture_domains()
    out = {
        "signed_landmark_version": V23_MILESTONE,
        "cert_pack_tier": "v23",
        "server_posture_pillars": srv,
        "network_posture_pillars": net,
        "combined_posture_pillars": srv + net,
    }
    for key in V23_SQL:
        out[key] = _v23_value(key, org)
    out["frameworks_added"] = list(V23_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out




V24_MILESTONE = "24.0.0-beta.1"
V24_FRAMEWORKS_ADDED = [
    "FAR 52.219-9 / eSRS Small Business Subcontracting & Flow-Downs",
    "FAR 42.15 CPARS / FAPIIS Past Performance & Cure-Notice Guard",
    "ANSI/EIA-748 & DFARS 252.234-7002 EVMS CPI/SPI & IBR Governance",
    "32 CFR Part 117 NISPOM FCL / DCSA SVA / DISS CV & ICD 705 SCIF",
]
# Fixed statements per register (table names are never built at runtime). Each entry is
# (scoped to the caller organization, whole register). A register that is not provisioned yet counts as zero.
V24_SQL = {
    "subcontracting_plan_count": (
        "SELECT COUNT(*) AS n FROM k_govcon_subcontracting_plans WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_govcon_subcontracting_plans",
    ),
    "subcontracting_total_dollars_usd": (
        "SELECT COALESCE(SUM(total_subcontract_dollars_usd), 0.0) AS n FROM k_govcon_subcontracting_plans WHERE org_id = ?",
        "SELECT COALESCE(SUM(total_subcontract_dollars_usd), 0.0) AS n FROM k_govcon_subcontracting_plans",
    ),
    "cpars_evaluation_count": (
        "SELECT COUNT(*) AS n FROM k_govcon_cpars_evaluations WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_govcon_cpars_evaluations",
    ),
    "cpars_contract_value_usd": (
        "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_cpars_evaluations WHERE org_id = ?",
        "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_cpars_evaluations",
    ),
    "evms_program_count": (
        "SELECT COUNT(*) AS n FROM k_govcon_evms_programs WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_govcon_evms_programs",
    ),
    "evms_total_bac_usd": (
        "SELECT COALESCE(SUM(bac_usd), 0.0) AS n FROM k_govcon_evms_programs WHERE org_id = ?",
        "SELECT COALESCE(SUM(bac_usd), 0.0) AS n FROM k_govcon_evms_programs",
    ),
    "nispom_facility_count": (
        "SELECT COUNT(*) AS n FROM k_govcon_nispom_facilities WHERE org_id = ?",
        "SELECT COUNT(*) AS n FROM k_govcon_nispom_facilities",
    ),
    "nispom_cleared_personnel": (
        "SELECT COALESCE(SUM(cleared_personnel_count), 0) AS n FROM k_govcon_nispom_facilities WHERE org_id = ?",
        "SELECT COALESCE(SUM(cleared_personnel_count), 0) AS n FROM k_govcon_nispom_facilities",
    ),
}
V24_INT_KEYS = (
    "subcontracting_plan_count", "cpars_evaluation_count", "evms_program_count",
    "nispom_facility_count", "nispom_cleared_personnel",
)
V24_USD_KEYS = ("subcontracting_total_dollars_usd", "cpars_contract_value_usd", "evms_total_bac_usd")


def _v24_value(key, org):
    """Run one fixed v24 rollup query; a missing register or any query error counts as zero."""
    if org is False:
        return 0
    try:
        scoped, whole = V24_SQL[key]
        rows = q(scoped, (org,)) if isinstance(org, int) else q(whole)
        rows = [dict(r) for r in rows]
        val = rows[0]["n"] if rows else 0
        if key in V24_INT_KEYS:
            return int(val or 0)
        return round(float(val or 0.0), 2)
    except Exception:
        return 0 if key in V24_INT_KEYS else 0.0


def v24_subcontracting_cpars_evms_nispom_rollups(org_id=None):
    """Live 24.0.0-beta.1 Ed25519-signed landmark rollups for the caller's organization: FAR 52.219-9 / eSRS small business subcontracting plans and subcontract dollars, FAR 42.15 CPARS / FAPIIS past performance evaluations and contract value, ANSI/EIA-748 & DFARS 252.234-7002 EVMS programs and budget at completion, and 32 CFR Part 117 NISPOM facilities and cleared personnel, beside the dynamic server, network and combined posture pillar counts. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    srv = _server_posture_pillars()
    net = _network_posture_domains()
    out = {
        "signed_landmark_version": V24_MILESTONE,
        "cert_pack_tier": "v24",
        "server_posture_pillars": srv,
        "network_posture_pillars": net,
        "combined_posture_pillars": srv + net,
    }
    for key in V24_SQL:
        out[key] = _v24_value(key, org)
    out["frameworks_added"] = list(V24_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out


V25_MILESTONE = "24.5.0-beta.1"
V25_FRAMEWORKS_ADDED = [
    "ITAR 22 CFR 120-130 / EAR 15 CFR 730-774 Export Control, DDTC Registration & TCP",
    "FAR 52.222-41 SCA / FAR 52.222-6 DBA Prevailing Wage & WH-347 Certified Payroll",
    "FAR 52.245-1 GFP / DFARS 252.211-7003 IUID & DCMA PMSA Property",
    "FAR 52.225-1 BAA / FAR 52.225-5 TAA / DFARS 252.225-7012 Berry Domestic Sourcing",
]
# Fixed statements per register (table names are never built at runtime). Each entry is
# (scoped to the caller organization, whole register, value kind). A register that is not provisioned yet counts as zero.
V25_SQL = {
    "export_control": {
        "total_programs": (
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs", "int"),
        "itar_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE UPPER(TRIM(regime)) = 'ITAR' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE UPPER(TRIM(regime)) = 'ITAR'", "int"),
        "ear_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE UPPER(TRIM(regime)) = 'EAR' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE UPPER(TRIM(regime)) = 'EAR'", "int"),
        "dual_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE UPPER(TRIM(regime)) = 'DUAL' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE UPPER(TRIM(regime)) = 'DUAL'", "int"),
        "open_vsd_total": (
            "SELECT COALESCE(SUM(open_vsd_count), 0) AS n FROM k_govcon_export_control_programs WHERE org_id = ?",
            "SELECT COALESCE(SUM(open_vsd_count), 0) AS n FROM k_govcon_export_control_programs", "int"),
        "tcp_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE (COALESCE(tcp_approved, 1) = 0 OR tcp_last_review_date IS NULL OR TRIM(tcp_last_review_date) = '' OR julianday('now') - julianday(tcp_last_review_date) > 365) AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_export_control_programs WHERE (COALESCE(tcp_approved, 1) = 0 OR tcp_last_review_date IS NULL OR TRIM(tcp_last_review_date) = '' OR julianday('now') - julianday(tcp_last_review_date) > 365)", "int"),
    },
    "prevailing_wage": {
        "total_contracts": (
            "SELECT COUNT(*) AS n FROM k_govcon_prevailing_wage_contracts WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_prevailing_wage_contracts", "int"),
        "sca_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_prevailing_wage_contracts WHERE UPPER(TRIM(statute)) = 'SCA' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_prevailing_wage_contracts WHERE UPPER(TRIM(statute)) = 'SCA'", "int"),
        "dba_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_prevailing_wage_contracts WHERE UPPER(TRIM(statute)) = 'DBA' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_prevailing_wage_contracts WHERE UPPER(TRIM(statute)) = 'DBA'", "int"),
        "open_whd_findings_total": (
            "SELECT COALESCE(SUM(open_whd_findings), 0) AS n FROM k_govcon_prevailing_wage_contracts WHERE org_id = ?",
            "SELECT COALESCE(SUM(open_whd_findings), 0) AS n FROM k_govcon_prevailing_wage_contracts", "int"),
        "total_estimated_back_wage_usd": (
            "SELECT COALESCE(SUM(estimated_back_wage_usd), 0.0) AS n FROM k_govcon_prevailing_wage_contracts WHERE org_id = ?",
            "SELECT COALESCE(SUM(estimated_back_wage_usd), 0.0) AS n FROM k_govcon_prevailing_wage_contracts", "usd"),
    },
    "gfp_property": {
        "total_records": (
            "SELECT COUNT(*) AS n FROM k_govcon_gfp_property_records WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_gfp_property_records", "int"),
        "total_acquisition_value_usd": (
            "SELECT COALESCE(SUM(acquisition_value_usd), 0.0) AS n FROM k_govcon_gfp_property_records WHERE org_id = ?",
            "SELECT COALESCE(SUM(acquisition_value_usd), 0.0) AS n FROM k_govcon_gfp_property_records", "usd"),
        "iuid_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_gfp_property_records WHERE COALESCE(iuid_required, 1) = 1 "
            "AND COALESCE(iuid_registered_in_registry, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_gfp_property_records WHERE COALESCE(iuid_required, 1) = 1 "
            "AND COALESCE(iuid_registered_in_registry, 1) = 0", "int"),
        "pmsa_inadequate_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_gfp_property_records WHERE LOWER(TRIM(dcma_pmsa_rating)) = 'inadequate' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_gfp_property_records WHERE LOWER(TRIM(dcma_pmsa_rating)) = 'inadequate'", "int"),
        "open_ltdd_total": (
            "SELECT COALESCE(SUM(open_ltdd_cases), 0) AS n FROM k_govcon_gfp_property_records WHERE org_id = ?",
            "SELECT COALESCE(SUM(open_ltdd_cases), 0) AS n FROM k_govcon_gfp_property_records", "int"),
    },
    "domestic_sourcing": {
        "total_items": (
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items", "int"),
        "baa_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE UPPER(TRIM(regime)) = 'BAA' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE UPPER(TRIM(regime)) = 'BAA'", "int"),
        "taa_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE UPPER(TRIM(regime)) = 'TAA' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE UPPER(TRIM(regime)) = 'TAA'", "int"),
        "berry_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE UPPER(TRIM(regime)) = 'BERRY' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE UPPER(TRIM(regime)) = 'BERRY'", "int"),
        "total_contract_value_usd": (
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_domestic_sourcing_items WHERE org_id = ?",
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_domestic_sourcing_items", "usd"),
        "cert_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE (COALESCE(bom_origin_cert_on_file, 1) = 0 OR (cert_expiry_date IS NOT NULL AND TRIM(cert_expiry_date) <> '' AND date(cert_expiry_date) < date('now'))) AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_domestic_sourcing_items WHERE (COALESCE(bom_origin_cert_on_file, 1) = 0 OR (cert_expiry_date IS NOT NULL AND TRIM(cert_expiry_date) <> '' AND date(cert_expiry_date) < date('now')))", "int"),
    },
}
V25_TOTAL_KEYS = {
    "export_control": "total_programs",
    "prevailing_wage": "total_contracts",
    "gfp_property": "total_records",
    "domestic_sourcing": "total_items",
}


def _v25_value(group, key, org):
    """Run one fixed v25 rollup query; a missing register or any query error counts as zero."""
    scoped, whole, kind = V25_SQL[group][key]
    zero = 0 if kind == "int" else 0.0
    if org is False:
        return zero
    try:
        rows = q(scoped, (org,)) if isinstance(org, int) else q(whole)
        rows = [dict(r) for r in rows]
        val = rows[0]["n"] if rows else 0
        if kind == "int":
            return int(val or 0)
        return round(float(val or 0.0), 2)
    except Exception:
        return zero


def v25_export_wage_gfp_sourcing_rollups(org_id=None):
    """Live 24.5.0-beta.1 Ed25519-signed landmark rollups for the caller's organization: ITAR / EAR export control programs, open Voluntary Self-Disclosures and Technology Control Plan gaps; SCA / DBA prevailing-wage contracts, open WHD findings and estimated back wages; FAR 52.245-1 GFP records, acquisition value, IUID gaps, inadequate DCMA PMSA ratings and open LTDD cases; and BAA / TAA / Berry domestic sourcing items, contract value and origin certificate gaps. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    srv = _server_posture_pillars()
    net = _network_posture_domains()
    out = {
        "signed_landmark_version": V25_MILESTONE,
        "cert_pack_tier": "v25",
        "server_posture_pillars": srv,
        "network_posture_pillars": net,
        "combined_posture_pillars": srv + net,
    }
    for group, keys in V25_SQL.items():
        out[group] = {key: _v25_value(group, key, org) for key in keys}
    out["total_v25_audited_records"] = sum(out[g][k] for g, k in V25_TOTAL_KEYS.items())
    out["frameworks_added"] = list(V25_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out



V26_MILESTONE = "25.5.0-beta.1"
V26_FRAMEWORKS_ADDED = [
    "FAR Subpart 9.5 OCI Mitigation Plans, Contracting Officer Disclosure & Firewall Enclaves",
    "FAR Part 30 / 48 CFR 9903 CAS DS-1 Disclosure Statements & DCAA CAS Noncompliance",
    "FAR 15.403-4 TINA Certified Cost or Pricing Data & FAR 52.215-10 Defective Pricing",
    "FAR 4.804 Contract Closeout, FAR 42.708 Quick-Closeout & DD 1594",
]
# Fixed statements per register (table names are never built at runtime). Each entry is
# (scoped to the caller organization, whole register, value kind). A register that is not provisioned yet counts as zero.
V26_SQL = {
    "oci_mitigation": {
        "total_plans": (
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans", "int"),
        "disclosure_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE (COALESCE(co_disclosure_submitted, 1) = 0 OR COALESCE(co_plan_approved, 1) = 0) AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE (COALESCE(co_disclosure_submitted, 1) = 0 OR COALESCE(co_plan_approved, 1) = 0)", "int"),
        "firewall_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE COALESCE(firewall_enclave_enforced, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE COALESCE(firewall_enclave_enforced, 1) = 0", "int"),
        "active_protest_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE COALESCE(open_protest_or_inquiry, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_oci_mitigation_plans WHERE COALESCE(open_protest_or_inquiry, 0) = 1", "int"),
        "total_contract_value_usd": (
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_oci_mitigation_plans WHERE org_id = ?",
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_oci_mitigation_plans", "usd"),
    },
    "cas_disclosure": {
        "total_segments": (
            "SELECT COUNT(*) AS n FROM k_govcon_cas_disclosure_units WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_cas_disclosure_units", "int"),
        "full_cas_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_cas_disclosure_units WHERE UPPER(TRIM(cas_tier)) = 'FULL' AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_cas_disclosure_units WHERE UPPER(TRIM(cas_tier)) = 'FULL'", "int"),
        "open_dcaa_noncompliance_total": (
            "SELECT COALESCE(SUM(open_dcaa_noncompliance_count), 0) AS n FROM k_govcon_cas_disclosure_units WHERE org_id = ?",
            "SELECT COALESCE(SUM(open_dcaa_noncompliance_count), 0) AS n FROM k_govcon_cas_disclosure_units", "int"),
        "total_cas_award_volume_usd": (
            "SELECT COALESCE(SUM(cas_award_volume_usd), 0.0) AS n FROM k_govcon_cas_disclosure_units WHERE org_id = ?",
            "SELECT COALESCE(SUM(cas_award_volume_usd), 0.0) AS n FROM k_govcon_cas_disclosure_units", "usd"),
        "total_estimated_cost_impact_usd": (
            "SELECT COALESCE(SUM(estimated_cost_impact_usd), 0.0) AS n FROM k_govcon_cas_disclosure_units WHERE org_id = ?",
            "SELECT COALESCE(SUM(estimated_cost_impact_usd), 0.0) AS n FROM k_govcon_cas_disclosure_units", "usd"),
    },
    "tina_pricing": {
        "total_submissions": (
            "SELECT COUNT(*) AS n FROM k_govcon_tina_pricing_submissions WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_tina_pricing_submissions", "int"),
        "ccpd_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_tina_pricing_submissions WHERE COALESCE(ccpd_package_submitted, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_tina_pricing_submissions WHERE COALESCE(ccpd_package_submitted, 1) = 0", "int"),
        "open_defective_pricing_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_tina_pricing_submissions WHERE COALESCE(open_dcaa_defective_pricing_audit, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_tina_pricing_submissions WHERE COALESCE(open_dcaa_defective_pricing_audit, 0) = 1", "int"),
        "total_proposed_value_usd": (
            "SELECT COALESCE(SUM(proposed_value_usd), 0.0) AS n FROM k_govcon_tina_pricing_submissions WHERE org_id = ?",
            "SELECT COALESCE(SUM(proposed_value_usd), 0.0) AS n FROM k_govcon_tina_pricing_submissions", "usd"),
        "total_estimated_price_reduction_usd": (
            "SELECT COALESCE(SUM(estimated_price_reduction_usd), 0.0) AS n FROM k_govcon_tina_pricing_submissions WHERE org_id = ?",
            "SELECT COALESCE(SUM(estimated_price_reduction_usd), 0.0) AS n FROM k_govcon_tina_pricing_submissions", "usd"),
    },
    "contract_closeout": {
        "total_cases": (
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases", "int"),
        "dd1594_pending_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE COALESCE(dd1594_filed, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE COALESCE(dd1594_filed, 1) = 0", "int"),
        "unsettled_rates_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE COALESCE(final_rates_settled, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE COALESCE(final_rates_settled, 1) = 0", "int"),
        "release_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE COALESCE(release_of_claims_signed, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_contract_closeout_cases WHERE COALESCE(release_of_claims_signed, 1) = 0", "int"),
        "total_unliquidated_funds_usd": (
            "SELECT COALESCE(SUM(unliquidated_funds_usd), 0.0) AS n FROM k_govcon_contract_closeout_cases WHERE org_id = ?",
            "SELECT COALESCE(SUM(unliquidated_funds_usd), 0.0) AS n FROM k_govcon_contract_closeout_cases", "usd"),
    },
}
V26_TOTAL_KEYS = {
    "oci_mitigation": "total_plans",
    "cas_disclosure": "total_segments",
    "tina_pricing": "total_submissions",
    "contract_closeout": "total_cases",
}


def _v26_value(group, key, org):
    """Run one fixed v26 rollup query; a missing register or any query error counts as zero."""
    scoped, whole, kind = V26_SQL[group][key]
    zero = 0 if kind == "int" else 0.0
    if org is False:
        return zero
    try:
        rows = q(scoped, (org,)) if isinstance(org, int) else q(whole)
        rows = [dict(r) for r in rows]
        val = rows[0]["n"] if rows else 0
        if kind == "int":
            return int(val or 0)
        return round(float(val or 0.0), 2)
    except Exception:
        return zero


def v26_oci_cas_tina_closeout_rollups(org_id=None):
    """Live 25.5.0-beta.1 Ed25519-signed landmark rollups for the caller's organization: FAR Subpart 9.5 OCI mitigation plans, Contracting Officer disclosure gaps, firewall enclave gaps and active protests; FAR Part 30 CAS business segments, Full CAS segments, open DCAA CAS noncompliance reports, CAS award volume and estimated cost impact; FAR 15.403-4 TINA pricing submissions, certified cost or pricing data gaps, open DCAA defective-pricing audits, proposed value and estimated price reductions; and FAR 4.804 contract closeout cases, pending DD 1594 filings, unsettled final indirect rates, release-of-claims gaps and unliquidated funds. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    srv = _server_posture_pillars()
    net = _network_posture_domains()
    out = {
        "signed_landmark_version": V26_MILESTONE,
        "cert_pack_tier": "v26",
        "server_posture_pillars": srv,
        "network_posture_pillars": net,
        "combined_posture_pillars": srv + net,
    }
    for group, keys in V26_SQL.items():
        out[group] = {key: _v26_value(group, key, org) for key in keys}
    out["total_v26_audited_records"] = sum(out[g][k] for g, k in V26_TOTAL_KEYS.items())
    out["frameworks_added"] = list(V26_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out


V27_MILESTONE = "26.5.0-beta.1"
V27_FRAMEWORKS_ADDED = [
    "DFARS Part 227 / DFARS 252.227-7013 Technical Data Rights, SBIR Rights & Restrictive Markings",
    "FAR 52.203-13 Business Ethics, FAR 52.203-7 Anti-Kickback & FAR 3.104 Procurement Integrity",
    "FAR 52.222-50 / FAR 52.222-56 Combating Trafficking in Persons Compliance Plans",
]
# Fixed statements per register (table names are never built at runtime). Each entry is
# (scoped to the caller organization, whole register, value kind). A register that is not provisioned yet counts as zero.
V27_SQL = {
    "dfars227_ip_rights": {
        "total_assets": (
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets", "int"),
        "assertion_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE COALESCE(pre_award_assertion_filed, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE COALESCE(pre_award_assertion_filed, 1) = 0", "int"),
        "legend_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE COALESCE(restrictive_legend_verified, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE COALESCE(restrictive_legend_verified, 1) = 0", "int"),
        "challenge_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE COALESCE(open_gov_rights_challenge, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ip_data_rights_assets WHERE COALESCE(open_gov_rights_challenge, 0) = 1", "int"),
        "total_estimated_ip_value_usd": (
            "SELECT COALESCE(SUM(estimated_ip_value_usd), 0.0) AS n FROM k_govcon_ip_data_rights_assets WHERE org_id = ?",
            "SELECT COALESCE(SUM(estimated_ip_value_usd), 0.0) AS n FROM k_govcon_ip_data_rights_assets", "usd"),
    },
    "far52203_ethics_pia": {
        "total_programs": (
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs", "int"),
        "ethics_code_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(code_of_ethics_active, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(code_of_ethics_active, 1) = 0", "int"),
        "hotline_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(whistleblower_hotline_active, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(whistleblower_hotline_active, 1) = 0", "int"),
        "pending_violation_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(credible_violation_pending, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(credible_violation_pending, 0) = 1", "int"),
        "pia_firewall_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(pia_firewall_verified, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ethics_pia_programs WHERE COALESCE(pia_firewall_verified, 1) = 0", "int"),
        "total_contract_value_usd": (
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_ethics_pia_programs WHERE org_id = ?",
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_ethics_pia_programs", "usd"),
    },
    "far52222_ctip": {
        "total_plans": (
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans", "int"),
        "plan_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE COALESCE(compliance_plan_posted, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE COALESCE(compliance_plan_posted, 1) = 0", "int"),
        "recruitment_fee_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE COALESCE(zero_recruitment_fee_verified, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE COALESCE(zero_recruitment_fee_verified, 1) = 0", "int"),
        "unreported_incident_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE COALESCE(credible_incident_unreported, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_ctip_compliance_plans WHERE COALESCE(credible_incident_unreported, 0) = 1", "int"),
        "total_contract_value_usd": (
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_ctip_compliance_plans WHERE org_id = ?",
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_ctip_compliance_plans", "usd"),
    },
}
V27_TOTAL_KEYS = {
    "dfars227_ip_rights": "total_assets",
    "far52203_ethics_pia": "total_programs",
    "far52222_ctip": "total_plans",
}
V27_AUDIT_ENDPOINTS = {
    "dfars227_ip_rights": "/api/v1/contracts/govcon-dfars227-ip-rights-audit",
    "far52203_ethics_pia": "/api/v1/contracts/govcon-far52203-ethics-pia-audit",
    "far52222_ctip": "/api/v1/contracts/govcon-far52222-ctip-audit",
}


def _v27_value(group, key, org):
    """Run one fixed v27 rollup query; a missing register or any query error counts as zero."""
    scoped, whole, kind = V27_SQL[group][key]
    zero = 0 if kind == "int" else 0.0
    if org is False:
        return zero
    try:
        rows = q(scoped, (org,)) if isinstance(org, int) else q(whole)
        rows = [dict(r) for r in rows]
        val = rows[0]["n"] if rows else 0
        if kind == "int":
            return int(val or 0)
        return round(float(val or 0.0), 2)
    except Exception:
        return zero


def v27_ip_ethics_ctip_rollups(org_id=None):
    """Live 26.5.0-beta.1 Ed25519-signed landmark rollups for the caller's organization: DFARS Part 227 IP and technical data rights assets, pre-award assertion gaps, restrictive legend gaps, open government rights challenges and estimated IP value; FAR 52.203 ethics and procurement integrity programs, ethics code gaps, hotline gaps, pending credible violations, procurement integrity firewall gaps and contract value; and FAR 52.222-50 CTIP compliance plans, plan posting gaps, recruitment fee gaps, unreported credible incidents and contract value. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    srv = _server_posture_pillars()
    net = _network_posture_domains()
    out = {
        "signed_landmark_version": V27_MILESTONE,
        "cert_pack_tier": "v27",
        "server_posture_pillars": srv,
        "network_posture_pillars": net,
        "combined_posture_pillars": srv + net,
    }
    for group, keys in V27_SQL.items():
        out[group] = {key: _v27_value(group, key, org) for key in keys}
        out[group]["audit_endpoint"] = V27_AUDIT_ENDPOINTS[group]
    out["total_v27_audited_records"] = sum(out[g][k] for g, k in V27_TOTAL_KEYS.items())
    out["frameworks_added"] = list(V27_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out


V28_MILESTONE = "27.0.0-beta.1"
V28_FRAMEWORKS_ADDED = [
    "FAR Subpart 9.4 Suspension & Debarment, FAR 52.209-5 Responsibility & SAM.gov Exclusions",
    "FAR Part 31 Cost Principles, FAR 31.201-6 Unallowable Costs & FAR 42.709 Penalties",
    "FAR 32.905 Prompt Payment, FAR 52.232-25 & DFARS 252.232-7003 WAWF Electronic Invoicing",
    "FAR Subpart 33.1 Protests, FAR 15.505 / FAR 15.506 Debriefings & CICA Stay",
    "FAR 52.232-20 Limitation of Cost & FAR 52.232-22 Limitation of Funds",
]
# Fixed statements per register (table names are never built at runtime). Each entry is
# (scoped to the caller organization, whole register, value kind). A register that is not provisioned yet counts as zero.
V28_SQL = {
    "far94_debarment_sam": {
        "total_checks": (
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks", "int"),
        "active_exclusion_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(active_exclusion_hit, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(active_exclusion_hit, 0) = 1", "int"),
        "sam_inactive_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(sam_registration_active, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(sam_registration_active, 1) = 0", "int"),
        "responsibility_cert_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(far52209_5_cert_current, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(far52209_5_cert_current, 1) = 0", "int"),
        "subtier_screening_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(subtier_screening_verified, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_debarment_sam_checks WHERE COALESCE(subtier_screening_verified, 1) = 0", "int"),
        "total_contract_value_usd": (
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_debarment_sam_checks WHERE org_id = ?",
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_debarment_sam_checks", "usd"),
    },
    "far31_cost_allowability": {
        "total_pools": (
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability", "int"),
        "segregation_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE COALESCE(segregated_gl_verified, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE COALESCE(segregated_gl_verified, 1) = 0", "int"),
        "exec_comp_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE COALESCE(exec_comp_cap_compliant, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE COALESCE(exec_comp_cap_compliant, 1) = 0", "int"),
        "lobbying_alcohol_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE COALESCE(lobbying_alcohol_scrubbed, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_far31_cost_allowability WHERE COALESCE(lobbying_alcohol_scrubbed, 1) = 0", "int"),
        "total_unallowable_usd": (
            "SELECT COALESCE(SUM(unallowable_amount_usd), 0.0) AS n FROM k_govcon_far31_cost_allowability WHERE org_id = ?",
            "SELECT COALESCE(SUM(unallowable_amount_usd), 0.0) AS n FROM k_govcon_far31_cost_allowability", "usd"),
        "total_expressly_unallowable_usd": (
            "SELECT COALESCE(SUM(expressly_unallowable_usd), 0.0) AS n FROM k_govcon_far31_cost_allowability WHERE org_id = ?",
            "SELECT COALESCE(SUM(expressly_unallowable_usd), 0.0) AS n FROM k_govcon_far31_cost_allowability", "usd"),
    },
    "far329_wawf_prompt_pay": {
        "total_invoices": (
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices", "int"),
        "wawf_submission_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE COALESCE(wawf_electronic_submitted, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE COALESCE(wawf_electronic_submitted, 1) = 0", "int"),
        "proper_invoice_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE COALESCE(proper_invoice_fields_ok, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE COALESCE(proper_invoice_fields_ok, 1) = 0", "int"),
        "unpaid_invoice_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE COALESCE(paid_flag, 0) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE COALESCE(paid_flag, 0) = 0", "int"),
        "total_invoice_amount_usd": (
            "SELECT COALESCE(SUM(invoice_amount_usd), 0.0) AS n FROM k_govcon_wawf_prompt_pay_invoices WHERE org_id = ?",
            "SELECT COALESCE(SUM(invoice_amount_usd), 0.0) AS n FROM k_govcon_wawf_prompt_pay_invoices", "usd"),
    },
    "far331_bid_protest": {
        "total_cases": (
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases", "int"),
        "debrief_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(debrief_requested_timely, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(debrief_requested_timely, 1) = 0", "int"),
        "cica_stay_active_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(cica_stay_active, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(cica_stay_active, 0) = 1", "int"),
        "admin_record_gap_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(admin_record_preserved, 1) = 0 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(admin_record_preserved, 1) = 0", "int"),
        "corrective_action_open_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(corrective_action_open, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_bid_protest_cases WHERE COALESCE(corrective_action_open, 0) = 1", "int"),
        "total_contract_value_usd": (
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_bid_protest_cases WHERE org_id = ?",
            "SELECT COALESCE(SUM(contract_value_usd), 0.0) AS n FROM k_govcon_bid_protest_cases", "usd"),
    },
    "far3222_lof_burn": {
        "total_watches": (
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches", "int"),
        "ceiling_breach_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE COALESCE(cumulative_cost_usd, 0) > COALESCE(funded_ceiling_usd, 0) AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE COALESCE(cumulative_cost_usd, 0) > COALESCE(funded_ceiling_usd, 0)", "int"),
        "at_risk_work_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE COALESCE(at_risk_work_authorized, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE COALESCE(at_risk_work_authorized, 0) = 1", "int"),
        "co_notice_sent_count": (
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE COALESCE(co_notice_sent, 0) = 1 AND org_id = ?",
            "SELECT COUNT(*) AS n FROM k_govcon_lof_burn_rate_watches WHERE COALESCE(co_notice_sent, 0) = 1", "int"),
        "total_funded_ceiling_usd": (
            "SELECT COALESCE(SUM(funded_ceiling_usd), 0.0) AS n FROM k_govcon_lof_burn_rate_watches WHERE org_id = ?",
            "SELECT COALESCE(SUM(funded_ceiling_usd), 0.0) AS n FROM k_govcon_lof_burn_rate_watches", "usd"),
        "total_cumulative_cost_usd": (
            "SELECT COALESCE(SUM(cumulative_cost_usd), 0.0) AS n FROM k_govcon_lof_burn_rate_watches WHERE org_id = ?",
            "SELECT COALESCE(SUM(cumulative_cost_usd), 0.0) AS n FROM k_govcon_lof_burn_rate_watches", "usd"),
    },
}
V28_TOTAL_KEYS = {
    "far94_debarment_sam": "total_checks",
    "far31_cost_allowability": "total_pools",
    "far329_wawf_prompt_pay": "total_invoices",
    "far331_bid_protest": "total_cases",
    "far3222_lof_burn": "total_watches",
}
V28_AUDIT_ENDPOINTS = {
    "far94_debarment_sam": "/api/v1/contracts/govcon-far94-debarment-sam-audit",
    "far31_cost_allowability": "/api/v1/contracts/govcon-far31-cost-allowability-audit",
    "far329_wawf_prompt_pay": "/api/v1/contracts/govcon-far329-wawf-prompt-pay-audit",
    "far331_bid_protest": "/api/v1/contracts/govcon-far331-bid-protest-audit",
    "far3222_lof_burn": "/api/v1/contracts/govcon-far3222-lof-burn-audit",
}


def _v28_value(group, key, org):
    """Run one fixed v28 rollup query; a missing register or any query error counts as zero."""
    scoped, whole, kind = V28_SQL[group][key]
    zero = 0 if kind == "int" else 0.0
    if org is False:
        return zero
    try:
        rows = q(scoped, (org,)) if isinstance(org, int) else q(whole)
        rows = [dict(r) for r in rows]
        val = rows[0]["n"] if rows else 0
        if kind == "int":
            return int(val or 0)
        return round(float(val or 0.0), 2)
    except Exception:
        return zero


def v28_sam_far31_wawf_protest_lof_rollups(org_id=None):
    """Live 27.0.0-beta.1 rollups for the caller's organization: FAR Subpart 9.4 suspension, debarment and SAM.gov exclusion checks, active exclusion hits, inactive SAM.gov registrations, responsibility certification gaps and sub-tier screening gaps; FAR Part 31 cost allowability pools, GL segregation gaps, executive compensation cap gaps, lobbying and alcohol scrub gaps, unallowable and expressly unallowable amounts; FAR 32.905 and WAWF prompt payment invoices, electronic submission gaps, proper invoice gaps, unpaid invoices and invoice amounts; FAR Subpart 33.1 bid protest cases, debrief request gaps, active CICA stays, administrative record gaps and open corrective actions; and FAR 52.232-20 / FAR 52.232-22 limitation of cost and funds burn-rate watches, funded ceiling breaches, at-risk work, Contracting Officer notices, funded ceilings and cumulative cost. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    srv = _server_posture_pillars()
    net = _network_posture_domains()
    out = {
        "signed_landmark_version": V28_MILESTONE,
        "cert_pack_tier": "v28",
        "server_posture_pillars": srv,
        "network_posture_pillars": net,
        "combined_posture_pillars": srv + net,
    }
    for group, keys in V28_SQL.items():
        out[group] = {key: _v28_value(group, key, org) for key in keys}
        out[group]["audit_endpoint"] = V28_AUDIT_ENDPOINTS[group]
    out["total_v28_audited_records"] = sum(out[g][k] for g, k in V28_TOTAL_KEYS.items())
    out["frameworks_added"] = list(V28_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out



V29_MILESTONE = "27.5.0-beta.1"
V29_FRAMEWORKS_ADDED = [
    "FAR 52.219-14 Limitations on Subcontracting and 13 CFR 125.6",
    "DFARS 252.244-7001 Contractor Purchasing System Criteria and FAR Subpart 44.3",
    "DFARS 252.215-7002 Cost Estimating System Requirements and FAR 15.407-5",
    "GSA MAS GSAR 552.238-81 Price Reductions Clause, Industrial Funding Fee and GSAR 552.238-80 Transactional Data Reporting",
    "FAR 52.204-24, FAR 52.204-25, FAR 52.204-26 Section 889 and FAR 52.204-30 FASCSA Supply-Chain Exclusion Orders",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V29_TABLES = {
    "far1914_subcontract_limits": "k_govcon_far1914_subcontract_limits",
    "dfars244_cpsr_purchasing": "k_govcon_dfars244_cpsr_files",
    "dfars215_estimating_system": "k_govcon_dfars215_estimating_boes",
    "gsa_mas_prc_iff": "k_govcon_gsa_mas_prc_iff_records",
    "sec889_fascsa_supply_chain": "k_govcon_sec889_fascsa_attestations",
}
V29_BUILDERS = {
    "far1914_subcontract_limits": "build_govcon_far1914_subcontract_limits_audit",
    "dfars244_cpsr_purchasing": "build_govcon_dfars244_cpsr_purchasing_audit",
    "dfars215_estimating_system": "build_govcon_dfars215_estimating_system_audit",
    "gsa_mas_prc_iff": "build_govcon_gsa_mas_prc_iff_audit",
    "sec889_fascsa_supply_chain": "build_govcon_sec889_fascsa_supply_chain_audit",
}
V29_AUDIT_ENDPOINTS = {
    "far1914_subcontract_limits": "/api/v1/contracts/govcon-far1914-subcontract-limits-audit",
    "dfars244_cpsr_purchasing": "/api/v1/contracts/govcon-dfars244-cpsr-purchasing-audit",
    "dfars215_estimating_system": "/api/v1/contracts/govcon-dfars215-estimating-system-audit",
    "gsa_mas_prc_iff": "/api/v1/contracts/govcon-gsa-mas-prc-iff-audit",
    "sec889_fascsa_supply_chain": "/api/v1/contracts/govcon-sec889-fascsa-supply-chain-audit",
}
# (output key, auditor summary key, value kind)
V29_FIELDS = {
    "far1914_subcontract_limits": (
        ("total_contracts", "total_contracts", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("at_risk_contract_value_usd", "at_risk_contract_value_usd", "usd"),
        ("readiness_pct", "overall_readiness_pct", "pct"),
    ),
    "dfars244_cpsr_purchasing": (
        ("total_files", "total_files", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("open_car_total", "open_car_total", "int"),
        ("dfars242_withhold_exposure_usd", "dfars242_withhold_exposure_usd", "usd"),
        ("cpsr_approval_readiness_pct", "cpsr_approval_readiness_pct", "pct"),
    ),
    "dfars215_estimating_system": (
        ("total_boes", "total_boes", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("open_deficiency_total", "open_deficiency_total", "int"),
        ("dfars242_withhold_exposure_usd", "dfars242_withhold_exposure_usd", "usd"),
        ("estimating_system_readiness_pct", "estimating_system_readiness_pct", "pct"),
    ),
    "gsa_mas_prc_iff": (
        ("total_schedules", "total_schedules", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("prc_breach_count", "prc_breach_count", "int"),
        ("total_iff_shortfall_usd", "total_iff_shortfall_usd", "usd"),
        ("mas_compliance_readiness_pct", "mas_compliance_readiness_pct", "pct"),
    ),
    "sec889_fascsa_supply_chain": (
        ("total_attestations", "total_attestations", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("sec889_part_a_breach_count", "sec889_part_a_breach_count", "int"),
        ("fascsa_hit_count", "fascsa_hit_count", "int"),
        ("at_risk_contract_value_usd", "at_risk_contract_value_usd", "usd"),
        ("supply_chain_readiness_pct", "supply_chain_readiness_pct", "pct"),
    ),
}
V29_TOTAL_KEYS = {
    "far1914_subcontract_limits": "total_contracts",
    "dfars244_cpsr_purchasing": "total_files",
    "dfars215_estimating_system": "total_boes",
    "gsa_mas_prc_iff": "total_schedules",
    "sec889_fascsa_supply_chain": "total_attestations",
}


def _v29_summary(group, org):
    """Return the auditor summary for one v29 register scoped to the caller organization, or {} when unavailable."""
    if not isinstance(org, int):
        return {}
    try:
        if not _table_present(V29_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V29_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def v29_los_cpsr_estimating_gsa_sec889_rollups(org_id=None):
    """Live 27.5.0-beta.1 rollups for the caller's organization: FAR 52.219-14 limitations on subcontracting contracts, compliant, at-risk and non-compliant counts, at-risk contract value and readiness; DFARS 252.244-7001 purchasing system review files, status counts, open purchasing corrective action requests, DFARS 252.242-7005 payment withhold exposure and CPSR approval readiness; DFARS 252.215-7002 cost estimating system basis-of-estimate records, status counts, open estimating deficiencies, withhold exposure and estimating system readiness; GSA MAS price reductions clause and industrial funding fee schedules, status counts, price reduction breaches, industrial funding fee shortfall and MAS compliance readiness; and Section 889 / FASCSA supply-chain attestations, status counts, Part A breaches, FASCSA exclusion hits, at-risk contract value and supply-chain readiness; plus a combined v29_rollup_summary. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V29_MILESTONE,
        "cert_pack_tier": "v29",
    }
    for group, fields in V29_FIELDS.items():
        summ = _v29_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            raw = summ.get(src_key)
            if kind == "int":
                block[out_key] = int(raw or 0)
            elif kind == "usd":
                block[out_key] = round(float(raw or 0.0), 2)
            else:
                block[out_key] = round(float(raw), 1) if raw is not None else 100.0
        block["register_present"] = bool(isinstance(org, int) and _table_present(V29_TABLES[group]))
        block["audit_endpoint"] = V29_AUDIT_ENDPOINTS[group]
        out[group] = block
    total = sum(out[g][k] for g, k in V29_TOTAL_KEYS.items())
    compliant = sum(out[g]["compliant_count"] for g in V29_TOTAL_KEYS)
    at_risk = sum(out[g]["at_risk_count"] for g in V29_TOTAL_KEYS)
    non_compliant = sum(out[g]["non_compliant_count"] for g in V29_TOTAL_KEYS)
    out["v29_rollup_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": at_risk,
        "non_compliant_records": non_compliant,
        "combined_dfars242_withhold_exposure_usd": round(
            out["dfars244_cpsr_purchasing"]["dfars242_withhold_exposure_usd"]
            + out["dfars215_estimating_system"]["dfars242_withhold_exposure_usd"], 2),
        "combined_iff_shortfall_usd": out["gsa_mas_prc_iff"]["total_iff_shortfall_usd"],
        "overall_v29_readiness_pct": round(compliant * 100.0 / total, 1) if total else 100.0,
    }
    out["frameworks_added"] = list(V29_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) else None
    return out


V30_MILESTONE = "27.6.0-beta.1"
V30_FRAMEWORKS_ADDED = [
    "Live zero-key federal data feeds: eCFR Title 48 FAR / DFARS and Title 32 CMMC, Federal Register rulemaking, USAspending award intel, CISA KEV catalog and FIRST EPSS scores",
    "DFARS 252.242-7004 Material Management and Accounting System (MMAS) 10 standards, completing 6 of 6 DoD DFARS business systems",
    "CMMC 2.0 (32 CFR Part 170) SPRS score, 180-day POA&M closeout, annual affirmation (32 CFR 170.22) and NIST SP 800-171 Rev 3 organization-defined parameters",
    "FedRAMP 20x Key Security Metrics (KSI), monthly ConMon delivery, remediation SLAs, significant change requests and machine-readable OSCAL packages",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V30_TABLES = {
    "federal_feed_sync": "k_govcon_federal_feed_snapshots",
    "dfars_mmas_material": "k_govcon_dfars242_mmas_sites",
    "cmmc2_sprs_poam_rev3": "k_govcon_cmmc2_sprs_poam_assessments",
    "fedramp20x_conmon_oscal": "k_govcon_fedramp20x_conmon_packages",
}
V30_BUILDERS = {
    "federal_feed_sync": "build_govcon_federal_feed_sync_audit",
    "dfars_mmas_material": "build_govcon_dfars242_mmas_material_audit",
    "cmmc2_sprs_poam_rev3": "build_govcon_cmmc2_sprs_poam_audit",
    "fedramp20x_conmon_oscal": "build_govcon_fedramp20x_conmon_audit",
}
V30_AUDIT_ENDPOINTS = {
    "federal_feed_sync": "/api/v1/contracts/govcon-federal-feed-sync-audit",
    "dfars_mmas_material": "/api/v1/contracts/govcon-dfars242-mmas-material-audit",
    "cmmc2_sprs_poam_rev3": "/api/v1/contracts/govcon-cmmc2-sprs-poam-audit",
    "fedramp20x_conmon_oscal": "/api/v1/contracts/govcon-fedramp20x-conmon-audit",
}
V30_TOTAL_KEYS = {
    "federal_feed_sync": "total_feeds",
    "dfars_mmas_material": "total_sites",
    "cmmc2_sprs_poam_rev3": "total_assessments",
    "fedramp20x_conmon_oscal": "total_packages",
}
V30_READINESS_KEYS = {
    "federal_feed_sync": "feed_health_pct",
    "dfars_mmas_material": "mmas_readiness_pct",
    "cmmc2_sprs_poam_rev3": "cmmc2_readiness_pct",
    "fedramp20x_conmon_oscal": "fedramp20x_readiness_pct",
}
V30_DOD_BUSINESS_SYSTEMS = 6


def _v30_summary(group, org):
    """Return the auditor summary for one v30 register scoped to the caller organization, or {} when unavailable."""
    if not isinstance(org, int):
        return {}
    try:
        if not _table_present(V30_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V30_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v30_int(summ, key):
    try:
        return int(summ.get(key) or 0)
    except (TypeError, ValueError):
        return 0


def _v30_usd(summ, key):
    try:
        return round(float(summ.get(key) or 0.0), 2)
    except (TypeError, ValueError):
        return 0.0


def _v30_num(summ, key, default):
    raw = summ.get(key)
    if raw is None:
        return float(default)
    try:
        return round(float(raw), 2)
    except (TypeError, ValueError):
        return float(default)


def _v30_pct(summ, key):
    raw = summ.get(key)
    if raw is None:
        return 100.0
    try:
        return round(float(raw), 1)
    except (TypeError, ValueError):
        return 100.0


def v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups(org_id=None):
    """Live 27.6.0-beta.1 rollups for the caller's organization: live zero-key federal data feed snapshots with fresh, stale, error and live-verified counts and feed health; DFARS 252.242-7004 MMAS material sites with status counts, material spend, payment withhold exposure and MMAS readiness, completing 6 of 6 DoD DFARS business systems; CMMC 2.0 (32 CFR Part 170) SPRS and POA&M assessments with status counts, average SPRS score, average NIST SP 800-171 Rev 3 organization-defined parameter share, CUI contract value and CMMC 2.0 readiness; and FedRAMP 20x KSI, ConMon and machine-readable OSCAL packages with status counts, average KSI pass share, annual recurring revenue and FedRAMP 20x readiness; plus a combined block. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    present = {g: bool(isinstance(org, int) and _table_present(t)) for g, t in V30_TABLES.items()}
    sums = {g: _v30_summary(g, org) for g in V30_TABLES}
    risk = {}

    ff = sums["federal_feed_sync"]
    ff_total = _v30_int(ff, "total_feeds")
    ff_stale = _v30_int(ff, "stale_feed_count")
    federal = {
        "total_feeds": ff_total,
        "fresh_count": max(0, ff_total - ff_stale),
        "stale_count": ff_stale,
        "error_count": _v30_int(ff, "http_error_count"),
        "live_verified_count": _v30_int(ff, "live_https_count"),
        "feed_health_pct": _v30_pct(ff, "feed_currency_readiness_pct"),
    }
    risk["federal_feed_sync"] = _v30_int(ff, "at_risk_count") + _v30_int(ff, "non_compliant_count")

    mm = sums["dfars_mmas_material"]
    mmas = {
        "total_sites": _v30_int(mm, "total_sites"),
        "compliant_count": _v30_int(mm, "compliant_count"),
        "at_risk_count": _v30_int(mm, "at_risk_count"),
        "non_compliant_count": _v30_int(mm, "non_compliant_count"),
        "total_material_spend_usd": _v30_usd(mm, "total_material_spend_usd"),
        "total_withhold_exposure_usd": _v30_usd(mm, "dfars242_withhold_exposure_usd"),
        "mmas_readiness_pct": _v30_pct(mm, "mmas_readiness_pct"),
        "dod_business_systems_complete": V30_DOD_BUSINESS_SYSTEMS,
        "dod_business_systems_total": V30_DOD_BUSINESS_SYSTEMS,
    }
    risk["dfars_mmas_material"] = mmas["at_risk_count"] + mmas["non_compliant_count"]

    cm = sums["cmmc2_sprs_poam_rev3"]
    cmmc = {
        "total_assessments": _v30_int(cm, "total_enclaves"),
        "compliant_count": _v30_int(cm, "compliant_count"),
        "at_risk_count": _v30_int(cm, "at_risk_count"),
        "non_compliant_count": _v30_int(cm, "non_compliant_count"),
        "avg_sprs_score": _v30_num(cm, "avg_sprs_score", 110.0),
        "avg_rev3_odp_pct": _v30_num(cm, "avg_rev3_odp_defined_pct", 100.0),
        "total_cui_contract_value_usd": _v30_usd(cm, "total_cui_contract_value_usd"),
        "at_risk_contract_value_usd": _v30_usd(cm, "at_risk_cui_contract_value_usd"),
        "cmmc2_readiness_pct": _v30_pct(cm, "cmmc2_readiness_pct"),
    }
    risk["cmmc2_sprs_poam_rev3"] = cmmc["at_risk_count"] + cmmc["non_compliant_count"]

    fr = sums["fedramp20x_conmon_oscal"]
    fedramp = {
        "total_packages": _v30_int(fr, "total_packages"),
        "compliant_count": _v30_int(fr, "compliant_count"),
        "at_risk_count": _v30_int(fr, "at_risk_count"),
        "non_compliant_count": _v30_int(fr, "non_compliant_count"),
        "avg_ksi_pass_pct": _v30_num(fr, "avg_ksi_pass_pct", 100.0),
        "total_annual_arr_usd": _v30_usd(fr, "total_annual_arr_usd"),
        "at_risk_annual_arr_usd": _v30_usd(fr, "at_risk_annual_arr_usd"),
        "fedramp20x_readiness_pct": _v30_pct(fr, "fedramp20x_readiness_pct"),
    }
    risk["fedramp20x_conmon_oscal"] = fedramp["at_risk_count"] + fedramp["non_compliant_count"]

    blocks = {
        "federal_feed_sync": federal,
        "dfars_mmas_material": mmas,
        "cmmc2_sprs_poam_rev3": cmmc,
        "fedramp20x_conmon_oscal": fedramp,
    }
    out = {
        "signed_landmark_version": V30_MILESTONE,
        "cert_pack_tier": "v30",
    }
    for g, block in blocks.items():
        block["register_present"] = present[g]
        block["audit_endpoint"] = V30_AUDIT_ENDPOINTS[g]
        out[g] = block
    readiness = [blocks[g][k] for g, k in V30_READINESS_KEYS.items()]
    out["combined"] = {
        "total_v30_records": sum(blocks[g][k] for g, k in V30_TOTAL_KEYS.items()),
        "total_at_risk_or_non_compliant_records": sum(risk.values()),
        "combined_withhold_exposure_usd": mmas["total_withhold_exposure_usd"],
        "combined_at_risk_portfolio_usd": round(
            cmmc["at_risk_contract_value_usd"] + fedramp["at_risk_annual_arr_usd"], 2),
        "v30_pack_readiness_pct": round(sum(readiness) / len(readiness), 1) if readiness else 100.0,
    }
    out["frameworks_added"] = list(V30_FRAMEWORKS_ADDED)
    out["org_id"] = org if isinstance(org, int) and not isinstance(org, bool) else None
    return out



V31_MILESTONE = "27.7.0-beta.1"
V31_FRAMEWORKS_ADDED = [
    "SAM.gov UEI registration currency (FAR 52.204-7 / FAR 52.204-13) and subcontractor exclusion and debarment screening (FAR 9.405 / FAR 52.209-6), with live SAM.gov Entities v3 and Exclusions v4 HTTP 200 proof",
    "EO 14028 Sec 4 / OMB M-22-18 and M-23-16 / NIST SP 800-218 SSDF secure software self-attestation, SPDX / CycloneDX SBOM minimum elements and NVD 2.0 software supply chain, with live NVD 2.0 HTTP 200 proof",
    "Service Contract Act (FAR 52.222-41) and Davis-Bacon Act (FAR 52.222-6) wage determinations, health and welfare fringe, SF 1444 conformance, WH-347 certified payroll and FAR 52.222-43 price adjustments",
    "ITAR (22 CFR Parts 120-130) and EAR (15 CFR Parts 730-774) DDTC registration currency, Technology Control Plans, foreign-person deemed exports, TAA / MLA and BIS licenses, Part 130 disclosures and Voluntary Self-Disclosures",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V31_TABLES = {
    "samgov_exclusion_screening": "k_govcon_samgov_vendor_screenings",
    "eo14028_sbom_ssdf": "k_govcon_eo14028_sbom_attestations",
    "sca_dba_wage_determination": "k_govcon_sca_dba_wage_audits",
    "itar_ear_export_control": "k_govcon_itar_ear_export_programs",
}
V31_BUILDERS = {
    "samgov_exclusion_screening": "build_govcon_samgov_exclusion_screening_audit",
    "eo14028_sbom_ssdf": "build_govcon_eo14028_sbom_ssdf_audit",
    "sca_dba_wage_determination": "build_govcon_sca_dba_wage_determination_audit",
    "itar_ear_export_control": "build_govcon_itar_ear_export_control_audit",
}
V31_AUDIT_ENDPOINTS = {
    "samgov_exclusion_screening": "/api/v1/contracts/govcon-samgov-exclusion-screening-audit",
    "eo14028_sbom_ssdf": "/api/v1/contracts/govcon-eo14028-sbom-ssdf-audit",
    "sca_dba_wage_determination": "/api/v1/contracts/govcon-sca-dba-wage-determination-audit",
    "itar_ear_export_control": "/api/v1/contracts/govcon-itar-ear-export-control-audit",
}
# (output key, summary key, kind) per register.
V31_FIELDS = {
    "samgov_exclusion_screening": (
        ("total_vendors", "total_vendors", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("active_exclusion_hits", "active_exclusion_hits", "int"),
        ("total_subcontract_value_usd", "total_subcontract_value_usd", "usd"),
        ("blocked_or_at_risk_value_usd", "blocked_or_at_risk_value_usd", "usd"),
        ("samgov_screening_readiness_pct", "samgov_screening_readiness_pct", "pct"),
    ),
    "eo14028_sbom_ssdf": (
        ("total_products", "total_products", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("open_kev_cve_total", "open_kev_cve_total", "int"),
        ("open_critical_nvd_cve_total", "open_critical_nvd_cve_total", "int"),
        ("avg_ssdf_practice_pct", "avg_ssdf_practice_pct", "num"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_contract_value_usd", "at_risk_contract_value_usd", "usd"),
        ("sbom_ssdf_readiness_pct", "sbom_ssdf_readiness_pct", "pct"),
    ),
    "sca_dba_wage_determination": (
        ("total_contracts", "total_contracts", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("total_labor_headcount", "total_labor_headcount", "int"),
        ("total_annual_labor_value_usd", "total_annual_labor_value_usd", "usd"),
        ("total_back_wage_liability_usd", "total_back_wage_liability_usd", "usd"),
        ("total_unclaimed_price_adj_usd", "total_unclaimed_price_adj_usd", "usd"),
        ("sca_dba_readiness_pct", "sca_dba_readiness_pct", "pct"),
    ),
    "itar_ear_export_control": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("ddtc_lapsed_count", "ddtc_lapsed_count", "int"),
        ("unlicensed_deemed_export_total", "unlicensed_deemed_export_total", "int"),
        ("open_vsd_total", "open_vsd_total", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_contract_value_usd", "at_risk_contract_value_usd", "usd"),
        ("export_control_readiness_pct", "export_control_readiness_pct", "pct"),
    ),
}
V31_TOTAL_KEYS = {
    "samgov_exclusion_screening": "total_vendors",
    "eo14028_sbom_ssdf": "total_products",
    "sca_dba_wage_determination": "total_contracts",
    "itar_ear_export_control": "total_programs",
}
V31_READINESS_KEYS = {
    "samgov_exclusion_screening": "samgov_screening_readiness_pct",
    "eo14028_sbom_ssdf": "sbom_ssdf_readiness_pct",
    "sca_dba_wage_determination": "sca_dba_readiness_pct",
    "itar_ear_export_control": "export_control_readiness_pct",
}


def _v31_org_ok(org):
    return isinstance(org, int) and not isinstance(org, bool)


def _v31_summary(group, org):
    """Return the auditor summary for one v31 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V31_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V31_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def v31_samgov_sbom_sca_itar_rollups(org_id=None):
    """Live 27.7.0-beta.1 rollups for the caller's organization: SAM.gov UEI registration and subcontractor exclusion screenings with status counts, active exclusion hits, subcontract value, blocked or at-risk value and screening readiness; EO 14028 / OMB M-22-18 / NIST SP 800-218 SSDF and SBOM software products with status counts, open KEV and critical NVD CVEs, average SSDF practice share, contract value, at-risk contract value and SBOM / SSDF readiness; SCA and DBA wage determination contracts with status counts, labor headcount, annual labor value, back-wage liability, unclaimed price adjustments and SCA / DBA readiness; and ITAR / EAR export control programs with status counts, lapsed DDTC registrations, unlicensed deemed exports, open Voluntary Self-Disclosures, contract value, at-risk contract value and export control readiness; plus a combined block. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V31_MILESTONE,
        "cert_pack_tier": "v31",
    }
    blocks = {}
    for group, fields in V31_FIELDS.items():
        summ = _v31_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            elif kind == "num":
                block[out_key] = _v30_num(summ, src_key, 100.0)
            else:
                block[out_key] = _v30_pct(summ, src_key)
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V31_TABLES[group]))
        block["audit_endpoint"] = V31_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    readiness = [blocks[g][k] for g, k in V31_READINESS_KEYS.items()]
    sca = blocks["sca_dba_wage_determination"]
    out["combined"] = {
        "total_v31_records": sum(blocks[g][k] for g, k in V31_TOTAL_KEYS.items()),
        "total_at_risk_or_non_compliant_records": sum(
            blocks[g]["at_risk_count"] + blocks[g]["non_compliant_count"] for g in V31_TOTAL_KEYS),
        "combined_back_wage_and_price_adj_usd": round(
            sca["total_back_wage_liability_usd"] + sca["total_unclaimed_price_adj_usd"], 2),
        "combined_at_risk_portfolio_usd": round(
            blocks["samgov_exclusion_screening"]["blocked_or_at_risk_value_usd"]
            + blocks["eo14028_sbom_ssdf"]["at_risk_contract_value_usd"]
            + blocks["itar_ear_export_control"]["at_risk_contract_value_usd"], 2),
        "v31_pack_readiness_pct": round(sum(readiness) / len(readiness), 1) if readiness else 100.0,
    }
    out["frameworks_added"] = list(V31_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out



V32_MILESTONE = "28.1.0-beta.1"
V32_FRAMEWORKS_ADDED = [
    "Shipley Capture Gate 0-4 lifecycle, Black-Hat and Price-to-Win review, teaming agreements and mutual NDAs, Pink / Red / Gold color-team proposal readiness and B&P budget control (FAR 9.6, FAR 31.205-18)",
    "GAO / COFC bid protest and FAR Subpart 33.1 protest governance, FAR 15.506 post-award debriefing, 31 U.S.C. 3553 CICA stay deadlines, FAR Subpart 9.5 OCI mitigation plans and H-Clause Key Personnel substitution",
    "EIA-748 earned value management guidelines, DFARS 252.234-7002 and FAR 52.234-4 EVMS, DCMA EVMS verification, integrated baseline review, CPI / SPI, EAC vs BAC, IPMDAR monthly reporting, management reserve and over-target baseline",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V32_TABLES = {
    "capture_gate_color_teams": "k_govcon_capture_gate_color_teams",
    "protest_oci_key_personnel": "k_govcon_protest_oci_key_personnel",
    "eia748_evm_programs": "k_govcon_eia748_evm_programs",
}
V32_BUILDERS = {
    "capture_gate_color_teams": "build_govcon_capture_gate_color_team_audit",
    "protest_oci_key_personnel": "build_govcon_protest_oci_key_personnel_audit",
    "eia748_evm_programs": "build_govcon_eia748_evm_audit",
}
V32_AUDIT_ENDPOINTS = {
    "capture_gate_color_teams": "/api/v1/contracts/govcon-capture-gate-color-team-audit",
    "protest_oci_key_personnel": "/api/v1/contracts/govcon-protest-oci-key-personnel-audit",
    "eia748_evm_programs": "/api/v1/contracts/govcon-eia748-evm-audit",
}
# (output key, summary key, kind) per register. Capture pursuits use ready / at_risk / blocked; ready is reported as
# compliant and blocked as non-compliant so all three registers share one status vocabulary.
V32_FIELDS = {
    "capture_gate_color_teams": (
        ("total_pursuits", "total_pursuits", "int"),
        ("compliant_count", "ready_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "blocked_count", "int"),
        ("ready_count", "ready_count", "int"),
        ("blocked_count", "blocked_count", "int"),
        ("total_pipeline_tcv_usd", "total_pipeline_tcv_usd", "usd"),
        ("pwin_weighted_tcv_usd", "pwin_weighted_tcv_usd", "usd"),
        ("at_risk_or_blocked_tcv_usd", "at_risk_or_blocked_tcv_usd", "usd"),
        ("capture_readiness_pct", "capture_readiness_pct", "pct"),
    ),
    "protest_oci_key_personnel": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_contract_value_usd", "at_risk_contract_value_usd", "usd"),
        ("protest_oci_readiness_pct", "protest_oci_readiness_pct", "pct"),
    ),
    "eia748_evm_programs": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant_count", "int"),
        ("at_risk_count", "at_risk_count", "int"),
        ("non_compliant_count", "non_compliant_count", "int"),
        ("total_bac_usd", "total_bac_usd", "usd"),
        ("total_eac_usd", "total_eac_usd", "usd"),
        ("portfolio_vac_usd", "portfolio_vac_usd", "usd"),
        ("portfolio_cpi", "portfolio_cpi", "ratio"),
        ("portfolio_spi", "portfolio_spi", "ratio"),
        ("at_risk_or_non_compliant_bac_usd", "at_risk_or_non_compliant_bac_usd", "usd"),
        ("evm_readiness_pct", "evm_readiness_pct", "pct"),
    ),
}
V32_TOTAL_KEYS = {
    "capture_gate_color_teams": "total_pursuits",
    "protest_oci_key_personnel": "total_programs",
    "eia748_evm_programs": "total_programs",
}
V32_AT_RISK_USD_KEYS = {
    "capture_gate_color_teams": "at_risk_or_blocked_tcv_usd",
    "protest_oci_key_personnel": "at_risk_contract_value_usd",
    "eia748_evm_programs": "at_risk_or_non_compliant_bac_usd",
}


def _v32_ratio(summ, key):
    """Portfolio CPI / SPI keep the auditor's 3-decimal precision; an empty register reports 1.0."""
    raw = summ.get(key)
    if raw is None:
        return 1.0
    try:
        return round(float(raw), 3)
    except (TypeError, ValueError):
        return 1.0


def _v32_summary(group, org):
    """Return the auditor summary for one v32 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V32_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V32_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def v32_capture_protest_evm_rollups(org_id=None):
    """Live 28.1.0-beta.1 rollups for the caller's organization: Shipley capture gate and color-team pursuits with ready, at-risk and blocked counts (reported as compliant, at-risk and non-compliant), pipeline TCV, PWin-weighted TCV, at-risk or blocked TCV and capture readiness; bid protest, debriefing, CICA stay, OCI and Key Personnel programs with status counts, portfolio contract value, at-risk contract value and protest / OCI readiness; and EIA-748 / DFARS 252.234-7002 earned value programs with status counts, total BAC, total EAC, portfolio VAC, portfolio CPI and SPI, at-risk or non-compliant BAC and EVM readiness; plus a combined v32_summary. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V32_MILESTONE,
        "cert_pack_tier": "v32",
    }
    blocks = {}
    for group, fields in V32_FIELDS.items():
        summ = _v32_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            elif kind == "ratio":
                block[out_key] = _v32_ratio(summ, src_key)
            else:
                block[out_key] = _v30_pct(summ, src_key)
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V32_TABLES[group]))
        block["audit_endpoint"] = V32_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V32_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V32_TOTAL_KEYS)
    out["v32_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V32_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V32_TOTAL_KEYS),
        "combined_at_risk_usd": round(sum(blocks[g][k] for g, k in V32_AT_RISK_USD_KEYS.items()), 2),
        "overall_readiness_pct": round(compliant * 100.0 / total, 1) if total else 100.0,
    }
    out["frameworks_added"] = list(V32_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V33_MILESTONE = "28.6.0-beta.1"
V33_FRAMEWORKS_ADDED = [
    "Section 508 (FAR Subpart 39.2 / 36 CFR Part 1194) ICT accessibility, WCAG 2.1 Level AA conformance, VPAT 2.5 Rev 508 Accessibility Conformance Reports, assistive technology testing and FAR 39.204 exceptions",
    "SOX Section 404 IT general controls, segregation of duties, change management and quarterly access reviews, material weakness and significant deficiency classification, and ASC 606 revenue recognition steps with contract backlog",
    "OFAC sanctions screening (31 CFR Part 501) against the US Treasury SDN list, FCPA anti-bribery (15 U.S.C. 78dd-1) due diligence and red flags, and CFIUS / FOCI foreign ownership (32 CFR 117.11) mitigation",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V33_TABLES = {
    "section508_vpat_wcag": "k_govcon_sec508_vpat_acrs",
    "sox404_asc606_revenue": "k_govcon_sox404_asc606_controls",
    "ofac_fcpa_cfius_screening": "k_govcon_ofac_fcpa_cfius_screenings",
}
V33_BUILDERS = {
    "section508_vpat_wcag": "build_govcon_sec508_vpat_wcag_audit",
    "sox404_asc606_revenue": "build_govcon_sox404_asc606_revenue_controls_audit",
    "ofac_fcpa_cfius_screening": "build_govcon_ofac_fcpa_cfius_screening_audit",
}
V33_AUDIT_ENDPOINTS = {
    "section508_vpat_wcag": "/api/v1/contracts/govcon-section508-vpat-wcag-audit",
    "sox404_asc606_revenue": "/api/v1/contracts/govcon-sox404-asc606-revenue-controls-audit",
    "ofac_fcpa_cfius_screening": "/api/v1/contracts/govcon-ofac-fcpa-cfius-screening-audit",
}
# (output key, summary key, kind) per register. The v2750-v2770 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V33_FIELDS = {
    "section508_vpat_wcag": (
        ("total_products", "total_products", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("open_sev1_defects", "open_sev1_defects", "int"),
        ("open_sev2_defects", "open_sev2_defects", "int"),
        ("expired_vpat_count", "expired_vpat_count", "int"),
        ("valid_far39_exceptions", "valid_far39_exceptions", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_value_usd", "at_risk_value_usd", "usd"),
        ("accessibility_readiness_pct", "readiness_pct", "pct"),
    ),
    "sox404_asc606_revenue": (
        ("total_controls", "total_controls", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("material_weaknesses", "material_weaknesses", "int"),
        ("significant_deficiencies", "significant_deficiencies", "int"),
        ("total_sod_conflicts", "total_sod_conflicts", "int"),
        ("total_unapproved_changes", "total_unapproved_changes", "int"),
        ("overdue_access_reviews", "overdue_access_reviews", "int"),
        ("total_backlog_revenue_usd", "total_backlog_revenue_usd", "usd"),
        ("at_risk_revenue_usd", "at_risk_revenue_usd", "usd"),
        ("sox404_asc606_readiness_pct", "readiness_pct", "pct"),
    ),
    "ofac_fcpa_cfius_screening": (
        ("total_entities", "total_entities", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("sdn_blocked_count", "sdn_blocked_count", "int"),
        ("potential_match_count", "potential_match_count", "int"),
        ("stale_ofac_screenings", "stale_ofac_screenings", "int"),
        ("open_fcpa_red_flags", "open_fcpa_red_flags", "int"),
        ("unmitigated_foci_count", "unmitigated_foci_count", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("blocked_or_at_risk_usd", "blocked_or_at_risk_usd", "usd"),
        ("screening_readiness_pct", "readiness_pct", "pct"),
    ),
}
V33_TOTAL_KEYS = {
    "section508_vpat_wcag": "total_products",
    "sox404_asc606_revenue": "total_controls",
    "ofac_fcpa_cfius_screening": "total_entities",
}
V33_PORTFOLIO_USD_KEYS = {
    "section508_vpat_wcag": "total_contract_value_usd",
    "sox404_asc606_revenue": "total_backlog_revenue_usd",
    "ofac_fcpa_cfius_screening": "total_contract_value_usd",
}
V33_AT_RISK_USD_KEYS = {
    "section508_vpat_wcag": "at_risk_value_usd",
    "sox404_asc606_revenue": "at_risk_revenue_usd",
    "ofac_fcpa_cfius_screening": "blocked_or_at_risk_usd",
}
V33_READINESS_KEYS = {
    "section508_vpat_wcag": "accessibility_readiness_pct",
    "sox404_asc606_revenue": "sox404_asc606_readiness_pct",
    "ofac_fcpa_cfius_screening": "screening_readiness_pct",
}


def _v33_summary(group, org):
    """Return the auditor summary for one v33 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V33_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V33_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def v33_accessibility_sox_sanctions_rollups(org_id=None):
    """Live 28.6.0-beta.1 rollups for the caller's organization: Section 508 / VPAT 2.5 / WCAG 2.1 AA ICT products with status counts, open severity 1 and 2 defects, expired VPATs, valid FAR 39.204 exceptions, contract value, at-risk value and accessibility readiness; SOX 404 ITGC and ASC 606 revenue controls with status counts, material weaknesses, significant deficiencies, segregation of duties conflicts, unapproved production changes, overdue access reviews, backlog revenue, at-risk revenue and SOX 404 / ASC 606 readiness; and OFAC / FCPA / CFIUS-FOCI foreign-ownership screenings with status counts, SDN blocked and potential match counts, stale OFAC screenings, open FCPA red flags, unmitigated FOCI, contract value, blocked or at-risk value and screening readiness; plus a combined v33_summary with a per-domain breakdown. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V33_MILESTONE,
        "cert_pack_tier": "v33",
    }
    blocks = {}
    for group, fields in V33_FIELDS.items():
        summ = _v33_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                block[out_key] = _v30_pct(summ, src_key)
        if block[V33_TOTAL_KEYS[group]] == 0:
            # The v2750-v2770 auditors report 0.0 readiness for an empty register; an empty register has no gaps.
            block[V33_READINESS_KEYS[group]] = 100.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V33_TABLES[group]))
        block["audit_endpoint"] = V33_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V33_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V33_TOTAL_KEYS)
    out["v33_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V33_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V33_TOTAL_KEYS),
        "combined_portfolio_usd": round(sum(blocks[g][k] for g, k in V33_PORTFOLIO_USD_KEYS.items()), 2),
        "combined_at_risk_usd": round(sum(blocks[g][k] for g, k in V33_AT_RISK_USD_KEYS.items()), 2),
        "overall_readiness_pct": round(compliant * 100.0 / total, 1) if total else 100.0,
        "domains": {
            g: {
                "total_records": blocks[g][V33_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V33_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g][V33_AT_RISK_USD_KEYS[g]],
                "readiness_pct": blocks[g][V33_READINESS_KEYS[g]],
            }
            for g in V33_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V33_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V34_MILESTONE = "28.8.0-beta.1"
V34_FRAMEWORKS_ADDED = [
    "HIPAA Security Rule (45 CFR 164.308-164.316) safeguards, HITECH breach notification (45 CFR 164.404-164.408), business associate agreement execution and PHI encryption at rest and in transit",
    "FAR 52.204-25 Section 889 Part A and Part B, FAR 52.204-30 FASCSA orders, FAR 52.204-27 TikTok / ByteDance and FAR 52.204-23 Kaspersky prohibited-technology representations and subcontract flowdowns",
    "Service Contract Act (FAR Subpart 22.10) and Davis-Bacon Act (FAR Subpart 22.4) wage determinations, health and welfare fringe, WH-347 certified payroll, and OFCCP / VEVRAA affirmative action and VETS-4212 reporting",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V34_TABLES = {
    "hipaa_baa_phi_controls": "k_govcon_hipaa_baa_phi_controls",
    "sec889_fascsa_prohibited_tech": "k_govcon_sec889_fascsa_prohibited_tech_attestations",
    "sca_davis_bacon_ofccp_labor": "k_govcon_sca_dba_ofccp_labor_audits",
}
V34_BUILDERS = {
    "hipaa_baa_phi_controls": "build_govcon_hipaa_baa_phi_controls_audit",
    "sec889_fascsa_prohibited_tech": "build_govcon_sec889_fascsa_prohibited_tech_audit",
    "sca_davis_bacon_ofccp_labor": "build_govcon_sca_davis_bacon_ofccp_labor_audit",
}
V34_AUDIT_ENDPOINTS = {
    "hipaa_baa_phi_controls": "/api/v1/contracts/govcon-hipaa-baa-phi-controls-audit",
    "sec889_fascsa_prohibited_tech": "/api/v1/contracts/govcon-sec889-fascsa-prohibited-tech-audit",
    "sca_davis_bacon_ofccp_labor": "/api/v1/contracts/govcon-sca-davis-bacon-ofccp-labor-audit",
}
# (output key, summary key, kind) per register. The v2800-v2820 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V34_FIELDS = {
    "hipaa_baa_phi_controls": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_baa_count", "missing_baa_count", "int"),
        ("unencrypted_phi_count", "unencrypted_phi_count", "int"),
        ("stale_sra_count", "stale_sra_count", "int"),
        ("short_retention_count", "short_retention_count", "int"),
        ("open_phi_breaches_total", "open_phi_breaches_total", "int"),
        ("overdue_breach_notifications", "overdue_breach_notifications", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("hipaa_readiness_pct", "readiness_pct", "pct"),
    ),
    "sec889_fascsa_prohibited_tech": (
        ("total_suppliers", "total_suppliers", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("sec889_violations", "sec889_violations", "int"),
        ("fascsa_hit_count", "fascsa_hit_count", "int"),
        ("fascsa_unscreened_count", "fascsa_unscreened_count", "int"),
        ("tiktok_or_kaspersky_violations", "tiktok_or_kaspersky_violations", "int"),
        ("stale_sam_rep_count", "stale_sam_rep_count", "int"),
        ("missing_flowdown_count", "missing_flowdown_count", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("prohibited_tech_readiness_pct", "readiness_pct", "pct"),
    ),
    "sca_davis_bacon_ofccp_labor": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("stale_wd_count", "stale_wd_count", "int"),
        ("hw_fringe_deficiencies", "hw_fringe_deficiencies", "int"),
        ("missing_wh347_count", "missing_wh347_count", "int"),
        ("stale_ofccp_aap_count", "stale_ofccp_aap_count", "int"),
        ("missing_vets4212_count", "missing_vets4212_count", "int"),
        ("total_underpaid_workers", "total_underpaid_workers", "int"),
        ("total_back_wages_exposure_usd", "total_back_wages_exposure_usd", "usd"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("labor_readiness_pct", "readiness_pct", "pct"),
    ),
}
V34_TOTAL_KEYS = {
    "hipaa_baa_phi_controls": "total_programs",
    "sec889_fascsa_prohibited_tech": "total_suppliers",
    "sca_davis_bacon_ofccp_labor": "total_programs",
}
V34_PORTFOLIO_USD_KEYS = {
    "hipaa_baa_phi_controls": "total_contract_value_usd",
    "sec889_fascsa_prohibited_tech": "total_contract_value_usd",
    "sca_davis_bacon_ofccp_labor": "total_contract_value_usd",
}
V34_AT_RISK_USD_KEYS = {
    "hipaa_baa_phi_controls": "at_risk_or_non_compliant_usd",
    "sec889_fascsa_prohibited_tech": "at_risk_or_non_compliant_usd",
    "sca_davis_bacon_ofccp_labor": "at_risk_or_non_compliant_usd",
}
V34_READINESS_KEYS = {
    "hipaa_baa_phi_controls": "hipaa_readiness_pct",
    "sec889_fascsa_prohibited_tech": "prohibited_tech_readiness_pct",
    "sca_davis_bacon_ofccp_labor": "labor_readiness_pct",
}


def _v34_summary(group, org):
    """Return the auditor summary for one v34 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V34_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V34_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def v34_hipaa_sec889_labor_rollups(org_id=None):
    """Live 28.8.0-beta.1 rollups for the caller's organization: HIPAA Security Rule / HITECH breach notification / BAA and PHI controls with status counts, missing BAA, unencrypted PHI, stale security risk analysis, short retention, open PHI breaches, overdue breach notifications, contract value, at-risk or non-compliant value and HIPAA readiness; FAR Section 889 / FASCSA / TikTok / Kaspersky prohibited-technology attestations with status counts, Section 889 violations, FASCSA hits and unscreened suppliers, TikTok or Kaspersky violations, stale SAM representations, missing flowdowns, contract value, at-risk or non-compliant value and prohibited-tech readiness; and SCA / Davis-Bacon / OFCCP labor-compliance programs with status counts, stale wage determinations, health and welfare fringe deficiencies, missing WH-347 certified payroll, stale OFCCP affirmative action plans, missing VETS-4212 reports, underpaid workers, back-wages exposure, contract value, at-risk or non-compliant value and labor readiness; plus a combined v34_summary with a per-domain breakdown. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V34_MILESTONE,
        "cert_pack_tier": "v34",
    }
    blocks = {}
    for group, fields in V34_FIELDS.items():
        summ = _v34_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                block[out_key] = _v30_pct(summ, src_key)
        if block[V34_TOTAL_KEYS[group]] == 0:
            # The v2800-v2820 auditors report 0.0 readiness for an empty register; an empty register has no gaps.
            block[V34_READINESS_KEYS[group]] = 100.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V34_TABLES[group]))
        block["audit_endpoint"] = V34_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V34_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V34_TOTAL_KEYS)
    out["v34_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V34_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V34_TOTAL_KEYS),
        "combined_portfolio_usd": round(sum(blocks[g][k] for g, k in V34_PORTFOLIO_USD_KEYS.items()), 2),
        "combined_at_risk_usd": round(sum(blocks[g][k] for g, k in V34_AT_RISK_USD_KEYS.items()), 2),
        "overall_readiness_pct": round(compliant * 100.0 / total, 1) if total else 100.0,
        "domains": {
            g: {
                "total_records": blocks[g][V34_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V34_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g][V34_AT_RISK_USD_KEYS[g]],
                "readiness_pct": blocks[g][V34_READINESS_KEYS[g]],
            }
            for g in V34_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V34_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V35_MILESTONE = "29.0.0-beta.1"
V35_FRAMEWORKS_ADDED = [
    "GSA MAS / GWAC Industrial Funding Fee (0.75% IFF) remittance, Price Reductions Clause (GSAR 552.238-81 PRC), Transactional Data Reporting (GSAR 552.238-80 TDR) and Basis-of-Award commercial sales practice tracking",
    "FAA / EASA AS9100D aerospace quality certification and surveillance, RTCA DO-178C design assurance levels (DAL A-E) and MC/DC structural readiness, and DO-326A / ED-202A airworthiness security threat assessment",
    "USCG MTSA (33 CFR Part 101 Subpart F and Part 105) facility security officer cyber duties, approved cyber plans, IT / OT segmentation, MFA and drills, and IMO MSC.428(98) maritime cyber risk in the safety management system",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V35_TABLES = {
    "gsa_mas_iff_prc": "k_govcon_gsa_mas_iff_prc_audits",
    "as9100d_do178c_aviation": "k_govcon_as9100d_do178c_aviation_audits",
    "mtsa_imo_maritime_cyber": "k_govcon_mtsa_imo_maritime_cyber_audits",
}
V35_BUILDERS = {
    "gsa_mas_iff_prc": "build_govcon_gsa_mas_iff_prc_audit",
    "as9100d_do178c_aviation": "build_govcon_as9100d_do178c_aviation_audit",
    "mtsa_imo_maritime_cyber": "build_govcon_mtsa_imo_maritime_cyber_audit",
}
V35_AUDIT_ENDPOINTS = {
    "gsa_mas_iff_prc": "/api/v1/contracts/govcon-gsa-mas-iff-prc-audit",
    "as9100d_do178c_aviation": "/api/v1/contracts/govcon-as9100d-do178c-aviation-audit",
    "mtsa_imo_maritime_cyber": "/api/v1/contracts/govcon-mtsa-imo-maritime-cyber-audit",
}
# (output key, summary key, kind) per register. The v2840-v2860 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V35_FIELDS = {
    "gsa_mas_iff_prc": (
        ("total_schedules", "total_vehicles", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("tdr_enrolled_count", "tdr_enrolled_count", "int"),
        ("iff_overdue_count", "iff_overdue_count", "int"),
        ("iff_shortfall_count", "iff_shortfall_count", "int"),
        ("total_iff_shortfall_usd", "total_iff_shortfall_usd", "usd"),
        ("prc_trigger_vehicles", "prc_trigger_vehicles", "int"),
        ("total_prc_exposure_usd", "total_prc_exposure_usd", "usd"),
        ("stale_catalog_count", "stale_catalog_count", "int"),
        ("stale_ioa_cav_count", "stale_ioa_cav_count", "int"),
        ("total_contract_ceiling_usd", "total_contract_ceiling_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("gsa_readiness_pct", "readiness_pct", "pct"),
    ),
    "as9100d_do178c_aviation": (
        ("total_programs", "total_systems", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("dal_a_count", "dal_a_count", "int"),
        ("invalid_as9100d_certs", "invalid_as9100d_certs", "int"),
        ("stale_surveillance_count", "stale_surveillance_count", "int"),
        ("mcdc_deficiency_count", "mcdc_deficiency_count", "int"),
        ("missing_do326a_count", "missing_do326a_count", "int"),
        ("unscreened_as5553_count", "unscreened_as5553_count", "int"),
        ("total_open_airworthiness_findings", "total_open_airworthiness_findings", "int"),
        ("total_program_value_usd", "total_program_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("aviation_readiness_pct", "readiness_pct", "pct"),
    ),
    "mtsa_imo_maritime_cyber": (
        ("total_assets", "total_assets", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_cyso_count", "missing_cyso_count", "int"),
        ("unapproved_cyber_plan_count", "unapproved_cyber_plan_count", "int"),
        ("unsegmented_it_ot_count", "unsegmented_it_ot_count", "int"),
        ("missing_mfa_count", "missing_mfa_count", "int"),
        ("stale_drill_count", "stale_drill_count", "int"),
        ("missing_imo_sms_count", "missing_imo_sms_count", "int"),
        ("total_unreported_incidents", "total_unreported_incidents", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("maritime_readiness_pct", "readiness_pct", "pct"),
    ),
}
V35_TOTAL_KEYS = {
    "gsa_mas_iff_prc": "total_schedules",
    "as9100d_do178c_aviation": "total_programs",
    "mtsa_imo_maritime_cyber": "total_assets",
}
V35_PORTFOLIO_USD_KEYS = {
    "gsa_mas_iff_prc": "total_contract_ceiling_usd",
    "as9100d_do178c_aviation": "total_program_value_usd",
    "mtsa_imo_maritime_cyber": "total_contract_value_usd",
}
V35_READINESS_KEYS = {
    "gsa_mas_iff_prc": "gsa_readiness_pct",
    "as9100d_do178c_aviation": "aviation_readiness_pct",
    "mtsa_imo_maritime_cyber": "maritime_readiness_pct",
}


def _v35_summary(group, org):
    """Return the auditor summary for one v35 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V35_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V35_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v35_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v35_gsa_aviation_maritime_rollups(org_id=None):
    """Live 29.0.0-beta.1 rollups for the caller's organization: GSA MAS / GWAC IFF, Price Reductions Clause, TDR and Basis-of-Award schedules with status counts, TDR enrollment, IFF overdue and shortfall counts, IFF shortfall and PRC exposure, stale GSA Advantage catalogs, stale IOA contractor assessment visits, contract ceiling, at-risk or non-compliant ceiling and GSA readiness; FAA / EASA AS9100D, DO-178C and DO-326A aviation programs with status counts, DAL A systems, invalid AS9100D certificates, stale surveillance, MC/DC deficiencies, missing DO-326A threat assessments, unscreened AS5553 counterfeit parts checks, open airworthiness findings, program value, at-risk or non-compliant value and aviation readiness; and USCG MTSA / IMO MSC.428(98) maritime cyber assets with status counts, missing cyber security officers, unapproved cyber plans, unsegmented IT / OT, missing MFA, stale drills, missing IMO safety management system cyber risk, unreported incidents, contract value, at-risk or non-compliant value and maritime readiness; plus a combined v35_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V35_MILESTONE,
        "cert_pack_tier": "v35",
    }
    blocks = {}
    for group, fields in V35_FIELDS.items():
        summ = _v35_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v2840-v2860 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V35_TABLES[group]))
        block["audit_endpoint"] = V35_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V35_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V35_TOTAL_KEYS)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v35_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V35_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V35_TOTAL_KEYS),
        "total_portfolio_usd": round(sum(blocks[g][k] for g, k in V35_PORTFOLIO_USD_KEYS.items()), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_or_non_compliant_usd"] for g in V35_TOTAL_KEYS), 2),
        "combined_readiness_pct": readiness,
        "status": _v35_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g][V35_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V35_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g]["at_risk_or_non_compliant_usd"],
                "readiness_pct": blocks[g][V35_READINESS_KEYS[g]],
            }
            for g in V35_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V35_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out



V36_MILESTONE = "29.3.0-beta.1"
V36_FRAMEWORKS_ADDED = [
    "NERC CIP (CIP-002 through CIP-014) Bulk Electric System (BES) and energy utility contract cyber compliance: ESP segmentation, 35-day patch mitigation, configuration baselines, supply chain risk management and E-ISAC drills",
    "FDA 21 CFR Part 11 electronic records and signatures, IEC 62304 software safety classes and FD&C Section 524B medical-device and life-sciences cyber compliance: audit trails, e-signature MFA, CSV, SBOM and penetration testing",
    "TSA Pipeline Security Directive SD02E and Freight / Passenger Rail Security Directives SD 1580/82-2022-01 surface-transport OT cyber compliance: approved cyber implementation plans, IT / OT DMZ segmentation, MFA, OT monitoring and CISA 24-hour incident reporting",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V36_TABLES = {
    "nerc_cip_bes_energy": "k_govcon_nerc_cip_bes_energy_audits",
    "fda_part11_iec62304_medtech": "k_govcon_fda_part11_iec62304_medtech_audits",
    "tsa_pipeline_rail_ot_cyber": "k_govcon_tsa_pipeline_rail_ot_cyber_audits",
}
V36_BUILDERS = {
    "nerc_cip_bes_energy": "build_govcon_nerc_cip_bes_energy_audit",
    "fda_part11_iec62304_medtech": "build_govcon_fda_part11_iec62304_medtech_audit",
    "tsa_pipeline_rail_ot_cyber": "build_govcon_tsa_pipeline_rail_ot_cyber_audit",
}
V36_AUDIT_ENDPOINTS = {
    "nerc_cip_bes_energy": "/api/v1/contracts/govcon-nerc-cip-bes-energy-audit",
    "fda_part11_iec62304_medtech": "/api/v1/contracts/govcon-fda-part11-iec62304-medtech-audit",
    "tsa_pipeline_rail_ot_cyber": "/api/v1/contracts/govcon-tsa-pipeline-rail-ot-cyber-audit",
}
# (output key, summary key, kind) per register. The v2890-v2910 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V36_FIELDS = {
    "nerc_cip_bes_energy": (
        ("total_sites", "total_sites", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("unsegmented_esp_count", "unsegmented_esp_count", "int"),
        ("overdue_35d_patch_count", "overdue_35d_patch_count", "int"),
        ("untracked_baseline_count", "untracked_baseline_count", "int"),
        ("missing_scrm_count", "missing_scrm_count", "int"),
        ("stale_eisac_drill_count", "stale_eisac_drill_count", "int"),
        ("total_unreported_eisac_incidents", "total_unreported_eisac_incidents", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("energy_readiness_pct", "readiness_pct", "pct"),
    ),
    "fda_part11_iec62304_medtech": (
        ("total_systems", "total_systems", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_audit_trail_count", "missing_audit_trail_count", "int"),
        ("missing_esig_mfa_count", "missing_esig_mfa_count", "int"),
        ("stale_csv_count", "stale_csv_count", "int"),
        ("missing_sec524b_sbom_count", "missing_sec524b_sbom_count", "int"),
        ("stale_pen_test_count", "stale_pen_test_count", "int"),
        ("total_open_critical_cves_over_30d", "total_open_critical_cves_over_30d", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("medtech_readiness_pct", "readiness_pct", "pct"),
    ),
    "tsa_pipeline_rail_ot_cyber": (
        ("total_corridors", "total_corridors", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("unapproved_cip_count", "unapproved_cip_count", "int"),
        ("unsegmented_it_ot_dmz_count", "unsegmented_it_ot_dmz_count", "int"),
        ("missing_mfa_count", "missing_mfa_count", "int"),
        ("missing_ot_monitoring_count", "missing_ot_monitoring_count", "int"),
        ("stale_cap_audit_count", "stale_cap_audit_count", "int"),
        ("total_unreported_cisa_24h_incidents", "total_unreported_cisa_24h_incidents", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("transport_readiness_pct", "readiness_pct", "pct"),
    ),
}
V36_TOTAL_KEYS = {
    "nerc_cip_bes_energy": "total_sites",
    "fda_part11_iec62304_medtech": "total_systems",
    "tsa_pipeline_rail_ot_cyber": "total_corridors",
}
V36_PORTFOLIO_USD_KEYS = {
    "nerc_cip_bes_energy": "total_contract_value_usd",
    "fda_part11_iec62304_medtech": "total_contract_value_usd",
    "tsa_pipeline_rail_ot_cyber": "total_contract_value_usd",
}
V36_READINESS_KEYS = {
    "nerc_cip_bes_energy": "energy_readiness_pct",
    "fda_part11_iec62304_medtech": "medtech_readiness_pct",
    "tsa_pipeline_rail_ot_cyber": "transport_readiness_pct",
}


def _v36_summary(group, org):
    """Return the auditor summary for one v36 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V36_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V36_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v36_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v36_energy_medtech_transport_rollups(org_id=None):
    """Live 29.3.0-beta.1 rollups for the caller's organization: NERC CIP BES energy utility sites with status counts, unsegmented ESPs, overdue 35-day patches, untracked baselines, missing SCRM plans, stale E-ISAC drills, unreported E-ISAC incidents, contract value, at-risk or non-compliant value and energy readiness; FDA 21 CFR Part 11 / IEC 62304 / FD&C Section 524B medical-device systems with status counts, missing audit trails, missing e-signature MFA, stale CSV, missing Section 524B SBOMs, stale penetration tests, open critical CVEs over 30 days, contract value, at-risk or non-compliant value and medtech readiness; and TSA pipeline (SD02E) and freight / passenger rail (SD 1580/82-2022-01) surface-transport OT corridors with status counts, unapproved cyber implementation plans, unsegmented IT / OT DMZs, missing MFA, missing OT monitoring, stale CAP audits, unreported CISA 24-hour incidents, contract value, at-risk or non-compliant value and transport readiness; plus a combined v36_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V36_MILESTONE,
        "cert_pack_tier": "v36",
    }
    blocks = {}
    for group, fields in V36_FIELDS.items():
        summ = _v36_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v2890-v2910 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V36_TABLES[group]))
        block["audit_endpoint"] = V36_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V36_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V36_TOTAL_KEYS)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v36_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V36_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V36_TOTAL_KEYS),
        "total_portfolio_usd": round(sum(blocks[g][k] for g, k in V36_PORTFOLIO_USD_KEYS.items()), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_or_non_compliant_usd"] for g in V36_TOTAL_KEYS), 2),
        "combined_readiness_pct": readiness,
        "status": _v36_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g][V36_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V36_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g]["at_risk_or_non_compliant_usd"],
                "readiness_pct": blocks[g][V36_READINESS_KEYS[g]],
            }
            for g in V36_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V36_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V37_MILESTONE = "29.4.0-beta.1"
V37_FRAMEWORKS_ADDED = [
    "PCI-DSS v4.0.1 and NACHA / ACH payment cardholder data environment (CDE) and merchant-contract compliance: CDE segmentation, PAN encryption or tokenization, CDE MFA, payment-page script integrity, quarterly ASV scans and annual AOC / ROC attestation",
    "FERPA (34 CFR Part 99) and GLBA Safeguards Rule (16 CFR Part 314) higher-education and financial-services data-protection compliance: qualified individual, encryption in transit and at rest, MFA, FERPA data-protection agreements, board reports, vulnerability scans and FTC 30-day breach notice",
    "NIST AI RMF 1.0 (AI 100-1) and OMB M-24-10 federal and enterprise AI governance and high-impact system compliance: AI impact assessments, independent red-team evaluations, human oversight, AI use-case inventory, bias and drift reviews and RMF Govern reviews",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V37_TABLES = {
    "pci_dss_v4_nacha_cde": "k_govcon_pci_dss_v4_nacha_cde_audits",
    "ferpa_glba_safeguards": "k_govcon_ferpa_glba_safeguards_audits",
    "nist_ai_rmf_omb_m2410": "k_govcon_nist_ai_rmf_omb_m2410_audits",
}
V37_BUILDERS = {
    "pci_dss_v4_nacha_cde": "build_govcon_pci_dss_v4_nacha_cde_audit",
    "ferpa_glba_safeguards": "build_govcon_ferpa_glba_safeguards_audit",
    "nist_ai_rmf_omb_m2410": "build_govcon_nist_ai_rmf_omb_m2410_audit",
}
V37_AUDIT_ENDPOINTS = {
    "pci_dss_v4_nacha_cde": "/api/v1/contracts/govcon-pci-dss-v4-nacha-cde-audit",
    "ferpa_glba_safeguards": "/api/v1/contracts/govcon-ferpa-glba-safeguards-audit",
    "nist_ai_rmf_omb_m2410": "/api/v1/contracts/govcon-nist-ai-rmf-omb-m2410-audit",
}
# (output key, summary key, kind) per register. The v2930-v2950 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V37_FIELDS = {
    "pci_dss_v4_nacha_cde": (
        ("total_environments", "total_environments", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("unsegmented_cde_count", "unsegmented_cde_count", "int"),
        ("unencrypted_pan_count", "unencrypted_pan_count", "int"),
        ("missing_cde_mfa_count", "missing_cde_mfa_count", "int"),
        ("missing_script_integrity_count", "missing_script_integrity_count", "int"),
        ("stale_asv_scan_count", "stale_asv_scan_count", "int"),
        ("stale_aoc_roc_count", "stale_aoc_roc_count", "int"),
        ("total_unreported_incidents", "total_unreported_incidents", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("payments_readiness_pct", "readiness_pct", "pct"),
    ),
    "ferpa_glba_safeguards": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_qualified_individual_count", "missing_qualified_individual_count", "int"),
        ("unencrypted_data_count", "unencrypted_data_count", "int"),
        ("missing_mfa_count", "missing_mfa_count", "int"),
        ("missing_ferpa_dpa_count", "missing_ferpa_dpa_count", "int"),
        ("stale_board_report_count", "stale_board_report_count", "int"),
        ("stale_vuln_scan_count", "stale_vuln_scan_count", "int"),
        ("total_unreported_ftc_breaches", "total_unreported_ftc_breaches", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("privacy_readiness_pct", "readiness_pct", "pct"),
    ),
    "nist_ai_rmf_omb_m2410": (
        ("total_systems", "total_systems", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_impact_assessment_count", "missing_impact_assessment_count", "int"),
        ("missing_red_team_eval_count", "missing_red_team_eval_count", "int"),
        ("missing_human_oversight_count", "missing_human_oversight_count", "int"),
        ("missing_inventory_count", "missing_inventory_count", "int"),
        ("stale_bias_drift_review_count", "stale_bias_drift_review_count", "int"),
        ("stale_rmf_govern_review_count", "stale_rmf_govern_review_count", "int"),
        ("total_unmitigated_high_ai_risks", "total_unmitigated_high_ai_risks", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("ai_readiness_pct", "readiness_pct", "pct"),
    ),
}
V37_TOTAL_KEYS = {
    "pci_dss_v4_nacha_cde": "total_environments",
    "ferpa_glba_safeguards": "total_programs",
    "nist_ai_rmf_omb_m2410": "total_systems",
}
V37_PORTFOLIO_USD_KEYS = {
    "pci_dss_v4_nacha_cde": "total_contract_value_usd",
    "ferpa_glba_safeguards": "total_contract_value_usd",
    "nist_ai_rmf_omb_m2410": "total_contract_value_usd",
}
V37_READINESS_KEYS = {
    "pci_dss_v4_nacha_cde": "payments_readiness_pct",
    "ferpa_glba_safeguards": "privacy_readiness_pct",
    "nist_ai_rmf_omb_m2410": "ai_readiness_pct",
}


def _v37_summary(group, org):
    """Return the auditor summary for one v37 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V37_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V37_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v37_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v37_payments_privacy_ai_rollups(org_id=None):
    """Live 29.4.0-beta.1 rollups for the caller's organization: PCI-DSS v4.0.1 and NACHA / ACH payment cardholder data environments with status counts, unsegmented CDEs, unencrypted PANs, missing CDE MFA, missing payment-page script integrity, stale ASV scans, stale AOC / ROC attestations, unreported card brand incidents, contract value, at-risk or non-compliant value and payments readiness; FERPA (34 CFR Part 99) and GLBA Safeguards Rule (16 CFR Part 314) higher-education and financial-services programs with status counts, missing qualified individuals, unencrypted data, missing MFA, missing FERPA data-protection agreements, stale board reports, stale vulnerability scans, unreported FTC 30-day breaches, contract value, at-risk or non-compliant value and privacy readiness; and NIST AI RMF 1.0 and OMB M-24-10 AI systems with status counts, missing impact assessments, missing independent red-team evaluations, missing human oversight, missing inventory entries, stale bias and drift reviews, stale RMF Govern reviews, unmitigated high AI risks, contract value, at-risk or non-compliant value and AI readiness; plus a combined v37_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V37_MILESTONE,
        "cert_pack_tier": "v37",
    }
    blocks = {}
    for group, fields in V37_FIELDS.items():
        summ = _v37_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v2930-v2950 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V37_TABLES[group]))
        block["audit_endpoint"] = V37_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V37_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V37_TOTAL_KEYS)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v37_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V37_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V37_TOTAL_KEYS),
        "total_portfolio_usd": round(sum(blocks[g][k] for g, k in V37_PORTFOLIO_USD_KEYS.items()), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_or_non_compliant_usd"] for g in V37_TOTAL_KEYS), 2),
        "combined_readiness_pct": readiness,
        "status": _v37_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g][V37_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V37_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g]["at_risk_or_non_compliant_usd"],
                "readiness_pct": blocks[g][V37_READINESS_KEYS[g]],
            }
            for g in V37_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V37_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V38_MILESTONE = "29.6.0-beta.1"
V38_FRAMEWORKS_ADDED = [
    "FBI CJIS Security Policy v5.9.5 law-enforcement and state / local justice contractor compliance: signed CJIS Security Addendum, FIPS 140 encryption of CJI, advanced authentication MFA, fingerprint background checks, annual security awareness training, triennial CSA audit and 1-hour CJI incident reporting",
    "IRS Publication 1075 federal tax information (FTI) safeguards for state revenue and benefits contractor programs: signed Exhibit 7 contract language, FTI encryption in transit and at rest, 10-year background investigations, US-only FTI access, annual Safeguard Security Report filing, IRS safeguard inspections and 24-hour FTI disclosure reporting",
    "NYDFS 23 NYCRR Part 500 (Second Amendment) financial-services and insurer cyber compliance: designated CISO with annual board reporting, MFA for all accounts, privileged access limits and PAM vaulting, endpoint detection and SIEM monitoring, annual certification of compliance, annual penetration testing and 72-hour cyber event notice",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V38_TABLES = {
    "fbi_cjis_v595_justice": "k_govcon_fbi_cjis_v595_justice_audits",
    "irs_pub1075_fti_safeguards": "k_govcon_irs_pub1075_fti_safeguards_audits",
    "nydfs_part500_finserv": "k_govcon_nydfs_part500_finserv_audits",
}
V38_BUILDERS = {
    "fbi_cjis_v595_justice": "build_govcon_fbi_cjis_v595_justice_audit",
    "irs_pub1075_fti_safeguards": "build_govcon_irs_pub1075_fti_safeguards_audit",
    "nydfs_part500_finserv": "build_govcon_nydfs_part500_finserv_audit",
}
V38_AUDIT_ENDPOINTS = {
    "fbi_cjis_v595_justice": "/api/v1/contracts/govcon-fbi-cjis-v595-justice-audit",
    "irs_pub1075_fti_safeguards": "/api/v1/contracts/govcon-irs-pub1075-fti-safeguards-audit",
    "nydfs_part500_finserv": "/api/v1/contracts/govcon-nydfs-part500-finserv-audit",
}
# (output key, summary key, kind) per register. The v2970-v2990 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V38_FIELDS = {
    "fbi_cjis_v595_justice": (
        ("total_systems", "total_systems", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_addendum_count", "missing_addendum_count", "int"),
        ("missing_fips_encryption_count", "missing_fips_encryption_count", "int"),
        ("missing_mfa_count", "missing_mfa_count", "int"),
        ("missing_fingerprint_bg_count", "missing_fingerprint_bg_count", "int"),
        ("stale_awareness_training_count", "stale_awareness_training_count", "int"),
        ("stale_triennial_audit_count", "stale_triennial_audit_count", "int"),
        ("total_unreported_cji_incidents", "total_unreported_cji_incidents", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("justice_readiness_pct", "readiness_pct", "pct"),
    ),
    "irs_pub1075_fti_safeguards": (
        ("total_programs", "total_programs", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_exhibit_7_count", "missing_exhibit_7_count", "int"),
        ("missing_fti_encryption_count", "missing_fti_encryption_count", "int"),
        ("missing_10yr_bg_count", "missing_10yr_bg_count", "int"),
        ("offshore_violation_count", "offshore_violation_count", "int"),
        ("stale_ssr_filing_count", "stale_ssr_filing_count", "int"),
        ("stale_inspection_count", "stale_inspection_count", "int"),
        ("total_unreported_fti_disclosures", "total_unreported_fti_disclosures", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("fti_readiness_pct", "readiness_pct", "pct"),
    ),
    "nydfs_part500_finserv": (
        ("total_entities", "total_entities", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_ciso_board_count", "missing_ciso_board_count", "int"),
        ("missing_mfa_count", "missing_mfa_count", "int"),
        ("missing_pam_count", "missing_pam_count", "int"),
        ("missing_edr_siem_count", "missing_edr_siem_count", "int"),
        ("stale_annual_cert_count", "stale_annual_cert_count", "int"),
        ("stale_pentest_count", "stale_pentest_count", "int"),
        ("total_unreported_cyber_events", "total_unreported_cyber_events", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("finserv_readiness_pct", "readiness_pct", "pct"),
    ),
}
V38_TOTAL_KEYS = {
    "fbi_cjis_v595_justice": "total_systems",
    "irs_pub1075_fti_safeguards": "total_programs",
    "nydfs_part500_finserv": "total_entities",
}
V38_PORTFOLIO_USD_KEYS = {
    "fbi_cjis_v595_justice": "total_contract_value_usd",
    "irs_pub1075_fti_safeguards": "total_contract_value_usd",
    "nydfs_part500_finserv": "total_contract_value_usd",
}
V38_READINESS_KEYS = {
    "fbi_cjis_v595_justice": "justice_readiness_pct",
    "irs_pub1075_fti_safeguards": "fti_readiness_pct",
    "nydfs_part500_finserv": "finserv_readiness_pct",
}


def _v38_summary(group, org):
    """Return the auditor summary for one v38 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V38_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V38_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v38_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v38_justice_fti_nydfs_rollups(org_id=None):
    """Live 29.6.0-beta.1 rollups for the caller's organization: FBI CJIS Security Policy v5.9.5 law-enforcement and state / local justice contractor systems with status counts, missing CJIS Security Addenda, missing FIPS 140 CJI encryption, missing advanced authentication MFA, missing fingerprint background checks, stale security awareness training, stale triennial CSA audits, unreported 1-hour CJI incidents, contract value, at-risk or non-compliant value and justice readiness; IRS Publication 1075 FTI safeguards for state revenue and benefits contractor programs with status counts, missing Exhibit 7 contract language, missing FTI encryption, missing 10-year background investigations, offshore FTI access violations, stale Safeguard Security Report filings, stale IRS safeguard inspections, unreported 24-hour FTI disclosures, contract value, at-risk or non-compliant value and FTI readiness; and NYDFS 23 NYCRR Part 500 (Second Amendment) financial-services and insurer entities with status counts, missing designated CISO board reporting, missing MFA for all accounts, missing PAM vaulting, missing endpoint detection and SIEM monitoring, stale annual certifications, stale penetration tests, unreported 72-hour cyber events, contract value, at-risk or non-compliant value and financial-services readiness; plus a combined v38_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V38_MILESTONE,
        "cert_pack_tier": "v38",
    }
    blocks = {}
    for group, fields in V38_FIELDS.items():
        summ = _v38_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v2970-v2990 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V38_TABLES[group]))
        block["audit_endpoint"] = V38_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V38_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V38_TOTAL_KEYS)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v38_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V38_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V38_TOTAL_KEYS),
        "total_portfolio_usd": round(sum(blocks[g][k] for g, k in V38_PORTFOLIO_USD_KEYS.items()), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_or_non_compliant_usd"] for g in V38_TOTAL_KEYS), 2),
        "combined_readiness_pct": readiness,
        "status": _v38_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g][V38_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V38_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g]["at_risk_or_non_compliant_usd"],
                "readiness_pct": blocks[g][V38_READINESS_KEYS[g]],
            }
            for g in V38_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V38_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V39_MILESTONE = "29.7.0-beta.1"
V39_FRAMEWORKS_ADDED = [
    "SEC cyber disclosure (17 CFR 229.106, Form 8-K Item 1.05 and Form 10-K Item 1C) public-company issuer compliance: materiality assessment committee, board cyber oversight charter, CISO expertise disclosure, third-party vendor risk process, annual 10-K Item 1C filing, 8-K incident tabletop drills and 4-business-day Form 8-K Item 1.05 filing",
    "EU NIS2 Directive (2022/2555) and DORA (2022/2554) multinational enterprise and ICT-provider resilience: management body cyber training, ICT third-party register, supply-chain contract clauses, continuity and failover plan, ICT risk framework review, TLPT resilience testing and 24-hour early-warning incident notice",
    "NIST SP 800-161 Rev. 1 C-SCRM and EO 14028 / OMB M-22-18 federal software supply-chain and SBOM attestation: signed CISA self-attestation, CycloneDX or SPDX SBOM delivery, signed builds and provenance, supplier C-SCRM risk tiering, SBOM refresh, C-SCRM plan review and no open critical SBOM CVEs",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V39_TABLES = {
    "sec_cyber_8k_10k_disclosure": "k_govcon_sec_cyber_8k_10k_disclosure_audits",
    "eu_nis2_dora_ict_resilience": "k_govcon_eu_nis2_dora_ict_resilience_audits",
    "nist_800_161_eo14028_sbom": "k_govcon_nist_800_161_eo14028_sbom_audits",
}
V39_BUILDERS = {
    "sec_cyber_8k_10k_disclosure": "build_govcon_sec_cyber_8k_10k_disclosure_audit",
    "eu_nis2_dora_ict_resilience": "build_govcon_eu_nis2_dora_ict_resilience_audit",
    "nist_800_161_eo14028_sbom": "build_govcon_nist_800_161_eo14028_sbom_audit",
}
V39_AUDIT_ENDPOINTS = {
    "sec_cyber_8k_10k_disclosure": "/api/v1/contracts/govcon-sec-cyber-8k-10k-disclosure-audit",
    "eu_nis2_dora_ict_resilience": "/api/v1/contracts/govcon-eu-nis2-dora-ict-resilience-audit",
    "nist_800_161_eo14028_sbom": "/api/v1/contracts/govcon-nist-800-161-eo14028-sbom-audit",
}
# (output key, summary key, kind) per register. The v3010-v3030 auditors report compliant / at_risk / non_compliant
# without the _count suffix; they are reported as *_count so all three domains share one status vocabulary.
V39_FIELDS = {
    "sec_cyber_8k_10k_disclosure": (
        ("total_issuers", "total_issuers", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_materiality_committee_count", "missing_materiality_committee_count", "int"),
        ("missing_board_oversight_count", "missing_board_oversight_count", "int"),
        ("missing_ciso_disclosure_count", "missing_ciso_disclosure_count", "int"),
        ("missing_third_party_risk_count", "missing_third_party_risk_count", "int"),
        ("stale_10k_item1c_count", "stale_10k_item1c_count", "int"),
        ("stale_8k_drill_count", "stale_8k_drill_count", "int"),
        ("total_overdue_8k_filings", "total_overdue_8k_filings", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("disclosure_readiness_pct", "readiness_pct", "pct"),
    ),
    "eu_nis2_dora_ict_resilience": (
        ("total_entities", "total_entities", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_mgmt_training_count", "missing_mgmt_training_count", "int"),
        ("missing_ict_register_count", "missing_ict_register_count", "int"),
        ("missing_supply_chain_clauses_count", "missing_supply_chain_clauses_count", "int"),
        ("missing_continuity_plan_count", "missing_continuity_plan_count", "int"),
        ("stale_ict_framework_count", "stale_ict_framework_count", "int"),
        ("stale_tlpt_test_count", "stale_tlpt_test_count", "int"),
        ("total_overdue_early_warnings", "total_overdue_early_warnings", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("ict_readiness_pct", "readiness_pct", "pct"),
    ),
    "nist_800_161_eo14028_sbom": (
        ("total_products", "total_products", "int"),
        ("compliant_count", "compliant", "int"),
        ("at_risk_count", "at_risk", "int"),
        ("non_compliant_count", "non_compliant", "int"),
        ("missing_cisa_attestation_count", "missing_cisa_attestation_count", "int"),
        ("missing_sbom_count", "missing_sbom_count", "int"),
        ("missing_signed_builds_count", "missing_signed_builds_count", "int"),
        ("missing_cscrm_tiering_count", "missing_cscrm_tiering_count", "int"),
        ("stale_sbom_refresh_count", "stale_sbom_refresh_count", "int"),
        ("stale_cscrm_review_count", "stale_cscrm_review_count", "int"),
        ("total_open_critical_sbom_cves", "total_open_critical_sbom_cves", "int"),
        ("total_contract_value_usd", "total_contract_value_usd", "usd"),
        ("at_risk_or_non_compliant_usd", "at_risk_or_non_compliant_usd", "usd"),
        ("sbom_readiness_pct", "readiness_pct", "pct"),
    ),
}
V39_TOTAL_KEYS = {
    "sec_cyber_8k_10k_disclosure": "total_issuers",
    "eu_nis2_dora_ict_resilience": "total_entities",
    "nist_800_161_eo14028_sbom": "total_products",
}
V39_PORTFOLIO_USD_KEYS = {
    "sec_cyber_8k_10k_disclosure": "total_contract_value_usd",
    "eu_nis2_dora_ict_resilience": "total_contract_value_usd",
    "nist_800_161_eo14028_sbom": "total_contract_value_usd",
}
V39_READINESS_KEYS = {
    "sec_cyber_8k_10k_disclosure": "disclosure_readiness_pct",
    "eu_nis2_dora_ict_resilience": "ict_readiness_pct",
    "nist_800_161_eo14028_sbom": "sbom_readiness_pct",
}


def _v39_summary(group, org):
    """Return the auditor summary for one v39 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V39_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V39_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v39_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v39_sec_nis2_sbom_rollups(org_id=None):
    """Live 29.7.0-beta.1 rollups for the caller's organization: SEC cyber disclosure (17 CFR 229.106, Form 8-K Item 1.05 and Form 10-K Item 1C) public-company issuers with status counts, missing materiality assessment committees, missing board cyber oversight charters, missing CISO expertise disclosures, missing third-party vendor risk processes, stale 10-K Item 1C filings, stale 8-K incident tabletop drills, overdue 4-business-day Form 8-K Item 1.05 filings, contract value, at-risk or non-compliant value and disclosure readiness; EU NIS2 Directive (2022/2555) and DORA (2022/2554) multinational enterprise and ICT-provider entities with status counts, missing management body training, missing ICT third-party registers, missing supply-chain clauses, missing continuity plans, stale ICT risk framework reviews, stale TLPT resilience tests, overdue 24-hour early warnings, contract value, at-risk or non-compliant value and ICT resilience readiness; and NIST SP 800-161 Rev. 1 C-SCRM and EO 14028 / OMB M-22-18 federal software supply-chain products with status counts, missing CISA self-attestations, missing SBOMs, missing signed builds, missing supplier C-SCRM tiering, stale SBOM refreshes, stale C-SCRM plan reviews, open critical SBOM CVEs, contract value, at-risk or non-compliant value and SBOM readiness; plus a combined v39_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V39_MILESTONE,
        "cert_pack_tier": "v39",
    }
    blocks = {}
    for group, fields in V39_FIELDS.items():
        summ = _v39_summary(group, org)
        block = {}
        for out_key, src_key, kind in fields:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3010-v3030 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V39_TABLES[group]))
        block["audit_endpoint"] = V39_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g][k] for g, k in V39_TOTAL_KEYS.items())
    compliant = sum(blocks[g]["compliant_count"] for g in V39_TOTAL_KEYS)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v39_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V39_TOTAL_KEYS),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V39_TOTAL_KEYS),
        "total_portfolio_usd": round(sum(blocks[g][k] for g, k in V39_PORTFOLIO_USD_KEYS.items()), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_or_non_compliant_usd"] for g in V39_TOTAL_KEYS), 2),
        "combined_readiness_pct": readiness,
        "status": _v39_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g][V39_TOTAL_KEYS[g]],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g][V39_PORTFOLIO_USD_KEYS[g]],
                "at_risk_usd": blocks[g]["at_risk_or_non_compliant_usd"],
                "readiness_pct": blocks[g][V39_READINESS_KEYS[g]],
            }
            for g in V39_TOTAL_KEYS
        },
    }
    out["frameworks_added"] = list(V39_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V40_MILESTONE = "29.8.0-beta.1"
V40_FRAMEWORKS_ADDED = [
    "EU GDPR (Regulation 2016/679) and US state privacy (CCPA / CPRA) enterprise data-subject rights and cross-border transfer programs: DSAR response SLA, verified identity intake, current DPAs, subprocessor registers, cross-border transfer safeguards, 72-hour breach playbooks, Article 30 records of processing, signed DPIAs, retention schedules, erasure propagation, GPC opt-out signals and cookie consent",
    "SOC 2 Type II (AICPA TSC) and ISO/IEC 27001:2022 ISMS enterprise assurance and continuous control programs: unqualified SOC 2 opinions, continuous observation windows, current Annex A statements of applicability, logical access reviews, segregation of duties, sampled change management evidence, documented subservice carve-outs, mapped CUECs, independent internal ISMS audits, closed CAPA root causes and bridge letters",
    "StateRAMP (GovRAMP) and Texas TX-RAMP state and local government (SLED) cloud authorization and continuous monitoring programs: active cloud authorizations, marketplace registry listings, ConMon scan submissions, current POA&M submissions, NIST baselines, FIPS 140-3 validated cryptography, US sovereign residency, multitenant logical isolation, state data ownership guardrails, incident notice SLAs, SCR governance and state sponsor renewals",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V40_TABLES = {
    "gdpr_ccpa_cpra_privacy": "k_govcon_gdpr_ccpa_cpra_privacy_audits",
    "soc2_iso27001_isms": "k_govcon_soc2_iso27001_isms_audits",
    "stateramp_txramp_sled": "k_govcon_stateramp_txramp_sled_audits",
}
V40_BUILDERS = {
    "gdpr_ccpa_cpra_privacy": "build_govcon_gdpr_ccpa_cpra_privacy_audit",
    "soc2_iso27001_isms": "build_govcon_soc2_iso27001_isms_audit",
    "stateramp_txramp_sled": "build_govcon_stateramp_txramp_sled_audit",
}
V40_AUDIT_ENDPOINTS = {
    "gdpr_ccpa_cpra_privacy": "/api/v1/contracts/govcon-gdpr-ccpa-cpra-privacy-audit",
    "soc2_iso27001_isms": "/api/v1/contracts/govcon-soc2-iso27001-isms-audit",
    "stateramp_txramp_sled": "/api/v1/contracts/govcon-stateramp-txramp-sled-audit",
}
# (output key, summary key, kind) per register. The v3050-v3070 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V40_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V40_CONTROL_PREFIXES = {
    "gdpr_ccpa_cpra_privacy": "PRV-",
    "soc2_iso27001_isms": "ISM-",
    "stateramp_txramp_sled": "SLD-",
}


def _v40_summary(group, org):
    """Return the auditor summary for one v40 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V40_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V40_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v40_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v40_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v40_privacy_isms_sled_rollups(org_id=None):
    """Live 29.8.0-beta.1 rollups for the caller's organization: EU GDPR (Regulation 2016/679) and US state privacy (CCPA / CPRA) enterprise privacy programs with status counts, portfolio value, at-risk value, privacy readiness and per-control failing and at-risk counts; SOC 2 Type II (AICPA TSC) and ISO/IEC 27001:2022 ISMS enterprise assurance programs with status counts, portfolio value, at-risk value, ISMS readiness and per-control failing and at-risk counts; and StateRAMP (GovRAMP) and Texas TX-RAMP state and local government (SLED) cloud programs with status counts, portfolio value, at-risk value, SLED readiness and per-control failing and at-risk counts; plus a combined v40_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V40_MILESTONE,
        "cert_pack_tier": "v40",
    }
    blocks = {}
    for group in V40_TABLES:
        summ = _v40_summary(group, org)
        block = {}
        for out_key, src_key, kind in V40_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3050-v3070 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v40_control_counts(summ, V40_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V40_TABLES[group]))
        block["audit_endpoint"] = V40_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V40_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V40_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v40_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V40_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V40_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V40_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V40_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v40_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V40_TABLES
        },
    }
    out["frameworks_added"] = list(V40_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V41_MILESTONE = "30.0.0-beta.1"
V41_FRAMEWORKS_ADDED = [
    "HITRUST CSF v11 and 42 CFR Part 2 healthcare, payer and GovCon health assurance and substance-use disorder confidentiality programs: current HITRUST CSF v11 e1/i1/r2 certifications, accredited external assessor checks, Part 2 patient consent tracking, prohibition-of-redisclosure notice tagging, ePHI and Part 2 record segmentation, role-based access, FIPS 140-3 encryption, closed CAPA major gaps, current BAA and QSOA flowdowns, disclosure accounting logs and 60-day breach notice readiness",
    "DoD Cloud Computing SRG v1r4 impact levels IL4/IL5/IL6 and CNSSI 1253 national-security system (NSS) cloud baseline programs: active DISA provisional authorizations, current mission-owner RMF authorizations, CAP / BCAP boundary protection, dedicated enclaves, CNSSI 1253 NSS overlay controls, FIPS 140-3 / NSA CSfC cryptographic modules, US-person cleared staff, US-sovereign regions, CSSP / DCO telemetry, DoD cyber-incident reporting, DISA STIG baselines and current RMF POA&M remediation",
    "FFIEC CAT, OCC 12 CFR Part 30 and SWIFT CSCF v2025 banking and critical-payments cyber posture programs: current SWIFT CSCF v2025 independent assessments, KYC-SA annual attestations, SWIFT secure zone segmentation, Alliance/HSM isolation, board cyber oversight, current FFIEC inherent-risk profiles, 36-hour banking-agency incident notification, third-party fintech and core-banking processor risk reviews, annual BCP resilience tests, privileged hardware MFA, dual-control wire release and real-time payment-fraud monitoring",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V41_TABLES = {
    "hitrust_csf_part2_health": "k_govcon_hitrust_csf_part2_health_audits",
    "dod_srg_il4_il6_cnssi1253": "k_govcon_dod_srg_il4_il6_cnssi1253_audits",
    "ffiec_occ_swift_cscf_bank": "k_govcon_ffiec_occ_swift_cscf_bank_audits",
}
V41_BUILDERS = {
    "hitrust_csf_part2_health": "build_govcon_hitrust_csf_part2_health_audit",
    "dod_srg_il4_il6_cnssi1253": "build_govcon_dod_srg_il4_il6_cnssi1253_audit",
    "ffiec_occ_swift_cscf_bank": "build_govcon_ffiec_occ_swift_cscf_bank_audit",
}
V41_AUDIT_ENDPOINTS = {
    "hitrust_csf_part2_health": "/api/v1/contracts/govcon-hitrust-csf-part2-health-audit",
    "dod_srg_il4_il6_cnssi1253": "/api/v1/contracts/govcon-dod-srg-il4-il6-cnssi1253-audit",
    "ffiec_occ_swift_cscf_bank": "/api/v1/contracts/govcon-ffiec-occ-swift-cscf-bank-audit",
}
# (output key, summary key, kind) per register. The v3090-v3110 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V41_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V41_CONTROL_PREFIXES = {
    "hitrust_csf_part2_health": "HTR-",
    "dod_srg_il4_il6_cnssi1253": "SRG-",
    "ffiec_occ_swift_cscf_bank": "BNK-",
}


def _v41_summary(group, org):
    """Return the auditor summary for one v41 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V41_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V41_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v41_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v41_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v41_hitrust_srg_ffiec_rollups(org_id=None):
    """Live 30.0.0-beta.1 rollups for the caller's organization: HITRUST CSF v11 and 42 CFR Part 2 healthcare, payer and GovCon health assurance programs with status counts, portfolio value, at-risk value, health assurance readiness and per-control failing and at-risk counts; DoD Cloud Computing SRG v1r4 IL4/IL5/IL6 and CNSSI 1253 national-security cloud programs with status counts, portfolio value, at-risk value, impact-level readiness and per-control failing and at-risk counts; and FFIEC CAT, OCC 12 CFR Part 30 and SWIFT CSCF v2025 banking and critical-payments programs with status counts, portfolio value, at-risk value, banking readiness and per-control failing and at-risk counts; plus a combined v41_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V41_MILESTONE,
        "cert_pack_tier": "v41",
    }
    blocks = {}
    for group in V41_TABLES:
        summ = _v41_summary(group, org)
        block = {}
        for out_key, src_key, kind in V41_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3090-v3110 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v41_control_counts(summ, V41_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V41_TABLES[group]))
        block["audit_endpoint"] = V41_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V41_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V41_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v41_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V41_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V41_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V41_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V41_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v41_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V41_TABLES
        },
    }
    out["frameworks_added"] = list(V41_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V42_MILESTONE = "30.1.0-beta.1"
V42_FRAMEWORKS_ADDED = [
    "NIST SP 800-172 enhanced security requirements for protecting CUI and CMMC Level 3 (DIBCAC) APT-defense programs: current CMMC Level 2 C3PAO final certifications, current DIBCAC Level 3 assessments, dual-authorization for critical operations, hardware root-of-trust authentication, penetration-resistant enclave architecture, non-persistent isolated browsing, 24x7 SOC threat hunting, cyber threat intelligence integration, component provenance and firmware integrity checks, anti-tamper supply-chain controls, insider-threat screening, current APT tabletop readiness and closed Level 3 POA&M items",
    "CMS Acceptable Risk Safeguards (ARS v5.1) and Minimum Acceptable Risk Standards for Exchanges (MARS-E v2.2) Federal Health Exchange and Medicaid contractor security programs: current CMS authority checks, current ARS and MARS-E security assessment reports, current system security plans, annual contingency plan tests, continuous monitoring, FIPS 140-3 encryption, multi-factor authentication, least-privilege access reviews, vulnerability remediation SLAs, incident reporting to CMS and closed POA&M findings",
    "FAR 52.225 Buy American Act (BAA) and Trade Agreements Act (TAA) and DFARS 252.225 domestic-sourcing programs: current BAA and TAA certifications, country-of-origin tracking, domestic component content thresholds, designated-country end product checks, DFARS 252.225 specialty metals compliance, supplier country-of-origin attestations, customs and import documentation, subcontract flowdowns, false-claim screening and closed sourcing corrective actions",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V42_TABLES = {
    "nist_800_172_cmmc_l3": "k_govcon_nist_800_172_cmmc_l3_audits",
    "cms_marse_ars_health": "k_govcon_cms_marse_ars_health_audits",
    "far52225_baa_taa_sourcing": "k_govcon_far52225_baa_taa_sourcing_audits",
}
V42_BUILDERS = {
    "nist_800_172_cmmc_l3": "build_govcon_nist_800_172_cmmc_l3_audit",
    "cms_marse_ars_health": "build_govcon_cms_marse_ars_health_audit",
    "far52225_baa_taa_sourcing": "build_govcon_far52225_baa_taa_sourcing_audit",
}
V42_AUDIT_ENDPOINTS = {
    "nist_800_172_cmmc_l3": "/api/v1/contracts/govcon-nist-800-172-cmmc-l3-audit",
    "cms_marse_ars_health": "/api/v1/contracts/govcon-cms-marse-ars-health-audit",
    "far52225_baa_taa_sourcing": "/api/v1/contracts/govcon-far52225-baa-taa-sourcing-audit",
}
# (output key, summary key, kind) per register. The v3130-v3150 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V42_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V42_CONTROL_PREFIXES = {
    "nist_800_172_cmmc_l3": "CL3-",
    "cms_marse_ars_health": "CMS-",
    "far52225_baa_taa_sourcing": "TAA-",
}


def _v42_summary(group, org):
    """Return the auditor summary for one v42 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V42_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V42_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v42_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v42_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v42_cmmc_l3_cms_baa_taa_rollups(org_id=None):
    """Live 30.1.0-beta.1 rollups for the caller's organization: NIST SP 800-172 enhanced CUI protection and CMMC Level 3 (DIBCAC) APT-defense programs with status counts, portfolio value, at-risk value, APT-defense readiness and per-control failing and at-risk counts; CMS MARS-E v2.2 and ARS v5.1 Federal Health Exchange and Medicaid contractor security programs with status counts, portfolio value, at-risk value, health exchange readiness and per-control failing and at-risk counts; and FAR 52.225 BAA / TAA and DFARS 252.225 domestic-sourcing programs with status counts, portfolio value, at-risk value, sourcing readiness and per-control failing and at-risk counts; plus a combined v42_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V42_MILESTONE,
        "cert_pack_tier": "v42",
    }
    blocks = {}
    for group in V42_TABLES:
        summ = _v42_summary(group, org)
        block = {}
        for out_key, src_key, kind in V42_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3130-v3150 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v42_control_counts(summ, V42_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V42_TABLES[group]))
        block["audit_endpoint"] = V42_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V42_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V42_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v42_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V42_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V42_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V42_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V42_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v42_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V42_TABLES
        },
    }
    out["frameworks_added"] = list(V42_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V43_MILESTONE = "30.3.0-beta.1"
V43_FRAMEWORKS_ADDED = [
    "SOC 1 Type II (SSAE 18 / AT-C 320) internal control over financial reporting (ICFR) and CSA STAR Level 2 cloud assurance programs: current unqualified CPA opinions, current 12-month audit windows, ICFR financial-reporting ITGCs, change-control approvals, billing and ledger interface reconciliation, complementary user entity control mapping, subservice-organization monitoring, current CSA STAR Level 2 registry listings, CCM v4 control matrix mapping, CAIQ v4 questionnaire publication, SOC 1 bridge letters, control-deviation remediation closure, CPA firm peer review and ICFR control-owner self-testing",
    "NRC 10 CFR 73.54 nuclear cyber security and DOE O 205.1D national-lab and critical-energy security programs: current cyber security plans, critical digital asset inventories, defensive-architecture isolation, portable-media kiosk scanning, removable-media port locks, access control and monitoring, incident response, supply-chain controls, DOE cyber security program plans and closed corrective actions",
    "FCC 47 CFR Part 64 customer proprietary network information (CPNI) and CALEA (47 U.S.C. 1001) telecom carrier lawful-intercept security programs: annual officer CPNI compliance filings, customer opt-out and opt-in consent enforcement, SIM-swap and number-port-out fraud authentication, account PIN locks, lawful-intercept mediation isolation, dual-custody access, immutable audit trails and closed carrier corrective actions",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V43_TABLES = {
    "soc1_ssae18_csa_star": "k_govcon_soc1_ssae18_csa_star_audits",
    "nrc_10cfr7354_doe205": "k_govcon_nrc_10cfr7354_doe205_audits",
    "fcc_cpni_calea_telecom": "k_govcon_fcc_cpni_calea_telecom_audits",
}
V43_BUILDERS = {
    "soc1_ssae18_csa_star": "build_govcon_soc1_ssae18_csa_star_audit",
    "nrc_10cfr7354_doe205": "build_govcon_nrc_10cfr7354_doe205_audit",
    "fcc_cpni_calea_telecom": "build_govcon_fcc_cpni_calea_telecom_audit",
}
V43_AUDIT_ENDPOINTS = {
    "soc1_ssae18_csa_star": "/api/v1/contracts/govcon-soc1-ssae18-csa-star-audit",
    "nrc_10cfr7354_doe205": "/api/v1/contracts/govcon-nrc-10cfr7354-doe205-audit",
    "fcc_cpni_calea_telecom": "/api/v1/contracts/govcon-fcc-cpni-calea-telecom-audit",
}
# (output key, summary key, kind) per register. The v3170-v3190 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V43_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V43_CONTROL_PREFIXES = {
    "soc1_ssae18_csa_star": "SC1-",
    "nrc_10cfr7354_doe205": "NRC-",
    "fcc_cpni_calea_telecom": "TEL-",
}


def _v43_summary(group, org):
    """Return the auditor summary for one v43 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V43_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V43_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v43_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v43_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v43_soc1_nrc_fcc_rollups(org_id=None):
    """Live 30.3.0-beta.1 rollups for the caller's organization: SOC 1 Type II (SSAE 18 / AT-C 320) ICFR and CSA STAR Level 2 cloud assurance programs with status counts, portfolio value, at-risk value, assurance readiness and per-control failing and at-risk counts; NRC 10 CFR 73.54 nuclear cyber security and DOE O 205.1D national-lab and critical-energy security programs with status counts, portfolio value, at-risk value, nuclear cyber readiness and per-control failing and at-risk counts; and FCC 47 CFR Part 64 CPNI and CALEA telecom carrier lawful-intercept security programs with status counts, portfolio value, at-risk value, telecom readiness and per-control failing and at-risk counts; plus a combined v43_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V43_MILESTONE,
        "cert_pack_tier": "v43",
    }
    blocks = {}
    for group in V43_TABLES:
        summ = _v43_summary(group, org)
        block = {}
        for out_key, src_key, kind in V43_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3170-v3190 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v43_control_counts(summ, V43_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V43_TABLES[group]))
        block["audit_endpoint"] = V43_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V43_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V43_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v43_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V43_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V43_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V43_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V43_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v43_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V43_TABLES
        },
    }
    out["frameworks_added"] = list(V43_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V44_MILESTONE = "30.4.0-beta.1"
V44_FRAMEWORKS_ADDED = [
    "SEC Regulation S-P (2024 Amendments, 17 CFR 248.30) and FINRA Rule 4370 / 4511 broker-dealer, investment adviser and wealth-management cyber programs: written incident-response programs, 30-day customer breach-notice readiness, service-provider 72-hour breach-notification clauses, third-party oversight, FINRA Rule 4370 business continuity plans, emergency contact registries, FINRA Rule 4511 / SEC Rule 17a-4 books-and-records retention, customer nonpublic personal information safeguards and incident-response tabletop exercises",
    "NAIC Insurance Data Security Model Law (MDL-668) and state insurance-commissioner cyber programs: written information security programs, annual board cyber risk briefings, risk assessments, third-party service-provider oversight, incident response plans, 72-hour commissioner notification readiness, annual compliance certifications and closed corrective actions",
    "ISO/IEC 27701 Privacy Information Management (PIMS) and ISO 22301 Business Continuity (BCMS) enterprise resilience programs: current PIMS certifications, PII controller and processor records of processing, privacy impact assessments, business impact analyses, continuity plans, RTO and RPO targets, continuity exercises and closed corrective actions",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V44_TABLES = {
    "sec_reg_sp_finra_cyber": "k_govcon_sec_reg_sp_finra_cyber_audits",
    "naic_mdl668_insurance": "k_govcon_naic_mdl668_insurance_audits",
    "iso27701_pims_iso22301_bcms": "k_govcon_iso27701_pims_iso22301_bcms_audits",
}
V44_BUILDERS = {
    "sec_reg_sp_finra_cyber": "build_govcon_sec_reg_sp_finra_cyber_audit",
    "naic_mdl668_insurance": "build_govcon_naic_mdl668_insurance_audit",
    "iso27701_pims_iso22301_bcms": "build_govcon_iso27701_pims_iso22301_bcms_audit",
}
V44_AUDIT_ENDPOINTS = {
    "sec_reg_sp_finra_cyber": "/api/v1/contracts/govcon-sec-reg-sp-finra-cyber-audit",
    "naic_mdl668_insurance": "/api/v1/contracts/govcon-naic-mdl668-insurance-audit",
    "iso27701_pims_iso22301_bcms": "/api/v1/contracts/govcon-iso27701-pims-iso22301-bcms-audit",
}
# (output key, summary key, kind) per register. The v3210-v3230 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V44_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V44_CONTROL_PREFIXES = {
    "sec_reg_sp_finra_cyber": "RSP-",
    "naic_mdl668_insurance": "INS-",
    "iso27701_pims_iso22301_bcms": "BCM-",
}


def _v44_summary(group, org):
    """Return the auditor summary for one v44 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V44_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V44_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v44_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v44_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v44_sec_naic_iso_rollups(org_id=None):
    """Live 30.4.0-beta.1 rollups for the caller's organization: SEC Regulation S-P and FINRA Rule 4370 / 4511 broker-dealer and wealth-management cyber programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NAIC MDL-668 insurance data security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and ISO/IEC 27701 PIMS and ISO 22301 BCMS enterprise resilience programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v44_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V44_MILESTONE,
        "cert_pack_tier": "v44",
    }
    blocks = {}
    for group in V44_TABLES:
        summ = _v44_summary(group, org)
        block = {}
        for out_key, src_key, kind in V44_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3210-v3230 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v44_control_counts(summ, V44_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V44_TABLES[group]))
        block["audit_endpoint"] = V44_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V44_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V44_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v44_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V44_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V44_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V44_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V44_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v44_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V44_TABLES
        },
    }
    out["frameworks_added"] = list(V44_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V45_MILESTONE = "30.5.0-beta.1"
V45_FRAMEWORKS_ADDED = [
    "BSI C5:2020 (German Federal Cloud) and ACSC ISM / IRAP PROTECTED sovereign cloud programs: current BSI C5 Type 2 attestations, cloud system description scope checks, IRAP endorsed assessor reports, Essential Eight Maturity Level 3 alignment, sovereign data-residency geo-fencing, approved cross-border transfers, customer-managed sovereign encryption keys, foreign-access legal shields, sovereign tenant isolation, sub-processor transparency and closed high or critical assessor findings",
    "CISA Binding Operational Directive BOD 22-01 Known Exploited Vulnerabilities remediation and BOD 23-01 asset visibility and vulnerability enumeration federal directive programs: automated daily KEV catalog ingestion, zero overdue known-exploited vulnerabilities, complete asset inventories, scheduled vulnerability enumeration, timely remediation of enumerated findings and closed directive exceptions",
    "ISO/IEC 27017 cloud security, ISO/IEC 27018 public-cloud PII protection and UK Cyber Essentials Plus programs: current shared-responsibility matrices, virtual-network and hypervisor tenant isolation, PII processor purpose limitation, PII return or cryptographic erasure on termination, sub-processor disclosure registers, accredited hands-on endpoint testing, boundary firewall and secure-configuration baselines, 14-day high or critical security updates and annual surveillance re-certification",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V45_TABLES = {
    "bsi_c5_irap_sovereign_cloud": "k_govcon_bsi_c5_irap_sovereign_cloud_audits",
    "cisa_bod2201_bod2301_kev": "k_govcon_cisa_bod2201_bod2301_kev_audits",
    "iso27017_27018_ceplus_cloud": "k_govcon_iso27017_27018_ceplus_cloud_audits",
}
V45_BUILDERS = {
    "bsi_c5_irap_sovereign_cloud": "build_govcon_bsi_c5_irap_sovereign_cloud_audit",
    "cisa_bod2201_bod2301_kev": "build_govcon_cisa_bod2201_bod2301_kev_audit",
    "iso27017_27018_ceplus_cloud": "build_govcon_iso27017_27018_ceplus_cloud_audit",
}
V45_AUDIT_ENDPOINTS = {
    "bsi_c5_irap_sovereign_cloud": "/api/v1/contracts/govcon-bsi-c5-irap-sovereign-cloud-audit",
    "cisa_bod2201_bod2301_kev": "/api/v1/contracts/govcon-cisa-bod2201-bod2301-kev-audit",
    "iso27017_27018_ceplus_cloud": "/api/v1/contracts/govcon-iso27017-27018-ceplus-cloud-audit",
}
# (output key, summary key, kind) per register. The v3250-v3270 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V45_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V45_CONTROL_PREFIXES = {
    "bsi_c5_irap_sovereign_cloud": "SOV-",
    "cisa_bod2201_bod2301_kev": "BOD-",
    "iso27017_27018_ceplus_cloud": "CLD-",
}


def _v45_summary(group, org):
    """Return the auditor summary for one v45 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V45_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V45_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v45_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v45_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v45_sovereign_cisa_cloud_rollups(org_id=None):
    """Live 30.5.0-beta.1 rollups for the caller's organization: BSI C5:2020 and ACSC ISM / IRAP PROTECTED sovereign cloud programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; CISA BOD 22-01 KEV remediation and BOD 23-01 asset visibility and vulnerability enumeration federal directive programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and ISO/IEC 27017 / 27018 cloud security and public-cloud PII protection and UK Cyber Essentials Plus programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v45_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V45_MILESTONE,
        "cert_pack_tier": "v45",
    }
    blocks = {}
    for group in V45_TABLES:
        summ = _v45_summary(group, org)
        block = {}
        for out_key, src_key, kind in V45_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3250-v3270 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v45_control_counts(summ, V45_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V45_TABLES[group]))
        block["audit_endpoint"] = V45_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V45_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V45_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v45_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V45_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V45_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V45_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V45_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v45_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V45_TABLES
        },
    }
    out["frameworks_added"] = list(V45_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out



V46_MILESTONE = "30.9.0-beta.1"
V46_FRAMEWORKS_ADDED = [
    "CSA CCM v4.0 and CAIQ v4 multi-cloud vendor assurance and shared-responsibility matrix programs: complete CAIQ v4 questionnaires, current CSA STAR Registry public listings, clear Shared Security Responsibility Matrix ownership with zero unowned control gaps, multi-cloud identity federation, customer key-management and tenant boundary isolation, supply-chain and fourth-party sub-processor risk registers with contractual breach-notice SLAs, cloud logging and telemetry export, joint incident-response runbooks and annual CCM v4.0 independent re-assessment cadence",
    "CIS Critical Security Controls v8.1 (IG1 / IG2 / IG3) and NIST CSF 2.0 enterprise implementation programs: NIST CSF 2.0 Govern organizational cyber-risk strategy and supply-chain policy alignment, IG1 foundational cyber-hygiene safeguards, IG2 continuous vulnerability management, audit-log collection and network defense hardening, IG3 application security, penetration testing and incident-response automation, current-vs-target organizational profile gap remediation with executive board scorecards and semi-annual CIS v8.1 control-maturity scoring",
    "FIPS 140-3 CMVP cryptographic-module validation and PKI / X.509 short-lived certificate lifecycle programs: active CMVP certificate verification with zero historical or sunset FIPS 140-2 modules, CA/B Forum 47-day short-lived public TLS certificates with automated ACME renewal, HSM FIPS 140-3 Level 3 root and issuing CA key custody with dual-control key ceremonies, certificate transparency monitoring, fresh OCSP / CRL revocation, TLS 1.3 / mTLS minimum-cipher enforcement and quarterly CMVP cryptographic-inventory reconciliation",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V46_TABLES = {
    "csa_ccm_v4_caiq_vendor": "k_govcon_csa_ccm_v4_caiq_vendor_audits",
    "cis_v81_nist_csf20": "k_govcon_cis_v81_nist_csf20_audits",
    "fips1403_cmvp_pki_lifecycle": "k_govcon_fips1403_cmvp_pki_lifecycle_audits",
}
V46_BUILDERS = {
    "csa_ccm_v4_caiq_vendor": "build_govcon_csa_ccm_v4_caiq_vendor_audit",
    "cis_v81_nist_csf20": "build_govcon_cis_v81_nist_csf20_audit",
    "fips1403_cmvp_pki_lifecycle": "build_govcon_fips1403_cmvp_pki_lifecycle_audit",
}
V46_AUDIT_ENDPOINTS = {
    "csa_ccm_v4_caiq_vendor": "/api/v1/contracts/govcon-csa-ccm-v4-caiq-vendor-audit",
    "cis_v81_nist_csf20": "/api/v1/contracts/govcon-cis-v81-nist-csf20-audit",
    "fips1403_cmvp_pki_lifecycle": "/api/v1/contracts/govcon-fips1403-cmvp-pki-lifecycle-audit",
}
# (output key, summary key, kind) per register. The v3290-v3310 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V46_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V46_CONTROL_PREFIXES = {
    "csa_ccm_v4_caiq_vendor": "CCM-",
    "cis_v81_nist_csf20": "CIS-",
    "fips1403_cmvp_pki_lifecycle": "PKI-",
}


def _v46_summary(group, org):
    """Return the auditor summary for one v46 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V46_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        rep = getattr(kc_mod, V46_BUILDERS[group])(org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v46_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v46_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v46_ccm_cis_fips_rollups(org_id=None):
    """Live 30.9.0-beta.1 rollups for the caller's organization: CSA CCM v4.0 / CAIQ v4 multi-cloud vendor assurance and shared-responsibility matrix programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; CIS Critical Security Controls v8.1 (IG1 / IG2 / IG3) and NIST CSF 2.0 enterprise implementation programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and FIPS 140-3 CMVP cryptographic-module validation and PKI / X.509 short-lived certificate lifecycle programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v46_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V46_MILESTONE,
        "cert_pack_tier": "v46",
    }
    blocks = {}
    for group in V46_TABLES:
        summ = _v46_summary(group, org)
        block = {}
        for out_key, src_key, kind in V46_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3290-v3310 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v46_control_counts(summ, V46_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V46_TABLES[group]))
        block["audit_endpoint"] = V46_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V46_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V46_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v46_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V46_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V46_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V46_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V46_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v46_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V46_TABLES
        },
    }
    out["frameworks_added"] = list(V46_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V47_MILESTONE = "31.1.0-beta.1"
V47_FRAMEWORKS_ADDED = [
    "ISO/IEC 42001 AI management system (AIMS) and EU AI Act high-risk AI governance programs: AIMS scope and AI policy leadership charter, AI system impact assessment and fundamental rights impact assessment (FRIA), human oversight, override and kill-switch controls, training data lineage, provenance and bias testing, serious AI incident reporting within the 15-day window, and annual AIMS internal audit and post-market drift review cadence",
    "MAS TRM (Singapore), APRA CPS 234 (Australia) and OSFI B-13 (Canada) global banking cyber resilience programs: board cyber accountability and risk appetite charter, critical information asset classification, third-party and cloud cyber assurance with right-to-audit clauses, cyber hygiene privileged MFA and patching, supervisory cyber incident notices within the APRA 72-hour, MAS 1-hour and OSFI 24-hour windows, and annual independent control assurance and red team resilience drills",
    "ISO/IEC 20000-1 IT service management and ITIL 4 enterprise service-management and SLA governance programs: service management system scope and published service catalog, CAB approval and emergency change review gate, CMDB configuration item baseline verification, P1 major-incident escalation and problem root-cause analysis, unresolved P1 SLA breach and service-credit tracking, and annual SMS internal audit and service continuity test cadence",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V47_TABLES = {
    "iso42001_aims_eu_ai_act": "k_govcon_iso42001_aims_eu_ai_act_audits",
    "mas_apra_osfi_bank_cyber": "k_govcon_mas_apra_osfi_bank_cyber_audits",
    "iso20000_itsm_itil4_sla": "k_govcon_iso20000_itsm_itil4_sla_audits",
}
V47_BUILDERS = {
    "iso42001_aims_eu_ai_act": "build_govcon_iso42001_aims_eu_ai_act_audit",
    "mas_apra_osfi_bank_cyber": "build_govcon_mas_apra_osfi_bank_cyber_audit",
    "iso20000_itsm_itil4_sla": "build_govcon_iso20000_itsm_itil4_sla_audit",
}
V47_AUDIT_ENDPOINTS = {
    "iso42001_aims_eu_ai_act": "/api/v1/contracts/govcon-iso42001-aims-eu-ai-act-audit",
    "mas_apra_osfi_bank_cyber": "/api/v1/contracts/govcon-mas-apra-osfi-bank-cyber-audit",
    "iso20000_itsm_itil4_sla": "/api/v1/contracts/govcon-iso20000-itsm-itil4-sla-audit",
}
# (output key, summary key, kind) per register. The v3330-v3350 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V47_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V47_CONTROL_PREFIXES = {
    "iso42001_aims_eu_ai_act": "AIMS-",
    "mas_apra_osfi_bank_cyber": "GBC-",
    "iso20000_itsm_itil4_sla": "ITS-",
}


def _v47_summary(group, org):
    """Return the auditor summary for one v47 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V47_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3330-v3350 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V47_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v47_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v47_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v47_ai_globalbank_itsm_rollups(org_id=None):
    """Live 31.1.0-beta.1 rollups for the caller's organization: ISO/IEC 42001 AI management system (AIMS) and EU AI Act high-risk AI governance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; MAS TRM (Singapore), APRA CPS 234 (Australia) and OSFI B-13 (Canada) global banking cyber resilience programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and ISO/IEC 20000-1 IT service management and ITIL 4 enterprise service-management and SLA governance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v47_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V47_MILESTONE,
        "cert_pack_tier": "v47",
    }
    blocks = {}
    for group in V47_TABLES:
        summ = _v47_summary(group, org)
        block = {}
        for out_key, src_key, kind in V47_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3330-v3350 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v47_control_counts(summ, V47_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V47_TABLES[group]))
        block["audit_endpoint"] = V47_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V47_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V47_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v47_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V47_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V47_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V47_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V47_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v47_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V47_TABLES
        },
    }
    out["frameworks_added"] = list(V47_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V48_MILESTONE = "31.3.0-beta.1"
V48_FRAMEWORKS_ADDED = [
    "OWASP ASVS v5.0 and OWASP API Security Top 10 application and API assurance programs: object-level authorization enforced against BOLA, input schema validation and SSRF egress allowlist locked, signed auth tokens, session handling and MFA enforced, rate limiting and live OpenAPI inventory catalog active, zero overdue critical SAST, DAST or API-fuzzing findings, and annual ASVS v5.0 verification and semi-annual API penetration test cadence",
    "IEC 62443-4-2 and ISA/IEC 62443-2-1 industrial automation and ICS component security programs: Purdue zone and conduit network segmentation enforced, signed PLC/RTU firmware and secure-boot integrity enforced, unique device and engineer credentials and RBAC enforced, continuous OT event log forwarding and tamper-evident retention, zero default or shared OT credentials and unpatched ICS component advisories, and annual ICS component security assessment and OT incident drill cadence",
    "UK FCA PS21/3 and PRA SS1/21 ops resilience and important business services programs: important business services catalog identified and board approved, quantifiable impact tolerances set and board approved, end-to-end people, process, technology, facility and third-party resource mapping, critical third-party exit strategy and internal/external disruption communications plan, scenario testing within impact tolerances and lessons-learned remediation, and annual self-assessment and board resilience sign-off cadence",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V48_TABLES = {
    "owasp_asvs_api_sec": "k_govcon_owasp_asvs_api_sec_audits",
    "iec62443_ics_ot_component": "k_govcon_iec62443_ics_ot_component_audits",
    "uk_fca_pra_ops_resilience": "k_govcon_uk_fca_pra_ops_resilience_audits",
}
V48_BUILDERS = {
    "owasp_asvs_api_sec": "build_govcon_owasp_asvs_api_sec_audit",
    "iec62443_ics_ot_component": "build_govcon_iec62443_ics_ot_component_audit",
    "uk_fca_pra_ops_resilience": "build_govcon_uk_fca_pra_ops_resilience_audit",
}
V48_AUDIT_ENDPOINTS = {
    "owasp_asvs_api_sec": "/api/v1/contracts/govcon-owasp-asvs-api-sec-audit",
    "iec62443_ics_ot_component": "/api/v1/contracts/govcon-iec62443-ics-ot-component-audit",
    "uk_fca_pra_ops_resilience": "/api/v1/contracts/govcon-uk-fca-pra-ops-resilience-audit",
}
# (output key, summary key, kind) per register. The v3370-v3390 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V48_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V48_CONTROL_PREFIXES = {
    "owasp_asvs_api_sec": "APP-",
    "iec62443_ics_ot_component": "OT-",
    "uk_fca_pra_ops_resilience": "OR-",
}


def _v48_summary(group, org):
    """Return the auditor summary for one v48 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V48_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3370-v3390 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V48_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v48_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v48_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v48_asvs_ics_opsres_rollups(org_id=None):
    """Live 31.3.0-beta.1 rollups for the caller's organization: OWASP ASVS v5.0 and OWASP API Security Top 10 application and API assurance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; IEC 62443-4-2 and ISA/IEC 62443-2-1 industrial automation and ICS component security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and UK FCA PS21/3 and PRA SS1/21 ops resilience and important business services programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v48_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V48_MILESTONE,
        "cert_pack_tier": "v48",
    }
    blocks = {}
    for group in V48_TABLES:
        summ = _v48_summary(group, org)
        block = {}
        for out_key, src_key, kind in V48_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3370-v3390 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v48_control_counts(summ, V48_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V48_TABLES[group]))
        block["audit_endpoint"] = V48_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V48_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V48_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v48_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V48_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V48_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V48_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V48_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v48_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V48_TABLES
        },
    }
    out["frameworks_added"] = list(V48_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V49_MILESTONE = "31.4.0-beta.1"
V49_FRAMEWORKS_ADDED = [
    "NIST SP 800-88 Rev 1 and DoD 5220.22-M media sanitization and ITAD asset disposal programs: clear, purge and destroy decision matrix and media-type sanitization policy active, serialized dual-person custody and tamper-evident transport enforced, cryptographic erase, NVMe sanitize and degaussing purge verified, certified ITAD disposal vendor attestation current, certificate of sanitization and asset disposition record retained, and periodic media sanitization procedure review cadence",
    "ISO/IEC 27035 and CISA CIRCIA 72-hour critical-infra incident reporting and CSIRT readiness programs: 72-hour substantial cyber incident reporting workflow and CISA portal intake active, 24-hour ransom payment disclosure and legal and executive escalation runbook active, formal CSIRT charter, severity taxonomy and 24x7 triage playbook active, immutable incident logs and forensic evidence preservation enforced, and periodic CSIRT tabletop exercise and incident response plan review cadence",
    "PIPEDA, LGPD and APEC CBPR global cross-border privacy and data-transfer programs: lawful consent capture, purpose limitation and consent withdrawal mechanism active, cross-border transfer clauses, Quebec Law 25 transfer impact assessment and APEC CBPR safeguards verified, named privacy officer and DSAR fulfillment SLA active, breach notification workflow and breach register retention active, and periodic privacy impact assessment and cross-border transfer review cadence",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V49_TABLES = {
    "nist80088_itad_media_sanitization": "k_govcon_nist80088_itad_media_sanitization_audits",
    "iso27035_circia_csirt_incident": "k_govcon_iso27035_circia_csirt_incident_audits",
    "pipeda_lgpd_apec_privacy": "k_govcon_pipeda_lgpd_apec_privacy_audits",
}
V49_BUILDERS = {
    "nist80088_itad_media_sanitization": "build_govcon_nist80088_itad_media_sanitization_audit",
    "iso27035_circia_csirt_incident": "build_govcon_iso27035_circia_csirt_incident_audit",
    "pipeda_lgpd_apec_privacy": "build_govcon_pipeda_lgpd_apec_privacy_audit",
}
V49_AUDIT_ENDPOINTS = {
    "nist80088_itad_media_sanitization": "/api/v1/contracts/govcon-nist80088-itad-media-sanitization-audit",
    "iso27035_circia_csirt_incident": "/api/v1/contracts/govcon-iso27035-circia-csirt-incident-audit",
    "pipeda_lgpd_apec_privacy": "/api/v1/contracts/govcon-pipeda-lgpd-apec-privacy-audit",
}
# (output key, summary key, kind) per register. The v3410-v3430 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V49_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V49_CONTROL_PREFIXES = {
    "nist80088_itad_media_sanitization": "MS-",
    "iso27035_circia_csirt_incident": "CS-",
    "pipeda_lgpd_apec_privacy": "XB-",
}


def _v49_summary(group, org):
    """Return the auditor summary for one v49 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V49_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3410-v3430 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V49_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v49_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v49_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v49_itad_circia_globalprivacy_rollups(org_id=None):
    """Live 31.4.0-beta.1 rollups for the caller's organization: NIST SP 800-88 Rev 1 and DoD 5220.22-M media sanitization and ITAD asset disposal programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; ISO/IEC 27035 and CISA CIRCIA 72-hour critical-infra incident reporting and CSIRT readiness programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and PIPEDA, LGPD and APEC CBPR global cross-border privacy and data-transfer programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v49_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V49_MILESTONE,
        "cert_pack_tier": "v49",
    }
    blocks = {}
    for group in V49_TABLES:
        summ = _v49_summary(group, org)
        block = {}
        for out_key, src_key, kind in V49_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3410-v3430 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v49_control_counts(summ, V49_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V49_TABLES[group]))
        block["audit_endpoint"] = V49_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V49_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V49_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v49_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V49_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V49_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V49_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V49_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v49_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V49_TABLES
        },
    }
    out["frameworks_added"] = list(V49_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V50_MILESTONE = "31.6.0-beta.1"
V50_FRAMEWORKS_ADDED = [
    "PCI SSF, PCI P2PE and PCI 3DS payment software and hardware cryptographic assurance programs: secure payment software lifecycle and delta-change attestation active, hardware POI encryption and tamper-evident key-injection controls verified, ANSI X9.143 / TR-31 key blocks and dual-custody split-knowledge ceremonies active, mTLS between 3DS Server / DS / ACS and real-time transaction anomaly telemetry enforced, no deployed payment terminals, HSMs or software versions with expired PCI SSC listings, and annual QSA / SSF / P2PE Assessor listing renewal and semi-annual key-custodian audit cadence",
    "ISO/SAE 21434 and UNECE WP.29 R155 / R156 CSMS and SUMS automotive and connected-fleet cyber programs: certified CSMS type approval and threat analysis and risk assessment (TARA) per ECU active, cryptographically signed OTA software updates and safe rollback protection verified, CAN/Ethernet central gateway firewalling and hardware-backed ECU secure boot enforced, vehicle SOC fleet telemetry monitoring and PSIRT/CVE vulnerability disclosure active, and no unpatched critical ECU CVEs past the remediation SLA",
    "ISO/IEC 27034 and OWASP SAMM v2.1 secure application SDLC and threat-modeling maturity programs: ISO/IEC 27034 organization normative framework (ONF) and application security control (ASC) library active, STRIDE/PASTA threat modeling and security architecture sign-off before release enforced, automated CI/CD SAST, DAST, SCA and secret-scanning merge gates enforced, signed build provenance, dependency pinning and release-gate approval active, and no overdue critical SAST/DAST/SCA or threat-model findings past the remediation SLA",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V50_TABLES = {
    "pci_ssf_p2pe_3ds_payment": "k_govcon_pci_ssf_p2pe_3ds_payment_audits",
    "iso21434_unece_r155_csms": "k_govcon_iso21434_unece_r155_csms_audits",
    "iso27034_owasp_samm_sdlc": "k_govcon_iso27034_owasp_samm_sdlc_audits",
}
V50_BUILDERS = {
    "pci_ssf_p2pe_3ds_payment": "build_govcon_pci_ssf_p2pe_3ds_payment_audit",
    "iso21434_unece_r155_csms": "build_govcon_iso21434_unece_r155_csms_audit",
    "iso27034_owasp_samm_sdlc": "build_govcon_iso27034_owasp_samm_sdlc_audit",
}
V50_AUDIT_ENDPOINTS = {
    "pci_ssf_p2pe_3ds_payment": "/api/v1/contracts/govcon-pci-ssf-p2pe-3ds-payment-audit",
    "iso21434_unece_r155_csms": "/api/v1/contracts/govcon-iso21434-unece-r155-csms-audit",
    "iso27034_owasp_samm_sdlc": "/api/v1/contracts/govcon-iso27034-owasp-samm-sdlc-audit",
}
# (output key, summary key, kind) per register. The v3450-v3470 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V50_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V50_CONTROL_PREFIXES = {
    "pci_ssf_p2pe_3ds_payment": "PS-",
    "iso21434_unece_r155_csms": "CS-",
    "iso27034_owasp_samm_sdlc": "SD-",
}


def _v50_summary(group, org):
    """Return the auditor summary for one v50 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V50_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3450-v3470 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V50_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v50_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v50_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v50_pcissf_csms_samm_rollups(org_id=None):
    """Live 31.6.0-beta.1 rollups for the caller's organization: PCI SSF, PCI P2PE and PCI 3DS payment software and hardware cryptographic assurance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; ISO/SAE 21434 and UNECE WP.29 R155 CSMS automotive and connected-fleet cyber programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and ISO/IEC 27034 and OWASP SAMM v2.1 secure application SDLC and threat-modeling maturity programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v50_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V50_MILESTONE,
        "cert_pack_tier": "v50",
    }
    blocks = {}
    for group in V50_TABLES:
        summ = _v50_summary(group, org)
        block = {}
        for out_key, src_key, kind in V50_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3450-v3470 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v50_control_counts(summ, V50_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V50_TABLES[group]))
        block["audit_endpoint"] = V50_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V50_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V50_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v50_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V50_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V50_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V50_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V50_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v50_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V50_TABLES
        },
    }
    out["frameworks_added"] = list(V50_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V51_MILESTONE = "31.8.0-beta.1"
V51_FRAMEWORKS_ADDED = [
    "ISO/IEC 27040 and NIST SP 800-209 enterprise storage, immutable backup and ransomware-vault security programs: storage encryption at rest and in transit with FIPS-validated cryptographic modules active, immutable write-once backup copies and air-gapped ransomware vaults verified, storage array and SAN management plane least-privilege access and MFA enforced, backup restore testing and integrity checks on a fixed cadence active, and no end-of-support storage firmware or arrays past the remediation SLA",
    "CISA SCuBA and NIST SP 800-63B enterprise identity, phishing-resistant MFA and SaaS tenant baseline programs: phishing-resistant FIDO2 / WebAuthn MFA enforced for privileged and standard users, legacy authentication protocols blocked at the identity provider, SaaS tenant baseline policies aligned to the CISA SCuBA secure configuration baselines verified, conditional access and session lifetime limits enforced, and identity audit log retention and alerting active",
    "NIST SP 800-190 and CIS Kubernetes container supply-chain runtime assurance programs: Cosign / Notary signed OCI images with SHA-256 digest pinning and admission-webhook signature checks enforced, Pod Security Admission restricted profile with non-root UIDs, read-only root filesystems and seccomp active, etcd KMS encryption at rest, API-server audit logging and least-privilege RBAC active, runtime threat detection and network policies enforced, and no unsupported Kubernetes cluster versions past the remediation SLA",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V51_TABLES = {
    "iso27040_nist800209_storage_backup": "k_govcon_iso27040_nist800209_storage_backup_audits",
    "cisa_scuba_nist80063b_iam_saas": "k_govcon_cisa_scuba_nist80063b_iam_saas_audits",
    "nist800190_cis_k8s_container": "k_govcon_nist800190_cis_k8s_container_audits",
}
V51_BUILDERS = {
    "iso27040_nist800209_storage_backup": "build_govcon_iso27040_nist800209_storage_backup_audit",
    "cisa_scuba_nist80063b_iam_saas": "build_govcon_cisa_scuba_nist80063b_iam_saas_audit",
    "nist800190_cis_k8s_container": "build_govcon_nist800190_cis_k8s_container_audit",
}
V51_AUDIT_ENDPOINTS = {
    "iso27040_nist800209_storage_backup": "/api/v1/contracts/govcon-iso27040-nist800209-storage-backup-audit",
    "cisa_scuba_nist80063b_iam_saas": "/api/v1/contracts/govcon-cisa-scuba-nist80063b-iam-saas-audit",
    "nist800190_cis_k8s_container": "/api/v1/contracts/govcon-nist800190-cis-k8s-container-audit",
}
# (output key, summary key, kind) per register. The v3490-v3510 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V51_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V51_CONTROL_PREFIXES = {
    "iso27040_nist800209_storage_backup": "ST-",
    "cisa_scuba_nist80063b_iam_saas": "SC-",
    "nist800190_cis_k8s_container": "K8-",
}


def _v51_summary(group, org):
    """Return the auditor summary for one v51 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V51_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3490-v3510 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V51_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v51_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v51_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v51_storage_scuba_k8s_rollups(org_id=None):
    """Live 31.8.0-beta.1 rollups for the caller's organization: ISO/IEC 27040 and NIST SP 800-209 enterprise storage, immutable backup and ransomware-vault security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; CISA SCuBA and NIST SP 800-63B enterprise identity, phishing-resistant MFA and SaaS tenant baseline programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-190 and CIS Kubernetes container supply-chain runtime assurance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v51_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V51_MILESTONE,
        "cert_pack_tier": "v51",
    }
    blocks = {}
    for group in V51_TABLES:
        summ = _v51_summary(group, org)
        block = {}
        for out_key, src_key, kind in V51_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3490-v3510 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v51_control_counts(summ, V51_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V51_TABLES[group]))
        block["audit_endpoint"] = V51_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V51_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V51_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v51_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V51_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V51_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V51_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V51_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v51_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V51_TABLES
        },
    }
    out["frameworks_added"] = list(V51_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V52_MILESTONE = "32.0.0-beta.1"
V52_FRAMEWORKS_ADDED = [
    "OMB M-21-31 and NIST SP 800-92 federal enterprise logging, SIEM retention and EL3 event telemetry maturity programs: 12-month active hot storage and 18-month cold archival retention for required security telemetry enforced, authenticated NTP/NTS clock sync and immutable WORM or hash-chained log integrity active, encrypted RFC 5425 Syslog-TLS/mTLS ingestion and normalized ECS/OCSF event schemas active, automated telemetry-drop and silent-source alerting and CISA threat-hunting log-sharing readiness in place, and no critical Tier-0 identity, firewall, DNS or production server assets missing SIEM ingestion",
    "NIST SP 800-82 Rev 3 and CISA ICS/OT Purdue-model critical-infrastructure control-system segmentation programs: Purdue-model zone and conduit segmentation between enterprise IT and ICS/OT networks enforced, industrial DMZ with unidirectional gateways or data diodes for cross-zone flows active, ICS/OT asset inventory with passive protocol monitoring active, remote access to control systems brokered through MFA-protected jump hosts, and no end-of-support PLC, RTU, HMI or SCADA firmware past the remediation SLA",
    "NIST SP 800-207 and DoD Zero Trust Reference Architecture v2.0 enterprise pillar maturity programs: identity, device, network, application and workload, and data pillars assessed against the target and advanced maturity levels, phishing-resistant MFA and continuous device posture checks enforced, micro-segmentation and encrypted east-west traffic active, policy decision and enforcement points applied per session, and data tagging, classification and least-privilege access policies verified",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V52_TABLES = {
    "omb_m2131_nist80092_logging_siem": "k_govcon_omb_m2131_nist80092_logging_siem_audits",
    "nist80082_cisa_ics_ot_purdue": "k_govcon_nist80082_cisa_ics_ot_purdue_audits",
    "nist800207_dod_zt_pillar": "k_govcon_nist800207_dod_zt_pillar_audits",
}
V52_BUILDERS = {
    "omb_m2131_nist80092_logging_siem": "build_govcon_omb_m2131_nist80092_logging_siem_audit",
    "nist80082_cisa_ics_ot_purdue": "build_govcon_nist80082_cisa_ics_ot_purdue_audit",
    "nist800207_dod_zt_pillar": "build_govcon_nist800207_dod_zt_pillar_audit",
}
V52_AUDIT_ENDPOINTS = {
    "omb_m2131_nist80092_logging_siem": "/api/v1/contracts/govcon-omb-m2131-nist80092-logging-siem-audit",
    "nist80082_cisa_ics_ot_purdue": "/api/v1/contracts/govcon-nist80082-cisa-ics-ot-purdue-audit",
    "nist800207_dod_zt_pillar": "/api/v1/contracts/govcon-nist800207-dod-zt-pillar-audit",
}
# (output key, summary key, kind) per register. The v3530-v3550 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V52_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V52_CONTROL_PREFIXES = {
    "omb_m2131_nist80092_logging_siem": "LG-",
    "nist80082_cisa_ics_ot_purdue": "OT-",
    "nist800207_dod_zt_pillar": "ZT-",
}


def _v52_summary(group, org):
    """Return the auditor summary for one v52 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V52_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3530-v3550 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V52_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v52_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v52_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v52_logging_ics_zt_rollups(org_id=None):
    """Live 32.0.0-beta.1 rollups for the caller's organization: OMB M-21-31 and NIST SP 800-92 federal enterprise logging, SIEM retention and EL3 event telemetry maturity programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-82 Rev 3 and CISA ICS/OT Purdue-model critical-infrastructure control-system segmentation programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-207 and DoD Zero Trust Reference Architecture v2.0 enterprise pillar maturity programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v52_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V52_MILESTONE,
        "cert_pack_tier": "v52",
    }
    blocks = {}
    for group in V52_TABLES:
        summ = _v52_summary(group, org)
        block = {}
        for out_key, src_key, kind in V52_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3530-v3550 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v52_control_counts(summ, V52_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V52_TABLES[group]))
        block["audit_endpoint"] = V52_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V52_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V52_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v52_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V52_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V52_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V52_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V52_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v52_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V52_TABLES
        },
    }
    out["frameworks_added"] = list(V52_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out



V53_MILESTONE = "32.3.0-beta.1"
V53_FRAMEWORKS_ADDED = [
    "NIST SP 800-218A (SSDF for GenAI) and OWASP Top 10 for LLM Applications enterprise AI and model security programs: prompt-injection guardrails and output sanitization active, training-data provenance recorded and model SBOM signed, RAG tenant ACL isolation and PII DLP redaction enforced, agentic tool least privilege and human approval enforced, and no unvetted shadow models or critical jailbreaks open past the periodic review",
    "DoD 8140 and NIST SP 800-181 (NICE) cyber workforce qualification and privileged-access readiness programs: DoD 8140 work-role qualification and baseline met, privileged user agreements and annual role-based training current, hands-on range skills checks and continuing-education hours tracked, insider-threat and phishing-simulation programs active, and no unqualified privileged personnel on the DCWF roster",
    "NIST SP 800-115 and CREST / PTES enterprise penetration testing, red-team and attack-surface validation programs: signed rules of engagement and independent tester accreditation verified, external, internal and API attack vectors tested, critical and high findings remediated and retested within the SLA, purple-team SOC detection mapping and MITRE ATT&CK reporting done, and no overdue critical or high penetration-test findings",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V53_TABLES = {
    "nist800218a_owasp_llm_ai": "k_govcon_nist800218a_owasp_llm_ai_audits",
    "dod8140_nist800181_cyber_workforce": "k_govcon_dod8140_nist800181_cyber_workforce_audits",
    "nist800115_crest_pentest_redteam": "k_govcon_nist800115_crest_pentest_redteam_audits",
}
V53_BUILDERS = {
    "nist800218a_owasp_llm_ai": "build_govcon_nist800218a_owasp_llm_ai_audit",
    "dod8140_nist800181_cyber_workforce": "build_govcon_dod8140_nist800181_cyber_workforce_audit",
    "nist800115_crest_pentest_redteam": "build_govcon_nist800115_crest_pentest_redteam_audit",
}
V53_AUDIT_ENDPOINTS = {
    "nist800218a_owasp_llm_ai": "/api/v1/contracts/govcon-nist800218a-owasp-llm-ai-audit",
    "dod8140_nist800181_cyber_workforce": "/api/v1/contracts/govcon-dod8140-nist800181-cyber-workforce-audit",
    "nist800115_crest_pentest_redteam": "/api/v1/contracts/govcon-nist800115-crest-pentest-redteam-audit",
}
# (output key, summary key, kind) per register. The v3570-v3590 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V53_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V53_CONTROL_PREFIXES = {
    "nist800218a_owasp_llm_ai": "AI-",
    "dod8140_nist800181_cyber_workforce": "CW-",
    "nist800115_crest_pentest_redteam": "PT-",
}


def _v53_summary(group, org):
    """Return the auditor summary for one v53 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V53_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3570-v3590 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V53_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v53_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v53_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v53_llm_workforce_pentest_rollups(org_id=None):
    """Live 32.3.0-beta.1 rollups for the caller's organization: NIST SP 800-218A (SSDF for GenAI) and OWASP Top 10 for LLM Applications enterprise AI and model security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; DoD 8140 and NIST SP 800-181 (NICE) cyber workforce qualification and privileged-access readiness programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-115 and CREST / PTES enterprise penetration testing, red-team and attack-surface validation programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v53_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V53_MILESTONE,
        "cert_pack_tier": "v53",
    }
    blocks = {}
    for group in V53_TABLES:
        summ = _v53_summary(group, org)
        block = {}
        for out_key, src_key, kind in V53_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3570-v3590 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v53_control_counts(summ, V53_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V53_TABLES[group]))
        block["audit_endpoint"] = V53_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V53_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V53_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v53_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V53_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V53_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V53_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V53_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v53_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V53_TABLES
        },
    }
    out["frameworks_added"] = list(V53_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V54_MILESTONE = "32.5.0-beta.1"
V54_FRAMEWORKS_ADDED = [
    "NIST SP 800-137 and DISA SRG / STIG information security continuous monitoring (ISCM) and configuration drift programs: continuous monitoring telemetry cadence defined in the ISCM strategy and met, configuration baseline drift remediated within the defined SLA, POA&M milestones current, no open CAT I or CAT II STIG findings, and SCAP/OVAL benchmark scans and continuous monitoring evidence current",
    "NIST SP 800-34 and ISO/IEC 27031 ICT contingency planning, failover exercise and cyber-resilience continuity programs: business impact analysis current and reviewed, RTO and RPO restoration SLA met, alternate processing site ready, out-of-band crisis communications and call-tree verified, immutable off-site backup restoration drill current, and full failover exercise cadence current",
    "NIST SP 800-40 Rev 4 and CISA BOD 19-02 enterprise patch management and vulnerability remediation SLA programs: critical vulnerability 15-day and high vulnerability 30-day remediation SLAs met, emergency zero-day out-of-band patch workflow ready, cryptographic patch-signature verification enforced, asset-inventory and patch-status telemetry current, and patch rollback and canary staging drills current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V54_TABLES = {
    "nist800137_disa_srg_iscm_drift": "k_govcon_nist800137_disa_srg_iscm_drift_audits",
    "nist80034_iso27031_ict_continuity": "k_govcon_nist80034_iso27031_ict_continuity_audits",
    "nist80040_cisa_bod1902_patch_sla": "k_govcon_nist80040_cisa_bod1902_patch_sla_audits",
}
V54_BUILDERS = {
    "nist800137_disa_srg_iscm_drift": "build_govcon_nist800137_disa_srg_iscm_drift_audit",
    "nist80034_iso27031_ict_continuity": "build_govcon_nist80034_iso27031_ict_continuity_audit",
    "nist80040_cisa_bod1902_patch_sla": "build_govcon_nist80040_cisa_bod1902_patch_sla_audit",
}
V54_AUDIT_ENDPOINTS = {
    "nist800137_disa_srg_iscm_drift": "/api/v1/contracts/govcon-nist800137-disa-srg-iscm-drift-audit",
    "nist80034_iso27031_ict_continuity": "/api/v1/contracts/govcon-nist80034-iso27031-ict-continuity-audit",
    "nist80040_cisa_bod1902_patch_sla": "/api/v1/contracts/govcon-nist80040-cisa-bod1902-patch-sla-audit",
}
# (output key, summary key, kind) per register. The v3610-v3630 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V54_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V54_CONTROL_PREFIXES = {
    "nist800137_disa_srg_iscm_drift": "ICM-",
    "nist80034_iso27031_ict_continuity": "ICT-",
    "nist80040_cisa_bod1902_patch_sla": "PAT-",
}


def _v54_summary(group, org):
    """Return the auditor summary for one v54 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V54_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3610-v3630 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V54_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v54_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v54_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v54_iscm_continuity_patch_rollups(org_id=None):
    """Live 32.5.0-beta.1 rollups for the caller's organization: NIST SP 800-137 and DISA SRG / STIG information security continuous monitoring (ISCM) and configuration drift programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-34 and ISO/IEC 27031 ICT contingency planning, failover exercise and cyber-resilience continuity programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-40 Rev 4 and CISA BOD 19-02 enterprise patch management and vulnerability remediation SLA programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v54_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V54_MILESTONE,
        "cert_pack_tier": "v54",
    }
    blocks = {}
    for group in V54_TABLES:
        summ = _v54_summary(group, org)
        block = {}
        for out_key, src_key, kind in V54_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3610-v3630 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v54_control_counts(summ, V54_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V54_TABLES[group]))
        block["audit_endpoint"] = V54_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V54_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V54_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v54_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V54_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V54_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V54_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V54_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v54_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V54_TABLES
        },
    }
    out["frameworks_added"] = list(V54_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V55_MILESTONE = "32.7.0-beta.1"
V55_FRAMEWORKS_ADDED = [
    "NIST SP 800-53 Rev 5 (PE) and TIA-942 / Uptime Tier III physical data-center and environmental security programs: dual-factor biometric and badge mantrap access control enforced, CCTV and physical access-log retention met, environmental monitoring for temperature, humidity and water leak current, fire detection and suppression inspected, redundant power and cooling capacity verified, and physical security assessment and visitor-escort evidence current",
    "NIST SP 800-124 Rev 2 and CISA mobile device enterprise MDM, BYOD and zero-trust endpoint compliance programs: full-disk and hardware-backed encryption enforced, MDM/UEM enrollment and zero-trust conditional-access gating enforced, remote lock and wipe capability verified, jailbreak and root detection active, mobile threat defense and app allow-listing current, and OS patch and endpoint compliance posture current",
    "NIST SP 800-193 and TCG / TPM 2.0 platform firmware resiliency, secure boot and hardware root-of-trust programs: UEFI secure boot and cryptographic firmware-signature enforcement, discrete TPM 2.0 hardware root-of-trust measured-boot attestation, firmware integrity detection and automated firmware restoration, signed firmware update and anti-rollback protection, and platform firmware inventory and resiliency evidence current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V55_TABLES = {
    "nist80053_tia942_datacenter_physical": "k_govcon_nist80053_tia942_datacenter_physical_audits",
    "nist800124_cisa_mdm_endpoint": "k_govcon_nist800124_cisa_mdm_endpoint_audits",
    "nist800193_tpm2_firmware_rot": "k_govcon_nist800193_tpm2_firmware_rot_audits",
}
V55_BUILDERS = {
    "nist80053_tia942_datacenter_physical": "build_govcon_nist80053_tia942_datacenter_physical_audit",
    "nist800124_cisa_mdm_endpoint": "build_govcon_nist800124_cisa_mdm_endpoint_audit",
    "nist800193_tpm2_firmware_rot": "build_govcon_nist800193_tpm2_firmware_rot_audit",
}
V55_AUDIT_ENDPOINTS = {
    "nist80053_tia942_datacenter_physical": "/api/v1/contracts/govcon-nist80053-tia942-datacenter-physical-audit",
    "nist800124_cisa_mdm_endpoint": "/api/v1/contracts/govcon-nist800124-cisa-mdm-endpoint-audit",
    "nist800193_tpm2_firmware_rot": "/api/v1/contracts/govcon-nist800193-tpm2-firmware-rot-audit",
}
# (output key, summary key, kind) per register. The v3650-v3670 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V55_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V55_CONTROL_PREFIXES = {
    "nist80053_tia942_datacenter_physical": "DCP-",
    "nist800124_cisa_mdm_endpoint": "MDM-",
    "nist800193_tpm2_firmware_rot": "FWR-",
}


def _v55_summary(group, org):
    """Return the auditor summary for one v55 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V55_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V55_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v55_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v55_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v55_physical_mdm_firmware_rollups(org_id=None):
    """Live 32.7.0-beta.1 rollups for the caller's organization: NIST SP 800-53 Rev 5 (PE) and TIA-942 / Uptime Tier III physical data-center and environmental security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-124 Rev 2 and CISA mobile device enterprise MDM, BYOD and zero-trust endpoint compliance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-193 and TCG / TPM 2.0 platform firmware resiliency, secure boot and hardware root-of-trust programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v55_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V55_MILESTONE,
        "cert_pack_tier": "v55",
    }
    blocks = {}
    for group in V55_TABLES:
        summ = _v55_summary(group, org)
        block = {}
        for out_key, src_key, kind in V55_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3650-v3670 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v55_control_counts(summ, V55_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V55_TABLES[group]))
        block["audit_endpoint"] = V55_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V55_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V55_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v55_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V55_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V55_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V55_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V55_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v55_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V55_TABLES
        },
    }
    out["frameworks_added"] = list(V55_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V56_MILESTONE = "32.9.0-beta.1"
V56_FRAMEWORKS_ADDED = [
    "NIST SP 800-52 Rev 2 and CISA BOD 18-01 enterprise TLS 1.3, email DMARC/STARTTLS and cipher-suite compliance programs: TLS 1.2/1.3 enforcement and legacy SSLv3/TLS 1.0/1.1 disablement, FIPS-approved AEAD cipher-suite enforcement, HTTPS HSTS preload enforcement, DMARC p=reject with SPF/DKIM alignment and SMTP STARTTLS enforcement, automated external TLS and certificate-expiry scan current, and DMARC/MTA-STS aggregate report review current",
    "NIST SP 800-86 and ISO/IEC 27037 digital forensics, chain-of-custody and e-evidence preservation programs: write-blocked bit-stream forensic imaging and SHA-256 hash verification at collection, tamper-evident chain-of-custody ledger with dual-witness handoff signatures, WORM / immutable legal-hold evidence vault with synchronized NTP/RFC 3161 trusted timestamps, trained forensic analyst role separation and clean-room acquisition kit inventory, and evidence-locker integrity and tabletop chain-of-custody drill currency",
    "NIST SP 800-57 and KMIP 2.1 cryptographic key-management, HSM quorum and dual-control escrow programs: FIPS 140-3 Level 3 HSM boundary enforcement with non-exportable master keys, M-of-N cryptographic quorum and dual-control split-knowledge custody for root/KEK actions, KMIP 2.1 mutual-TLS key-lifecycle telemetry and cryptoperiod expiry enforcement, tamper-evident key-destruction zeroization and offline dual-custodian escrow vault, and cryptoperiod sweep and offline HSM quorum restoration ceremony currency",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V56_TABLES = {
    "nist80052_bod1801_tls_email": "k_govcon_nist80052_bod1801_tls_email_audits",
    "nist80086_iso27037_forensics_custody": "k_govcon_nist80086_iso27037_forensics_custody_audits",
    "nist80057_kmip_hsm_keymgmt": "k_govcon_nist80057_kmip_hsm_keymgmt_audits",
}
V56_BUILDERS = {
    "nist80052_bod1801_tls_email": "build_govcon_nist80052_bod1801_tls_email_audit",
    "nist80086_iso27037_forensics_custody": "build_govcon_nist80086_iso27037_forensics_custody_audit",
    "nist80057_kmip_hsm_keymgmt": "build_govcon_nist80057_kmip_hsm_keymgmt_audit",
}
V56_AUDIT_ENDPOINTS = {
    "nist80052_bod1801_tls_email": "/api/v1/contracts/govcon-nist80052-bod1801-tls-email-audit",
    "nist80086_iso27037_forensics_custody": "/api/v1/contracts/govcon-nist80086-iso27037-forensics-custody-audit",
    "nist80057_kmip_hsm_keymgmt": "/api/v1/contracts/govcon-nist80057-kmip-hsm-keymgmt-audit",
}
# (output key, summary key, kind) per register. The v3690-v3710 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V56_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V56_CONTROL_PREFIXES = {
    "nist80052_bod1801_tls_email": "TLS-",
    "nist80086_iso27037_forensics_custody": "DFC-",
    "nist80057_kmip_hsm_keymgmt": "KMS-",
}


def _v56_summary(group, org):
    """Return the auditor summary for one v56 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V56_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3710 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V56_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v56_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v56_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v56_tls_forensics_keymgmt_rollups(org_id=None):
    """Live 32.9.0-beta.1 rollups for the caller's organization: NIST SP 800-52 Rev 2 and CISA BOD 18-01 enterprise TLS 1.3, email DMARC/STARTTLS and cipher-suite compliance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-86 and ISO/IEC 27037 digital forensics, chain-of-custody and e-evidence preservation programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-57 and KMIP 2.1 cryptographic key-management, HSM quorum and dual-control escrow programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v56_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V56_MILESTONE,
        "cert_pack_tier": "v56",
    }
    blocks = {}
    for group in V56_TABLES:
        summ = _v56_summary(group, org)
        block = {}
        for out_key, src_key, kind in V56_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3690-v3710 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v56_control_counts(summ, V56_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V56_TABLES[group]))
        block["audit_endpoint"] = V56_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V56_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V56_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v56_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V56_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V56_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V56_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V56_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v56_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V56_TABLES
        },
    }
    out["frameworks_added"] = list(V56_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V57_MILESTONE = "33.1.0-beta.1"
V57_FRAMEWORKS_ADDED = [
    "NIST SP 800-150 and OASIS STIX/TAXII 2.1 cyber threat intelligence sharing, ISAC exchange and IOC ingestion readiness programs: OASIS STIX 2.1 / TAXII 2.1 TLS 1.3 authenticated bidirectional feed transport, Traffic Light Protocol (TLP 2.0) handling, marking enforcement and PII/CUI redaction before outbound sharing, automated IOC observable enrichment, deduplication and false-positive confidence gating into SIEM/EDR/FW, formal ISAC/ISAO/CISA sharing agreement, legal counsel clearance and trust-group governance, STIX/TAXII feed health, IOC freshness and blocklist-sync audit current, and TLP handling compliance and PII/CUI sanitization review current",
    "NIST SP 800-172 enhanced security requirements for protecting high-value CUI and APT-resilient enclave programs: dual-person authorization and hardware cryptographic token enforcement for high-value CUI access, cryptographic domain separation, non-persistent VDI/jump-host sessions and hardware-enforced enclave isolation, automated software-integrity allowlisting, hardware root-of-trust attestation and memory-safe execution guards, 24x7 SOC threat-hunting, cyber-deception telemetry and adversary-resilient containment playbooks, enhanced CUI enclave boundary and dual-authorization access audit current, and adversary-emulation APT tabletop and enclave containment readiness exercise current",
    "NIST SP 800-204 microservices, service-mesh mTLS and east-west workload authorization programs: strict mTLS (STRICT mode) on all east-west service-to-service hops with short-lived SPIFFE/SPIRE SVIDs, default-deny L7 east-west authorization policy per microservice, egress gateway and ingress API-gateway schema and rate-limit enforcement with zero plaintext bypass paths, signed control-plane configuration, Envoy/proxy CVE pinning and tamper-evident L7 access telemetry export, automated mTLS certificate-rotation and east-west policy-drift audit current, and mesh control-plane CA failover and lateral-movement chaos-test review current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V57_TABLES = {
    "nist800150_stix_taxii_cti": "k_govcon_nist800150_stix_taxii_cti_audits",
    "nist800172_enhanced_cui_apt": "k_govcon_nist800172_enhanced_cui_apt_audits",
    "nist800204_servicemesh_mtls": "k_govcon_nist800204_servicemesh_mtls_audits",
}
V57_BUILDERS = {
    "nist800150_stix_taxii_cti": "build_govcon_nist800150_stix_taxii_cti_audit",
    "nist800172_enhanced_cui_apt": "build_govcon_nist800172_enhanced_cui_apt_audit",
    "nist800204_servicemesh_mtls": "build_govcon_nist800204_servicemesh_mtls_audit",
}
V57_AUDIT_ENDPOINTS = {
    "nist800150_stix_taxii_cti": "/api/v1/contracts/govcon-nist800150-stix-taxii-cti-audit",
    "nist800172_enhanced_cui_apt": "/api/v1/contracts/govcon-nist800172-enhanced-cui-apt-audit",
    "nist800204_servicemesh_mtls": "/api/v1/contracts/govcon-nist800204-servicemesh-mtls-audit",
}
# (output key, summary key, kind) per register. The v3730-v3750 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V57_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V57_CONTROL_PREFIXES = {
    "nist800150_stix_taxii_cti": "CTI-",
    "nist800172_enhanced_cui_apt": "ECU-",
    "nist800204_servicemesh_mtls": "MSH-",
}


def _v57_summary(group, org):
    """Return the auditor summary for one v57 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V57_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V57_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v57_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v57_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v57_cti_cui_mesh_rollups(org_id=None):
    """Live 33.1.0-beta.1 rollups for the caller's organization: NIST SP 800-150 and OASIS STIX/TAXII 2.1 cyber threat intelligence sharing, ISAC exchange and IOC ingestion readiness programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-172 enhanced security requirements for protecting high-value CUI and APT-resilient enclave programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-204 microservices, service-mesh mTLS and east-west workload authorization programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v57_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V57_MILESTONE,
        "cert_pack_tier": "v57",
    }
    blocks = {}
    for group in V57_TABLES:
        summ = _v57_summary(group, org)
        block = {}
        for out_key, src_key, kind in V57_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3730-v3750 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v57_control_counts(summ, V57_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V57_TABLES[group]))
        block["audit_endpoint"] = V57_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V57_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V57_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v57_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V57_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V57_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V57_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V57_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v57_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V57_TABLES
        },
    }
    out["frameworks_added"] = list(V57_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V58_MILESTONE = "33.2.0-beta.1"
V58_FRAMEWORKS_ADDED = [
    "NIST SP 800-81-2 and CISA BOD 18-01 DNSSEC, RPZ and authoritative DNS resilience programs: DNSSEC ECDSA P-256 / RSA-SHA256 zone signing with parent DS chain published and NSEC3 opt-out hardened, recursive resolvers enforcing strict DNSSEC signature checks (SERVFAIL on bogus) and QNAME minimization, response policy zones (RPZ) protective DNS sinkholing and restricted TSIG-signed AXFR/IXFR zone transfers, multi-provider anycast authoritative DNS resilience, registrar-lock / registry-lock and DoT/DoH encrypted transport, automated DNSSEC RRSIG expiry, DS-record chain and zone-transfer ACL sweep current, and KSK/ZSK rollover ceremony and secondary-DNS failover drill current",
    "FIPS 201-3 and NIST SP 800-73 PIV/CAC smart-card hardware credential lifecycle and PKI-bridge programs: FIPS 201-3 identity-proofing (IAL3) and hardware smart-card keypair issuance with PIN-protected private key non-exportability, real-time OCSP/CRL revocation checking and Federal PKI bridge CA path verification at workstation/VPN/PACS login, strict PIV/CAC hardware-credential enforcement for privileged and logical access with zero password-only fallback, automated offboarding / termination credential revocation within 24 hours and physical badge-to-logical-access sync, active PIV/CAC certificate-expiry, CRL/OCSP responder health and orphan-badge sweep current, and Federal PKI bridge cross-certification trust-store and PACS reader compliance review current",
    "NIST SP 800-189 and MANRS BGP route-origin validation (RPKI/ROA) and autonomous system peering security programs: RPKI route origin authorizations (ROAs) published with exact maxLength across all announced IPv4/IPv6 prefixes, strict RPKI-to-Router (RTR) route origin checks (ROV) dropping Invalid prefixes on all eBGP borders, strict IRR prefix-list filtering, max-prefix session limits, bogon/Martian drops and BCP 38 anti-spoofing uRPF, TCP-AO / GTSM (TTL security) session protection, PeeringDB/IRR contact hygiene and real-time BGP hijack/route-leak alerting, automated RPKI ROA-to-RIB parity, RTR cache health and prefix-filter drift sweep current, and BGP route-leak / hijack response tabletop and upstream transit failover drill current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V58_TABLES = {
    "nist80081_dnssec_resilience": "k_govcon_nist80081_dnssec_resilience_audits",
    "fips201_nist80073_piv_cac": "k_govcon_fips201_nist80073_piv_cac_audits",
    "nist800189_manrs_bgp_rpki": "k_govcon_nist800189_manrs_bgp_rpki_audits",
}
V58_BUILDERS = {
    "nist80081_dnssec_resilience": "build_govcon_nist80081_dnssec_resilience_audit",
    "fips201_nist80073_piv_cac": "build_govcon_fips201_nist80073_piv_cac_audit",
    "nist800189_manrs_bgp_rpki": "build_govcon_nist800189_manrs_bgp_rpki_audit",
}
V58_AUDIT_ENDPOINTS = {
    "nist80081_dnssec_resilience": "/api/v1/contracts/govcon-nist80081-dnssec-resilience-audit",
    "fips201_nist80073_piv_cac": "/api/v1/contracts/govcon-fips201-nist80073-piv-cac-audit",
    "nist800189_manrs_bgp_rpki": "/api/v1/contracts/govcon-nist800189-manrs-bgp-rpki-audit",
}
# (output key, summary key, kind) per register. The v3770-v3790 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V58_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V58_CONTROL_PREFIXES = {
    "nist80081_dnssec_resilience": "DNS-",
    "fips201_nist80073_piv_cac": "PIV-",
    "nist800189_manrs_bgp_rpki": "BGP-",
}


def _v58_summary(group, org):
    """Return the auditor summary for one v58 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V58_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V58_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v58_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v58_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v58_dnssec_piv_bgp_rollups(org_id=None):
    """Live 33.2.0-beta.1 rollups for the caller's organization: NIST SP 800-81-2 and CISA BOD 18-01 DNSSEC, RPZ and authoritative DNS resilience programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; FIPS 201-3 and NIST SP 800-73 PIV/CAC smart-card hardware credential lifecycle and PKI-bridge programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-189 and MANRS BGP route-origin validation (RPKI/ROA) and autonomous system peering security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v58_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V58_MILESTONE,
        "cert_pack_tier": "v58",
    }
    blocks = {}
    for group in V58_TABLES:
        summ = _v58_summary(group, org)
        block = {}
        for out_key, src_key, kind in V58_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3770-v3790 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v58_control_counts(summ, V58_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V58_TABLES[group]))
        block["audit_endpoint"] = V58_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V58_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V58_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v58_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V58_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V58_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V58_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V58_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v58_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V58_TABLES
        },
    }
    out["frameworks_added"] = list(V58_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V59_MILESTONE = "33.5.0-beta.1"
V59_FRAMEWORKS_ADDED = [
    "NIST SP 800-88 Rev 1 and NSA/CSS media sanitization, cryptographic erasure and ITAD asset-disposal programs: sanitization method enforcement (clear, purge, destroy, crypto erase for NVMe/SED), NSA/CSS Evaluated Products List (EPL) degausser and shredder compliance, dual-custody chain-of-custody and tamper-evident bin seals, signed Certificate of Sanitization / Destruction (CoS/CoD) issued within SLA, verified serial-number reconciliation against asset inventory and cloud/virtualized KMS key-shredding verification, and sanitization verification sweep and NAID AAA certified ITAD vendor audit current",
    "NIST SP 800-111 and FIPS 140-3 endpoint and volume full-disk encryption and BitLocker/LUKS key-escrow programs: full-disk / volume encryption enforcement (BitLocker XTS-AES-256, LUKS2 dm-crypt AES-256, FileVault 2 APFS, SED Opal 2 FIPS), FIPS 140-3 validated crypto module mode (Level 1+), TPM 2.0 + pre-boot PIN / network-bound Tang/Clevis unlock binding, central escrowed unlock-key vaulting (AD/Intune/Vault/Tang) with role-gated audit trail, DMA/Thunderbolt pre-boot protection and cold-boot mitigation, and escrow-rotation / endpoint-attestation sweep and key-escrow vault audit current",
    "NIST SP 800-128 and CIS Benchmark security-focused configuration management and baseline change-control programs: golden hardened baseline image and CIS/DISA benchmark alignment, formal Change Control Board (CCB) ticket and security impact analysis (SIA) before production changes, dual-approval and separation-of-duties on baseline exceptions and waivers, automated drift detection and auto-remediation / rollback verification within SLA, immutable configuration-state inventory and software/service allowlisting (CM-7 least functionality), and drift-detection / rollback-verification sweep and baseline re-certification / CCB audit current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V59_TABLES = {
    "nist80088_nsa_media_sanitization": "k_govcon_nist80088_nsa_media_sanitization_audits",
    "nist800111_fips140_fde_escrow": "k_govcon_nist800111_fips140_fde_escrow_audits",
    "nist800128_cis_config_mgmt": "k_govcon_nist800128_cis_config_mgmt_audits",
}
V59_BUILDERS = {
    "nist80088_nsa_media_sanitization": "build_govcon_nist80088_nsa_media_sanitization_audit",
    "nist800111_fips140_fde_escrow": "build_govcon_nist800111_fips140_fde_escrow_audit",
    "nist800128_cis_config_mgmt": "build_govcon_nist800128_cis_config_mgmt_audit",
}
V59_AUDIT_ENDPOINTS = {
    "nist80088_nsa_media_sanitization": "/api/v1/contracts/govcon-nist80088-nsa-media-sanitization-audit",
    "nist800111_fips140_fde_escrow": "/api/v1/contracts/govcon-nist800111-fips140-fde-escrow-audit",
    "nist800128_cis_config_mgmt": "/api/v1/contracts/govcon-nist800128-cis-config-mgmt-audit",
}
# (output key, summary key, kind) per register. The v3810-v3830 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V59_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V59_CONTROL_PREFIXES = {
    "nist80088_nsa_media_sanitization": "MSN-",
    "nist800111_fips140_fde_escrow": "FDE-",
    "nist800128_cis_config_mgmt": "SCM-",
}


def _v59_summary(group, org):
    """Return the auditor summary for one v59 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V59_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V59_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v59_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v59_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v59_sanitization_fde_config_rollups(org_id=None):
    """Live 33.5.0-beta.1 rollups for the caller's organization: NIST SP 800-88 Rev 1 and NSA/CSS media sanitization, cryptographic erasure and ITAD asset-disposal programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-111 and FIPS 140-3 endpoint and volume full-disk encryption and BitLocker/LUKS key-escrow programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-128 and CIS Benchmark security-focused configuration management and baseline change-control programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v59_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V59_MILESTONE,
        "cert_pack_tier": "v59",
    }
    blocks = {}
    for group in V59_TABLES:
        summ = _v59_summary(group, org)
        block = {}
        for out_key, src_key, kind in V59_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3810-v3830 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v59_control_counts(summ, V59_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V59_TABLES[group]))
        block["audit_endpoint"] = V59_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V59_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V59_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v59_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V59_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V59_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V59_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V59_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v59_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V59_TABLES
        },
    }
    out["frameworks_added"] = list(V59_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V60_MILESTONE = "33.7.0-beta.1"
V60_FRAMEWORKS_ADDED = [
    "NIST SP 800-94 and CISA intrusion detection/prevention (IDS/IPS) and NDR sensor telemetry programs: sensor placement and tap/SPAN/mirroring visibility across perimeter, DMZ, east-west core, cloud VPC traffic mirror and OT/ICS segments, encrypted-traffic metadata and JA4-TLS fingerprinting with fail-open/fail-closed bypass policy, automated ET/Snort/CISA signature ruleset currency within SLA, lossless packet-capture ring buffer and drop-rate threshold with out-of-band sensor management plane, SIEM/SOAR alert forwarding with clock sync (NTP/PTP) and alert-tuning false-positive hygiene, and periodic sensor health sweep and ruleset-effectiveness audit current",
    "NIST SP 800-118 and CIS enterprise privileged access management (PAM), just-in-time break-glass and session recording programs: privileged account vaulting and automated credential rotation across tier-0 AD, cloud root IAM, network core bastion, database DBA vault and ephemeral JIT workstation tiers, zero-standing-privilege just-in-time elevation with time-bounded lease and ticket-linked approval, dual-control break-glass emergency account escrow with SOC alert on checkout, phishing-resistant FIDO2/PIV MFA on all privileged bastion and vault logins, immutable SSH/RDP/HTTPS session recording and command keystroke logging with WORM retention, and periodic privileged-entitlement recertification and vault-health audit current",
    "NIST SP 800-161 Rev 1 and EO 14028 open-source software (OSS) dependency provenance, SLSA Level 3 and Sigstore attestation programs: hermetic isolated build-service provenance on SLSA v1.0 Level 3 hardened build platforms, cryptographic artifact signing and transparency-log verification with Sigstore Cosign/Fulcio/Rekor or FIPS HSM Ed25519, hash-pinned lockfiles and private mirroring proxy preventing typosquatting and dependency-confusion attacks, CycloneDX/SPDX SBOM emission with VEX triage and KEV blocking gate on release promotion, OpenSSF Scorecard and copyleft/AGPL license-policy enforcement, and periodic provenance-verification sweep and C-SCRM vendor-attestation currency",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V60_TABLES = {
    "nist80094_cisa_ids_ips_ndr": "k_govcon_nist80094_cisa_ids_ips_ndr_audits",
    "nist800118_cis_pam_jit_session": "k_govcon_nist800118_cis_pam_jit_session_audits",
    "nist800161_slsa_sigstore_oss": "k_govcon_nist800161_slsa_sigstore_oss_audits",
}
V60_BUILDERS = {
    "nist80094_cisa_ids_ips_ndr": "build_govcon_nist80094_cisa_ids_ips_ndr_audit",
    "nist800118_cis_pam_jit_session": "build_govcon_nist800118_cis_pam_jit_session_audit",
    "nist800161_slsa_sigstore_oss": "build_govcon_nist800161_slsa_sigstore_oss_audit",
}
V60_AUDIT_ENDPOINTS = {
    "nist80094_cisa_ids_ips_ndr": "/api/v1/contracts/govcon-nist80094-cisa-ids-ips-ndr-audit",
    "nist800118_cis_pam_jit_session": "/api/v1/contracts/govcon-nist800118-cis-pam-jit-session-audit",
    "nist800161_slsa_sigstore_oss": "/api/v1/contracts/govcon-nist800161-slsa-sigstore-oss-audit",
}
# (output key, summary key, kind) per register. The v3850-v3870 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V60_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V60_CONTROL_PREFIXES = {
    "nist80094_cisa_ids_ips_ndr": "NDR-",
    "nist800118_cis_pam_jit_session": "PAM-",
    "nist800161_slsa_sigstore_oss": "SLS-",
}


def _v60_summary(group, org):
    """Return the auditor summary for one v60 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V60_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V60_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v60_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v60_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v60_ndr_pam_slsa_rollups(org_id=None):
    """Live 33.7.0-beta.1 rollups for the caller's organization: NIST SP 800-94 and CISA intrusion detection/prevention (IDS/IPS) and NDR sensor telemetry programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-118 and CIS enterprise privileged access management (PAM), just-in-time break-glass and session recording programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-161 Rev 1 and EO 14028 open-source software (OSS) dependency provenance, SLSA Level 3 and Sigstore attestation programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v60_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V60_MILESTONE,
        "cert_pack_tier": "v60",
    }
    blocks = {}
    for group in V60_TABLES:
        summ = _v60_summary(group, org)
        block = {}
        for out_key, src_key, kind in V60_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3850-v3870 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v60_control_counts(summ, V60_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V60_TABLES[group]))
        block["audit_endpoint"] = V60_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V60_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V60_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v60_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V60_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V60_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V60_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V60_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v60_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V60_TABLES
        },
    }
    out["frameworks_added"] = list(V60_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V61_MILESTONE = "33.9.0-beta.1"
V61_FRAMEWORKS_ADDED = [
    "NIST SP 800-46 Rev 2 and CISA enterprise remote access, zero-trust VPN/VDI and split-tunneling enforcement programs: managed remote-access gateway and device-posture attestation across ZTNA app broker, FIPS always-on VPN, ephemeral VDI workspace, contractor RDP gateway and classified remote tiers, phishing-resistant FIDO2/PIV MFA and hardware device-certificate mutual TLS on every remote session, strict split-tunneling block with forced full-tunnel inspection and clipboard/drive-redirection lockdown on VDI/RDP sessions, idle-session timeout and concurrent-session cap with impossible-travel and geo-fence blocking, and periodic remote-access posture sweep and VPN/VDI configuration audit current",
    "NIST SP 800-77 Rev 1 and RFC 9370 post-quantum hybrid IPsec IKEv2 and site-to-site tunnel cryptography programs: IKEv2-only enforcement with IKEv1 and legacy aggressive mode disabled across site-to-site WAN, cloud direct IPsec gateway, SD-WAN overlay and partner tunnels, FIPS/CNSA-grade AEAD cipher suite (AES-256-GCM / SHA-384 / DH Group 20+) with RFC 9370 ML-KEM hybrid key exchange or RFC 8784 PPK quantum resistance, X.509 PKI certificate mutual authentication with CRL/OCSP revocation and strict peer-identity pinning, perfect forward secrecy with strict SA lifetime caps and anti-replay window protection, and periodic tunnel cryptography sweep and cipher-suite currency audit current",
    "NIST SP 800-90A/B/C and FIPS 186-5 enterprise hardware entropy, DRBG/TRNG and digital-signature algorithm hygiene programs: NIST SP 800-90B ESV-certified hardware noise/entropy source with continuous health tests (RCT/APT) and zero low-entropy boot-time seeding defects, NIST SP 800-90A Rev 1 approved DRBG mechanism with non-approved RNGs banned and strict reseed interval enforced, FIPS 186-5 approved digital-signature algorithms with SHA-1, DSA-1024, RSA-1024 and legacy PKCS#1 v1.5 signing disabled, deterministic or fresh DRBG per-signature nonce hygiene preventing ECDSA nonce-reuse key leakage and FIPS 140-3 CMVP module boundary enforcement, and periodic entropy-source health sweep and signature-algorithm currency audit current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V61_TABLES = {
    "nist80046_cisa_remote_access_vdi": "k_govcon_nist80046_cisa_remote_access_vdi_audits",
    "nist80077_rfc9370_ipsec_ikev2_pqc": "k_govcon_nist80077_rfc9370_ipsec_ikev2_pqc_audits",
    "nist80090_fips186_entropy_drbg_sig": "k_govcon_nist80090_fips186_entropy_drbg_sig_audits",
}
V61_BUILDERS = {
    "nist80046_cisa_remote_access_vdi": "build_govcon_nist80046_cisa_remote_access_vdi_audit",
    "nist80077_rfc9370_ipsec_ikev2_pqc": "build_govcon_nist80077_rfc9370_ipsec_ikev2_pqc_audit",
    "nist80090_fips186_entropy_drbg_sig": "build_govcon_nist80090_fips186_entropy_drbg_sig_audit",
}
V61_AUDIT_ENDPOINTS = {
    "nist80046_cisa_remote_access_vdi": "/api/v1/contracts/govcon-nist80046-cisa-remote-access-vdi-audit",
    "nist80077_rfc9370_ipsec_ikev2_pqc": "/api/v1/contracts/govcon-nist80077-rfc9370-ipsec-ikev2-pqc-audit",
    "nist80090_fips186_entropy_drbg_sig": "/api/v1/contracts/govcon-nist80090-fips186-entropy-drbg-sig-audit",
}
# (output key, summary key, kind) per register. The v3890-v3910 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V61_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V61_CONTROL_PREFIXES = {
    "nist80046_cisa_remote_access_vdi": "RMA-",
    "nist80077_rfc9370_ipsec_ikev2_pqc": "IPK-",
    "nist80090_fips186_entropy_drbg_sig": "ENT-",
}


def _v61_summary(group, org):
    """Return the auditor summary for one v61 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V61_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V61_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v61_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v61_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v61_vpn_ipsec_entropy_rollups(org_id=None):
    """Live 33.9.0-beta.1 rollups for the caller's organization: NIST SP 800-46 Rev 2 and CISA enterprise remote access, zero-trust VPN/VDI and split-tunneling enforcement programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-77 Rev 1 and RFC 9370 post-quantum hybrid IPsec IKEv2 and site-to-site tunnel cryptography programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-90A/B/C and FIPS 186-5 enterprise hardware entropy, DRBG/TRNG and digital-signature algorithm hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v61_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V61_MILESTONE,
        "cert_pack_tier": "v61",
    }
    blocks = {}
    for group in V61_TABLES:
        summ = _v61_summary(group, org)
        block = {}
        for out_key, src_key, kind in V61_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3890-v3910 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v61_control_counts(summ, V61_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V61_TABLES[group]))
        block["audit_endpoint"] = V61_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V61_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V61_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v61_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V61_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V61_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V61_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V61_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v61_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V61_TABLES
        },
    }
    out["frameworks_added"] = list(V61_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V62_MILESTONE = "34.1.0-beta.1"
V62_FRAMEWORKS_ADDED = [
    "NIST SP 800-153 and IEEE 802.1X enterprise wireless (WPA3-Enterprise / EAP-TLS), rogue-AP and wired NAC port-security programs: WPA3-Enterprise 192-bit CNSA mode with EAP-TLS mutual X.509 certificate authentication and WEP, TKIP, WPA2-PSK, LEAP and PEAP-MSCHAPv2 disabled across campus, cleared-facility, branch, warehouse RF IoT and guest WLAN tiers, IEEE 802.1X-2020 wired switch-port enforcement with MAC authentication bypass strictly scoped to isolated VLANs and MACsec on uplinks, protected management frames required with WIDS/WIPS rogue-AP and evil-twin auto-containment active, RADIUS-over-TLS between access points, switch enforcers and NAC policy servers, dynamic VLAN and quarantine-sinkhole assignment with SIEM telemetry on 802.1X failures, and periodic wireless RF sweep and NAC policy-rule review current",
    "NIST SP 800-41 Rev 1 and DISA STIG enterprise firewall rulebase hygiene, shadow-rule and egress filtering programs: default-deny implicit cleanup rule at the bottom of every zone policy with zero any-any-permit rules across internet edge, DMZ perimeter, datacenter east-west, cloud transit hub and OT enclave boundary firewall tiers, RFC 2827 / BCP 38 anti-spoofing and outbound egress allow-listing blocking C2, SMB, RDP, Telnet and unapproved DNS egress, zero shadowed, redundant or stale zero-hit rules with ticket-linked rule expiration and change-control ownership, dedicated out-of-band management plane with TLS 1.3 / SSHv2 FIPS access and MFA and zero internet-exposed management interfaces, full deny-and-permit session logging forwarded over TLS syslog to the SIEM with HA state-sync and config-drift alerting, and periodic rulebase recertification and DISA STIG compliance sweep current",
    "NIST SP 800-213 and EO 14028 federal IoT edge device cybersecurity baseline, SBOM and signed OTA firmware programs: unique hardware-backed device identity with factory-default passwords and built-in SSH/Telnet logins eliminated across facility BMS/HVAC, badge/CCTV, fleet telematics, clinical IoMT and smart-grid metering IoT tiers, cryptographically signed OTA firmware updates verified before flash with anti-rollback counters and verified CycloneDX/SPDX firmware SBOM on file, strict VLAN/micro-segmentation isolating IoT devices from corporate IT, TLS 1.3 / DTLS 1.3 encrypted telemetry with mutual certificate authentication and tamper-evident debug ports locked, automated asset inventory and SIEM anomaly telemetry for unexpected outbound destinations or firmware hash drift, and periodic IoT firmware CVE sweep and NISTIR 8259A baseline recertification current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V62_TABLES = {
    "nist800153_8021x_wpa3_nac": "k_govcon_nist800153_8021x_wpa3_nac_audits",
    "nist80041_stig_firewall_rulebase": "k_govcon_nist80041_stig_firewall_rulebase_audits",
    "nist800213_eo14028_iot_baseline": "k_govcon_nist800213_eo14028_iot_baseline_audits",
}
V62_BUILDERS = {
    "nist800153_8021x_wpa3_nac": "build_govcon_nist800153_8021x_wpa3_nac_audit",
    "nist80041_stig_firewall_rulebase": "build_govcon_nist80041_stig_firewall_rulebase_audit",
    "nist800213_eo14028_iot_baseline": "build_govcon_nist800213_eo14028_iot_baseline_audit",
}
V62_AUDIT_ENDPOINTS = {
    "nist800153_8021x_wpa3_nac": "/api/v1/contracts/govcon-nist800153-8021x-wpa3-nac-audit",
    "nist80041_stig_firewall_rulebase": "/api/v1/contracts/govcon-nist80041-stig-firewall-rulebase-audit",
    "nist800213_eo14028_iot_baseline": "/api/v1/contracts/govcon-nist800213-eo14028-iot-baseline-audit",
}
# (output key, summary key, kind) per register. The v3930-v3950 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V62_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V62_CONTROL_PREFIXES = {
    "nist800153_8021x_wpa3_nac": "NAC-",
    "nist80041_stig_firewall_rulebase": "FWR-",
    "nist800213_eo14028_iot_baseline": "IOT-",
}


def _v62_summary(group, org):
    """Return the auditor summary for one v62 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V62_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V62_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v62_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v62_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v62_nac_fw_iot_rollups(org_id=None):
    """Live 34.1.0-beta.1 rollups for the caller's organization: NIST SP 800-153 and IEEE 802.1X enterprise wireless (WPA3-Enterprise / EAP-TLS), rogue-AP and wired NAC port-security programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-41 Rev 1 and DISA STIG enterprise firewall rulebase hygiene, shadow-rule and egress filtering programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-213 and EO 14028 federal IoT edge device cybersecurity baseline, SBOM and signed OTA firmware programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v62_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V62_MILESTONE,
        "cert_pack_tier": "v62",
    }
    blocks = {}
    for group in V62_TABLES:
        summ = _v62_summary(group, org)
        block = {}
        for out_key, src_key, kind in V62_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3930-v3950 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v62_control_counts(summ, V62_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V62_TABLES[group]))
        block["audit_endpoint"] = V62_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V62_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V62_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v62_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V62_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V62_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V62_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V62_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v62_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V62_TABLES
        },
    }
    out["frameworks_added"] = list(V62_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V63_MILESTONE = "34.2.0-beta.1"
V63_FRAMEWORKS_ADDED = [
    "NIST SP 800-123 and CIS enterprise general server hardening, minimal-package and SSH/kernel baseline programs: minimal-package OS builds with unneeded daemons, compilers and legacy protocols (Telnet/rsh/FTP/SNMPv1-v2c) removed across Linux bare-metal production, Windows AD member, DMZ web ingress, database tier host and hypervisor host server tiers, SSHv2 / WinRM FIPS-only hardening with root SSH login and password auth disabled (certificate/FIDO2 key auth only) and strict host-based firewall (nftables/firewalld/Windows Firewall) active, kernel and MAC enforcement (SELinux/AppArmor enforcing or Windows HVCI, ASLR, sysctl network hardening, noexec/nosuid/nodev on /tmp and /var/tmp), automated CIS/STIG security-patch cadence and FIM (auditd/AIDE/Sysmon) alerting, immutable audit log forwarding over TLS to SIEM with NTP/chrony NTS time-sync verified, and periodic CIS Level 2 benchmark scan and OS baseline recertification current",
    "NIST SP 800-163 Rev 1 and OWASP MASVS enterprise mobile application vetting, code-signing and SDK privacy programs: formal pre-deployment SAST/DAST/IAST binary vetting against OWASP MASVS-L2 with zero unapproved sideloaded APKs/IPAs across mission field iOS, Android Enterprise work, BYOD managed container, executive secure comms and third-party SaaS mobile app tiers, enterprise code-signing key protection in FIPS HSM with Apple/Google managed app-store distribution and signature-pinning enforced, TLS 1.3 with certificate pinning / ATS / Android Network Security Config and zero cleartext HTTP or insecure WebView bridges, hardware Keychain/Keystore encrypted local storage and jailbreak/root/debugger tamper detection active, third-party SDK and privacy-manifest inventory blocking unauthorized telemetry/ad-tracking SDKs with least-privilege permissions (camera/mic/location/clipboard), and periodic mobile app re-vetting on every release and MASVS compliance review current",
    "NIST SP 800-147B and UEFI Secure Boot enterprise server BIOS/UEFI protection and BMC/Redfish out-of-band hardening programs: cryptographically signed BIOS/UEFI firmware updates (RSA-3072/ECDSA-P384 hardware root verification before flash) with SPI flash write-protection locked across datacenter bare-metal, hypervisor rack, HPC GPU cluster, edge branch server and storage appliance BMC tiers, UEFI Secure Boot enforced with current Microsoft/OEM DBX revocation list applied and legacy/CSM BIOS boot disabled, dedicated air-gapped out-of-band BMC management VLAN (iDRAC/iLO/OpenBMC/IMM) with Redfish TLS 1.3 only and legacy IPMI v1.5 / RAKP-HMAC-SHA1 cipher-0 / HTTP / Telnet / SNMPv1-v2c disabled, unique per-host BMC admin passwords (zero factory defaults) with LDAP/OIDC + MFA RBAC and virtual-media/KVM idle-timeout locking, immutable BMC/UEFI audit log forwarding over TLS syslog to SIEM with chassis intrusion/BIOS-setting-drift alerting, and periodic UEFI/BMC firmware CVE sweep and NIST SP 800-147B baseline recertification current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V63_TABLES = {
    "nist800123_cis_server_hardening": "k_govcon_nist800123_cis_server_hardening_audits",
    "nist800163_masvs_mobile_app_vetting": "k_govcon_nist800163_masvs_mobile_app_vetting_audits",
    "nist800147b_uefi_bmc_oob": "k_govcon_nist800147b_uefi_bmc_oob_audits",
}
V63_BUILDERS = {
    "nist800123_cis_server_hardening": "build_govcon_nist800123_cis_server_hardening_audit",
    "nist800163_masvs_mobile_app_vetting": "build_govcon_nist800163_masvs_mobile_app_vetting_audit",
    "nist800147b_uefi_bmc_oob": "build_govcon_nist800147b_uefi_bmc_oob_audit",
}
V63_AUDIT_ENDPOINTS = {
    "nist800123_cis_server_hardening": "/api/v1/contracts/govcon-nist800123-cis-server-hardening-audit",
    "nist800163_masvs_mobile_app_vetting": "/api/v1/contracts/govcon-nist800163-masvs-mobile-app-vetting-audit",
    "nist800147b_uefi_bmc_oob": "/api/v1/contracts/govcon-nist800147b-uefi-bmc-oob-audit",
}
# (output key, summary key, kind) per register. The v3970-v3990 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V63_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V63_CONTROL_PREFIXES = {
    "nist800123_cis_server_hardening": "SRV-",
    "nist800163_masvs_mobile_app_vetting": "MAV-",
    "nist800147b_uefi_bmc_oob": "BMC-",
}


def _v63_summary(group, org):
    """Return the auditor summary for one v63 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V63_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V63_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v63_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v63_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v63_srv_mobile_bmc_rollups(org_id=None):
    """Live 34.2.0-beta.1 rollups for the caller's organization: NIST SP 800-123 and CIS enterprise general server hardening, minimal-package and SSH/kernel baseline programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-163 Rev 1 and OWASP MASVS enterprise mobile application vetting, code-signing and SDK privacy programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-147B and UEFI Secure Boot enterprise server BIOS/UEFI protection and BMC/Redfish out-of-band hardening programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v63_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V63_MILESTONE,
        "cert_pack_tier": "v63",
    }
    blocks = {}
    for group in V63_TABLES:
        summ = _v63_summary(group, org)
        block = {}
        for out_key, src_key, kind in V63_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v3970-v3990 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v63_control_counts(summ, V63_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V63_TABLES[group]))
        block["audit_endpoint"] = V63_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V63_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V63_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v63_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V63_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V63_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V63_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V63_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v63_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V63_TABLES
        },
    }
    out["frameworks_added"] = list(V63_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V64_MILESTONE = "34.4.0-beta.1"
V64_FRAMEWORKS_ADDED = [
    "NIST SP 800-61 Rev 3 and CISA Cyber Incident Response Playbook, Tabletop Exercise and 72-Hour CIRCIA Reporting programs: formal NIST SP 800-61 Rev 3 incident response plan and CISA-aligned containment/eradication/restoration playbooks with a named 24x7 CSIRT on-call roster and executive escalation tree across defense CUI SOC, federal civilian agency, critical infrastructure OT, cloud SaaS enterprise and healthcare HIPAA IR tiers, 72-hour CIRCIA / DFARS 252.204-7012 cyber-incident reporting workflow and 24-hour ransomware-payment notification SLA pre-wired to legal/CISA portals, out-of-band encrypted war-room comms (isolated from corporate AD/email) and pre-staged immutable forensic evidence preservation (memory/disk/log chain-of-custody), automated SOAR host-isolation / account-revocation runbooks tested end-to-end with external DFIR retainer SLA (<=4h), formal post-incident lessons-learned review and root-cause CAPA tracking within 15 business days of every Sev-1/Sev-2 event, and periodic CSIRT tabletop exercise and IR playbook recertification current",
    "NIST SP 800-125 and CIS enterprise hypervisor and virtualization isolation, vSwitch segmentation and VM snapshot hardening programs: hypervisor lockdown mode, Secure Boot / TPM 2.0 attestation and management-plane isolation across defense classified virt, federal CUI VDI cluster, enterprise ESXi/KVM core, DMZ edge hypervisor and dev/test sandbox virt tiers, vSwitch / VLAN / micro-segmentation isolation with promiscuous-mode and MAC-spoof / forged-transmit blocking, VM escape mitigation, CPU side-channel mitigations (L1TF/MDS/Spectre) and disabled host-guest clipboard / device passthrough, VM snapshot encryption, immutable backup / off-host storage and stale snapshot retention blocking (over 7 days or unencrypted), hypervisor patch currency (critical patches within 30 days) and centralized syslog / audit forwarding, and periodic CIS hypervisor benchmark assessment, vCenter / cluster RBAC and MFA review current",
    "NIST SP 800-83 Rev 1 and CISA enterprise malware prevention, EDR/XDR tamper-protection and ransomware containment programs: EDR/XDR sensor deployment across managed endpoints with kernel tamper-protection and uninstall-token lock across defense CUI endpoint fleet, federal agency workstation EDR, enterprise server XDR tier, OT/ICS allowlist tier and cloud workload EDR tier, automated ransomware containment (host network isolation and malicious-process kill) with behavioral / heuristic detection active, application allowlisting (WDAC/AppLocker/fapolicyd) and LOLBin / script-host (PowerShell Constrained Language, macro block) restriction, immutable offline / air-gapped backup vaulting and volume shadow copy (VSS) deletion protection, real-time SIEM/SOC telemetry forwarding (under 5 minutes latency) and 24/7 MDR/SOC alert triage SLA, and periodic ransomware containment drill, EDR exclusion / policy hygiene review current",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V64_TABLES = {
    "nist80061_cisa_incident_response": "k_govcon_nist80061_cisa_incident_response_audits",
    "nist800125_cis_hypervisor_virt": "k_govcon_nist800125_cis_hypervisor_virt_audits",
    "nist80083_cisa_edr_ransomware": "k_govcon_nist80083_cisa_edr_ransomware_audits",
}
V64_BUILDERS = {
    "nist80061_cisa_incident_response": "build_govcon_nist80061_cisa_incident_response_audit",
    "nist800125_cis_hypervisor_virt": "build_govcon_nist800125_cis_hypervisor_virt_audit",
    "nist80083_cisa_edr_ransomware": "build_govcon_nist80083_cisa_edr_ransomware_audit",
}
V64_AUDIT_ENDPOINTS = {
    "nist80061_cisa_incident_response": "/api/v1/contracts/govcon-nist80061-cisa-incident-response-audit",
    "nist800125_cis_hypervisor_virt": "/api/v1/contracts/govcon-nist800125-cis-hypervisor-virt-audit",
    "nist80083_cisa_edr_ransomware": "/api/v1/contracts/govcon-nist80083-cisa-edr-ransomware-audit",
}
# (output key, summary key, kind) per register. The v4010-v4030 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V64_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V64_CONTROL_PREFIXES = {
    "nist80061_cisa_incident_response": "IRP-",
    "nist800125_cis_hypervisor_virt": "HYP-",
    "nist80083_cisa_edr_ransomware": "EDR-",
}


def _v64_summary(group, org):
    """Return the auditor summary for one v64 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V64_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V64_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v64_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v64_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v64_ir_virt_edr_rollups(org_id=None):
    """Live 34.4.0-beta.1 rollups for the caller's organization: NIST SP 800-61 Rev 3 and CISA Cyber Incident Response Playbook, Tabletop Exercise and 72-Hour CIRCIA Reporting programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-125 and CIS enterprise hypervisor and virtualization isolation, vSwitch segmentation and VM snapshot hardening programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-83 Rev 1 and CISA enterprise malware prevention, EDR/XDR tamper-protection and ransomware containment programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v64_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V64_MILESTONE,
        "cert_pack_tier": "v64",
    }
    blocks = {}
    for group in V64_TABLES:
        summ = _v64_summary(group, org)
        block = {}
        for out_key, src_key, kind in V64_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4010-v4030 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v64_control_counts(summ, V64_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V64_TABLES[group]))
        block["audit_endpoint"] = V64_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V64_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V64_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v64_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V64_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V64_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V64_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V64_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v64_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V64_TABLES
        },
    }
    out["frameworks_added"] = list(V64_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V65_MILESTONE = "34.4.0-beta.1"
V65_FRAMEWORKS_ADDED = [
    "NIST SP 800-50 Rev 1 and FISMA enterprise cybersecurity awareness, role-based training and phishing-simulation hygiene programs: annual security-awareness completion (at least 95 percent of the workforce) and onboarding completion before account provisioning across defense CUI cleared staff, federal agency workforce, privileged admin role tier, software DevSec tier and contractor onboarding tier, role-based security training for privileged admins and SOC analysts and developer training (OWASP / secure coding), quarterly phishing and social-engineering simulation cadence plus click-rate remediation micro-training within 7 days, CUI / PII / insider-threat handling modules and rules of behavior (RoB) annual acknowledgement signed, executive and incident-response tabletop briefing completion plus LMS audit-trail retention (at least 3 years), and periodic phishing campaign review, curriculum annual refresh currency and training tier checks",
    "NIST SP 800-188 and ISO/IEC 20889 enterprise data de-identification, pseudonymization and sensitive-data loss prevention (DLP) programs: sensitive-data classification taxonomy (CUI / PII / PHI / PCI) and automated labeling across repositories and email across defense CUI data enclave, federal PII PHI warehouse, enterprise SaaS email DLP, analytics de-identification lakehouse and endpoint USB egress tier, NIST SP 800-188 / ISO/IEC 20889 de-identification (k-anonymity / differential privacy / tokenization) and key-vault separation for pseudonymized datasets, egress DLP blocking across email, SaaS / cloud uploads, web proxy and removable USB media, non-production / AI-training environment data masking (no raw production PII / CUI in dev / test / LLM prompts), re-identification risk assessment and DLP alert triage SLA (at most 4 hours for high-severity exfiltration alerts), and periodic DLP policy and false-positive tuning review, de-identification model recertification currency and DLP tier checks",
    "NIST SP 800-114 Rev 1 and CISA enterprise telework, BYOD and home-router endpoint security hygiene programs: hardware-backed phishing-resistant MFA (FIDO2 / PIV) and device posture attestation required before remote tunnel / VDI session admission across defense CUI remote fleet, federal agency telework, enterprise BYOD MAM tier, executive travel laptop and contractor VDI remote, BYOD containerization / MAM selective-wipe enforcement and zero local CUI / PII file sync on unmanaged personal devices, always-on encrypted VPN / ZTNA tunnel with DNS-over-HTTPS / TLS filtering and full-disk encryption (BitLocker / FileVault) verified, home-router / SOHO wireless hardening guidance and attestation (WPA3 / WPA2-AES, UPnP / WPS / WAN-admin disabled, firmware current), remote endpoint host firewall, screen-lock timeout (at most 5 minutes) and physical privacy-filter / travel-device policy, and periodic telework agreement and posture attestation review, BYOD / remote-access policy recertification currency and telework tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V65_TABLES = {
    "nist80050_fisma_security_training": "k_govcon_nist80050_fisma_security_training_audits",
    "nist800188_iso20889_dlp_deid": "k_govcon_nist800188_iso20889_dlp_deid_audits",
    "nist800114_cisa_telework_byod": "k_govcon_nist800114_cisa_telework_byod_audits",
}
V65_BUILDERS = {
    "nist80050_fisma_security_training": "build_govcon_nist80050_fisma_security_training_audit",
    "nist800188_iso20889_dlp_deid": "build_govcon_nist800188_iso20889_dlp_deid_audit",
    "nist800114_cisa_telework_byod": "build_govcon_nist800114_cisa_telework_byod_audit",
}
V65_AUDIT_ENDPOINTS = {
    "nist80050_fisma_security_training": "/api/v1/contracts/govcon-nist80050-fisma-security-training-audit",
    "nist800188_iso20889_dlp_deid": "/api/v1/contracts/govcon-nist800188-iso20889-dlp-deid-audit",
    "nist800114_cisa_telework_byod": "/api/v1/contracts/govcon-nist800114-cisa-telework-byod-audit",
}
# (output key, summary key, kind) per register. The v4050-v4070 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V65_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V65_CONTROL_PREFIXES = {
    "nist80050_fisma_security_training": "TRN-",
    "nist800188_iso20889_dlp_deid": "DLP-",
    "nist800114_cisa_telework_byod": "TLW-",
}


def _v65_summary(group, org):
    """Return the auditor summary for one v65 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V65_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V65_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v65_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v65_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v65_training_dlp_telework_rollups(org_id=None):
    """Live 34.4.0-beta.1 rollups for the caller's organization: NIST SP 800-50 Rev 1 and FISMA enterprise cybersecurity awareness, role-based training and phishing-simulation hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-188 and ISO/IEC 20889 enterprise data de-identification, pseudonymization and sensitive-data loss prevention (DLP) programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-114 Rev 1 and CISA enterprise telework, BYOD and home-router endpoint security hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v65_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V65_MILESTONE,
        "cert_pack_tier": "v65",
    }
    blocks = {}
    for group in V65_TABLES:
        summ = _v65_summary(group, org)
        block = {}
        for out_key, src_key, kind in V65_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4050-v4070 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v65_control_counts(summ, V65_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V65_TABLES[group]))
        block["audit_endpoint"] = V65_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V65_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V65_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v65_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V65_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V65_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V65_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V65_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v65_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V65_TABLES
        },
    }
    out["frameworks_added"] = list(V65_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out

V66_MILESTONE = "34.5.0-beta.1"
V66_FRAMEWORKS_ADDED = [
    "NIST SP 800-53 Rev 5 and ISO/IEC 27001 enterprise third-party vendor risk management (TPRM), subprocessor and SaaS supply-chain hygiene programs: tiered vendor risk intake and current SOC 2 Type II / ISO 27001 / FedRAMP attestation verified prior to production data access across defense subtier CUI supplier, federal SaaS cloud provider, enterprise critical vendor, managed service partner and data subprocessor tier, contractual cybersecurity addendum (DPA, right-to-audit, 72-hour breach notice SLA, subprocessor flow-down) signed and tracked, least-privilege third-party identity federation (SSO / SAML, MFA, scoped API tokens, zero shared vendor accounts) enforced, fourth-party subprocessor inventory and concentration-risk / geopolitical supply-chain screening maintained, offboarding and contract-termination access revocation SLA (at most 24 hours) plus certified data-destruction confirmation enforced, and periodic critical-vendor security re-assessment, subprocessor register review currency and vendor tier checks",
    "NIST SP 800-184 and CISA enterprise cyber event restoration, immutable cold-vault and bare-metal failover readiness programs: cyber restoration playbook and clean-room reconstitution runbook (Tier-0 AD / PKI / DNS bare-metal rebuild sequence) verified across defense mission critical vault, federal Tier-0 identity rebuild, enterprise ERP cold vault, cloud multi-region failover and OT SCADA bare-metal rebuild, air-gapped / WORM immutable cold-vault backup isolation and cryptographic integrity hashing enforced, pre-restoration malware scanning and clean-room staging sandbox checks before production cutover enforced, RTO / RPO target attainment (Tier-0 RTO at most 4 hours, RPO at most 15 minutes) and out-of-band identity / key escrow readiness verified, cross-region / alternate-site bare-metal failover infrastructure and vendor hardware-replacement SLA active, and periodic full-scale bare-metal restoration drill, immutable vault key and playbook recertification currency and restoration tier checks",
    "NIST SP 800-53 Rev 5 and CIS enterprise database hardening, TDE encryption, row-level isolation and audit-log hygiene programs: transparent data encryption (TDE) with FIPS 140-3 HSM/KMS-managed keys and TLS 1.3 client/replica transport encryption enforced across defense CUI Postgres cluster, federal Oracle SQL core, enterprise RDS Aurora tier, analytics warehouse DB and NoSQL document cluster, least-privilege RBAC, row-level tenant isolation (RLS) and zero default/shared DBA accounts or public network listeners enforced, database activity monitoring (DAM) and immutable SIEM forwarding for DDL, privilege-grant and bulk-export queries enforced, parameterized query enforcement, disabled xp_cmdshell/unsafe extensions and automated patch currency (at most 30 days) verified, encrypted point-in-time backup archive and quarterly restore-integrity checksum test verified, and periodic CIS database benchmark scan (at most 180 days), DBA privilege and key-rotation review (at most 365 days) and database tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V66_TABLES = {
    "nist80053_iso27001_tprm_vendor": "k_govcon_nist80053_iso27001_tprm_vendor_audits",
    "nist800184_cisa_cyber_restoration": "k_govcon_nist800184_cisa_cyber_restoration_audits",
    "nist80053_cis_database_hardening": "k_govcon_nist80053_cis_database_hardening_audits",
}
V66_BUILDERS = {
    "nist80053_iso27001_tprm_vendor": "build_govcon_nist80053_iso27001_tprm_vendor_audit",
    "nist800184_cisa_cyber_restoration": "build_govcon_nist800184_cisa_cyber_restoration_audit",
    "nist80053_cis_database_hardening": "build_govcon_nist80053_cis_database_hardening_audit",
}
V66_AUDIT_ENDPOINTS = {
    "nist80053_iso27001_tprm_vendor": "/api/v1/contracts/govcon-nist80053-iso27001-tprm-vendor-audit",
    "nist800184_cisa_cyber_restoration": "/api/v1/contracts/govcon-nist800184-cisa-cyber-restoration-audit",
    "nist80053_cis_database_hardening": "/api/v1/contracts/govcon-nist80053-cis-database-hardening-audit",
}
# (output key, summary key, kind) per register. The v4090-v4110 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V66_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V66_CONTROL_PREFIXES = {
    "nist80053_iso27001_tprm_vendor": "TPR-",
    "nist800184_cisa_cyber_restoration": "RST-",
    "nist80053_cis_database_hardening": "DBH-",
}


def _v66_summary(group, org):
    """Return the auditor summary for one v66 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V66_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V66_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v66_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v66_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v66_tprm_restoration_db_rollups(org_id=None):
    """Live 34.5.0-beta.1 rollups for the caller's organization: NIST SP 800-53 Rev 5 and ISO/IEC 27001 enterprise third-party vendor risk management (TPRM), subprocessor and SaaS supply-chain hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-184 and CISA enterprise cyber event restoration, immutable cold-vault and bare-metal failover readiness programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-53 Rev 5 and CIS enterprise database hardening, TDE encryption, row-level isolation and audit-log hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v66_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V66_MILESTONE,
        "cert_pack_tier": "v66",
    }
    blocks = {}
    for group in V66_TABLES:
        summ = _v66_summary(group, org)
        block = {}
        for out_key, src_key, kind in V66_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4090-v4110 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v66_control_counts(summ, V66_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V66_TABLES[group]))
        block["audit_endpoint"] = V66_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V66_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V66_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v66_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V66_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V66_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V66_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V66_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v66_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V66_TABLES
        },
    }
    out["frameworks_added"] = list(V66_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V67_MILESTONE = "34.6.0-beta.1"
V67_FRAMEWORKS_ADDED = [
    "NIST SP 800-95 and OWASP API Security Top 10 enterprise API gateway security, BOLA/BFLA enforcement, schema checking and rate-limit hygiene programs: BOLA/BFLA object-level and function-level access checks enforced on every route across federal external API gateway, defense CUI API gateway, enterprise partner API gateway, internal microservice gateway and public developer portal gateway, strict OpenAPI/JSON schema checking and mass-assignment blocking enabled, per-tenant rate-limit, burst-quota and payload-size cap enforced, mutual TLS or signed OAuth2/JWT token verification with short TTL enforced, shadow/zombie API inventory and deprecation review within 90 days, and WAF/API anomaly telemetry and PII response-redaction enabled with gateway tier checks",
    "NIST SP 800-210 and CISA multi-tenant cloud IAM boundaries, cross-account trust policy and ABAC policy-as-code programs: organization SCP / tenant permission boundary guardrails enforced across defense CUI cloud tenant, federal cloud enclave, enterprise multi-account landing zone, SaaS control plane and partner shared-services account, attribute-based access control (ABAC) tag-policy-as-code enforced, cross-account trust policies locked with ExternalId and explicit principal allowlist, short-lived workload federation (OIDC/STS) replacing static long-lived IAM keys, unused IAM role and wildcard-privilege drift review within 90 days, and break-glass and root account hardware MFA with real-time alert enabled with cloud tier checks",
    "NIST SP 800-160 Vol 2 Rev 1 and CISA enterprise cyber-resilient architecture, adaptive segmentation and mission-essential failover programs: adaptive micro-segmentation and blast-radius containment zones enforced across defense mission-essential enclave, federal continuity platform, enterprise core ERP tier, cloud multi-region workload and OT control-system zone, mission-essential function graceful-degradation and island-mode playbook verified, architectural diversity and multi-zone/multi-region active failover enforced, non-persistence and immutable golden-image workload refresh cycle enforced, chaos/fault-injection resilience drill and dependency map review within 90 days, and active deception/honeytoken tripwire and lateral-movement telemetry enabled with resilience tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V67_TABLES = {
    "nist80095_owasp_api_gateway": "k_govcon_nist80095_owasp_api_gateway_audits",
    "nist800210_cisa_cloud_iam_abac": "k_govcon_nist800210_cisa_cloud_iam_abac_audits",
    "nist800160_cisa_cyber_resilience": "k_govcon_nist800160_cisa_cyber_resilience_audits",
}
V67_BUILDERS = {
    "nist80095_owasp_api_gateway": "build_govcon_nist80095_owasp_api_gateway_audit",
    "nist800210_cisa_cloud_iam_abac": "build_govcon_nist800210_cisa_cloud_iam_abac_audit",
    "nist800160_cisa_cyber_resilience": "build_govcon_nist800160_cisa_cyber_resilience_audit",
}
V67_AUDIT_ENDPOINTS = {
    "nist80095_owasp_api_gateway": "/api/v1/contracts/govcon-nist80095-owasp-api-gateway-audit",
    "nist800210_cisa_cloud_iam_abac": "/api/v1/contracts/govcon-nist800210-cisa-cloud-iam-abac-audit",
    "nist800160_cisa_cyber_resilience": "/api/v1/contracts/govcon-nist800160-cisa-cyber-resilience-audit",
}
# (output key, summary key, kind) per register. The v4130-v4150 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V67_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V67_CONTROL_PREFIXES = {
    "nist80095_owasp_api_gateway": "APG-",
    "nist800210_cisa_cloud_iam_abac": "CAB-",
    "nist800160_cisa_cyber_resilience": "CRA-",
}


def _v67_summary(group, org):
    """Return the auditor summary for one v67 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V67_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V67_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v67_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v67_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v67_apigw_cloudiam_resilience_rollups(org_id=None):
    """Live 34.6.0-beta.1 rollups for the caller's organization: NIST SP 800-95 and OWASP API Security Top 10 enterprise API gateway security, BOLA/BFLA enforcement, schema checking and rate-limit hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-210 and CISA multi-tenant cloud IAM boundaries, cross-account trust policy and ABAC policy-as-code programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-160 Vol 2 Rev 1 and CISA enterprise cyber-resilient architecture, adaptive segmentation and mission-essential failover programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v67_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V67_MILESTONE,
        "cert_pack_tier": "v67",
    }
    blocks = {}
    for group in V67_TABLES:
        summ = _v67_summary(group, org)
        block = {}
        for out_key, src_key, kind in V67_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4130-v4150 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v67_control_counts(summ, V67_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V67_TABLES[group]))
        block["audit_endpoint"] = V67_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V67_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V67_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v67_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V67_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V67_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V67_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V67_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v67_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V67_TABLES
        },
    }
    out["frameworks_added"] = list(V67_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V68_MILESTONE = "34.8.0-beta.1"
V68_FRAMEWORKS_ADDED = [
    "NIST SP 800-131A Rev 2 and FIPS 140-3 cryptographic algorithm transition, legacy cipher sunset and post-quantum readiness programs: SHA-1, MD5, 3DES, RC4 and RSA-1024 legacy algorithms eliminated from active production across federal PKI crypto transition, defense CUI crypto transition, enterprise TLS crypto transition, cloud KMS crypto transition and critical infrastructure crypto transition, FIPS 140-3 verified cryptographic modules enforced across transit and at-rest workloads, minimum key-strength floor enforced (AES-256, RSA-2048+/ECDSA P-256+, SHA-256+), cryptographic bill-of-materials (CBOM) and certificate-chain agility inventory maintained, post-quantum (ML-KEM / ML-DSA) transition roadmap and algorithm-sunset review within 90 days, and cipher-suite downgrade blocking and TLS/SSH weak-kex telemetry enabled with crypto tier checks",
    "NIST SP 800-122 and OMB M-17-12 enterprise PII protection, minimization, breach response and privacy-impact hygiene programs: PII inventory, SSN minimization and collection-limitation controls enforced across federal benefits PII privacy, defense personnel PII privacy, enterprise HR PII privacy, healthcare member PII privacy and citizen services PII privacy, encryption of PII at rest and in transit with strict role-based least-privilege access, Privacy Impact Assessment (PIA) and System of Records Notice (SORN) current and signed, OMB M-17-12 breach-response playbook, US-CERT/CISA 1-hour major-incident reporting and credit-monitoring readiness verified, PII retention-schedule and purge-cycle review within 90 days, and non-production test-data masking and synthetic-data substitution enforced with privacy tier checks",
    "NIST SP 800-70 Rev 4 and DISA STIG enterprise security checklist, SCAP/OVAL baseline compliance and waiver governance programs: NCP Tier-4 / DISA STIG benchmark baseline mapped and enforced on production hosts across federal host SCAP checklist, defense STIG SCAP checklist, enterprise server SCAP checklist, cloud image SCAP checklist and critical infrastructure SCAP checklist, scheduled SCAP/OVAL compliance scanning and XCCDF scoring pipeline active, CAT-I / critical checklist findings remediated or time-boxed under signed POA&M, security-waiver / tailoring exceptions have CISO sign-off, compensating control and expiry, benchmark-version currency and checklist drift review within 90 days, and immutable XCCDF/ARF audit evidence archived for continuous assessment with checklist tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V68_TABLES = {
    "nist800131a_fips140_crypto_sunset": "k_govcon_nist800131a_fips140_crypto_sunset_audits",
    "nist800122_omb_m1712_pii_privacy": "k_govcon_nist800122_omb_m1712_pii_privacy_audits",
    "nist80070_disa_scap_checklist": "k_govcon_nist80070_disa_scap_checklist_audits",
}
V68_BUILDERS = {
    "nist800131a_fips140_crypto_sunset": "build_govcon_nist800131a_fips140_crypto_sunset_audit",
    "nist800122_omb_m1712_pii_privacy": "build_govcon_nist800122_omb_m1712_pii_privacy_audit",
    "nist80070_disa_scap_checklist": "build_govcon_nist80070_disa_scap_checklist_audit",
}
V68_AUDIT_ENDPOINTS = {
    "nist800131a_fips140_crypto_sunset": "/api/v1/contracts/govcon-nist800131a-fips140-crypto-sunset-audit",
    "nist800122_omb_m1712_pii_privacy": "/api/v1/contracts/govcon-nist800122-omb-m1712-pii-privacy-audit",
    "nist80070_disa_scap_checklist": "/api/v1/contracts/govcon-nist80070-disa-scap-checklist-audit",
}
# (output key, summary key, kind) per register. The v4170-v4190 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V68_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V68_CONTROL_PREFIXES = {
    "nist800131a_fips140_crypto_sunset": "CRY-",
    "nist800122_omb_m1712_pii_privacy": "PII-",
    "nist80070_disa_scap_checklist": "SCP-",
}


def _v68_summary(group, org):
    """Return the auditor summary for one v68 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V68_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V68_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v68_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v68_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v68_crypto_pii_scap_rollups(org_id=None):
    """Live 34.8.0-beta.1 rollups for the caller's organization: NIST SP 800-131A Rev 2 and FIPS 140-3 cryptographic algorithm transition, legacy cipher sunset and post-quantum readiness programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-122 and OMB M-17-12 enterprise PII protection, minimization, breach response and privacy-impact hygiene programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-70 Rev 4 and DISA STIG enterprise security checklist, SCAP/OVAL baseline compliance and waiver governance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v68_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V68_MILESTONE,
        "cert_pack_tier": "v68",
    }
    blocks = {}
    for group in V68_TABLES:
        summ = _v68_summary(group, org)
        block = {}
        for out_key, src_key, kind in V68_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4170-v4190 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v68_control_counts(summ, V68_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V68_TABLES[group]))
        block["audit_endpoint"] = V68_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V68_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V68_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v68_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V68_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V68_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V68_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V68_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v68_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V68_TABLES
        },
    }
    out["frameworks_added"] = list(V68_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V69_MILESTONE = "34.9.0-beta.1"
V69_FRAMEWORKS_ADDED = [
    "NIST SP 800-30 Rev 1 and ISO/IEC 27005 enterprise threat-modeling, risk-register scoring and residual-risk acceptance programs: threat-source and adversarial TTP catalog mapped to the system boundary across federal enterprise risk assessment, defense mission risk assessment, enterprise IT risk assessment, cloud service risk assessment and critical infrastructure risk assessment, likelihood-by-impact quantitative or semi-quantitative risk scoring methodology enforced, high/critical residual risks carry executive sign-off and a time-boxed treatment plan, enterprise risk register linked to POA&M milestones and compensating controls, risk-assessment refresh and threat-landscape review within 90 days, and board/CISO quarterly risk-appetite threshold reporting and escalation active with risk tier checks",
    "NIST SP 800-60 Vol 1 and FIPS 199 enterprise information-type mapping, CIA impact categorization and High-Value Asset (HVA) boundary programs: information types mapped to the NIST SP 800-60 Vol 2 catalog and business-mission function across federal civilian HVA categorization, defense mission HVA categorization, enterprise IT HVA categorization, cloud service HVA categorization and critical infrastructure HVA categorization, FIPS 199 confidentiality/integrity/availability high-water-mark baseline signed, system-boundary diagram and external-interconnection ISA/MOU agreements current, High-Value Asset (HVA) tiering and CISA BOD 18-02 critical-remediation overlay enforced, impact-level and system-boundary recertification review within 90 days, and data-flow tagging and cross-domain security-label guardrails active with impact tier checks",
    "NIST SP 800-64 Rev 2 and OWASP SAMM enterprise secure SDLC gate, threat-design review and release-security sign-off programs: security requirements and abuse-case threat-design review completed before the build phase across federal civilian SDLC, defense mission SDLC, enterprise IT SDLC, cloud service SDLC and critical infrastructure SDLC, SAST, SCA and secret-scanning CI quality gates block Critical/High defects before merge, peer code review and signed-commit branch protection enforced on release branches, pre-release DAST/security regression and formal AppSec release sign-off recorded, OWASP SAMM maturity and SDLC gate-effectiveness review within 90 days, and post-deployment security defect-escape and secure-disposal decommission checklist active with SDLC tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V69_TABLES = {
    "nist80030_iso27005_risk_assessment": "k_govcon_nist80030_iso27005_risk_assessment_audits",
    "nist80060_fips199_hva_categorization": "k_govcon_nist80060_fips199_hva_categorization_audits",
    "nist80064_owasp_samm_sdlc": "k_govcon_nist80064_owasp_samm_sdlc_audits",
}
V69_BUILDERS = {
    "nist80030_iso27005_risk_assessment": "build_govcon_nist80030_iso27005_risk_assessment_audit",
    "nist80060_fips199_hva_categorization": "build_govcon_nist80060_fips199_hva_categorization_audit",
    "nist80064_owasp_samm_sdlc": "build_govcon_nist80064_owasp_samm_sdlc_audit",
}
V69_AUDIT_ENDPOINTS = {
    "nist80030_iso27005_risk_assessment": "/api/v1/contracts/govcon-nist80030-iso27005-risk-assessment-audit",
    "nist80060_fips199_hva_categorization": "/api/v1/contracts/govcon-nist80060-fips199-hva-categorization-audit",
    "nist80064_owasp_samm_sdlc": "/api/v1/contracts/govcon-nist80064-owasp-samm-sdlc-audit",
}
# (output key, summary key, kind) per register. The v4210-v4230 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V69_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V69_CONTROL_PREFIXES = {
    "nist80030_iso27005_risk_assessment": "RSK-",
    "nist80060_fips199_hva_categorization": "HVA-",
    "nist80064_owasp_samm_sdlc": "SDL-",
}


def _v69_summary(group, org):
    """Return the auditor summary for one v69 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V69_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V69_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v69_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v69_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v69_risk_hva_sdlc_rollups(org_id=None):
    """Live 34.9.0-beta.1 rollups for the caller's organization: NIST SP 800-30 Rev 1 and ISO/IEC 27005 enterprise threat-modeling, risk-register scoring and residual-risk acceptance programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; NIST SP 800-60 Vol 1 and FIPS 199 enterprise information-type mapping, CIA impact categorization and High-Value Asset (HVA) boundary programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; and NIST SP 800-64 Rev 2 and OWASP SAMM enterprise secure SDLC gate, threat-design review and release-security sign-off programs with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts; plus a combined v69_summary with a per-domain breakdown and a green / amber / red / empty status. Counts are scoped to the caller organization as an INTEGER; a register that is not provisioned yet counts as zero and is never created here."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V69_MILESTONE,
        "cert_pack_tier": "v69",
    }
    blocks = {}
    for group in V69_TABLES:
        summ = _v69_summary(group, org)
        block = {}
        for out_key, src_key, kind in V69_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4210-v4230 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v69_control_counts(summ, V69_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V69_TABLES[group]))
        block["audit_endpoint"] = V69_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V69_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V69_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v69_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V69_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V69_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V69_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V69_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v69_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V69_TABLES
        },
    }
    out["frameworks_added"] = list(V69_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V70_MILESTONE = "35.1.0-beta.1"
V70_FRAMEWORKS_ADDED = [
    "NIST SP 800-37 Rev 2 and OMB Circular A-130 enterprise RMF lifecycle, ongoing authorization and POA&M governance programs: system security plan (SSP) and boundary diagram current and signed by the authorizing official across federal civilian RMF, defense mission RMF, enterprise IT RMF, cloud service RMF and critical infrastructure RMF, independent security assessment report (SAR) and ongoing-authorization decision active without lapse, plan of action and milestones (POA&M) tracks zero overdue High/Critical findings past SLA, significant-change impact review enforced before architecture or boundary modifications, ongoing RMF status and executive authorization package review within 90 days, and common-control inheritance agreements and decommission authorization records maintained with RMF tier checks",
    "NIST SP 800-53A Rev 5 and ISO/IEC 19011 enterprise security control assessment, independent testing and evidence-sampling programs: security assessment plan (SAP) defines examine, interview and test methods for every scoped control across federal civilian assessment, defense mission assessment, enterprise IT assessment, cloud service assessment and critical infrastructure assessment, independent assessor impartiality and conflict-of-interest attestation recorded, statistical evidence-sampling thresholds and hash-verified artifact chain-of-custody enforced, rules of engagement (RoE) and non-disruptive test-window authorization signed before execution, assessment finding validation and control-effectiveness retest completed within 90 days, and executive security assessment report (SAR) and corrective-action verification matrix archived with assessment tier checks",
    "NIST SP 800-47 Rev 1 and OMB M-22-09 enterprise system interconnection security agreement (ISA), MOU and cross-domain data-exchange programs: executed interconnection security agreement (ISA) and memorandum of understanding (MOU) active and non-expired across federal civilian interconnection, defense mission interconnection, enterprise IT interconnection, cloud service interconnection and critical infrastructure interconnection, mutual TLS or IPsec FIPS-validated encryption and boundary firewall allowlists enforced on the data-exchange link, data-classification, schema-minimization and cross-domain transfer guard rules documented, mutual security-incident notification SLA and emergency-disconnect kill-switch procedure tested, joint interconnection risk review and link-security recertification completed within 90 days, and continuous telemetry logging and formal link-termination and decommission runbook maintained with link tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V70_TABLES = {
    "nist80037_omb_a130_rmf_poam": "k_govcon_nist80037_omb_a130_rmf_poam_audits",
    "nist80053a_iso19011_control_assessment": "k_govcon_nist80053a_iso19011_control_assessment_audits",
    "nist80047_isa_mou_interconnection": "k_govcon_nist80047_isa_mou_interconnection_audits",
}
V70_BUILDERS = {
    "nist80037_omb_a130_rmf_poam": "build_govcon_nist80037_omb_a130_rmf_poam_audit",
    "nist80053a_iso19011_control_assessment": "build_govcon_nist80053a_iso19011_control_assessment_audit",
    "nist80047_isa_mou_interconnection": "build_govcon_nist80047_isa_mou_interconnection_audit",
}
V70_AUDIT_ENDPOINTS = {
    "nist80037_omb_a130_rmf_poam": "/api/v1/contracts/govcon-nist80037-omb-a130-rmf-poam-audit",
    "nist80053a_iso19011_control_assessment": "/api/v1/contracts/govcon-nist80053a-iso19011-control-assessment-audit",
    "nist80047_isa_mou_interconnection": "/api/v1/contracts/govcon-nist80047-isa-mou-interconnection-audit",
}
# (output key, summary key, kind) per register. The v4250-v4270 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V70_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V70_CONTROL_PREFIXES = {
    "nist80037_omb_a130_rmf_poam": "RMF-",
    "nist80053a_iso19011_control_assessment": "SCA-",
    "nist80047_isa_mou_interconnection": "ISA-",
}


def _v70_summary(group, org):
    """Return the auditor summary for one v70 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V70_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V70_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v70_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v70_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v70_rmf_assessment_isa_rollups(org_id=None):
    """Live 35.1.0-beta.1 rollups for the caller's organization: NIST SP 800-37 Rev 2 and OMB Circular A-130 enterprise RMF lifecycle, ongoing authorization and POA&M governance programs; NIST SP 800-53A Rev 5 and ISO/IEC 19011 enterprise security control assessment, independent testing and evidence-sampling programs; and NIST SP 800-47 Rev 1 and OMB M-22-09 enterprise system interconnection security agreement (ISA), MOU and cross-domain data-exchange programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v70_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V70_MILESTONE,
        "cert_pack_tier": "v70",
    }
    blocks = {}
    for group in V70_TABLES:
        summ = _v70_summary(group, org)
        block = {}
        for out_key, src_key, kind in V70_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4250-v4270 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v70_control_counts(summ, V70_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V70_TABLES[group]))
        block["audit_endpoint"] = V70_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V70_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V70_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v70_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V70_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V70_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V70_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V70_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v70_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V70_TABLES
        },
    }
    out["frameworks_added"] = list(V70_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V71_MILESTONE = "35.3.0-beta.1"
V71_FRAMEWORKS_ADDED = [
    "NIST SP 800-53 Rev 5 and ISO/IEC 27036 enterprise cloud/SaaS exit-strategy, data-portability and vendor offboarding programs: contractual data-portability export format and transition-assistance SLA documented in the supplier agreement across federal civilian cloud exit, defense mission cloud exit, enterprise SaaS cloud exit, managed service cloud exit and critical infrastructure cloud exit, customer-managed encryption key (CMEK) cryptographic-shredding and tenant-key revocation procedure verified, vendor access revocation, SSO federation de-provisioning and API-token invalidation checklist enforced, signed certificate of data destruction and residual-backup purge attestation required on offboarding, tabletop cloud-exit and alternate-provider migration readiness drill completed within 90 days, and escrow-verified infrastructure-as-code and configuration export archived outside the supplier boundary with exit tier checks",
    "OMB M-21-07 and NIST SP 800-119 enterprise IPv6-only transition, dual-stack parity and federal network addressing programs: enterprise IPv6-only transition plan and USGv6-r1 acquisition profile enforced across new IT procurements for federal civilian IPv6 transition, defense mission IPv6 transition, enterprise network IPv6 transition, cloud service IPv6 transition and critical infrastructure IPv6 transition, IPv6 firewall, ACL, IDS/IPS and SIEM telemetry parity enforced with IPv4 security policies, public-facing DNS (AAAA), web, mail and VPN services reachable natively over IPv6, RA Guard, DHCPv6 Guard, NDP inspection and rogue-router suppression enabled on access switches, IPv6-only enclave readiness and milestone-drift assessment completed within 90 days, and IPv6 IPAM address-plan allocation, BGPv6 RPKI/ROA and legacy IPv4-decommission waiver register maintained with transition tier checks",
    "ISO/IEC 27014 and NIST CSF 2.0 GV enterprise board-level cyber governance, CISO charter and risk-appetite oversight programs: board-approved CISO charter and direct reporting line to the audit/risk committee established across federal civilian board governance, defense mission board governance, enterprise board governance, regulated industry board governance and critical infrastructure board governance, enterprise cyber risk-appetite thresholds and quantitative tolerance statements ratified annually, cyber budget, headcount and strategic security roadmap aligned with enterprise mission goals, independent internal-audit and external assurance charter with unrestricted scope maintained, quarterly board cyber-risk briefing, KRI scorecard and exception-signoff review completed within 90 days, and executive crisis-escalation, legal-counsel privilege and stakeholder disclosure protocol rehearsed with governance tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V71_TABLES = {
    "nist80053_iso27036_cloud_exit_offboard": "k_govcon_nist80053_iso27036_cloud_exit_offboard_audits",
    "omb_m2107_ipv6_transition": "k_govcon_omb_m2107_ipv6_transition_audits",
    "iso27014_board_cyber_governance": "k_govcon_iso27014_board_cyber_governance_audits",
}
V71_BUILDERS = {
    "nist80053_iso27036_cloud_exit_offboard": "build_govcon_nist80053_iso27036_cloud_exit_offboard_audit",
    "omb_m2107_ipv6_transition": "build_govcon_omb_m2107_ipv6_transition_audit",
    "iso27014_board_cyber_governance": "build_govcon_iso27014_board_cyber_governance_audit",
}
V71_AUDIT_ENDPOINTS = {
    "nist80053_iso27036_cloud_exit_offboard": "/api/v1/contracts/govcon-nist80053-iso27036-cloud-exit-offboard-audit",
    "omb_m2107_ipv6_transition": "/api/v1/contracts/govcon-omb-m2107-ipv6-transition-audit",
    "iso27014_board_cyber_governance": "/api/v1/contracts/govcon-iso27014-board-cyber-governance-audit",
}
# (output key, summary key, kind) per register. The v4290-v4310 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V71_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V71_CONTROL_PREFIXES = {
    "nist80053_iso27036_cloud_exit_offboard": "EXT-",
    "omb_m2107_ipv6_transition": "IP6-",
    "iso27014_board_cyber_governance": "BGV-",
}


def _v71_summary(group, org):
    """Return the auditor summary for one v71 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V71_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V71_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v71_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v71_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v71_exit_ipv6_boardgov_rollups(org_id=None):
    """Live 35.3.0-beta.1 rollups for the caller's organization: NIST SP 800-53 Rev 5 and ISO/IEC 27036 enterprise cloud/SaaS exit-strategy, data-portability and vendor offboarding programs; OMB M-21-07 and NIST SP 800-119 enterprise IPv6-only transition, dual-stack parity and federal network addressing programs; and ISO/IEC 27014 and NIST CSF 2.0 GV enterprise board-level cyber governance, CISO charter and risk-appetite oversight programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v71_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V71_MILESTONE,
        "cert_pack_tier": "v71",
    }
    blocks = {}
    for group in V71_TABLES:
        summ = _v71_summary(group, org)
        block = {}
        for out_key, src_key, kind in V71_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4290-v4310 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v71_control_counts(summ, V71_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V71_TABLES[group]))
        block["audit_endpoint"] = V71_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V71_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V71_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v71_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V71_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V71_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V71_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V71_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v71_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V71_TABLES
        },
    }
    out["frameworks_added"] = list(V71_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V72_MILESTONE = "35.4.0-beta.1"
V72_FRAMEWORKS_ADDED = [
    "ISO/IEC 27033 and NIST SP 800-53 SC-7 enterprise network segmentation, micro-segmentation and east-west traffic isolation programs: trust-zone architecture separating DMZ, user, server, management and regulated-data enclaves via stateful L4/L7 enforcement across federal civilian network segmentation, defense mission network segmentation, enterprise datacenter network segmentation, cloud hybrid network segmentation and critical infrastructure network segmentation, east-west micro-segmentation default-deny policy blocking lateral SMB, WinRM, RDP and SSH between peer workloads, egress filtering restricting outbound internet traffic to inspected proxy and allowlist destinations, VLAN, VRF and cloud-VPC transit-peering boundaries enforcing zero implicit route-leaking, segmentation firewall-policy recertification and lateral-path penetration check completed within 90 days, and NetFlow/IPFIX and VPC flow-log east-west anomaly telemetry streamed continuously to SIEM with segment tier checks",
    "NIST SP 800-53 Rev 5 and CIS enterprise privileged workstation (PAW), jump-host and out-of-band management enclave programs: hardware-isolated PAW with dedicated OS image, no email or web browsing, and TPM 2.0 measured boot enforced across federal civilian PAW enclave, defense mission PAW enclave, enterprise core PAW enclave, cloud control-plane PAW enclave and OT/SCADA OOB management enclave, phishing-resistant FIDO2/PIV hardware MFA enforced on all jump-host and OOB management sessions, dedicated OOB management network separated from production and user LANs with deny-by-default bastion ACLs, full session recording, immutable audit logging and JIT time-bound privilege elevation enforced on all jump-host and console sessions, quarterly privileged enclave, bastion ACL and OOB console access review completed within 90 days, and break-glass emergency console accounts sealed in a dual-custody hardware vault with real-time alert-on-use and post-use rotation verified with enclave tier checks",
    "NIST SP 800-53 Rev 5 and ISO/IEC 27002 enterprise security architecture review board (ARB), exception-waiver and compensating-control programs: formal security architecture review board (ARB) charter, quorum vote record and CISO/risk-owner sign-off documented for every active exception waiver across federal civilian ARB waiver, defense mission ARB waiver, enterprise platform ARB waiver, cloud workload ARB waiver and legacy OT compensating waiver, strict time-bound expiration ceiling (180 days max) with zero open-ended or perpetual security waivers enforced, compensating controls technically implemented, independently verified and mapped to affected NIST SP 800-53 / ISO/IEC 27002 control IDs, residual risk scoring and executive risk-acceptance memo signed before production deployment or waiver renewal, quarterly ARB waiver register, expiration queue and compensating-control effectiveness review completed within 90 days, and remediation exit plan with funded engineering milestone, target closure date and scheduled expiry escalation tracking enforced with waiver tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V72_TABLES = {
    "iso27033_network_segmentation": "k_govcon_iso27033_network_segmentation_audits",
    "cis_paw_jumphost_oob_mgmt": "k_govcon_cis_paw_jumphost_oob_mgmt_audits",
    "iso27002_arb_waiver_exception": "k_govcon_iso27002_arb_waiver_exception_audits",
}
V72_BUILDERS = {
    "iso27033_network_segmentation": "build_govcon_iso27033_network_segmentation_audit",
    "cis_paw_jumphost_oob_mgmt": "build_govcon_cis_paw_jumphost_oob_mgmt_audit",
    "iso27002_arb_waiver_exception": "build_govcon_iso27002_arb_waiver_exception_audit",
}
V72_AUDIT_ENDPOINTS = {
    "iso27033_network_segmentation": "/api/v1/contracts/govcon-iso27033-network-segmentation-audit",
    "cis_paw_jumphost_oob_mgmt": "/api/v1/contracts/govcon-cis-paw-jumphost-oob-mgmt-audit",
    "iso27002_arb_waiver_exception": "/api/v1/contracts/govcon-iso27002-arb-waiver-exception-audit",
}
# (output key, summary key, kind) per register. The v4330-v4350 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V72_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V72_CONTROL_PREFIXES = {
    "iso27033_network_segmentation": "SEG-",
    "cis_paw_jumphost_oob_mgmt": "PAW-",
    "iso27002_arb_waiver_exception": "ARB-",
}


def _v72_summary(group, org):
    """Return the auditor summary for one v72 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V72_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V72_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v72_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v72_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v72_seg_paw_arb_rollups(org_id=None):
    """Live 35.4.0-beta.1 rollups for the caller's organization: ISO/IEC 27033 and NIST SP 800-53 SC-7 enterprise network segmentation, micro-segmentation and east-west traffic isolation programs; NIST SP 800-53 Rev 5 and CIS enterprise privileged workstation (PAW), jump-host and out-of-band management enclave programs; and NIST SP 800-53 Rev 5 and ISO/IEC 27002 enterprise security architecture review board (ARB), exception-waiver and compensating-control programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v72_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V72_MILESTONE,
        "cert_pack_tier": "v72",
    }
    blocks = {}
    for group in V72_TABLES:
        summ = _v72_summary(group, org)
        block = {}
        for out_key, src_key, kind in V72_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4330-v4350 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v72_control_counts(summ, V72_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V72_TABLES[group]))
        block["audit_endpoint"] = V72_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V72_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V72_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v72_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V72_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V72_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V72_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V72_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v72_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V72_TABLES
        },
    }
    out["frameworks_added"] = list(V72_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V73_MILESTONE = "35.6.0-beta.1"
V73_FRAMEWORKS_ADDED = [
    "NIST SP 800-167 and CIS enterprise application allowlisting and code-signing integrity programs: default-deny application allowlisting enforced in blocking mode (WDAC, AppLocker or Linux fapolicyd/IMA) across federal civilian app allowlist, defense mission app allowlist, enterprise endpoint app allowlist, server workload app allowlist and OT kiosk app allowlist, cryptographic publisher certificate and SHA-256 hash verification required for all executed binaries, DLLs and scripts, living-off-the-land binary (LOLBin) and unsigned script interpreter restrictions (PowerShell Constrained Language Mode, macro block) enforced, hardware-backed code-signing HSM / FIPS 140-3 key protection with dual-approval release signing for internal enterprise binaries, emergency allowlist override workflow time-bound, logged to immutable SIEM and reconciled with change-control tickets, and quarterly allowlist policy rulebase, publisher-trust list and blocked-execution telemetry review completed within 90 days with allowlist tier checks",
    "NIST SP 800-157 and FIPS 201-3 derived PIV, smartcard and hardware FIDO2 token lifecycle programs: FIPS 201-3 PIV smartcard or FIPS 140-3 L2+ hardware FIDO2 token enforced for interactive user and privileged sign-in across federal civilian PIV FIDO2, defense CAC PIV FIDO2, enterprise hardware FIDO2, mobile derived PIV enclave and privileged hardware token tier, NIST SP 800-157 derived PIV mobile keys bound to hardware Secure Enclave/StrongBox with non-exportable private keys, real-time OCSP/CRL revocation checking and identity-provider token revocation within 1 hour of offboarding or lost-token report, in-person or verified video identity proofing and dual-factor enrollment binding recorded before issuing derived PIV or hardware FIDO2 tokens, phishing-resistant WebAuthn/FIDO2 origin binding enforced with zero SMS, voice or TOTP fallback allowed for privileged accounts, and quarterly PIV/FIDO2 hardware token inventory, certificate expiry and dormant-token review completed within 90 days with token tier checks",
    "NIST SP 800-121 and CIS enterprise Bluetooth, IoT and short-range RF wireless security programs: Bluetooth LE Secure Connections Only (Security Mode 1 Level 4, FIPS-approved AES-CCM / ECDH P-256) enforced with legacy Just-Works pairing disabled across federal SCIF RF restricted, defense tactical RF enclave, enterprise workplace BLE, clinical IoT RF sensor and industrial OT RF field, strict RF policy disabling Bluetooth/NFC/UWB radios by default in restricted facilities and enforcing stealth non-broadcasting mode on managed endpoints, hardware-device allowlist enforced via MDM/EDR restricting USB/Bluetooth peripheral classes (HID, storage, tethering) to approved vendor IDs, continuous wireless intrusion prevention (WIPS) and rogue RF beacon detection active across enterprise campuses and sensitive work areas, signed firmware update enforcement and zero default-PIN pairing verified across all deployed BLE, Zigbee and short-range IoT RF nodes, and quarterly Bluetooth/RF device inventory, firmware patch baseline and rogue-beacon sweep review completed within 90 days with wireless tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V73_TABLES = {
    "nist800167_app_allowlist_codesign": "k_govcon_nist800167_app_allowlist_codesign_audits",
    "nist800157_derived_piv_fido2": "k_govcon_nist800157_derived_piv_fido2_audits",
    "nist800121_bluetooth_rf_wireless": "k_govcon_nist800121_bluetooth_rf_wireless_audits",
}
V73_BUILDERS = {
    "nist800167_app_allowlist_codesign": "build_govcon_nist800167_app_allowlist_codesign_audit",
    "nist800157_derived_piv_fido2": "build_govcon_nist800157_derived_piv_fido2_audit",
    "nist800121_bluetooth_rf_wireless": "build_govcon_nist800121_bluetooth_rf_wireless_audit",
}
V73_AUDIT_ENDPOINTS = {
    "nist800167_app_allowlist_codesign": "/api/v1/contracts/govcon-nist800167-app-allowlist-codesign-audit",
    "nist800157_derived_piv_fido2": "/api/v1/contracts/govcon-nist800157-derived-piv-fido2-audit",
    "nist800121_bluetooth_rf_wireless": "/api/v1/contracts/govcon-nist800121-bluetooth-rf-wireless-audit",
}
# (output key, summary key, kind) per register. The v4370-v4390 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V73_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V73_CONTROL_PREFIXES = {
    "nist800167_app_allowlist_codesign": "ALW-",
    "nist800157_derived_piv_fido2": "PIV-",
    "nist800121_bluetooth_rf_wireless": "BRF-",
}


def _v73_summary(group, org):
    """Return the auditor summary for one v73 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V73_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V73_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v73_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v73_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v73_allowlist_piv_rf_rollups(org_id=None):
    """Live 35.6.0-beta.1 rollups for the caller's organization: NIST SP 800-167 and CIS enterprise application allowlisting and code-signing integrity programs; NIST SP 800-157 and FIPS 201-3 derived PIV, smartcard and hardware FIDO2 token lifecycle programs; and NIST SP 800-121 and CIS enterprise Bluetooth, IoT and short-range RF wireless security programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v73_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V73_MILESTONE,
        "cert_pack_tier": "v73",
    }
    blocks = {}
    for group in V73_TABLES:
        summ = _v73_summary(group, org)
        block = {}
        for out_key, src_key, kind in V73_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4370-v4390 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v73_control_counts(summ, V73_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V73_TABLES[group]))
        block["audit_endpoint"] = V73_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V73_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V73_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v73_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V73_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V73_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V73_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V73_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v73_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V73_TABLES
        },
    }
    out["frameworks_added"] = list(V73_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V74_MILESTONE = "35.8.0-beta.1"
V74_FRAMEWORKS_ADDED = [
    "NIST SP 800-113 and CISA ZTMM enterprise SSL/TLS VPN and zero-trust remote access gateway programs: FIPS 140-3 TLS 1.3 cipher enforcement with legacy SSLv3/TLS 1.0/1.1 disabled and rapid CVE patch SLA (<=48h for KEV) on all edge remote-access appliances across federal civilian ZTNA gateway, defense mission ZTNA gateway, enterprise remote SSL VPN, partner ZTNA broker and OT vendor remote gateway, phishing-resistant FIDO2/PIV hardware MFA plus mutual-TLS device certificate posture check enforced prior to tunnel or ZTNA session grant, per-application least-privilege ZTNA brokering enforced with full-subnet L3 VPN tunneling and split-tunneling disabled for managed corporate endpoints, continuous endpoint compliance check (EDR health, disk encryption, OS patch level) and idle-session timeout enforced on active remote sessions, management plane isolated from public internet ingress with full session telemetry, GeoIP/ASN anomaly blocking and immutable SIEM forwarding verified, and quarterly remote-access gateway firmware, certificate-chain and ZTNA access-policy review completed within 90 days with gateway tier checks",
    "NIST SP 800-44 and OWASP enterprise public web server, reverse-proxy and WAF hardening programs: inline web application firewall (WAF) enforced in blocking mode with OWASP Core Rule Set (CRS) against SQLi, XSS, SSRF and path traversal across federal public portal WAF, defense DMZ reverse proxy, enterprise customer edge WAF, API ingress reverse proxy and internal intranet web server, strict HTTP security headers enforced (HSTS preload, CSP, X-Content-Type-Options, Referrer-Policy) with server version banners and directory listing disabled, reverse-proxy origin shielding enforced so backend web servers accept ingress only from verified WAF/load-balancer IPs or mTLS origin certs, L7 rate limiting, bot mitigation and DDoS volumetric/slowloris thresholds configured and tested across public endpoints, least-privilege non-root web daemon execution, read-only document roots and immutable WAF block/access logs forwarded to SIEM verified, and quarterly WAF rulebase tuning, false-positive suppression and HTTP security header compliance review completed within 90 days with web server tier checks",
    "ISO/IEC 27038 and NIST SP 800-53 enterprise digital redaction, FOIA release and controlled-data sanitization programs: true irreversible redaction enforced via ISO/IEC 27038 content stripping and raster/object flattening rather than visual black-box overlay on selectable text across federal FOIA / Privacy Act, defense CUI controlled release, enterprise legal litigation, healthcare PHI de-identification release and financial customer export, hidden document layers stripped before release, including XMP/EXIF metadata, revision history, embedded fonts, comments and hidden spreadsheet tabs, dual-reviewer quality-assurance sign-off and secondary text-extraction verification pass confirming zero residual PII/CUI tokens, FOIA exemption / Privacy Act / CUI legal-basis code tagging and immutable release-ledger logging enforced for every external document package, original unredacted source records preserved in WORM/access-controlled vault with strict role separation from public release distribution channels, and quarterly redaction toolchain review, sample leakage audit and FOIA release SLA review completed within 90 days with redaction tier checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V74_TABLES = {
    "nist800113_sslvpn_ztna_gateway": "k_govcon_nist800113_sslvpn_ztna_gateway_audits",
    "nist80044_webserver_waf_hardening": "k_govcon_nist80044_webserver_waf_hardening_audits",
    "iso27038_digital_redaction_foia": "k_govcon_iso27038_digital_redaction_foia_audits",
}
V74_BUILDERS = {
    "nist800113_sslvpn_ztna_gateway": "build_govcon_nist800113_sslvpn_ztna_gateway_audit",
    "nist80044_webserver_waf_hardening": "build_govcon_nist80044_webserver_waf_hardening_audit",
    "iso27038_digital_redaction_foia": "build_govcon_iso27038_digital_redaction_foia_audit",
}
V74_AUDIT_ENDPOINTS = {
    "nist800113_sslvpn_ztna_gateway": "/api/v1/contracts/govcon-nist800113-sslvpn-ztna-gateway-audit",
    "nist80044_webserver_waf_hardening": "/api/v1/contracts/govcon-nist80044-webserver-waf-hardening-audit",
    "iso27038_digital_redaction_foia": "/api/v1/contracts/govcon-iso27038-digital-redaction-foia-audit",
}
# (output key, summary key, kind) per register. The v4410-v4430 auditors report compliant_count / at_risk_count /
# non_compliant_count, portfolio_value_usd, at_risk_value_usd and readiness_pct, plus a per-control rollup.
V74_FIELDS = (
    ("total_records", "total_records", "int"),
    ("compliant_count", "compliant_count", "int"),
    ("at_risk_count", "at_risk_count", "int"),
    ("non_compliant_count", "non_compliant_count", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V74_CONTROL_PREFIXES = {
    "nist800113_sslvpn_ztna_gateway": "ZTN-",
    "nist80044_webserver_waf_hardening": "WAF-",
    "iso27038_digital_redaction_foia": "RED-",
}


def _v74_summary(group, org):
    """Return the auditor summary for one v74 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V74_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v3650-v3670 and v3690-v3750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V74_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v74_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v74_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v74_ztna_waf_redaction_rollups(org_id=None):
    """Live 35.8.0-beta.1 rollups for the caller's organization: NIST SP 800-113 and CISA ZTMM enterprise SSL/TLS VPN and zero-trust remote access gateway programs; NIST SP 800-44 and OWASP enterprise public web server, reverse-proxy and WAF hardening programs; and ISO/IEC 27038 and NIST SP 800-53 enterprise digital redaction, FOIA release and controlled-data sanitization programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v74_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V74_MILESTONE,
        "cert_pack_tier": "v74",
    }
    blocks = {}
    for group in V74_TABLES:
        summ = _v74_summary(group, org)
        block = {}
        for out_key, src_key, kind in V74_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4410-v4430 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v74_control_counts(summ, V74_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V74_TABLES[group]))
        block["audit_endpoint"] = V74_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V74_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V74_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v74_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V74_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V74_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V74_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V74_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v74_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V74_TABLES
        },
    }
    out["frameworks_added"] = list(V74_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V75_MILESTONE = "36.0.0-beta.1"
V75_FRAMEWORKS_ADDED = [
    "NIST SP 800-58 and RFC 3261/3711 enterprise VoIP, SIP trunk and unified communications security programs: SIPS / TLS 1.2+ enforced on SIP signaling trunks and endpoints across federal civilian VoIP, defense mission SIP trunk, enterprise UC platform, contact center SIP and healthcare clinical UC, SRTP media encryption enforced via SDES or DTLS-SRTP key exchange, dedicated Voice VLAN with 802.1X and QoS trust boundary separation from the data VLAN, Session Border Controller topology hiding, rate limiting and B2BUA ingress filtering, toll fraud controls with international and premium call blocking, simultaneous call caps and after-hours alerting, STIR/SHAKEN caller attestation and SIP trunk mutual-TLS or digest authentication enforced, UC portal MFA, voicemail PIN policy and encrypted archival retention enforced, Kari's Law direct 911 dialing and RAY BAUM'S Act dispatchable location verified, and quarterly VoIP, SIP trunk and UC security review completed within 90 days with system type checks",
    "NIST SP 800-116 and FIPS 201-3 PIV physical access control system (PACS) and FICAM badge assurance programs: asymmetric PKI CAK challenge-response enforced instead of legacy Wiegand or CHUID-only reads across federal civilian PACS, defense SCIF PACS, enterprise campus PACS, healthcare facility PACS and datacenter colocation PACS, OSDP v2 Secure Channel AES-128 encrypted reader-to-panel bus with zero cleartext Wiegand, FICAM Federal Bridge PKI CRL/OCSP revocation check within the 18-hour freshness SLA, dual or three-factor PIV + PIN + match-on-card biometric enforced for restricted and SCIF zones, GSA FICAM Approved Products List certified readers, panels and PKI servers, dedicated isolated PACS VLAN, mutual TLS to the controller and signed audit forwarding to SIEM, time-boxed visitor badges, escort logging and same-day deactivation, HR termination feed revoking physical badge access within the 2-hour SLA with quarterly recertification, and quarterly PIV PACS and badge assurance review completed within 90 days with system type checks",
    "NIST SP 800-101 and SWGDE mobile device forensics and extraction evidence assurance programs: Faraday bag or shielded enclosure RF network isolation enforced on seizure to block remote wipe across federal civilian mobile forensics, defense mission mobile forensics, enterprise incident response, legal case mobile evidence and healthcare clinical mobile, hardware or software write-blocker and read-only extraction interface verified before imaging, cryptographic SHA-256/SHA-512 hash computed at acquisition and re-verified on the analysis copy, unbroken tamper-evident bag serials, dual-custody sign-off and timestamped transfer ledger, extraction suite verified against NIST CFTT and SWGDE tool-testing benchmarks with version logging, SIM/eSIM ICCID/IMSI state preserved and network-cloned test SIM used for offline power-on, acquired images stored in FIPS 140-3 encrypted WORM vault with RBAC and audit trail, litigation hold and e-subpoena scope enforced with documented post-case destruction, and quarterly mobile device forensics and extraction evidence assurance review completed within 90 days with system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V75_TABLES = {
    "nist80058_voip_sip_uc": "k_govcon_nist80058_voip_sip_uc_audits",
    "nist800116_piv_pacs_badge": "k_govcon_nist800116_piv_pacs_badge_audits",
    "nist800101_mobile_forensics_extraction": "k_govcon_nist800101_mobile_forensics_extraction_audits",
}
V75_BUILDERS = {
    "nist80058_voip_sip_uc": "build_v4450_nist80058_voip_sip_uc_audits",
    "nist800116_piv_pacs_badge": "build_v4460_nist800116_piv_pacs_badge_audits",
    "nist800101_mobile_forensics_extraction": "build_v4470_nist800101_mobile_forensics_extraction_audits",
}
V75_AUDIT_ENDPOINTS = {
    "nist80058_voip_sip_uc": "/api/v1/kcontracts/nist80058-voip-sip-uc-audits",
    "nist800116_piv_pacs_badge": "/api/v1/kcontracts/nist800116-piv-pacs-badge-audits",
    "nist800101_mobile_forensics_extraction": "/api/v1/kcontracts/nist800101-mobile-forensics-extraction-audits",
}
# (output key, summary key, kind) per register. The v4450-v4470 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V75_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V75_CONTROL_PREFIXES = {
    "nist80058_voip_sip_uc": "VOIP-",
    "nist800116_piv_pacs_badge": "PACS-",
    "nist800101_mobile_forensics_extraction": "MFOR-",
}


def _v75_summary(group, org):
    """Return the auditor summary for one v75 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V75_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4450-v4470 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V75_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v75_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v75_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v75_voip_pacs_forensics_rollups(org_id=None):
    """Live 36.0.0-beta.1 rollups for the caller's organization: NIST SP 800-58 and RFC 3261/3711 enterprise VoIP, SIP trunk and unified communications security programs; NIST SP 800-116 and FIPS 201-3 PIV physical access control system (PACS) and FICAM badge assurance programs; and NIST SP 800-101 and SWGDE mobile device forensics and extraction evidence assurance programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v75_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V75_MILESTONE,
        "cert_pack_tier": "v75",
    }
    blocks = {}
    for group in V75_TABLES:
        summ = _v75_summary(group, org)
        block = {}
        for out_key, src_key, kind in V75_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4450-v4470 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v75_control_counts(summ, V75_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V75_TABLES[group]))
        block["audit_endpoint"] = V75_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V75_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V75_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v75_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V75_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V75_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V75_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V75_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v75_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V75_TABLES
        },
    }
    out["frameworks_added"] = list(V75_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V76_MILESTONE = "36.2.0-beta.1"
V76_FRAMEWORKS_ADDED = [
    "NIST SP 800-79-2 and FIPS 201-3 PIV Card Issuer (PCI) and PKI Registration Authority (RA) reliability programs: in-person IAL3 identity proofing with two unexpired federal or state IDs and biometric capture across federal civilian PIV issuer, defense mission PIV issuer, enterprise PKI registration authority, contractor shared service PIV issuer and healthcare clinical PIV issuer, strict separation of duties between Sponsor, Registrar and Card Issuer officers, NACI or Tier-1+ background vetting and FBI fingerprint check cleared prior to issuance, blank smart-card stock and HSM signing keys held in dual-custody physical vault with inventory ledger, FIPS 140-3 Level 3 HSM key ceremonies, m-of-n quorum control and signed audit logs, NIST SP 800-79-2 issuer reliability assessment and annual FPKI compliance audit current, compromised, lost or terminated PIV card PKI certificate revoked and published to CRL/OCSP within the 18-hour SLA, dedicated air-gapped or VLAN-isolated issuance stations with mutual TLS and immutable issuance logs, and quarterly PIV Card Issuer and PKI Registration Authority reliability review completed within 90 days with system type checks",
    "NIST SP 800-202 and ANSI/ISA-62443 building control, BACnet/HVAC and smart facility OT security programs: BACnet/SC TLS 1.3 mutual-certificate transport enforced instead of cleartext BACnet/IP UDP 47808, building management VLAN isolated from corporate IT via ISA-62443 conduit firewall with zero internet exposure, HVAC and BMS vendor maintenance restricted to a time-boxed MFA bastion with session recording, all DDC, PLC, chiller and lighting field controllers off factory default logins with unique vault secrets, controller and supervisory gateway firmware cryptographically verified under change control, fire alarm, smoke-control and lift life-safety buses physically or logically segmented from HVAC, passive SPAN/TAP BACnet and Modbus anomaly monitoring forwarded to SIEM without active polling disruption, manual local HVAC, chiller and UPS failover drill tested and documented within the 180-day window, and quarterly building control, BACnet/HVAC and smart facility OT review completed within 90 days with system type checks",
    "NIST SP 800-183 and CIS enterprise printer, MFD, IP camera and edge peripheral hardening programs: all MFDs, IP cameras and NVR/edge peripherals verified free of NDAA Sec 889 prohibited OEMs, printers, MFDs and cameras isolated on dedicated peripheral VLANs with 802.1X/MAB enforcement, Telnet, HTTP, FTP, SNMPv1/v2c and raw JetDirect 9100 disabled with HTTPS/IPP-TLS/SNMPv3 only, factory default admin logins and web-UI PINs rotated to unique vault-managed secrets, vendor-signed firmware current within the 90-day security patch SLA across the fleet, MFD internal SSD/HDD encrypted with FIPS 140-3 AES-256 and immediate post-job overwrite enabled, badge/PIN pull-print release required for all sensitive/CUI multifunction printers, IP camera RTSP/ONVIF streams encrypted via TLS/SRTP with syslog/audit events forwarded to SIEM, and quarterly enterprise printer, MFD, IP camera and edge peripheral hardening review completed within 90 days with system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V76_TABLES = {
    "nist80079_piv_issuer_ra": "k_govcon_nist80079_piv_issuer_ra_audits",
    "nist800202_bacnet_hvac_facility": "k_govcon_nist800202_bacnet_hvac_facility_audits",
    "nist800183_mfd_camera_peripheral": "k_govcon_nist800183_mfd_camera_peripheral_audits",
}
V76_BUILDERS = {
    "nist80079_piv_issuer_ra": "build_v4490_nist80079_piv_issuer_ra_audits",
    "nist800202_bacnet_hvac_facility": "build_v4500_nist800202_bacnet_hvac_facility_audits",
    "nist800183_mfd_camera_peripheral": "build_v4510_nist800183_mfd_camera_peripheral_audits",
}
V76_AUDIT_ENDPOINTS = {
    "nist80079_piv_issuer_ra": "/api/v1/kcontracts/nist80079-piv-issuer-ra-audits",
    "nist800202_bacnet_hvac_facility": "/api/v1/kcontracts/nist800202-bacnet-hvac-facility-audits",
    "nist800183_mfd_camera_peripheral": "/api/v1/kcontracts/nist800183-mfd-camera-peripheral-audits",
}
# (output key, summary key, kind) per register. The v4490-v4510 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V76_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V76_CONTROL_PREFIXES = {
    "nist80079_piv_issuer_ra": "PCIR-",
    "nist800202_bacnet_hvac_facility": "BFOT-",
    "nist800183_mfd_camera_peripheral": "PERH-",
}


def _v76_summary(group, org):
    """Return the auditor summary for one v76 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V76_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4490-v4510 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V76_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v76_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v76_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v76_piv_ra_facility_peripheral_rollups(org_id=None):
    """Live 36.2.0-beta.1 rollups for the caller's organization: NIST SP 800-79-2 and FIPS 201-3 PIV Card Issuer (PCI) and PKI Registration Authority (RA) reliability programs; NIST SP 800-202 and ANSI/ISA-62443 building control, BACnet/HVAC and smart facility OT security programs; and NIST SP 800-183 and CIS enterprise printer, MFD, IP camera and edge peripheral hardening programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v76_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V76_MILESTONE,
        "cert_pack_tier": "v76",
    }
    blocks = {}
    for group in V76_TABLES:
        summ = _v76_summary(group, org)
        block = {}
        for out_key, src_key, kind in V76_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4490-v4510 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v76_control_counts(summ, V76_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V76_TABLES[group]))
        block["audit_endpoint"] = V76_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V76_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V76_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v76_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V76_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V76_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V76_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V76_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v76_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V76_TABLES
        },
    }
    out["frameworks_added"] = list(V76_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V77_MILESTONE = "36.3.0-beta.1"
V77_FRAMEWORKS_ADDED = [
    "NIST SP 800-100 and ISO/IEC 27004 information security governance, metrics and measurement programs: enterprise information security program charter, CISO authority and annual strategy signed by executive leadership, ISO/IEC 27004 KPI/KRI catalog with formulas, targets, thresholds and NIST SP 800-53 control mappings, metric source feeds verified for completeness, timestamp integrity and tamper-evident collection, MTTD, MTTR and KEV/critical vulnerability remediation SLA metrics tracked monthly per business unit, quarterly executive risk committee and board cyber scorecard briefings delivered with trend history, cybersecurity budget, CPIC/FinOps spend and risk-reduction ROI aligned to enterprise investment planning, open audit findings, POA&M aging and overdue corrective action burn-down tracked against SLA targets, independent annual review of metric relevance, threshold calibration and false-positive drift completed, and quarterly information security governance, metrics and measurement program review completed within 90 days with system type checks",
    "NIST SP 800-63A and ISO/IEC 29115 identity proofing, enrollment and IAL2/IAL3 assurance programs: IAL2/IAL3 superior or strong government-issued photo ID evidence cryptographically or physically verified, issuing-source or trusted record corroboration completed without relying on knowledge-based questions, ISO/IEC 30107 presentation attack detection liveness check and portrait-to-ID biometric match enforced, IAL3 enrollment performed in person or via supervised remote session with trained proofing agent, out-of-band postal or verified-channel enrollment code confirmation logged for remote IAL2 proofing, accessible non-biometric fallback, redress and fraud-dispute resolution workflow active, proofing PII minimized, encrypted at rest with FIPS 140-3 and purged post-verification per retention policy, immutable enrollment decision log capturing evidence type, proofing channel, timestamp and agent ID, and quarterly identity proofing, enrollment and IAL2/IAL3 assurance review completed within 90 days with system type checks",
    "NIST SP 800-63C and OIDC/SAML federation and FAL2/FAL3 assertion assurance programs: FAL2 signed and encrypted SAML 2.0 XML or OIDC JWE assertions enforced with FIPS 140-3 algorithms and zero unsigned tokens, FAL3 holder-of-key binding via mTLS client cert or DPoP proof-of-possession preventing bearer-token replay, OAuth 2.1 and OIDC authorization code with PKCE S256, cryptographic state and single-use nonce enforced with implicit flow disabled, strict iss, aud, exp, nbf and jti or AssertionID single-use replay cache verified at every relying party, pairwise pseudonymous subject identifiers (PPID) enforced across relying parties to prevent cross-RP tracking, OIDC back-channel logout, SAML SLO or shared signals framework CAEP session revocation active, IdP signing keys rotated on a 90-day schedule via signed metadata or JWKS with dual-key overlap and zero static secrets, written federation trust agreement, metadata pinning and annual RP and IdP compliance review logged, and quarterly OIDC and SAML federation and FAL2/FAL3 assertion assurance review completed within 90 days with system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V77_TABLES = {
    "nist800100_iso27004_sec_metrics": "k_govcon_nist800100_iso27004_sec_metrics_audits",
    "nist80063a_iso29115_ial_proofing": "k_govcon_nist80063a_iso29115_ial_proofing_audits",
    "nist80063c_oidc_saml_fal_federation": "k_govcon_nist80063c_oidc_saml_fal_federation_audits",
}
V77_BUILDERS = {
    "nist800100_iso27004_sec_metrics": "build_v4530_nist800100_iso27004_sec_metrics_audits",
    "nist80063a_iso29115_ial_proofing": "build_v4540_nist80063a_iso29115_ial_proofing_audits",
    "nist80063c_oidc_saml_fal_federation": "build_v4550_nist80063c_oidc_saml_fal_federation_audits",
}
V77_AUDIT_ENDPOINTS = {
    "nist800100_iso27004_sec_metrics": "/api/v1/kcontracts/nist800100-iso27004-sec-metrics-audits",
    "nist80063a_iso29115_ial_proofing": "/api/v1/kcontracts/nist80063a-iso29115-ial-proofing-audits",
    "nist80063c_oidc_saml_fal_federation": "/api/v1/kcontracts/nist80063c-oidc-saml-fal-federation-audits",
}
# (output key, summary key, kind) per register. The v4530-v4550 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V77_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V77_CONTROL_PREFIXES = {
    "nist800100_iso27004_sec_metrics": "SMET-",
    "nist80063a_iso29115_ial_proofing": "IALP-",
    "nist80063c_oidc_saml_fal_federation": "FALA-",
}


def _v77_summary(group, org):
    """Return the auditor summary for one v77 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V77_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4530-v4550 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V77_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v77_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v77_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v77_metrics_ial_fal_rollups(org_id=None):
    """Live 36.3.0-beta.1 rollups for the caller's organization: NIST SP 800-100 and ISO/IEC 27004 information security governance, metrics and measurement programs; NIST SP 800-63A and ISO/IEC 29115 identity proofing, enrollment and IAL2/IAL3 assurance programs; and NIST SP 800-63C and OIDC/SAML federation and FAL2/FAL3 assertion assurance programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v77_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V77_MILESTONE,
        "cert_pack_tier": "v77",
    }
    blocks = {}
    for group in V77_TABLES:
        summ = _v77_summary(group, org)
        block = {}
        for out_key, src_key, kind in V77_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4530-v4550 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v77_control_counts(summ, V77_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V77_TABLES[group]))
        block["audit_endpoint"] = V77_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V77_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V77_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v77_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V77_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V77_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V77_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V77_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v77_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V77_TABLES
        },
    }
    out["frameworks_added"] = list(V77_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V78_MILESTONE = "36.4.0-beta.1"
V78_FRAMEWORKS_ADDED = [
    "NIST SP 800-18 and OMB Circular A-130 system security plan (SSP) and boundary governance programs: network and data-flow boundary diagram updated within 12 months showing all external interfaces and trust zones, SSP component inventory synchronized with the CMDB asset list with zero untracked production hosts, responsibility matrix and common control inheritance fully mapped between provider and sponsoring organization, FIPS 199 confidentiality, integrity and availability baseline matching the NIST SP 800-53 control selection in the SSP, named System Owner, ISSO and Authorizing Official roles formally assigned and current, major architecture, crypto or boundary changes logged and reviewed for SSP update within 30 days, SSP artifacts maintained in structured OSCAL JSON/YAML schema for continuous review readiness, annual SSP review completed and signed by the System Owner and ISSO within 365 days, and quarterly system security plan and boundary governance review completed within 90 days with system type checks",
    "NIST SP 800-84 and CISA tabletop exercise (TTX) and cyber drill readiness programs: annual executive and technical tabletop exercise completed within 365 days across ransomware, supply-chain or insider scenarios, live functional technical drill testing backup restoration, out-of-band communications and failover within SLA, SOC, IT operations, legal counsel, privacy, public relations and executive leadership all participating in exercise injects, 72-hour CIRCIA, CISA, law-enforcement and cyber-insurer notification workflows rehearsed, written after-action report (AAR) and improvement plan published within 15 business days of the drill, all AAR gaps assigned named owners, due dates and verified closed prior to the next exercise cycle, offline contact trees and alternate encrypted messaging channels live-tested during the drill, incident response and continuity runbooks revised with lessons learned and version-controlled, and quarterly tabletop exercise and cyber drill readiness review completed within 90 days with system type checks",
    "NIST SP 800-66 Rev 2 and HHS OCR HIPAA Security Rule safeguards programs: annual enterprise ePHI risk analysis and risk management plan updated within 12 months, business associate agreements executed and tracked for all ePHI subprocessors and vendors, ePHI encrypted at rest with AES-256 and in transit with TLS 1.3 / FIPS 140-3, unique user IDs, emergency break-glass access, automatic logoff and phishing-resistant MFA enforced, tamper-evident ePHI access audit logs retained for 6 years and reviewed weekly, immutable ePHI backups, emergency-mode operations plan and restoration drills tested semi-annually, facility access logs, workstation locks and NIST SP 800-88 ePHI media disposal certificates verified, 60-day HHS OCR breach notification workflow, workforce sanction policy and designated security officer in place, and quarterly NIST SP 800-66 and OCR HIPAA Security Rule safeguards review completed within 90 days with system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V78_TABLES = {
    "nist80018_ssp_boundary_governance": "k_govcon_nist80018_ssp_boundary_governance_audits",
    "nist80084_cisa_tabletop_drill": "k_govcon_nist80084_cisa_tabletop_drill_audits",
    "nist80066_ocr_hipaa_safeguards": "k_govcon_nist80066_ocr_hipaa_safeguards_audits",
}
V78_BUILDERS = {
    "nist80018_ssp_boundary_governance": "build_v4570_nist80018_ssp_boundary_governance_audits",
    "nist80084_cisa_tabletop_drill": "build_v4580_nist80084_cisa_tabletop_drill_audits",
    "nist80066_ocr_hipaa_safeguards": "build_v4590_nist80066_ocr_hipaa_safeguards_audits",
}
V78_AUDIT_ENDPOINTS = {
    "nist80018_ssp_boundary_governance": "/api/v1/kcontracts/nist80018-ssp-boundary-governance-audits",
    "nist80084_cisa_tabletop_drill": "/api/v1/kcontracts/nist80084-cisa-tabletop-drill-audits",
    "nist80066_ocr_hipaa_safeguards": "/api/v1/kcontracts/nist80066-ocr-hipaa-safeguards-audits",
}
# (output key, summary key, kind) per register. The v4570-v4590 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V78_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V78_CONTROL_PREFIXES = {
    "nist80018_ssp_boundary_governance": "SSPG-",
    "nist80084_cisa_tabletop_drill": "TTXD-",
    "nist80066_ocr_hipaa_safeguards": "HIPA-",
}


def _v78_summary(group, org):
    """Return the auditor summary for one v78 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V78_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4570-v4590 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V78_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v78_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v78_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v78_ssp_ttx_hipaa_rollups(org_id=None):
    """Live 36.4.0-beta.1 rollups for the caller's organization: NIST SP 800-18 and OMB Circular A-130 system security plan (SSP) and boundary governance programs; NIST SP 800-84 and CISA tabletop exercise (TTX) and cyber drill readiness programs; and NIST SP 800-66 Rev 2 and HHS OCR HIPAA Security Rule safeguards programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v78_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V78_MILESTONE,
        "cert_pack_tier": "v78",
    }
    blocks = {}
    for group in V78_TABLES:
        summ = _v78_summary(group, org)
        block = {}
        for out_key, src_key, kind in V78_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4570-v4590 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v78_control_counts(summ, V78_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V78_TABLES[group]))
        block["audit_endpoint"] = V78_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V78_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V78_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v78_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V78_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V78_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V78_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V78_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v78_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V78_TABLES
        },
    }
    out["frameworks_added"] = list(V78_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V84_MILESTONE = "37.3.0-beta.1"
V84_FRAMEWORKS_ADDED = [
    "ISO/IEC 27039 intrusion detection and prevention system (IDPS) selection and tuning programs: network and host IDPS sensors placed at perimeter, DMZ, east-west core and cloud egress, signature and YARA/Suricata rule feeds cryptographically verified and updated within SLA, behavioral anomaly baselines tuned quarterly to keep false-positive alert fatigue below threshold, inline IPS bypass/fail-open or fail-closed policy tested under sustained peak throughput, TLS inspection or JA4/metadata analysis scope documented with privacy/legal carve-outs, IDPS alerts forwarded over TLS syslog/CEF to SIEM with asset criticality and CVE enrichment, packet fragmentation, TCP stream reassembly and protocol evasion tests executed annually, IDPS management consoles and sensor telemetry planes isolated on dedicated out-of-band VLANs with MFA, and quarterly ISO/IEC 27039 intrusion detection and prevention system (IDPS) selection and tuning review completed within 90 days and system type checks",
    "NIST SP 800-215 secure enterprise network landscape (SENL) programs: on-prem, branch, remote-user and multi-cloud network boundaries inventoried, remote and branch traffic mediated through ZTNA/SASE identity-aware policy brokers instead of flat VPNs, SD-WAN overlays enforce mutual certificate authentication, AEAD encryption and segmented VRFs, data-center and VPC east-west flows governed by identity-based microsegmentation policies, outbound internet egress routed through authenticated secure web gateway, protective DNS and DLP, flow logs, DNS telemetry and proxy logs streamed into a unified SIEM with time sync, external peering enforces RPKI route origin validation, IRR prefix filters and max-prefix limits, router, switch and firewall control planes restricted to out-of-band management bastions with FIDO2 MFA, and quarterly NIST SP 800-215 secure enterprise network landscape (SENL) review completed within 90 days and system type checks",
    "NIST SP 800-179 Rev 1 Guide to Securing Apple macOS Enterprise Endpoints programs: FileVault full-disk encryption active with personal unlock key escrowed in MDM, System Integrity Protection and Signed System Volume verified enabled on all Apple Silicon and Intel Macs, Gatekeeper and XProtect enforce signed, notarized binaries and block unsigned downloads, Declarative Device Management profiles enforce NIST SP 800-179 and mSCP security baselines, Platform SSO and PIV/FIDO2 smart-card login enforced for local and enterprise accounts, Application Layer Firewall enabled with stealth mode and signed-app allow rules, EndpointSecurity and OpenBSM audit logs streamed in real time to enterprise SIEM, macOS software updates and Rapid Security Responses deployed within federal SLA, and quarterly NIST SP 800-179 Rev 1 Guide to Securing Apple macOS Enterprise Endpoints review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V84_TABLES = {
    "iso27039_idps_tuning": "k_govcon_iso27039_idps_tuning_audits",
    "nist800215_senl_net_arch": "k_govcon_nist800215_senl_net_arch_audits",
    "nist800179_macos_endpoint_sec": "k_govcon_nist800179_macos_endpoint_sec_audits",
}
V84_BUILDERS = {
    "iso27039_idps_tuning": "build_v4810_iso27039_idps_tuning_audits",
    "nist800215_senl_net_arch": "build_v4820_nist800215_senl_net_arch_audits",
    "nist800179_macos_endpoint_sec": "build_v4830_nist800179_macos_endpoint_sec_audits",
}
V84_AUDIT_ENDPOINTS = {
    "iso27039_idps_tuning": "/api/v1/kcontracts/iso27039-idps-tuning-audits",
    "nist800215_senl_net_arch": "/api/v1/kcontracts/nist800215-senl-net-arch-audits",
    "nist800179_macos_endpoint_sec": "/api/v1/kcontracts/nist800179-macos-endpoint-sec-audits",
}
# (output key, summary key, kind) per register. The v4810-v4830 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V84_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V84_CONTROL_PREFIXES = {
    "iso27039_idps_tuning": "IDP-",
    "nist800215_senl_net_arch": "SNL-",
    "nist800179_macos_endpoint_sec": "MAC-",
}


def _v84_summary(group, org):
    """Return the auditor summary for one v84 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V84_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4810-v4830 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V84_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v84_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v84_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v84_idps_senl_macos_rollups(org_id=None):
    """Live 37.3.0-beta.1 rollups for the caller organization: ISO/IEC 27039 intrusion detection and prevention system (IDPS) selection and tuning programs; NIST SP 800-215 secure enterprise network landscape (SENL) programs; and NIST SP 800-179 Rev 1 Guide to Securing Apple macOS Enterprise Endpoints programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v84_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V84_MILESTONE,
        "cert_pack_tier": "v84",
    }
    blocks = {}
    for group in V84_TABLES:
        summ = _v84_summary(group, org)
        block = {}
        for out_key, src_key, kind in V84_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4810-v4830 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v84_control_counts(summ, V84_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V84_TABLES[group]))
        block["audit_endpoint"] = V84_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V84_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V84_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v84_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V84_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V84_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V84_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V84_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v84_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V84_TABLES
        },
    }
    out["frameworks_added"] = list(V84_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V83_MILESTONE = "37.1.0-beta.1"
V83_FRAMEWORKS_ADDED = [
    "NIST SP 800-223 high-performance computing (HPC) security and research enclave programs: access, management, compute and storage HPC zones strictly segmented, stateless compute-node PXE/boot images cryptographically signed and verified on boot, workload scheduler enforces cgroup/namespace tenant isolation and exclusive node allocation, parallel filesystem Lustre/GPFS enforces per-project POSIX/NFSv4 ACLs and encryption, InfiniBand / high-speed interconnect partitioned via PKeys with subnet manager hardening, dedicated data transfer nodes isolated in science DMZ with MFA and rate-limited egress, post-job GPU VRAM and host RAM epilogue scrubbing verified between tenant runs, cluster BMC/IPMI out-of-band management fabric air-gapped from user login/compute nodes, and quarterly NIST SP 800-223 high-performance computing (HPC) security and research enclave review completed within 90 days and system type checks",
    "NIST FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA) enterprise PQC migration and hybrid TLS programs: cryptographic bill of materials inventories all RSA/ECDSA/ECDH keys, certs and protocols, TLS 1.3 key exchange uses FIPS 203 ML-KEM-768/1024 hybrid groups such as X25519MLKEM768, enterprise PKI and code-signing CAs support FIPS 204 ML-DSA-65/87 certificate chains, stateless hash-based FIPS 205 SLH-DSA root/offline anchor signing staged for long-lived artifacts, harvest-now-decrypt-later high-shelf-life datasets prioritized for immediate PQC transport and storage protection, HSMs and KMS modules have verified FIPS 140-3 Level 3 PQC firmware upgrade paths, applications decouple cipher/OID selection from code so algorithms swap via config without rebuilds, time-bound deprecation schedule sunsets RSA-2048/ECC-only endpoints ahead of NIST IR 8547 / CNSA 2.0 dates, and quarterly NIST FIPS 203/204/205 enterprise PQC migration and hybrid TLS review completed within 90 days and system type checks",
    "ISO/IEC 27041 and ISO/IEC 27043 incident investigation readiness and forensic method assurance programs: pre-incident readiness processes, telemetry retention and legal-hold scenarios defined, investigative methods and forensic tools verified for suitability and adequacy, forensic acquisition and parsing tools pass repeatable benchmark testing before case use, incident detection, first-responder triage and formal authorization recorded with UTC timestamps, concurrent principles (chain of custody, authorization, documentation and information flow) enforced end-to-end, disk, memory and cloud-log acquisitions protected with SHA-256 dual-hash manifests and write-blocking, examiner training records, proficiency tests and blind peer review verified before final reporting, case closure, evidence disposition or return and readiness-plan feedback loop completed after every incident, and quarterly ISO/IEC 27041 and ISO/IEC 27043 incident investigation readiness and forensic method assurance review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V83_TABLES = {
    "nist800223_hpc_enclave_sec": "k_govcon_nist800223_hpc_enclave_sec_audits",
    "fips203_204_205_pqc_migration": "k_govcon_fips203_204_205_pqc_migration_audits",
    "iso27041_27043_incident_assurance": "k_govcon_iso27041_27043_incident_assurance_audits",
}
V83_BUILDERS = {
    "nist800223_hpc_enclave_sec": "build_v4770_nist800223_hpc_enclave_sec_audits",
    "fips203_204_205_pqc_migration": "build_v4780_fips203_204_205_pqc_migration_audits",
    "iso27041_27043_incident_assurance": "build_v4790_iso27041_27043_incident_assurance_audits",
}
V83_AUDIT_ENDPOINTS = {
    "nist800223_hpc_enclave_sec": "/api/v1/kcontracts/nist800223-hpc-enclave-sec-audits",
    "fips203_204_205_pqc_migration": "/api/v1/kcontracts/fips203-204-205-pqc-migration-audits",
    "iso27041_27043_incident_assurance": "/api/v1/kcontracts/iso27041-27043-incident-assurance-audits",
}
# (output key, summary key, kind) per register. The v4770-v4790 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V83_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V83_CONTROL_PREFIXES = {
    "nist800223_hpc_enclave_sec": "HPC-",
    "fips203_204_205_pqc_migration": "PQC-",
    "iso27041_27043_incident_assurance": "IIA-",
}


def _v83_summary(group, org):
    """Return the auditor summary for one v83 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V83_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4770-v4790 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V83_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v83_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v83_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v83_hpc_pqc_incident_rollups(org_id=None):
    """Live 37.1.0-beta.1 rollups for the caller organization: NIST SP 800-223 high-performance computing (HPC) security and research enclave programs; NIST FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA) enterprise PQC migration and hybrid TLS programs; and ISO/IEC 27041 and ISO/IEC 27043 incident investigation readiness and forensic method assurance programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v83_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V83_MILESTONE,
        "cert_pack_tier": "v83",
    }
    blocks = {}
    for group in V83_TABLES:
        summ = _v83_summary(group, org)
        block = {}
        for out_key, src_key, kind in V83_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4770-v4790 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v83_control_counts(summ, V83_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V83_TABLES[group]))
        block["audit_endpoint"] = V83_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V83_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V83_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v83_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V83_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V83_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V83_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V83_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v83_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V83_TABLES
        },
    }
    out["frameworks_added"] = list(V83_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V82_MILESTONE = "37.1.0-beta.1"
V82_FRAMEWORKS_ADDED = [
    "NIST SP 800-162 enterprise attribute-based access control (ABAC) policy engine and XACML/OPA governance programs: policy decision point and policy enforcement point separated with mutual TLS, policy information point subject, resource and context attributes sourced from signed feeds, policy admin point XACML/OPA Rego bundles version-controlled and peer-reviewed, default-deny combining algorithm enforced on missing attributes or policy conflicts, subject clearance, role and device-posture attribute cache TTL bounded and re-checked, CI policy unit tests verify deny/permit boundaries prior to bundle promotion, every PDP permit/deny decision and attribute snapshot written to append-only audit log, toxic-combination / separation-of-duty constraints enforced dynamically at decision time, and quarterly NIST SP 800-162 enterprise ABAC policy engine and XACML/OPA governance review completed within 90 days and system type checks",
    "NIST SP 800-221 enterprise impact of ICT risk management (ERM) governance programs: ICT cyber, privacy, AI and supply-chain risks rolled into the unified enterprise risk register, quantitative ICT risk appetite and tolerance thresholds approved by leadership or board, ICT outage and breach scenarios quantified in mission-impact and dollar terms, shared ICT platform, vendor and sub-tier risk dependencies mapped across programs, risk treatment actions tied to funded budget lines with named owners and target dates, quantitative key risk metrics briefed monthly to executive risk committee, residual ICT risk acceptances formally signed off with expiration dates and re-review, enterprise ICT risk scenarios and correlated failures stress-tested at least annually, and quarterly NIST SP 800-221 enterprise impact of ICT risk management (ERM) governance review completed within 90 days and system type checks",
    "NIST SP 800-226 guidelines for evaluating differential privacy guarantees programs: privacy unit scope (user-level, event-level or bounded contribution) formally documented, cumulative privacy loss budget epsilon and delta enforced with hard query-exhaustion cap, global sensitivity and per-record input bounds clamped prior to noise addition, Laplace, Gaussian or discrete noise sampled from FIPS-vetted CSPRNG without floating-point leakage, sequential, parallel and Renyi/zCDP composition accounting tracked across releases, query runtime, memory and empty-bin side channels hardened against membership inference, statistical utility versus privacy-loss tradeoff reviewed and signed off before release, empirical membership-inference and canary privacy tests run on release pipelines, and quarterly NIST SP 800-226 guidelines for evaluating differential privacy guarantees review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V82_TABLES = {
    "nist800162_abac_policy_engine": "k_govcon_nist800162_abac_policy_engine_audits",
    "nist800221_ict_erm_risk": "k_govcon_nist800221_ict_erm_risk_audits",
    "nist800226_diff_privacy": "k_govcon_nist800226_diff_privacy_audits",
}
V82_BUILDERS = {
    "nist800162_abac_policy_engine": "build_v4730_nist800162_abac_policy_engine_audits",
    "nist800221_ict_erm_risk": "build_v4740_nist800221_ict_erm_risk_audits",
    "nist800226_diff_privacy": "build_v4750_nist800226_diff_privacy_audits",
}
V82_AUDIT_ENDPOINTS = {
    "nist800162_abac_policy_engine": "/api/v1/kcontracts/nist800162-abac-policy-engine-audits",
    "nist800221_ict_erm_risk": "/api/v1/kcontracts/nist800221-ict-erm-risk-audits",
    "nist800226_diff_privacy": "/api/v1/kcontracts/nist800226-diff-privacy-audits",
}
# (output key, summary key, kind) per register. The v4730-v4750 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V82_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V82_CONTROL_PREFIXES = {
    "nist800162_abac_policy_engine": "ABAC-",
    "nist800221_ict_erm_risk": "ICTRM-",
    "nist800226_diff_privacy": "DPRIV-",
}


def _v82_summary(group, org):
    """Return the auditor summary for one v82 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V82_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4730-v4750 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V82_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v82_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v82_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v82_abac_erm_privacy_rollups(org_id=None):
    """Live 37.1.0-beta.1 rollups for the caller organization: NIST SP 800-162 enterprise attribute-based access control (ABAC) policy engine and XACML/OPA governance programs; NIST SP 800-221 enterprise impact of ICT risk management (ERM) governance programs; and NIST SP 800-226 guidelines for evaluating differential privacy guarantees programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v82_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V82_MILESTONE,
        "cert_pack_tier": "v82",
    }
    blocks = {}
    for group in V82_TABLES:
        summ = _v82_summary(group, org)
        block = {}
        for out_key, src_key, kind in V82_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4730-v4750 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v82_control_counts(summ, V82_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V82_TABLES[group]))
        block["audit_endpoint"] = V82_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V82_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V82_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v82_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V82_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V82_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V82_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V82_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v82_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V82_TABLES
        },
    }
    out["frameworks_added"] = list(V82_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V81_MILESTONE = "36.9.0-beta.1"
V81_FRAMEWORKS_ADDED = [
    "NIST SP 800-177 Rev 1 and CISA BOD 18-01 trustworthy email security programs: SPF DNS record published with -all hard-fail and lookup depth at most 10, DKIM 2048-bit RSA or Ed25519 signing keys rotated on schedule, DMARC p=reject with pct=100 and RUA/RUF telemetry ingestion active, SMTP STARTTLS enforces TLS 1.2/1.3 with strong ciphers and no SSLv3/TLS 1.0/1.1, RFC 8461 MTA-STS mode enforce policy and RFC 8460 TLS-RPT DNS record published, RFC 7672 DANE TLSA records published for MX hosts on DNSSEC-signed zones, S/MIME end-to-end or gateway message signing and certificate chain checks enabled, inbound mail gateway quarantines DMARC/DKIM/SPF failures and blocks lookalike domains, and quarterly NIST SP 800-177 Rev 1 and CISA BOD 18-01 trustworthy email security review completed within 90 days and system type checks",
    "NIST SP 800-208 stateful hash-based signatures (LMS/XMSS) and PQC firmware code-signing programs: only NIST SP 800-208 approved LMS/HSS or XMSS/XMSS^MT SHA-256/SHAKE256 parameter sets used, one-time leaf state index incremented and persisted inside HSM prior to releasing any signature, private key state backup, export, VM snapshot and cloning strictly prohibited per SP 800-208, signing keys reside inside FIPS 140-3 Level 3+ hardware security modules with physical tamper response, multi-party air-gapped root HSS/XMSS^MT key ceremony witnessed and logged, remaining Merkle-tree leaf signing budget tracked with proactive key rollover alerts, firmware and bootloader images verify LMS/XMSS signatures prior to execution, dual classical + stateful hash-based signature transition policy enforced for legacy fleets, and quarterly NIST SP 800-208 stateful hash-based signature and PQC firmware code-signing review completed within 90 days and system type checks",
    "ISO/IEC 27042 and SWGDE digital evidence analysis and forensic lab validation programs: hardware write-blockers verified before every forensic imaging intake, dual SHA-256 and SHA-512 intake hashes computed and logged against working copies, forensic imaging and parsing tools validated against NIST CFTT test assertions, forensic examiners pass annual external proficiency and competency tests, digital evidence analysis workstations isolated from internet and corporate LAN, step-by-step repeatable examination notes independently peer-reviewed, physical and digital exhibit vault access logged with tamper-evident seals, examination reports meet ISO/IEC 27042 and FRE 901 / Daubert admissibility criteria, and quarterly ISO/IEC 27042 and SWGDE digital evidence analysis and forensic lab validation review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V81_TABLES = {
    "nist800177_bod1801_email_sec": "k_govcon_nist800177_bod1801_email_sec_audits",
    "nist800208_lms_xmss_pqc_sig": "k_govcon_nist800208_lms_xmss_pqc_sig_audits",
    "iso27042_digital_evidence_lab": "k_govcon_iso27042_digital_evidence_lab_audits",
}
V81_BUILDERS = {
    "nist800177_bod1801_email_sec": "build_v4690_nist800177_bod1801_email_sec_audits",
    "nist800208_lms_xmss_pqc_sig": "build_v4700_nist800208_lms_xmss_pqc_sig_audits",
    "iso27042_digital_evidence_lab": "build_v4710_iso27042_digital_evidence_lab_audits",
}
V81_AUDIT_ENDPOINTS = {
    "nist800177_bod1801_email_sec": "/api/v1/kcontracts/nist800177-bod1801-email-sec-audits",
    "nist800208_lms_xmss_pqc_sig": "/api/v1/kcontracts/nist800208-lms-xmss-pqc-sig-audits",
    "iso27042_digital_evidence_lab": "/api/v1/kcontracts/iso27042-digital-evidence-lab-audits",
}
# (output key, summary key, kind) per register. The v4690-v4710 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V81_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V81_CONTROL_PREFIXES = {
    "nist800177_bod1801_email_sec": "MAIL-",
    "nist800208_lms_xmss_pqc_sig": "PQCSIG-",
    "iso27042_digital_evidence_lab": "EVID-",
}


def _v81_summary(group, org):
    """Return the auditor summary for one v81 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V81_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4690-v4710 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V81_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v81_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v81_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v81_email_pqc_evidence_rollups(org_id=None):
    """Live 36.9.0-beta.1 rollups for the caller organization: NIST SP 800-177 Rev 1 and CISA BOD 18-01 trustworthy email security programs; NIST SP 800-208 stateful hash-based signatures (LMS/XMSS) and PQC firmware code-signing programs; and ISO/IEC 27042 and SWGDE digital evidence analysis and forensic lab validation programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v81_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V81_MILESTONE,
        "cert_pack_tier": "v81",
    }
    blocks = {}
    for group in V81_TABLES:
        summ = _v81_summary(group, org)
        block = {}
        for out_key, src_key, kind in V81_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4690-v4710 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v81_control_counts(summ, V81_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V81_TABLES[group]))
        block["audit_endpoint"] = V81_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V81_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V81_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v81_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V81_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V81_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V81_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V81_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v81_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V81_TABLES
        },
    }
    out["frameworks_added"] = list(V81_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V80_MILESTONE = "36.7.0-beta.1"
V80_FRAMEWORKS_ADDED = [
    "NIST SP 800-152 and OASIS KMIP 2.1 enterprise cryptographic key management system (CKMS) lifecycle programs: written CKMS security policy and key-lifecycle profile approved by enterprise crypto governance board, all KMIP 2.1 client-server key transport enforces mutual TLS 1.3 with short-lived client certs and zero plaintext key export, M-of-N dual control and split knowledge enforced for root KEK activation, backup and escrow unlock, all key material seeded from FIPS 140-3 HSM hardware entropy and SP 800-90A DRBG with zero software-only root keys, NIST SP 800-57 / KMIP key states pre-active, active, deactivated, compromised and destroyed enforced strictly, key-compromise revocation, re-keying and dependent-workload rotation drill tested within 4-hour SLA, encrypted key escrow and long-term archive backups verified quarterly with tamper-evident hashes, all KMIP key create/get/rotate/revoke/destroy events signed and streamed immutably to enterprise SIEM, and quarterly NIST SP 800-152 and OASIS KMIP 2.1 enterprise CKMS lifecycle review completed within 90 days and system type checks",
    "NIST SP 800-119 and RFC 9099 enterprise IPv6 dual-stack and neighbor security programs: L2 switch first-hop security RA Guard, DHCPv6 Guard and SAVI source-address binding enforced on all access ports, perimeter firewalls and edge routers drop RH0, isolated fragments and malformed IPv6 extension-header chains, explicit ICMPv6 allow-list permits essential PMTU and NDP types while rate-limiting and blocking untrusted redirect and multicast probes, IPv6 ACLs, NGFW security profiles and IPS inspection maintain 100% policy parity with IPv4 rulesets, unmanaged transition tunnels 6to4, Teredo, ISATAP and protocol-41 encapsulation blocked at network edge, RFC 7217 opaque IIDs or RFC 8981 temporary privacy addresses enforced and MAC-leaking EUI-64 disabled on client subnets, router NDP neighbor-cache limits, DAD throttling and /64 anti-scan rate limits active against neighbor-table exhaustion, IPv6 NetFlow/IPFIX, DHCPv6 lease-to-MAC bindings and AAAA DNS query logs ingested into central SIEM, and quarterly NIST SP 800-119 and RFC 9099 enterprise IPv6 dual-stack and neighbor security review completed within 90 days and system type checks",
    "ISO/IEC 27019:2024 energy utility process-control and smart-grid AMI/DER security programs: process-control, DMS and EMS networks isolated from corporate IT and the AMI head-end, AMI head-end and smart-meter collectors enforce mutual TLS and PKI, DER and IEEE 2030.5 inverter dispatch commands cryptographically signed, substation IEC 61850 GOOSE/SV and IEC 62351 message authentication enabled, field RTU/IED physical enclosure tamper seals and port locks verified, legacy energy-control assets unable to patch protected by documented compensating controls, maintenance and vendor field laptops scanned in quarantine before substation connection, black-start and grid-restoration out-of-band voice and telemetry comms tested annually, and quarterly ISO/IEC 27019:2024 energy utility process-control and smart-grid AMI/DER security review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V80_TABLES = {
    "nist800152_kmip_ckms_lifecycle": "k_govcon_nist800152_kmip_ckms_lifecycle_audits",
    "nist800119_rfc9099_ipv6_sec": "k_govcon_nist800119_rfc9099_ipv6_sec_audits",
    "iso27019_energy_ami_der": "k_govcon_iso27019_energy_ami_der_audits",
}
V80_BUILDERS = {
    "nist800152_kmip_ckms_lifecycle": "build_v4650_nist800152_kmip_ckms_lifecycle_audits",
    "nist800119_rfc9099_ipv6_sec": "build_v4660_nist800119_rfc9099_ipv6_sec_audits",
    "iso27019_energy_ami_der": "build_v4670_iso27019_energy_ami_der_audits",
}
V80_AUDIT_ENDPOINTS = {
    "nist800152_kmip_ckms_lifecycle": "/api/v1/kcontracts/nist800152-kmip-ckms-lifecycle-audits",
    "nist800119_rfc9099_ipv6_sec": "/api/v1/kcontracts/nist800119-rfc9099-ipv6-sec-audits",
    "iso27019_energy_ami_der": "/api/v1/kcontracts/iso27019-energy-ami-der-audits",
}
# (output key, summary key, kind) per register. The v4650-v4670 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V80_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V80_CONTROL_PREFIXES = {
    "nist800152_kmip_ckms_lifecycle": "CKMS-",
    "nist800119_rfc9099_ipv6_sec": "IPV6-",
    "iso27019_energy_ami_der": "ENRGY-",
}


def _v80_summary(group, org):
    """Return the auditor summary for one v80 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V80_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4650-v4670 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V80_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v80_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v80_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v80_ckms_ipv6_energy_rollups(org_id=None):
    """Live 36.7.0-beta.1 rollups for the caller organization: NIST SP 800-152 and OASIS KMIP 2.1 enterprise cryptographic key management system (CKMS) lifecycle programs; NIST SP 800-119 and RFC 9099 enterprise IPv6 dual-stack and neighbor security programs; and ISO/IEC 27019:2024 energy utility process-control and smart-grid AMI/DER security programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v80_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V80_MILESTONE,
        "cert_pack_tier": "v80",
    }
    blocks = {}
    for group in V80_TABLES:
        summ = _v80_summary(group, org)
        block = {}
        for out_key, src_key, kind in V80_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4650-v4670 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v80_control_counts(summ, V80_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V80_TABLES[group]))
        block["audit_endpoint"] = V80_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V80_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V80_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v80_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V80_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V80_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V80_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V80_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v80_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V80_TABLES
        },
    }
    out["frameworks_added"] = list(V80_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V79_MILESTONE = "36.6.0-beta.1"
V79_FRAMEWORKS_ADDED = [
    "NIST SP 800-175B and FIPS 140-3 cryptographic module and digital signature assurance programs: all production cryptographic modules carry active NIST CMVP FIPS 140-3 certificates in FIPS-approved mode, AES-256-GCM / XTS symmetric encryption and SHA-256/SHA-384/SHA-3 hashing enforced with zero MD5/SHA-1/3DES, digital signatures use FIPS 186-5 RSA-3072+/ECDSA P-384/Ed25519 or FIPS 204 ML-DSA with verified timestamping, CA roots, code-signing keys and KEKs generated and held inside FIPS 140-3 Level 3 HSMs with M-of-N quorum, NIST SP 800-57 cryptoperiods enforced for symmetric, signing and TLS leaf keys with zero expired keys in use, strict cryptographic key separation between encryption, signing, MAC and KEK roles across dev/test/prod, crypto bill of materials (CBOM) tracks quantum-vulnerable algorithms against CNSA 2.0 / NIST IR 8547 targets, decommissioned HSMs, key material and retired certs zeroized per FIPS 140-3 with signed destruction logs, and quarterly NIST SP 800-175B and FIPS 140-3 cryptographic module and digital signature assurance review completed within 90 days with system type checks",
    "NIST SP 800-144 and OMB Cloud Smart public cloud shared-responsibility governance programs: IaaS/PaaS/SaaS shared-responsibility matrix formally signed with each cloud service provider and mapped to internal owners, multi-tenant compute, network and storage isolation controls verified with dedicated VPC/VNet and zero cross-tenant leaks, geographic region-pinning policy enforced via cloud org guardrails keeping federal/enterprise data inside approved US regions, customer-managed encryption keys (CMK/BYOK) with customer-controlled revocation enforced on all cloud storage and DB tiers, cloud SLA specifies uptime, breach-notification windows, forensic log access and independent audit attestation rights, control-plane API logs and flow logs streamed tamper-evidently into customer-owned SIEM with 1-year retention, root accounts locked with hardware MFA, organization service control policies active and zero wildcard *:* policies, annual data-egress and multi-cloud/on-prem portability drill tested to prevent CSP lock-in, and quarterly NIST SP 800-144 and OMB Cloud Smart public cloud shared-responsibility governance review completed within 90 days with system type checks",
    "NIST SP 800-68 and DISA STIG Windows enterprise workstation and AD GPO hardening programs: Windows HVCI, virtualization-based security (VBS), UEFI Secure Boot and LSA protection (RunAsPPL) enabled across workstations, Windows LAPS enforced for unique, encrypted, 30-day rotating local admin passwords with zero shared local admin hashes, BitLocker XTS-AES-256 with TPM 2.0 + PIN enforced and unlock escrow keys backed up in AD/Intune, Windows Defender Application Control / AppLocker and PowerShell Constrained Language Mode + script block logging active, SMBv1, LLMNR, mDNS and NetBIOS-NS disabled via GPO with SMB signing and LDAP channel binding required, NTLMv1/LM and WDigest plaintext caching disabled and Kerberos AES-256 enforced across domain members, Windows Advanced Audit Policy + Sysmon telemetry forwarded via WEF/TLS into central SIEM, DISA STIG / CIS Windows GPO baseline verified via SCAP/GPO drift scan within 30 days with zero unapproved exceptions, and quarterly NIST SP 800-68 and DISA STIG Windows enterprise workstation and AD GPO hardening review completed within 90 days with system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V79_TABLES = {
    "nist800175b_fips140_crypto_sig": "k_govcon_nist800175b_fips140_crypto_sig_audits",
    "nist800144_cloud_shared_resp": "k_govcon_nist800144_cloud_shared_resp_audits",
    "nist80068_stig_windows_gpo": "k_govcon_nist80068_stig_windows_gpo_audits",
}
V79_BUILDERS = {
    "nist800175b_fips140_crypto_sig": "build_v4610_nist800175b_fips140_crypto_sig_audits",
    "nist800144_cloud_shared_resp": "build_v4620_nist800144_cloud_shared_resp_audits",
    "nist80068_stig_windows_gpo": "build_v4630_nist80068_stig_windows_gpo_audits",
}
V79_AUDIT_ENDPOINTS = {
    "nist800175b_fips140_crypto_sig": "/api/v1/kcontracts/nist800175b-fips140-crypto-sig-audits",
    "nist800144_cloud_shared_resp": "/api/v1/kcontracts/nist800144-cloud-shared-resp-audits",
    "nist80068_stig_windows_gpo": "/api/v1/kcontracts/nist80068-stig-windows-gpo-audits",
}
# (output key, summary key, kind) per register. The v4610-v4630 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V79_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V79_CONTROL_PREFIXES = {
    "nist800175b_fips140_crypto_sig": "CRYP-",
    "nist800144_cloud_shared_resp": "CSRG-",
    "nist80068_stig_windows_gpo": "WING-",
}


def _v79_summary(group, org):
    """Return the auditor summary for one v79 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V79_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4610-v4630 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V79_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v79_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v79_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v79_crypto_cloud_windows_rollups(org_id=None):
    """Live 36.6.0-beta.1 rollups for the caller organization: NIST SP 800-175B and FIPS 140-3 cryptographic module and digital signature assurance programs; NIST SP 800-144 and OMB Cloud Smart public cloud shared-responsibility governance programs; and NIST SP 800-68 and DISA STIG Windows enterprise workstation and AD GPO hardening programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v79_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V79_MILESTONE,
        "cert_pack_tier": "v79",
    }
    blocks = {}
    for group in V79_TABLES:
        summ = _v79_summary(group, org)
        block = {}
        for out_key, src_key, kind in V79_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4610-v4630 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v79_control_counts(summ, V79_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V79_TABLES[group]))
        block["audit_endpoint"] = V79_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V79_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V79_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v79_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V79_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V79_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V79_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V79_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v79_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V79_TABLES
        },
    }
    out["frameworks_added"] = list(V79_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V85_MILESTONE = "37.5.0-beta.1"
V85_FRAMEWORKS_ADDED = [
    "NIST SP 800-98 Guidelines for Securing Radio Frequency Identification (RFID) Systems & Defense Asset-Tracking programs: RF shielding, directional antennas and power-level tuning bound reader interrogation zones, cryptographic tag-to-reader challenge-response authentication and Gen2v2 anti-cloning enabled on sensitive assets, RFID tags carry opaque EPC/UID identifiers only with zero plaintext PII, CUI or item descriptions, RFID readers and edge middleware communicate over mutually authenticated TLS on segmented VLANs, permanent tag kill/lock and password-protected write-lock verified at asset transfer or disposal, spectrum monitoring detects unauthorized RFID readers, relay attacks and RF jamming in depot and warehouse zones, RFID reader firmware cryptographically signed and patched within enterprise vulnerability SLA, tag read/write anomalies, lock changes and reader authentication events streamed to SIEM with NTP sync, and quarterly NIST SP 800-98 Guidelines for Securing RFID Systems and defense asset-tracking review completed within 90 days and system type checks",
    "ISO/IEC 27050 Electronic Evidence Preservation & Legal-Hold Governance programs: ESI data map and custodian inventory current for mail, chat, cloud drives and backup custodians, written legal-hold notices issued with tracked custodian acknowledgements and scheduled reminder escalations, auto-purge and lifecycle deletion jobs suspended across mailbox, chat and cloud storage under active hold, ESI collected with SHA-256 hash manifests, metadata preservation and repeatable extraction logs, attorney-client privilege, CUI and PII redactions pass dual-reviewer quality checks before production, production sets exported with Bates numbering, native/TIFF integrity checks and standard load files, cross-border ESI transfers verified against GDPR and data-localization rules before export, post-matter hold release and defensible disposition logged with counsel sign-off and audit trail, and quarterly ISO/IEC 27050 electronic evidence preservation and legal-hold governance review completed within 90 days and system type checks",
    "NIST SP 800-192 Verification & Test Methods for Access Control Policies programs: access control policy requirements formally modeled in machine-checkable RBAC/ABAC/PBAC rules per NIST SP 800-192, static conflict, rule-shadowing and dead-rule analysis run across every policy bundle before release, separation-of-duty and privilege-escalation graph proofs run against least-privilege invariants, pairwise and boundary-condition policy test suites executed against the live PDP decision engine, policy fault-injection tests verify the test suite detects injected rule-flip and permit-all defects, policy enforcement points verified for fail-closed behavior and exact parity with policy decision point verdicts, every policy pull request runs deterministic regression tests and blocks merge on unauthorized permit drift, production PDP allow/deny audit logs periodically reconciled against expected policy matrices, and NIST SP 800-192 verification and test methods for access control policies review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V85_TABLES = {
    "nist80098_rfid_supply_chain": "k_govcon_nist80098_rfid_supply_chain_audits",
    "iso27050_legal_hold_esi": "k_govcon_iso27050_legal_hold_esi_audits",
    "nist800192_access_policy_test": "k_govcon_nist800192_access_policy_test_audits",
}
V85_BUILDERS = {
    "nist80098_rfid_supply_chain": "build_v4850_nist80098_rfid_supply_chain_audits",
    "iso27050_legal_hold_esi": "build_v4860_iso27050_legal_hold_esi_audits",
    "nist800192_access_policy_test": "build_v4870_nist800192_access_policy_test_audits",
}
V85_AUDIT_ENDPOINTS = {
    "nist80098_rfid_supply_chain": "/api/v1/kcontracts/nist80098-rfid-supply-chain-audits",
    "iso27050_legal_hold_esi": "/api/v1/kcontracts/iso27050-legal-hold-esi-audits",
    "nist800192_access_policy_test": "/api/v1/kcontracts/nist800192-access-policy-test-audits",
}
# (output key, summary key, kind) per register. The v4850-v4870 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V85_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V85_CONTROL_PREFIXES = {
    "nist80098_rfid_supply_chain": "RFD-",
    "iso27050_legal_hold_esi": "ESI-",
    "nist800192_access_policy_test": "ACP-",
}


def _v85_summary(group, org):
    """Return the auditor summary for one v85 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V85_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4850-v4870 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V85_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v85_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v85_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v85_rfid_esi_policy_rollups(org_id=None):
    """Live 37.5.0-beta.1 rollups for the caller organization: NIST SP 800-98 Guidelines for Securing Radio Frequency Identification (RFID) Systems & Defense Asset-Tracking programs; ISO/IEC 27050 Electronic Evidence Preservation & Legal-Hold Governance programs; and NIST SP 800-192 Verification & Test Methods for Access Control Policies programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v85_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V85_MILESTONE,
        "cert_pack_tier": "v85",
    }
    blocks = {}
    for group in V85_TABLES:
        summ = _v85_summary(group, org)
        block = {}
        for out_key, src_key, kind in V85_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4850-v4870 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v85_control_counts(summ, V85_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V85_TABLES[group]))
        block["audit_endpoint"] = V85_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V85_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V85_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v85_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V85_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V85_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V85_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V85_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v85_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V85_TABLES
        },
    }
    out["frameworks_added"] = list(V85_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V86_MILESTONE = "37.7.0-beta.1"
V86_FRAMEWORKS_ADDED = [
    "NIST SP 800-154 Data-Centric System Threat Modeling & Attack-Vector Governance programs: high-value data assets, CUI stores and trust zones cataloged with sensitivity labels, data-flow diagrams map ingress, egress, transit and trust-boundary crossings across services, data-centric attack vectors and adversary abuse paths modeled against each trust boundary, each ranked attack vector mapped to concrete preventive and detective security controls, residual data-exposure risk formally scored and signed off by system owner and risk lead, architecture changes and new APIs trigger threat-model updates before production release, third-party SaaS, subprocessor and external integration data paths included in attack trees, penetration-test and incident findings fed back into threat-model revisions and control tests, and quarterly NIST SP 800-154 data-centric system threat modeling and attack-vector governance review completed within 90 days and system type checks",
    "ISO/IEC 27044 SIEM Operations & Detection Engineering Governance programs: critical identity, network, cloud and endpoint log sources onboarded with health heartbeats, ingested telemetry normalized to canonical fields with UTC time sync and parser-drop alerts, Sigma/SIEM detection rules version-controlled in Git and mapped to ATT&CK tactics and techniques, high-noise rules reviewed and tuned weekly so SOC alert false-positive rates stay within SLA, hot/warm/cold SIEM archives protected with WORM immutability, hash chains and strict RBAC, SIEM-to-ticketing and SOAR triage playbooks tested end-to-end with verified escalation paths, quarterly adversary-emulation replay tests confirm active SIEM rules fire on real telemetry, ingestion EPS headroom, cold-archive retention windows and query SLA verified against audit rules, and quarterly ISO/IEC 27044 SIEM operations and detection engineering governance review completed within 90 days and system type checks",
    "NIST SP 800-217 Enterprise 5G Private Network & Network-Slicing Security programs: 5G SUPI concealed as encrypted SUCI over the radio interface using home-network public keys per NIST SP 800-217, mission, OT and guest 5G network slices enforced with strict NSSAI/UPF/VRF plane isolation, 5G core service-based architecture NFs enforce mutual TLS 1.3 and OAuth 2.0 tokens via NRF registry, gNodeB fronthaul, N2 control-plane and N3 user-plane backhaul links protected with IPsec/TLS, multi-access edge computing UPF breakout nodes enforce zero-trust firewalling and micro-segmentation, enterprise devices use 5G-AKA or EAP-AKA prime mutual auth with tamper-resistant eSIM/USIM key modules, inter-PLMN roaming and carrier interconnects terminate at SEPP proxies with JSON schema filtering, AMF/SMF/UPF/NRF security logs and rogue base-station alerts streamed to enterprise SOC SIEM, and quarterly NIST SP 800-217 enterprise 5G private network and network-slicing security review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V86_TABLES = {
    "nist800154_data_threat_model": "k_govcon_nist800154_data_threat_model_audits",
    "iso27044_siem_detection_ops": "k_govcon_iso27044_siem_detection_ops_audits",
    "nist800217_5g_private_net": "k_govcon_nist800217_5g_private_net_audits",
}
V86_BUILDERS = {
    "nist800154_data_threat_model": "build_v4890_nist800154_data_threat_model_audits",
    "iso27044_siem_detection_ops": "build_v4900_iso27044_siem_detection_ops_audits",
    "nist800217_5g_private_net": "build_v4910_nist800217_5g_private_net_audits",
}
V86_AUDIT_ENDPOINTS = {
    "nist800154_data_threat_model": "/api/v1/kcontracts/nist800154-data-threat-model-audits",
    "iso27044_siem_detection_ops": "/api/v1/kcontracts/iso27044-siem-detection-ops-audits",
    "nist800217_5g_private_net": "/api/v1/kcontracts/nist800217-5g-private-net-audits",
}
# (output key, summary key, kind) per register. The v4890-v4910 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V86_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V86_CONTROL_PREFIXES = {
    "nist800154_data_threat_model": "DTM-",
    "iso27044_siem_detection_ops": "SDM-",
    "nist800217_5g_private_net": "FGN-",
}


def _v86_summary(group, org):
    """Return the auditor summary for one v86 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V86_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4890-v4910 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V86_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v86_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v86_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v86_threat_siem_5g_rollups(org_id=None):
    """Live 37.7.0-beta.1 rollups for the caller organization: NIST SP 800-154 Data-Centric System Threat Modeling & Attack-Vector Governance programs; ISO/IEC 27044 SIEM Operations & Detection Engineering Governance programs; and NIST SP 800-217 Enterprise 5G Private Network & Network-Slicing Security programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v86_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V86_MILESTONE,
        "cert_pack_tier": "v86",
    }
    blocks = {}
    for group in V86_TABLES:
        summ = _v86_summary(group, org)
        block = {}
        for out_key, src_key, kind in V86_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4890-v4910 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v86_control_counts(summ, V86_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V86_TABLES[group]))
        block["audit_endpoint"] = V86_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V86_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V86_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v86_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V86_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V86_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V86_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V86_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v86_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V86_TABLES
        },
    }
    out["frameworks_added"] = list(V86_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V87_MILESTONE = "37.9.0-beta.1"
V87_FRAMEWORKS_ADDED = [
    "NIST SP 800-228 Cloud-Native API Protection & Mesh-Gateway Security programs: cloud-native API gateways enforce strict OpenAPI/gRPC request and response schema checks, API callers present short-lived OAuth 2.0/OIDC JWTs bound to client mTLS certificates or DPoP proofs, every endpoint enforces object-level and function-level authorization checks against BOLA/BFLA abuse, live ingress and service-mesh route tables reconciled weekly against approved API registries to retire zombie APIs, per-tenant rate limits, token-bucket quotas and payload-size ceilings enforced at edge and mesh gateways, service-to-service east-west API calls require SPIFFE/mTLS workload identities and explicit allowlists, gateway egress filters strip excess fields, stack traces and unmasked PII/CUI before responses leave the cluster, structured API access logs, auth failures and schema-rejection spikes streamed to SOC SIEM with alert SLAs, and quarterly NIST SP 800-228 cloud-native API protection and mesh-gateway security review completed within 90 days and system type checks",
    "ISO/IEC 27070 Virtualized Root-of-Trust (vRoT) & Confidential VM Attestation programs: each virtualized root-of-trust instance cryptographically bound to a host TPM 2.0 / HSM hardware root, confidential VMs enforce AMD SEV-SNP / Intel TDX hardware memory encryption protecting guest RAM from host admins, remote attestation quotes verified against signed PCR/launch-measurement baselines before releasing secrets, virtual TPM NVRAM state encrypted with per-tenant keys and strictly isolated across hypervisor guests, VM live moves across hosts require encrypted state transport and fresh post-move attestation before key unseal, guest UEFI secure boot, kernel, and initrd hashes extended into vTPM PCRs and checked at boot, endorsement and attestation signing keys support scheduled rotation and rapid CRL/OCSP revocation, all attestation pass/fail quotes, PCR drifts, and key-unseal denials logged to immutable SIEM storage, and quarterly ISO/IEC 27070 virtualized root-of-trust and confidential VM attestation review completed within 90 days and system type checks",
    "ISO/IEC 29100 Privacy Framework & PII Principal Consent Lifecycle programs: explicit, granular PII principal opt-in consent and withdrawal timestamps logged per ISO/IEC 29100, processing purposes documented before collection with technical blocks on secondary reuse, forms, APIs, and telemetry pipelines collect only the minimum PII fields needed for the stated purpose, PII records purged or anonymized on schedule once legal retention windows expire, PII principal access, correction, portability, and deletion requests fulfilled within SLA, external PII processors bound by signed data-processing agreements and cross-border transfer clauses, plain-language privacy notices disclose categories, recipients, retention periods, and DPO contact details, new systems and AI features complete privacy impact assessments before ingesting live PII, and quarterly ISO/IEC 29100 privacy framework and PII principal consent lifecycle review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V87_TABLES = {
    "nist800228_cloud_api_prot": "k_govcon_nist800228_cloud_api_prot_audits",
    "iso27070_vrot_confidential_vm": "k_govcon_iso27070_vrot_confidential_vm_audits",
    "iso29100_pii_consent_privacy": "k_govcon_iso29100_pii_consent_privacy_audits",
}
V87_BUILDERS = {
    "nist800228_cloud_api_prot": "build_v4930_nist800228_cloud_api_prot_audits",
    "iso27070_vrot_confidential_vm": "build_v4940_iso27070_vrot_confidential_vm_audits",
    "iso29100_pii_consent_privacy": "build_v4950_iso29100_pii_consent_privacy_audits",
}
V87_AUDIT_ENDPOINTS = {
    "nist800228_cloud_api_prot": "/api/v1/kcontracts/nist800228-cloud-api-prot-audits",
    "iso27070_vrot_confidential_vm": "/api/v1/kcontracts/iso27070-vrot-confidential-vm-audits",
    "iso29100_pii_consent_privacy": "/api/v1/kcontracts/iso29100-pii-consent-privacy-audits",
}
# (output key, summary key, kind) per register. The v4930-v4950 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V87_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V87_CONTROL_PREFIXES = {
    "nist800228_cloud_api_prot": "CAP-",
    "iso27070_vrot_confidential_vm": "VRT-",
    "iso29100_pii_consent_privacy": "PPR-",
}


def _v87_summary(group, org):
    """Return the auditor summary for one v87 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V87_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4930-v4950 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V87_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v87_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v87_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v87_cloudapi_vrot_privacy_rollups(org_id=None):
    """Live 37.9.0-beta.1 rollups for the caller organization: NIST SP 800-228 Cloud-Native API Protection & Mesh-Gateway Security programs; ISO/IEC 27070 Virtualized Root-of-Trust (vRoT) & Confidential VM Attestation programs; and ISO/IEC 29100 Privacy Framework & PII Principal Consent Lifecycle programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v87_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V87_MILESTONE,
        "cert_pack_tier": "v87",
    }
    blocks = {}
    for group in V87_TABLES:
        summ = _v87_summary(group, org)
        block = {}
        for out_key, src_key, kind in V87_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4930-v4950 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v87_control_counts(summ, V87_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V87_TABLES[group]))
        block["audit_endpoint"] = V87_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V87_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V87_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v87_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V87_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V87_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V87_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V87_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v87_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V87_TABLES
        },
    }
    out["frameworks_added"] = list(V87_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V88_MILESTONE = "38.0.0-beta.1"
V88_FRAMEWORKS_ADDED = [
    "NIST SP 800-204C DevSecOps Primitives & Microservice CI/CD Attestation programs: CI/CD builds execute inside ephemeral single-use isolated runners with zero persistent state, source repositories require cryptographically signed commits, peer review and immutable release tags, every pull request passes deterministic SAST, dependency SCA and secret-leak gates before merge, every container image and artifact ships with signed SLSA build provenance and CycloneDX/SPDX SBOM, cluster admission controllers reject unsigned or unattested container digests at deploy time, Terraform/Helm manifests pass policy-as-code checks in CI with continuous runtime drift detection, CI/CD pipelines authenticate to registries and clouds with short-lived OIDC workload tokens and zero static keys, all build logs, promotion approvals and deployment digests archived to WORM tamper-evident storage, and quarterly NIST SP 800-204C DevSecOps primitives and microservice CI/CD attestation review completed within 90 days and system type checks",
    "ISO/IEC 29134 Privacy Impact Assessment (PIA) Methodology & Governance programs: formal threshold screening defines when new systems or major PII changes trigger a full PIA per ISO/IEC 29134, end-to-end PII collection, storage, transfer, and disposal flows are mapped before system launch, affected PII principals, privacy counsel, and security teams are consulted with findings logged, privacy harms to individuals are scored for likelihood and severity with residual risk thresholds, risk-treatment plans assign named owners, deadlines, and privacy-enhancing controls such as pseudonymization, completed PIA reports receive formal data protection officer and executive sponsor approval before go-live, sanitized PIA executive summaries are published for transparency in line with federal E-Government Act Section 208, PIAs are reviewed annually and re-run whenever processing scope, third-party sharing, or retention changes, and quarterly ISO/IEC 29134 privacy impact assessment methodology and governance review completed within 90 days and system type checks",
    "NIST IR 8441 Hybrid Satellite Network (HSN) & Space Ground-Segment Cybersecurity programs: ground-station telemetry, tracking, and command (TT&C) networks isolated from corporate IT and public WANs per NIST IR 8441, spacecraft uplink command links enforce FIPS-approved authenticated encryption and replay protection, mission payload and telemetry downlinks use end-to-end cryptographic protection across hybrid RF and optical links, ground-segment RF spectrum and GNSS timing feeds continuously monitored for jamming and spoofing, LEO/MEO/GEO hybrid satcom failover paths and terrestrial backhaul cutovers drilled semi-annually, modem, baseband, and antenna controller firmware images require cryptographic signature verification before install, multi-tenant hybrid satcom transponders and virtual beams enforce strict traffic isolation and key separation, space-ground cyber incident response, safe-mode cutover, and key-zeroization playbooks tested annually, and quarterly NIST IR 8441 hybrid satellite network (HSN) and space ground-segment cybersecurity review completed within 90 days and system type checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V88_TABLES = {
    "nist800204c_devsecops_cicd": "k_govcon_nist800204c_devsecops_cicd_audits",
    "iso29134_privacy_impact_pia": "k_govcon_iso29134_privacy_impact_pia_audits",
    "nist8441_hybrid_satellite_hsn": "k_govcon_nist8441_hybrid_satellite_hsn_audits",
}
V88_BUILDERS = {
    "nist800204c_devsecops_cicd": "build_v4970_nist800204c_devsecops_cicd_audits",
    "iso29134_privacy_impact_pia": "build_v4980_iso29134_privacy_impact_pia_audits",
    "nist8441_hybrid_satellite_hsn": "build_v4990_nist8441_hybrid_satellite_hsn_audits",
}
V88_AUDIT_ENDPOINTS = {
    "nist800204c_devsecops_cicd": "/api/v1/kcontracts/nist800204c-devsecops-cicd-audits",
    "iso29134_privacy_impact_pia": "/api/v1/kcontracts/iso29134-privacy-impact-pia-audits",
    "nist8441_hybrid_satellite_hsn": "/api/v1/kcontracts/nist8441-hybrid-satellite-hsn-audits",
}
# (output key, summary key, kind) per register. The v4970-v4990 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V88_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V88_CONTROL_PREFIXES = {
    "nist800204c_devsecops_cicd": "DSO-",
    "iso29134_privacy_impact_pia": "PIA-",
    "nist8441_hybrid_satellite_hsn": "HSN-",
}


def _v88_summary(group, org):
    """Return the auditor summary for one v88 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V88_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v4970-v4990 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V88_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v88_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v88_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v88_devsecops_pia_hsn_rollups(org_id=None):
    """Live 38.0.0-beta.1 rollups for the caller organization: NIST SP 800-204C DevSecOps Primitives & Microservice CI/CD Attestation programs; ISO/IEC 29134 Privacy Impact Assessment (PIA) Methodology & Governance programs; and NIST IR 8441 Hybrid Satellite Network (HSN) & Space Ground-Segment Cybersecurity programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v88_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V88_MILESTONE,
        "cert_pack_tier": "v88",
    }
    blocks = {}
    for group in V88_TABLES:
        summ = _v88_summary(group, org)
        block = {}
        for out_key, src_key, kind in V88_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v4970-v4990 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v88_control_counts(summ, V88_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V88_TABLES[group]))
        block["audit_endpoint"] = V88_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V88_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V88_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v88_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V88_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V88_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V88_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V88_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v88_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V88_TABLES
        },
    }
    out["frameworks_added"] = list(V88_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out



V89_MILESTONE = "38.2.0-beta.1"
V89_FRAMEWORKS_ADDED = [
    "NIST SP 800-175A Cryptographic Standards & Security-Strength Governance programs: all Federal Data-in-Transit and Data-at-Rest Cipher Suites Meet at Least 128-Bit Effective Security Strength, SHA-1 Signatures, 3DES, RC4 and RSA-1024 Keys Fully Retired From Production Endpoints and Archives, cryptographic Modules Operate in FIPS 140-3 Approved Mode With Active CMVP Certificate Tracking, asymmetric Key Sizes and Symmetric Cryptoperiods Match Data Sensitivity and Long-Term Protection Horizons, only NIST-Approved SHA-2/SHA-3 Hashes, HMAC and AEAD Cipher Modes Such as AES-GCM Are Permitted, enterprise Cryptographic Inventory Catalogs Every Algorithm, Library, Key Length and Owner for Rapid Rotation, deterministic Random Bit Sources Use NIST SP 800-90A/B/C Compliant Entropy With Health-Test Logging, annual Cryptographic Transition Reviews Track NIST Deprecation Schedules and PQC Readiness Milestones, and quarterly NIST SP 800-175A Cryptographic Standards and Security-Strength Governance Review Completed Within 90 Days and System Type Checks",
    "ISO/IEC 29151 PII Protection Controls & Data-Processor Safeguards programs: all PII Fields and Datasets Carry Standardized Sensitivity Labels and Handling Rules per ISO/IEC 29151, non-Production Environments Use Synthetic or Masked Datasets and Production Queries Enforce Field Minimization, PII Stores, Backups, and Inter-Service Transfers Use FIPS-Approved Encryption with Isolated Key Management, role-Based Access to PII Enforces Strict Need-to-Know Permissions with Quarterly Entitlement Recertification, read, Export, and Modification Events on PII Records Are Logged with Actor Identity to Tamper-Evident Storage, third-Party PII Processors Operate Under Signed Data-Processing Addenda with Sub-Processor Approval Rules, PII Exceeding Approved Retention Windows Is Purged via Cryptographic Erasure or NIST SP 800-88 Sanitization, PII Breach Triage, Supervisory Notification Timelines, and Principal Notice Workflows Are Drilled Semi-Annually, and quarterly ISO/IEC 29151 PII Protection Controls and Data-Processor Safeguards Review Completed Within 90 Days and System Type Checks",
    "NIST SP 800-155 BIOS Integrity Measurement & Measured-Boot Attestation programs: hardware Core Root of Trust for Measurement (CRTM) Measures BIOS/UEFI Firmware Before Execution per NIST SP 800-155, TPM 2.0 PCR 0 Through PCR 7 Registers and TCG Boot Event Logs Are Recorded on Every Cold Boot, signed TCG Reference Integrity Manifests (RIM) from Hardware Vendors Are Ingested for Baseline Comparison, remote Attestation Verifiers Inspect Signed TPM Quotes Against Approved PCR Golden Baselines Before Network Join, PCIe Option ROMs, NIC Boot Firmware, and Pre-Boot Drivers Are Measured into PCR 2/3 with Allowlists, UEFI Secure Boot PK/KEK/db/dbx Revocation Lists Are Kept Current Across Bare-Metal Fleets, hosts Failing PCR Attestation or Showing Unauthorized BIOS Hash Drift Are Isolated to Remediation VLANs, all TPM Attestation Verdicts, PCR Event Logs, and Firmware Hash Baselines Are Archived to SIEM for Audit, and quarterly NIST SP 800-155 BIOS Integrity Measurement and Measured-Boot Attestation Review Completed Within 90 Days and System Type Checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V89_TABLES = {
    "nist800175a_crypto_strength": "k_govcon_nist800175a_crypto_strength_audits",
    "iso29151_pii_controls": "k_govcon_iso29151_pii_controls_audits",
    "nist800155_bios_integrity_meas": "k_govcon_nist800155_bios_integrity_meas_audits",
}
V89_BUILDERS = {
    "nist800175a_crypto_strength": "build_v5010_nist800175a_crypto_strength_audits",
    "iso29151_pii_controls": "build_v5020_iso29151_pii_controls_audits",
    "nist800155_bios_integrity_meas": "build_v5030_nist800155_bios_integrity_meas_audits",
}
V89_AUDIT_ENDPOINTS = {
    "nist800175a_crypto_strength": "/api/v1/kcontracts/nist800175a-crypto-strength-audits",
    "iso29151_pii_controls": "/api/v1/kcontracts/iso29151-pii-controls-audits",
    "nist800155_bios_integrity_meas": "/api/v1/kcontracts/nist800155-bios-integrity-meas-audits",
}
# (output key, summary key, kind) per register. The v5010-v5030 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V89_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V89_CONTROL_PREFIXES = {
    "nist800175a_crypto_strength": "CSG-",
    "iso29151_pii_controls": "PPC-",
    "nist800155_bios_integrity_meas": "BIM-",
}


def _v89_summary(group, org):
    """Return the auditor summary for one v89 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V89_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v5010-v5030 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V89_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v89_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v89_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v89_crypto_pii_bios_rollups(org_id=None):
    """Live 38.2.0-beta.1 rollups for the caller organization: NIST SP 800-175A Cryptographic Standards & Security-Strength Governance programs; ISO/IEC 29151 PII Protection Controls & Data-Processor Safeguards programs; and NIST SP 800-155 BIOS Integrity Measurement & Measured-Boot Attestation programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts, plus a combined v89_summary."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V89_MILESTONE,
        "cert_pack_tier": "v89",
    }
    blocks = {}
    for group in V89_TABLES:
        summ = _v89_summary(group, org)
        block = {}
        for out_key, src_key, kind in V89_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v5010-v5030 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v89_control_counts(summ, V89_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V89_TABLES[group]))
        block["audit_endpoint"] = V89_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V89_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V89_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v89_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V89_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V89_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V89_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V89_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v89_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V89_TABLES
        },
    }
    out["frameworks_added"] = list(V89_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V90_MILESTONE = "38.3.0-beta.1"
V90_FRAMEWORKS_ADDED = [
    "NIST SP 800-146 Cloud Computing Synopsis & Service-Model Architecture Governance programs: clear Architectural Boundaries Separate SaaS, PaaS and IaaS Tiers With Explicit Customer vs Provider Control Ownership per NIST SP 800-146, public, Private, Community and Hybrid Cloud Deployment Models Enforce Strict Network and Tenant Isolation, iaaS Compute Hosts, Hypervisors and Virtual Switches Follow Hardened Baselines With Zero Cross-Tenant Leakage, paaS Managed Runtimes and Middleware Enforce Strict Tenant Sandboxing and Runtime Patch SLAs, multi-Tenant SaaS Applications Enforce Logical Schema/Key Segregation and Customer-Managed Encryption Options, open APIs, Container Images and Standard Data Export Formats Prevent Proprietary Cloud Lock-In, cloud Provider SLA Availability, Throughput and Incident Response Commitments Are Continuously Measured, hybrid On-Prem to Cloud Burst Workloads Enforce Unified SAML/OIDC Identity Federation and Zero-Trust Egress, and quarterly NIST SP 800-146 Cloud Computing Synopsis and Service-Model Architecture Governance Review Completed Within 90 Days and System Type Checks",
    "ISO/IEC 27011 Telecommunications Infrastructure Security Management programs: telecom OAM Management Planes Are Strictly Isolated from Customer Signaling and User-Traffic Planes per ISO/IEC 27011, interconnect Signaling Gateways Enforce SS7, Diameter, and SIP Anti-Spoofing and Location-Tracking Filters, central Offices, PoPs, and Fiber Vaults Enforce Dual-Factor Physical Entry with Tamper-Evident Access Logs, call Detail Records (CDRs) and Lawful-Intercept Logs Are Encrypted at Rest with Strict Split-Role Access, geo-Redundant Core Routers, Optical Rings, and Power/HVAC Backup Failover Are Tested Semi-Annually, OEM Vendor Maintenance Access into Switching Gear Requires Time-Bound Session Recording and Per-Ticket Approval, inter-Carrier Peering Links Enforce Prefix Filtering, IRR/RPKI Origin Checks, and Strict ACL Baselines, carrier Outage Triage, 911/E911 Priority Restoration, and FCC/CISA Outage Notice Timelines Are Drilled Annually, and quarterly ISO/IEC 27011 Telecommunications Infrastructure Security Management Review Completed Within 90 Days and System Type Checks",
    "NIST SP 800-187 LTE Cellular Core & eNodeB Radio-Access Security programs: LTE UEs and Evolved Packet Core (EPC) Enforce EPS-AKA Mutual USIM Key Verification with Zero 2G/3G Fallback per NIST SP 800-187, all eNodeB S1-MME, S1-U, and X2 Backhaul Links Traverse IKEv2/IPsec Security Gateways with X.509 Device Certs, non-Access Stratum (NAS) and RRC Signaling Enforce 128-EEA2/128-EIA2 AES Encryption and Integrity, Banning EEA0 Null Ciphers, s6a Diameter Signaling Between MME and HSS Runs over TLS/IPsec with Strict Peer Allowlists, RF Spectrum Sensors and RAN Analytics Monitor for Rogue eNodeBs, IMSI Catchers, and Paging-Channel Spoofing, outdoor and Campus eNodeB Enclosures Enforce Tamper Detection, Hardware Secure Boot, and Signed Firmware, s-GW and P-GW Interfaces Enforce GTP-U/GTP-C Source Filtering and Subscriber Traffic Isolation from OAM Networks, inter-Carrier S8/S6a Roaming Links Pass Through Diameter Signaling Firewalls with Quarterly Policy Audits, and quarterly NIST SP 800-187 LTE Cellular Core and eNodeB Radio-Access Security Review Completed Within 90 Days and System Type Checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V90_TABLES = {
    "nist800146_cloud_arch_model": "k_govcon_nist800146_cloud_arch_model_audits",
    "iso27011_telecom_isms": "k_govcon_iso27011_telecom_isms_audits",
    "nist800187_lte_cellular_core": "k_govcon_nist800187_lte_cellular_core_audits",
}
V90_BUILDERS = {
    "nist800146_cloud_arch_model": "build_v5050_nist800146_cloud_arch_model_audits",
    "iso27011_telecom_isms": "build_v5060_iso27011_telecom_isms_audits",
    "nist800187_lte_cellular_core": "build_v5070_nist800187_lte_cellular_core_audits",
}
V90_AUDIT_ENDPOINTS = {
    "nist800146_cloud_arch_model": "/api/v1/kcontracts/nist800146-cloud-arch-model-audits",
    "iso27011_telecom_isms": "/api/v1/kcontracts/iso27011-telecom-isms-audits",
    "nist800187_lte_cellular_core": "/api/v1/kcontracts/nist800187-lte-cellular-core-audits",
}
# (output key, summary key, kind) per register. The v5050-v5070 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V90_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V90_CONTROL_PREFIXES = {
    "nist800146_cloud_arch_model": "CAM-",
    "iso27011_telecom_isms": "TEL-",
    "nist800187_lte_cellular_core": "LTE-",
}


def _v90_summary(group, org):
    """Return the auditor summary for one v90 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V90_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v5050-v5070 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V90_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v90_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v90_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v90_cloudarch_telecom_lte_rollups(org_id=None):
    """Live 38.3.0-beta.1 rollups for the caller organization: NIST SP 800-146 Cloud Computing Synopsis & Service-Model Architecture Governance programs; ISO/IEC 27011 Telecommunications Infrastructure Security Management programs; and NIST SP 800-187 LTE Cellular Core & eNodeB Radio-Access Security programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V90_MILESTONE,
        "cert_pack_tier": "v90",
    }
    blocks = {}
    for group in V90_TABLES:
        summ = _v90_summary(group, org)
        block = {}
        for out_key, src_key, kind in V90_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v5050-v5070 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v90_control_counts(summ, V90_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V90_TABLES[group]))
        block["audit_endpoint"] = V90_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V90_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V90_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v90_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V90_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V90_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V90_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V90_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v90_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V90_TABLES
        },
    }
    out["frameworks_added"] = list(V90_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


V91_MILESTONE = "38.5.0-beta.1"
V91_FRAMEWORKS_ADDED = [
    "NIST SP 800-132 Password-Based Key Derivation (PBKDF2 / Argon2id) & Key-Stretching Governance programs: password-Based Key Derivation Salt Is Random and Carries at Least 128 Bits of Entropy per NIST SP 800-132, pBKDF2 Iteration Count Meets 600,000 for HMAC-SHA-256 or 210,000 for HMAC-SHA-512, or Argon2id/scrypt Uses an Approved Memory-Hard Work Factor, pBKDF Pseudorandom Function Is a FIPS-Approved HMAC-SHA-256 or HMAC-SHA-512, or an Approved Memory-Hard KDF (Argon2id or scrypt), master Key Derivation Is Kept Separate From the Data Protection Key per NIST SP 800-132 Section 5.4, legacy MD5, SHA-1 and Unsalted Password Hashes Are Fully Sunset With Zero Remaining, server-Side Pepper Is Isolated in an HSM or KMS Apart From the Password Hash Store, no Open Password-Based Key Derivation and Key-Stretching Findings Remain Unresolved, kDF Family Is Not a Legacy PBKDF2 With HMAC-SHA-1, and quarterly NIST SP 800-132 Password-Based Key Derivation and Key-Stretching Governance Review Completed Within 90 Days and KDF Family Checks",
    "ISO/IEC 27009 Sector-Specific ISMS Controls & Domain Profile Governance programs: sector-Specific ISMS Extension Has Zero Contradiction With the ISO/IEC 27001 Base Clauses, annex A Additions and Refinements Are Formally Mapped to Sector Threats per ISO/IEC 27009, statement of Applicability Sector Tailoring Is Signed Off by the Executive Sponsor, conflict Check Confirms Zero Conflicts Between Sector-Specific Requirements and ISO/IEC 27001 Core Clauses, sector-Specific Internal Audit Criteria and Competence Requirements Are Active, every Sector Control Is Mapped and Verified (Control Mapping at 100 Percent), no Open Sector-Specific ISMS Profile Findings Remain Unresolved, and quarterly ISO/IEC 27009 Sector-Specific ISMS Profile Review Completed Within 90 Days and Sector Domain Checks",
    "NIST SP 800-133 Cryptographic Key Generation & Seed-Entropy Assurance programs: cryptographic Keys Are Created With an Approved NIST SP 800-90A DRBG Inside the FIPS 140-3 Boundary, dRBG Seed Entropy Meets the 128-Bit Minimum and the 256-Bit Top-Tier Strength per NIST SP 800-133, entropy Source Health Tests and Min-Entropy Are Verified per NIST SP 800-90B, intermediate Key Material and Split-Knowledge Shares Are Zeroized Immediately After Use, key Creation Executes Strictly Inside a Validated FIPS 140-3 Cryptographic Module, single-Purpose Key Usage Is Strictly Enforced and a Signing Key Is Never Reused for Encryption, no Open Cryptographic Key Creation and Seed-Entropy Findings Remain Unresolved and No Software Unseeded PRNG Is Used, and quarterly NIST SP 800-133 Cryptographic Key Creation and Seed-Entropy Review Completed Within 90 Days and Keygen Method Checks",
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V91_TABLES = {
    "nist800132_pbkdf_key_stretch": "k_govcon_nist800132_pbkdf_key_stretch_audits",
    "iso27009_sector_isms_profile": "k_govcon_iso27009_sector_isms_profile_audits",
    "nist800133_crypto_keygen_seed": "k_govcon_nist800133_crypto_keygen_seed_audits",
}
V91_BUILDERS = {
    "nist800132_pbkdf_key_stretch": "build_v5090_nist800132_pbkdf_key_stretch_audits",
    "iso27009_sector_isms_profile": "build_v5100_iso27009_sector_isms_profile_audits",
    "nist800133_crypto_keygen_seed": "build_v5110_nist800133_crypto_keygen_seed_audits",
}
V91_AUDIT_ENDPOINTS = {
    "nist800132_pbkdf_key_stretch": "/api/v1/kcontracts/nist800132-pbkdf-key-stretch-audits",
    "iso27009_sector_isms_profile": "/api/v1/kcontracts/iso27009-sector-isms-profile-audits",
    "nist800133_crypto_keygen_seed": "/api/v1/kcontracts/nist800133-crypto-keygen-seed-audits",
}
# (output key, summary key, kind) per register. The v5090-v5110 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V91_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V91_CONTROL_PREFIXES = {
    "nist800132_pbkdf_key_stretch": "PKS-",
    "iso27009_sector_isms_profile": "SCP-",
    "nist800133_crypto_keygen_seed": "CKS-",
}


def _v91_summary(group, org):
    """Return the auditor summary for one v91 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V91_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v5090-v5110 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V91_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v91_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v91_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v91_pbkdf_sectorisms_keygen_rollups(org_id=None):
    """Live 38.5.0-beta.1 rollups for the caller organization: NIST SP 800-132 Password-Based Key Derivation (PBKDF2 / Argon2id) & Key-Stretching Governance programs; ISO/IEC 27009 Sector-Specific ISMS Controls & Domain Profile Governance programs; and NIST SP 800-133 Cryptographic Key Generation & Seed-Entropy Assurance programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V91_MILESTONE,
        "cert_pack_tier": "v91",
    }
    blocks = {}
    for group in V91_TABLES:
        summ = _v91_summary(group, org)
        block = {}
        for out_key, src_key, kind in V91_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v5090-v5110 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v91_control_counts(summ, V91_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V91_TABLES[group]))
        block["audit_endpoint"] = V91_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V91_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V91_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v91_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V91_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V91_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V91_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V91_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v91_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V91_TABLES
        },
    }
    out["frameworks_added"] = list(V91_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out



V92_MILESTONE = "38.5.0-beta.1"
V92_FRAMEWORKS_ADDED = [
    'NIST SP 800-135 Protocol-Specific Key Derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) Governance programs: protocol Key Derivation Uses a FIPS-Approved SHA-256, SHA-384 or SHA-512 PRF or Hash With Zero MD5 or SHA-1, tLS Enforces RFC 7627 Extended Master Secret or TLS 1.3 Handshake Transcript Binding, iKEv2 Enforces Diffie-Hellman Perfect Forward Secrecy and the SKEYSEED Rekey Schedule, sSH Session Key Derivation Is Restricted to SHA-256 or SHA-512 Key Exchange, sNMPv3 USM Key Localization Is Restricted to SHA-256 and AES-128 or Stronger With Zero MD5 or DES, distinct Encryption, MAC and IV Keys Are Derived per Direction With Zero Cross-Protocol Reuse, no Open Protocol-Specific Key Derivation Findings Remain Unresolved, protocol Family Is Not a Legacy TLS 1.0 MD5 and SHA-1 PRF, and quarterly NIST SP 800-135 Protocol-Specific Key Derivation Governance Review Completed Within 90 Days and Protocol Family Checks',
    'ISO/IEC 27010 Inter-Sector & Inter-Organizational Information Sharing Security programs: traffic Light Protocol TLP:RED, TLP:AMBER and TLP:GREEN Handling Rules Enforced on All Shared Artifacts, bilateral or Multilateral Information Sharing Agreement or NDA Signed and Current, participant Identity Vetting and Revocable Trust-Circle Membership Active, end-to-End Encrypted Transport and Signed Payload Integrity Enforced, pII and CUI Redaction and Source-Anonymization Check Passed Before External Release, cross-Sector Incident Notification and Escalation SLA Verified, no Open Inter-Organizational Information Sharing Findings Remain Unresolved, and quarterly ISO/IEC 27010 Inter-Organizational Information Sharing Review Completed Within 90 Days and Sharing Community Checks',
    'NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes programs: approved One-Step or Two-Step (Extract-Then-Expand) Key-Derivation Method Selected for the Key-Establishment Scheme, approved Hash, HMAC or KMAC Pseudorandom Function Used by the Key-Derivation Method, salt, FixedInfo and Context Binding Applied to the Derived Keying Material, extracted Shared Secret and Expanded Keying-Material Length Match the Required Output, derived Keys Separated by Purpose and Not Reused Across Key-Establishment Contexts, deprecated or Unapproved Key-Derivation Constructions Retired, no Open Key-Establishment Key-Derivation Findings Remain Unresolved, and quarterly NIST SP 800-56C Key-Derivation Review Completed Within 90 Days and Establishment Scheme Checks',
]
# Each register is read through its own fixed auditor builder (no table names built at runtime). A register that is
# not provisioned yet counts as zero and is never created here.
V92_TABLES = {
    "nist800135_protocol_kdf": "k_govcon_nist800135_protocol_kdf_audits",
    "iso27010_interorg_sharing": "k_govcon_iso27010_interorg_sharing_audits",
    "nist80056c_key_establishment_kdf": "k_govcon_nist80056c_key_establishment_kdf_audits",
}
V92_BUILDERS = {
    "nist800135_protocol_kdf": "build_v5130_nist800135_protocol_kdf_audits",
    "iso27010_interorg_sharing": "build_v5140_iso27010_interorg_sharing_audits",
    "nist80056c_key_establishment_kdf": "build_v5150_nist80056c_key_establishment_kdf_audits",
}
V92_AUDIT_ENDPOINTS = {
    "nist800135_protocol_kdf": "/api/v1/kcontracts/nist800135-protocol-kdf-audits",
    "iso27010_interorg_sharing": "/api/v1/kcontracts/iso27010-interorg-sharing-audits",
    "nist80056c_key_establishment_kdf": "/api/v1/kcontracts/nist80056c-key-establishment-kdf-audits",
}
# (output key, summary key, kind) per register. The v5130-v5150 auditors report total / compliant / at_risk /
# non_compliant, portfolio_value_usd, at_risk_or_non_compliant_value_usd and readiness_pct, plus a per-control rollup.
V92_FIELDS = (
    ("total_records", "total", "int"),
    ("compliant_count", "compliant", "int"),
    ("at_risk_count", "at_risk", "int"),
    ("non_compliant_count", "non_compliant", "int"),
    ("portfolio_value_usd", "portfolio_value_usd", "usd"),
    ("at_risk_value_usd", "at_risk_or_non_compliant_value_usd", "usd"),
    ("readiness_pct", "readiness_pct", "pct"),
)
V92_CONTROL_PREFIXES = {
    "nist800135_protocol_kdf": "PKD-",
    "iso27010_interorg_sharing": "IOS-",
    "nist80056c_key_establishment_kdf": "KES-",
}


def _v92_summary(group, org):
    """Return the auditor summary for one v92 register scoped to the caller organization, or {} when unavailable."""
    if not _v31_org_ok(org):
        return {}
    try:
        if not _table_present(V92_TABLES[group]):
            return {}
        from . import kcontracts as kc_mod
        # The v5130-v5150 builders take the session first; None reads through the shared query helper.
        rep = getattr(kc_mod, V92_BUILDERS[group])(None, org_id=org) or {}
        return rep.get("summary") or {}
    except Exception:
        return {}


def _v92_control_counts(summ, prefix):
    """Return {control: {failing_count, at_risk_count}} for the auditor per-control rollup (fixed prefix filter)."""
    out = {}
    rollup = summ.get("control_rollup") if isinstance(summ, dict) else None
    if not isinstance(rollup, list):
        return out
    for item in rollup:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("control") or "")
        if not cid.startswith(prefix):
            continue
        out[cid] = {
            "failing_count": _v30_int(item, "failing_count"),
            "at_risk_count": _v30_int(item, "at_risk_count"),
        }
    return out


def _v92_status(total, readiness):
    if total == 0:
        return "empty"
    if readiness >= 80:
        return "green"
    if readiness >= 50:
        return "amber"
    return "red"


def v92_protokdf_interorg_keyestab_rollups(org_id=None):
    """Live 38.5.0-beta.1 rollups for the caller organization: NIST SP 800-135 Protocol-Specific Key Derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) Governance programs; ISO/IEC 27010 Inter-Sector & Inter-Organizational Information Sharing Security programs; and NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes programs, each with status counts, portfolio value, at-risk value, readiness and per-control failing and at-risk counts."""
    org = _v21_org_int(org_id)
    out = {
        "signed_landmark_version": V92_MILESTONE,
        "cert_pack_tier": "v92",
    }
    blocks = {}
    for group in V92_TABLES:
        summ = _v92_summary(group, org)
        block = {}
        for out_key, src_key, kind in V92_FIELDS:
            if kind == "int":
                block[out_key] = _v30_int(summ, src_key)
            elif kind == "usd":
                block[out_key] = _v30_usd(summ, src_key)
            else:
                # The v5130-v5150 auditors report 0.0 readiness for an empty register.
                block[out_key] = _v30_pct(summ, src_key) if summ else 0.0
        block["control_counts"] = _v92_control_counts(summ, V92_CONTROL_PREFIXES[group])
        block["register_present"] = bool(_v31_org_ok(org) and _table_present(V92_TABLES[group]))
        block["audit_endpoint"] = V92_AUDIT_ENDPOINTS[group]
        blocks[group] = block
        out[group] = block
    total = sum(blocks[g]["total_records"] for g in V92_TABLES)
    compliant = sum(blocks[g]["compliant_count"] for g in V92_TABLES)
    readiness = round(compliant * 100.0 / total, 1) if total else 0.0
    out["v92_summary"] = {
        "total_records": total,
        "compliant_records": compliant,
        "at_risk_records": sum(blocks[g]["at_risk_count"] for g in V92_TABLES),
        "non_compliant_records": sum(blocks[g]["non_compliant_count"] for g in V92_TABLES),
        "total_portfolio_usd": round(sum(blocks[g]["portfolio_value_usd"] for g in V92_TABLES), 2),
        "at_risk_or_non_compliant_usd": round(sum(blocks[g]["at_risk_value_usd"] for g in V92_TABLES), 2),
        "combined_readiness_pct": readiness,
        "status": _v92_status(total, readiness),
        "domains": {
            g: {
                "total_records": blocks[g]["total_records"],
                "compliant_count": blocks[g]["compliant_count"],
                "at_risk_count": blocks[g]["at_risk_count"],
                "non_compliant_count": blocks[g]["non_compliant_count"],
                "portfolio_usd": blocks[g]["portfolio_value_usd"],
                "at_risk_usd": blocks[g]["at_risk_value_usd"],
                "readiness_pct": blocks[g]["readiness_pct"],
            }
            for g in V92_TABLES
        },
    }
    out["frameworks_added"] = list(V92_FRAMEWORKS_ADDED)
    out["org_id"] = org if _v31_org_ok(org) else None
    return out


def build_enterprise_certification_pack(org_label=None, org_id=None):
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()
    label = " ".join(str(org_label or "").split())[:120] or DEFAULT_ORG_LABEL
    pillars = [
        pillar_financial(today),
        pillar_property(today),
        pillar_small_business(today),
        pillar_capture(today),
        pillar_cyber(today),
        pillar_network(today),
        pillar_resilience(today),
    ]
    suite = govcon_suite_metrics(today)
    _fold_suite_into_pillars(pillars, suite)
    milestone = milestone_suite_metrics(today)
    _fold_milestone_into_pillars(pillars, milestone)
    v5 = v5_milestone_metrics()
    v6 = v6_milestone_metrics()
    v7 = v7_milestone_metrics(today)
    v8 = v8_milestone_metrics()
    v9 = v9_regulated_enterprise_rollups()
    v10 = v10_global_sector_rollups()
    v11 = v11_defense_supply_privacy_rollups()
    v12 = v12_critical_infra_finance_zt_rollups()
    v13 = v13_resilience_finops_ai_rollups()
    v14 = v14_enterprise_governance_rollups()
    v15 = v15_enterprise_assurance_rollups()
    v16 = v16_modern_cloud_zt_ot_api_rollups()
    v17 = v17_workforce_endpoint_nhi_rollups()
    v18 = v18_sovereign_cloud_resilience_cscrm_rollups()
    v19 = v19_regulated_compliance_assurance_rollups(org_id)
    v20 = v20_defense_icfr_privacy_ot_rollups(org_id)
    v21 = v21_zta_ssdf_sec_rollups(org_id)
    v22 = v22_kev_pqc_finops_cscrm_rollups(org_id)
    v23 = v23_shipley_dcaa_ma_ai_rollups(org_id)
    v24 = v24_subcontracting_cpars_evms_nispom_rollups(org_id)
    v25 = v25_export_wage_gfp_sourcing_rollups(org_id)
    v26 = v26_oci_cas_tina_closeout_rollups(org_id)
    v27 = v27_ip_ethics_ctip_rollups(org_id)
    v28 = v28_sam_far31_wawf_protest_lof_rollups(org_id)
    v29 = v29_los_cpsr_estimating_gsa_sec889_rollups(org_id)
    v30 = v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups(org_id)
    v31 = v31_samgov_sbom_sca_itar_rollups(org_id)
    v32 = v32_capture_protest_evm_rollups(org_id)
    v33 = v33_accessibility_sox_sanctions_rollups(org_id)
    v34 = v34_hipaa_sec889_labor_rollups(org_id)
    v35 = v35_gsa_aviation_maritime_rollups(org_id)
    v36 = v36_energy_medtech_transport_rollups(org_id)
    v37 = v37_payments_privacy_ai_rollups(org_id)
    v38 = v38_justice_fti_nydfs_rollups(org_id)
    v39 = v39_sec_nis2_sbom_rollups(org_id)
    v40 = v40_privacy_isms_sled_rollups(org_id)
    v41 = v41_hitrust_srg_ffiec_rollups(org_id)
    v42 = v42_cmmc_l3_cms_baa_taa_rollups(org_id)
    v43 = v43_soc1_nrc_fcc_rollups(org_id)
    v44 = v44_sec_naic_iso_rollups(org_id)
    v45 = v45_sovereign_cisa_cloud_rollups(org_id)
    v46 = v46_ccm_cis_fips_rollups(org_id)
    v47 = v47_ai_globalbank_itsm_rollups(org_id)
    v48 = v48_asvs_ics_opsres_rollups(org_id)
    v49 = v49_itad_circia_globalprivacy_rollups(org_id)
    v50 = v50_pcissf_csms_samm_rollups(org_id)
    v51 = v51_storage_scuba_k8s_rollups(org_id)
    v52 = v52_logging_ics_zt_rollups(org_id)
    v53 = v53_llm_workforce_pentest_rollups(org_id)
    v54 = v54_iscm_continuity_patch_rollups(org_id)
    v55 = v55_physical_mdm_firmware_rollups(org_id)
    v56 = v56_tls_forensics_keymgmt_rollups(org_id)
    v57 = v57_cti_cui_mesh_rollups(org_id)
    v58 = v58_dnssec_piv_bgp_rollups(org_id)
    v59 = v59_sanitization_fde_config_rollups(org_id)
    v60 = v60_ndr_pam_slsa_rollups(org_id)
    v61 = v61_vpn_ipsec_entropy_rollups(org_id)
    v62 = v62_nac_fw_iot_rollups(org_id)
    v63 = v63_srv_mobile_bmc_rollups(org_id)
    v64 = v64_ir_virt_edr_rollups(org_id)
    v65 = v65_training_dlp_telework_rollups(org_id)
    v66 = v66_tprm_restoration_db_rollups(org_id)
    v67 = v67_apigw_cloudiam_resilience_rollups(org_id)
    v68 = v68_crypto_pii_scap_rollups(org_id)
    v69 = v69_risk_hva_sdlc_rollups(org_id)
    v70 = v70_rmf_assessment_isa_rollups(org_id)
    v71 = v71_exit_ipv6_boardgov_rollups(org_id)
    v72 = v72_seg_paw_arb_rollups(org_id)
    v73 = v73_allowlist_piv_rf_rollups(org_id)
    v74 = v74_ztna_waf_redaction_rollups(org_id)
    v75 = v75_voip_pacs_forensics_rollups(org_id)
    v76 = v76_piv_ra_facility_peripheral_rollups(org_id)
    v77 = v77_metrics_ial_fal_rollups(org_id)
    v78 = v78_ssp_ttx_hipaa_rollups(org_id)
    v79 = v79_crypto_cloud_windows_rollups(org_id)
    v80 = v80_ckms_ipv6_energy_rollups(org_id)
    v81 = v81_email_pqc_evidence_rollups(org_id)
    v82 = v82_abac_erm_privacy_rollups(org_id)
    v83 = v83_hpc_pqc_incident_rollups(org_id)
    v84 = v84_idps_senl_macos_rollups(org_id)
    v85 = v85_rfid_esi_policy_rollups(org_id)
    v86 = v86_threat_siem_5g_rollups(org_id)
    v87 = v87_cloudapi_vrot_privacy_rollups(org_id)
    v88 = v88_devsecops_pia_hsn_rollups(org_id)
    v89 = v89_crypto_pii_bios_rollups(org_id)
    v90 = v90_cloudarch_telecom_lte_rollups(org_id)
    v91 = v91_pbkdf_sectorisms_keygen_rollups(org_id)
    v92 = v92_protokdf_interorg_keyestab_rollups(org_id)
    milestone.update({
        "v5_milestone": V5_MILESTONE,
        "finops_cloud_accounts": v5["finops_cloud_accounts"],
        "finops_budget_records": v5["finops_budget_records"],
        "finops_idle_waste_savings_usd": v5["finops_idle_waste_savings_usd"],
        "ai_governance_systems": v5["ai_governance_systems"],
        "ai_high_risk_systems": v5["ai_high_risk_systems"],
        "ai_shadow_ai_systems": v5["ai_shadow_ai_systems"],
        "privacy_data_systems": v5["privacy_data_systems"],
        "privacy_gaps": v5["privacy_gaps"],
        "bcp_coop_plans": v5["bcp_coop_plans"],
        "bcp_coop_gaps": v5["bcp_coop_gaps"],
        "network_posture_domains": v5["network_posture_domains"],
        "server_posture_pillars": v5["server_posture_pillars"],
        "combined_posture_domains_and_pillars": v5["combined_posture_domains_and_pillars"],
    })
    pillars.append(pillar_governance(pillars))
    wsum = sum(p["weight"] for p in pillars) or 1.0
    score = _clamp(sum(p["score"] * p["weight"] for p in pillars) / wsum)
    blockers = []
    for p in pillars:
        for b in p["blockers"]:
            blockers.append({"pillar": p["name"], "detail": b})
        if p["status"] == "critical_blocker" and not p["blockers"]:
            blockers.append({"pillar": p["name"], "detail": f"Pillar score {p['score']} is below 60"})
    actions = []
    for p in sorted(pillars, key=lambda x: x["score"]):
        if p["status"] == "certified_ready":
            continue
        detail = (p["blockers"] + p["issues"] + ["Collect evidence for this pillar"])[0]
        actions.append({"pillar": p["name"], "priority": "P1" if p["status"] == "critical_blocker" else "P2", "action": detail})
    if not actions:
        actions.append({"pillar": "All pillars", "priority": "P3",
                        "action": "Maintain continuous monitoring and refresh evidence before the next board review"})
    counts = {s: sum(1 for p in pillars if p["status"] == s) for s in ("certified_ready", "remediation_required", "critical_blocker")}
    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "release_milestone": RELEASE_MILESTONE,
        "suite_milestone": SUITE_MILESTONE,
        "refresh_milestone": REFRESH_MILESTONE,
        "v5_milestone": V5_MILESTONE,
        "v6_milestone": V6_MILESTONE,
        "v7_milestone": V7_MILESTONE,
        "v8_milestone": V8_MILESTONE,
        "v9_milestone": V9_MILESTONE,
        "v10_milestone": V10_MILESTONE,
        "v11_milestone": V11_MILESTONE,
        "v12_milestone": V12_MILESTONE,
        "v13_milestone": V13_MILESTONE,
        "v14_milestone": V14_MILESTONE,
        "v15_milestone": V15_MILESTONE,
        "v16_milestone": V16_MILESTONE,
        "v17_milestone": V17_MILESTONE,
        "v18_milestone": V18_MILESTONE,
        "v19_milestone": V19_MILESTONE,
        "v20_milestone": V20_MILESTONE,
        "v21_milestone": V21_MILESTONE,
        "v22_milestone": V22_MILESTONE,
        "v23_milestone": V23_MILESTONE,
        "v24_milestone": V24_MILESTONE,
        "v25_milestone": V25_MILESTONE,
        "v26_milestone": V26_MILESTONE,
        "v27_milestone": V27_MILESTONE,
        "v28_milestone": V28_MILESTONE,
        "v29_milestone": V29_MILESTONE,
        "v30_milestone": V30_MILESTONE,
        "v31_milestone": V31_MILESTONE,
        "v32_milestone": V32_MILESTONE,
        "v33_milestone": V33_MILESTONE,
        "v34_milestone": V34_MILESTONE,
        "v35_milestone": V35_MILESTONE,
        "v36_milestone": V36_MILESTONE,
        "v37_milestone": V37_MILESTONE,
        "v38_milestone": V38_MILESTONE,
        "v39_milestone": V39_MILESTONE,
        "v40_milestone": V40_MILESTONE,
        "v41_milestone": V41_MILESTONE,
        "v42_milestone": V42_MILESTONE,
        "v43_milestone": V43_MILESTONE,
        "v44_milestone": V44_MILESTONE,
        "v45_milestone": V45_MILESTONE,
        "v46_milestone": V46_MILESTONE,
        "v47_milestone": V47_MILESTONE,
        "v48_milestone": V48_MILESTONE,
        "v49_milestone": V49_MILESTONE,
        "v50_milestone": V50_MILESTONE,
        "v51_milestone": V51_MILESTONE,
        "v52_milestone": V52_MILESTONE,
        "v53_milestone": V53_MILESTONE,
        "v54_milestone": V54_MILESTONE,
        "v55_milestone": V55_MILESTONE,
        "v56_milestone": V56_MILESTONE,
        "v57_milestone": V57_MILESTONE,
        "v58_milestone": V58_MILESTONE,
        "v59_milestone": V59_MILESTONE,
        "v60_milestone": V60_MILESTONE,
        "v61_milestone": V61_MILESTONE,
        "v62_milestone": V62_MILESTONE,
        "v63_milestone": V63_MILESTONE,
        "v64_milestone": V64_MILESTONE,
        "v65_milestone": V65_MILESTONE,
        "v66_milestone": V66_MILESTONE,
        "v67_milestone": V67_MILESTONE,
        "v68_milestone": V68_MILESTONE,
        "v69_milestone": V69_MILESTONE,
        "v70_milestone": V70_MILESTONE,
        "v71_milestone": V71_MILESTONE,
        "v72_milestone": V72_MILESTONE,
        "v73_milestone": V73_MILESTONE,
        "v74_milestone": V74_MILESTONE,
        "v75_milestone": V75_MILESTONE,
        "v76_milestone": V76_MILESTONE,
        "v77_milestone": V77_MILESTONE,
        "v78_milestone": V78_MILESTONE,
        "v79_milestone": V79_MILESTONE,
        "v80_milestone": V80_MILESTONE,
        "v81_milestone": V81_MILESTONE,
        "v82_milestone": V82_MILESTONE,
        "v83_milestone": V83_MILESTONE,
        "v84_milestone": V84_MILESTONE,
        "v85_milestone": V85_MILESTONE,
        "v86_milestone": V86_MILESTONE,
        "v87_milestone": V87_MILESTONE,
        "v88_milestone": V88_MILESTONE,
        "v89_milestone": V89_MILESTONE,
        "v90_milestone": V90_MILESTONE,
        "v91_milestone": V91_MILESTONE,
        "v92_milestone": V92_MILESTONE,
        "cert_pack_version": CERT_PACK_VERSION,
        "org_label": label,
        "certification_score": score,
        "grade": _grade(score),
        "certification_tier": _tier(score),
        "summary": {
            "pillars_total": len(pillars),
            "certified_ready": counts["certified_ready"],
            "remediation_required": counts["remediation_required"],
            "critical_blocker": counts["critical_blocker"],
            "evidence_total": sum(p["evidence_count"] for p in pillars),
            "blockers_total": len(blockers),
            "attestation_endpoints": len(ATTESTATION_MANIFEST),
            "govcon_suite_records": suite["records_total"],
            "govcon_suite_gaps": suite["gaps_total"],
        },
        "pillars": pillars,
        "attestation_manifest": ATTESTATION_MANIFEST,
        "govcon_suite_metrics": suite,
        "milestone_suite_metrics": milestone,
        "v5_milestone_metrics": v5,
        "v6_milestone_metrics": v6,
        "v7_milestone_metrics": v7,
        "v8_milestone_metrics": v8,
        "v9_regulated_enterprise_rollups": v9,
        "v10_global_sector_rollups": v10,
        "v11_defense_supply_privacy_rollups": v11,
        "v12_critical_infra_finance_zt_rollups": v12,
        "total_v12_audited_records": v12["total_v12_audited_records"],
        "v12_auditors_populated": v12["v12_auditors_populated"],
        "v13_resilience_finops_ai_rollups": v13,
        "total_v13_tracked_records": v13["total_v13_tracked_records"],
        "v14_enterprise_governance_rollups": v14,
        "total_v14_tracked_records": v14["total_v14_tracked_records"],
        "v15_enterprise_assurance_rollups": v15,
        "total_v15_tracked_records": v15["total_v15_tracked_records"],
        "v16_modern_cloud_zt_ot_api_rollups": v16,
        "total_v16_tracked_records": v16["total_v16_tracked_records"],
        "v17_workforce_endpoint_nhi_rollups": v17,
        "total_v17_tracked_records": v17["total_v17_tracked_records"],
        "v18_sovereign_cloud_resilience_cscrm_rollups": v18,
        "total_v18_tracked_records": v18["total_v18_tracked_records"],
        "v19_regulated_compliance_assurance_rollups": v19,
        "total_v19_tracked_records": v19["total_tracked_records"],
        "v20_defense_icfr_privacy_ot_rollups": v20,
        "total_v20_tracked_records": v20["total_tracked_records"],
        "v21_zta_ssdf_sec_rollups": v21,
        "total_v21_records": v21["total_v21_records"],
        "v22_kev_pqc_finops_cscrm_rollups": v22,
        "total_v22_records": v22["total_v22_records"],
        "v23_shipley_dcaa_ma_ai_rollups": v23,
        "v24_subcontracting_cpars_evms_nispom_rollups": v24,
        "v25_export_wage_gfp_sourcing_rollups": v25,
        "v26_oci_cas_tina_closeout_rollups": v26,
        "v27_ip_ethics_ctip_rollups": v27,
        "v28_sam_far31_wawf_protest_lof_rollups": v28,
        "v29_los_cpsr_estimating_gsa_sec889_rollups": v29,
        "v30_federal_feeds_mmas_cmmc2_fedramp20x_rollups": v30,
        "v31_samgov_sbom_sca_itar_rollups": v31,
        "v32_capture_protest_evm_rollups": v32,
        "v33_accessibility_sox_sanctions_rollups": v33,
        "v34_hipaa_sec889_labor_rollups": v34,
        "v35_gsa_aviation_maritime_rollups": v35,
        "v36_energy_medtech_transport_rollups": v36,
        "v37_payments_privacy_ai_rollups": v37,
        "v38_justice_fti_nydfs_rollups": v38,
        "v39_sec_nis2_sbom_rollups": v39,
        "v40_privacy_isms_sled_rollups": v40,
        "v41_hitrust_srg_ffiec_rollups": v41,
        "v42_cmmc_l3_cms_baa_taa_rollups": v42,
        "v43_soc1_nrc_fcc_rollups": v43,
        "v44_sec_naic_iso_rollups": v44,
        "v45_sovereign_cisa_cloud_rollups": v45,
        "v46_ccm_cis_fips_rollups": v46,
        "v47_ai_globalbank_itsm_rollups": v47,
        "v48_asvs_ics_opsres_rollups": v48,
        "v49_itad_circia_globalprivacy_rollups": v49,
        "v50_pcissf_csms_samm_rollups": v50,
        "v51_storage_scuba_k8s_rollups": v51,
        "v52_logging_ics_zt_rollups": v52,
        "v53_llm_workforce_pentest_rollups": v53,
        "v54_iscm_continuity_patch_rollups": v54,
        "v55_physical_mdm_firmware_rollups": v55,
        "v56_tls_forensics_keymgmt_rollups": v56,
        "v57_cti_cui_mesh_rollups": v57,
        "v58_dnssec_piv_bgp_rollups": v58,
        "v59_sanitization_fde_config_rollups": v59,
        "v60_ndr_pam_slsa_rollups": v60,
        "v61_vpn_ipsec_entropy_rollups": v61,
        "v62_nac_fw_iot_rollups": v62,
        "v63_srv_mobile_bmc_rollups": v63,
        "v64_ir_virt_edr_rollups": v64,
        "v65_training_dlp_telework_rollups": v65,
        "v66_tprm_restoration_db_rollups": v66,
        "v67_apigw_cloudiam_resilience_rollups": v67,
        "v68_crypto_pii_scap_rollups": v68,
        "v69_risk_hva_sdlc_rollups": v69,
        "v70_rmf_assessment_isa_rollups": v70,
        "v71_exit_ipv6_boardgov_rollups": v71,
        "v72_seg_paw_arb_rollups": v72,
        "v73_allowlist_piv_rf_rollups": v73,
        "v74_ztna_waf_redaction_rollups": v74,
        "v75_voip_pacs_forensics_rollups": v75,
        "v76_piv_ra_facility_peripheral_rollups": v76,
        "v77_metrics_ial_fal_rollups": v77,
        "v78_ssp_ttx_hipaa_rollups": v78,
        "v79_crypto_cloud_windows_rollups": v79,
        "v80_ckms_ipv6_energy_rollups": v80,
        "v81_email_pqc_evidence_rollups": v81,
        "v82_abac_erm_privacy_rollups": v82,
        "v83_hpc_pqc_incident_rollups": v83,
        "v84_idps_senl_macos_rollups": v84,
        "v85_rfid_esi_policy_rollups": v85,
        "v86_threat_siem_5g_rollups": v86,
        "v87_cloudapi_vrot_privacy_rollups": v87,
        "v88_devsecops_pia_hsn_rollups": v88,
        "v89_crypto_pii_bios_rollups": v89,
        "v90_cloudarch_telecom_lte_rollups": v90,
        "v91_pbkdf_sectorisms_keygen_rollups": v91,
        "v92_protokdf_interorg_keyestab_rollups": v92,
        "v8_summary": {
            "v8_milestone": V8_MILESTONE,
            "cert_pack_version": "v8",
            "governance_pillars": [d["domain"] for d in v8["domains"]],
            "governance_records_total": v8["governance_records_total"],
            "governance_gaps_total": v8["governance_gaps_total"],
            "section508_vpat_products": v8["section508_vpat_products"],
            "section508_vpat_gaps": v8["section508_vpat_gaps"],
            "gsa_prc_pricing_schedules": v8["gsa_prc_pricing_schedules"],
            "gsa_prc_gaps": v8["gsa_prc_gaps"],
            "nara_foia_record_schedules": v8["nara_foia_record_schedules"],
            "nara_foia_gaps": v8["nara_foia_gaps"],
            "cloud_exit_portability_table_present": v8["cloud_exit_portability_table_present"],
            "cloud_exit_portability_plans": v8["cloud_exit_portability_plans"],
            "cloud_exit_portability_gaps": v8["cloud_exit_portability_gaps"],
            "network_posture_domains": v8["network_posture_domains"],
            "server_posture_pillars": v8["server_posture_pillars"],
            "combined_posture_domains_and_pillars": v8["combined_posture_domains_and_pillars"],
            "attestation_endpoints": len(ATTESTATION_MANIFEST),
        },
        "v7_summary": {
            "v7_milestone": V7_MILESTONE,
            "cert_pack_version": "v7",
            "governance_pillars": [d["domain"] for d in v7["domains"]],
            "governance_records_total": v7["governance_records_total"],
            "governance_gaps_total": v7["governance_gaps_total"],
            "governance_endpoints_in_catalog": v7["governance_endpoints_in_catalog"],
            "network_posture_domains": v7["network_posture_domains"],
            "server_posture_pillars": v7["server_posture_pillars"],
            "combined_posture_domains_and_pillars": v7["combined_posture_domains_and_pillars"],
            "attestation_endpoints": len(ATTESTATION_MANIFEST),
        },
        "v6_summary": {
            "v6_milestone": V6_MILESTONE,
            "cert_pack_version": CERT_PACK_VERSION,
            "governance_pillars": [d["domain"] for d in v6["domains"]],
            "governance_records_total": v6["governance_records_total"],
            "governance_gaps_total": v6["governance_gaps_total"],
            "governance_endpoints_in_catalog": v6["governance_endpoints_in_catalog"],
            "network_posture_domains": v6["network_posture_domains"],
            "server_posture_pillars": v6["server_posture_pillars"],
            "combined_posture_domains_and_pillars": v6["combined_posture_domains_and_pillars"],
            "attestation_endpoints": len(ATTESTATION_MANIFEST),
        },
        "frameworks": FRAMEWORKS,
        "blockers": blockers,
        "executive_next_actions": actions,
    }


def _md(v):
    return str(v).replace("|", "/").replace("\n", " ")


def render_certification_pack_markdown(rep):
    s = rep["summary"]
    lines = [
        f"# MMIT {rep['release_milestone']} Enterprise & GovCon Certification Pack",
        "",
        f"**Organization:** {_md(rep['org_label'])}  ",
        f"**Generated:** {rep['generated_at']}  ",
        f"**Certification Score:** {rep['certification_score']}/100 (Grade {rep['grade']})  ",
        f"**Certification Tier:** {rep['certification_tier']}  ",
        f"**Enterprise Suite Milestone:** {rep.get('suite_milestone', SUITE_MILESTONE)} ({len(rep['attestation_manifest'])} attestation endpoints)  ",
        f"**Certification Pack Refresh:** {rep.get('refresh_milestone', REFRESH_MILESTONE)}  ",
        f"**Certification Pack v5 Milestone:** {rep.get('v5_milestone', V5_MILESTONE)} ({len(rep['attestation_manifest'])} attestation endpoints)  ",
        f"**Certification Pack v6 Milestone:** {rep.get('v6_milestone', V6_MILESTONE)} ({len(rep['attestation_manifest'])} attestation endpoints)  ",
        f"**Certification Pack v7 Milestone:** {rep.get('v7_milestone', V7_MILESTONE)} ({len(rep['attestation_manifest'])} attestation endpoints)  ",
        f"**Certification Pack v8 Milestone:** {rep.get('v8_milestone', V8_MILESTONE)} (Ed25519-Signed Milestone 9.5.0-beta.1)",
        f"**Certification Pack v9 Milestone:** {rep.get('v9_milestone', V9_MILESTONE)} (Ed25519-Signed Milestone 12.0.0-beta.1)",
        f"**Certification Pack v10 Milestone:** {rep.get('v10_milestone', V10_MILESTONE)} (Ed25519-Signed Milestone 13.0.0-beta.1, 300+ Combined Posture Domains & Pillars)",
        f"**Certification Pack v11 Milestone:** {rep.get('v11_milestone', V11_MILESTONE)} (Ed25519-Signed Milestone 14.0.0-beta.1, 340+ Combined Posture Domains & Pillars)",
        f"**Certification Pack v12 Milestone:** {rep.get('v12_milestone', V12_MILESTONE)} (Ed25519-Signed Milestone 15.0.0-beta.1, 365+ Combined Posture Domains & Pillars)",
        f"**Certification Pack v13 Milestone:** {rep.get('v13_milestone', V13_MILESTONE)} (Ed25519-Signed Milestone 15.5.0-beta.1, 400 Combined Posture Domains & Pillars: 300 Server + 100 Network)",
        f"**Certification Pack v14 Milestone:** {rep.get('v14_milestone', V14_MILESTONE)} (Ed25519-Signed Milestone 16.5.0-beta.1, 420+ Combined Posture Domains & Pillars: 320+ Server + 100 Network)",
        f"**Certification Pack v15 Milestone:** {rep.get('v15_milestone', V15_MILESTONE)} (Ed25519-Signed Milestone 17.5.0-beta.1, 470+ Combined Posture Domains & Pillars: 370+ Server + 100 Network)",
        f"**Certification Pack v16 Milestone:** {rep.get('v16_milestone', V16_MILESTONE)} (Ed25519-Signed Milestone 18.5.0-beta.1, 540+ Combined Posture Domains & Pillars: 440+ Server + 100 Network)",
        f"**Certification Pack v17 Milestone:** {rep.get('v17_milestone', V17_MILESTONE)} (Ed25519-Signed Milestone 19.0.0-beta.1, 600+ Combined Posture Domains & Pillars: 520+ Server + 100 Network)",
        f"**Certification Pack v18 Milestone:** {rep.get('v18_milestone', V18_MILESTONE)} (Ed25519-Signed Milestone 20.5.0-beta.1, 700+ Combined Posture Domains & Pillars: 600+ Server + 100 Network)",
        f"**Certification Pack v19 Milestone:** {rep.get('v19_milestone', V19_MILESTONE)} (Ed25519-Signed Landmark Milestone 21.5.0-beta.1, 770+ Combined Posture Domains & Pillars: 670+ Server + 100 Network)",
        f"**Certification Pack v20 Milestone:** {rep.get('v20_milestone', V20_MILESTONE)} (Ed25519-Signed Landmark Milestone 22.0.0-beta.1, 847 Combined Posture Domains & Pillars: 747 Server + 100 Network, Full 100% Server Schema Parity)",
        "",
        f"Pillars: {s['pillars_total']} | Certified ready: {s['certified_ready']} | Remediation required: {s['remediation_required']} | "
        f"Critical blockers: {s['critical_blocker']} | Evidence records: {s['evidence_total']}",
        "",
        "## Readiness Pillar Scorecard",
        "",
        "| # | Pillar | Score | Status | Evidence | Key Metric |",
        "|---|---|---|---|---|---|",
    ]
    for i, p in enumerate(rep["pillars"], 1):
        lines.append(f"| {i} | {_md(p['name'])} | {p['score']} | {p['status']} | {p['evidence_count']} | {_md(p['key_metric'])} |")
    suite = rep.get("govcon_suite_metrics") or {}
    if suite.get("domains"):
        lines += ["", f"## GovCon Suite Live Metrics ({rep.get('suite_milestone', SUITE_MILESTONE)})", "",
                  "| Domain | Evidence Endpoint | Records | Gaps |", "|---|---|---|---|"]
        for d in suite["domains"]:
            lines.append(f"| {_md(d['domain'])} | {BT}{d['endpoint']}{BT} | {d['records']} | {d['gaps']} |")
        lines += ["", f"CAS questioned costs: ${suite.get('cas_questioned_costs_dollars', 0):,.2f} | "
                  f"Fee holdback outstanding: ${suite.get('fee_holdback_dollars', 0):,.2f} | "
                  f"Open REA/CDA claims: ${suite.get('open_claim_dollars', 0):,.2f} | "
                  f"NDAA 889 hits: {suite.get('ndaa_889_hits', 0)} | SAM active exclusions: {suite.get('sam_active_exclusions', 0)}"]
    ms = rep.get("milestone_suite_metrics") or {}
    if ms.get("domains"):
        lines += ["", f"## 2.1.0-{rep.get('refresh_milestone', REFRESH_MILESTONE)} GovCon Live Metrics", "",
                  "| Domain | Evidence Endpoint | Records | Gaps |", "|---|---|---|---|"]
        for d in ms["domains"]:
            lines.append(f"| {_md(d['domain'])} | {BT}{d['endpoint']}{BT} | {d['records']} | {d['gaps']} |")
        lines += ["", f"DIBNet 72-hour late: {ms.get('dibnet_72h_late', 0)} | "
                  f"CIRCIA ransomware 24-hour late: {ms.get('circia_ransomware_24h_late', 0)} | "
                  f"SEC 8-K late: {ms.get('sec_8k_late', 0)} | "
                  f"DCAA floor-check failures: {ms.get('dcaa_floor_check_failures', 0)} | "
                  f"DCAA questioned labor cost: ${ms.get('dcaa_questioned_cost_usd', 0):,.2f} | "
                  f"Vendor TPRM gaps: {ms.get('vendor_tprm_gaps', 0)}"]
    v5 = rep.get("v5_milestone_metrics") or {}
    if v5:
        lines += ["", f"## {rep.get('v5_milestone', V5_MILESTONE)} Milestone Live Metrics", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| FinOps FOCUS 1.0 cloud accounts ({BT}k_finops_cloud_budgets{BT}) | {v5.get('finops_cloud_accounts', 0)} |",
                  f"| FinOps idle-waste savings opportunity | ${v5.get('finops_idle_waste_savings_usd', 0):,.2f} |",
                  f"| FinOps rightsizing savings opportunity | ${v5.get('finops_rightsizing_savings_usd', 0):,.2f} |",
                  f"| FinOps CLIN chargeback not reconciled | {v5.get('finops_clin_chargeback_unreconciled', 0)} |",
                  f"| AI governance systems ({BT}k_ai_governance_systems{BT}) | {v5.get('ai_governance_systems', 0)} |",
                  f"| High-risk AI systems | {v5.get('ai_high_risk_systems', 0)} |",
                  f"| Shadow-AI (unapproved) systems | {v5.get('ai_shadow_ai_systems', 0)} |",
                  f"| Privacy / PIA / SORN data systems ({BT}k_privacy_data_systems{BT}) | {v5.get('privacy_data_systems', 0)} |",
                  f"| Privacy gaps (residency, PIA, SORN or encryption) | {v5.get('privacy_gaps', 0)} |",
                  f"| BCP / COOP plans ({BT}k_bcp_coop_plans{BT}) | {v5.get('bcp_coop_plans', 0)} |",
                  f"| BCP / COOP gaps | {v5.get('bcp_coop_gaps', 0)} |",
                  f"| Network & firewall posture index domains | {v5.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars | {v5.get('server_posture_pillars', 0)} |",
                  f"| Combined enterprise security posture domains & pillars | {v5.get('combined_posture_domains_and_pillars', 0)} |"]
    v6 = rep.get("v6_milestone_metrics") or {}
    if v6:
        lines += ["", f"## {rep.get('v6_milestone', V6_MILESTONE)} Certification Pack v6 Enterprise & GovCon Compliance Pillars", "",
                  "| Enterprise / GovCon Pillar | Live Table | Evidence Endpoint | Records | Gaps |", "|---|---|---|---|---|"]
        for d in v6.get("domains") or []:
            lines.append(f"| {_md(d['domain'])} | {BT}{d['table']}{BT} | {BT}{d['endpoint']}{BT} | {d['records']} | {d['gaps']} |")
        lines += ["", "| Metric | Live Value |", "|---|---|",
                  f"| M&A / novation / legal-hold matters ({BT}k_ma_novation_legal_holds{BT}) | {v6.get('ma_novation_matters', 0)} |",
                  f"| FRCP 37(e) spoliation-risk matters | {v6.get('ma_spoliation_risk_matters', 0)} |",
                  f"| ESG sustainability programs ({BT}k_esg_sustainability_records{BT}) | {v6.get('esg_programs', 0)} |",
                  f"| GHG Scope 1 + 2 + 3 emissions (tCO2e) | {v6.get('esg_scope1_tco2e', 0) + v6.get('esg_scope2_tco2e', 0) + v6.get('esg_scope3_tco2e', 0):,.2f} |",
                  f"| SAM license entitlements ({BT}k_sam_license_entitlements{BT}) | {v6.get('sam_entitlements', 0)} |",
                  f"| SAM license true-up exposure | ${v6.get('sam_trueup_exposure_usd', 0):,.2f} |",
                  f"| SAM shelfware annual cost | ${v6.get('sam_shelfware_annual_usd', 0):,.2f} |",
                  f"| Cyber insurance policies ({BT}k_cyber_insurance_policies{BT}) | {v6.get('cyber_insurance_policies', 0)} |",
                  f"| Cyber insurance underwriting warranty breaches | {v6.get('cyber_insurance_warranty_breaches', 0)} |",
                  f"| SBOM software artifacts ({BT}k_sbom_software_attestations{BT}) | {v6.get('sbom_artifacts', 0)} |",
                  f"| SBOM artifacts with known exploited vulnerabilities | {v6.get('sbom_kev_artifacts', 0)} |",
                  f"| NISPOM FCL facilities ({BT}k_nispom_fcl_facilities{BT}) | {v6.get('nispom_facilities', 0)} |",
                  f"| NISPOM facilities with overdue terminated badges | {v6.get('nispom_terminated_badge_overdue_facilities', 0)} |",
                  f"| Insider threat programs ({BT}k_insider_threat_programs{BT}) | {v6.get('insider_threat_programs', 0)} |",
                  f"| Insider threat programs with overdue SEAD 3 reports | {v6.get('insider_threat_sead3_overdue', 0)} |",
                  f"| Enterprise & GovCon governance records (v6) | {v6.get('governance_records_total', 0)} |",
                  f"| Enterprise & GovCon governance gaps (v6) | {v6.get('governance_gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live) | {v6.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live) | {v6.get('server_posture_pillars', 0)} |",
                  f"| Combined enterprise security posture domains & pillars (live) | {v6.get('combined_posture_domains_and_pillars', 0)} |"]
    v7 = rep.get("v7_milestone_metrics") or {}
    if v7:
        lines += ["", f"## Milestone {rep.get('v7_milestone', V7_MILESTONE)} (Cert Pack v7) Executive Rollup", "",
                  "| GovCon / Enterprise Governance Auditor | Live Table | Evidence Endpoint | Records | Gaps |",
                  "|---|---|---|---|---|"]
        for d in v7.get("domains") or []:
            lines.append(f"| {_md(d['domain'])} | {BT}{d['table']}{BT} | {BT}{d['endpoint']}{BT} | {d['records']} | {d['gaps']} |")
        zt_note = "present" if v7.get("zero_trust_governance_table_present") else "not yet provisioned"
        lines += ["", "| Metric | Live Value |", "|---|---|",
                  f"| SCRM subcontractor flow-down records ({BT}k_scrm_subcontractor_flowdowns{BT}) | {v7.get('scrm_subcontractor_flowdowns', 0)} |",
                  f"| SCRM DFARS 7012 flow-down missing (CUI suppliers) | {v7.get('scrm_dfars_7012_flowdown_missing', 0)} |",
                  f"| SCRM NDAA Section 889 representation not current | {v7.get('scrm_ndaa_889_rep_not_current', 0)} |",
                  f"| Sovereign cloud enclaves ({BT}k_sovereign_cloud_enclaves{BT}) | {v7.get('sovereign_cloud_enclaves', 0)} |",
                  f"| Sovereign cloud DoD IL4-IL6 enclaves | {v7.get('sovereign_cloud_il4_il6_enclaves', 0)} |",
                  f"| ITAR enclaves with geo-fencing gaps | {v7.get('sovereign_cloud_itar_geo_fencing_gaps', 0)} |",
                  f"| Tech-debt modernization apps ({BT}k_tech_debt_modernization_apps{BT}) | {v7.get('tech_debt_modernization_apps', 0)} |",
                  f"| Annual KTLO spend | ${v7.get('tech_debt_annual_ktlo_spend_usd', 0):,.2f} |",
                  f"| End-of-support apps | {v7.get('tech_debt_end_of_support_apps', 0)} |",
                  f"| Apps without available security patches | {v7.get('tech_debt_unpatched_apps', 0)} |",
                  f"| DoD 8140 workforce assignments ({BT}k_workforce_8140_assignments{BT}) | {v7.get('workforce_8140_assignments', 0)} |",
                  f"| Key-personnel assignments | {v7.get('workforce_8140_key_personnel', 0)} |",
                  f"| Assignments with missing or expired certification | {v7.get('workforce_8140_cert_missing_or_expired', 0)} |",
                  f"| Zero Trust M-22-09 governance programs ({BT}k_zero_trust_governance_programs{BT}, {zt_note}) | {v7.get('zero_trust_governance_programs', 0)} |",
                  f"| Governance records (v7) | {v7.get('governance_records_total', 0)} |",
                  f"| Governance gaps (v7) | {v7.get('governance_gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live) | {v7.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live) | {v7.get('server_posture_pillars', 0)} |",
                  f"| Combined posture domains & pillars (live) | {v7.get('combined_posture_domains_and_pillars', 0)} |"]
    v8 = rep.get("v8_milestone_metrics") or {}
    if v8:
        lines += ["", f"## Milestone {rep.get('v8_milestone', V8_MILESTONE)} (Cert Pack v8) Executive Rollup", "",
                  "| GovCon / Enterprise Auditor | Live Table | Evidence Endpoint | Records | Gaps |",
                  "|---|---|---|---|---|"]
        for d in v8.get("domains") or []:
            ep = f"{BT}{d['endpoint']}{BT}" if d.get("endpoint") else "cloud exit portability auditor"
            note = "" if d.get("table_present", True) else " (not yet provisioned)"
            lines.append(f"| {_md(d['domain'])} | {BT}{d['table']}{BT}{note} | {ep} | {d['records']} | {d['gaps']} |")
        exit_note = "present" if v8.get("cloud_exit_portability_table_present") else "not yet provisioned"
        lines += ["", "| Metric | Live Value |", "|---|---|",
                  f"| Section 508 / VPAT 2.5 products ({BT}k_section508_vpat_products{BT}) | {v8.get('section508_vpat_products', 0)} |",
                  f"| Products without a published ACR / VPAT | {v8.get('section508_missing_published_acr', 0)} |",
                  f"| Products with open critical accessibility defects | {v8.get('section508_critical_defect_products', 0)} |",
                  f"| Products failing keyboard-only navigation | {v8.get('section508_keyboard_navigation_failures', 0)} |",
                  f"| ACR / VPAT test evidence missing or stale | {v8.get('section508_acr_evidence_missing_or_stale', 0)} |",
                  f"| Section 508 / VPAT gaps | {v8.get('section508_vpat_gaps', 0)} |",
                  f"| GSA MAS / MFC pricing schedules ({BT}k_gsa_prc_pricing_schedules{BT}) | {v8.get('gsa_prc_pricing_schedules', 0)} |",
                  f"| Price Reductions Clause (PRC) breaches | {v8.get('gsa_prc_breaches', 0)} |",
                  f"| Estimated PRC rebate exposure | ${v8.get('gsa_prc_estimated_rebate_exposure_usd', 0):,.2f} |",
                  f"| IFF remitted below the 0.75% statutory rate | {v8.get('gsa_iff_below_statutory_rate', 0)} |",
                  f"| IFF remittance past due | {v8.get('gsa_iff_past_due_schedules', 0)} |",
                  f"| TDR-enrolled schedules | {v8.get('gsa_tdr_enrolled_schedules', 0)} |",
                  f"| GSA PRC / MFC gaps | {v8.get('gsa_prc_gaps', 0)} |",
                  f"| NARA / FOIA records schedules ({BT}k_nara_foia_record_schedules{BT}) | {v8.get('nara_foia_record_schedules', 0)} |",
                  f"| Repositories with WORM immutability disabled | {v8.get('nara_worm_immutability_disabled', 0)} |",
                  f"| Retention periods below the statutory minimum | {v8.get('nara_retention_shortfalls', 0)} |",
                  f"| Overdue FOIA / DSR requests | {v8.get('nara_overdue_foia_dsr_requests', 0)} |",
                  f"| NARA / FOIA gaps | {v8.get('nara_foia_gaps', 0)} |",
                  f"| Cloud exit & portability plans ({BT}k_cloud_exit_portability_plans{BT}, {exit_note}) | {v8.get('cloud_exit_portability_plans', 0)} |",
                  f"| Cloud exit plans not documented | {v8.get('cloud_exit_plans_not_documented', 0)} |",
                  f"| Cloud exit & portability gaps | {v8.get('cloud_exit_portability_gaps', 0)} |",
                  f"| Governance records (v8) | {v8.get('governance_records_total', 0)} |",
                  f"| Governance gaps (v8) | {v8.get('governance_gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live) | {v8.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live) | {v8.get('server_posture_pillars', 0)} |",
                  f"| Combined posture domains & pillars (live) | {v8.get('combined_posture_domains_and_pillars', 0)} |"]
    v9 = rep.get("v9_regulated_enterprise_rollups") or {}
    if v9:
        def _v9_note(key):
            e = v9.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        sox9 = v9.get("sox_404_itgc") or {}
        hip9 = v9.get("hipaa_hitech_baa") or {}
        pci9 = v9.get("pci_dss_v4") or {}
        fr9 = v9.get("fedramp_conmon") or {}
        cm9 = v9.get("cmmc_sprs_cui") or {}
        iso9 = v9.get("iso27001_soc2_isms") or {}
        lines += ["", f"## Milestone {rep.get('v9_milestone', V9_MILESTONE)} (Cert Pack v9) Regulated Enterprise Rollup", "",
                  "| Regulated Enterprise Metric | Value |", "|---|---|",
                  f"| SOX Section 404 ITGC financial systems ({BT}k_sox_itgc_systems{BT}, {_v9_note('sox_404_itgc')}) | {sox9.get('total', 0)} |",
                  f"| SOX systems with a material weakness | {sox9.get('material_weakness_systems', 0)} |",
                  f"| SOX systems with segregation-of-duties conflicts | {sox9.get('systems_with_sod_conflicts', 0)} |",
                  f"| HIPAA / HITECH BAA & ePHI workloads ({BT}k_hipaa_baa_ephi_systems{BT}, {_v9_note('hipaa_hitech_baa')}) | {hip9.get('total', 0)} |",
                  f"| HIPAA workloads with a required BAA not executed | {hip9.get('baa_required_not_executed', 0)} |",
                  f"| HIPAA workloads with ePHI encryption gaps | {hip9.get('ephi_encryption_gaps', 0)} |",
                  f"| PCI-DSS v4.0.1 cardholder environments ({BT}k_pci_dss_v4_environments{BT}, {_v9_note('pci_dss_v4')}) | {pci9.get('total', 0)} |",
                  f"| PCI-DSS environments with a failed ASV scan | {pci9.get('failed_asv_scans', 0)} |",
                  f"| PCI-DSS environments with open QSA remediation items | {pci9.get('environments_with_open_qsa_items', 0)} |",
                  f"| FedRAMP Rev 5 ConMon packages ({BT}k_fedramp_conmon_packages{BT}, {_v9_note('fedramp_conmon')}) | {fr9.get('total', 0)} |",
                  f"| FedRAMP packages with overdue POA&M items | {fr9.get('packages_with_overdue_poams', 0)} |",
                  f"| FedRAMP packages with OSCAL SSP not current | {fr9.get('oscal_ssp_not_current', 0)} |",
                  f"| CMMC 2.0 SPRS CUI enclaves ({BT}k_cmmc_sprs_enclaves{BT}, {_v9_note('cmmc_sprs_cui')}) | {cm9.get('total', 0)} |",
                  f"| CMMC enclaves below the full SPRS score of 110 | {cm9.get('enclaves_below_full_sprs_score', 0)} |",
                  f"| CMMC enclaves with an open conditional POA&M | {cm9.get('conditional_poam_open', 0)} |",
                  f"| ISO/IEC 27001:2022 ISMS & SOC 2 Type II programs ({BT}k_iso27001_soc2_isms_programs{BT}, {_v9_note('iso27001_soc2_isms')}) | {iso9.get('total', 0)} |",
                  f"| ISMS programs with open major nonconformities | {iso9.get('programs_with_open_major_ncrs', 0)} |",
                  f"| ISMS programs with overdue nonconformities | {iso9.get('programs_with_overdue_ncrs', 0)} |",
                  f"| Regulated enterprise auditors (v9) | {v9.get('regulated_enterprise_auditors_total', 0)} |",
                  f"| Regulated enterprise records (v9) | {v9.get('regulated_enterprise_records_total', 0)} |",
                  f"| Regulated enterprise gaps (v9) | {v9.get('regulated_enterprise_gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live) | {v9.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live) | {v9.get('server_posture_pillars', 0)} |",
                  f"| Combined posture domains & pillars (live) | {v9.get('combined_posture_domains_and_pillars', 0)} |"]
    v10 = rep.get("v10_global_sector_rollups") or {}
    if v10:
        def _v10_note(key):
            e = v10.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        cj = v10.get("cjis_irs1075_stateramp") or {}
        gl = v10.get("glba_nydfs500_finserv") or {}
        ne = v10.get("nerc_cip_bes") or {}
        ai = v10.get("eu_ai_act_highrisk") or {}
        fd = v10.get("fda_21cfr11_gxp") or {}
        ni = v10.get("nis2_ukcaf_entities") or {}
        fe = v10.get("ferpa_coppa_edtech") or {}
        lines += ["", f"## Milestone {rep.get('v10_milestone', V10_MILESTONE)} (Cert Pack v10) Global & Regulated-Sector Rollup", "",
                  f"Historic milestone: **{v10.get('milestone_posture_target', '300+ Combined Posture Domains & Pillars')}**. "
                  f"Live posture scale: **{v10.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| CJIS / IRS 1075 / StateRAMP public-sector enclaves ({BT}k_cjis_irs1075_stateramp_enclaves{BT}, {_v10_note('cjis_irs1075_stateramp')}) | {cj.get('total', 0)} |",
                  f"| Enclaves with an unsigned CJIS Security Addendum | {cj.get('unsigned_cjis_addenda', 0)} |",
                  f"| Enclaves with overdue IRS 1075 CAP findings | {cj.get('enclaves_with_overdue_irs1075_caps', 0)} |",
                  f"| GLBA Safeguards / NYDFS 500 financial services programs ({BT}k_glba_nydfs500_programs{BT}, {_v10_note('glba_nydfs500_finserv')}) | {gl.get('total', 0)} |",
                  f"| Programs with MFA below 100 percent | {gl.get('programs_with_mfa_below_100_pct', 0)} |",
                  f"| Programs with a NYDFS certification overdue or noncompliant | {gl.get('nydfs_cert_overdue_or_noncompliant', 0)} |",
                  f"| NERC CIP BES cyber systems ({BT}k_nerc_cip_bes_systems{BT}, {_v10_note('nerc_cip_bes')}) | {ne.get('total', 0)} |",
                  f"| BES systems with overdue patch mitigations | {ne.get('systems_with_overdue_patch_mitigations', 0)} |",
                  f"| BES systems with unapproved Transient Cyber Asset events | {ne.get('systems_with_unapproved_tca_events', 0)} |",
                  f"| EU AI Act AI systems ({BT}k_eu_ai_act_systems{BT}, {_v10_note('eu_ai_act_highrisk')}) | {ai.get('total', 0)} |",
                  f"| Prohibited AI systems | {ai.get('prohibited_systems', 0)} |",
                  f"| High-risk AI systems not registered in the EU database | {ai.get('high_risk_not_registered_eu_db', 0)} |",
                  f"| FDA 21 CFR Part 11 / GxP systems ({BT}k_fda_21cfr11_gxp_systems{BT}, {_v10_note('fda_21cfr11_gxp')}) | {fd.get('total', 0)} |",
                  f"| Unvalidated or quarantined GxP systems | {fd.get('unvalidated_or_quarantined_systems', 0)} |",
                  f"| GxP systems with overdue CAPAs | {fd.get('systems_with_overdue_capas', 0)} |",
                  f"| GxP systems with shared accounts | {fd.get('systems_with_shared_accounts', 0)} |",
                  f"| EU NIS2 / UK CAF entities ({BT}k_nis2_ukcaf_entities{BT}, {_v10_note('nis2_ukcaf_entities')}) | {ni.get('total', 0)} |",
                  f"| Entities not registered with the national CSIRT | {ni.get('csirt_unregistered', 0)} |",
                  f"| Entities breaching an Art. 23 reporting SLA | {ni.get('art23_sla_breaches', 0)} |",
                  f"| FERPA / COPPA EdTech data-sharing agreements ({BT}k_ferpa_coppa_edtech_dsas{BT}, {_v10_note('ferpa_coppa_edtech')}) | {fe.get('total', 0)} |",
                  f"| Unsigned student data-sharing agreements | {fe.get('unsigned_dsas', 0)} |",
                  f"| DSAs with unapproved subprocessors | {fe.get('dsas_with_unapproved_subprocessors', 0)} |",
                  f"| Global & regulated-sector auditors (v10) | {v10.get('global_sector_auditors_total', 0)} |",
                  f"| Global & regulated-sector tables present (v10) | {v10.get('tables_present_count', 0)} |",
                  f"| Global & regulated-sector records (v10) | {v10.get('records_total', 0)} |",
                  f"| Global & regulated-sector gaps (v10) | {v10.get('gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live, v10) | {v10.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live, v10) | {v10.get('server_posture_pillars', 0)} |",
                  f"| Combined posture domains & pillars (live, v10) | {v10.get('combined_posture_domains_and_pillars', 0)} |"]
    v11 = rep.get("v11_defense_supply_privacy_rollups") or {}
    if v11:
        def _v11_note(key):
            e = v11.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        do = v11.get("dora_ict_tlpt") or {}
        it = v11.get("itar_ear_export") or {}
        ns = v11.get("nispom_fcl_foci") or {}
        sd = v11.get("ssdf_eo14028_sbom") or {}
        gp = v11.get("gdpr_cpra_privacy") or {}
        lines += ["", f"## Milestone {rep.get('v11_milestone', V11_MILESTONE)} (Cert Pack v11) Defense, Supply-Chain & Global Privacy Rollup", "",
                  f"Target milestone: **{v11.get('milestone_posture_target', '340+ Combined Posture Domains & Pillars')}**. "
                  f"Live posture scale: **{v11.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| EU DORA ICT third-party arrangements ({BT}k_dora_ict_tp_arrangements{BT}, {_v11_note('dora_ict_tlpt')}) | {do.get('total', 0)} |",
                  f"| Arrangements missing the Art. 28(3) Register of Information | {do.get('arrangements_missing_roi', 0)} |",
                  f"| CIF arrangements missing signed Art. 30 contract clauses | {do.get('cif_arrangements_missing_art30_clauses', 0)} |",
                  f"| Arrangements with an Art. 19 notification SLA above 4 hours | {do.get('arrangements_breaching_art19_4h_sla', 0)} |",
                  f"| ITAR / EAR export control programs ({BT}k_itar_ear_export_programs{BT}, {_v11_note('itar_ear_export')}) | {it.get('total', 0)} |",
                  f"| Programs with unauthorized foreign-national deemed exports | {it.get('programs_with_unauthorized_deemed_exports', 0)} |",
                  f"| ITAR programs without an enforced US-person enclave | {it.get('itar_programs_without_us_person_enclave', 0)} |",
                  f"| Programs with open voluntary disclosures | {it.get('programs_with_open_voluntary_disclosures', 0)} |",
                  f"| NISPOM FCL / FOCI facilities ({BT}k_nispom_fcl_foci_facilities{BT}, {_v11_note('nispom_fcl_foci')}) | {ns.get('total', 0)} |",
                  f"| Facilities without an assigned FSO | {ns.get('facilities_without_fso', 0)} |",
                  f"| Facilities without an assigned ITPSO | {ns.get('facilities_without_itpso', 0)} |",
                  f"| Facilities with a stale or incomplete SF 328 | {ns.get('facilities_with_stale_sf328', 0)} |",
                  f"| Facilities with a Marginal or Unsatisfactory DCSA SVA rating | {ns.get('facilities_with_marginal_or_unsatisfactory_sva', 0)} |",
                  f"| CISA SSDF / EO 14028 software attestations ({BT}k_ssdf_eo14028_attestations{BT}, {_v11_note('ssdf_eo14028_sbom')}) | {sd.get('total', 0)} |",
                  f"| Products with an unsigned CISA self-attestation | {sd.get('products_with_unsigned_cisa_attestation', 0)} |",
                  f"| Products without a CycloneDX or SPDX SBOM | {sd.get('products_without_sbom', 0)} |",
                  f"| Products with open CISA KEV vulnerabilities | {sd.get('products_with_open_cisa_kev', 0)} |",
                  f"| Products with a build environment that is not isolated | {sd.get('products_with_build_env_not_isolated', 0)} |",
                  f"| GDPR / CPRA privacy programs ({BT}k_gdpr_cpra_privacy_programs{BT}, {_v11_note('gdpr_cpra_privacy')}) | {gp.get('total', 0)} |",
                  f"| Programs missing a required DPIA | {gp.get('programs_missing_required_dpia', 0)} |",
                  f"| Programs with an invalid cross-border transfer mechanism | {gp.get('programs_with_invalid_cross_border_transfer', 0)} |",
                  f"| Programs with a breach notification SLA above 72 hours | {gp.get('programs_breaching_72h_breach_sla', 0)} |",
                  f"| Programs with overdue DSARs | {gp.get('programs_with_overdue_dsars', 0)} |",
                  f"| Defense, supply-chain & global privacy auditors (v11) | {v11.get('auditors_total', 0)} |",
                  f"| Defense, supply-chain & global privacy tables present (v11) | {v11.get('tables_present_count', 0)} |",
                  f"| Defense, supply-chain & global privacy records (v11) | {v11.get('records_total', 0)} |",
                  f"| Defense, supply-chain & global privacy gaps (v11) | {v11.get('gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live, v11) | {v11.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live, v11) | {v11.get('server_posture_pillars', 0)} |",
                  f"| Combined posture domains & pillars (live, v11) | {v11.get('combined_posture_domains_and_pillars', 0)} |"]
    v12 = rep.get("v12_critical_infra_finance_zt_rollups") or {}
    if v12:
        def _v12_note(key):
            e = v12.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        se = v12.get("sec_cyber_disclosure") or {}
        ci = v12.get("circia_tsa_ci") or {}
        zt = v12.get("omb_m2209_dod_ztmm") or {}
        ti = v12.get("tisax_vda_csms") or {}
        sw = v12.get("swift_cscf_iso20022") or {}
        lines += ["", f"## Milestone {rep.get('v12_milestone', V12_MILESTONE)} (Cert Pack v12) Critical Infrastructure, Finance, Automotive & Zero Trust Rollup", "",
                  f"Target milestone: **{v12.get('milestone_posture_target', '365+ Combined Posture Domains & Pillars')}**. "
                  f"Live posture scale: **{v12.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| SEC 8-K / 10-K cyber disclosure registrants ({BT}k_sec_cyber_disclosure_programs{BT}, {_v12_note('sec_cyber_disclosure')}) | {se.get('record_count', 0)} |",
                  f"| Registrants without an active disclosure committee | {se.get('registrants_without_disclosure_committee', 0)} |",
                  f"| Registrants with unfiled material cyber incidents | {se.get('registrants_with_unfiled_material_incidents', 0)} |",
                  f"| Registrants not ready for Item 106 Form 10-K reporting | {se.get('registrants_not_ready_for_item106_10k', 0)} |",
                  f"| CISA CIRCIA & TSA SD critical-infrastructure entities ({BT}k_circia_tsa_ci_entities{BT}, {_v12_note('circia_tsa_ci')}) | {ci.get('record_count', 0)} |",
                  f"| Entities missing 72-hour substantial incident reporting | {ci.get('entities_missing_72h_incident_reporting', 0)} |",
                  f"| Entities missing 24-hour ransom payment reporting | {ci.get('entities_missing_24h_ransom_reporting', 0)} |",
                  f"| TSA-directive entities without an approved Cybersecurity Implementation Plan | {ci.get('tsa_entities_without_approved_cip', 0)} |",
                  f"| OMB M-22-09 / DoD ZT FY2027 / CISA ZTMM v2.0 programs ({BT}k_ztmm_dod_m2209_programs{BT}, {_v12_note('omb_m2209_dod_ztmm')}) | {zt.get('record_count', 0)} |",
                  f"| Programs at a Traditional or Initial zero trust stage | {zt.get('programs_at_traditional_or_initial_zt_stage', 0)} |",
                  f"| Programs below full phishing-resistant MFA | {zt.get('programs_below_full_phishing_resistant_mfa', 0)} |",
                  f"| Programs without encrypted DNS over TLS 1.3 | {zt.get('programs_without_encrypted_dns_tls13', 0)} |",
                  f"| TISAX VDA ISA 6.0 / ISO-SAE 21434 automotive suppliers ({BT}k_tisax_vda_csms_suppliers{BT}, {_v12_note('tisax_vda_csms')}) | {ti.get('record_count', 0)} |",
                  f"| Suppliers below their required TISAX assessment level | {ti.get('suppliers_below_required_tisax_al', 0)} |",
                  f"| Suppliers without an ISO/SAE 21434 CSMS certification | {ti.get('suppliers_without_iso21434_csms', 0)} |",
                  f"| Suppliers with open major nonconformities | {ti.get('suppliers_with_open_major_nonconformities', 0)} |",
                  f"| SWIFT CSCF v2025 / ISO 20022 payment entities ({BT}k_swift_cscf_payment_entities{BT}, {_v12_note('swift_cscf_iso20022')}) | {sw.get('record_count', 0)} |",
                  f"| Entities without an independent assessor attestation | {sw.get('entities_without_independent_assessor', 0)} |",
                  f"| Entities missing mandatory CSCF controls | {sw.get('entities_missing_mandatory_cscf_controls', 0)} |",
                  f"| Entities not migrated to ISO 20022 MX messages | {sw.get('entities_not_migrated_to_iso20022_mx', 0)} |",
                  f"| Critical infrastructure, finance, automotive & zero trust auditors (v12) | {v12.get('auditors_total', 0)} |",
                  f"| Critical infrastructure, finance, automotive & zero trust tables present (v12) | {v12.get('tables_present_count', 0)} |",
                  f"| Total v12 audited records | {v12.get('total_v12_audited_records', 0)} |",
                  f"| v12 auditors populated | {v12.get('v12_auditors_populated', 0)} |",
                  f"| Critical infrastructure, finance, automotive & zero trust gaps (v12) | {v12.get('gaps_total', 0)} |",
                  f"| Network & firewall posture index domains (live, v12) | {v12.get('network_posture_domains', 0)} |",
                  f"| Server & infrastructure posture index pillars (live, v12) | {v12.get('server_posture_pillars', 0)} |",
                  f"| Combined posture domains & pillars (live, v12) | {v12.get('combined_posture_domains_and_pillars', 0)} |"]
    v13 = rep.get("v13_resilience_finops_ai_rollups") or {}
    if v13:
        def _v13_note(key):
            e = v13.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        nd = v13.get("ndaa_889_fasc_supply") or {}
        bc = v13.get("iso22301_bcms_bia_dr") or {}
        fo = v13.get("finops_focus_cloud_spend") or {}
        cy = v13.get("cyber_insurance_underwriting") or {}
        ar = v13.get("nist_ai_rmf_iso42001") or {}
        lines += ["", f"## Milestone {rep.get('v13_milestone', V13_MILESTONE)} (Cert Pack v13) Resilience, Supply Chain, FinOps, Cyber Insurance & AI Governance Rollup", "",
                  f"Target milestone: **{v13.get('milestone_posture_target', '400 Combined Posture Domains & Pillars (300 Server + 100 Network)')}**. "
                  f"Live posture scale: **{v13.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| NDAA Section 889 / FASC ICT supply vendors ({BT}k_ndaa_889_fasc_vendors{BT}, {_v13_note('ndaa_889_fasc_supply')}) | {nd.get('record_count', 0)} |",
                  f"| Vendors with prohibited supply, use or OEM hits and no waiver | {nd.get('prohibited_vendor_count', 0)} |",
                  f"| ISO 22301:2019 BCMS business services ({BT}k_iso22301_bcms_services{BT}, {_v13_note('iso22301_bcms_bia_dr')}) | {bc.get('record_count', 0)} |",
                  f"| Services with an RTO or RPO exercise breach | {bc.get('rto_rpo_breach_count', 0)} |",
                  f"| FinOps FOCUS v1.1 cloud accounts ({BT}k_finops_focus_cloud_accounts{BT}, {_v13_note('finops_focus_cloud_spend')}) | {fo.get('record_count', 0)} |",
                  f"| Cloud accounts over monthly budget | {fo.get('budget_overrun_count', 0)} |",
                  f"| Cyber insurance underwriting policies ({BT}k_cyber_insurance_policies{BT}, {_v13_note('cyber_insurance_underwriting')}) | {cy.get('record_count', 0)} |",
                  f"| Policies with questionnaire mismatches | {cy.get('mismatch_policies_count', 0)} |",
                  f"| NIST AI RMF 1.0 / ISO/IEC 42001 AI systems ({BT}k_ai_rmf_iso42001_systems{BT}, {_v13_note('nist_ai_rmf_iso42001')}) | {ar.get('record_count', 0)} |",
                  f"| Unapproved shadow-AI systems | {ar.get('shadow_ai_count', 0)} |",
                  f"| Total v13 tracked records | {v13.get('total_v13_tracked_records', 0)} |",
                  f"| v13 auditors populated | {v13.get('v13_auditors_populated', 0)} |",
                  f"| Combined posture domains & pillars (live, v13) | {v13.get('combined_posture_domains_and_pillars', 0)} |",
                  "",
                  "**v13 crosswalks:** " + ", ".join(v13.get("v13_crosswalk_ids") or [])]
    v14 = rep.get("v14_enterprise_governance_rollups") or {}
    if v14:
        def _v14_note(key):
            e = v14.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        tp = v14.get("tprm_vendor_risk") or {}
        eg = v14.get("esg_csrd_it_carbon") or {}
        sm = v14.get("sam_license_defense") or {}
        mc = v14.get("ma_cyber_diligence") or {}
        lw = v14.get("legal_hold_worm") or {}
        jm = v14.get("iam_jml_access_review") or {}
        lines += ["", f"## Enterprise Governance & Assurance Rollups (v14 — {rep.get('v14_milestone', V14_MILESTONE)})", "",
                  f"Target milestone: **{v14.get('milestone_posture_target', '420+ Combined Posture Domains & Pillars (320+ Server + 100 Network)')}**. "
                  f"Live posture scale: **{v14.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| TPRM SIG-Lite / SOC 2 / fourth-party vendors ({BT}k_tprm_vendor_risk_assessments{BT}, {_v14_note('tprm_vendor_risk')}) | {tp.get('record_count', 0)} |",
                  f"| Vendors at critical or high risk | {tp.get('critical_high_risk_count', 0)} |",
                  f"| Vendors with an overdue SOC 2 Type II attestation and no bridge letter | {tp.get('overdue_soc2_count', 0)} |",
                  f"| Vendors with fourth-party single-region concentration | {tp.get('fourth_party_concentration_count', 0)} |",
                  f"| ESG / CSRD IT facilities ({BT}k_esg_csrd_it_facilities{BT}, {_v14_note('esg_csrd_it_carbon')}) | {eg.get('record_count', 0)} |",
                  f"| Facilities with PUE above the 1.40 target | {eg.get('high_pue_count', 0)} |",
                  f"| Facilities with untracked Scope 3 or missing / overdue limited assurance | {eg.get('unverified_scope123_count', 0)} |",
                  f"| Facilities without R2v3 e-waste certification | {eg.get('ewaste_r2v3_gap_count', 0)} |",
                  f"| SAM license audit-defense entitlements ({BT}k_sam_license_entitlements{BT}, {_v14_note('sam_license_defense')}) | {sm.get('record_count', 0)} |",
                  f"| Estimated license true-up exposure (USD) | {sm.get('trueup_exposure_usd', 0)} |",
                  f"| Non-compliant license entitlements | {sm.get('noncompliant_entitlement_count', 0)} |",
                  f"| M&A IT / cyber due-diligence targets ({BT}k_ma_cyber_diligence_targets{BT}, {_v14_note('ma_cyber_diligence')}) | {mc.get('record_count', 0)} |",
                  f"| Targets with unresolved critical cyber findings | {mc.get('unresolved_critical_cyber_count', 0)} |",
                  f"| Targets with a data-room readiness gap (below 90%) | {mc.get('data_room_readiness_gap_count', 0)} |",
                  f"| Legal-hold matters ({BT}k_legal_hold_matters{BT}, {_v14_note('legal_hold_worm')}) | {lw.get('record_count', 0)} |",
                  f"| Active legal holds (auto-delete suspended) | {lw.get('active_legal_hold_count', 0)} |",
                  f"| Matters with spoliation risk | {lw.get('spoliation_risk_count', 0)} |",
                  f"| Matters without a WORM immutability lock | {lw.get('worm_immutability_gap_count', 0)} |",
                  f"| Workforce IAM identity stores ({BT}k_iam_jml_access_reviews{BT}, {_v14_note('iam_jml_access_review')}) | {jm.get('record_count', 0)} |",
                  f"| Orphaned leaver accounts | {jm.get('orphaned_leaver_accounts', 0)} |",
                  f"| Identity stores with stale privileged recertification (over 90 days or missing) | {jm.get('stale_privileged_recert_count', 0)} |",
                  f"| Identity stores with break-glass accounts not vaulted | {jm.get('breakglass_not_vaulted_count', 0)} |",
                  f"| Enterprise governance domains audited (v14) | {v14.get('domains_audited', 0)} |",
                  f"| Enterprise governance domains with data (v14) | {v14.get('domains_with_data', 0)} |",
                  f"| Total v14 tracked records | {v14.get('total_records', 0)} |",
                  f"| Combined posture domains & pillars (live, v14) | {v14.get('combined_posture_domains_and_pillars', 0)} |",
                  "",
                  "**v14 crosswalks:** " + ", ".join(v14.get("v14_crosswalk_ids") or [])]
    v15 = rep.get("v15_enterprise_assurance_rollups") or {}
    if v15:
        def _v15_note(key):
            e = v15.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        ph = v15.get("physical_facility_pe") or {}
        it = v15.get("insider_threat_dlp") or {}
        pr = v15.get("privacy_dsar_breach") or {}
        vd = v15.get("vdp_pentest_sla") or {}
        ig = v15.get("itgc_change_cab") or {}
        ss = v15.get("ssdf_slsa_sbom") or {}
        df = v15.get("dr_failover_rto_rpo") or {}
        lines += ["", f"## Enterprise Assurance & Resilience Rollups (v15 — {rep.get('v15_milestone', V15_MILESTONE)})", "",
                  f"Target milestone: **{v15.get('milestone_posture_target', '470+ Combined Posture Domains & Pillars (370+ Server + 100 Network)')}**. "
                  f"Live posture scale: **{v15.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| Physical facility / SCIF PE sites ({BT}k_physical_facility_pe_sites{BT}, {_v15_note('physical_facility_pe')}) | {ph.get('record_count', 0)} |",
                  f"| Sites with open tailgating findings | {ph.get('tailgate_gap_count', 0)} |",
                  f"| Sites without dual-factor badge access on server rooms | {ph.get('badge_mfa_gap_count', 0)} |",
                  f"| Sites with CCTV retention below 90 days | {ph.get('cctv_retention_gap_count', 0)} |",
                  f"| Insider threat program units ({BT}k_insider_threat_program_units{BT}, {_v15_note('insider_threat_dlp')}) | {it.get('record_count', 0)} |",
                  f"| Open exfiltration alerts | {it.get('open_exfil_alerts', 0)} |",
                  f"| Units without active UAM / UEBA monitoring | {it.get('uam_ueba_gap_count', 0)} |",
                  f"| Units without USB / egress DLP blocking | {it.get('dlp_egress_gap_count', 0)} |",
                  f"| Privacy DSAR & breach programs ({BT}k_privacy_dsar_breach_programs{BT}, {_v15_note('privacy_dsar_breach')}) | {pr.get('record_count', 0)} |",
                  f"| Overdue DSARs | {pr.get('overdue_dsars', 0)} |",
                  f"| Open regulator inquiries | {pr.get('open_regulator_inquiries', 0)} |",
                  f"| Programs without signed SCC / TIA | {pr.get('scc_tia_gap_count', 0)} |",
                  f"| VDP / pentest SLA programs ({BT}k_vdp_pentest_programs{BT}, {_v15_note('vdp_pentest_sla')}) | {vd.get('record_count', 0)} |",
                  f"| Overdue critical / high vulnerabilities | {vd.get('overdue_crit_high_vulns', 0)} |",
                  f"| Programs without a valid RFC 9116 security.txt | {vd.get('security_txt_gap_count', 0)} |",
                  f"| Programs without a published safe harbor | {vd.get('safe_harbor_gap_count', 0)} |",
                  f"| SOX ITGC change / CAB systems ({BT}k_itgc_change_cab_systems{BT}, {_v15_note('itgc_change_cab')}) | {ig.get('record_count', 0)} |",
                  f"| Unapproved production changes | {ig.get('unapproved_prod_changes', 0)} |",
                  f"| Systems without dev / prod segregation of duties | {ig.get('sod_gap_count', 0)} |",
                  f"| SSDF / SLSA release pipelines ({BT}k_ssdf_slsa_release_pipelines{BT}, {_v15_note('ssdf_slsa_sbom')}) | {ss.get('record_count', 0)} |",
                  f"| Open critical / high SCA CVEs | {ss.get('open_crit_high_sca_cves', 0)} |",
                  f"| Pipelines without enforced artifact signing | {ss.get('signing_gap_count', 0)} |",
                  f"| Pipelines without an archived CycloneDX / SPDX SBOM | {ss.get('sbom_gap_count', 0)} |",
                  f"| DR failover RTO / RPO tiers ({BT}k_dr_failover_rto_rpo_tiers{BT}, {_v15_note('dr_failover_rto_rpo')}) | {df.get('record_count', 0)} |",
                  f"| Tiers breaching the RTO SLA | {df.get('rto_sla_breach_count', 0)} |",
                  f"| Tiers breaching the RPO SLA | {df.get('rpo_sla_breach_count', 0)} |",
                  f"| Tiers without an immutable air-gapped vault | {df.get('immutable_vault_gap_count', 0)} |",
                  f"| Enterprise assurance domains audited (v15) | {v15.get('domains_audited', 0)} |",
                  f"| Enterprise assurance domains with data (v15) | {v15.get('domains_with_data', 0)} |",
                  f"| Total v15 tracked records | {v15.get('total_records', 0)} |",
                  f"| Total v15 assurance gaps | {v15.get('gaps_total', 0)} |",
                  f"| Combined posture domains & pillars (live, v15) | {v15.get('combined_posture_domains_and_pillars', 0)} |",
                  "",
                  "**v15 crosswalks:** " + ", ".join(v15.get("v15_crosswalk_ids") or [])]
    v16 = rep.get("v16_modern_cloud_zt_ot_api_rollups") or {}
    if v16:
        def _v16_note(key):
            e = v16.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        ci = v16.get("cloud_iam_oidc") or {}
        pk = v16.get("pki_kms_hsm_pqc") or {}
        so = v16.get("soc_siem_m2131") or {}
        zt = v16.get("zta_cisa_ztmm") or {}
        oz = v16.get("ot_ics_iec62443") or {}
        ag = v16.get("api_security_owasp") or {}
        lines += ["", f"## Modern Cloud, Zero-Trust, OT & API Assurance Rollups (v16 — {rep.get('v16_milestone', V16_MILESTONE)})", "",
                  f"Target milestone: **{v16.get('milestone_posture_target', '540+ Combined Posture Domains & Pillars (440+ Server + 100 Network)')}**. "
                  f"Live posture scale: **{v16.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| Multi-cloud IAM federation accounts ({BT}k_cloud_iam_federation_accounts{BT}, {_v16_note('cloud_iam_oidc')}) | {ci.get('record_count', 0)} |",
                  f"| Accounts without root hardware MFA (or with root access keys) | {ci.get('root_mfa_gap_count', 0)} |",
                  f"| Accounts with stale static access keys | {ci.get('static_key_gap_count', 0)} |",
                  f"| Accounts without OIDC workload federation | {ci.get('oidc_federation_gap_count', 0)} |",
                  f"| PKI / KMS / HSM keystores ({BT}k_pki_kms_hsm_keystores{BT}, {_v16_note('pki_kms_hsm_pqc')}) | {pk.get('record_count', 0)} |",
                  f"| Keystores not backed by a FIPS 140-3 HSM | {pk.get('fips_hsm_gap_count', 0)} |",
                  f"| Keystores without enforced rotation or with overdue key rotation | {pk.get('rotation_gap_count', 0)} |",
                  f"| Keystores without a filed post-quantum roadmap | {pk.get('pqc_plan_gap_count', 0)} |",
                  f"| SOC / SIEM OMB M-21-31 programs ({BT}k_soc_siem_m2131_programs{BT}, {_v16_note('soc_siem_m2131')}) | {so.get('record_count', 0)} |",
                  f"| Programs below the 12-month active / 18-month cold log retention minimums | {so.get('retention_gap_count', 0)} |",
                  f"| Programs missing the MTTD target | {so.get('mttd_gap_count', 0)} |",
                  f"| Programs missing the MTTR target | {so.get('mttr_gap_count', 0)} |",
                  f"| Programs with unacknowledged critical alerts | {so.get('unacknowledged_crit_gap_count', 0)} |",
                  f"| Zero Trust CISA ZTMM enclaves ({BT}k_zta_cisa_ztmm_enclaves{BT}, {_v16_note('zta_cisa_ztmm')}) | {zt.get('record_count', 0)} |",
                  f"| Enclaves with phishing-resistant MFA below 90% | {zt.get('phishing_mfa_gap_count', 0)} |",
                  f"| Enclaves with east-west microsegmentation below 50% | {zt.get('microseg_gap_count', 0)} |",
                  f"| Enclaves at risk against the DoD Zero Trust FY27 target (below 60%) | {zt.get('dod_fy27_at_risk_count', 0)} |",
                  f"| OT / ICS IEC 62443 zones ({BT}k_ot_ics_iec62443_zones{BT}, {_v16_note('ot_ics_iec62443')}) | {oz.get('record_count', 0)} |",
                  f"| Zones without an enforced ESP / industrial DMZ | {oz.get('esp_dmz_gap_count', 0)} |",
                  f"| Zones without physically isolated safety-instrumented systems | {oz.get('sis_isolation_gap_count', 0)} |",
                  f"| Zones with unpatched known-exploited OT assets | {oz.get('kev_gap_count', 0)} |",
                  f"| API security gateways ({BT}k_api_security_owasp_gateways{BT}, {_v16_note('api_security_owasp')}) | {ag.get('record_count', 0)} |",
                  f"| Gateways with shadow / zombie API endpoints | {ag.get('shadow_api_gap_count', 0)} |",
                  f"| Gateways without enforced OAuth2 / mTLS | {ag.get('oauth_mtls_gap_count', 0)} |",
                  f"| Gateways without enforced rate limiting / WAF | {ag.get('rate_limit_gap_count', 0)} |",
                  f"| Modern cloud, zero-trust, OT & API domains audited (v16) | {v16.get('domains_audited', 0)} |",
                  f"| Modern cloud, zero-trust, OT & API domains with data (v16) | {v16.get('domains_with_data', 0)} |",
                  f"| Total v16 tracked records | {v16.get('total_records', 0)} |",
                  f"| Total v16 assurance gaps | {v16.get('gaps_total', 0)} |",
                  f"| Combined posture domains & pillars (live, v16) | {v16.get('combined_posture_domains_and_pillars', 0)} |",
                  "",
                  "**v16 crosswalks:** " + ", ".join(v16.get("v16_crosswalk_ids") or [])]
    v17 = rep.get("v17_workforce_endpoint_nhi_rollups") or {}
    if v17:
        def _v17_note(key):
            e = v17.get(key) or {}
            return "live" if e.get("table_present") else "not yet provisioned"
        v17s = v17.get("v17_summary") or {}
        em = v17.get("email_dmarc_phishing") or {}
        ss = v17.get("saas_sspm_oauth") or {}
        ep = v17.get("endpoint_edr_mdm_fde") or {}
        nh = v17.get("nhi_secrets_vault") or {}
        aw = v17.get("sec_awareness_board_gov") or {}
        lines += ["", f"## Enterprise Certification Pack v17 ({rep.get('v17_milestone', V17_MILESTONE)} — Workforce, Endpoint, SaaS & NHI Assurance Rollup)", "",
                  f"Target milestone: **{v17.get('milestone_posture_target', V17_POSTURE_LANDMARK)}**. "
                  f"Live posture scale: **{v17.get('posture_scale_label', '')}**.", "",
                  "| Metric | Live Value |", "|---|---|",
                  f"| Email DMARC / phishing-simulation domains ({BT}k_email_dmarc_phishing_domains{BT}, {_v17_note('email_dmarc_phishing')}) | {em.get('total_domains', 0)} |",
                  f"| Domains enforcing DMARC reject | {em.get('dmarc_reject_count', 0)} |",
                  f"| Domains not yet enforcing DMARC reject | {em.get('dmarc_reject_gap_count', 0)} |",
                  f"| Domains with phishing-simulation click rate above 4% | {em.get('phishing_click_gap_count', 0)} |",
                  f"| SaaS SSPM tenants ({BT}k_saas_sspm_tenants{BT}, {_v17_note('saas_sspm_oauth')}) | {ss.get('total_tenants', 0)} |",
                  f"| Tenants without SSO with MFA | {ss.get('sso_mfa_gap_count', 0)} |",
                  f"| Tenants without SCIM automatic deprovisioning | {ss.get('scim_deprov_gap_count', 0)} |",
                  f"| Tenants with 3 or more high-risk OAuth grants | {ss.get('oauth_risk_gap_count', 0)} |",
                  f"| Endpoint EDR / MDM / FDE fleets ({BT}k_endpoint_edr_mdm_fleets{BT}, {_v17_note('endpoint_edr_mdm_fde')}) | {ep.get('total_fleets', 0)} |",
                  f"| Endpoints across tracked fleets | {ep.get('total_endpoints', 0)} |",
                  f"| Fleets with EDR active below 95% or tamper protection off | {ep.get('edr_gap_count', 0)} |",
                  f"| Fleets with FIPS full-disk encryption below 97% | {ep.get('fde_gap_count', 0)} |",
                  f"| Fleets with CIS benchmark pass rate below 90% | {ep.get('cis_gap_count', 0)} |",
                  f"| NHI secret-vault domains ({BT}k_nhi_secret_vault_domains{BT}, {_v17_note('nhi_secrets_vault')}) | {nh.get('total_domains', 0)} |",
                  f"| Non-human identities across tracked domains | {nh.get('total_nhi_identities', 0)} |",
                  f"| Open leaked-secret alerts | {nh.get('open_leaked_secret_alerts_total', 0)} |",
                  f"| Security awareness / board governance programs ({BT}k_sec_awareness_board_programs{BT}, {_v17_note('sec_awareness_board_gov')}) | {aw.get('total_programs', 0)} |",
                  f"| Programs with annual awareness completion below 85% | {aw.get('annual_awareness_gap_count', 0)} |",
                  f"| Workforce, endpoint, SaaS & NHI auditors present (v17) | {v17s.get('auditors_present', 0)} of {v17.get('auditors_total', 0)} |",
                  f"| Workforce, endpoint, SaaS & NHI domains with data (v17) | {v17.get('domains_with_data', 0)} |",
                  f"| Total v17 tracked records | {v17s.get('total_records_tracked', 0)} |",
                  f"| Total v17 assurance gaps | {v17.get('gaps_total', 0)} |",
                  f"| Combined posture landmark (v17) | {v17s.get('combined_posture_landmark', V17_POSTURE_LANDMARK)} |",
                  "",
                  "**v17 crosswalks:** " + ", ".join(v17.get("v17_crosswalk_ids") or [])]
    v18 = rep.get("v18_sovereign_cloud_resilience_cscrm_rollups") or {}
    if v18:
        lines += ["", f"## Enterprise Certification Pack v18 ({rep.get('v18_milestone', V18_MILESTONE)} — Sovereign Cloud, Cloud Resilience & C-SCRM Rollup)", "",
                  f"Target milestone: **{v18.get('milestone_posture_target', V18_POSTURE_LANDMARK)}**. "
                  f"Live posture scale: **{v18.get('posture_scale_label', '')}**.", "",
                  "| Auditor | Register | Records | Pass | Warn | Fail | Status |", "|---|---|---|---|---|---|---|"]
        for key in V18_ROLLUP_KEYS:
            e = v18.get(key) or {}
            note = "live" if e.get("table_present") else "not yet provisioned"
            lines.append(f"| {_md(e.get('heading', key))} | {BT}{e.get('table', '')}{BT} ({note}) | {e.get('total', 0)} | "
                         f"{e.get('pass_count', 0)} | {e.get('warn_count', 0)} | {e.get('fail_count', 0)} | {e.get('overall_status', 'pass')} |")
        lines += [""]
        for key in V18_ROLLUP_KEYS:
            e = v18.get(key) or {}
            lines += [f"### {e.get('heading', key)}", "",
                      f"- Endpoint: {BT}{e.get('endpoint', '')}{BT}; demo seed codes {e.get('demo_seed_codes', '')}",
                      f"- Records: {e.get('total', 0)} (pass {e.get('pass_count', 0)}, warn {e.get('warn_count', 0)}, fail {e.get('fail_count', 0)}); status: **{e.get('overall_status', 'pass')}**", ""]
        lines += ["| v18 Aggregate | Value |", "|---|---|",
                  f"| Total auditors (v18) | {v18.get('total_auditors', 0)} |",
                  f"| Auditors present (v18) | {v18.get('auditors_present', 0)} of {v18.get('total_auditors', 0)} |",
                  f"| Total v18 tracked records | {v18.get('total_records', 0)} |",
                  f"| Total pass / warn / fail (v18) | {v18.get('total_pass', 0)} / {v18.get('total_warn', 0)} / {v18.get('total_fail', 0)} |",
                  f"| Overall v18 status | **{v18.get('overall_status', 'pass')}** |",
                  f"| Combined posture landmark (v18) | {v18.get('milestone_posture_target', V18_POSTURE_LANDMARK)} |"]
    v19 = rep.get("v19_regulated_compliance_assurance_rollups") or {}
    if v19:
        lines += ["", f"## Enterprise Certification Pack v19 ({rep.get('v19_milestone', V19_MILESTONE)} — Regulated Compliance Assurance Rollup)", "",
                  f"Target milestone: **{v19.get('milestone_posture_target', V19_POSTURE_LANDMARK)}**. "
                  f"Live posture scale: **{v19.get('posture_scale_label', '')}**.", "",
                  "| Auditor | Register | Records | Gap counts |", "|---|---|---|---|"]
        for key in V19_ROLLUP_KEYS:
            e = v19.get(key) or {}
            note = "live" if e.get("table_present") else "not yet provisioned"
            gap_txt = ", ".join(f"{g} {e.get(g, 0)}" for g in e if g.endswith("_count") or g == "overdue_poam_packages" or g == "major_nc_scopes")
            lines.append(f"| {_md(e.get('heading', key))} | {BT}{e.get('table', '')}{BT} ({note}) | {e.get('total', 0)} | {_md(gap_txt)} |")
        lines += [""]
        for key in V19_ROLLUP_KEYS:
            e = v19.get(key) or {}
            lines += [f"### {e.get('heading', key)}", "",
                      f"- Endpoint: {BT}{e.get('endpoint', '')}{BT}; demo seed codes {e.get('demo_seed_codes', '')}",
                      f"- Records ({V19_TOTAL_FIELDS[key]}): {e.get('total', 0)}", ""]
        lines += ["| v19 Aggregate | Value |", "|---|---|",
                  f"| Auditor count (v19) | {v19.get('auditor_count', 0)} |",
                  f"| Auditors present (v19) | {v19.get('auditors_present', 0)} of {v19.get('auditor_count', 0)} |",
                  f"| Total v19 tracked records | {v19.get('total_tracked_records', 0)} |",
                  f"| Total v19 assurance gaps | {v19.get('gaps_total', 0)} |",
                  f"| Combined posture landmark (v19) | {v19.get('milestone_posture_target', V19_POSTURE_LANDMARK)} |",
                  "",
                  "**v19 compliance crosswalk:** " + ", ".join(v19.get("compliance_crosswalk") or [])]
    v20 = rep.get("v20_defense_icfr_privacy_ot_rollups") or {}
    if v20:
        lines += ["", f"## Enterprise Certification Pack v20 ({rep.get('v20_milestone', V20_MILESTONE)} — Defense, ICFR, Privacy & OT Rollup)", "",
                  f"Target milestone: **{v20.get('milestone_posture_target', V20_POSTURE_LANDMARK)}**. "
                  f"Live posture scale: **{v20.get('posture_scale_label', '')}**.", "",
                  "| Auditor | Register | Records | Gap counts |", "|---|---|---|---|"]
        for key in V20_ROLLUP_KEYS:
            e = v20.get(key) or {}
            note = "live" if e.get("table_present") else "not yet provisioned"
            gap_txt = ", ".join(f"{g} {e.get(g, 0)}" for g in V20_GAP_FIELDS[key])
            lines.append(f"| {_md(e.get('heading', key))} | {BT}{e.get('table', '')}{BT} ({note}) | {e.get('total', 0)} | {_md(gap_txt)} |")
        lines += [""]
        for key in V20_ROLLUP_KEYS:
            e = v20.get(key) or {}
            lines += [f"### {e.get('heading', key)}", "",
                      f"- Endpoint: {BT}{e.get('endpoint', '')}{BT}; demo seed codes {e.get('demo_seed_codes', '')}",
                      f"- Records ({V20_TOTAL_FIELDS[key]}): {e.get('total', 0)}", ""]
        lines += ["| v20 Aggregate | Value |", "|---|---|",
                  f"| Auditor count (v20) | {v20.get('auditor_count', 0)} |",
                  f"| Auditors present (v20) | {v20.get('auditors_present', 0)} of {v20.get('auditor_count', 0)} |",
                  f"| Total v20 tracked records | {v20.get('total_tracked_records', 0)} |",
                  f"| Total v20 assurance gaps | {v20.get('gaps_total', 0)} |",
                  f"| Combined posture landmark (v20) | {v20.get('milestone_posture_target', V20_POSTURE_LANDMARK)} |",
                  "",
                  "**v20 compliance crosswalk:** " + ", ".join(v20.get("compliance_crosswalk") or [])]
    # Certification Pack v48, v49, v50, v51, v52, v53, v54, v55, v56, v57, v58, v59, v60, v61, v62, v63, v64, v65, v66, v67, v68, v69, v70, v71, v72, v73, v74, v75, v76, v77, v78, v79, v80, v81, v82, v83, v84, v85, v86, v87 and v88 rollups in the Markdown export (v88 follows v87).
    for tier, block_key, heading, groups in (
        ("v48", "v48_asvs_ics_opsres_rollups",
         "OWASP ASVS v5.0 / OWASP API Security Top 10, IEC 62443-4-2 / ISA/IEC 62443-2-1 ICS & UK FCA PS21/3 / PRA SS1/21 Ops Resilience Rollup",
         (("owasp_asvs_api_sec", "OWASP ASVS v5.0 / OWASP API Security Top 10 application and API assurance"),
          ("iec62443_ics_ot_component", "IEC 62443-4-2 / ISA/IEC 62443-2-1 industrial ICS component security"),
          ("uk_fca_pra_ops_resilience", "UK FCA PS21/3 / PRA SS1/21 ops resilience and important business services"))),
        ("v49", "v49_itad_circia_globalprivacy_rollups",
         "NIST SP 800-88 Rev 1 / DoD 5220.22-M ITAD Media Sanitization, ISO/IEC 27035 / CISA CIRCIA CSIRT & PIPEDA / LGPD / APEC CBPR Global Privacy Rollup",
         (("nist80088_itad_media_sanitization", "NIST SP 800-88 Rev 1 / DoD 5220.22-M media sanitization and ITAD asset disposal"),
          ("iso27035_circia_csirt_incident", "ISO/IEC 27035 / CISA CIRCIA 72-hour critical-infra incident reporting and CSIRT readiness"),
          ("pipeda_lgpd_apec_privacy", "PIPEDA / LGPD / APEC CBPR global cross-border privacy and data transfer"))),
        ("v50", "v50_pcissf_csms_samm_rollups",
         "PCI SSF / PCI P2PE / PCI 3DS Payment Assurance, ISO/SAE 21434 / UNECE WP.29 R155 CSMS & ISO/IEC 27034 / OWASP SAMM v2.1 Secure SDLC Rollup",
         (("pci_ssf_p2pe_3ds_payment", "PCI SSF / PCI P2PE / PCI 3DS payment software and hardware cryptographic assurance"),
          ("iso21434_unece_r155_csms", "ISO/SAE 21434 / UNECE WP.29 R155 automotive and connected-fleet CSMS cyber"),
          ("iso27034_owasp_samm_sdlc", "ISO/IEC 27034 / OWASP SAMM v2.1 secure application SDLC and threat-modeling maturity"))),
        ("v51", "v51_storage_scuba_k8s_rollups",
         "ISO/IEC 27040 / NIST SP 800-209 Enterprise Storage & Immutable Backup, CISA SCuBA / NIST SP 800-63B IAM & SaaS Tenant Baseline & NIST SP 800-190 / CIS Kubernetes Container Supply-Chain Runtime Assurance Rollup",
         (("iso27040_nist800209_storage_backup", "ISO/IEC 27040 / NIST SP 800-209 enterprise storage, immutable backup and ransomware-vault security"),
          ("cisa_scuba_nist80063b_iam_saas", "CISA SCuBA / NIST SP 800-63B enterprise identity, phishing-resistant MFA and SaaS tenant baseline"),
          ("nist800190_cis_k8s_container", "NIST SP 800-190 / CIS Kubernetes container supply-chain runtime assurance"))),
        ("v52", "v52_logging_ics_zt_rollups",
         "OMB M-21-31 / NIST SP 800-92 Enterprise Logging & EL3 SIEM, NIST SP 800-82 Rev 3 / CISA ICS/OT Purdue-Model Control-System Segmentation & NIST SP 800-207 / DoD Zero Trust v2.0 Pillar Maturity Rollup",
         (("omb_m2131_nist80092_logging_siem", "OMB M-21-31 / NIST SP 800-92 federal enterprise logging, SIEM retention and EL3 event telemetry maturity"),
          ("nist80082_cisa_ics_ot_purdue", "NIST SP 800-82 Rev 3 / CISA ICS/OT Purdue-model critical-infrastructure control-system segmentation"),
          ("nist800207_dod_zt_pillar", "NIST SP 800-207 / DoD Zero Trust Reference Architecture v2.0 enterprise pillar maturity"))),
        ("v53", "v53_llm_workforce_pentest_rollups",
         "NIST SP 800-218A / OWASP LLM Top 10 AI & Model Security, DoD 8140 / NIST SP 800-181 Cyber Workforce Readiness & NIST SP 800-115 / CREST/PTES Penetration Testing & Red-Team Validation Rollup",
         (("nist800218a_owasp_llm_ai", "NIST SP 800-218A / OWASP LLM Top 10 enterprise AI and model security"),
          ("dod8140_nist800181_cyber_workforce", "DoD 8140 / NIST SP 800-181 cyber workforce qualification and privileged-access readiness"),
          ("nist800115_crest_pentest_redteam", "NIST SP 800-115 / CREST/PTES penetration testing, red-team and attack-surface validation"))),
        ("v54", "v54_iscm_continuity_patch_rollups",
         "NIST SP 800-137 / DISA SRG/STIG ISCM Configuration Drift, NIST SP 800-34 / ISO/IEC 27031 ICT Contingency & Failover Continuity & NIST SP 800-40 Rev 4 / CISA BOD 19-02 Patch Management & Remediation SLA Rollup",
         (("nist800137_disa_srg_iscm_drift", "NIST SP 800-137 / DISA SRG/STIG information security continuous monitoring and configuration drift"),
          ("nist80034_iso27031_ict_continuity", "NIST SP 800-34 / ISO/IEC 27031 ICT contingency planning, failover exercise and cyber-resilience continuity"),
          ("nist80040_cisa_bod1902_patch_sla", "NIST SP 800-40 Rev 4 / CISA BOD 19-02 enterprise patch management and vulnerability remediation SLA"))),
        ("v55", "v55_physical_mdm_firmware_rollups",
         "NIST SP 800-53 (PE) / TIA-942 Physical Data-Center Security, NIST SP 800-124 Rev 2 / CISA Mobile MDM & Endpoint Compliance & NIST SP 800-193 / TCG TPM 2.0 Platform Firmware Resiliency & Root-of-Trust Rollup",
         (("nist80053_tia942_datacenter_physical", "NIST SP 800-53 (PE) / TIA-942 physical data-center and environmental security"),
          ("nist800124_cisa_mdm_endpoint", "NIST SP 800-124 Rev 2 / CISA mobile device MDM, BYOD and zero-trust endpoint compliance"),
          ("nist800193_tpm2_firmware_rot", "NIST SP 800-193 / TCG TPM 2.0 platform firmware resiliency, secure boot and hardware root-of-trust"))),
        ("v56", "v56_tls_forensics_keymgmt_rollups",
         "NIST SP 800-52 Rev 2 / CISA BOD 18-01 TLS & Email DMARC/STARTTLS Compliance, NIST SP 800-86 / ISO/IEC 27037 Digital Forensics & Chain-of-Custody & NIST SP 800-57 / KMIP 2.1 Cryptographic Key-Management & HSM Quorum Rollup",
         (("nist80052_bod1801_tls_email", "NIST SP 800-52 Rev 2 / CISA BOD 18-01 enterprise TLS 1.3, email DMARC/STARTTLS and cipher-suite compliance"),
          ("nist80086_iso27037_forensics_custody", "NIST SP 800-86 / ISO/IEC 27037 digital forensics, chain-of-custody and e-evidence preservation"),
          ("nist80057_kmip_hsm_keymgmt", "NIST SP 800-57 / KMIP 2.1 cryptographic key-management, HSM quorum and dual-control escrow"))),
        ("v57", "v57_cti_cui_mesh_rollups",
         "NIST SP 800-150 / OASIS STIX/TAXII 2.1 Cyber Threat Intelligence Sharing, NIST SP 800-172 Enhanced CUI & APT-Resilient Enclaves & NIST SP 800-204 Microservices & Service-Mesh mTLS Rollup",
         (("nist800150_stix_taxii_cti", "NIST SP 800-150 / OASIS STIX/TAXII 2.1 cyber threat intelligence sharing, ISAC exchange and IOC ingestion readiness"),
          ("nist800172_enhanced_cui_apt", "NIST SP 800-172 enhanced security requirements for protecting high-value CUI and APT-resilient enclaves"),
          ("nist800204_servicemesh_mtls", "NIST SP 800-204 microservices, service-mesh mTLS and east-west workload authorization"))),
        ("v58", "v58_dnssec_piv_bgp_rollups",
         "NIST SP 800-81-2 / CISA BOD 18-01 DNSSEC, RPZ & Authoritative DNS Resilience, FIPS 201-3 / NIST SP 800-73 PIV/CAC Hardware Credential Lifecycle & NIST SP 800-189 / MANRS BGP RPKI/ROA Peering Security Rollup",
         (("nist80081_dnssec_resilience", "NIST SP 800-81-2 / CISA BOD 18-01 DNSSEC, RPZ and authoritative DNS resilience"),
          ("fips201_nist80073_piv_cac", "FIPS 201-3 / NIST SP 800-73 PIV/CAC smart-card hardware credential lifecycle and PKI-bridge"),
          ("nist800189_manrs_bgp_rpki", "NIST SP 800-189 / MANRS BGP route-origin validation (RPKI/ROA) and autonomous system peering security"))),
        ("v59", "v59_sanitization_fde_config_rollups",
         "NIST SP 800-88 Rev 1 / NSA/CSS Media Sanitization, Cryptographic Erasure & ITAD Asset Disposal, NIST SP 800-111 / FIPS 140-3 Endpoint & Volume FDE & BitLocker/LUKS Key-Escrow & NIST SP 800-128 / CIS Benchmark Security-Focused Configuration Management & Baseline Change-Control Rollup",
         (("nist80088_nsa_media_sanitization", "NIST SP 800-88 Rev 1 / NSA/CSS media sanitization, cryptographic erasure and ITAD asset disposal"),
          ("nist800111_fips140_fde_escrow", "NIST SP 800-111 / FIPS 140-3 endpoint and volume full-disk encryption and BitLocker/LUKS key-escrow"),
          ("nist800128_cis_config_mgmt", "NIST SP 800-128 / CIS Benchmark security-focused configuration management and baseline change-control"))),
        ("v60", "v60_ndr_pam_slsa_rollups",
         "NIST SP 800-94 / CISA IDS/IPS & NDR Sensor Telemetry, NIST SP 800-118 / CIS Enterprise PAM, JIT Break-Glass & Session Recording & NIST SP 800-161 Rev 1 / EO 14028 OSS Provenance, SLSA Level 3 & Sigstore Attestation Rollup",
         (("nist80094_cisa_ids_ips_ndr", "NIST SP 800-94 / CISA intrusion detection/prevention (IDS/IPS) and NDR sensor telemetry"),
          ("nist800118_cis_pam_jit_session", "NIST SP 800-118 / CIS enterprise privileged access management (PAM), just-in-time break-glass and session recording"),
          ("nist800161_slsa_sigstore_oss", "NIST SP 800-161 Rev 1 / EO 14028 open-source software provenance, SLSA Level 3 and Sigstore attestation"))),
        ("v61", "v61_vpn_ipsec_entropy_rollups",
         "NIST SP 800-46 Rev 2 / CISA Enterprise Remote Access, Zero-Trust VPN/VDI & Split-Tunneling Enforcement, NIST SP 800-77 Rev 1 / RFC 9370 Post-Quantum Hybrid IPsec IKEv2 & Site-to-Site Tunnel Cryptography & NIST SP 800-90A/B/C / FIPS 186-5 Enterprise Hardware Entropy, DRBG/TRNG & Digital-Signature Algorithm Hygiene Rollup",
         (("nist80046_cisa_remote_access_vdi", "NIST SP 800-46 Rev 2 / CISA enterprise remote access, zero-trust VPN/VDI and split-tunneling enforcement"),
          ("nist80077_rfc9370_ipsec_ikev2_pqc", "NIST SP 800-77 Rev 1 / RFC 9370 post-quantum hybrid IPsec IKEv2 and site-to-site tunnel cryptography"),
          ("nist80090_fips186_entropy_drbg_sig", "NIST SP 800-90A/B/C / FIPS 186-5 enterprise hardware entropy, DRBG/TRNG and digital-signature algorithm hygiene"))),
        ("v62", "v62_nac_fw_iot_rollups",
         "NIST SP 800-153 / IEEE 802.1X Enterprise Wireless (WPA3-Enterprise / EAP-TLS), Rogue-AP & Wired NAC Port-Security, NIST SP 800-41 Rev 1 / DISA STIG Enterprise Firewall Rulebase Hygiene, Shadow-Rule & Egress Filtering & NIST SP 800-213 / EO 14028 Federal IoT Edge Device Cybersecurity Baseline, SBOM & Signed OTA Firmware Rollup",
         (("nist800153_8021x_wpa3_nac", "NIST SP 800-153 / IEEE 802.1X enterprise wireless (WPA3-Enterprise / EAP-TLS), rogue-AP and wired NAC port-security"),
          ("nist80041_stig_firewall_rulebase", "NIST SP 800-41 Rev 1 / DISA STIG enterprise firewall rulebase hygiene, shadow-rule and egress filtering"),
          ("nist800213_eo14028_iot_baseline", "NIST SP 800-213 / EO 14028 federal IoT edge device cybersecurity baseline, SBOM and signed OTA firmware"))),
        ("v63", "v63_srv_mobile_bmc_rollups",
         "NIST SP 800-123 / CIS Enterprise General Server Hardening, Minimal-Package & SSH/Kernel Baseline, NIST SP 800-163 Rev 1 / OWASP MASVS Enterprise Mobile Application Vetting, Code-Signing & SDK Privacy & NIST SP 800-147B / UEFI Secure Boot Enterprise Server BIOS/UEFI Protection & BMC/Redfish Out-of-Band Hardening Rollup",
         (("nist800123_cis_server_hardening", "NIST SP 800-123 / CIS enterprise general server hardening, minimal-package and SSH/kernel baseline"),
          ("nist800163_masvs_mobile_app_vetting", "NIST SP 800-163 Rev 1 / OWASP MASVS enterprise mobile application vetting, code-signing and SDK privacy"),
          ("nist800147b_uefi_bmc_oob", "NIST SP 800-147B / UEFI Secure Boot enterprise server BIOS/UEFI protection and BMC/Redfish out-of-band hardening"))),
        ("v64", "v64_ir_virt_edr_rollups",
         "NIST SP 800-61 Rev 3 / CISA Cyber Incident Response Playbook, Tabletop Exercise & 72-Hour CIRCIA Reporting, NIST SP 800-125 / CIS Enterprise Hypervisor & Virtualization Isolation, vSwitch Segmentation & VM Snapshot Hardening & NIST SP 800-83 Rev 1 / CISA Enterprise Malware Prevention, EDR/XDR Tamper-Protection & Ransomware Containment Rollup",
         (("nist80061_cisa_incident_response", "NIST SP 800-61 Rev 3 / CISA cyber incident response playbook, tabletop exercise and 72-hour CIRCIA reporting"),
          ("nist800125_cis_hypervisor_virt", "NIST SP 800-125 / CIS enterprise hypervisor and virtualization isolation, vSwitch segmentation and VM snapshot hardening"),
          ("nist80083_cisa_edr_ransomware", "NIST SP 800-83 Rev 1 / CISA enterprise malware prevention, EDR/XDR tamper-protection and ransomware containment"))),
        ("v65", "v65_training_dlp_telework_rollups",
         "NIST SP 800-50 Rev 1 / FISMA Enterprise Cybersecurity Awareness, Role-Based Training & Phishing-Simulation Hygiene, NIST SP 800-188 / ISO/IEC 20889 Enterprise Data De-Identification, Pseudonymization & Sensitive-Data Loss Prevention (DLP) & NIST SP 800-114 Rev 1 / CISA Enterprise Telework, BYOD & Home-Router Endpoint Security Hygiene Rollup",
         (("nist80050_fisma_security_training", "NIST SP 800-50 Rev 1 / FISMA enterprise cybersecurity awareness, role-based training and phishing-simulation hygiene"),
          ("nist800188_iso20889_dlp_deid", "NIST SP 800-188 / ISO/IEC 20889 enterprise data de-identification, pseudonymization and sensitive-data loss prevention (DLP)"),
          ("nist800114_cisa_telework_byod", "NIST SP 800-114 Rev 1 / CISA enterprise telework, BYOD and home-router endpoint security hygiene"))),
        ("v66", "v66_tprm_restoration_db_rollups",
         "NIST SP 800-53 Rev 5 / ISO/IEC 27001 Enterprise Third-Party Vendor Risk Management (TPRM), Subprocessor & SaaS Supply-Chain Hygiene, NIST SP 800-184 / CISA Enterprise Cyber Event Restoration, Immutable Cold-Vault & Bare-Metal Failover Readiness & NIST SP 800-53 Rev 5 / CIS Enterprise Database Hardening, TDE Encryption, Row-Level Isolation & Audit-Log Hygiene Rollup",
         (("nist80053_iso27001_tprm_vendor", "NIST SP 800-53 Rev 5 / ISO/IEC 27001 enterprise third-party vendor risk management (TPRM), subprocessor and SaaS supply-chain hygiene"),
          ("nist800184_cisa_cyber_restoration", "NIST SP 800-184 / CISA enterprise cyber event restoration, immutable cold-vault and bare-metal failover readiness"),
          ("nist80053_cis_database_hardening", "NIST SP 800-53 Rev 5 / CIS enterprise database hardening, TDE encryption, row-level isolation and audit-log hygiene"))),
        ("v67", "v67_apigw_cloudiam_resilience_rollups",
         "NIST SP 800-95 / OWASP API Security Top 10 Enterprise API Gateway Security, BOLA/BFLA Enforcement, Schema Checking & Rate-Limit Hygiene, NIST SP 800-210 / CISA Multi-Tenant Cloud IAM Boundaries, Cross-Account Trust Policy & ABAC Policy-as-Code & NIST SP 800-160 Vol 2 Rev 1 / CISA Enterprise Cyber-Resilient Architecture, Adaptive Segmentation & Mission-Essential Failover Rollup",
         (("nist80095_owasp_api_gateway", "NIST SP 800-95 / OWASP API Security Top 10 enterprise API gateway security, BOLA/BFLA enforcement, schema checking and rate-limit hygiene"),
          ("nist800210_cisa_cloud_iam_abac", "NIST SP 800-210 / CISA multi-tenant cloud IAM boundaries, cross-account trust policy and ABAC policy-as-code"),
          ("nist800160_cisa_cyber_resilience", "NIST SP 800-160 Vol 2 Rev 1 / CISA enterprise cyber-resilient architecture, adaptive segmentation and mission-essential failover"))),
        ("v68", "v68_crypto_pii_scap_rollups",
         "NIST SP 800-131A Rev 2 / FIPS 140-3 Cryptographic Algorithm Transition, Legacy Cipher Sunset & Post-Quantum Readiness, NIST SP 800-122 / OMB M-17-12 Enterprise PII Protection, Minimization, Breach Response & Privacy-Impact Hygiene & NIST SP 800-70 Rev 4 / DISA STIG Enterprise Security Checklist, SCAP/OVAL Baseline Compliance & Waiver Governance Rollup",
         (("nist800131a_fips140_crypto_sunset", "NIST SP 800-131A Rev 2 / FIPS 140-3 cryptographic algorithm transition, legacy cipher sunset and post-quantum readiness"),
          ("nist800122_omb_m1712_pii_privacy", "NIST SP 800-122 / OMB M-17-12 enterprise PII protection, minimization, breach response and privacy-impact hygiene"),
          ("nist80070_disa_scap_checklist", "NIST SP 800-70 Rev 4 / DISA STIG enterprise security checklist, SCAP/OVAL baseline compliance and waiver governance"))),
        ("v69", "v69_risk_hva_sdlc_rollups",
         "NIST SP 800-30 Rev 1 / ISO/IEC 27005 Enterprise Threat-Modeling, Risk-Register Scoring & Residual-Risk Acceptance, NIST SP 800-60 Vol 1 / FIPS 199 Enterprise Information-Type Mapping, CIA Impact Categorization & High-Value Asset (HVA) Boundary & NIST SP 800-64 Rev 2 / OWASP SAMM Enterprise Secure SDLC Gate, Threat-Design Review & Release-Security Sign-Off Rollup",
         (("nist80030_iso27005_risk_assessment", "NIST SP 800-30 Rev 1 / ISO/IEC 27005 enterprise threat-modeling, risk-register scoring and residual-risk acceptance"),
          ("nist80060_fips199_hva_categorization", "NIST SP 800-60 Vol 1 / FIPS 199 enterprise information-type mapping, CIA impact categorization and High-Value Asset (HVA) boundary"),
          ("nist80064_owasp_samm_sdlc", "NIST SP 800-64 Rev 2 / OWASP SAMM enterprise secure SDLC gate, threat-design review and release-security sign-off"))),
        ("v70", "v70_rmf_assessment_isa_rollups",
         "NIST SP 800-37 Rev 2 / OMB Circular A-130 Enterprise RMF Lifecycle, Ongoing Authorization & POA&M Governance, NIST SP 800-53A Rev 5 / ISO/IEC 19011 Enterprise Security Control Assessment, Independent Testing & Evidence-Sampling & NIST SP 800-47 Rev 1 / OMB M-22-09 Enterprise System Interconnection Security Agreement (ISA), MOU & Cross-Domain Data-Exchange Rollup",
         (("nist80037_omb_a130_rmf_poam", "NIST SP 800-37 Rev 2 / OMB Circular A-130 enterprise RMF lifecycle, ongoing authorization and POA&M governance"),
          ("nist80053a_iso19011_control_assessment", "NIST SP 800-53A Rev 5 / ISO/IEC 19011 enterprise security control assessment, independent testing and evidence-sampling"),
          ("nist80047_isa_mou_interconnection", "NIST SP 800-47 Rev 1 / OMB M-22-09 enterprise system interconnection security agreement (ISA), MOU and cross-domain data-exchange"))),
        ("v71", "v71_exit_ipv6_boardgov_rollups",
         "NIST SP 800-53 Rev 5 / ISO/IEC 27036 Enterprise Cloud/SaaS Exit-Strategy, Data-Portability & Vendor Offboarding, OMB M-21-07 / NIST SP 800-119 Enterprise IPv6-Only Transition, Dual-Stack Parity & Federal Network Addressing & ISO/IEC 27014 / NIST CSF 2.0 GV Enterprise Board-Level Cyber Governance, CISO Charter & Risk-Appetite Oversight Rollup",
         (("nist80053_iso27036_cloud_exit_offboard", "NIST SP 800-53 Rev 5 / ISO/IEC 27036 enterprise cloud/SaaS exit-strategy, data-portability and vendor offboarding"),
          ("omb_m2107_ipv6_transition", "OMB M-21-07 / NIST SP 800-119 enterprise IPv6-only transition, dual-stack parity and federal network addressing"),
          ("iso27014_board_cyber_governance", "ISO/IEC 27014 / NIST CSF 2.0 GV enterprise board-level cyber governance, CISO charter and risk-appetite oversight"))),
        ("v72", "v72_seg_paw_arb_rollups",
         "ISO/IEC 27033 / NIST SP 800-53 SC-7 Enterprise Network Segmentation, Micro-Segmentation & East-West Traffic Isolation, NIST SP 800-53 Rev 5 / CIS Enterprise Privileged Workstation (PAW), Jump-Host & Out-of-Band Management Enclave & NIST SP 800-53 Rev 5 / ISO/IEC 27002 Enterprise Security Architecture Review Board (ARB), Exception-Waiver & Compensating-Control Rollup",
         (("iso27033_network_segmentation", "ISO/IEC 27033 / NIST SP 800-53 SC-7 enterprise network segmentation, micro-segmentation and east-west traffic isolation"),
          ("cis_paw_jumphost_oob_mgmt", "NIST SP 800-53 Rev 5 / CIS enterprise privileged workstation (PAW), jump-host and out-of-band management enclave"),
          ("iso27002_arb_waiver_exception", "NIST SP 800-53 Rev 5 / ISO/IEC 27002 enterprise security architecture review board (ARB), exception-waiver and compensating-control"))),
        ("v73", "v73_allowlist_piv_rf_rollups",
         "NIST SP 800-167 / CIS Enterprise Application Allowlisting & Code-Signing Integrity, NIST SP 800-157 / FIPS 201-3 Derived PIV, Smartcard & Hardware FIDO2 Token Lifecycle & NIST SP 800-121 / CIS Enterprise Bluetooth, IoT & Short-Range RF Wireless Security Rollup",
         (("nist800167_app_allowlist_codesign", "NIST SP 800-167 / CIS enterprise application allowlisting and code-signing integrity"),
          ("nist800157_derived_piv_fido2", "NIST SP 800-157 / FIPS 201-3 derived PIV, smartcard and hardware FIDO2 token lifecycle"),
          ("nist800121_bluetooth_rf_wireless", "NIST SP 800-121 / CIS enterprise Bluetooth, IoT and short-range RF wireless security"))),
        ("v74", "v74_ztna_waf_redaction_rollups",
         "NIST SP 800-113 / CISA ZTMM Enterprise SSL/TLS VPN & Zero-Trust Remote Access Gateway, NIST SP 800-44 / OWASP Enterprise Public Web Server, Reverse-Proxy & WAF Hardening & ISO/IEC 27038 / NIST SP 800-53 Enterprise Digital Redaction, FOIA Release & Controlled-Data Sanitization Rollup",
         (("nist800113_sslvpn_ztna_gateway", "NIST SP 800-113 / CISA ZTMM enterprise SSL/TLS VPN and zero-trust remote access gateway"),
          ("nist80044_webserver_waf_hardening", "NIST SP 800-44 / OWASP enterprise public web server, reverse-proxy and WAF hardening"),
          ("iso27038_digital_redaction_foia", "ISO/IEC 27038 / NIST SP 800-53 enterprise digital redaction, FOIA release and controlled-data sanitization"))),
        ("v75", "v75_voip_pacs_forensics_rollups",
         "NIST SP 800-58 / RFC 3261/3711 Enterprise VoIP, SIP Trunk & Unified Communications Security, NIST SP 800-116 / FIPS 201-3 PIV PACS & FICAM Badge Assurance & NIST SP 800-101 / SWGDE Mobile Device Forensics & Extraction Evidence Assurance Rollup",
         (("nist80058_voip_sip_uc", "NIST SP 800-58 / RFC 3261/3711 enterprise VoIP, SIP trunk and unified communications security"),
          ("nist800116_piv_pacs_badge", "NIST SP 800-116 / FIPS 201-3 PIV physical access control system (PACS) and FICAM badge assurance"),
          ("nist800101_mobile_forensics_extraction", "NIST SP 800-101 / SWGDE mobile device forensics and extraction evidence assurance"))),
        ("v76", "v76_piv_ra_facility_peripheral_rollups",
         "NIST SP 800-79-2 / FIPS 201-3 PIV Card Issuer & PKI Registration Authority Reliability, NIST SP 800-202 / ANSI/ISA-62443 Building Control, BACnet/HVAC & Smart Facility OT Security & NIST SP 800-183 / CIS Enterprise Printer, MFD, IP Camera & Edge Peripheral Hardening Rollup",
         (("nist80079_piv_issuer_ra", "NIST SP 800-79-2 / FIPS 201-3 PIV Card Issuer and PKI Registration Authority reliability"),
          ("nist800202_bacnet_hvac_facility", "NIST SP 800-202 / ANSI/ISA-62443 building control, BACnet/HVAC and smart facility OT security"),
          ("nist800183_mfd_camera_peripheral", "NIST SP 800-183 / CIS enterprise printer, MFD, IP camera and edge peripheral hardening"))),
        ("v77", "v77_metrics_ial_fal_rollups",
         "NIST SP 800-100 / ISO/IEC 27004 Information Security Governance, Metrics & Measurement, NIST SP 800-63A / ISO/IEC 29115 Identity Proofing, Enrollment & IAL2/IAL3 Assurance & NIST SP 800-63C / OIDC/SAML Federation & FAL2/FAL3 Assertion Assurance Rollup",
         (("nist800100_iso27004_sec_metrics", "NIST SP 800-100 / ISO/IEC 27004 information security governance, metrics and measurement"),
          ("nist80063a_iso29115_ial_proofing", "NIST SP 800-63A / ISO/IEC 29115 identity proofing, enrollment and IAL2/IAL3 assurance"),
          ("nist80063c_oidc_saml_fal_federation", "NIST SP 800-63C / OIDC/SAML federation and FAL2/FAL3 assertion assurance"))),
        ("v78", "v78_ssp_ttx_hipaa_rollups",
         "NIST SP 800-18 / OMB A-130 System Security Plan (SSP) & Boundary Governance, NIST SP 800-84 / CISA Tabletop Exercise (TTX) & Cyber Drill Readiness & NIST SP 800-66 Rev 2 / OCR HIPAA Security Rule Safeguards Rollup",
         (("nist80018_ssp_boundary_governance", "NIST SP 800-18 / OMB A-130 system security plan (SSP) and boundary governance"),
          ("nist80084_cisa_tabletop_drill", "NIST SP 800-84 / CISA tabletop exercise (TTX) and cyber drill readiness"),
          ("nist80066_ocr_hipaa_safeguards", "NIST SP 800-66 Rev 2 / OCR HIPAA Security Rule safeguards"))),
        ("v79", "v79_crypto_cloud_windows_rollups",
         "NIST SP 800-175B & FIPS 140-3 Cryptographic Module & Digital Signature Assurance, NIST SP 800-144 & OMB Cloud Smart Public Cloud Shared-Responsibility Governance & NIST SP 800-68 & DISA STIG Windows Enterprise Workstation & AD GPO Hardening Rollup",
         (("nist800175b_fips140_crypto_sig", "NIST SP 800-175B & FIPS 140-3 cryptographic module and digital signature assurance"),
          ("nist800144_cloud_shared_resp", "NIST SP 800-144 & OMB Cloud Smart public cloud shared-responsibility governance"),
          ("nist80068_stig_windows_gpo", "NIST SP 800-68 & DISA STIG Windows enterprise workstation and AD GPO hardening"))),
        ("v80", "v80_ckms_ipv6_energy_rollups",
         "NIST SP 800-152 & OASIS KMIP 2.1 Enterprise Cryptographic Key Management System (CKMS) Lifecycle, NIST SP 800-119 & RFC 9099 Enterprise IPv6 Dual-Stack & Neighbor Security & ISO/IEC 27019:2024 Energy Utility Process-Control & Smart-Grid AMI/DER Security Rollup",
         (("nist800152_kmip_ckms_lifecycle", "NIST SP 800-152 & OASIS KMIP 2.1 enterprise cryptographic key management system (CKMS) lifecycle"),
          ("nist800119_rfc9099_ipv6_sec", "NIST SP 800-119 & RFC 9099 enterprise IPv6 dual-stack and neighbor security"),
          ("iso27019_energy_ami_der", "ISO/IEC 27019:2024 energy utility process-control and smart-grid AMI/DER security"))),
        ("v81", "v81_email_pqc_evidence_rollups",
         "NIST SP 800-177 Rev 1 & CISA BOD 18-01 Trustworthy Email Security, NIST SP 800-208 Stateful Hash-Based Signatures (LMS/XMSS) & PQC Firmware Code-Signing & ISO/IEC 27042 & SWGDE Digital Evidence Analysis & Forensic Lab Validation Rollup",
         (("nist800177_bod1801_email_sec", "NIST SP 800-177 Rev 1 & CISA BOD 18-01 trustworthy email security"),
          ("nist800208_lms_xmss_pqc_sig", "NIST SP 800-208 stateful hash-based signatures (LMS/XMSS) and PQC firmware code-signing"),
          ("iso27042_digital_evidence_lab", "ISO/IEC 27042 & SWGDE digital evidence analysis and forensic lab validation"))),
        ("v82", "v82_abac_erm_privacy_rollups",
         "NIST SP 800-162 Enterprise Attribute-Based Access Control (ABAC) Policy Engine & XACML/OPA Governance, NIST SP 800-221 Enterprise Impact of ICT Risk Management (ERM) Governance & NIST SP 800-226 Guidelines for Evaluating Differential Privacy Guarantees Rollup",
         (("nist800162_abac_policy_engine", "NIST SP 800-162 enterprise attribute-based access control (ABAC) policy engine and XACML/OPA governance"),
          ("nist800221_ict_erm_risk", "NIST SP 800-221 enterprise impact of ICT risk management (ERM) governance"),
          ("nist800226_diff_privacy", "NIST SP 800-226 guidelines for evaluating differential privacy guarantees"))),
        ("v83", "v83_hpc_pqc_incident_rollups",
         "NIST SP 800-223 High-Performance Computing (HPC) Security & Research Enclave, NIST FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA) Enterprise PQC Migration & Hybrid TLS & ISO/IEC 27041 & ISO/IEC 27043 Incident Investigation Readiness & Forensic Method Assurance Rollup",
         (("nist800223_hpc_enclave_sec", "NIST SP 800-223 high-performance computing (HPC) security and research enclave"),
          ("fips203_204_205_pqc_migration", "NIST FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA) enterprise PQC migration and hybrid TLS"),
          ("iso27041_27043_incident_assurance", "ISO/IEC 27041 & ISO/IEC 27043 incident investigation readiness and forensic method assurance"))),
        ("v84", "v84_idps_senl_macos_rollups",
         "ISO/IEC 27039 Intrusion Detection & Prevention System (IDPS) Selection & Tuning, NIST SP 800-215 Guide to a Secure Enterprise Network Landscape (SENL) & NIST SP 800-179 Rev 1 Guide to Securing Apple macOS Enterprise Endpoints Rollup",
         (("iso27039_idps_tuning", "ISO/IEC 27039 intrusion detection and prevention system (IDPS) selection and tuning"),
          ("nist800215_senl_net_arch", "NIST SP 800-215 guide to a secure enterprise network landscape (SENL)"),
          ("nist800179_macos_endpoint_sec", "NIST SP 800-179 Rev 1 guide to securing Apple macOS enterprise endpoints"))),
        ("v85", "v85_rfid_esi_policy_rollups",
         "NIST SP 800-98 Guidelines for Securing Radio Frequency Identification (RFID) Systems & Defense Asset-Tracking, ISO/IEC 27050 Electronic Evidence Preservation & Legal-Hold Governance & NIST SP 800-192 Verification & Test Methods for Access Control Policies Rollup",
         (("nist80098_rfid_supply_chain", "NIST SP 800-98 guidelines for securing radio frequency identification (RFID) systems and defense asset-tracking"),
          ("iso27050_legal_hold_esi", "ISO/IEC 27050 electronic evidence preservation and legal-hold governance"),
          ("nist800192_access_policy_test", "NIST SP 800-192 verification and test methods for access control policies"))),
        ("v86", "v86_threat_siem_5g_rollups",
         "NIST SP 800-154 Data-Centric System Threat Modeling & Attack-Vector Governance, ISO/IEC 27044 SIEM Operations & Detection Engineering Governance & NIST SP 800-217 Enterprise 5G Private Network & Network-Slicing Security Rollup",
         (("nist800154_data_threat_model", "NIST SP 800-154 data-centric system threat modeling and attack-vector governance"),
          ("iso27044_siem_detection_ops", "ISO/IEC 27044 SIEM operations and detection engineering governance"),
          ("nist800217_5g_private_net", "NIST SP 800-217 enterprise 5G private network and network-slicing security"))),
        ("v87", "v87_cloudapi_vrot_privacy_rollups",
         "NIST SP 800-228 Cloud-Native API Protection & Mesh-Gateway Security, ISO/IEC 27070 Virtualized Root-of-Trust (vRoT) & Confidential VM Attestation & ISO/IEC 29100 Privacy Framework & PII Principal Consent Lifecycle Rollup",
         (("nist800228_cloud_api_prot", "NIST SP 800-228 cloud-native API protection and mesh-gateway security"),
          ("iso27070_vrot_confidential_vm", "ISO/IEC 27070 virtualized root-of-trust (vRoT) and confidential VM attestation"),
          ("iso29100_pii_consent_privacy", "ISO/IEC 29100 privacy framework and PII principal consent lifecycle"))),
        ("v88", "v88_devsecops_pia_hsn_rollups",
         "NIST SP 800-204C DevSecOps Primitives & Microservice CI/CD Attestation, ISO/IEC 29134 Privacy Impact Assessment (PIA) Methodology & Governance & NIST IR 8441 Hybrid Satellite Network (HSN) & Space Ground-Segment Cybersecurity Rollup",
         (("nist800204c_devsecops_cicd", "NIST SP 800-204C DevSecOps primitives and microservice CI/CD attestation"),
          ("iso29134_privacy_impact_pia", "ISO/IEC 29134 privacy impact assessment (PIA) methodology and governance"),
          ("nist8441_hybrid_satellite_hsn", "NIST IR 8441 hybrid satellite network (HSN) and space ground-segment cybersecurity"))),
        ("v89", "v89_crypto_pii_bios_rollups",
         "NIST SP 800-175A Cryptographic Standards & Security-Strength Governance, ISO/IEC 29151 PII Protection Controls & Data-Processor Safeguards & NIST SP 800-155 BIOS Integrity Measurement & Measured-Boot Attestation Rollup",
         (("nist800175a_crypto_strength", "NIST SP 800-175A cryptographic standards and security-strength governance"),
          ("iso29151_pii_controls", "ISO/IEC 29151 PII protection controls and data-processor safeguards"),
          ("nist800155_bios_integrity_meas", "NIST SP 800-155 BIOS integrity measurement and measured-boot attestation"))),
        ("v90", "v90_cloudarch_telecom_lte_rollups",
         "NIST SP 800-146 Cloud Computing Synopsis & Service-Model Architecture Governance, ISO/IEC 27011 Telecommunications Infrastructure Security Management & NIST SP 800-187 LTE Cellular Core & eNodeB Radio-Access Security Rollup",
         (("nist800146_cloud_arch_model", "NIST SP 800-146 cloud computing synopsis and service-model architecture governance"),
          ("iso27011_telecom_isms", "ISO/IEC 27011 telecommunications infrastructure security management"),
          ("nist800187_lte_cellular_core", "NIST SP 800-187 LTE cellular core and eNodeB radio-access security"))),
        ("v91", "v91_pbkdf_sectorisms_keygen_rollups",
         "NIST SP 800-132 Password-Based Key Derivation (PBKDF2 / Argon2id) & Key-Stretching Governance, ISO/IEC 27009 Sector-Specific ISMS Controls & Domain Profile Governance & NIST SP 800-133 Cryptographic Key Generation & Seed-Entropy Assurance Rollup",
         (("nist800132_pbkdf_key_stretch", "NIST SP 800-132 password-based key derivation (PBKDF2 / Argon2id) and key-stretching governance"),
          ("iso27009_sector_isms_profile", "ISO/IEC 27009 sector-specific ISMS controls and domain profile governance"),
          ("nist800133_crypto_keygen_seed", "NIST SP 800-133 cryptographic key generation and seed-entropy assurance"))),
        ("v92", "v92_protokdf_interorg_keyestab_rollups",
         "NIST SP 800-135 Protocol-Specific Key Derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) Governance, ISO/IEC 27010 Inter-Sector & Inter-Organizational Information Sharing Security & NIST SP 800-56C Key-Derivation Methods in Key-Establishment Schemes Rollup",
         (("nist800135_protocol_kdf", "NIST SP 800-135 protocol-specific key derivation (TLS / IKEv2 / SSH / SNMPv3 KDF) governance"),
          ("iso27010_interorg_sharing", "ISO/IEC 27010 inter-sector & inter-organizational information sharing security"),
          ("nist80056c_key_establishment_kdf", "NIST SP 800-56C key-derivation methods in key-establishment schemes"))),
    ):
        blk = rep.get(block_key) or {}
        if not blk:
            continue
        summ = blk.get(tier + "_summary") or {}
        lines += ["", f"## Enterprise Certification Pack {tier} ({rep.get(tier + '_milestone', '')} - {heading})", "",
                  f"| {tier} Domain | Records | Compliant | At Risk | Non-Compliant | Portfolio (USD) | At Risk (USD) | Readiness | Register |",
                  "|---|---|---|---|---|---|---|---|---|"]
        for key, label in groups:
            e = blk.get(key) or {}
            note = "live" if e.get("register_present") else "not yet provisioned"
            lines.append(
                f"| {_md(label)} | {e.get('total_records', 0)} | {e.get('compliant_count', 0)} | "
                f"{e.get('at_risk_count', 0)} | {e.get('non_compliant_count', 0)} | "
                f"{float(e.get('portfolio_value_usd', 0.0) or 0.0):,.2f} | "
                f"{float(e.get('at_risk_value_usd', 0.0) or 0.0):,.2f} | "
                f"{float(e.get('readiness_pct', 0.0) or 0.0):.1f}% | {note} |")
        lines += ["",
                  f"| {tier} Combined | Value |", "|---|---|",
                  f"| Total records ({tier}) | {summ.get('total_records', 0)} |",
                  f"| Compliant records ({tier}) | {summ.get('compliant_records', 0)} |",
                  f"| At-risk records ({tier}) | {summ.get('at_risk_records', 0)} |",
                  f"| Non-compliant records ({tier}) | {summ.get('non_compliant_records', 0)} |",
                  f"| Total portfolio USD ({tier}) | {float(summ.get('total_portfolio_usd', 0.0) or 0.0):,.2f} |",
                  f"| At risk or non-compliant USD ({tier}) | {float(summ.get('at_risk_or_non_compliant_usd', 0.0) or 0.0):,.2f} |",
                  f"| Combined readiness ({tier}) | {float(summ.get('combined_readiness_pct', 0.0) or 0.0):.1f}% |",
                  f"| Status ({tier}) | {_md(summ.get('status', 'empty'))} |",
                  ""]
    lines += ["", "## Attestation Manifest", "", "| Evidence Endpoint | Domain | Frameworks |", "|---|---|---|"]
    for a in rep["attestation_manifest"]:
        lines.append(f"| {BT}{a['endpoint']}{BT} | {_md(a['domain'])} | {_md(', '.join(a['frameworks']))} |")
    lines += ["", "**Regulatory frameworks:** " + ", ".join(rep["frameworks"]), "", "## Blockers", ""]
    if rep["blockers"]:
        for b in rep["blockers"]:
            lines.append(f"- **{_md(b['pillar'])}:** {_md(b['detail'])}")
    else:
        lines.append("- No critical blockers detected.")
    lines += ["", "## Executive Next Actions", ""]
    for a in rep["executive_next_actions"]:
        lines.append(f"- **[{a['priority']}] {_md(a['pillar'])}:** {_md(a['action'])}")
    lines += [
        "",
        "## Executive Sign-Off",
        "",
        "| Role | Name | Signature | Date |",
        "|---|---|---|---|",
        "| Chief Executive Officer | | | |",
        "| Chief Financial Officer | | | |",
        "| Chief Information Security Officer | | | |",
        "| Contracts / Compliance Officer | | | |",
        "",
        f"_Generated by MMIT {rep['release_milestone']} from live instance data. Scores are readiness indicators, not a third-party certification._",
    ]
    return "\n".join(lines) + "\n"


@router.get("/api/v1/exec/enterprise-certification-pack")
def api_exec_enterprise_certification_pack(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    p = request.query_params
    fmt = str(p.get("format") or "json").strip().lower()
    caller_org = tok.get("org_id") if isinstance(tok, dict) else None
    rep = build_enterprise_certification_pack(org_label=p.get("org_label"), org_id=caller_org)
    if fmt in ("md", "markdown"):
        return Response(
            render_certification_pack_markdown(rep),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mmit-1.0.0-beta.1-enterprise-certification-pack.md"'},
        )
    return JSONResponse(rep)
