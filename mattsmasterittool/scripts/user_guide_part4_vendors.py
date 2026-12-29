"""Vendor device instructions for user-guide Part IV.

Only features confirmed in the application code or docs/TESTING-MATRIX.md are
described. Tier labels are the Appendix B labels. Lab hostnames, addresses,
serials and model details from the matrix are not copied here.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LIVE = "Live device"
PUBLIC = "Public API"
SIM = "Sandbox or simulated"
LOGIC = "Not yet tested (logic only)"


def iosxe_connector_present() -> bool:
    return (ROOT / "app" / "p4" / "iosxe.py").is_file()


def _table(rows: list[tuple]) -> list[str]:
    # Each row is (feature, what it does, changes the device, tier, source).
    # The source is the feature name in docs/TESTING-MATRIX.md and is not rendered.
    lines = [
        "| Feature | What it does | Changes the device | Testing tier |",
        "|---|---|---|---|",
    ]
    for row in rows:
        feature, what, changes, tier = row[:4]
        lines.append(f"| {feature} | {what} | {changes} | {tier} |")
    return lines


def _steps(items: list[str]) -> list[str]:
    return [f"{i}. {text}" for i, text in enumerate(items, 1)]


COMMON_ADD = (
    "Open **Devices** (`/monitoring`) and choose **Add device** (`/monitoring/add`). "
    "Pick the vendor, then the collection method, and save the credential. "
    "Credentials are stored encrypted."
)
COMMON_BACKUP = (
    "Open **Device configs** (`/netcfg`), add a backup target for the device, "
    "and choose **Pull now** on the device page. A pull reads the configuration. "
    "It does not change the device."
)
COMMON_COMPLIANCE = (
    "Open **Compliance > Devices** (`/compliance/devices`) and open the device "
    "to review its STIG or compliance results from the saved configuration."
)
COMMON_CERT = (
    "Open **Certificate automation** (`/certauto`). Inspection and staging do not "
    "push to a device. A push or 1-click rotate needs an approved change, and "
    "**Roll back** removes the certificate object MMIT created."
)


def vendor_blocks() -> dict[str, list[str]]:
    blocks: dict[str, list[str]] = {}

    blocks["Palo Alto"] = [
        "MMIT can monitor a PAN-OS firewall or Panorama, back up its configuration, check firmware, plan or run a PAN-OS upgrade (checked with simulated devices), review STIG and compliance results, deploy or rotate a certificate, and pull a read-only diagnostics bundle for a vendor support case.",
        "",
        "**Before you start.** Use an API key from a read-only administrator, or a read-only SSH account. The Add device page says the API role should allow XML API operational requests only, with configuration and commit disabled. Permit HTTPS or SSH from this MMIT server.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For Palo Alto, choose API key / token or read-only SSH.",
            COMMON_BACKUP + " For a Panorama-managed firewall, the backup uses the effective running configuration, which includes settings pushed from Panorama.",
            "Open **Network devices** (`/netpatch`) to plan a PAN-OS or Panorama upgrade. A plan is an approval-gated runbook. PAN-OS and Panorama plans can also be executed over the XML API after a dry-run pre-flight and a typed confirmation. A Panorama-managed firewall is not planned above its Panorama version. Checking firmware was tested on live devices. Planning and executing upgrades have been tested only against simulated devices; there is no record of MMIT upgrading a real PAN-OS firewall or Panorama. Verify your upgrade procedure before you execute it.",
            COMMON_COMPLIANCE,
            COMMON_CERT + " PAN-OS bindings include the management UI, GlobalProtect gateway or portal, IPsec IKE gateway, and an SSL/TLS service profile.",
            "On a vendor support case, use **Pull diagnostics & tech-support bundle**. The live pull is read-only and redacts secrets.",
        ]),
        "",
        "**Changes the device.** Monitoring, configuration backup, compliance review, certificate inspection, and diagnostics pulls are read-only. Certificate push or rotate, and an executed PAN-OS upgrade, change the device.",
        "",
        "**Limits.** A Panorama-managed firewall is handled differently from a standalone firewall. Do not treat a controller-managed target as a direct deploy.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("Monitoring", "Reads device identity and status over the API or SSH.", "No", LIVE, "Palo Alto PAN-OS & Panorama"),
            ("Configuration backup", "Stores the running configuration from Device configs.", "No", LIVE, "Palo Alto PAN-OS & Panorama"),
            ("Firmware check", "Checks the installed PAN-OS or Panorama version.", "No", LIVE, "Palo Alto PAN-OS & Panorama"),
            ("Upgrade planning and execution", "Creates an approval-gated upgrade plan and can execute it.", "Only if an upgrade is executed", SIM),
            ("STIG and compliance", "Evaluates the saved configuration against the assigned checks.", "No", LIVE, "Palo Alto PAN-OS & Panorama"),
            ("Certificate deploy", "Pushes or rotates a certificate, including direct and Panorama template-stack targets.", "Yes", LIVE, "Palo Alto PAN-OS & Panorama"),
            ("Diagnostics bundle", "Pulls a read-only tech-support bundle onto a vendor support case.", "No", LIVE, "Vendor Case Diagnostics & Tech-Support Pull"),
            ("Exposure cross-check", "Compares perimeter allows with host listeners.", "No", LIVE, "Perimeter vs. Host Exposure Cross-Check (B-93)"),
        ]),
        "",
    ]

    blocks["FortiGate"] = [
        "MMIT can monitor a FortiGate, back up its configuration, check firmware, prepare or run a gated upgrade or downgrade (checked with simulated devices), review STIG and compliance results, push or roll back a certificate, and pull a read-only diagnostics bundle.",
        "",
        "**Before you start.** Create a REST API administrator with a read-only admin profile, or an SSH administrator with the same read-only profile. Trusted hosts should be limited to this MMIT server. The API key is shown once.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For FortiGate, choose API key / token or read-only SSH.",
            COMMON_BACKUP + " SSH pulls do not accept the FortiGate login banner unless you turn that option on for the connection. Accepting the banner changes nothing on the firewall.",
            "Open **Network devices** (`/netpatch`) and open the FortiGate upgrade page for the plan. The pre-flight is read-only. Execution needs the typed confirmation. A FortiManager-managed FortiGate should be upgraded from FortiManager; use this page for the read-only pre-flight only. Checking firmware was tested on a live device. Planning and executing upgrades or downgrades have been tested only against simulated devices; there is no record of MMIT upgrading a real FortiGate. Verify your upgrade procedure before you execute it.",
            COMMON_COMPLIANCE,
            COMMON_CERT + " FortiGate bindings include the admin GUI, IPsec, and SSL-VPN.",
            "On a vendor support case, use **Pull diagnostics & tech-support bundle**. The live pull is read-only.",
        ]),
        "",
        "**Changes the device.** Monitoring, backup, firmware pre-flight, compliance review, and diagnostics are read-only. A certificate push or rotate, and an executed upgrade or downgrade, change the device.",
        "",
        "**Limits.** FortiManager controller push is not the same as a direct FortiGate change.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("Monitoring", "Reads FortiOS status over the REST API or SSH.", "No", LIVE, "Fortinet FortiGate / FortiManager"),
            ("Configuration backup", "Stores the FortiGate configuration.", "No", LIVE, "Fortinet FortiGate / FortiManager"),
            ("Firmware check", "Reads the installed FortiOS version.", "No", LIVE, "Fortinet FortiGate / FortiManager"),
            ("Upgrade or downgrade planning and execution", "Runs a pre-flight, then a gated upgrade or downgrade.", "Only if the upgrade or downgrade is executed", SIM),
            ("STIG and compliance", "Evaluates the saved configuration.", "No", LIVE, "Fortinet FortiGate / FortiManager"),
            ("Certificate push, readback and rollback", "Pushes a certificate, reads it back, and can roll it back.", "Yes", LIVE, "Fortinet FortiGate / FortiManager"),
            ("FortiManager controller push", "Controller-managed push guardrail.", "Yes, on the managed device", SIM),
            ("Diagnostics bundle", "Pulls a read-only tech-support bundle onto a vendor support case.", "No", LIVE, "Vendor Case Diagnostics & Tech-Support Pull"),
            ("Exposure cross-check", "Compares perimeter allows with host listeners.", "No", LIVE, "Perimeter vs. Host Exposure Cross-Check (B-93)"),
        ]),
        "",
    ]

    cisco_steps = [
        COMMON_ADD + " For Cisco IOS, NX-OS or ASA, choose read-only SSH. For locally managed FTD, choose the FDM API with a read-only user.",
        COMMON_BACKUP + " Cisco backup uses SSH. FTD backup uses the FDM API and issues GET requests only.",
        "A tenant admin can open **Device sources** (`/integrations/device-sources`) to add read-only Catalyst Center, SD-WAN, or Meraki connections and sync inventory.",
        COMMON_COMPLIANCE,
        COMMON_CERT + " The certificate adapter list includes Cisco FTD.",
    ]
    cisco_limit = "FMC policy push, Cisco SD-WAN inventory sync, and ASA configuration parsing have been checked with simulated devices or automated tests only."
    blocks["Cisco"] = [
        "MMIT can collect Cisco inventory, back up Cisco configurations, review compliance evidence, sync read-only controller inventory, and deploy certificates where an adapter is installed.",
        "",
        "**Before you start.** For Cisco IOS, use a privilege 1 SSH account, which is limited to show commands. NX-OS can use the network-operator role. ASA can use privilege 1. Locally managed FTD uses an FDM read-only user. FTD managed by FMC does not offer the FDM REST API.",
        "",
        "**Steps**",
        "",
        *_steps(cisco_steps),
        "",
        "**Changes the device.** Inventory, backup, controller sync, and compliance review are read-only. Certificate deploy changes the device.",
        "",
        f"**Limits.** {cisco_limit}",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("ASA configuration parsing and STIG evidence", "Parses ASA configuration for compliance evidence.", "No", SIM),
            ("FTD certificate inventory", "Lists certificates on standalone FTD.", "No", LIVE, "Cisco FTD / FMC"),
            ("FTD certificate deploy", "Deploys a certificate to standalone FTD.", "Yes", LIVE, "Cisco FTD / FMC"),
            ("FMC policy push", "Controller policy push.", "Yes", SIM),
            ("NX-OS inventory", "Read-only device source.", "No", PUBLIC, "Cisco NX-OS"),
            ("ACI inventory", "Read-only APIC inventory.", "No", PUBLIC, "Cisco ACI (APIC)"),
            ("Meraki inventory", "Read-only Meraki Dashboard inventory.", "No", PUBLIC, "Cisco Meraki"),
            ("Catalyst Center inventory", "Read-only Catalyst Center sync from Device sources.", "No", PUBLIC, "Cisco Catalyst Center"),
            ("SD-WAN inventory", "Read-only Cisco SD-WAN sync from Device sources.", "No", SIM),
        ]),
        "",
    ]

    blocks["Juniper"] = [
        "MMIT can inventory Junos over SSH or NETCONF, back up the configuration, check firmware and end-of-support status, collect logs, run the read-only STIG audit, review PKI certificates, and prepare hardening changes.",
        "",
        "**Before you start.** Use a Junos login class of read-only. NETCONF uses SSH port 830 when that service is enabled. Limit SSH and NETCONF to this MMIT server.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For Juniper, choose read-only SSH.",
            COMMON_BACKUP,
            "Open the device under **Device configs** and open **Junos configuration over NETCONF**. Collect software and end-of-support status, and collect selected logs. These reads do not change the device.",
            "On the same Junos page, run **Dry run** before any hardening apply. Dry run shows the candidate changes and discards them.",
            "Use **Apply hardening** only after the dry run. Apply and rollback have been tested only against a mock device, not a live Junos device. The apply takes a backup first and uses commit confirmed. **Rollback** restores the previous configuration. Management-interface access lists are never applied automatically.",
            COMMON_COMPLIANCE,
            "Collect the Junos PKI certificate inventory from the Junos NETCONF page. A PKI push is a change and is separate from the read-only inventory. PKI pushes have been tested offline only.",
            "A tenant admin can sync Juniper Mist inventory from **Device sources** (`/integrations/device-sources`). Mist sync is read-only.",
        ]),
        "",
        "**Changes the device.** Collection, backup, firmware and log reads, the STIG audit, PKI inventory, and dry run are read-only. Apply hardening, rollback, and PKI push change the device.",
        "",
        "**Limits.** Write apply and rollback were not live-tested on a Junos device. The diagnostics collector for Junos was verified by automated tests.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("SSH/NETCONF inventory", "Reads Junos inventory.", "No", LIVE, "Juniper Junos (vSRX)"),
            ("NETCONF firmware and end-of-support check", "Reads software information and end-of-support status.", "No", LIVE, "Juniper Junos NETCONF Client, Firmware/EoL, Log Collection, Log Conversion & Dry-Run Check (B-62)"),
            ("Log collection and conversion", "Reads selected logs and converts them for SIEM use.", "No", LIVE, "Juniper Junos NETCONF Client, Firmware/EoL, Log Collection, Log Conversion & Dry-Run Check (B-62)"),
            ("Dry-run check", "Locks, loads, checks, and discards a candidate. Nothing is committed.", "No", LIVE, "Juniper Junos NETCONF Client, Firmware/EoL, Log Collection, Log Conversion & Dry-Run Check (B-62)"),
            ("20-check STIG audit", "Read-only DISA Junos SRX STIG audit.", "No", LIVE, "Juniper Junos 20-Check DISA STIG Audit, Apply-Path & Rollback (B-61)"),
            ("Hardening apply and rollback", "Applies suggested hardening with commit confirmed, or rolls it back.", "Yes", SIM),
            ("PKI certificate inventory", "Read-only NETCONF PKI inventory.", "No", LIVE, "Juniper Junos IPSec VPN Generator, Certificate-Based IKE & PKI Cert Push/Renewal (B-60)"),
            ("IPsec certificate IKE and PKI push", "Generates IPsec configuration and can push PKI material.", "Yes, for a push", SIM),
            ("Mist inventory", "Read-only Mist cloud inventory.", "No", PUBLIC, "Juniper Mist"),
            ("Exposure cross-check", "Compares perimeter allows with host listeners.", "No", LIVE, "Perimeter vs. Host Exposure Cross-Check (B-93)"),
            ("Diagnostics bundle", "Junos SSH diagnostics collector.", "No", SIM),
        ]),
        "",
    ]

    blocks["MikroTik"] = [
        "MMIT can inventory MikroTik RouterOS over SSH, back up the configuration (checked with automated tests only), and import a certificate.",
        "",
        "**Before you start.** Use an SSH user in the read group, limited to this MMIT server. That group cannot change the configuration.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For MikroTik, choose read-only SSH.",
            COMMON_BACKUP + " The backup uses an export that hides secrets. MikroTik configuration backup has been checked with automated tests only; confirm that the saved backup is complete before you rely on it.",
            COMMON_CERT + " MikroTik support is certificate import.",
            "On a vendor support case, a read-only diagnostics pull is available for RouterOS.",
        ]),
        "",
        "**Changes the device.** Inventory, backup, and diagnostics are read-only. Certificate import changes the device.",
        "",
        "**Limits.** Configuration backup and routing audit support for MikroTik are simulated.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("SSH inventory", "Reads RouterOS identity and version.", "No", LIVE, "MikroTik RouterOS (CHR)"),
            ("Configuration backup", "Exports the configuration over SSH.", "No", SIM),
            ("Certificate import", "Imports a certificate.", "Yes", LIVE, "MikroTik RouterOS (CHR)"),
            ("Diagnostics bundle", "Read-only SSH diagnostics.", "No", LIVE, "Vendor Case Diagnostics & Tech-Support Pull"),
        ]),
        "",
    ]

    blocks["pfSense"] = [
        "MMIT can inventory pfSense, back up its configuration, audit routing and firewall settings from that backup, and push, read back, or roll back a certificate.",
        "",
        "**Before you start.** Use an SSH shell account without web-configuration privileges. Enable SSH. The saved configuration can contain VPN secrets and password hashes, and MMIT stores it as a configuration backup.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For pfSense, choose read-only SSH.",
            COMMON_BACKUP,
            "Review routing and firewall findings on **Route and translation audit** (`/network/nat-route-audit`) and **Rule hygiene** (`/network/rule-hygiene`). Those pages read saved configurations.",
            COMMON_CERT + " The pfSense binding is the WebGUI certificate.",
            "On a vendor support case, use the read-only diagnostics pull.",
        ]),
        "",
        "**Changes the device.** Inventory, backup, audits, and diagnostics are read-only. Certificate push or rotate changes the device.",
        "",
        "**Limits.** Remediation plans are generated for review and are not applied by MMIT.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("Inventory", "Reads pfSense version and identity over SSH.", "No", LIVE, "pfSense"),
            ("Configuration backup", "Reads the saved configuration over SSH.", "No", LIVE, "pfSense"),
            ("Routing and firewall audit", "Audits saved pfSense routing and firewall configuration.", "No", LIVE, "pfSense"),
            ("Certificate push, readback and rollback", "Pushes a certificate, reads it back, and can roll it back.", "Yes", LIVE, "pfSense"),
            ("Diagnostics bundle", "Read-only diagnostics.", "No", LIVE, "Vendor Case Diagnostics & Tech-Support Pull"),
        ]),
        "",
    ]

    blocks["VyOS"] = [
        "MMIT can inventory VyOS over SSH, back up its configuration (checked with automated tests only), and deploy a certificate.",
        "",
        "**Before you start.** VyOS has no read-only CLI level. Use an SSH account limited to this MMIT server. MMIT inventory and backup run show commands only.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For VyOS, choose read-only SSH.",
            COMMON_BACKUP + " VyOS configuration backup has been checked with automated tests only; confirm that the saved backup is complete before you rely on it.",
            COMMON_CERT,
            "On a vendor support case, a read-only diagnostics pull is available for VyOS.",
        ]),
        "",
        "**Changes the device.** Inventory, backup, and diagnostics are read-only. Certificate deploy changes the device.",
        "",
        "**Limits.** Configuration backup and routing audit support for VyOS are simulated.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("SSH inventory", "Reads VyOS version and identity.", "No", LIVE, "VyOS"),
            ("Configuration backup", "Reads configuration commands over SSH.", "No", SIM),
            ("Certificate deploy", "Deploys a certificate.", "Yes", LIVE, "VyOS"),
            ("Diagnostics bundle", "Read-only SSH diagnostics.", "No", LIVE, "Vendor Case Diagnostics & Tech-Support Pull"),
        ]),
        "",
    ]

    blocks["F5"] = [
        "MMIT can inventory BIG-IP, back up its configuration, parse configuration for STIG checks (checked with automated tests), rotate a VIP certificate with verification and rollback, and pull a read-only diagnostics bundle.",
        "",
        "**Before you start.** Use an iControl REST user with the Guest or Auditor role, which is read-only, or an SSH user with the Auditor role. Allow this MMIT server in the management access list.",
        "",
        "**Steps**",
        "",
        *_steps([
            COMMON_ADD + " For F5, choose API or SSH.",
            COMMON_BACKUP,
            COMMON_COMPLIANCE + " F5 configuration and STIG parsing has been checked with automated tests only.",
            COMMON_CERT + " F5 bindings include a Client-SSL VIP, Server-SSL, and management HTTPS. Live verification of rotation, TLS verification, and rollback was recorded for a Client-SSL VIP.",
            "On a vendor support case, use the read-only diagnostics pull.",
        ]),
        "",
        "**Changes the device.** Inventory, backup, STIG parsing, and diagnostics are read-only. Certificate rotation changes the device and can roll back to the previous VIP certificate.",
        "",
        "**Limits.** Catalog VIP push is simulated. Certificate rotation is a device change.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("Inventory", "Reads BIG-IP version and identity.", "No", LIVE, "F5 BIG-IP"),
            ("Configuration and STIG parsing", "Parses saved configuration for STIG checks.", "No", SIM),
            ("VIP certificate rotation, verification and rollback", "Rotates a VIP certificate, verifies the live TLS certificate, and can roll back.", "Yes", LIVE, "F5 BIG-IP"),
            ("Catalog VIP push", "Service-catalog VIP push.", "Yes", SIM),
            ("Diagnostics bundle", "Read-only diagnostics.", "No", LIVE, "Vendor Case Diagnostics & Tech-Support Pull"),
        ]),
        "",
    ]

    blocks["Azure"] = [
        "MMIT can connect a read-only Azure account, sync inventory and costs, and evaluate Azure cloud posture. These are cloud account features, not firewall logins.",
        "",
        "**Before you start.** Use an app registration with Reader and Cost Management Reader on the subscription. Azure Government uses the government login and management endpoints.",
        "",
        "**Steps**",
        "",
        *_steps([
            "Open **Cloud accounts and costs** (`/cloud`) and add an Azure account. Enter the tenant ID, client ID, and client secret. Choose Commercial or Government.",
            "Sync the account to collect inventory and cost data. The sync uses read-only credentials.",
            "Open **Azure cloud posture (read-only)** from the cloud page, or open **Cloud posture** (`/compliance/cloud-posture`).",
        ]),
        "",
        "**Changes the cloud account.** These reads do not change Azure resources.",
        "",
        "**Limits.** Azure posture was verified against simulated ARM and Graph responses, not a live Azure subscription.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("Azure cloud posture", "Read-only posture checks for identity, storage, logging, encryption, and network.", "No", SIM),
            ("Cloud posture evaluator", "Offline posture evaluation across AWS, Azure, and GCP inventory.", "No", SIM),
            ("Live inventory hooks", "Opt-in inventory hooks, disabled by default.", "No", SIM),
        ]),
        "",
    ]

    blocks["GCP"] = [
        "MMIT can connect a read-only Google Cloud account, sync inventory and costs, and evaluate GCP cloud posture. These are cloud account features, not firewall logins.",
        "",
        "**Before you start.** Use a service account with viewer access on the project, billing viewer on the billing account, and BigQuery access to the billing export dataset.",
        "",
        "**Steps**",
        "",
        *_steps([
            "Open **Cloud accounts and costs** (`/cloud`) and add a GCP account. Paste the service-account JSON and the billing export table.",
            "Sync the account to collect inventory and cost data. The sync uses read-only credentials.",
            "Open **GCP cloud posture (read-only)** from the cloud page, or open **Cloud posture** (`/compliance/cloud-posture`).",
        ]),
        "",
        "**Changes the cloud account.** These reads do not change Google Cloud resources.",
        "",
        "**Limits.** GCP posture was verified against simulated GCP APIs.",
        "",
        "**Features and testing tiers**",
        "",
        *_table([
            ("GCP cloud posture", "Read-only posture checks for identity, storage, logging, encryption, and network.", "No", SIM),
            ("Cloud posture evaluator", "Offline posture evaluation across AWS, Azure, and GCP inventory.", "No", SIM),
            ("Live inventory hooks", "Opt-in inventory hooks, disabled by default.", "No", SIM),
        ]),
        "",
    ]
    return blocks


# Cross-vendor tier statements: (tier, statement, testing-matrix feature name).
# The source is not rendered in the guide.
CROSS_VENDOR_TIERS = {
    "/network/rule-hygiene": [
        (LIVE, "Live device for PAN-OS, FortiGate, pfSense, and Junos configurations.", "Cross-Vendor Firewall Rule Hygiene Analyzer (N-07)"),
        (SIM, "Cisco FTD JSON is Sandbox or simulated.", ""),
    ],
    "/network/policy-diff": [
        (LIVE, "Live device for PAN-OS, FortiGate, pfSense, and Junos configurations.", "Firewall Policy Diff & Pre-Flight Change Impact Simulator (N-08)"),
        (SIM, "Cisco FTD is Sandbox or simulated.", ""),
    ],
    "/network/segmentation-matrix": [
        (LIVE, "Live device for PAN-OS, FortiGate, pfSense, and Junos rulebases.", "Network Segmentation & Zero-Trust Matrix (N-10, NIST SC-7)"),
        (SIM, "Cisco FTD is Sandbox or simulated.", ""),
    ],
    "/network/nat-route-audit": [
        (LIVE, "Live device for PAN-OS, FortiGate, pfSense, and Cisco configuration text.", "Cross-Vendor NAT, Static Route & Asymmetric Routing Audit (N-11)"),
        (SIM, "Junos and Cisco FTD are Sandbox or simulated.", ""),
    ],
    "/network/vpn-audit": [
        (LIVE, "Live device for PAN-OS, FortiGate, pfSense, Junos, and Cisco configuration text.", "Cross-Vendor VPN / IPsec & Remote-Access Posture Auditor (N-12, NIST SC-8 / AC-17)"),
        (SIM, "Cisco FTD is Sandbox or simulated.", ""),
    ],
    "/network/routing-audit": [
        (LIVE, "Live device for PAN-OS, FortiGate, Junos, and Cisco configuration text.", "Routing-Protocol & Control-Plane Hardening Auditor (N-13, NIST SC-5 / SC-7)"),
        (SIM, "VyOS and MikroTik are Sandbox or simulated.", ""),
    ],
    "/security/cert-radar": [
        (LIVE, "Live device for PAN-OS, FortiGate, pfSense, and F5 certificate data.", "Certificate & TLS Lifecycle / Weak-Cipher Monitor (N-09)"),
        (SIM, "Junos PKI is Sandbox or simulated.", ""),
    ],
}


def _cross_tier(route: str) -> str:
    return "Testing tier: " + " ".join(text for _, text, _ in CROSS_VENDOR_TIERS[route])


CROSS_VENDOR = {
    "Rule base and policy hygiene": [
        "**Rule hygiene** (`/network/rule-hygiene`)",
        "",
        "This page reads saved firewall configurations. It does not change a device.",
        "",
        *_steps([
            "Save a configuration backup under **Device configs** (`/netcfg`), or upload a configuration there.",
            "Open **Firewall rules** (`/fwrules`) and open **Rule hygiene**.",
            "Filter by vendor, finding, or severity.",
            "Export CSV or JSON if you need the findings outside the page.",
        ]),
        "",
        _cross_tier("/network/rule-hygiene"),
        "",
        "**Remediation plans** (`/network/remediation-plan`)",
        "",
        "This page generates vendor-native remediation and rollback plans. It never applies them to a device.",
        "",
        *_steps([
            "Open **Remediation plans** from **Firewall rules** or from **Rule hygiene**.",
            "Choose the vendor and the analysis mode.",
            "Paste the firewall configuration, or paste a baseline and a candidate for drift mode.",
            "Choose **Generate remediation & rollback plan**, or download the CAB remediation pack.",
        ]),
        "",
        "Testing tier: Sandbox or simulated.",
        "",
        "**Policy diff** (`/network/policy-diff`)",
        "",
        "This page compares a baseline and a candidate configuration before deployment. It does not change a device.",
        "",
        *_steps([
            "Open **Policy diff** from **Firewall rules**.",
            "Choose the vendor.",
            "Paste the baseline and candidate configurations, or compare saved asset versions.",
            "Choose **Run Pre-Flight Simulation** and read the added, removed, and modified rules.",
        ]),
        "",
        _cross_tier("/network/policy-diff"),
        "",
    ],
    "Segmentation": [
        "**Segmentation matrix** (`/network/segmentation-matrix`)",
        "",
        "This page audits saved rulebases against zone-pair policies. Saving a policy changes MMIT data, not the firewall.",
        "",
        *_steps([
            "Open **Segmentation matrix** from **Firewall rules**.",
            "Save a zone-pair policy, or load the zero-trust starter policies.",
            "Review the violations and the offending rule IDs.",
            "Emit SC-7 evidence if you need an evidence snapshot.",
        ]),
        "",
        _cross_tier("/network/segmentation-matrix"),
        "",
    ],
    "NAT": [
        "**Route and translation audit** (`/network/nat-route-audit`)",
        "",
        "This page audits saved configurations for NAT and static-route problems. It does not change a device.",
        "",
        *_steps([
            "Save or upload the device configuration under **Device configs** (`/netcfg`).",
            "Open **Route and translation audit** from **Firewall rules**.",
            "Filter by vendor, finding type, or severity.",
            "Export CSV or JSON if needed.",
        ]),
        "",
        _cross_tier("/network/nat-route-audit"),
        "",
    ],
    "VPN and IPsec": [
        "**Tunnel and remote access audit** (`/network/vpn-audit`)",
        "",
        "This page audits saved VPN and remote-access configuration. It does not change a device.",
        "",
        *_steps([
            "Save or upload the device configuration under **Device configs** (`/netcfg`).",
            "Open **Tunnel and remote access audit** from **Firewall rules**.",
            "Filter by vendor, finding type, or severity.",
            "Export CSV or JSON if needed.",
        ]),
        "",
        _cross_tier("/network/vpn-audit"),
        "",
    ],
    "Routing and BGP": [
        "**Routing and control plane audit** (`/network/routing-audit`)",
        "",
        "This page audits saved routing and control-plane configuration. It does not change a device.",
        "",
        *_steps([
            "Save or upload the device configuration under **Device configs** (`/netcfg`).",
            "Open **Routing and control plane audit** from **Firewall rules**.",
            "Filter by vendor, finding type, or severity.",
            "Export CSV or JSON if needed.",
        ]),
        "",
        _cross_tier("/network/routing-audit"),
        "",
    ],
    "Certificates and PKI": [
        "**Certificate radar** (`/security/cert-radar`)",
        "",
        "This page correlates stored certificates and TLS profiles. It does not change a device.",
        "",
        *_steps([
            "Open **Certificates** (`/certs`) and open **Certificate radar**.",
            "Filter by source, risk flag, or severity.",
            "Save a renewal milestone if you want to track a renewal.",
            "Export CSV or JSON if needed.",
        ]),
        "",
        _cross_tier("/security/cert-radar"),
        "",
    ],
}
