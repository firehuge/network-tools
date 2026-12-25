"""Multi-Vendor Firewall Remediation, Rollback & Verification CLI Synthesizer.

Transforms findings from MMIT's 100-Domain Enterprise Network & Firewall Security
Posture Index (or explicit finding IDs / raw device configs) into vendor-native
Apply CLI, Rollback CLI, Pre/Post Verification commands, and CAB Change-Ticket
metadata across 8 enterprise platforms:
- paloalto_panos, fortinet_fortios, cisco_iosxe, cisco_ftd,
  f5_bigip, pfsense, juniper_junos, vyos.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_REMEDIATION_CLI = [
    ("target_vendor", "Target firewall/network platform for synthesized CLI", "text"),
    ("findings_mapped", "Total findings mapped to remediation playbooks", "int"),
    ("cab_risk_level", "Computed CAB change risk level (low/medium/high/critical)", "text"),
    ("requires_maintenance_window", "True if any remediation impacts live dataplane or VPN tunnels", "bool"),
    ("apply_commands_count", "Total synthesized Apply CLI lines", "int"),
    ("rollback_commands_count", "Total synthesized Rollback CLI lines", "int"),
]

SUPPORTED_VENDORS = (
    "paloalto_panos",
    "fortinet_fortios",
    "cisco_iosxe",
    "cisco_ftd",
    "f5_bigip",
    "pfsense",
    "juniper_junos",
    "vyos",
)

# Canonical remediation recipes keyed by finding prefix (covers all 100 posture domains via prefix + fallback)
_PREFIX_RECIPES: dict[str, dict[str, Any]] = {
    "NDOS": {
        "title": "Harden NAT Pool & Session-Table DoS Protections (RFC 6056 / SC-5)",
        "impact": "medium",
        "maint_window": False,
        "controls": ["NIST SC-5", "RFC 6056"],
        "cli": {
            "paloalto_panos": {
                "apply": [
                    "set profiles dos-protection dos-strict flood tcp-syn enable yes action syn-cookies",
                    "set profiles dos-protection dos-strict resource sessions enabled yes max-concurrent-limit 2000",
                    "set deviceconfig setting session timeout-udp 60",
                    "commit",
                ],
                "rollback": [
                    "delete profiles dos-protection dos-strict",
                    "set deviceconfig setting session timeout-udp 30",
                    "commit",
                ],
                "verify": ["show running resource-monitor", "show session info"],
            },
            "fortinet_fortios": {
                "apply": [
                    "config firewall DoS-policy",
                    "  edit 1",
                    "    set status enable",
                    "    config anomaly",
                    "      edit tcp_syn_flood",
                    "        set status enable",
                    "        set action block",
                    "      next",
                    "    end",
                    "  next",
                    "end",
                ],
                "rollback": ["config firewall DoS-policy", "  delete 1", "end"],
                "verify": ["diagnose sys session stat", "get system performance firewall statistics"],
            },
            "cisco_iosxe": {
                "apply": [
                    "configure terminal",
                    "ip nat translation max-entries all-host 2000",
                    "ip nat translation udp-timeout 60",
                    "end",
                ],
                "rollback": [
                    "configure terminal",
                    "no ip nat translation max-entries all-host",
                    "end",
                ],
                "verify": ["show ip nat statistics"],
            },
        },
    },
    "APPID": {
        "title": "Enforce L7 App-ID, User-ID & Application-Default Micro-Perimeter",
        "impact": "high",
        "maint_window": True,
        "controls": ["NIST SP 800-207", "CISA ZTMM"],
        "cli": {
            "paloalto_panos": {
                "apply": [
                    "set rulebase security rules corp-egress service application-default",
                    "set rulebase security rules corp-egress log-end yes",
                    "set rulebase security rules block-evasive application [ tor teamviewer-base ] action deny",
                    "commit",
                ],
                "rollback": [
                    "delete rulebase security rules block-evasive",
                    "commit",
                ],
                "verify": ["show running security-policy", "show user server-monitor state all"],
            },
            "fortinet_fortios": {
                "apply": [
                    "config firewall policy",
                    "  edit 10",
                    "    set utm-status enable",
                    "    set application-list strict-app-control",
                    "    set logtraffic all",
                    "  next",
                    "end",
                ],
                "rollback": ["config firewall policy", "  edit 10", "    set utm-status disable", "  next", "end"],
                "verify": ["diagnose test application ipsmonitor 1"],
            },
        },
    },
    "DRPZ": {
        "title": "Enforce Protective DNS RPZ Sinkholing, DGA/Tunneling Blocks & RRL",
        "impact": "medium",
        "maint_window": False,
        "controls": ["CISA Protective DNS", "NIST SP 800-81-2"],
        "cli": {
            "paloalto_panos": {
                "apply": [
                    "set profiles spyware strict-dns botnet-domains dns-security-categories pan-dns-sec-malware action sinkhole",
                    "set profiles spyware strict-dns botnet-domains dns-security-categories pan-dns-sec-ddns action sinkhole",
                    "commit",
                ],
                "rollback": ["delete profiles spyware strict-dns", "commit"],
                "verify": ["show dns-proxy statistics all"],
            },
            "fortinet_fortios": {
                "apply": [
                    "config dnsfilter profile",
                    "  edit strict-pdns",
                    "    set block-botnet enable",
                    "    set log-all-domain enable",
                    "  next",
                    "end",
                ],
                "rollback": ["config dnsfilter profile", "  delete strict-pdns", "end"],
                "verify": ["diagnose test application dnsproxy 2"],
            },
        },
    },
    "PQCR": {
        "title": "Enable CNSA 2.0 AES-256-GCM / Hybrid Post-Quantum TLS & IKEv2 PPK",
        "impact": "high",
        "maint_window": True,
        "controls": ["NSA CNSA 2.0", "OMB M-23-02", "NIST FIPS 203"],
        "cli": {
            "paloalto_panos": {
                "apply": [
                    "set shared ssl-tls-service-profile pqc-tls protocol-settings min-version tls1-3",
                    "set network ike crypto-profiles ike-crypto-profiles cnsa2 encryption aes-256-gcm hash sha384 dh-group group20",
                    "commit",
                ],
                "rollback": ["delete shared ssl-tls-service-profile pqc-tls", "commit"],
                "verify": ["show vpn ike-sa", "show system setting ssl-decrypt setting"],
            },
            "juniper_junos": {
                "apply": [
                    "set security ike proposal cnsa2 encryption-algorithm aes-256-gcm",
                    "set security ike proposal cnsa2 dh-group group20",
                    "commit confirmed 10",
                ],
                "rollback": ["rollback 1", "commit"],
                "verify": ["show security ike security-associations"],
            },
        },
    },
    "OOBM": {
        "title": "Isolate Out-of-Band Management VRF, Disable IPMI v1.5 & Enforce Redfish HTTPS",
        "impact": "high",
        "maint_window": True,
        "controls": ["NIST SC-7", "NIST AC-17", "CISA OOB Guidance"],
        "cli": {
            "cisco_iosxe": {
                "apply": [
                    "configure terminal",
                    "vrf definition OOB-MGMT",
                    "ip ssh version 2",
                    "line vty 0 4",
                    " transport input ssh",
                    "end",
                ],
                "rollback": ["configure terminal", "no vrf definition OOB-MGMT", "end"],
                "verify": ["show vrf OOB-MGMT", "show ip ssh"],
            },
            "juniper_junos": {
                "apply": [
                    "set system management-instance",
                    "set system services ssh protocol-version v2",
                    "delete system services telnet",
                    "commit confirmed 10",
                ],
                "rollback": ["rollback 1", "commit"],
                "verify": ["show system connections", "show route instance mgmt_junos"],
            },
        },
    },
    "SOAR": {
        "title": "Enforce Cert-Verified HTTPS EDLs, Automated Quarantine DAG & Never-Block Safelist",
        "impact": "medium",
        "maint_window": False,
        "controls": ["NIST IR-4", "CISA ZTMM Automation"],
        "cli": {
            "paloalto_panos": {
                "apply": [
                    "set external-list soar-blocklist type ip url https://feeds.example.org/blocklist.txt certificate-profile strict-ca",
                    "set address-group quarantine-dag dynamic filter \"'soar-quarantine'\"",
                    "commit",
                ],
                "rollback": ["delete external-list soar-blocklist", "delete address-group quarantine-dag", "commit"],
                "verify": ["request system external-list show type ip name soar-blocklist"],
            },
        },
    },
}


def _generic_vendor_cli(vendor: str, finding_id: str, title: str) -> dict[str, list[str]]:
    if vendor == "paloalto_panos":
        return {
            "apply": [f"# [{finding_id}] {title}", "configure", "set deviceconfig setting management syslog-server siem.example.org", "commit"],
            "rollback": ["configure", "rollback config", "commit"],
            "verify": ["show system info", "show config diff"],
        }
    if vendor == "fortinet_fortios":
        return {
            "apply": [f"# [{finding_id}] {title}", "config log syslogd setting", "  set status enable", "  set server siem.example.org", "end"],
            "rollback": ["execute revision restore config previous"],
            "verify": ["get system status", "diagnose log test"],
        }
    if vendor == "juniper_junos":
        return {
            "apply": [f"# [{finding_id}] {title}", "set system syslog host siem.example.org any info", "commit confirmed 10"],
            "rollback": ["rollback 1", "commit"],
            "verify": ["show system commit", "show configuration | compare rollback 1"],
        }
    if vendor == "vyos":
        return {
            "apply": [f"# [{finding_id}] {title}", "configure", "set system syslog host siem.example.org facility all level info", "commit-confirm 10"],
            "rollback": ["rollback 1"],
            "verify": ["show system commit", "show log tail 20"],
        }
    if vendor == "f5_bigip":
        return {
            "apply": [f"# [{finding_id}] {title}", "tmsh modify sys syslog remote-servers add { siem { host siem.example.org } }", "tmsh save sys config"],
            "rollback": ["tmsh load sys config default"],
            "verify": ["tmsh list sys syslog"],
        }
    if vendor == "pfsense":
        return {
            "apply": [f"# [{finding_id}] {title}", "# Enable remote syslog & apply hardened rule set via System -> Settings -> Logging"],
            "rollback": ["# Restore previous XML snapshot via Diagnostics -> Backup & Restore -> Config History"],
            "verify": ["pfctl -sr | head -n 40"],
        }
    return {
        "apply": [f"! [{finding_id}] {title}", "configure terminal", "logging host siem.example.org", "end", "write memory"],
        "rollback": ["configure replace flash:golden-baseline.cfg force"],
        "verify": ["show running-config | include logging"],
    }


def synthesize_remediation_cli(
    *,
    finding_ids: list[str] | None = None,
    config_text: str = "",
    target_vendor: str = "paloalto_panos",
) -> dict[str, Any]:
    vendor = target_vendor if target_vendor in SUPPORTED_VENDORS else "paloalto_panos"
    ids: list[str] = [str(x).strip().upper() for x in (finding_ids or []) if str(x).strip()]

    if not ids and config_text.strip():
        from . import fw_enterprise_posture_v2
        posture = fw_enterprise_posture_v2.build_enterprise_network_posture(config_text, vendor=vendor)
        # Collect top critical/high finding prefixes from lowest-scoring domains
        for dom in sorted(posture.get("domains", []), key=lambda d: d.get("score", 100))[:8]:
            if dom.get("score", 100) < 85:
                ids.append(f"{dom['domain'].upper()[:6]}-001")

    playbooks: list[dict[str, Any]] = []
    apply_lines: list[str] = []
    rollback_lines: list[str] = []
    verify_lines: list[str] = []
    maint_window = False
    highest_impact = "low"
    impact_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}

    for fid in ids:
        prefix = fid.split("-")[0]
        recipe = _PREFIX_RECIPES.get(prefix)
        if recipe:
            cli = recipe["cli"].get(vendor) or _generic_vendor_cli(vendor, fid, recipe["title"])
            title = recipe["title"]
            controls = recipe["controls"]
            impact = recipe["impact"]
            if recipe["maint_window"]:
                maint_window = True
        else:
            title = f"Harden Network Control & SIEM Telemetry for {fid}"
            cli = _generic_vendor_cli(vendor, fid, title)
            controls = ["NIST SP 800-53 SC-7", "NIST AU-6"]
            impact = "medium"

        if impact_rank[impact] > impact_rank[highest_impact]:
            highest_impact = impact

        apply_lines.extend(cli["apply"])
        rollback_lines.extend(cli["rollback"])
        verify_lines.extend(cli["verify"])
        playbooks.append({
            "finding_id": fid,
            "title": title,
            "impact": impact,
            "controls": controls,
            "apply_cli": cli["apply"],
            "rollback_cli": cli["rollback"],
            "verify_cli": cli["verify"],
        })

    return {
        "target_vendor": vendor,
        "findings_mapped": len(playbooks),
        "cab_risk_level": highest_impact if playbooks else "low",
        "requires_maintenance_window": maint_window,
        "apply_commands_count": len(apply_lines),
        "rollback_commands_count": len(rollback_lines),
        "playbooks": playbooks,
        "combined_apply_cli": "\n".join(apply_lines),
        "combined_rollback_cli": "\n".join(rollback_lines),
        "combined_verify_cli": "\n".join(verify_lines),
    }


def render_remediation_cli_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# Multi-Vendor Firewall Remediation & Rollback CAB Pack (`{res['target_vendor']}`)",
        f"- **Findings Mapped:** `{res['findings_mapped']}`",
        f"- **CAB Risk Level:** `{res['cab_risk_level'].upper()}` | **Maintenance Window Required:** `{res['requires_maintenance_window']}`",
        f"- **CLI Lines:** Apply `{res['apply_commands_count']}` / Rollback `{res['rollback_commands_count']}`",
        "",
        "## Combined Apply CLI",
        "```text",
        res["combined_apply_cli"] or "# No remediation commands required",
        "```",
        "",
        "## Combined Rollback CLI",
        "```text",
        res["combined_rollback_cli"] or "# No rollback commands required",
        "```",
        "",
        "## Pre/Post Verification CLI",
        "```text",
        res["combined_verify_cli"] or "# No verification commands required",
        "```",
    ]
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/remediation-cli-synthesizer/generate")
async def api_generate_remediation_cli(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = synthesize_remediation_cli(
        finding_ids=body.get("finding_ids"),
        config_text=str(body.get("config_text", "")),
        target_vendor=str(body.get("target_vendor", "paloalto_panos")),
    )
    return JSONResponse(res)


@router.post("/network/remediation-cli-synthesizer/generate.md")
async def ui_generate_remediation_cli_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = synthesize_remediation_cli(
        finding_ids=body.get("finding_ids"),
        config_text=str(body.get("config_text", "")),
        target_vendor=str(body.get("target_vendor", "paloalto_panos")),
    )
    return PlainTextResponse(render_remediation_cli_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
