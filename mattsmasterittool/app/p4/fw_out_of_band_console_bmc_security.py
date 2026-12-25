"""Out-of-Band (OOB) Management Network, Serial Console Server & BMC/iDRAC/iLO Isolation Auditor.

Audits Opengear, Digi, Avocent serial consoles, and Dell iDRAC / HPE iLO / IPMI BMCs
against NIST SP 800-53 SC-7 / AC-17 and CISA Out-of-Band Management Guidance:
- OOBM-001 (critical): BMC/IPMI/iDRAC/console exposed to production/internet or IPMI v1.5 / cipher-0 enabled
- OOBM-002 (high): Missing dedicated physically/VRF-isolated OOB management plane with jump-host enforcement
- OOBM-003 (high): Missing MFA / TACACS+/RADIUS centralized authentication (default or shared root creds)
- OOBM-004 (medium): Missing TLS 1.2+/SSHv2 encryption and signed firmware verification on BMC/console
- OOBM-005 (medium): Missing cellular/LTE OOB failover tunnel encryption (IPsec/WireGuard)
- OOBM-006 (low): Missing serial-console session & BMC audit log forwarding to SIEM
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_OOB_BMC = [
    ("vendor_detected", "Detected OOB console or BMC platform", "text"),
    ("score", "OOB management & BMC isolation score (0-100)", "int"),
    ("oob_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total OOB / BMC findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "opengear" in low or "lighthouse" in low:
        return "opengear_console"
    if "idrac" in low or "racadm" in low:
        return "dell_idrac"
    if "ilo" in low or "hpe-ilo" in low:
        return "hpe_ilo"
    if "avocent" in low or "digi" in low:
        return "avocent_digi_console"
    return "generic_oob_bmc"


def audit_out_of_band_console_bmc(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"ipmi-v1\.5|cipher-0|cipher-suite-0|telnet\s+enable|public-bmc|default-password", low):
        findings.append({
            "id": "OOBM-001",
            "severity": "critical",
            "title": "Insecure IPMI v1.5 / cipher-0, telnet, default password, or public BMC exposure detected",
            "framework": "CISA OOB Guidance / NIST AC-17",
            "remediation": "Disable IPMI v1.5, cipher suite 0, and telnet; rotate all default BMC credentials and remove any internet/prod exposure.",
        })

    if not re.search(r"oob-vrf|dedicated-mgmt|jump-host-only|air-gapped-oob|mgmt-isolation", low):
        findings.append({
            "id": "OOBM-002",
            "severity": "high",
            "title": "Dedicated isolated OOB management VRF / jump-host enforcement not verified",
            "framework": "NIST SC-7 / CISA OOB Guidance",
            "remediation": "Isolate all BMCs and serial consoles on a dedicated OOB VRF/VLAN reachable solely via MFA-protected administrative jump hosts.",
        })

    if not re.search(r"tacacs|radius|ldap-mfa|saml-sso|piv-auth", low):
        findings.append({
            "id": "OOBM-003",
            "severity": "high",
            "title": "Centralized TACACS+/RADIUS/SSO authentication with MFA missing on OOB plane",
            "framework": "NIST IA-2(1) / AC-2",
            "remediation": "Integrate OOB consoles and BMCs with centralized TACACS+/RADIUS/SAML authentication and break-glass vaulted local accounts.",
        })

    if not re.search(r"tls1\.2|tls1\.3|sshv2|signed-firmware|redfish-https", low):
        findings.append({
            "id": "OOBM-004",
            "severity": "medium",
            "title": "TLS 1.2+/SSHv2 encryption or signed firmware verification missing",
            "framework": "NIST SC-8 / SP 800-193",
            "remediation": "Enforce HTTPS Redfish (TLS 1.2+/1.3), SSHv2, and cryptographic firmware signature verification on all BMCs and console servers.",
        })

    if not re.search(r"lte-ipsec|cellular-vpn|wireguard-oob|encrypted-failover", low):
        findings.append({
            "id": "OOBM-005",
            "severity": "medium",
            "title": "Encrypted IPsec/WireGuard tunnel not verified for cellular/LTE OOB failover",
            "framework": "NIST SC-8 / SC-7",
            "remediation": "Wrap all cellular/LTE out-of-band failover uplinks inside encrypted IPsec or WireGuard tunnels with private APN routing.",
        })

    if not re.search(r"syslog|siem|console-log|bmc-audit", low):
        findings.append({
            "id": "OOBM-006",
            "severity": "low",
            "title": "Serial-console session logs and BMC audit events not forwarded to SIEM",
            "framework": "NIST AU-6 / AU-12",
            "remediation": "Forward all serial console session transcripts and BMC power/login audit logs to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "oob_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_oob_bmc_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Out-of-Band (OOB) Console & BMC/iDRAC/iLO Isolation Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['oob_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/oob-console-bmc-security/audit")
async def api_audit_oob_bmc(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_out_of_band_console_bmc(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/oob-console-bmc-security/audit.md")
async def ui_audit_oob_bmc_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_out_of_band_console_bmc(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_oob_bmc_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
