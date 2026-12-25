"""Micro-Branch, Retail/POS & PCI-DSS 4.0 CDE Network Segmentation Auditor.

Audits branch and retail firewall configurations (FortiGate, PAN-OS, Cisco Meraki MX,
pfSense/OPNsense, Cisco IOS-XE) for PCI-DSS 4.0 Req 1.2/1.3/1.4 Cardholder Data Environment
(CDE) / POS VLAN isolation, default-deny CDE egress, Guest Wi-Fi separation, encrypted
payment-processor uplinks, and Req 10 centralized NTP + syslog forwarding.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_BRANCH_POS_PCI = (
    ("score", "0-100 Branch / POS PCI-DSS 4.0 CDE Segmentation posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("pci_cde_ready", "Whether branch CDE meets PCI-DSS 4.0 Req 1 & Req 10 baseline", "bool"),
    ("vendor_detected", "Detected branch firewall vendor"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("fortinet_fortios", re.compile(r"\b(config\s+firewall\s+policy|set\s+srcintf|set\s+dstintf)\b", re.I)),
    ("paloalto_panos", re.compile(r"\b(set\s+rulebase\s+security|from\s+cde|to\s+untrust)\b", re.I)),
    ("cisco_meraki", re.compile(r"\b(meraki|mx-firewall|l3-firewall-rules|group-policy)\b", re.I)),
    ("pfsense_opnsense", re.compile(r"\b(pfsense|opnsense|pf\.conf|vlan-cde)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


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


def audit_branch_pos_pci_segmentation(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit branch/retail POS and PCI-DSS 4.0 CDE network segmentation controls."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Unrestricted outbound internet or Guest-to-CDE reachability
    if re.search(r"\b(cde\s+to\s+any\s+allow|pos-vlan.*permit\s+any|guest\s+to\s+cde\s+allow|action\s+accept.*dstaddr\s+all)\b", text, re.I):
        _add(
            "PCI-001",
            "critical",
            "CDE/POS zone permits unrestricted outbound 'any' egress or inbound access from Guest/untrusted zones",
            "PCI-DSS 4.0 Req 1.3.1 / 1.3.2",
            "Enforce default-deny on all CDE inbound and outbound flows; allow only explicit payment-processor FQDNs/IPs.",
        )

    # 2. Direct public IP / inbound NAT exposure to POS or CDE subnet
    if re.search(r"\b(vip.*pos|dnat.*cde|port-forward.*pos|public-ip.*cde)\b", text, re.I):
        _add(
            "PCI-002",
            "critical",
            "Direct inbound NAT/VIP exposure configured into POS or Cardholder Data Environment (CDE)",
            "PCI-DSS 4.0 Req 1.4.1 / NIST SC-7",
            "Remove all direct inbound NAT rules to CDE/POS hosts; terminate external services in an isolated DMZ.",
        )

    # 3. Missing dedicated CDE / POS VLAN isolation from Corp & Guest Wi-Fi
    has_cde_vlan = bool(re.search(r"\b(cde-vlan|pos-vlan|zone\s+cde|vlan-cde|deny\s+guest\s+cde|isolate-cde)\b", text, re.I))
    if not has_cde_vlan:
        _add(
            "PCI-003",
            "high",
            "No dedicated CDE/POS VLAN or explicit Guest/Corporate-to-CDE deny boundary detected",
            "PCI-DSS 4.0 Req 1.2.5 / 1.3.1",
            "Place POS terminals and payment gateways in a dedicated CDE VLAN blocked from Guest Wi-Fi and Corp LAN.",
        )

    # 4. Missing stateful IPS / IDS inspection on CDE boundary
    has_ips = bool(re.search(r"\b(ips-sensor|vulnerability-protection|intrusion-prevention|stateful-inspect|ids-profile)\b", text, re.I))
    if not has_ips:
        _add(
            "PCI-004",
            "high",
            "CDE perimeter lacks stateful IPS/IDS threat inspection",
            "PCI-DSS 4.0 Req 11.5.1 / NIST SI-4",
            "Attach an active IPS/vulnerability-protection profile to all permitted CDE boundary policies.",
        )

    # 5. Missing encrypted payment-processor uplink (IPsec / TLS 1.2+ / SD-WAN)
    has_enc = bool(re.search(r"\b(ipsec|ikev2|tls\s+1\.[23]|aes-256-gcm|vpn-uplink|encrypted-payment)\b", text, re.I))
    if not has_enc:
        _add(
            "PCI-005",
            "high",
            "Payment-processor or HQ uplink lacks IPsec/TLS 1.2+ strong cryptography",
            "PCI-DSS 4.0 Req 4.2.1 / NIST SC-8",
            "Transmit all cardholder data over IPsec (AES-256-GCM) or TLS 1.2/1.3 tunnels to approved processors.",
        )

    # 6. Missing PCI-DSS Req 10 centralized NTP & immutable SIEM syslog forwarding
    has_req10 = bool(re.search(r"\b(ntp|chrony)\b", text, re.I)) and bool(re.search(r"\b(syslog|siem|log-all-deny|audit-log)\b", text, re.I))
    if not has_req10:
        _add(
            "PCI-006",
            "medium",
            "Branch firewall lacks synchronized NTP time source or centralized SIEM syslog forwarding",
            "PCI-DSS 4.0 Req 10.2 / 10.6",
            "Configure authenticated NTP and forward all CDE permit/deny firewall logs to centralized SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "pci_cde_ready": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_branch_pos_pci_markdown(result: dict[str, Any]) -> str:
    """Render Branch / POS PCI-DSS 4.0 CDE Segmentation audit as Markdown."""
    lines = [
        "# Micro-Branch & Retail/POS PCI-DSS 4.0 CDE Segmentation Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **PCI-DSS 4.0 CDE Ready:** {'YES' if result['pci_cde_ready'] else 'NO'}",
        f"- **Vendor Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No PCI-DSS 4.0 CDE segmentation findings detected. Meets Req 1 & Req 10 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/branch-pos-pci-segmentation/audit")
async def api_branch_pos_pci_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_branch_pos_pci_segmentation(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/branch-pos-pci-segmentation/audit.md")
async def ui_branch_pos_pci_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_branch_pos_pci_segmentation(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Branch/POS PCI-DSS 4.0 CDE Segmentation Audit ({res['score']}/100)")
    return Response(
        render_branch_pos_pci_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-branch-pos-pci-segmentation-audit.md"'},
    )
