"""SD-WAN Overlay Crypto, Control-Plane Certificate Pinning & Branch Segmentation Auditor.

Audits Cisco Catalyst SD-WAN (Viptela), Palo Alto Prisma SD-WAN, Fortinet Secure SD-WAN,
and VMware VeloCloud against NIST SP 800-207 and RFC 7296:
- SDWN-001 (critical): Unencrypted overlay tunnels or legacy weak ciphers (DES/3DES/MD5/SHA1)
- SDWN-002 (high): Missing PKI/mutual-certificate control-plane authentication & org-name pinning
- SDWN-003 (high): Missing end-to-end VRF/VPN branch segmentation (flat corp/guest/IoT overlay)
- SDWN-004 (medium): Missing automated IPsec pairwise rekeying & anti-replay protection
- SDWN-005 (medium): Missing branch DIA (Direct Internet Access) NGFW/SWG security inspection
- SDWN-006 (low): Missing SD-WAN controller & tunnel telemetry SIEM forwarding
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse


router = APIRouter()

COLS_SDWAN_OVERLAY = [
    ("vendor_detected", "Detected SD-WAN platform", "text"),
    ("score", "SD-WAN overlay & control-plane security score (0-100)", "int"),
    ("sdwan_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total SD-WAN security findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "vmanage" in low or "vbond" in low or "vsmart" in low or "omp" in low:
        return "cisco_catalyst_sdwan"
    if "prisma-sdwan" in low or "cloudgenix" in low:
        return "paloalto_prisma_sdwan"
    if "fortinet" in low or "config system sdwan" in low:
        return "fortinet_sdwan"
    if "velocloud" in low or "vcmp" in low:
        return "vmware_velocloud"
    return "generic_sdwan"


def audit_sdwan_app_aware_overlay(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"encryption\s+none|cipher\s+(?:des|3des|null)|auth\s+(?:md5|sha1)|unencrypted-overlay", low):
        findings.append({
            "id": "SDWN-001",
            "severity": "critical",
            "title": "Unencrypted SD-WAN overlay or weak legacy IPsec cipher configured",
            "framework": "NIST SP 800-77r1 / CNSA 2.0",
            "remediation": "Enforce AES-256-GCM IPsec overlay encryption with SHA-384/SHA-512 integrity across all branches.",
        })

    if not re.search(r"enterprise-ca|root-cert-chain|mutual-tls|org-name|pki-auth|dtls-cert", low):
        findings.append({
            "id": "SDWN-002",
            "severity": "high",
            "title": "SD-WAN control-plane PKI certificate pinning not verified",
            "framework": "NIST SC-8 / SP 800-207",
            "remediation": "Authenticate all SD-WAN edge routers to controllers via private enterprise PKI certificates and strict org-name pinning.",
        })

    if not re.search(r"service-vpn|vrf-segmentation|zone-based-firewall|segment-isolation", low):
        findings.append({
            "id": "SDWN-003",
            "severity": "high",
            "title": "End-to-end VRF/VPN branch segmentation not enforced across overlay",
            "framework": "CISA ZTMM Network / NIST SC-7",
            "remediation": "Isolate Corporate, Guest, PCI, and OT/IoT traffic into separate end-to-end SD-WAN VRFs with inter-VRF firewall inspection.",
        })

    if not re.search(r"pairwise-keying|rekey\s+\d+|anti-replay|replay-window", low):
        findings.append({
            "id": "SDWN-004",
            "severity": "medium",
            "title": "Automated IPsec pairwise rekeying or anti-replay window not configured",
            "framework": "RFC 7296 / NIST SC-12",
            "remediation": "Enable pairwise IPsec keying, frequent SA rekey timers (<= 3600s), and anti-replay protection.",
        })

    if not re.search(r"dia-inspect|sse-tunnel|cloud-swg|branch-ngfw|secure-internet-gateway", low):
        findings.append({
            "id": "SDWN-005",
            "severity": "medium",
            "title": "Branch Direct Internet Access (DIA) lacks NGFW/SSE security inspection",
            "framework": "CISA TIC 3.0 / NIST SC-7",
            "remediation": "Inspect all branch DIA traffic through an on-box NGFW or cloud SSE/SWG tunnel before internet breakout.",
        })

    if not re.search(r"syslog|siem|netflow|ipfix|telemetry-export", low):
        findings.append({
            "id": "SDWN-006",
            "severity": "low",
            "title": "SD-WAN control-plane and tunnel telemetry not forwarded to SIEM",
            "framework": "NIST AU-6 / SI-4",
            "remediation": "Stream SD-WAN controller audit logs, BFD/tunnel state changes, and IPFIX flows to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "sdwan_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_sdwan_overlay_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SD-WAN Overlay Crypto & Branch Segmentation Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['sdwan_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdwan-app-aware-overlay/audit")
async def api_audit_sdwan_overlay(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_sdwan_app_aware_overlay(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/sdwan-app-aware-overlay/audit.md")
async def ui_audit_sdwan_overlay_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_sdwan_app_aware_overlay(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_sdwan_overlay_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
