"""Firewall SOAR Automated Quarantine, Dynamic Address-Group (DAG) & Threat-Feed Auditor.

Audits PAN-OS EDL/DAG, FortiGate Threat Feeds, Cisco FMC/PxGrid, and XSOAR/Splunk SOAR
automated containment integrations against NIST SP 800-53 IR-4 and CISA ZTMM Automation:
- SOAR-001 (critical): Unauthenticated HTTP threat feeds or unrestricted SOAR firewall API admin keys
- SOAR-002 (high): Missing HTTPS certificate-pinned External Dynamic Lists (EDL) / threat-feed validation
- SOAR-003 (high): Missing automated quarantine Dynamic Address Group (DAG) / PxGrid containment policy
- SOAR-004 (medium): Missing safety guardrails (never-block allowlist for DC/DNS/Gateway + max-block cap)
- SOAR-005 (medium): Missing TTL auto-expiration & human-in-the-loop approval for broad subnet blocks
- SOAR-006 (low): Missing immutable SOAR containment audit trail in SIEM
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SOAR_CONTAINMENT = [
    ("vendor_detected", "Detected firewall SOAR / threat-feed platform", "text"),
    ("score", "SOAR automated containment & EDL security score (0-100)", "int"),
    ("soar_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total SOAR containment findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "xsoar" in low or "external-list" in low or "dynamic-address-group" in low:
        return "paloalto_xsoar_panos"
    if "fortisoar" in low or "external-resource" in low:
        return "fortinet_fortisoar"
    if "pxgrid" in low or "cisco-fmc" in low:
        return "cisco_fmc_pxgrid"
    if "splunk-soar" in low or "phantom" in low:
        return "splunk_soar"
    return "generic_soar_containment"


def audit_soar_automated_containment(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"http://[^\s]+(?:edl|feed|blocklist)|api-role\s+superuser|verify-cert\s+disable|no-auth-feed", low):
        findings.append({
            "id": "SOAR-001",
            "severity": "critical",
            "title": "Unauthenticated HTTP threat feed, disabled TLS verification, or superuser SOAR API key detected",
            "framework": "NIST IR-4 / AC-6",
            "remediation": "Serve all EDLs/threat feeds over authenticated HTTPS with certificate verification and scope SOAR API keys to least-privilege DAG/EDL writes only.",
        })

    if not re.search(r"https-edl|certificate-profile|signed-feed|external-list\s+https|tls-verify", low):
        findings.append({
            "id": "SOAR-002",
            "severity": "high",
            "title": "Certificate-verified HTTPS External Dynamic List (EDL) / threat-feed validation missing",
            "framework": "CISA ZTMM Automation / NIST SI-7",
            "remediation": "Enforce TLS certificate profile verification and cryptographic feed integrity checks on all firewall EDLs.",
        })

    if not re.search(r"dynamic-address-group|quarantine-tag|pxgrid-anc|automated-quarantine", low):
        findings.append({
            "id": "SOAR-003",
            "severity": "high",
            "title": "Automated host-quarantine DAG / PxGrid ANC containment rule not configured",
            "framework": "NIST IR-4 / CISA ZTMM",
            "remediation": "Deploy pre-staged Dynamic Address Group (DAG) or PxGrid ANC quarantine policies for sub-minute EDR/SOAR containment.",
        })

    if not re.search(r"safelist|never-block|protected-cidrs|max-block-cap|blast-radius-guard", low):
        findings.append({
            "id": "SOAR-004",
            "severity": "medium",
            "title": "SOAR never-block safelist (DC/DNS/Gateways) or max-block blast-radius cap missing",
            "framework": "NIST IR-4 / CM-3",
            "remediation": "Maintain a hard never-block safelist for domain controllers, DNS, and core gateways plus a max-block circuit breaker.",
        })

    if not re.search(r"block-ttl|auto-expire|human-approval|hitl-subnet", low):
        findings.append({
            "id": "SOAR-005",
            "severity": "medium",
            "title": "Quarantine TTL auto-expiration or human approval gate for broad subnet blocks missing",
            "framework": "NIST IR-4 / CISA ZTMM",
            "remediation": "Set automatic TTL expiration on dynamic host blocks and require analyst approval before blocking prefixes broader than /32.",
        })

    if not re.search(r"syslog|siem|soar-audit|containment-log", low):
        findings.append({
            "id": "SOAR-006",
            "severity": "low",
            "title": "SOAR automated containment actions not logged to immutable SIEM audit trail",
            "framework": "NIST AU-6 / IR-4",
            "remediation": "Log every SOAR block, quarantine tag, and auto-release event with ticket ID and actor to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "soar_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_soar_containment_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall SOAR Automated Containment & EDL Security Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['soar_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/soar-automated-containment/audit")
async def api_audit_soar_containment(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_soar_automated_containment(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/soar-automated-containment/audit.md")
async def ui_audit_soar_containment_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_soar_automated_containment(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_soar_containment_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
