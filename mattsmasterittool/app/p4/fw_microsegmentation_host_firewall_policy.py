"""East-West Workload Microsegmentation & Host Firewall Policy Security Auditor.

Audits Illumio, Akamai Guardicore, VMware NSX Distributed Firewall, and Cilium/Calico
HostNetworkPolicy against NIST SP 800-207 and CISA ZTMM Network:
- USEG-001 (critical): Microsegmentation agents in visibility/build-only mode or flat east-west allow-any
- USEG-002 (high): Missing default-deny east-west workload ring-fencing for Tier-0 / Crown-Jewel apps
- USEG-003 (high): Missing process-level / identity-label (app/env/role) binding on east-west rules
- USEG-004 (medium): Missing lateral-movement port blocks (SMB 445, WinRM 5985/5986, WMI, RDP) between tiers
- USEG-005 (medium): Missing host-firewall tamper-protection & policy-drift auto-enforcement
- USEG-006 (low): Missing blocked east-west flow telemetry forwarding to SIEM
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MICROSEG = [
    ("vendor_detected", "Detected microsegmentation / host-firewall platform", "text"),
    ("score", "East-west microsegmentation security score (0-100)", "int"),
    ("microseg_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total microsegmentation findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "illumio" in low or "ven-policy" in low:
        return "illumio_pce"
    if "guardicore" in low or "akamai-seg" in low:
        return "akamai_guardicore"
    if "nsx-dfw" in low or "distributed-firewall" in low:
        return "vmware_nsx_dfw"
    if "cilium" in low or "calico" in low:
        return "cilium_calico"
    return "generic_microseg"


def audit_microsegmentation_host_firewall(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"enforcement-mode\s+(?:visibility|idle|test)|east-west\s+allow-any|dfw-default\s+allow", low):
        findings.append({
            "id": "USEG-001",
            "severity": "critical",
            "title": "Microsegmentation in visibility/test mode or flat east-west allow-any enabled",
            "framework": "NIST SP 800-207 / CISA ZTMM Network",
            "remediation": "Transition production workloads from visibility/test mode to full enforcement with default-deny east-west policy.",
        })

    if not re.search(r"default-deny|ring-fence|tier0-isolate|zero-trust-enforce|full-enforcement", low):
        findings.append({
            "id": "USEG-002",
            "severity": "high",
            "title": "Default-deny east-west ring-fencing not enforced for Tier-0 workloads",
            "framework": "CISA ZTMM / NIST SC-7",
            "remediation": "Ring-fence Tier-0 identity, database, and crown-jewel workloads with strict default-deny east-west policies.",
        })

    if not re.search(r"label-policy|app-env-role|process-aware|workload-identity|spiffe", low):
        findings.append({
            "id": "USEG-003",
            "severity": "high",
            "title": "Identity-label or process-aware east-west policy binding missing",
            "framework": "NIST SP 800-207",
            "remediation": "Bind east-west rules to workload identity labels (app/env/role/SPIFFE) and verified process paths rather than raw IPs.",
        })

    if not re.search(r"block-smb|deny-445|block-lateral|deny-winrm|block-rdp-east-west", low):
        findings.append({
            "id": "USEG-004",
            "severity": "medium",
            "title": "Cross-tier lateral-movement port blocks (SMB/WinRM/RDP) not explicitly enforced",
            "framework": "MITRE ATT&CK TA0008 / CIS Control 13",
            "remediation": "Explicitly block SMB (445), WinRM (5985/5986), WMI, and RDP between workstation and server tiers.",
        })

    if not re.search(r"tamper-protect|policy-drift-enforce|immutable-agent|signed-policy", low):
        findings.append({
            "id": "USEG-005",
            "severity": "medium",
            "title": "Host-firewall agent tamper protection or drift auto-enforcement missing",
            "framework": "NIST CM-3 / SI-7",
            "remediation": "Enable host-firewall agent tamper protection and automatic reconciliation of unauthorized local rule changes.",
        })

    if not re.search(r"syslog|siem|blocked-flow-log|cef-export", low):
        findings.append({
            "id": "USEG-006",
            "severity": "low",
            "title": "Blocked east-west microsegmentation flows not forwarded to SIEM",
            "framework": "NIST AU-6 / SI-4",
            "remediation": "Stream blocked east-west connection attempts and agent-tamper alerts to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "microseg_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_microseg_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# East-West Microsegmentation & Host Firewall Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['microseg_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/microsegmentation-host-firewall/audit")
async def api_audit_microseg(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_microsegmentation_host_firewall(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/microsegmentation-host-firewall/audit.md")
async def ui_audit_microseg_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_microsegmentation_host_firewall(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_microseg_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
