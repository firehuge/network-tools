"""GovCloud PrivateLink, Direct Connect & ExpressRoute Interconnect Security Auditor.

Audits AWS Direct Connect / PrivateLink / Transit Gateway, Azure ExpressRoute / Private
Endpoint / vWAN, and GCP Cloud Interconnect / PSC configurations against FedRAMP High,
DoD IL5-IL6, CISA Cloud TRA, and NIST SP 800-53 (SC-7, SC-8, AC-4).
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

COLS_GOVCLOUD_INTERCONNECT = (
    ("score", "0-100 GovCloud PrivateLink / Direct Connect / ExpressRoute posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("govcloud_interconnect_ready", "Whether cloud interconnect meets FedRAMP High & NIST SC-7/SC-8", "bool"),
    ("vendor_detected", "Detected cloud interconnect platform"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("aws_direct_connect", re.compile(r"\b(direct-connect|aws_dx|privatelink|transit-gateway|vpc-endpoint|private-vif)\b", re.I)),
    ("azure_expressroute", re.compile(r"\b(expressroute|private-endpoint|azure-vwan|microsoft-peering|er-gateway)\b", re.I)),
    ("gcp_interconnect", re.compile(r"\b(cloud-interconnect|private-service-connect|cloud-router|vlan-attachment)\b", re.I)),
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


def audit_govcloud_privatelink_interconnect(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit Direct Connect, ExpressRoute, PrivateLink, and Cloud Interconnect security."""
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

    # 1. Unencrypted dedicated interconnect circuit (no MACsec or IPsec overlay)
    has_enc = bool(re.search(r"\b(macsec|ipsec-overlay|site-to-site-vpn|ikev2|aes-256-gcm|fips-140-3)\b", text, re.I))
    if not has_enc:
        _add(
            "GCLD-001",
            "critical",
            "Cloud interconnect circuit (Direct Connect / ExpressRoute) lacks MACsec or IPsec encryption overlay",
            "FedRAMP High / NIST SC-8",
            "Enable native 10G/100G MACsec on interconnect ports or run FIPS 140-3 IPsec tunnels over private VIFs.",
        )

    # 2. Unrestricted VPC/PrivateLink endpoint policy (Principal * / Action *)
    if re.search(r'("Principal"\s*:\s*"\*"|principal\s*=\s*\*|endpoint-policy\s+allow-all|public-vif\s+enabled|microsoft-peering\s+unfiltered)', text, re.I):
        _add(
            "GCLD-002",
            "critical",
            "PrivateLink/VPC endpoint policy permits wildcard Principal '*' or unfiltered public/Microsoft peering",
            "NIST SC-7 / AC-6",
            "Scope VPC/PrivateLink endpoint policies to approved AWS Organization/Tenant IDs and disable unneeded public VIFs.",
        )

    # 3. Missing centralized Transit Gateway / vWAN firewall inspection VPC
    has_insp = bool(re.search(r"\b(inspection-vpc|transit-gateway|gateway-load-balancer|gwlb|azure-firewall|centralized-egress|nva-hub)\b", text, re.I))
    if not has_insp:
        _add(
            "GCLD-003",
            "high",
            "Cloud interconnect lacks centralized Transit Gateway / GWLB / vWAN NGFW inspection hub",
            "CISA Cloud TRA / NIST SC-7",
            "Route all north-south and east-west interconnect traffic through a centralized GWLB/NGFW inspection hub.",
        )

    # 4. Missing BGP peering authentication & BFD on Private VIF / Cloud Router
    has_bgp_sec = bool(re.search(r"\b(bgp-auth-key|md5|tcp-ao|bfd|max-prefix)\b", text, re.I))
    if not has_bgp_sec:
        _add(
            "GCLD-004",
            "high",
            "Interconnect BGP peering lacks authentication key, max-prefix cap, or BFD fast-failover",
            "RFC 7454 / NIST SC-8 & CP-10",
            "Configure BGP authentication keys, strict max-prefix limits, and BFD timers on all private VIFs.",
        )

    # 5. Single-location / non-redundant interconnect circuit
    has_ha = bool(re.search(r"\b(dual-location|redundant-vif|active-active|resilient-dx|zone-redundant|diverse-carrier)\b", text, re.I))
    if not has_ha:
        _add(
            "GCLD-005",
            "medium",
            "Single-circuit cloud interconnect lacks dual-location or diverse-carrier HA resilience",
            "NIST CP-7 / CP-10",
            "Provision dual interconnects across geographically diverse PoPs/colocation facilities for high availability.",
        )

    # 6. Missing VPC Flow Logs / CloudTrail / SIEM forwarding on interconnect traffic
    has_log = bool(re.search(r"\b(vpc-flow-logs|flow-log|cloudtrail|nsg-flow-log|syslog|siem)\b", text, re.I))
    if not has_log:
        _add(
            "GCLD-006",
            "low",
            "Cloud interconnect and PrivateLink flows lack centralized Flow Logs / SIEM telemetry",
            "OMB M-21-31 / NIST AU-2",
            "Enable VPC/NSG Flow Logs and control-plane audit logs on all Transit Gateway and PrivateLink attachments.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "govcloud_interconnect_ready": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_govcloud_interconnect_markdown(result: dict[str, Any]) -> str:
    """Render GovCloud PrivateLink / Direct Connect / ExpressRoute audit as Markdown."""
    lines = [
        "# GovCloud PrivateLink, Direct Connect & ExpressRoute Interconnect Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **FedRAMP/GovCloud Ready:** {'YES' if result['govcloud_interconnect_ready'] else 'NO'}",
        f"- **Platform Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No cloud interconnect findings detected. Meets FedRAMP High & NIST SC-7/SC-8 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/govcloud-privatelink-interconnect/audit")
async def api_govcloud_interconnect_audit(request: Request):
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
    res = audit_govcloud_privatelink_interconnect(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/govcloud-privatelink-interconnect/audit.md")
async def ui_govcloud_interconnect_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_govcloud_privatelink_interconnect(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported GovCloud PrivateLink & Interconnect Audit ({res['score']}/100)")
    return Response(
        render_govcloud_interconnect_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-govcloud-privatelink-interconnect-audit.md"'},
    )
