"""Zero-Trust App Connector & Outbound-Only Reverse-Proxy Tunnel Security Auditor.

Audits multi-vendor Zero-Trust Application Connector and outbound-only tunnel configurations
(Cloudflare Tunnel / cloudflared, Zscaler ZPA App Connector, Palo Alto Prisma Access Service
Connection, Netskope NPA Publisher, AWS Verified Access / PrivateLink, Tailscale Subnet Router)
against CISA ZTMM, NIST SP 800-207, and OMB M-22-09.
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

COLS_ZT_CONNECTOR = (
    ("score", "0-100 Zero-Trust App Connector & Tunnel Security posture score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("zt_connector_ready", "Whether Zero-Trust connector meets CISA ZTMM & NIST 800-207 baseline", "bool"),
    ("vendor_detected", "Detected Zero-Trust connector / tunnel platform"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("cloudflare_tunnel", re.compile(r"\b(cloudflared|tunnel:|originRequest|noTLSVerify|warp-routing)\b", re.I)),
    ("zscaler_zpa", re.compile(r"\b(zpa-connector|app-connector|connector-group|segment-group)\b", re.I)),
    ("prisma_access", re.compile(r"\b(service-connection|prisma-access|ztna-connector|remote-network)\b", re.I)),
    ("netskope_npa", re.compile(r"\b(npa-publisher|netskope-publisher|private-app)\b", re.I)),
    ("tailscale_router", re.compile(r"\b(tailscale|advertise-routes|exit-node|ssh-check)\b", re.I)),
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


def audit_zt_connector_tunnel(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit Zero-Trust App Connector & outbound-only reverse-proxy tunnel security."""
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

    # 1. Origin TLS certificate verification disabled (MITM risk inside connector LAN)
    if re.search(r"\b(noTLSVerify\s*:\s*true|insecure-skip-verify|tls-verify\s*:\s*false|disable-origin-tls|http://internal)\b", text, re.I):
        _add(
            "ZTC-001",
            "critical",
            "Origin TLS verification disabled or plaintext HTTP backend configured on Zero-Trust connector",
            "NIST SP 800-207 / SC-8",
            "Enable strict origin TLS certificate validation with pinned internal CA certificates on every connector route.",
        )

    # 2. Overly broad wildcard CIDR / catch-all subnet exposure instead of per-app FQDN/port
    if re.search(r"(?:advertise-routes|cidr|subnet|segment)\s*[:=]?\s*(?:0\.0\.0\.0/0|::/0|\*\.\*|10\.0\.0\.0/8|172\.16\.0\.0/12|192\.16[8]\.0\.0/16)", text, re.I):
        _add(
            "ZTC-002",
            "critical",
            "Connector exposes broad wildcard or RFC1918 supernet CIDR instead of least-privilege per-app FQDN/port",
            "CISA ZTMM / NIST AC-6",
            "Replace broad subnet/wildcard routes with explicit per-application FQDN and TCP port allowlists.",
        )

    # 3. Inbound ports exposed on connector host (violates outbound-only zero-trust model)
    if re.search(r"\b(inbound-allow|expose-port|public-ip\s*:\s*true|ingress-from\s+any|allow-inbound\s+22)\b", text, re.I):
        _add(
            "ZTC-003",
            "high",
            "Zero-Trust connector host permits inbound network ports or holds a public IP",
            "CISA ZTMM / NIST SC-7",
            "Enforce strict outbound-only TLS/QUIC egress from connectors with zero inbound firewall rules.",
        )

    # 4. Missing identity-aware mTLS / IdP policy binding on published application
    has_idp = bool(re.search(r"\b(access-policy|idp|oidc|saml|mtls|device-posture|client-cert|jwt-verify)\b", text, re.I))
    if not has_idp:
        _add(
            "ZTC-004",
            "high",
            "No IdP identity policy, mTLS client auth, or device-posture check bound to tunnel endpoints",
            "OMB M-22-09 / NIST IA-2",
            "Require phishing-resistant IdP authentication and device-posture attestation on every published app.",
        )

    # 5. Single-connector SPOF (missing HA pair / multi-AZ connector group)
    has_ha = bool(re.search(r"\b(replicas\s*:\s*[2-9]|ha-pair|connector-group|multi-az|redundancy|active-active)\b", text, re.I))
    if not has_ha:
        _add(
            "ZTC-005",
            "medium",
            "Single Zero-Trust connector instance without HA pair or multi-AZ connector group",
            "NIST CP-10 / SC-5",
            "Deploy at least two connectors in an active-active connector group across separate failure domains.",
        )

    # 6. Missing connector auto-update / version pinning & egress allowlist
    has_lifecycle = bool(re.search(r"\b(auto-update|pinned-version|egress-allowlist|fips-mode|post-quantum)\b", text, re.I))
    if not has_lifecycle:
        _add(
            "ZTC-006",
            "medium",
            "Connector lacks automated security update governance or restricted control-plane egress allowlist",
            "NIST CM-3 / SI-2",
            "Enable signed connector auto-updates (or pinned N-1 lifecycle) and restrict egress to vendor control-plane FQDNs.",
        )

    # 7. Missing per-session structured audit logging to SIEM
    has_log = bool(re.search(r"\b(session-log|audit-log|siem|logpush|lss-receiver|syslog)\b", text, re.I))
    if not has_log:
        _add(
            "ZTC-007",
            "low",
            "Zero-Trust connector per-session access logs are not streamed to centralized SIEM",
            "OMB M-21-31 / NIST AU-2",
            "Stream connector session, identity, and origin-latency logs to centralized SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "zt_connector_ready": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_zt_connector_markdown(result: dict[str, Any]) -> str:
    """Render Zero-Trust App Connector & Tunnel Security audit as Markdown."""
    lines = [
        "# Zero-Trust App Connector & Outbound-Only Tunnel Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **ZT Connector Ready:** {'YES' if result['zt_connector_ready'] else 'NO'}",
        f"- **Platform Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No Zero-Trust connector findings detected. Configuration meets CISA ZTMM & NIST 800-207 baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/zt-connector-tunnel/audit")
async def api_zt_connector_audit(request: Request):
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
    res = audit_zt_connector_tunnel(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/zt-connector-tunnel/audit.md")
async def ui_zt_connector_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_zt_connector_tunnel(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Zero-Trust App Connector & Tunnel Security Audit ({res['score']}/100)")
    return Response(
        render_zt_connector_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-zt-connector-tunnel-audit.md"'},
    )
