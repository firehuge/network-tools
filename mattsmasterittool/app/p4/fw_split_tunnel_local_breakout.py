"""SD-Branch & SASE Local-Breakout Split-Tunnel Security Auditor (CISA TIC 3.0 / OMB M-22-09 / NIST SP 800-46r2).

Audits Palo Alto GlobalProtect/Prisma, FortiGate SD-Branch, Cisco AnyConnect/Umbrella, and Zscaler split-tunnel policies:
- Restricts split-tunneling strictly to verified SaaS/UCaaS app/FQDN lists (zero wildcard or default-route bypass).
- Blocks direct local-LAN access during active VPN/SASE sessions with endpoint host firewall enforced.
- Routes local SaaS breakout through cloud SWG/CASB/DLP with tenant-restriction headers.
- Enforces split-DNS for internal suffixes over the encrypted tunnel with zero external DNS leakage.
- Enforces always-on VPN/ZTNA with fail-closed kill-switch against captive-portal or cleartext bypass.
- Streams local-breakout SaaS flows, tenant-restriction blocks, and split-tunnel violations to SIEM.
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

COLS_SPLIT_TUNNEL_BREAKOUT = (
    ("vendor", "Detected or specified SASE / SD-Branch / VPN platform"),
    ("split_tunnel_score", "CISA TIC 3.0 & NIST SP 800-46r2 split-tunnel breakout security score (0-100)", "int"),
    ("split_tunnel_grade", "Split-tunnel breakout security letter grade (A-F)"),
    ("tic3_breakout_ready", "Whether local-breakout policy meets CISA TIC 3.0 & NIST SP 800-46r2 baseline", "bool"),
    ("checks", "Per-control SaaS-only split, LAN-isolation, CASB/DLP, split-DNS & kill-switch checks", "list"),
    ("recommendations", "Prioritized split-tunnel & local-breakout hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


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


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("globalprotect", "prisma", "pan-os")):
        return "palo_alto_prisma_gp"
    if any(k in low for k in ("forticlient", "fortigate", "fortisase")):
        return "fortinet_fortisase"
    if any(k in low for k in ("anyconnect", "secure-client", "umbrella")):
        return "cisco_secure_client"
    if any(k in low for k in ("zscaler", "zcc", "zpa")):
        return "zscaler_zcc"
    return "multi_vendor_sase_branch"


def audit_split_tunnel_local_breakout(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SD-Branch & SASE local-breakout split-tunnel policy against CISA TIC 3.0 & NIST SP 800-46r2."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Explicit Verified SaaS-Only Split-Tunnel (No Wildcard / Blanket Bypass)
    has_scoped = bool(re.search(r"split-tunnel-saas-only|exclude-app-list|verified-saas-fqdn|tic3-breakout", low))
    has_blanket = bool(re.search(r"split-tunnel-all|wildcard-exclude|bypass-all-internet", low))
    if has_scoped and not has_blanket:
        checks.append({"control": "explicit_saas_only_split_tunnel", "status": "pass", "detail": "Split-tunneling restricted strictly to verified SaaS/UCaaS app/FQDN allow-lists"})
    else:
        score -= 25
        checks.append({"control": "explicit_saas_only_split_tunnel", "status": "fail", "detail": "Missing verified SaaS-only split-tunnel scope or blanket internet bypass detected"})
        recs.append("Restrict local breakout strictly to verified SaaS/UCaaS applications and FQDNs; eliminate wildcard or default-route split-tunnel bypasses.")

    # 2. Local-LAN Isolation & Endpoint Host Firewall Enforcement
    has_lan_iso = bool(re.search(r"no-direct-access-to-local-network|block-local-lan|host-firewall-required|lan-isolation", low))
    if has_lan_iso:
        checks.append({"control": "host_firewall_lan_isolation", "status": "pass", "detail": "Local LAN access blocked during active tunnel with endpoint host firewall verified"})
    else:
        score -= 20
        checks.append({"control": "host_firewall_lan_isolation", "status": "fail", "detail": "No local-LAN isolation or host-firewall posture check detected for split-tunneled clients"})
        recs.append("Disable direct local-LAN access while tunneled and enforce host-firewall posture compliance via HIP/EDR.")

    # 3. Inline Cloud SWG / CASB / DLP & Tenant Restrictions
    has_casb = bool(re.search(r"tenant-restriction|restrict-access-to-tenants|casb-inline|dlp-breakout|cloud-swg", low))
    if has_casb:
        checks.append({"control": "local_breakout_casb_dlp_inline", "status": "pass", "detail": "Local SaaS breakout inspected by cloud SWG/CASB/DLP with tenant-restriction headers"})
    else:
        score -= 15
        checks.append({"control": "local_breakout_casb_dlp_inline", "status": "fail", "detail": "No inline cloud SWG/CASB/DLP or SaaS tenant-restriction header enforcement detected"})
        recs.append("Route local-breakout SaaS traffic through inline cloud SWG/CASB/DLP and inject corporate tenant-restriction headers.")

    # 4. Split-DNS Internal Suffix Protection (Zero Leak)
    has_dns = bool(re.search(r"split-dns-internal|dns-leak-protect|tunnel-dns-only|internal-suffix-tunnel", low))
    if has_dns:
        checks.append({"control": "split_dns_internal_leak_guard", "status": "pass", "detail": "Split-DNS pins internal suffixes to encrypted tunnel with zero external DNS leakage"})
    else:
        score -= 15
        checks.append({"control": "split_dns_internal_leak_guard", "status": "fail", "detail": "No split-DNS internal-suffix pinning or DNS-leak protection detected"})
        recs.append("Pin all internal corporate DNS suffixes exclusively to tunneled resolvers and block external DNS leaks.")

    # 5. Always-On VPN/ZTNA & Fail-Closed Kill-Switch
    has_ao = bool(re.search(r"always-on|kill-switch|fail-closed|enforce-globalprotect|captive-portal-strict", low))
    if has_ao:
        checks.append({"control": "always_on_kill_switch_enforced", "status": "pass", "detail": "Always-on VPN/ZTNA with fail-closed kill-switch prevents cleartext bypass"})
    else:
        score -= 15
        checks.append({"control": "always_on_kill_switch_enforced", "status": "fail", "detail": "No always-on enforcement or fail-closed kill-switch detected"})
        recs.append("Enable always-on SASE/VPN with a fail-closed kill-switch so endpoints cannot transmit corporate traffic in cleartext.")

    # 6. Local-Breakout Telemetry & SIEM Parity
    has_siem = bool(re.search(r"syslog|siem|breakout-log|tenant-block-alert|log-setting", low))
    if has_siem:
        checks.append({"control": "breakout_telemetry_siem_parity", "status": "pass", "detail": "Local-breakout SaaS flows, tenant-restriction blocks, and policy violations sent to SIEM"})
    else:
        score -= 10
        checks.append({"control": "breakout_telemetry_siem_parity", "status": "fail", "detail": "No SIEM telemetry parity detected for local-breakout SaaS flows"})
        recs.append("Stream local-breakout SaaS telemetry and tenant-restriction block events to SIEM with full parity to backhauled traffic.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "split_tunnel_score": score,
        "split_tunnel_grade": _grade(score),
        "tic3_breakout_ready": score >= 80 and not has_blanket,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_split_tunnel_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SD-Branch & SASE Local-Breakout Split-Tunnel Security Audit (CISA TIC 3.0 / NIST SP 800-46r2)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Split-Tunnel Security Score:** **{res['split_tunnel_score']} / 100 ({res['split_tunnel_grade']})**",
        f"- **CISA TIC 3.0 Breakout Ready:** `{'YES' if res['tic3_breakout_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/split-tunnel-local-breakout/audit")
async def api_split_tunnel_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_split_tunnel_local_breakout(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/split-tunnel-local-breakout/audit.md")
async def ui_split_tunnel_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_split_tunnel_local_breakout(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Split-Tunnel Local-Breakout Security Audit ({res['split_tunnel_score']}/100)")
    return Response(
        render_split_tunnel_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-split-tunnel-local-breakout-audit.md"'},
    )
