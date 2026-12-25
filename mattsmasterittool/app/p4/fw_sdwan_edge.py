"""Multi-Vendor SD-WAN, SASE & Cloud-Edge Security Auditor (NIST SP 800-207 / CISA Cloud TRA).

Audits SD-WAN, SASE, and multi-cloud edge configurations across FortiGate SD-WAN,
PAN-OS SD-WAN, Cisco IOS-XE SD-WAN, Juniper SRX, VyOS, and MikroTik:
- Encrypted overlay tunnels (IPsec / WireGuard / DTLS) — flags cleartext GRE.
- Multi-WAN SLA health-checks & brownout failover probes.
- Direct Internet Access (DIA) local-breakout security inspection (IPS/AV/URL).
- Application-aware traffic steering & SLA policies.
- Certificate / PSK overlay peer authentication.
- Dynamic cloud-edge convergence (BGP / OMP / BFD).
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

COLS_SDWAN_EDGE = (
    ("vendor", "Detected or specified SD-WAN / firewall vendor"),
    ("sdwan_score", "SD-WAN, SASE & Cloud-Edge security score (0-100)", "int"),
    ("sdwan_grade", "SD-WAN security letter grade (A-F)"),
    ("sase_edge_ready", "Whether the SD-WAN edge meets CISA Cloud TRA & Zero-Trust baseline", "bool"),
    ("checks", "Per-control SD-WAN & cloud-edge check outcomes", "list"),
    ("recommendations", "Prioritized SD-WAN & SASE hardening actions", "list"),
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
    if "config system sdwan" in low or "config health-check" in low:
        return "fortigate"
    if "sdwan-interface-profile" in low or "sdwan-path-quality-profile" in low:
        return "panos"
    if "sdwan" in low and ("omp" in low or "app-route" in low or "interface tunnel" in low):
        return "iosxe"
    if "appqoe" in low or "advpn" in low:
        return "junos"
    if "set interfaces wireguard" in low or "load-balancing wan" in low:
        return "vyos"
    if "/interface wireguard" in low:
        return "mikrotik"
    return "generic"


def audit_sdwan_edge(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SD-WAN, SASE & Cloud-Edge security posture."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty SD-WAN/firewall configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    enc_overlay = bool(re.search(r"\b(?:ipsec|wireguard|dtls|tunnel\s+protection|phase2-interface|ike-gateway)\b", low))
    cleartext_gre = bool(re.search(r"\b(?:tunnel\s+mode\s+gre|interface\s+gre|encapsulation\s+gre)\b", low)) and not enc_overlay
    sla_probe = bool(re.search(r"\b(?:health-check|sla-target|sdwan-path-quality-profile|path-monitor|app-route|sla-class|netwatch)\b", low))
    dia_inspect = bool(re.search(r"\b(?:ips-sensor|av-profile|webfilter-profile|profile-setting|security-policy|utm-status\s+enable|threat-defense)\b", low))
    app_steering = bool(re.search(r"\b(?:application-list|internet-service|app-route-policy|sdwan-traffic-distribution|config\s+service|appqoe)\b", low))
    peer_auth = bool(re.search(r"\b(?:certificate|x509|preshared-key|psksecret|public-key|ca-cert|auth-method)\b", low))
    fast_conv = bool(re.search(r"\b(?:bfd|omp|router\s+bgp|config\s+router\s+bgp|graceful-restart)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "encrypted_overlay_tunnels", "status": "pass" if (enc_overlay and not cleartext_gre) else "fail", "detail": "Encrypted SD-WAN overlay (IPsec/WireGuard/DTLS) configured" if (enc_overlay and not cleartext_gre) else "Cleartext GRE or missing encrypted SD-WAN overlay tunnel"},
        {"check": "multi_wan_sla_health_checks", "status": "pass" if sla_probe else "fail", "detail": "Multi-WAN SLA health-check / brownout failover probes configured" if sla_probe else "No SD-WAN SLA health-check / path-quality probe detected"},
        {"check": "dia_local_breakout_inspection", "status": "pass" if dia_inspect else "fail", "detail": "Security inspection profiles (IPS/AV/URL) applied to DIA breakout" if dia_inspect else "No IPS/AV/URL inspection detected for Direct Internet Access breakout"},
        {"check": "application_aware_steering", "status": "pass" if app_steering else "warn", "detail": "Application-aware traffic steering policy configured" if app_steering else "Application-aware traffic steering not explicitly detected"},
        {"check": "overlay_peer_authentication", "status": "pass" if peer_auth else "warn", "detail": "Certificate or strong peer authentication configured for overlay joins" if peer_auth else "Overlay peer certificate/key authentication not explicitly detected"},
        {"check": "cloud_edge_fast_convergence", "status": "pass" if fast_conv else "warn", "detail": "Dynamic routing / BFD / OMP fast-convergence configured" if fast_conv else "Dynamic BGP/OMP/BFD convergence not explicitly detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "encrypted_overlay_tunnels": (30, "Encrypt all SD-WAN/WAN overlays with IPsec (AES-GCM), WireGuard, or DTLS; eliminate cleartext GRE."),
        "multi_wan_sla_health_checks": (20, "Configure active SLA health-checks (latency/jitter/packet-loss) for automated multi-WAN failover."),
        "dia_local_breakout_inspection": (20, "Attach IPS, AV, and URL/DNS security profiles to all Direct Internet Access (DIA) breakout rules."),
        "application_aware_steering": (10, "Define application-aware SLA steering rules so voice/ERP bypass degraded broadband links."),
        "overlay_peer_authentication": (10, "Enforce X.509 certificate or strong per-peer key authentication on all SD-WAN spokes."),
        "cloud_edge_fast_convergence": (10, "Enable BFD with BGP/OMP to cloud transit gateways for sub-second failover."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "sdwan_score": score,
        "sdwan_grade": _grade(score),
        "sase_edge_ready": enc_overlay and (not cleartext_gre) and sla_probe and dia_inspect and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_sdwan_edge_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CISA Cloud TRA & Zero-Trust SD-WAN / SASE Edge Security Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **SD-WAN Score:** **{res['sdwan_score']} / 100 ({res['sdwan_grade']})**",
        f"- **SASE Edge Ready:** `{'YES' if res['sase_edge_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/sdwan-edge/audit")
async def api_network_sdwan_edge_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_sdwan_edge(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/sdwan-edge/audit.md")
async def ui_network_sdwan_edge_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_sdwan_edge(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported SD-WAN/SASE edge security audit ({res['vendor']}, {res['sdwan_score']}/100)")
    return Response(
        render_sdwan_edge_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-sdwan-edge-audit.md"'},
    )
