"""Enterprise SD-WAN Overlay Encryption, VRF Segmentation & DIA Security Auditor.

Audits SD-WAN branch edges against NIST SC-7/SC-8 for:
- Missing AES-256-GCM IPsec overlay encryption
- Missing end-to-end VRF segmentation across branch/DC overlays
- Uninspected Direct Internet Access (DIA) local breakout
- Single-underlay SPOF or slow SLA failover (> 1000ms)
- Unauthenticated SD-WAN control plane lacking X.509 certificate auth.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SDWAN_OVERLAY = [
    ("branches_evaluated", "Total SD-WAN branch edges audited", "int"),
    ("sdwan_score", "SD-WAN overlay security & resilience score (0-100)", "int"),
    ("unencrypted_overlays", "Branches lacking AES-256-GCM IPsec overlay encryption", "int"),
    ("uninspected_dia_branches", "Branches with uninspected Direct Internet Access breakout", "int"),
    ("single_underlay_branches", "Branches lacking dual-underlay active transport", "int"),
    ("sdwan_compliant", "True when score >= 85 and zero unencrypted/uninspected criticals", "bool"),
]


def audit_sdwan_overlays(branches: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(branches or [])
    findings: list[dict[str, Any]] = []
    no_enc = 0
    no_dia = 0
    single_ul = 0
    penalties = 0

    for b in items:
        name = str(b.get("name", "unnamed-branch"))
        aes256 = bool(b.get("ipsec_aes256_gcm", False))
        vrf = bool(b.get("vrf_segmentation_enforced", False))
        dia_fw = bool(b.get("dia_cloud_firewall_inspected", False))
        dual_ul = bool(b.get("dual_underlay_active", False))
        cp_cert = bool(b.get("control_plane_cert_auth", False))
        failover_ms = int(b.get("sla_failover_ms", 2000))

        issues: list[str] = []
        sev = "low"

        if not aes256:
            no_enc += 1
            penalties += 30
            sev = "critical"
            issues.append("SD-WAN overlay lacks AES-256-GCM IPsec encryption")
        if not dia_fw:
            no_dia += 1
            penalties += 25
            sev = "critical"
            issues.append("Direct Internet Access (DIA) breakout bypasses cloud/edge firewall inspection")
        if not vrf or not cp_cert:
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("End-to-end VRF segmentation or X.509 control-plane auth missing")
        if not dual_ul:
            single_ul += 1
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("Single WAN underlay (no dual-ISP/5G active failover)")
        if failover_ms > 1000:
            penalties += 10
            issues.append(f"SLA brownout failover ({failover_ms}ms) exceeds 1000ms sub-second target")

        if issues:
            findings.append({"branch": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "branches_evaluated": len(items),
        "sdwan_score": score,
        "unencrypted_overlays": no_enc,
        "uninspected_dia_branches": no_dia,
        "single_underlay_branches": single_ul,
        "sdwan_compliant": score >= 85 and no_enc == 0 and no_dia == 0,
        "findings": findings,
    }


def render_sdwan_overlay_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SD-WAN Overlay Encryption, VRF & DIA Security Audit",
        f"- **Branches Audited:** `{res['branches_evaluated']}` | **SD-WAN Score:** `{res['sdwan_score']}/100` (Compliant: `{res['sdwan_compliant']}`)",
        f"- **Unencrypted Overlays:** `{res['unencrypted_overlays']}` | **Uninspected DIA:** `{res['uninspected_dia_branches']}` | **Single Underlay:** `{res['single_underlay_branches']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['branch']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdwan-overlay-sla-ipsec/audit")
async def api_audit_sdwan_overlay(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_sdwan_overlays(body.get("branches"))
    return JSONResponse(res)


@router.post("/network/sdwan-overlay-sla-ipsec/audit.md")
async def ui_audit_sdwan_overlay_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_sdwan_overlays(body.get("branches"))
    return PlainTextResponse(render_sdwan_overlay_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
