"""SASE, SSE, CASB & Inline Cloud-DLP Network Edge Auditor (NIST SC-7 / CISA ZTMM).

Audits Zscaler ZIA/ZPA, Netskope, Palo Alto Prisma Access, Cloudflare One, and Cisco Umbrella:
- Inline CASB + SaaS tenant-restrictions preventing shadow-IT / personal cloud uploads.
- Inline Cloud-DLP inspecting CUI, PII, PCI, and sensitive-data exfiltration with block actions.
- Remote Browser Isolation (RBI) & uncategorized/newly-registered-domain blocking.
- Identity (SAML/OIDC) + managed device-posture gating on SASE/SSE policies.
- Inline cloud-sandbox zero-day malware & credential-phishing prevention.
- Real-time SASE/CASB/DLP log streaming (NSS/LSS/syslog) to SIEM.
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

COLS_SASE_CASB_DLP = (
    ("vendor", "Detected or specified SASE / SSE / CASB platform"),
    ("sase_dlp_score", "NIST SC-7 / CISA ZTMM SASE, CASB & Cloud-DLP score (0-100)", "int"),
    ("sase_dlp_grade", "SASE / CASB / DLP security letter grade (A-F)"),
    ("ztmm_sse_ready", "Whether SASE/CASB/DLP controls meet CISA ZTMM SSE baseline", "bool"),
    ("checks", "Per-control CASB, DLP, RBI & device-posture check outcomes", "list"),
    ("recommendations", "Prioritized SASE, CASB & Cloud-DLP hardening actions", "list"),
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
    if any(k in low for k in ("zscaler", "zia", "zpa", "nanolog")):
        return "zscaler_sse"
    if any(k in low for k in ("netskope", "nsclient", "steering-config")):
        return "netskope_sse"
    if any(k in low for k in ("prisma-access", "prisma access", "strata-cloud")):
        return "paloalto_prisma_access"
    if any(k in low for k in ("cloudflare-one", "cloudflare gateway", "warp")):
        return "cloudflare_one"
    return "generic"


def audit_sase_casb_dlp(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit SASE/SSE inline CASB, Cloud-DLP, RBI, device posture, sandbox, and SIEM."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty SASE / SSE / CASB / Cloud-DLP configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    dlp_disabled = bool(re.search(r"\bdlp\s+(?:off|disable|monitor-only)\b|\ballow-all-saas\b", low))
    inline_casb_tenant = (
        bool(
            re.search(
                r"\b(?:tenant-restriction|inline-casb|casb|shadow-it-block|block-personal-cloud)\b",
                low,
            )
        )
        and not dlp_disabled
    )

    inline_cloud_dlp = (
        bool(
            re.search(
                r"\b(?:dlp-policy|cloud-dlp|exact-data-match|cui-dlp|pii-dlp|block-upload|dlp\s+block)\b",
                low,
            )
        )
        and not dlp_disabled
    )

    rbi_and_nrd = bool(
        re.search(
            r"\b(?:browser-isolation|rbi|remote-browser|newly-registered-domain|uncategorized-block)\b",
            low,
        )
    )

    identity_posture = bool(
        re.search(
            r"\b(?:device-posture|managed-device|hip-profile|saml|oidc|idp-auth|edr-check)\b",
            low,
        )
    )

    cloud_sandbox = bool(
        re.search(
            r"\b(?:cloud-sandbox|sandbox|zero-day|threat-prevention|phishing-block|inline-av)\b",
            low,
        )
    )

    sase_logging = bool(
        re.search(r"\b(?:syslog|siem|nanolog|nss|lss|log-streaming|logging\s+host)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "inline_casb_and_saas_tenant_restrictions",
            "status": "pass" if inline_casb_tenant else "fail",
            "detail": (
                "Inline CASB and SaaS tenant restrictions enforce corporate-only cloud tenants"
                if inline_casb_tenant
                else "Inline CASB / SaaS tenant restrictions missing or allow-all SaaS detected"
            ),
        },
        {
            "check": "inline_cloud_dlp_cui_pii_exfil_blocking",
            "status": "pass" if inline_cloud_dlp else "fail",
            "detail": (
                "Inline Cloud-DLP actively blocks CUI/PII/PCI exfiltration uploads"
                if inline_cloud_dlp
                else "Inline Cloud-DLP missing, disabled, or monitor-only"
            ),
        },
        {
            "check": "identity_and_managed_device_posture_gate",
            "status": "pass" if identity_posture else "fail",
            "detail": (
                "SASE/SSE policies enforce IdP identity and managed device-posture verification"
                if identity_posture
                else "IdP identity / managed device-posture gating not detected"
            ),
        },
        {
            "check": "remote_browser_isolation_and_nrd_blocking",
            "status": "pass" if rbi_and_nrd else "warn",
            "detail": (
                "Remote Browser Isolation (RBI) / newly-registered-domain blocking configured"
                if rbi_and_nrd
                else "Remote Browser Isolation (RBI) / uncategorized-domain control not detected"
            ),
        },
        {
            "check": "inline_cloud_sandbox_and_phishing_defense",
            "status": "pass" if cloud_sandbox else "warn",
            "detail": (
                "Inline cloud-sandbox zero-day malware & phishing blocking enabled"
                if cloud_sandbox
                else "Inline cloud-sandbox / phishing prevention not detected"
            ),
        },
        {
            "check": "sase_casb_dlp_realtime_siem_streaming",
            "status": "pass" if sase_logging else "warn",
            "detail": (
                "Real-time SASE/CASB/DLP telemetry streamed to SOC SIEM"
                if sase_logging
                else "SASE/CASB/DLP SIEM log streaming not detected"
            ),
        },
    ]

    weights = {
        "inline_casb_and_saas_tenant_restrictions": (25, "Enable inline CASB with SaaS tenant-restrictions to block personal cloud/shadow-IT uploads (CISA ZTMM)."),
        "inline_cloud_dlp_cui_pii_exfil_blocking": (25, "Enforce inline Cloud-DLP in active block mode for CUI, PII, PCI, and source-code exfiltration."),
        "identity_and_managed_device_posture_gate": (20, "Require IdP SAML/OIDC authentication plus managed device-posture/EDR checks on all SASE policies."),
        "remote_browser_isolation_and_nrd_blocking": (10, "Route uncategorized/risky destinations through Remote Browser Isolation (RBI) and block newly registered domains."),
        "inline_cloud_sandbox_and_phishing_defense": (10, "Enable inline cloud-sandbox detonation and real-time credential-phishing blocking."),
        "sase_casb_dlp_realtime_siem_streaming": (10, "Stream SASE web, CASB, and DLP violation events in real time to SOC SIEM."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "sase_dlp_score": score,
        "sase_dlp_grade": _grade(score),
        "ztmm_sse_ready": inline_casb_tenant and inline_cloud_dlp and identity_posture and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_sase_casb_dlp_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SASE, SSE, CASB & Inline Cloud-DLP Security Audit (NIST SC-7 / CISA ZTMM)",
        "",
        f"- **Platform:** `{res['vendor']}` | **SASE/DLP Score:** **{res['sase_dlp_score']} / 100 ({res['sase_dlp_grade']})**",
        f"- **CISA ZTMM SSE Ready:** `{'YES' if res['ztmm_sse_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/sase-casb-dlp/audit")
async def api_network_sase_casb_dlp_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_sase_casb_dlp(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/sase-casb-dlp/audit.md")
async def ui_network_sase_casb_dlp_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_sase_casb_dlp(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported SASE/CASB/DLP audit ({res['vendor']}, {res['sase_dlp_score']}/100)")
    return Response(
        render_sase_casb_dlp_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-sase-casb-dlp-audit.md"'},
    )
