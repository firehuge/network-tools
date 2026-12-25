"""SASE / SSE (SWG, CASB, ZTNA & Remote Browser Isolation) Policy Auditor.

Audits Secure Service Edge (SSE) / SASE profiles against Gartner SSE and
CISA ZTMM 2.0 for:
- Missing Secure Web Gateway (SWG) TLS inspection
- Missing CASB shadow-IT & sanctioned SaaS tenant restrictions
- Over-broad VPN instead of per-app ZTNA least-privilege access
- Uncontrolled SaaS DLP uploads or unblocked direct split-tunnel bypass
- Missing Remote Browser Isolation (RBI) for newly registered/unclassified sites.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SASE_SSE = [
    ("profiles_evaluated", "Total SASE/SSE tenant profiles audited", "int"),
    ("sase_score", "SASE/SSE security maturity score (0-100)", "int"),
    ("missing_ztna_least_priv", "Profiles lacking per-app ZTNA least-privilege enforcement", "int"),
    ("missing_swg_tls_inspect", "Profiles without SWG TLS decryption/inspection", "int"),
    ("split_tunnel_exposed", "Profiles allowing uninspected direct split-tunnel bypass", "int"),
    ("sase_ready", "True when score >= 85 and zero ZTNA/SWG criticals", "bool"),
]


def audit_sase_sse_profiles(profiles: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(profiles or [])
    findings: list[dict[str, Any]] = []
    no_ztna = 0
    no_swg = 0
    split_exp = 0
    penalties = 0

    for p in items:
        name = str(p.get("name", "unnamed-sase"))
        swg = bool(p.get("swg_tls_inspection", False))
        casb = bool(p.get("casb_sanctioned_app_control", False))
        ztna = bool(p.get("ztna_per_app_least_priv", False))
        rbi = bool(p.get("rbi_unclassified_web", False))
        dlp = bool(p.get("dlp_saas_upload_blocking", False))
        no_split = bool(p.get("split_tunnel_blocked", False))

        issues: list[str] = []
        sev = "low"

        if not ztna:
            no_ztna += 1
            penalties += 25
            sev = "critical"
            issues.append("Per-application ZTNA least-privilege enforcement missing")
        if not swg:
            no_swg += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("SWG outbound TLS inspection disabled")
        if not no_split:
            split_exp += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Uninspected direct split-tunnel bypass allowed")
        if not casb or not dlp:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("CASB tenant restriction or SaaS DLP upload blocking missing")
        if not rbi:
            penalties += 10
            issues.append("Remote Browser Isolation (RBI) not enabled for unclassified web")

        if issues:
            findings.append({"profile": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "profiles_evaluated": len(items),
        "sase_score": score,
        "missing_ztna_least_priv": no_ztna,
        "missing_swg_tls_inspect": no_swg,
        "split_tunnel_exposed": split_exp,
        "sase_ready": score >= 85 and no_ztna == 0 and no_swg == 0,
        "findings": findings,
    }


def render_sase_sse_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SASE / SSE (SWG, CASB, ZTNA & RBI) Policy Audit",
        f"- **Profiles Audited:** `{res['profiles_evaluated']}` | **SASE Score:** `{res['sase_score']}/100` (Ready: `{res['sase_ready']}`)",
        f"- **Missing ZTNA:** `{res['missing_ztna_least_priv']}` | **Missing SWG TLS:** `{res['missing_swg_tls_inspect']}` | **Split-Tunnel Exposed:** `{res['split_tunnel_exposed']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['profile']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sase-sse-casb-swg/audit")
async def api_audit_sase_sse(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_sase_sse_profiles(body.get("profiles"))
    return JSONResponse(res)


@router.post("/network/sase-sse-casb-swg/audit.md")
async def ui_audit_sase_sse_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_sase_sse_profiles(body.get("profiles"))
    return PlainTextResponse(render_sase_sse_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
