"""BGP Route-Leak, RPKI ROV & IRR Prefix-Filter Guard.

Audits eBGP peer inventories against RFC 7454, RFC 9234 (BGP Roles/OTC),
and MANRS (Mutually Agreed Norms for Routing Security) for:
- Missing RPKI Route Origin Validation (ROV) invalid-drop
- Missing IRR prefix-list or bogon route filtering
- Missing maximum-prefix session protection
- Unauthenticated eBGP sessions (no TCP-AO / MD5)
- Missing GTSM (RFC 5082 TTL security) on direct eBGP peers.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BGP_RPKI_GUARD = [
    ("peers_evaluated", "Total eBGP peers audited", "int"),
    ("manrs_score", "MANRS / RFC 7454 BGP routing security score (0-100)", "int"),
    ("missing_rpki_rov", "Peers without RPKI ROV invalid-drop enforcement", "int"),
    ("missing_prefix_limits", "Peers lacking max-prefix protection", "int"),
    ("unauthenticated_peers", "Peers lacking TCP-AO or MD5 session auth", "int"),
    ("manrs_compliant", "True when manrs_score >= 85 and zero missing RPKI/prefix-filter criticals", "bool"),
]


def audit_bgp_rpki_guard(peers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(peers or [])
    findings: list[dict[str, Any]] = []
    no_rpki = 0
    no_maxp = 0
    no_auth = 0
    penalties = 0

    for p in items:
        asn = str(p.get("asn", "64512"))
        name = str(p.get("name", f"AS{asn}"))
        max_pref = int(p.get("max_prefix_limit", 0))
        rpki = bool(p.get("rpki_rov_enabled", False))
        irr = bool(p.get("irr_prefix_filter", False))
        bogon = bool(p.get("bogon_filter", False))
        auth = bool(p.get("md5_or_ao_auth", False))
        gtsm = bool(p.get("gtsm_ttl_sec", False))

        issues: list[str] = []
        sev = "low"

        if not rpki:
            no_rpki += 1
            penalties += 25
            sev = "critical"
            issues.append("RPKI ROV invalid-prefix drop is disabled")
        if not irr:
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Missing IRR/RPSL inbound prefix-list filter (route-leak risk)")
        if max_pref <= 0:
            no_maxp += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("No maximum-prefix limit configured (RIB exhaustion risk)")
        if not auth:
            no_auth += 1
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("eBGP session lacks TCP-AO/MD5 authentication")
        if not bogon:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("Bogon/RFC1918 inbound route filter missing")
        if not gtsm:
            penalties += 5
            issues.append("GTSM (RFC 5082 TTL-security) not enabled")

        if issues:
            findings.append({"peer": name, "asn": asn, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "peers_evaluated": len(items),
        "manrs_score": score,
        "missing_rpki_rov": no_rpki,
        "missing_prefix_limits": no_maxp,
        "unauthenticated_peers": no_auth,
        "manrs_compliant": score >= 85 and no_rpki == 0 and no_maxp == 0,
        "findings": findings,
    }


def render_bgp_rpki_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# BGP Route-Leak, RPKI ROV & MANRS Guard Report",
        f"- **Peers Audited:** `{res['peers_evaluated']}` | **MANRS Score:** `{res['manrs_score']}/100` (Compliant: `{res['manrs_compliant']}`)",
        f"- **Missing RPKI ROV:** `{res['missing_rpki_rov']}` | **Missing Max-Prefix:** `{res['missing_prefix_limits']}` | **Unauthenticated:** `{res['unauthenticated_peers']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['peer']}` (AS{f['asn']})**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-route-leak-rpki-guard/audit")
async def api_audit_bgp_rpki(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_bgp_rpki_guard(body.get("peers"))
    return JSONResponse(res)


@router.post("/network/bgp-route-leak-rpki-guard/audit.md")
async def ui_audit_bgp_rpki_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_bgp_rpki_guard(body.get("peers"))
    return PlainTextResponse(render_bgp_rpki_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
