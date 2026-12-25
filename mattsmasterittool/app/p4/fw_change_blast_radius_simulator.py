"""Pre-Change Firewall Rule & Routing Blast-Radius Simulator.

Evaluates a proposed firewall/router configuration change (or before/after diff)
before CAB approval or maintenance-window execution to detect:
- Newly introduced critical/high security regressions (any-any permits, exposed
  RDP/SSH/management, disabled logging/MFA/TLS, weak legacy crypto, disabled
  BGP/RPKI/FlowSpec validation, or removed default-deny guardrails)
- Blast-radius score (0-100), affected network planes, and CAB Go/No-Go decision.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BLAST_RADIUS = [
    ("blast_radius_score", "Computed pre-change blast-radius risk score (0-100, lower is safer)", "int"),
    ("cab_decision", "Automated CAB recommendation (approve/conditional_cab/block_change)", "text"),
    ("regressions_detected", "Count of newly introduced security regressions", "int"),
    ("critical_regressions", "Count of critical regressions blocking deployment", "int"),
    ("planes_impacted", "Count of network planes impacted (mgmt/control/data)", "int"),
    ("safe_to_deploy", "True when zero critical regressions and blast_radius_score < 40", "bool"),
]

_REGRESSION_CHECKS: list[tuple[str, str, str, str, str]] = [
    ("BR-001", "critical", "data", r"permit\s+ip\s+any\s+any|action\s+allow.*application\s+any|srcaddr\s+all.*dstaddr\s+all", "Overly permissive any-to-any firewall permit introduced"),
    ("BR-002", "critical", "mgmt", r"public-rdp\s+enable|telnet\s+enable|http-mgmt\s+enable|0\.0\.0\.0/0\s+(?:22|3389|443-mgmt)", "Public or cleartext administrative management exposure introduced"),
    ("BR-003", "critical", "data", r"enforcement-mode\s+(?:transparent|visibility)|utm-status\s+disable|blocking\s+disable|no-auth", "Active security enforcement downgraded to transparent/disabled or unauthenticated"),
    ("BR-004", "high", "control", r"validation\s+disable|no-validate|rpki\s+disable|bgp\s+.*no-auth|accept-any-flowspec", "Routing control-plane validation (RPKI/FlowSpec/BGP auth) weakened"),
    ("BR-005", "high", "data", r"tlsv1\.0|tlsv1\.1|cipher\s+(?:des|3des|null)|encryption\s+none|rsa-key-exchange", "Weak or deprecated cryptographic cipher/protocol introduced"),
    ("BR-006", "medium", "mgmt", r"no\s+logging|syslog\s+disable|log-end\s+no|logtraffic\s+disable", "Firewall/network security logging disabled or reduced"),
    ("BR-007", "medium", "control", r"no\s+commit\s+confirmed|rollback\s+disable|clear\s+bgp\s+\*", "High-risk operational command without automated rollback safety"),
]

_WEIGHT = {"critical": 35, "high": 20, "medium": 10}


def simulate_change_blast_radius(
    proposed_config: str,
    current_config: str = "",
) -> dict[str, Any]:
    cur_low = (current_config or "").lower()
    prop_low = (proposed_config or "").lower()

    regressions: list[dict[str, Any]] = []
    planes: set[str] = set()

    for rid, sev, plane, pattern, title in _REGRESSION_CHECKS:
        in_prop = bool(re.search(pattern, prop_low))
        in_cur = bool(re.search(pattern, cur_low)) if cur_low.strip() else False
        if in_prop and not in_cur:
            planes.add(plane)
            regressions.append({
                "id": rid,
                "severity": sev,
                "plane": plane,
                "title": title,
            })

    score = min(100, sum(_WEIGHT[r["severity"]] for r in regressions))
    crit = sum(1 for r in regressions if r["severity"] == "critical")

    if crit > 0 or score >= 65:
        decision = "block_change"
    elif score >= 30:
        decision = "conditional_cab"
    else:
        decision = "approve"

    return {
        "blast_radius_score": score,
        "cab_decision": decision,
        "regressions_detected": len(regressions),
        "critical_regressions": crit,
        "planes_impacted": len(planes),
        "impacted_plane_names": sorted(planes),
        "safe_to_deploy": crit == 0 and score < 40,
        "regressions": regressions,
    }


def render_blast_radius_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Pre-Change Firewall & Routing Blast-Radius Simulation",
        f"- **CAB Decision:** `{res['cab_decision'].upper()}` | **Safe to Deploy:** `{res['safe_to_deploy']}`",
        f"- **Blast-Radius Risk Score:** `{res['blast_radius_score']}/100` (Regressions: `{res['regressions_detected']}`, Critical: `{res['critical_regressions']}`)",
        f"- **Planes Impacted:** `{', '.join(res['impacted_plane_names']) or 'none'}`",
        "",
    ]
    if not res["regressions"]:
        lines.append("- No new security regressions detected in the proposed change.")
    for r in res["regressions"]:
        lines.append(f"- **[{r['severity'].upper()}] {r['id']}** (`{r['plane']}` plane) — {r['title']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/change-blast-radius/simulate")
async def api_simulate_blast_radius(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = simulate_change_blast_radius(
        str(body.get("proposed_config", "")),
        str(body.get("current_config", "")),
    )
    return JSONResponse(res)


@router.post("/network/change-blast-radius/simulate.md")
async def ui_simulate_blast_radius_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = simulate_change_blast_radius(
        str(body.get("proposed_config", "")),
        str(body.get("current_config", "")),
    )
    return PlainTextResponse(render_blast_radius_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
