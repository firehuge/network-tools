"""Core Routing Protocol (BGP TCP-AO/GTSM, OSPF/IS-IS SHA-256 Auth, Prefix Limits & BFD) Auditor.

Evaluates L3 router peering security against DISA STIG Router L3 and RFC 7454.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ROUTING_AUTH = [
    ("router_id", "Core or edge router identifier", "text"),
    ("protocol", "Routing protocol (BGP/OSPF/IS-IS/EIGRP)", "enum"),
    ("auth_strength", "Peering authentication (TCP-AO/HMAC-SHA256/MD5/none)", "enum"),
    ("gtsm_ttl_security", "BGP GTSM (RFC 5082) or passive-interface default enabled", "bool"),
    ("max_prefix_limit", "Maximum-prefix circuit breaker configured", "bool"),
    ("bfd_enabled", "Bidirectional Forwarding Detection (BFD) fast failover enabled", "bool"),
    ("score", "Routing control-plane security score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified routing security gaps", "list"),
]

_SAMPLE_ROUTERS: list[dict[str, Any]] = [
    {
        "router_id": "rtr-edge-bgp-01",
        "protocol": "BGP",
        "auth_strength": "TCP-AO",
        "gtsm_ttl_security": True,
        "max_prefix_limit": True,
        "bfd_enabled": True,
    },
    {
        "router_id": "rtr-core-ospf-02",
        "protocol": "OSPF",
        "auth_strength": "MD5",
        "gtsm_ttl_security": True,
        "max_prefix_limit": True,
        "bfd_enabled": False,
    },
    {
        "router_id": "rtr-partner-wan-03",
        "protocol": "BGP",
        "auth_strength": "none",
        "gtsm_ttl_security": False,
        "max_prefix_limit": False,
        "bfd_enabled": False,
    },
]


def audit_routing_auth(routers: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = routers if isinstance(routers, list) and routers else _SAMPLE_ROUTERS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, r in enumerate(items):
        rid = str(r.get("router_id") or f"rtr-{idx + 1}")
        proto = str(r.get("protocol") or "BGP").upper()
        auth = str(r.get("auth_strength") or "none").upper()
        gtsm = bool(r.get("gtsm_ttl_security", False))
        max_pfx = bool(r.get("max_prefix_limit", False))
        bfd = bool(r.get("bfd_enabled", False))

        score = 100
        findings: list[str] = []

        if auth in {"NONE", ""}:
            score -= 40
            findings.append(f"Unauthenticated {proto} peering allows route injection / session hijack (DISA STIG)")
        elif auth == "MD5":
            score -= 15
            findings.append(f"Legacy MD5 auth on {proto}; migrate to TCP-AO (RFC 5925) or HMAC-SHA-256")
        if not gtsm:
            score -= 20
            findings.append("Missing GTSM TTL security (RFC 5082) / passive-interface default hardening")
        if not max_pfx:
            score -= 25
            findings.append("Missing maximum-prefix limit (vulnerable to route-table exhaustion)")
        if not bfd:
            score -= 10
            findings.append("BFD fast-failover disabled (slow convergence during link brownouts)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "router_id": rid,
                "protocol": proto,
                "auth_strength": auth,
                "gtsm_ttl_security": gtsm,
                "max_prefix_limit": max_pfx,
                "bfd_enabled": bfd,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "DISA STIG Router L3 / RFC 7454 / RFC 5925",
        "routers_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_routing_auth_md(report: dict[str, Any]) -> str:
    lines = [
        "# Core Routing Protocol Auth, GTSM, Prefix-Limit & BFD Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Router | Protocol | Auth | GTSM/Passive | Max-Prefix | BFD | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['router_id']} | {r['protocol']} | {r['auth_strength']} | {r['gtsm_ttl_security']} | "
            f"{r['max_prefix_limit']} | {r['bfd_enabled']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/routing-protocol-auth-bfd/audit")
async def api_audit_routing_auth(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_routing_auth(body.get("routers")))


@router.post("/network/routing-protocol-auth-bfd/audit.md")
async def ui_audit_routing_auth_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_routing_auth_md(audit_routing_auth(body.get("routers"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
