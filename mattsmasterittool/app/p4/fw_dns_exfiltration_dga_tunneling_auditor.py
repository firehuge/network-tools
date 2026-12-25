"""DNS Tunneling, High-Entropy Exfiltration, DGA & Newly-Registered Domain (NRD) Guard Auditor.

Evaluates recursive DNS security controls against CISA Protective DNS and NIST SI-4.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DNS_EXFIL = [
    ("resolver_zone", "DNS resolver cluster or site identifier", "text"),
    ("tunneling_entropy_block", "High-entropy TXT/NULL/CNAME DNS tunneling blocked", "bool"),
    ("dga_sinkhole_enabled", "DGA malware domains automatically sinkholed", "bool"),
    ("nrd_30d_blocked", "Newly-registered domains (<30d) blocked or quarantined", "bool"),
    ("direct_udp53_doh_blocked", "Direct outbound UDP/53 & unauthorized DoH/DoT blocked at perimeter", "bool"),
    ("score", "DNS exfiltration & DGA defense score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified DNS exfiltration gaps", "list"),
]

_SAMPLE_DNS_ZONES: list[dict[str, Any]] = [
    {
        "resolver_zone": "pdns-core-east-01",
        "tunneling_entropy_block": True,
        "dga_sinkhole_enabled": True,
        "nrd_30d_blocked": True,
        "direct_udp53_doh_blocked": True,
    },
    {
        "resolver_zone": "pdns-campus-west-02",
        "tunneling_entropy_block": True,
        "dga_sinkhole_enabled": True,
        "nrd_30d_blocked": False,
        "direct_udp53_doh_blocked": False,
    },
    {
        "resolver_zone": "dns-branch-open-03",
        "tunneling_entropy_block": False,
        "dga_sinkhole_enabled": False,
        "nrd_30d_blocked": False,
        "direct_udp53_doh_blocked": False,
    },
]


def audit_dns_exfiltration(zones: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = zones if isinstance(zones, list) and zones else _SAMPLE_DNS_ZONES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, z in enumerate(items):
        rz = str(z.get("resolver_zone") or f"dns-{idx + 1}")
        tun = bool(z.get("tunneling_entropy_block", False))
        dga = bool(z.get("dga_sinkhole_enabled", False))
        nrd = bool(z.get("nrd_30d_blocked", False))
        udp53 = bool(z.get("direct_udp53_doh_blocked", False))

        score = 100
        findings: list[str] = []

        if not tun:
            score -= 30
            findings.append("DNS tunneling & high-entropy TXT/CNAME exfiltration inspection disabled")
        if not dga:
            score -= 25
            findings.append("DGA C2 domain sinkholing not enforced")
        if not nrd:
            score -= 20
            findings.append("Newly-registered domains (<30 days) permitted without quarantine")
        if not udp53:
            score -= 25
            findings.append("Endpoints can bypass Protective DNS via direct UDP/53 or unauthorized DoH/DoT")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "resolver_zone": rz,
                "tunneling_entropy_block": tun,
                "dga_sinkhole_enabled": dga,
                "nrd_30d_blocked": nrd,
                "direct_udp53_doh_blocked": udp53,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "CISA Protective DNS / NIST SI-4",
        "zones_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_dns_exfiltration_md(report: dict[str, Any]) -> str:
    lines = [
        "# DNS Tunneling, DGA & Newly-Registered Domain (NRD) Guard Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Resolver Zone | Tunnel Block | DGA Sinkhole | NRD <30d | UDP53/DoH Blocked | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['resolver_zone']} | {r['tunneling_entropy_block']} | {r['dga_sinkhole_enabled']} | "
            f"{r['nrd_30d_blocked']} | {r['direct_udp53_doh_blocked']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dns-exfiltration-dga-tunneling/audit")
async def api_audit_dns_exfiltration(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_dns_exfiltration(body.get("zones")))


@router.post("/network/dns-exfiltration-dga-tunneling/audit.md")
async def ui_audit_dns_exfiltration_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_dns_exfiltration_md(audit_dns_exfiltration(body.get("zones"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
