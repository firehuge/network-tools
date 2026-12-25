"""Data Center Microsegmentation & East-West Workload Isolation Auditor.

Evaluates east-west segmentation policies across NSX-T, Illumio, Guardicore,
Cisco ACI, Palo Alto VM-Series, and cloud security groups against NIST SP 800-207
(Zero Trust Architecture) and PCI-DSS 4.0 Req 1.3.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MICROSEG = [
    ("segment_id", "Workload segment identifier", "text"),
    ("platform", "Microsegmentation platform (NSX-T/Illumio/ACI/VM-Series/SG)", "text"),
    ("tier", "Application tier (web/app/db/mgmt/cui/cde)", "text"),
    ("enforcement_mode", "Policy enforcement mode (enforced/monitor/bypass)", "enum"),
    ("default_deny_east_west", "East-west default-deny enforced", "bool"),
    ("flat_vlan_any_any", "Flat VLAN or ANY-to-ANY east-west rule detected", "bool"),
    ("lateral_ports_exposed", "Exposed lateral ports (445/3389/5985/5986/22)", "list"),
    ("workload_identity_bound", "Policies bound to cryptographic/label identity", "bool"),
    ("score", "Microsegmentation hygiene score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified east-west isolation gaps", "list"),
]

_LATERAL_HIGH_RISK_PORTS = {445, 3389, 5985, 5986, 135, 139, 22, 23}

_SAMPLE_SEGMENTS: list[dict[str, Any]] = [
    {
        "segment_id": "seg-prod-cde-db-01",
        "platform": "VMware NSX-T",
        "tier": "cde",
        "enforcement_mode": "enforced",
        "default_deny_east_west": True,
        "flat_vlan_any_any": False,
        "lateral_ports_exposed": [],
        "workload_identity_bound": True,
    },
    {
        "segment_id": "seg-prod-app-tier-02",
        "platform": "Illumio Core",
        "tier": "app",
        "enforcement_mode": "monitor",
        "default_deny_east_west": False,
        "flat_vlan_any_any": False,
        "lateral_ports_exposed": [445, 3389],
        "workload_identity_bound": True,
    },
    {
        "segment_id": "seg-legacy-dc-flat-03",
        "platform": "Cisco ACI",
        "tier": "cui",
        "enforcement_mode": "bypass",
        "default_deny_east_west": False,
        "flat_vlan_any_any": True,
        "lateral_ports_exposed": [445, 3389, 5985, 22],
        "workload_identity_bound": False,
    },
]


def audit_microsegmentation(segments: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = segments if isinstance(segments, list) and segments else _SAMPLE_SEGMENTS
    rows: list[dict[str, Any]] = []
    critical_gaps = 0
    total_score = 0

    for idx, seg in enumerate(items):
        seg_id = str(seg.get("segment_id") or f"seg-{idx + 1}")
        platform = str(seg.get("platform") or "unknown")
        tier = str(seg.get("tier") or "app").lower()
        mode = str(seg.get("enforcement_mode") or "monitor").lower()
        default_deny = bool(seg.get("default_deny_east_west", False))
        flat_any = bool(seg.get("flat_vlan_any_any", False))
        raw_ports = seg.get("lateral_ports_exposed") or []
        exposed_ports = sorted({int(p) for p in raw_ports if isinstance(p, (int, float)) or str(p).isdigit()})
        risky_ports = [p for p in exposed_ports if p in _LATERAL_HIGH_RISK_PORTS]
        id_bound = bool(seg.get("workload_identity_bound", False))

        score = 100
        findings: list[str] = []

        if mode != "enforced":
            penalty = 35 if mode == "bypass" else 20
            score -= penalty
            findings.append(f"Policy enforcement mode is {mode} instead of enforced (NIST SP 800-207)")
        if not default_deny:
            score -= 25
            findings.append("East-west default-deny rule missing between workload tiers")
        if flat_any:
            score -= 30
            findings.append("Flat VLAN or ANY-to-ANY east-west allow rule detected (PCI-DSS 4.0 Req 1.3)")
        if risky_ports:
            score -= min(25, 8 * len(risky_ports))
            findings.append(f"High-risk lateral movement ports exposed peer-to-peer: {risky_ports}")
        if not id_bound:
            score -= 10
            findings.append("Rules rely on static IP subnets rather than cryptographic/label workload identity")
        if tier in {"cde", "cui", "db", "mgmt"} and (flat_any or not default_deny):
            score -= 10
            findings.append(f"Sensitive tier ({tier}) lacks strict micro-perimeter containment")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            critical_gaps += 1
        total_score += score

        rows.append(
            {
                "segment_id": seg_id,
                "platform": platform,
                "tier": tier,
                "enforcement_mode": mode,
                "default_deny_east_west": default_deny,
                "flat_vlan_any_any": flat_any,
                "lateral_ports_exposed": risky_ports,
                "workload_identity_bound": id_bound,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST SP 800-207 / PCI-DSS 4.0 Req 1.3",
        "segments_audited": len(rows),
        "critical_fail_count": critical_gaps,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and critical_gaps == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_microsegmentation_md(report: dict[str, Any]) -> str:
    lines = [
        "# Data Center Microsegmentation & East-West Isolation Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        f"- **Segments Audited:** {report['segments_audited']} (Critical Fails: {report['critical_fail_count']})",
        "",
        "| Segment | Platform | Tier | Mode | Default Deny | Exposed Lateral Ports | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        ports = ", ".join(str(p) for p in r["lateral_ports_exposed"]) or "none"
        lines.append(
            f"| {r['segment_id']} | {r['platform']} | {r['tier']} | {r['enforcement_mode']} | "
            f"{r['default_deny_east_west']} | {ports} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/microsegmentation-east-west/audit")
async def api_audit_microsegmentation(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_microsegmentation(body.get("segments")))


@router.post("/network/microsegmentation-east-west/audit.md")
async def ui_audit_microsegmentation_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_microsegmentation_md(audit_microsegmentation(body.get("segments"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
