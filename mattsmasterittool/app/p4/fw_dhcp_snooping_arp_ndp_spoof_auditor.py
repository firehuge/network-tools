"""DHCP Snooping, Dynamic ARP Inspection (DAI), IP Source Guard & IPv6 SAVI Anti-Spoofing Auditor.

Evaluates access-layer VLANs for Layer-2/Layer-3 first-hop spoofing defenses
against NIST SC-7 and CIS Network Device Benchmarks.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_FIRST_HOP_SPOOF = [
    ("vlan_zone", "Access VLAN or site zone identifier", "text"),
    ("dhcp_snooping_enabled", "DHCP Snooping enabled with trusted uplinks only", "bool"),
    ("dai_enabled", "Dynamic ARP Inspection (DAI) enforced on access ports", "bool"),
    ("ip_source_guard_enabled", "IP Source Guard binding enforced", "bool"),
    ("ipv6_savi_nd_inspection", "IPv6 SAVI / Neighbor Discovery inspection enabled", "bool"),
    ("score", "First-hop anti-spoofing score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified first-hop spoofing gaps", "list"),
]

_SAMPLE_VLANS: list[dict[str, Any]] = [
    {
        "vlan_zone": "vlan-110-corp-workstations",
        "dhcp_snooping_enabled": True,
        "dai_enabled": True,
        "ip_source_guard_enabled": True,
        "ipv6_savi_nd_inspection": True,
    },
    {
        "vlan_zone": "vlan-220-voip-campus",
        "dhcp_snooping_enabled": True,
        "dai_enabled": True,
        "ip_source_guard_enabled": False,
        "ipv6_savi_nd_inspection": False,
    },
    {
        "vlan_zone": "vlan-330-branch-open",
        "dhcp_snooping_enabled": False,
        "dai_enabled": False,
        "ip_source_guard_enabled": False,
        "ipv6_savi_nd_inspection": False,
    },
]


def audit_first_hop_spoof(vlans: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = vlans if isinstance(vlans, list) and vlans else _SAMPLE_VLANS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, v in enumerate(items):
        vz = str(v.get("vlan_zone") or f"vlan-{idx + 1}")
        dhcp = bool(v.get("dhcp_snooping_enabled", False))
        dai = bool(v.get("dai_enabled", False))
        ipsg = bool(v.get("ip_source_guard_enabled", False))
        savi = bool(v.get("ipv6_savi_nd_inspection", False))

        score = 100
        findings: list[str] = []

        if not dhcp:
            score -= 30
            findings.append("DHCP Snooping disabled (rogue DHCP server & MITM gateway injection risk)")
        if not dai:
            score -= 30
            findings.append("Dynamic ARP Inspection (DAI) disabled (ARP cache poisoning risk)")
        if not ipsg:
            score -= 20
            findings.append("IP Source Guard disabled (IP/MAC address spoofing permitted on access ports)")
        if not savi:
            score -= 20
            findings.append("IPv6 SAVI / ND Inspection disabled (NDP spoofing blind spot)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "vlan_zone": vz,
                "dhcp_snooping_enabled": dhcp,
                "dai_enabled": dai,
                "ip_source_guard_enabled": ipsg,
                "ipv6_savi_nd_inspection": savi,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST SC-7 / CIS L2 Access Security Benchmarks",
        "vlans_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_first_hop_spoof_md(report: dict[str, Any]) -> str:
    lines = [
        "# DHCP Snooping, DAI, IP Source Guard & IPv6 SAVI Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| VLAN Zone | DHCP Snooping | DAI | IP Source Guard | IPv6 SAVI | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['vlan_zone']} | {r['dhcp_snooping_enabled']} | {r['dai_enabled']} | "
            f"{r['ip_source_guard_enabled']} | {r['ipv6_savi_nd_inspection']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dhcp-snooping-arp-ndp-spoof/audit")
async def api_audit_first_hop_spoof(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_first_hop_spoof(body.get("vlans")))


@router.post("/network/dhcp-snooping-arp-ndp-spoof/audit.md")
async def ui_audit_first_hop_spoof_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_first_hop_spoof_md(audit_first_hop_spoof(body.get("vlans"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
