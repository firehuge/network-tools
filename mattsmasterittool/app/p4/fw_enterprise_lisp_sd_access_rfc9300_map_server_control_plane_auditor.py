"""Enterprise LISP / Cisco SD-Access (RFC 9300) Control-Plane Security Auditor.

Evaluates campus and WAN LISP / SD-Access fabrics (RFC 9300, RFC 9301) for
HMAC-SHA256 Map-Register authentication between xTR fabric edges and Map-Servers,
VXLAN-GPO Scalable Group Tag (SGT) macro/micro-segmentation enforcement, strict
EID-to-RLOC anti-spoofing on border nodes, redundant HA control-plane nodes,
and SOC SIEM alerting on rogue Map-Register or unauthorized SGT policy drops.
Aligned with IETF RFC 9300 / RFC 9301 & NIST SP 800-207 Zero Trust.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_LISP_SDACCESS = [
    ("lisp_fabric_domain", "Enterprise LISP / Cisco SD-Access campus fabric domain", "text"),
    ("lisp_platform_stack", "LISP Stack (Catalyst Center SD-Access, IOS-XE xTR/CP/Border, RFC 9300)", "text"),
    ("map_register_hmac_sha256", "LISP Map-Register & Map-Notify enforce HMAC-SHA256 cryptographic authentication", "bool"),
    ("vxlan_gpo_sgt_enforced", "VXLAN-GPO Scalable Group Tags (SGT) enforced end-to-end across fabric edge & borders", "bool"),
    ("eid_rloc_spoof_border_acl", "Border nodes & xTRs drop spoofed external LISP UDP/4341-4342 control/data packets", "bool"),
    ("redundant_cp_mapserver_ha", "Active/Active redundant Control-Plane Map-Server/Map-Resolver nodes deployed", "bool"),
    ("rogue_map_reg_siem_alerts", "Unauthorized LISP Map-Register attempts & SGT policy drops alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified LISP / SD-Access control-plane security findings", "text"),
]

_DEMO_LISP = [
    {
        "lisp_fabric_domain": "prod-hq-sdaccess-lisp-vxlan-fabric",
        "lisp_platform_stack": "Catalyst 9300/9500 SD-Access (HMAC-SHA256 LISP + SGT GPO + Border UDP/4342 ACL)",
        "map_register_hmac_sha256": True,
        "vxlan_gpo_sgt_enforced": True,
        "eid_rloc_spoof_border_acl": True,
        "redundant_cp_mapserver_ha": True,
        "rogue_map_reg_siem_alerts": True,
    },
    {
        "lisp_fabric_domain": "legacy-unauth-lisp-campus-overlay",
        "lisp_platform_stack": "Unauthenticated LISP Overlay (Weak/Default Key / No Border ACL / Single CP Node)",
        "map_register_hmac_sha256": False,
        "vxlan_gpo_sgt_enforced": False,
        "eid_rloc_spoof_border_acl": False,
        "redundant_cp_mapserver_ha": False,
        "rogue_map_reg_siem_alerts": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_lisp_sdaccess_control_plane(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_LISP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("map_register_hmac_sha256", False):
            risk += 30
            notes.append("Unauthenticated or weak LISP Map-Register keys allow EID-to-RLOC hijacking across the campus fabric")
        if not item.get("eid_rloc_spoof_border_acl", False):
            risk += 25
            notes.append("Unfiltered UDP 4341/4342 on border nodes permits external LISP encapsulation spoofing")
        if not item.get("vxlan_gpo_sgt_enforced", False):
            risk += 20
            notes.append("Disabled SGT/VXLAN-GPO microsegmentation leaves campus VLANs flat for lateral movement")
        if not item.get("redundant_cp_mapserver_ha", False):
            risk += 15
            notes.append("Single LISP Control-Plane Map-Server creates a campus-wide routing single point of failure")
        if not item.get("rogue_map_reg_siem_alerts", False):
            risk += 10
            notes.append("Rogue Map-Register probes and SGT policy violations are not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "lisp_fabric_domain": str(item.get("lisp_fabric_domain", "unknown")),
            "lisp_platform_stack": str(item.get("lisp_platform_stack", "unknown")),
            "map_register_hmac_sha256": bool(item.get("map_register_hmac_sha256", False)),
            "vxlan_gpo_sgt_enforced": bool(item.get("vxlan_gpo_sgt_enforced", False)),
            "eid_rloc_spoof_border_acl": bool(item.get("eid_rloc_spoof_border_acl", False)),
            "redundant_cp_mapserver_ha": bool(item.get("redundant_cp_mapserver_ha", False)),
            "rogue_map_reg_siem_alerts": bool(item.get("rogue_map_reg_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_lisp_sd_access_rfc9300_map_server_control_plane_auditor",
        "standards": ["IETF RFC 9300 (LISP)", "IETF RFC 9301", "NIST SP 800-207"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise LISP / Cisco SD-Access (RFC 9300) Control-Plane Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **LISP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| LISP Domain | Platform Stack | HMAC-SHA256 | SGT GPO | Border ACL | CP HA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['lisp_fabric_domain']} | {r['lisp_platform_stack']} | "
            f"{'Yes' if r['map_register_hmac_sha256'] else 'No'} | "
            f"{'Yes' if r['vxlan_gpo_sgt_enforced'] else 'No'} | "
            f"{'Yes' if r['eid_rloc_spoof_border_acl'] else 'No'} | "
            f"{'Yes' if r['redundant_cp_mapserver_ha'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/lisp-sdaccess-rfc9300-mapserver-sec/audit")
async def api_audit_lisp_sdaccess(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_lisp_sdaccess_control_plane(body.get("items"))


@router.post("/network/lisp-sdaccess-rfc9300-mapserver-sec.md", response_class=PlainTextResponse)
async def md_audit_lisp_sdaccess(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_lisp_sdaccess_control_plane(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
