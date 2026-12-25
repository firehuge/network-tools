"""Enterprise Segment Routing (SRv6 / SR-MPLS) SID Boundary & HMAC Auditor.

Evaluates carrier-grade and enterprise backbone SRv6 / SR-MPLS domains for
RFC 8754 / RFC 8986 trust-boundary ingress ACLs dropping external SRH packets
destined to internal SID blocks, SRH HMAC TLV cryptographic verification,
PCEP-TLS (RFC 8253) encrypted SR-PCE controller sessions, TI-LFA sub-50ms
loop-free failover protection, and SIEM alerting on spoofed SRH boundary drops.
Aligned with IETF RFC 8754 (SRH), RFC 8986 (SRv6) & RFC 8253 (PCEP-TLS).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SRV6_SRMPLS = [
    ("sr_backbone_domain", "Enterprise Segment Routing (SRv6 / SR-MPLS) backbone domain", "text"),
    ("sr_routing_stack", "SR Stack (Cisco IOS-XR SRv6 uSID, Juniper SR-MPLS, Arista EOS SRv6)", "text"),
    ("edge_srh_sid_ingress_acl", "Domain-boundary edge ACLs drop all external packets targeting internal SRv6 SID blocks", "bool"),
    ("srh_hmac_tlv_validated", "RFC 8754 SRH HMAC TLV authentication validates sensitive steering & service-chain SIDs", "bool"),
    ("sr_pce_pcep_tls_encrypted", "SR-PCE controller sessions enforce PCEP-TLS (RFC 8253) mutual authentication", "bool"),
    ("ti_lfa_loop_free_resilience", "TI-LFA sub-50ms topology-independent loop-free failover active on core links", "bool"),
    ("srh_spoof_drop_siem_alerts", "Boundary SRH/SID spoofing drops & PCEP-TLS session anomalies alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Segment Routing (SRv6 / SR-MPLS) security findings", "text"),
]

_DEMO_SRV6 = [
    {
        "sr_backbone_domain": "prod-srv6-usid-core-backbone",
        "sr_routing_stack": "IOS-XR SRv6 uSID (Boundary SID Drop ACL + SRH HMAC + PCEP-TLS + TI-LFA)",
        "edge_srh_sid_ingress_acl": True,
        "srh_hmac_tlv_validated": True,
        "sr_pce_pcep_tls_encrypted": True,
        "ti_lfa_loop_free_resilience": True,
        "srh_spoof_drop_siem_alerts": True,
    },
    {
        "sr_backbone_domain": "legacy-unfiltered-srv6-edge",
        "sr_routing_stack": "Unfiltered SRv6 Edge (Internal SID Block Reachable Externally / Plaintext PCEP)",
        "edge_srh_sid_ingress_acl": False,
        "srh_hmac_tlv_validated": False,
        "sr_pce_pcep_tls_encrypted": False,
        "ti_lfa_loop_free_resilience": False,
        "srh_spoof_drop_siem_alerts": False,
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


def audit_srv6_srmpls_boundary(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SRV6
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("edge_srh_sid_ingress_acl", False):
            risk += 30
            notes.append("Missing SRv6 domain-boundary ingress ACL lets external attackers inject source-routed SRH packets into internal SIDs")
        if not item.get("srh_hmac_tlv_validated", False):
            risk += 25
            notes.append("Unauthenticated SRH headers without HMAC TLV allow unauthorized service-function chaining bypass")
        if not item.get("sr_pce_pcep_tls_encrypted", False):
            risk += 20
            notes.append("Plaintext PCEP sessions between PCC routers and SR-PCE expose traffic-engineering path control to hijacking")
        if not item.get("ti_lfa_loop_free_resilience", False):
            risk += 15
            notes.append("Disabled TI-LFA exposes SR backbone to micro-loops and multi-second blackholing during link failures")
        if not item.get("srh_spoof_drop_siem_alerts", False):
            risk += 10
            notes.append("Edge SRH/SID spoofing drops and PCEP controller errors are not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sr_backbone_domain": str(item.get("sr_backbone_domain", "unknown")),
            "sr_routing_stack": str(item.get("sr_routing_stack", "unknown")),
            "edge_srh_sid_ingress_acl": bool(item.get("edge_srh_sid_ingress_acl", False)),
            "srh_hmac_tlv_validated": bool(item.get("srh_hmac_tlv_validated", False)),
            "sr_pce_pcep_tls_encrypted": bool(item.get("sr_pce_pcep_tls_encrypted", False)),
            "ti_lfa_loop_free_resilience": bool(item.get("ti_lfa_loop_free_resilience", False)),
            "srh_spoof_drop_siem_alerts": bool(item.get("srh_spoof_drop_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_segment_routing_srv6_srmpls_sid_boundary_hmac_auditor",
        "standards": ["IETF RFC 8754 (SRH)", "IETF RFC 8986 (SRv6)", "IETF RFC 8253 (PCEP-TLS)"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Segment Routing (SRv6 / SR-MPLS) SID Boundary & HMAC Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SR Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| SR Domain | Routing Stack | Boundary ACL | SRH HMAC | PCEP-TLS | TI-LFA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sr_backbone_domain']} | {r['sr_routing_stack']} | "
            f"{'Yes' if r['edge_srh_sid_ingress_acl'] else 'No'} | "
            f"{'Yes' if r['srh_hmac_tlv_validated'] else 'No'} | "
            f"{'Yes' if r['sr_pce_pcep_tls_encrypted'] else 'No'} | "
            f"{'Yes' if r['ti_lfa_loop_free_resilience'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/srv6-srmpls-sid-boundary-hmac-sec/audit")
async def api_audit_srv6_srmpls(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_srv6_srmpls_boundary(body.get("items"))


@router.post("/network/srv6-srmpls-sid-boundary-hmac-sec.md", response_class=PlainTextResponse)
async def md_audit_srv6_srmpls(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_srv6_srmpls_boundary(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
