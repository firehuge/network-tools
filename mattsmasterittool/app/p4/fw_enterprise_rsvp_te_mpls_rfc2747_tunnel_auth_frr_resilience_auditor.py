"""Enterprise RSVP-TE / MPLS-TE (RFC 2747) Tunnel Auth & FRR Resilience Auditor.

Evaluates MPLS Traffic-Engineering backbones running RSVP-TE (RFC 2747 /
RFC 4090) for hop-by-hop HMAC-SHA256 neighbor authentication with replay
protection, CE-facing IP protocol 46 (RSVP) ingress drop ACLs, sub-50ms
Fast-Reroute (FRR) link/node protection, strict LSP bandwidth-preemption
guards, and SOC SIEM alerting on RSVP auth failures or LSP teardowns.
Aligned with IETF RFC 2747, RFC 4090 (MPLS FRR) & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_RSVP_TE_MPLS = [
    ("rsvp_backbone_domain", "Enterprise RSVP-TE / MPLS-TE backbone domain", "text"),
    ("rsvp_router_stack", "MPLS-TE Stack (IOS-XR, Junos, Nokia SR-OS RSVP-TE + FRR)", "text"),
    ("rsvp_rfc2747_hmac_auth", "Hop-by-hop RSVP-TE cryptographic authentication (RFC 2747 HMAC + sequence guard) active", "bool"),
    ("ce_edge_proto46_rsvp_dropped", "Customer/untrusted edge interfaces strictly drop external IP protocol 46 (RSVP) packets", "bool"),
    ("mpls_frr_sub50ms_enabled", "RFC 4090 Fast-Reroute (FRR) link & node bypass tunnels protect all critical TE LSPs", "bool"),
    ("lsp_preemption_priority_guarded", "LSP setup/hold priorities & bandwidth admission bounds prevent unauthorized preemption", "bool"),
    ("rsvp_auth_fail_siem_alerts", "RSVP authentication failures, spoofed PathTear & FRR switchovers alert NOC/SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified RSVP-TE / MPLS-TE security & resilience findings", "text"),
]

_DEMO_RSVP = [
    {
        "rsvp_backbone_domain": "prod-core-mpls-rsvpte-frr-ring",
        "rsvp_router_stack": "IOS-XR / Junos MPLS-TE (RFC 2747 HMAC + Edge Proto-46 Drop + RFC 4090 FRR)",
        "rsvp_rfc2747_hmac_auth": True,
        "ce_edge_proto46_rsvp_dropped": True,
        "mpls_frr_sub50ms_enabled": True,
        "lsp_preemption_priority_guarded": True,
        "rsvp_auth_fail_siem_alerts": True,
    },
    {
        "rsvp_backbone_domain": "legacy-unauth-rsvp-core-links",
        "rsvp_router_stack": "Legacy MPLS-TE Core (No RSVP Auth / Proto-46 Open at Edge / No FRR Bypass)",
        "rsvp_rfc2747_hmac_auth": False,
        "ce_edge_proto46_rsvp_dropped": False,
        "mpls_frr_sub50ms_enabled": False,
        "lsp_preemption_priority_guarded": False,
        "rsvp_auth_fail_siem_alerts": False,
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


def audit_rsvp_te_mpls_security(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_RSVP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rsvp_rfc2747_hmac_auth", False):
            risk += 30
            notes.append("Unauthenticated RSVP-TE links allow forged PathTear/ResvTear messages to collapse core MPLS LSPs")
        if not item.get("ce_edge_proto46_rsvp_dropped", False):
            risk += 25
            notes.append("Unfiltered IP protocol 46 at CE edges permits external RSVP state-exhaustion DoS attacks")
        if not item.get("mpls_frr_sub50ms_enabled", False):
            risk += 20
            notes.append("Missing RFC 4090 FRR bypass tunnels leaves core traffic vulnerable to multi-second fiber-cut blackouts")
        if not item.get("lsp_preemption_priority_guarded", False):
            risk += 15
            notes.append("Unbounded LSP preemption priorities allow lower-tier tunnels to starve mission-critical traffic")
        if not item.get("rsvp_auth_fail_siem_alerts", False):
            risk += 10
            notes.append("RSVP auth failures and unexpected FRR failovers are not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "rsvp_backbone_domain": str(item.get("rsvp_backbone_domain", "unknown")),
            "rsvp_router_stack": str(item.get("rsvp_router_stack", "unknown")),
            "rsvp_rfc2747_hmac_auth": bool(item.get("rsvp_rfc2747_hmac_auth", False)),
            "ce_edge_proto46_rsvp_dropped": bool(item.get("ce_edge_proto46_rsvp_dropped", False)),
            "mpls_frr_sub50ms_enabled": bool(item.get("mpls_frr_sub50ms_enabled", False)),
            "lsp_preemption_priority_guarded": bool(item.get("lsp_preemption_priority_guarded", False)),
            "rsvp_auth_fail_siem_alerts": bool(item.get("rsvp_auth_fail_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_rsvp_te_mpls_rfc2747_tunnel_auth_frr_resilience_auditor",
        "standards": ["IETF RFC 2747 (RSVP Auth)", "IETF RFC 4090 (MPLS FRR)", "NIST SP 800-53 SC-7"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise RSVP-TE / MPLS-TE (RFC 2747) Tunnel Auth & FRR Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **RSVP-TE Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| RSVP Domain | Router Stack | RFC 2747 Auth | Edge Proto-46 Drop | FRR <50ms | Preempt Guard | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['rsvp_backbone_domain']} | {r['rsvp_router_stack']} | "
            f"{'Yes' if r['rsvp_rfc2747_hmac_auth'] else 'No'} | "
            f"{'Yes' if r['ce_edge_proto46_rsvp_dropped'] else 'No'} | "
            f"{'Yes' if r['mpls_frr_sub50ms_enabled'] else 'No'} | "
            f"{'Yes' if r['lsp_preemption_priority_guarded'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/rsvp-te-mpls-rfc2747-frr-sec/audit")
async def api_audit_rsvp_te(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_rsvp_te_mpls_security(body.get("items"))


@router.post("/network/rsvp-te-mpls-rfc2747-frr-sec.md", response_class=PlainTextResponse)
async def md_audit_rsvp_te(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_rsvp_te_mpls_security(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
