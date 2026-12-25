"""Enterprise IGP (OSPF / IS-IS) Routing Authentication, Passive-Interface & Adjacency Auditor.

Evaluates internal routing protocols (OSPFv2/v3, IS-IS, EIGRP) for cryptographic
HMAC-SHA-256 neighbor auth, passive-interface default blocking rogue adjacencies
on access VLANs, prefix-limit & LSA/LSP dampening, authenticated BFD, and SIEM
IGP adjacency-flap alerting.
Aligned with RFC 7474 (OSPF SHA Auth), RFC 5310 (IS-IS Crypto) & DISA L3 Router STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IGP_AUTH = [
    ("igp_domain", "Enterprise OSPF area, IS-IS level or internal routing domain", "text"),
    ("routing_stack", "IGP Stack (OSPFv2 HMAC-SHA-256, OSPFv3 IPsec, IS-IS SHA-256)", "text"),
    ("hmac_sha256_auth_all_peers", "100% of IGP neighbor links enforce HMAC-SHA-256 / IPsec auth (zero cleartext/MD5)", "bool"),
    ("passive_interface_default_on", "passive-interface default configured so user/server VLANs cannot form rogue peers", "bool"),
    ("prefix_limit_lsa_dampening", "LSA/LSP throttling, max-prefix limits & route summarization prevent table exhaustion", "bool"),
    ("bfd_fast_convergence_auth", "Sub-second BFD liveness detection enabled with cryptographic key-chain rotation", "bool"),
    ("igp_adjacency_flaps_siem", "IGP neighbor drops, auth failures and rogue Hello packets trigger SIEM alerts", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IGP (OSPF/IS-IS) routing authentication & passive-interface findings", "text"),
]

_DEMO_IGP = [
    {
        "igp_domain": "dc-core-ospf-area0-sha256",
        "routing_stack": "Cisco IOS-XE/NX-OS OSPFv2 HMAC-SHA-256 + passive-interface default",
        "hmac_sha256_auth_all_peers": True,
        "passive_interface_default_on": True,
        "prefix_limit_lsa_dampening": True,
        "bfd_fast_convergence_auth": True,
        "igp_adjacency_flaps_siem": True,
    },
    {
        "igp_domain": "campus-unauth-ospf-access-vlans",
        "routing_stack": "Unauthenticated OSPF (Active Hellos on User VLANs / No Prefix Caps)",
        "hmac_sha256_auth_all_peers": False,
        "passive_interface_default_on": False,
        "prefix_limit_lsa_dampening": False,
        "bfd_fast_convergence_auth": False,
        "igp_adjacency_flaps_siem": False,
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


def audit_igp_ospf_isis_auth(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IGP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("hmac_sha256_auth_all_peers", False):
            risk += 30
            notes.append("Unauthenticated or MD5-only IGP neighbors allow route-injection hijacking")
        if not item.get("passive_interface_default_on", False):
            risk += 25
            notes.append("Missing passive-interface default lets compromised hosts inject rogue OSPF/IS-IS routes")
        if not item.get("prefix_limit_lsa_dampening", False):
            risk += 20
            notes.append("No LSA/LSP dampening or max-prefix guard risks routing-table DoS")
        if not item.get("bfd_fast_convergence_auth", False):
            risk += 15
            notes.append("Missing authenticated BFD or key-chain rotation delays failover/weakens keys")
        if not item.get("igp_adjacency_flaps_siem", False):
            risk += 10
            notes.append("IGP auth failures and neighbor flaps not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "igp_domain": str(item.get("igp_domain", "unknown")),
            "routing_stack": str(item.get("routing_stack", "unknown")),
            "hmac_sha256_auth_all_peers": bool(item.get("hmac_sha256_auth_all_peers", False)),
            "passive_interface_default_on": bool(item.get("passive_interface_default_on", False)),
            "prefix_limit_lsa_dampening": bool(item.get("prefix_limit_lsa_dampening", False)),
            "bfd_fast_convergence_auth": bool(item.get("bfd_fast_convergence_auth", False)),
            "igp_adjacency_flaps_siem": bool(item.get("igp_adjacency_flaps_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_igp_ospf_isis_routing_auth_passive_interface_auditor",
        "standards": ["RFC 7474 (OSPF SHA Auth)", "RFC 5310 (IS-IS Crypto)", "DISA L3 Router STIG"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IGP (OSPF / IS-IS) Routing Authentication & Passive-Interface Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IGP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| IGP Domain | Stack | SHA-256 Auth | Passive Def | LSA Cap | BFD Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['igp_domain']} | {r['routing_stack']} | "
            f"{'Yes' if r['hmac_sha256_auth_all_peers'] else 'No'} | "
            f"{'Yes' if r['passive_interface_default_on'] else 'No'} | "
            f"{'Yes' if r['prefix_limit_lsa_dampening'] else 'No'} | "
            f"{'Yes' if r['bfd_fast_convergence_auth'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/igp-ospf-isis-auth-passive/audit")
async def api_audit_igp_auth(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_igp_ospf_isis_auth(body.get("items"))


@router.post("/network/igp-ospf-isis-auth-passive.md", response_class=PlainTextResponse)
async def md_audit_igp_auth(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_igp_ospf_isis_auth(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
