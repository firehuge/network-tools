"""Third-Party Vendor B2B Extranet & Partner Site-to-Site VPN Governance Auditor.

Evaluates partner IPsec/B2B extranets for dedicated per-vendor DMZ/VRF isolation,
host-only /32 scoping (vs broad /16 subnets), IKEv2 AES-256-GCM + PFS DH14+,
zero vendor-to-vendor transitive routing, and 90-day contract recertification.
Aligned with NIST SP 800-53 SA-9, PCI-DSS 4.0 Req 12.8, and CMMC AC-L2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_B2B_VPN = [
    ("partner_tunnel", "Partner B2B VPN or extranet tunnel name", "text"),
    ("vendor_name", "Third-party vendor name", "text"),
    ("dedicated_vrf_dmz", "Terminated in dedicated per-vendor VRF/DMZ zone", "bool"),
    ("host_scoped_nat", "Policy scoped to explicit /32 hosts and ports (no broad /16)", "bool"),
    ("ikev2_aes256_gcm_pfs", "Uses IKEv2 AES-256-GCM with PFS DH14+ and cert auth", "bool"),
    ("transitive_routing_blocked", "Vendor-to-vendor transitive routing explicitly denied", "bool"),
    ("recert_days_ago", "Days since last vendor access & contract recertification", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified B2B extranet findings", "text"),
]

_DEMO_TUNNELS = [
    {
        "partner_tunnel": "b2b-clearinghouse-primary",
        "vendor_name": "Acme Clearing Corp",
        "dedicated_vrf_dmz": True,
        "host_scoped_nat": True,
        "ikev2_aes256_gcm_pfs": True,
        "transitive_routing_blocked": True,
        "recert_days_ago": 21,
    },
    {
        "partner_tunnel": "b2b-legacy-payroll-s2s",
        "vendor_name": "Legacy Payroll Partners",
        "dedicated_vrf_dmz": False,
        "host_scoped_nat": False,
        "ikev2_aes256_gcm_pfs": False,
        "transitive_routing_blocked": False,
        "recert_days_ago": 240,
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


def audit_b2b_vendor_vpn(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TUNNELS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_vrf_dmz", False):
            risk += 25
            notes.append("Partner tunnel lands in shared internal zone instead of dedicated VRF/DMZ")
        if not item.get("host_scoped_nat", False):
            risk += 25
            notes.append("Overbroad subnet exposure (restrict to explicit /32 NAT targets)")
        if not item.get("ikev2_aes256_gcm_pfs", False):
            risk += 20
            notes.append("Legacy IKEv1/weak cipher or PSK (upgrade to IKEv2 AES-256-GCM + PFS)")
        if not item.get("transitive_routing_blocked", False):
            risk += 15
            notes.append("Missing explicit deny against partner-to-partner transitive routing")
        recert = int(item.get("recert_days_ago", 999))
        if recert > 90:
            risk += 15
            notes.append(f"Vendor access recertification overdue ({recert}d > 90d)")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "partner_tunnel": str(item.get("partner_tunnel", "unknown")),
            "vendor_name": str(item.get("vendor_name", "unknown")),
            "dedicated_vrf_dmz": bool(item.get("dedicated_vrf_dmz", False)),
            "host_scoped_nat": bool(item.get("host_scoped_nat", False)),
            "ikev2_aes256_gcm_pfs": bool(item.get("ikev2_aes256_gcm_pfs", False)),
            "transitive_routing_blocked": bool(item.get("transitive_routing_blocked", False)),
            "recert_days_ago": recert,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_third_party_vendor_b2b_extranet_vpn_auditor",
        "standards": ["NIST SP 800-53 SA-9", "PCI-DSS 4.0 Req 12.8", "CMMC AC-L2"],
        "total_tunnels": len(results),
        "critical_tunnels": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Third-Party Vendor B2B Extranet & Partner VPN Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Partner Tunnels Audited:** {report['total_tunnels']} ({report['critical_tunnels']} critical)",
        "",
        "| Tunnel | Vendor | Dedicated VRF | /32 Scoped | IKEv2 GCM | Recert (d) | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['partner_tunnel']} | {r['vendor_name']} | "
            f"{'Yes' if r['dedicated_vrf_dmz'] else 'No'} | "
            f"{'Yes' if r['host_scoped_nat'] else 'No'} | "
            f"{'Yes' if r['ikev2_aes256_gcm_pfs'] else 'No'} | {r['recert_days_ago']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/b2b-vendor-extranet-vpn/audit")
async def api_audit_b2b_vpn(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_b2b_vendor_vpn(body.get("items"))


@router.post("/network/b2b-vendor-extranet-vpn.md", response_class=PlainTextResponse)
async def md_audit_b2b_vpn(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_b2b_vendor_vpn(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
