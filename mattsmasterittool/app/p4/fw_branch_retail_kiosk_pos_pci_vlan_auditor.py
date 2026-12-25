"""Self-Service Kiosk, Digital Signage & Cardholder CDE Micro-VLAN Auditor.

Evaluates public-facing lobby kiosks, digital signage, and POS terminals for
strict CDE VLAN isolation, payment-processor FQDN-only egress, 802.1X/MAC port
security on exposed lobby jacks, P2PE encryption, and <=90d ASV perimeter scans.
Aligned with PCI-DSS 4.0 Req 1.3/11.3 and NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_KIOSK_CDE = [
    ("kiosk_zone", "Retail/lobby kiosk or CDE micro-VLAN name", "text"),
    ("terminal_count", "Number of kiosk/POS/signage endpoints in zone", "int"),
    ("cde_isolated_no_corp", "Strict CDE/kiosk VLAN with zero corporate LAN reachability", "bool"),
    ("processor_fqdn_only_egress", "Egress restricted solely to approved payment/CMS FQDNs", "bool"),
    ("lobby_jack_8021x_mac_lock", "Exposed lobby Ethernet jacks enforce 802.1X or sticky MAC lock", "bool"),
    ("p2pe_tls13_enforced", "Cardholder/kiosk traffic uses P2PE + TLS 1.3 encryption", "bool"),
    ("asv_scan_days_ago", "Days since last passing external ASV perimeter scan (<=90d)", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified kiosk/CDE network findings", "text"),
]

_DEMO_KIOSKS = [
    {
        "kiosk_zone": "flagship-cde-p2pe-vlan-510",
        "terminal_count": 32,
        "cde_isolated_no_corp": True,
        "processor_fqdn_only_egress": True,
        "lobby_jack_8021x_mac_lock": True,
        "p2pe_tls13_enforced": True,
        "asv_scan_days_ago": 24,
    },
    {
        "kiosk_zone": "lobby-signage-kiosk-flat",
        "terminal_count": 12,
        "cde_isolated_no_corp": False,
        "processor_fqdn_only_egress": False,
        "lobby_jack_8021x_mac_lock": False,
        "p2pe_tls13_enforced": False,
        "asv_scan_days_ago": 210,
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


def audit_kiosk_cde_vlan(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_KIOSKS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("cde_isolated_no_corp", False):
            risk += 30
            notes.append("Kiosk/POS VLAN can reach corporate LAN (PCI-DSS Req 1.3 scope creep)")
        if not item.get("processor_fqdn_only_egress", False):
            risk += 20
            notes.append("Broad internet egress from kiosk/POS terminals")
        if not item.get("lobby_jack_8021x_mac_lock", False):
            risk += 20
            notes.append("Exposed public lobby Ethernet jacks lack 802.1X/MAC port security")
        if not item.get("p2pe_tls13_enforced", False):
            risk += 15
            notes.append("Terminal traffic missing P2PE or TLS 1.3 encryption")
        asv = int(item.get("asv_scan_days_ago", 999))
        if asv > 90:
            risk += 15
            notes.append(f"Quarterly ASV perimeter scan overdue ({asv}d > 90d)")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "kiosk_zone": str(item.get("kiosk_zone", "unknown")),
            "terminal_count": int(item.get("terminal_count", 0)),
            "cde_isolated_no_corp": bool(item.get("cde_isolated_no_corp", False)),
            "processor_fqdn_only_egress": bool(item.get("processor_fqdn_only_egress", False)),
            "lobby_jack_8021x_mac_lock": bool(item.get("lobby_jack_8021x_mac_lock", False)),
            "p2pe_tls13_enforced": bool(item.get("p2pe_tls13_enforced", False)),
            "asv_scan_days_ago": asv,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_branch_retail_kiosk_pos_pci_vlan_auditor",
        "standards": ["PCI-DSS 4.0 Req 1.3/11.3", "NIST SP 800-53 SC-7"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Self-Service Kiosk, Signage & Cardholder CDE VLAN Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Kiosk Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Kiosk Zone | Terminals | CDE Iso | FQDN Egress | 802.1X Jack | ASV (d) | Grade | Findings |",
        "| --- | ---: | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['kiosk_zone']} | {r['terminal_count']} | "
            f"{'Yes' if r['cde_isolated_no_corp'] else 'No'} | "
            f"{'Yes' if r['processor_fqdn_only_egress'] else 'No'} | "
            f"{'Yes' if r['lobby_jack_8021x_mac_lock'] else 'No'} | {r['asv_scan_days_ago']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/retail-kiosk-cde-network-guard/audit")
async def api_audit_kiosk_cde(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_kiosk_cde_vlan(body.get("items"))


@router.post("/network/retail-kiosk-cde-network-guard.md", response_class=PlainTextResponse)
async def md_audit_kiosk_cde(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_kiosk_cde_vlan(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
