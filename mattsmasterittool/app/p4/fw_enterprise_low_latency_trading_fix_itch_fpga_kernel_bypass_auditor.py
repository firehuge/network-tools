"""Enterprise Low-Latency Financial Trading (FIX / ITCH / FPGA) Perimeter Auditor.

Evaluates ultra-low-latency capital-markets trading networks (FIX, ITCH, OUCH,
Solarflare OpenOnload kernel-bypass, Arista 7130 L1/FPGA switches) for inline
hardware pre-trade risk & kill-switch enforcement (SEC Rule 15c3-5), isolated
exchange-facing extranet VRFs, hardware PTP IEEE 1588v2 sub-microsecond clock
sync (MiFID II RTS 25 / SEC Rule 613 CAT), passive optical-tap trade PCAP
surveillance, and real-time SIEM/risk-desk kill-switch alerting.
Aligned with SEC Rule 15c3-5 (Market Access), MiFID II RTS 25 & FINRA 4511.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TRADING_FPGA = [
    ("trading_venue_domain", "Enterprise low-latency financial trading network perimeter domain", "text"),
    ("trading_network_stack", "Trading Stack (Arista 7130 L1/FPGA, Solarflare Onload, FIX/OUCH Extranet)", "text"),
    ("inline_fpga_pretrade_killswitch", "Hardware/FPGA inline pre-trade risk checks & instant order kill-switch enforced (SEC 15c3-5)", "bool"),
    ("exchange_extranet_vrf_isolated", "Exchange-facing order-entry & market-data VRFs strictly air-gapped from corporate LAN", "bool"),
    ("ptp_mifid2_cat_clock_synced", "Hardware PTP IEEE 1588v2 enforces <100us MiFID II RTS 25 / SEC CAT clock accuracy", "bool"),
    ("optical_tap_full_order_pcap", "Passive optical taps capture 100% of FIX/OUCH order flows for regulatory surveillance", "bool"),
    ("risk_breach_killswitch_siem", "Pre-trade limit breaches, kill-switch triggers & PTP drift alert Risk Desk & SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified low-latency trading network perimeter findings", "text"),
]

_DEMO_TRADING = [
    {
        "trading_venue_domain": "prod-ny4-equities-fpga-ouch-fabric",
        "trading_network_stack": "Arista 7130 L1/FPGA + Solarflare Onload (SEC 15c3-5 Kill-Switch + PTP <1us + Optical Tap)",
        "inline_fpga_pretrade_killswitch": True,
        "exchange_extranet_vrf_isolated": True,
        "ptp_mifid2_cat_clock_synced": True,
        "optical_tap_full_order_pcap": True,
        "risk_breach_killswitch_siem": True,
    },
    {
        "trading_venue_domain": "legacy-software-only-fix-gateway",
        "trading_network_stack": "Unisolated FIX Gateway (No Inline Kill-Switch / Shared Office VLAN / NTP-Only Clock)",
        "inline_fpga_pretrade_killswitch": False,
        "exchange_extranet_vrf_isolated": False,
        "ptp_mifid2_cat_clock_synced": False,
        "optical_tap_full_order_pcap": False,
        "risk_breach_killswitch_siem": False,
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


def audit_low_latency_trading_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TRADING
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("inline_fpga_pretrade_killswitch", False):
            risk += 30
            notes.append("Missing inline hardware/FPGA pre-trade risk gate and kill-switch violates SEC Rule 15c3-5 market-access controls")
        if not item.get("exchange_extranet_vrf_isolated", False):
            risk += 25
            notes.append("Order-entry extranet sharing corporate routes exposes exchange sessions to workstation lateral compromise")
        if not item.get("ptp_mifid2_cat_clock_synced", False):
            risk += 20
            notes.append("NTP-only timing fails MiFID II RTS 25 (<100us) and SEC Rule 613 CAT regulatory clock-sync mandates")
        if not item.get("optical_tap_full_order_pcap", False):
            risk += 15
            notes.append("Lack of passive optical-tap PCAP capture blinds trade-surveillance and regulatory audit reconstruction")
        if not item.get("risk_breach_killswitch_siem", False):
            risk += 10
            notes.append("Pre-trade risk breaches and kill-switch activations are not alerted in real time to Risk Desk and SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "trading_venue_domain": str(item.get("trading_venue_domain", "unknown")),
            "trading_network_stack": str(item.get("trading_network_stack", "unknown")),
            "inline_fpga_pretrade_killswitch": bool(item.get("inline_fpga_pretrade_killswitch", False)),
            "exchange_extranet_vrf_isolated": bool(item.get("exchange_extranet_vrf_isolated", False)),
            "ptp_mifid2_cat_clock_synced": bool(item.get("ptp_mifid2_cat_clock_synced", False)),
            "optical_tap_full_order_pcap": bool(item.get("optical_tap_full_order_pcap", False)),
            "risk_breach_killswitch_siem": bool(item.get("risk_breach_killswitch_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_low_latency_trading_fix_itch_fpga_kernel_bypass_auditor",
        "standards": ["SEC Rule 15c3-5 (Market Access)", "MiFID II RTS 25", "SEC Rule 613 (CAT)"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Low-Latency Financial Trading (FIX / ITCH / FPGA) Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Trading Venues Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Venue Domain | Trading Stack | FPGA Kill-Switch | VRF Isolated | PTP <100us | Optical PCAP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['trading_venue_domain']} | {r['trading_network_stack']} | "
            f"{'Yes' if r['inline_fpga_pretrade_killswitch'] else 'No'} | "
            f"{'Yes' if r['exchange_extranet_vrf_isolated'] else 'No'} | "
            f"{'Yes' if r['ptp_mifid2_cat_clock_synced'] else 'No'} | "
            f"{'Yes' if r['optical_tap_full_order_pcap'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/low-latency-trading-fix-fpga-sec/audit")
async def api_audit_trading_fpga(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_low_latency_trading_perimeter(body.get("items"))


@router.post("/network/low-latency-trading-fix-fpga-sec.md", response_class=PlainTextResponse)
async def md_audit_trading_fpga(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_low_latency_trading_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
