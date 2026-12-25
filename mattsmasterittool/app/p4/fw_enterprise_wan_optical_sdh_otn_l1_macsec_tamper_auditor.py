"""Enterprise Carrier WAN / Optical L1 DWDM Encryption, BFD Failover & Diversity Auditor.

Evaluates long-haul WAN circuits (DWDM/OTN waves, MPLS EVPL, Direct Connect,
ExpressRoute) for L1 optical AES-256 or L2 MACsec wire encryption, verified
physical carrier/conduit diversity, sub-second BFD failover, BGP TCP-AO/MD5
authentication, and SIEM optical-power/tamper alerting.
Aligned with NIST SP 800-53 SC-8 / CP-8 and IEEE 802.1AE.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WAN_OPTICAL = [
    ("circuit_pair", "Long-haul WAN / DWDM / cloud-interconnect circuit pair", "text"),
    ("transport_type", "Transport (100G DWDM OTN, AWS Direct Connect MACsec, Azure ExpressRoute)", "text"),
    ("l1_optical_or_macsec_aes256", "Wire-rate L1 OTN AES-256 or L2 IEEE 802.1AE MACsec encryption active", "bool"),
    ("verified_physical_path_diverse", "KMZ-verified carrier, conduit & building-entry physical diversity (no SPOF)", "bool"),
    ("subsecond_bfd_failover_tested", "Sub-second BFD failover configured and live-failover tested within 90 days", "bool"),
    ("bgp_tcp_ao_md5_auth", "BGP peering over WAN enforces TCP-AO or rotated MD5 session authentication", "bool"),
    ("optical_rx_tamper_siem", "Optical RX dBm drops (fiber-tap indicator) and BFD flaps streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified carrier WAN optical encryption & diversity findings", "text"),
]

_DEMO_WAN = [
    {
        "circuit_pair": "dc-east-to-dc-west-100g-dwdm",
        "transport_type": "Dual-Carrier 100G DWDM OTN AES-256 + BFD",
        "l1_optical_or_macsec_aes256": True,
        "verified_physical_path_diverse": True,
        "subsecond_bfd_failover_tested": True,
        "bgp_tcp_ao_md5_auth": True,
        "optical_rx_tamper_siem": True,
    },
    {
        "circuit_pair": "single-duct-unencrypted-evpl",
        "transport_type": "Single-Carrier Cleartext 10G EVPL (No BFD / No Encryption)",
        "l1_optical_or_macsec_aes256": False,
        "verified_physical_path_diverse": False,
        "subsecond_bfd_failover_tested": False,
        "bgp_tcp_ao_md5_auth": False,
        "optical_rx_tamper_siem": False,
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


def audit_wan_optical_l1_diversity(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WAN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("l1_optical_or_macsec_aes256", False):
            risk += 30
            notes.append("Leased long-haul fiber/wave lacks L1 AES-256 or MACsec wire encryption (fiber-tap risk)")
        if not item.get("verified_physical_path_diverse", False):
            risk += 25
            notes.append("Circuits lack KMZ-verified physical conduit/entry diversity (single backhoe cut SPOF)")
        if not item.get("subsecond_bfd_failover_tested", False):
            risk += 15
            notes.append("Sub-second BFD failover missing or untested in last 90 days")
        if not item.get("bgp_tcp_ao_md5_auth", False):
            risk += 15
            notes.append("WAN BGP sessions lack TCP-AO/MD5 authentication")
        if not item.get("optical_rx_tamper_siem", False):
            risk += 15
            notes.append("Optical power-loss tamper alerts and BFD flaps not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "circuit_pair": str(item.get("circuit_pair", "unknown")),
            "transport_type": str(item.get("transport_type", "unknown")),
            "l1_optical_or_macsec_aes256": bool(item.get("l1_optical_or_macsec_aes256", False)),
            "verified_physical_path_diverse": bool(item.get("verified_physical_path_diverse", False)),
            "subsecond_bfd_failover_tested": bool(item.get("subsecond_bfd_failover_tested", False)),
            "bgp_tcp_ao_md5_auth": bool(item.get("bgp_tcp_ao_md5_auth", False)),
            "optical_rx_tamper_siem": bool(item.get("optical_rx_tamper_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wan_optical_sdh_otn_l1_macsec_tamper_auditor",
        "standards": ["NIST SP 800-53 SC-8/CP-8", "IEEE 802.1AE"],
        "total_circuits": len(results),
        "critical_circuits": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Carrier WAN / Optical L1 DWDM Encryption, BFD & Diversity Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Circuit Pairs Audited:** {report['total_circuits']} ({report['critical_circuits']} critical)",
        "",
        "| Circuit Pair | Transport | L1/MACsec | Diverse Path | BFD Tested | BGP Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['circuit_pair']} | {r['transport_type']} | "
            f"{'Yes' if r['l1_optical_or_macsec_aes256'] else 'No'} | "
            f"{'Yes' if r['verified_physical_path_diverse'] else 'No'} | "
            f"{'Yes' if r['subsecond_bfd_failover_tested'] else 'No'} | "
            f"{'Yes' if r['bgp_tcp_ao_md5_auth'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wan-optical-l1-encrypt-diversity/audit")
async def api_audit_wan_optical(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wan_optical_l1_diversity(body.get("items"))


@router.post("/network/wan-optical-l1-encrypt-diversity.md", response_class=PlainTextResponse)
async def md_audit_wan_optical(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wan_optical_l1_diversity(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
