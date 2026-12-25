"""Enterprise Carrier Ethernet / MEF 3.0 E-Line & E-LAN UNI Security Auditor.

Evaluates MEF 3.0 Carrier Ethernet User-Network Interfaces (UNIs) for strict
L2CP (STP, LLDP, CDP, LACP, PAUSE) discard/peering policies preventing cross-
subscriber topology injection, QinQ (802.1ad) S-VLAN/C-VLAN double-tag anti-
hopping enforcement, CIR/EIR ingress bandwidth-profile policing, Y.1731 CFM OAM
fault isolation, and SIEM alerting on UNI L2CP violations and policer drops.
Aligned with MEF 45.1 (L2CP) & IEEE 802.1ad Provider Bridges.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CARRIER_ETH_MEF = [
    ("mef_uni_domain", "Enterprise Carrier Ethernet / MEF 3.0 UNI perimeter domain", "text"),
    ("carrier_eth_stack", "Carrier Ethernet Stack (Ciena SAOS, Cisco NCS/ASR, Nokia SR-OS MEF 3.0)", "text"),
    ("mef45_l2cp_discard_enforced", "MEF 45.1 L2CP profiles discard/peer STP, CDP, LLDP & PAUSE frames on untrusted UNIs", "bool"),
    ("qinq_svlan_doubletag_guarded", "IEEE 802.1ad QinQ S-VLAN tag enforcement blocks double-tagged VLAN-hopping frames", "bool"),
    ("cir_eir_ingress_policer_active", "Per-EVC CIR/EIR ingress bandwidth-profile policing prevents noisy-neighbor saturation", "bool"),
    ("y1731_cfm_oam_boundary_locked", "ITU-T Y.1731 / 802.1ag CFM OAM maintenance levels isolated from subscriber injection", "bool"),
    ("uni_l2cp_drop_siem_alerts", "UNI L2CP policy violations, CFM fault alarms & sustained policer drops alert NOC/SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Carrier Ethernet / MEF 3.0 UNI security findings", "text"),
]

_DEMO_MEF = [
    {
        "mef_uni_domain": "prod-mef30-eline-elan-metro-uni",
        "carrier_eth_stack": "Ciena SAOS / Cisco NCS MEF 3.0 (MEF 45.1 L2CP Discard + QinQ Guard + Y.1731 Lock)",
        "mef45_l2cp_discard_enforced": True,
        "qinq_svlan_doubletag_guarded": True,
        "cir_eir_ingress_policer_active": True,
        "y1731_cfm_oam_boundary_locked": True,
        "uni_l2cp_drop_siem_alerts": True,
    },
    {
        "mef_uni_domain": "legacy-unfiltered-metro-eth-handover",
        "carrier_eth_stack": "Unfiltered Metro Ethernet UNI (Transparent L2CP / No QinQ Filter / No Policer)",
        "mef45_l2cp_discard_enforced": False,
        "qinq_svlan_doubletag_guarded": False,
        "cir_eir_ingress_policer_active": False,
        "y1731_cfm_oam_boundary_locked": False,
        "uni_l2cp_drop_siem_alerts": False,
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


def audit_carrier_ethernet_mef30(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MEF
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mef45_l2cp_discard_enforced", False):
            risk += 30
            notes.append("Unfiltered L2CP frames on UNI allow subscriber STP root-bridge hijacks and PAUSE-frame DoS")
        if not item.get("qinq_svlan_doubletag_guarded", False):
            risk += 25
            notes.append("Missing 802.1ad QinQ S-VLAN filtering risks double-tagged VLAN hopping across carrier EVCs")
        if not item.get("cir_eir_ingress_policer_active", False):
            risk += 20
            notes.append("Absent CIR/EIR ingress policing lets a single compromised UNI saturate shared metro rings")
        if not item.get("y1731_cfm_oam_boundary_locked", False):
            risk += 15
            notes.append("Unlocked Y.1731 CFM OAM levels allow spoofed CCM/AIS frames to trigger false link failovers")
        if not item.get("uni_l2cp_drop_siem_alerts", False):
            risk += 10
            notes.append("UNI L2CP discard spikes and CFM tamper alarms are not forwarded to NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mef_uni_domain": str(item.get("mef_uni_domain", "unknown")),
            "carrier_eth_stack": str(item.get("carrier_eth_stack", "unknown")),
            "mef45_l2cp_discard_enforced": bool(item.get("mef45_l2cp_discard_enforced", False)),
            "qinq_svlan_doubletag_guarded": bool(item.get("qinq_svlan_doubletag_guarded", False)),
            "cir_eir_ingress_policer_active": bool(item.get("cir_eir_ingress_policer_active", False)),
            "y1731_cfm_oam_boundary_locked": bool(item.get("y1731_cfm_oam_boundary_locked", False)),
            "uni_l2cp_drop_siem_alerts": bool(item.get("uni_l2cp_drop_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_carrier_ethernet_mef30_uni_l2cp_policing_isolation_auditor",
        "standards": ["MEF 45.1 (L2CP)", "IEEE 802.1ad (QinQ)", "ITU-T Y.1731"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Carrier Ethernet / MEF 3.0 UNI Security Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **UNI Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| UNI Domain | Carrier Stack | MEF 45.1 L2CP | QinQ Guard | CIR/EIR Policer | Y.1731 Lock | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mef_uni_domain']} | {r['carrier_eth_stack']} | "
            f"{'Yes' if r['mef45_l2cp_discard_enforced'] else 'No'} | "
            f"{'Yes' if r['qinq_svlan_doubletag_guarded'] else 'No'} | "
            f"{'Yes' if r['cir_eir_ingress_policer_active'] else 'No'} | "
            f"{'Yes' if r['y1731_cfm_oam_boundary_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/carrier-ethernet-mef30-uni-l2cp-sec/audit")
async def api_audit_carrier_eth_mef(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_carrier_ethernet_mef30(body.get("items"))


@router.post("/network/carrier-ethernet-mef30-uni-l2cp-sec.md", response_class=PlainTextResponse)
async def md_audit_carrier_eth_mef(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_carrier_ethernet_mef30(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
