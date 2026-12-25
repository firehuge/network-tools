"""Enterprise Private 5G / CBRS / LTE APN Network Perimeter Auditor.

Evaluates industrial and campus private cellular networks for enterprise-NGFW
APN termination (zero direct carrier breakout), SIM IMSI-to-IMEI hardware lock,
per-slice VRF/VLAN segmentation, IPSec user-plane encryption, and rogue
base-station monitoring.
Aligned with 3GPP 5G Security, NIST SP 1800-33, and CISA 5G Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PRIVATE_5G = [
    ("cellular_domain", "Private 5G / CBRS / LTE APN deployment name", "text"),
    ("core_vendor", "Core vendor (Celona, Cradlepoint, Nokia DAC, AWS Private 5G)", "text"),
    ("private_apn_ngfw_only", "Dedicated private APN terminates behind NGFW; no carrier internet breakout", "bool"),
    ("sim_imsi_imei_locked", "SIM/eSIM IMSI locked to authorized device IMEI hardware", "bool"),
    ("slice_vrf_segmented", "OT robotics and corporate slices mapped to separate VRFs/VLANs", "bool"),
    ("ipsec_user_plane_encrypted", "Backhaul and GTP-U user-plane traffic encrypted via IPSec", "bool"),
    ("rogue_gnb_monitoring", "RF/core telemetry alerts on rogue gNodeB or IMSI-catcher events", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified private 5G/LTE perimeter findings", "text"),
]

_DEMO_5G = [
    {
        "cellular_domain": "plant-west-cbrs-5g-ot",
        "core_vendor": "Nokia DAC Private 5G",
        "private_apn_ngfw_only": True,
        "sim_imsi_imei_locked": True,
        "slice_vrf_segmented": True,
        "ipsec_user_plane_encrypted": True,
        "rogue_gnb_monitoring": True,
    },
    {
        "cellular_domain": "warehouse-public-lte-flat",
        "core_vendor": "Unsegmented Carrier LTE",
        "private_apn_ngfw_only": False,
        "sim_imsi_imei_locked": False,
        "slice_vrf_segmented": False,
        "ipsec_user_plane_encrypted": False,
        "rogue_gnb_monitoring": False,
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


def audit_private_5g_apn_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_5G
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("private_apn_ngfw_only", False):
            risk += 25
            notes.append("Cellular APN allows uninspected direct carrier internet breakout")
        if not item.get("sim_imsi_imei_locked", False):
            risk += 25
            notes.append("SIM cards not IMSI-to-IMEI locked (stolen SIM swap risk)")
        if not item.get("slice_vrf_segmented", False):
            risk += 20
            notes.append("OT robotics and general endpoints share flat cellular VLAN/VRF")
        if not item.get("ipsec_user_plane_encrypted", False):
            risk += 15
            notes.append("Backhaul or GTP-U user-plane traffic lacks IPSec encryption")
        if not item.get("rogue_gnb_monitoring", False):
            risk += 15
            notes.append("No monitoring for rogue gNodeB or IMSI-catcher activity")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cellular_domain": str(item.get("cellular_domain", "unknown")),
            "core_vendor": str(item.get("core_vendor", "unknown")),
            "private_apn_ngfw_only": bool(item.get("private_apn_ngfw_only", False)),
            "sim_imsi_imei_locked": bool(item.get("sim_imsi_imei_locked", False)),
            "slice_vrf_segmented": bool(item.get("slice_vrf_segmented", False)),
            "ipsec_user_plane_encrypted": bool(item.get("ipsec_user_plane_encrypted", False)),
            "rogue_gnb_monitoring": bool(item.get("rogue_gnb_monitoring", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_industrial_5g_private_lte_apn_perimeter_auditor",
        "standards": ["3GPP 5G Security", "NIST SP 1800-33", "CISA 5G Security"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Private 5G / CBRS / LTE APN Network Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Cellular Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Core Vendor | Private APN | IMSI/IMEI | Slice VRF | IPSec UP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cellular_domain']} | {r['core_vendor']} | "
            f"{'Yes' if r['private_apn_ngfw_only'] else 'No'} | "
            f"{'Yes' if r['sim_imsi_imei_locked'] else 'No'} | "
            f"{'Yes' if r['slice_vrf_segmented'] else 'No'} | "
            f"{'Yes' if r['ipsec_user_plane_encrypted'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/private-5g-lte-apn-perimeter/audit")
async def api_audit_private_5g(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_private_5g_apn_perimeter(body.get("items"))


@router.post("/network/private-5g-lte-apn-perimeter.md", response_class=PlainTextResponse)
async def md_audit_private_5g(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_private_5g_apn_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
