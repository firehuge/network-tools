"""Enterprise Private 5G / CBRS & MEC Network-Slice Firewall Isolation Auditor.

Evaluates private cellular networks (Celona, Nokia DAC, Ericsson Private 5G,
Cradlepoint) for SIM/eSIM EAP-AKA' mutual auth, isolated UPF/MEC network slices
per workload class, N6 NGFW inspection into enterprise LAN, rogue-gNodeB
monitoring, and SIEM 5G-core telemetry.
Aligned with 3GPP TS 33.501, CISA 5G Security Guidance, and NIST SP 800-187.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_P5G_SLICE = [
    ("p5g_site", "Enterprise Private 5G / CBRS site or MEC cluster", "text"),
    ("p5g_vendor", "Vendor (Celona, Nokia DAC, Ericsson Private 5G, Cradlepoint)", "text"),
    ("esim_eap_aka_mutual_auth", "Private SIM/eSIM devices enforce 5G-AKA / EAP-AKA' mutual auth with SUCI", "bool"),
    ("upf_mec_slices_isolated", "UPF/MEC slices strictly isolate OT robotics, voice and corporate data planes", "bool"),
    ("n6_ngfw_policy_enforced", "N6 interface between 5G UPF and enterprise LAN enforces L7 NGFW inspection", "bool"),
    ("rogue_gnodeb_rf_monitored", "Continuous RF/CBRS SAS monitoring alerts on rogue gNodeB or IMSI catchers", "bool"),
    ("core_5g_logs_siem", "AMF/SMF/UPF session, SIM-auth and N6 firewall logs streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Private 5G / CBRS & MEC slice security findings", "text"),
]

_DEMO_P5G = [
    {
        "p5g_site": "plant-north-cbrs-p5g-mec",
        "p5g_vendor": "Celona Private 5G + Palo Alto N6 NGFW",
        "esim_eap_aka_mutual_auth": True,
        "upf_mec_slices_isolated": True,
        "n6_ngfw_policy_enforced": True,
        "rogue_gnodeb_rf_monitored": True,
        "core_5g_logs_siem": True,
    },
    {
        "p5g_site": "yard-flat-lte-cbrs-bridge",
        "p5g_vendor": "Unmanaged Private LTE Bridge (Flat LAN)",
        "esim_eap_aka_mutual_auth": False,
        "upf_mec_slices_isolated": False,
        "n6_ngfw_policy_enforced": False,
        "rogue_gnodeb_rf_monitored": False,
        "core_5g_logs_siem": False,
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


def audit_private_5g_mec_slice(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_P5G
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("esim_eap_aka_mutual_auth", False):
            risk += 25
            notes.append("Private cellular devices lack 5G-AKA/SUCI subscriber identity concealment")
        if not item.get("upf_mec_slices_isolated", False):
            risk += 25
            notes.append("OT, AGV and corporate 5G devices share a single flat UPF data slice")
        if not item.get("n6_ngfw_policy_enforced", False):
            risk += 20
            notes.append("N6 UPF-to-LAN handoff bypasses L7 NGFW inspection and segmentation")
        if not item.get("rogue_gnodeb_rf_monitored", False):
            risk += 15
            notes.append("No RF/SAS monitoring for rogue base stations or IMSI catchers")
        if not item.get("core_5g_logs_siem", False):
            risk += 15
            notes.append("Private 5G AMF/SMF/UPF session logs not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "p5g_site": str(item.get("p5g_site", "unknown")),
            "p5g_vendor": str(item.get("p5g_vendor", "unknown")),
            "esim_eap_aka_mutual_auth": bool(item.get("esim_eap_aka_mutual_auth", False)),
            "upf_mec_slices_isolated": bool(item.get("upf_mec_slices_isolated", False)),
            "n6_ngfw_policy_enforced": bool(item.get("n6_ngfw_policy_enforced", False)),
            "rogue_gnodeb_rf_monitored": bool(item.get("rogue_gnodeb_rf_monitored", False)),
            "core_5g_logs_siem": bool(item.get("core_5g_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_private_5g_cbrs_mec_slice_isolation_auditor",
        "standards": ["3GPP TS 33.501", "CISA 5G Security Guidance", "NIST SP 800-187"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Private 5G / CBRS & MEC Network-Slice Firewall Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Private 5G Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Site | Vendor | 5G-AKA | Slice Iso | N6 NGFW | Rogue RF | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['p5g_site']} | {r['p5g_vendor']} | "
            f"{'Yes' if r['esim_eap_aka_mutual_auth'] else 'No'} | "
            f"{'Yes' if r['upf_mec_slices_isolated'] else 'No'} | "
            f"{'Yes' if r['n6_ngfw_policy_enforced'] else 'No'} | "
            f"{'Yes' if r['rogue_gnodeb_rf_monitored'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/private-5g-cbrs-mec-slice-isolation/audit")
async def api_audit_p5g_slice(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_private_5g_mec_slice(body.get("items"))


@router.post("/network/private-5g-cbrs-mec-slice-isolation.md", response_class=PlainTextResponse)
async def md_audit_p5g_slice(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_private_5g_mec_slice(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
