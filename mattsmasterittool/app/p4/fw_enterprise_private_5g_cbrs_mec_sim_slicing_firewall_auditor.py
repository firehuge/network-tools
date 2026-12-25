"""Enterprise Private 5G / CBRS & MEC Network-Slicing Firewall Auditor.

Evaluates Private 5G/LTE CBRS fabrics (Celona, Nokia DAC, Ericsson Private 5G)
for SUCI/5G-AKA SIM cryptographic identity, strict per-slice UPF firewall
isolation separating robotics/OT from corporate IT, IPsec-encrypted gNodeB
backhaul tunnels, MEC breakout DPI, and SIEM SIM/slice-violation alerting.
Aligned with 3GPP TS 33.501, NIST SP 1800-33 (5G Security) & CISA 5G Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_P5G_SLICE = [
    ("p5g_site_fabric", "Enterprise Private 5G / CBRS site or MEC breakout fabric", "text"),
    ("p5g_platform", "Private 5G Stack (Celona CBRS, Nokia DAC, Ericsson Private 5G, AWS Private 5G)", "text"),
    ("suci_5g_aka_sim_auth", "Endpoints enforce 5G-AKA / SUCI SIM encryption (zero cleartext IMSI / rogue SIMs)", "bool"),
    ("upf_slice_fw_isolated", "Per-slice UPF firewall strictly isolates OT/AGV/IoT slices from corporate IT VLANs", "bool"),
    ("gnodeb_backhaul_ipsec_encrypted", "All gNodeB radio-to-core backhaul links enforce IPsec IKEv2 ESP encryption", "bool"),
    ("mec_breakout_dpi_enforced", "Local MEC edge breakout traverses stateful NGFW DPI with strict egress allowlists", "bool"),
    ("sim_slice_anomalies_siem", "Unauthorized SIM attach attempts and cross-slice firewall drops alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Private 5G / CBRS & MEC slicing firewall findings", "text"),
]

_DEMO_P5G = [
    {
        "p5g_site_fabric": "warehouse-01-celona-cbrs-5g-sliced",
        "p5g_platform": "Celona CBRS Private 5G (5G-AKA SUCI + UPF Slice FW + IPsec gNodeB)",
        "suci_5g_aka_sim_auth": True,
        "upf_slice_fw_isolated": True,
        "gnodeb_backhaul_ipsec_encrypted": True,
        "mec_breakout_dpi_enforced": True,
        "sim_slice_anomalies_siem": True,
    },
    {
        "p5g_site_fabric": "plant-unencrypted-cbrs-flat-upf",
        "p5g_platform": "Flat Private LTE/5G Core (Cleartext Backhaul / Shared AGV & Corp Slice)",
        "suci_5g_aka_sim_auth": False,
        "upf_slice_fw_isolated": False,
        "gnodeb_backhaul_ipsec_encrypted": False,
        "mec_breakout_dpi_enforced": False,
        "sim_slice_anomalies_siem": False,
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


def audit_private_5g_cbrs_mec_slice(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_P5G
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("upf_slice_fw_isolated", False):
            risk += 30
            notes.append("Flat UPF breakout allows compromised 5G IoT/AGV device to pivot into corporate LAN")
        if not item.get("gnodeb_backhaul_ipsec_encrypted", False):
            risk += 25
            notes.append("Unencrypted gNodeB backhaul exposes cellular user/control planes to tap/injection")
        if not item.get("suci_5g_aka_sim_auth", False):
            risk += 20
            notes.append("Missing 5G-AKA/SUCI encryption exposes SIM identities to IMSI-catcher tracking")
        if not item.get("mec_breakout_dpi_enforced", False):
            risk += 15
            notes.append("Local MEC breakout bypasses stateful NGFW DPI and egress filtering")
        if not item.get("sim_slice_anomalies_siem", False):
            risk += 10
            notes.append("Private 5G SIM attach failures and slice violations not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "p5g_site_fabric": str(item.get("p5g_site_fabric", "unknown")),
            "p5g_platform": str(item.get("p5g_platform", "unknown")),
            "suci_5g_aka_sim_auth": bool(item.get("suci_5g_aka_sim_auth", False)),
            "upf_slice_fw_isolated": bool(item.get("upf_slice_fw_isolated", False)),
            "gnodeb_backhaul_ipsec_encrypted": bool(item.get("gnodeb_backhaul_ipsec_encrypted", False)),
            "mec_breakout_dpi_enforced": bool(item.get("mec_breakout_dpi_enforced", False)),
            "sim_slice_anomalies_siem": bool(item.get("sim_slice_anomalies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_private_5g_cbrs_mec_sim_slicing_firewall_auditor",
        "standards": ["3GPP TS 33.501", "NIST SP 1800-33 (5G Security)", "CISA 5G Guidance"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Private 5G / CBRS & MEC Network-Slicing Firewall Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Private 5G Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| 5G Fabric | Platform | 5G-AKA/SUCI | UPF Slice FW | IPsec gNB | MEC DPI | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['p5g_site_fabric']} | {r['p5g_platform']} | "
            f"{'Yes' if r['suci_5g_aka_sim_auth'] else 'No'} | "
            f"{'Yes' if r['upf_slice_fw_isolated'] else 'No'} | "
            f"{'Yes' if r['gnodeb_backhaul_ipsec_encrypted'] else 'No'} | "
            f"{'Yes' if r['mec_breakout_dpi_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/private-5g-cbrs-mec-slice-fw/audit")
async def api_audit_p5g_slice(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_private_5g_cbrs_mec_slice(body.get("items"))


@router.post("/network/private-5g-cbrs-mec-slice-fw.md", response_class=PlainTextResponse)
async def md_audit_p5g_slice(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_private_5g_cbrs_mec_slice(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
