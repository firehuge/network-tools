"""Enterprise Print Server, MFP & Office Peripheral VLAN Isolation Auditor.

Evaluates corporate print and MFP networks for dedicated isolated VLAN with zero
internet egress, IPPS/TLS replacing cleartext RAW/9100 & LPD/515, SMBv1/LDAP-clear
scan-to-folder disablement, 802.1X floor-jack lock, and spooler RPC blocking.
Aligned with CISA Print Hardening, NIST SP 800-53 SC-7, and CIS v8 4.8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PRINT_VLAN = [
    ("print_zone", "Office or campus print/MFP VLAN name", "text"),
    ("mfp_count", "Number of networked MFPs/printers in zone", "int"),
    ("isolated_no_internet_vlan", "Dedicated Print VLAN with zero internet or lateral routing", "bool"),
    ("ipps_tls_only", "Encrypted IPPS enforced (cleartext RAW/9100 & LPD/515 blocked)", "bool"),
    ("scan_smbv1_ldap_clear_off", "Cleartext LDAP/389 & SMBv1 scan-to-folder disabled", "bool"),
    ("floor_jack_8021x_locked", "MFP floor jacks enforce 802.1X/MACsec port authentication", "bool"),
    ("spooler_rpc_restricted", "Print-spooler RPC restricted to dedicated print server only", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified print/MFP network findings", "text"),
]

_DEMO_PRINT = [
    {
        "print_zone": "hq-campus-print-vlan-320",
        "mfp_count": 28,
        "isolated_no_internet_vlan": True,
        "ipps_tls_only": True,
        "scan_smbv1_ldap_clear_off": True,
        "floor_jack_8021x_locked": True,
        "spooler_rpc_restricted": True,
    },
    {
        "print_zone": "branch-flat-office-printers",
        "mfp_count": 14,
        "isolated_no_internet_vlan": False,
        "ipps_tls_only": False,
        "scan_smbv1_ldap_clear_off": False,
        "floor_jack_8021x_locked": False,
        "spooler_rpc_restricted": False,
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


def audit_print_mfp_vlan(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PRINT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("isolated_no_internet_vlan", False):
            risk += 25
            notes.append("Printers/MFPs share flat user VLAN or have outbound internet access")
        if not item.get("ipps_tls_only", False):
            risk += 20
            notes.append("Cleartext RAW/9100 or LPD/515 print streams exposed")
        if not item.get("scan_smbv1_ldap_clear_off", False):
            risk += 25
            notes.append("MFP scan-to-folder uses cleartext LDAP/389 or SMBv1 (credential harvest risk)")
        if not item.get("floor_jack_8021x_locked", False):
            risk += 15
            notes.append("MFP floor jacks lack 802.1X physical port protection")
        if not item.get("spooler_rpc_restricted", False):
            risk += 15
            notes.append("Unrestricted print-spooler RPC across corporate LAN")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "print_zone": str(item.get("print_zone", "unknown")),
            "mfp_count": int(item.get("mfp_count", 0)),
            "isolated_no_internet_vlan": bool(item.get("isolated_no_internet_vlan", False)),
            "ipps_tls_only": bool(item.get("ipps_tls_only", False)),
            "scan_smbv1_ldap_clear_off": bool(item.get("scan_smbv1_ldap_clear_off", False)),
            "floor_jack_8021x_locked": bool(item.get("floor_jack_8021x_locked", False)),
            "spooler_rpc_restricted": bool(item.get("spooler_rpc_restricted", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_print_mfp_iot_vlan_isolation_auditor",
        "standards": ["CISA Print Hardening", "NIST SP 800-53 SC-7", "CIS v8 4.8"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Print Server & MFP VLAN Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Print Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Print Zone | MFPs | Isolated VLAN | IPPS TLS | No LDAP/SMBv1 | 802.1X Jack | Grade | Findings |",
        "| --- | ---: | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['print_zone']} | {r['mfp_count']} | "
            f"{'Yes' if r['isolated_no_internet_vlan'] else 'No'} | "
            f"{'Yes' if r['ipps_tls_only'] else 'No'} | "
            f"{'Yes' if r['scan_smbv1_ldap_clear_off'] else 'No'} | "
            f"{'Yes' if r['floor_jack_8021x_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/print-mfp-vlan-isolation/audit")
async def api_audit_print_vlan(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_print_mfp_vlan(body.get("items"))


@router.post("/network/print-mfp-vlan-isolation.md", response_class=PlainTextResponse)
async def md_audit_print_vlan(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_print_mfp_vlan(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
