"""NSA CNSA 2.0 Network Equipment PQC Migration & Hardware Readiness Auditor.

Evaluates firewalls, routers, and ADCs against NSA CNSA 2.0 (2026-2030) milestones:
ML-KEM-1024 hybrid TLS 1.3 / IKEv2 readiness, RFC 8784 PPK IPsec deployed now,
FIPS 140-3 crypto-offload hardware, LMS/XMSS firmware-signing support, and
EOL non-PQC hardware replacement tracking.
Aligned with NSA CNSA 2.0, NIST FIPS 203-205, and OMB M-23-02.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CNSA2_PQC = [
    ("device_fleet", "Network hardware fleet or tier name", "text"),
    ("vendor_model", "Vendor and hardware model series", "text"),
    ("mlkem_hybrid_supported", "Supports ML-KEM-1024 hybrid TLS 1.3 / IKEv2 key exchange", "bool"),
    ("rfc8784_ppk_deployed", "RFC 8784 Post-Quantum Pre-Shared Keys active on IPsec WAN", "bool"),
    ("fips140_3_hw_capable", "Hardware crypto module validated or on FIPS 140-3 roadmap", "bool"),
    ("pqc_firmware_signing", "Vendor firmware uses LMS/XMSS or ML-DSA code signing", "bool"),
    ("eol_non_pqc_pct", "Percent of fleet on EOL non-PQC-capable hardware (<=10%)", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "CNSA 2.0 readiness grade (A-F)", "text"),
    ("findings", "Identified CNSA 2.0 PQC migration findings", "text"),
]

_DEMO_FLEETS = [
    {
        "device_fleet": "edge-ngfw-nextgen-cluster",
        "vendor_model": "PA-5400 / FortiGate 200G Series",
        "mlkem_hybrid_supported": True,
        "rfc8784_ppk_deployed": True,
        "fips140_3_hw_capable": True,
        "pqc_firmware_signing": True,
        "eol_non_pqc_pct": 0,
    },
    {
        "device_fleet": "branch-legacy-vpn-appliances",
        "vendor_model": "Legacy 2018 IPSec Routers",
        "mlkem_hybrid_supported": False,
        "rfc8784_ppk_deployed": False,
        "fips140_3_hw_capable": False,
        "pqc_firmware_signing": False,
        "eol_non_pqc_pct": 65,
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


def audit_cnsa2_network_pqc(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FLEETS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mlkem_hybrid_supported", False):
            risk += 25
            notes.append("No ML-KEM-1024 hybrid TLS 1.3 / IKEv2 support (NIST FIPS 203 gap)")
        if not item.get("rfc8784_ppk_deployed", False):
            risk += 20
            notes.append("RFC 8784 PPK not deployed on IPsec tunnels (harvest-now-decrypt-later risk)")
        if not item.get("fips140_3_hw_capable", False):
            risk += 20
            notes.append("Hardware crypto module lacks FIPS 140-3 readiness")
        if not item.get("pqc_firmware_signing", False):
            risk += 15
            notes.append("Vendor firmware signing not migrated to CNSA 2.0 LMS/XMSS/ML-DSA")
        eol = int(item.get("eol_non_pqc_pct", 0))
        if eol > 10:
            risk += 20
            notes.append(f"{eol}% of fleet on EOL non-PQC hardware (>10% threshold)")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "device_fleet": str(item.get("device_fleet", "unknown")),
            "vendor_model": str(item.get("vendor_model", "unknown")),
            "mlkem_hybrid_supported": bool(item.get("mlkem_hybrid_supported", False)),
            "rfc8784_ppk_deployed": bool(item.get("rfc8784_ppk_deployed", False)),
            "fips140_3_hw_capable": bool(item.get("fips140_3_hw_capable", False)),
            "pqc_firmware_signing": bool(item.get("pqc_firmware_signing", False)),
            "eol_non_pqc_pct": eol,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_quantum_safe_bgp_macsec_ipsec_roadmap_auditor",
        "standards": ["NSA CNSA 2.0", "NIST FIPS 203-205", "OMB M-23-02"],
        "total_fleets": len(results),
        "critical_fleets": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# NSA CNSA 2.0 Network PQC Migration & Hardware Readiness Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Hardware Fleets Audited:** {report['total_fleets']} ({report['critical_fleets']} critical)",
        "",
        "| Fleet | Model | ML-KEM Hybrid | RFC8784 PPK | FIPS 140-3 | EOL Non-PQC % | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['device_fleet']} | {r['vendor_model']} | "
            f"{'Yes' if r['mlkem_hybrid_supported'] else 'No'} | "
            f"{'Yes' if r['rfc8784_ppk_deployed'] else 'No'} | "
            f"{'Yes' if r['fips140_3_hw_capable'] else 'No'} | {r['eol_non_pqc_pct']}% | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cnsa2-network-pqc-migration/audit")
async def api_audit_cnsa2_pqc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cnsa2_network_pqc(body.get("items"))


@router.post("/network/cnsa2-network-pqc-migration.md", response_class=PlainTextResponse)
async def md_audit_cnsa2_pqc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cnsa2_network_pqc(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
