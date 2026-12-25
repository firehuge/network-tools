"""Data Center Interconnect (DCI) Dark-Fiber / DWDM MACsec AES-256-GCM-XPN Auditor.

Evaluates inter-DC optical and dark-fiber links for line-rate IEEE 802.1AE
MACsec AES-256-GCM-XPN encryption, automated MKA/CAK key rotation, must-secure
policy (zero cleartext fallback), diverse optical paths, and SIEM replay alerts.
Aligned with NIST SP 800-53 SC-8 / SC-13 and IEEE 802.1AEcg.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DCI_MACSEC = [
    ("dci_circuit", "Inter-DC dark-fiber or DWDM circuit identifier", "text"),
    ("transport_gear", "Hardware (Arista 7280R3, Cisco Nexus 9K, Juniper QFX, Ciena WaveLogic)", "text"),
    ("macsec_aes256_gcm_xpn", "Line-rate IEEE 802.1AE MACsec AES-256-GCM-XPN enabled on all wavelengths", "bool"),
    ("mka_automated_key_rotation", "Automated MKA/CAK or optical KMS key rotation active (no static PSK)", "bool"),
    ("must_secure_no_cleartext", "MACsec policy enforces must-secure (zero cleartext fallback on MKA fail)", "bool"),
    ("diverse_dual_optical_paths", "Geographically diverse dual fiber paths with sub-50ms failover", "bool"),
    ("macsec_replay_alerts_siem", "MACsec replay-window violations and MKA drop events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DCI dark-fiber / MACsec security findings", "text"),
]

_DEMO_DCI = [
    {
        "dci_circuit": "dci-dc1-dc2-100g-macsec-xpn",
        "transport_gear": "Arista 7280R3K + Ciena WaveLogic 5",
        "macsec_aes256_gcm_xpn": True,
        "mka_automated_key_rotation": True,
        "must_secure_no_cleartext": True,
        "diverse_dual_optical_paths": True,
        "macsec_replay_alerts_siem": True,
    },
    {
        "dci_circuit": "dci-dr-unencrypted-leased-wave",
        "transport_gear": "Unencrypted 10G Carrier Wavelength",
        "macsec_aes256_gcm_xpn": False,
        "mka_automated_key_rotation": False,
        "must_secure_no_cleartext": False,
        "diverse_dual_optical_paths": False,
        "macsec_replay_alerts_siem": False,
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


def audit_dci_dark_fiber_macsec(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DCI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("macsec_aes256_gcm_xpn", False):
            risk += 30
            notes.append("Inter-DC optical circuit transmits replication/east-west traffic in cleartext")
        if not item.get("mka_automated_key_rotation", False):
            risk += 20
            notes.append("MACsec relies on static never-rotated CAK keys instead of automated rotation")
        if not item.get("must_secure_no_cleartext", False):
            risk += 20
            notes.append("MACsec configured as should-secure, permitting silent cleartext downgrade")
        if not item.get("diverse_dual_optical_paths", False):
            risk += 15
            notes.append("Single non-diverse optical fiber path creates single-cut DCI outage risk")
        if not item.get("macsec_replay_alerts_siem", False):
            risk += 15
            notes.append("MACsec replay-window and MKA session drops not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dci_circuit": str(item.get("dci_circuit", "unknown")),
            "transport_gear": str(item.get("transport_gear", "unknown")),
            "macsec_aes256_gcm_xpn": bool(item.get("macsec_aes256_gcm_xpn", False)),
            "mka_automated_key_rotation": bool(item.get("mka_automated_key_rotation", False)),
            "must_secure_no_cleartext": bool(item.get("must_secure_no_cleartext", False)),
            "diverse_dual_optical_paths": bool(item.get("diverse_dual_optical_paths", False)),
            "macsec_replay_alerts_siem": bool(item.get("macsec_replay_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dci_dark_fiber_macsec_aes256_gcm_auditor",
        "standards": ["NIST SP 800-53 SC-8 / SC-13", "IEEE 802.1AEcg"],
        "total_circuits": len(results),
        "critical_circuits": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Data Center Interconnect (DCI) Dark-Fiber / DWDM MACsec AES-256-GCM Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DCI Circuits Audited:** {report['total_circuits']} ({report['critical_circuits']} critical)",
        "",
        "| Circuit | Gear | AES-256 XPN | Key Rotate | Must-Secure | Diverse Path | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dci_circuit']} | {r['transport_gear']} | "
            f"{'Yes' if r['macsec_aes256_gcm_xpn'] else 'No'} | "
            f"{'Yes' if r['mka_automated_key_rotation'] else 'No'} | "
            f"{'Yes' if r['must_secure_no_cleartext'] else 'No'} | "
            f"{'Yes' if r['diverse_dual_optical_paths'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dci-dark-fiber-macsec-aes256/audit")
async def api_audit_dci_macsec(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dci_dark_fiber_macsec(body.get("items"))


@router.post("/network/dci-dark-fiber-macsec-aes256.md", response_class=PlainTextResponse)
async def md_audit_dci_macsec(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dci_dark_fiber_macsec(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
