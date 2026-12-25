"""Enterprise MACsec (IEEE 802.1AE) L2 Link Encryption & MKA CAK-Rotation Auditor.

Evaluates campus, data-center and dark-fiber DCI Ethernet trunks for hardware
line-rate IEEE 802.1AE MACsec (GCM-AES-256/XPN-256), strict must-secure mode
(zero cleartext fallback), automated MKA CAK rotation, full DCI/uplink scope,
and SIEM MKA-drop/replay alerting.
Aligned with IEEE 802.1AE-2018, NIST SP 800-53 SC-8, and NSA MACsec Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MACSEC = [
    ("trunk_group", "Enterprise DCI, spine-leaf or campus-uplink Ethernet trunk group", "text"),
    ("switch_stack", "Switch/Router Stack (Cisco Catalyst 9k/Nexus, Arista 7280R3, Juniper QFX)", "text"),
    ("gcm_aes256_xpn_line_rate", "Hardware line-rate IEEE 802.1AE GCM-AES-256 / XPN-256 encryption active", "bool"),
    ("must_secure_no_cleartext_fb", "Strict must-secure policy enforced (never falls back to unencrypted L2 frames)", "bool"),
    ("mka_cak_rotation_automated", "MKA Connectivity Association Keys (CAK) rotate automatically via key-chain/EAP", "bool"),
    ("dci_and_closet_uplinks_covered", "100% of external dark-fiber DCI & wiring-closet uplinks protected by MACsec", "bool"),
    ("mka_drop_replay_alerts_siem", "MKA session drops, replay-window violations and tamper flaps alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified MACsec (802.1AE) L2 link encryption & MKA rotation findings", "text"),
]

_DEMO_MACSEC = [
    {
        "trunk_group": "dc1-dc2-darkfiber-dci-100g",
        "switch_stack": "Arista 7280R3 + Cisco Nexus 9k (GCM-AES-XPN-256 must-secure)",
        "gcm_aes256_xpn_line_rate": True,
        "must_secure_no_cleartext_fb": True,
        "mka_cak_rotation_automated": True,
        "dci_and_closet_uplinks_covered": True,
        "mka_drop_replay_alerts_siem": True,
    },
    {
        "trunk_group": "campus-unencrypted-fiber-uplinks",
        "switch_stack": "Legacy L2 Fiber Trunks (Should-Secure Fallback / Static Key / Unencrypted DCI)",
        "gcm_aes256_xpn_line_rate": False,
        "must_secure_no_cleartext_fb": False,
        "mka_cak_rotation_automated": False,
        "dci_and_closet_uplinks_covered": False,
        "mka_drop_replay_alerts_siem": False,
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


def audit_macsec_8021ae_mka(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MACSEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("gcm_aes256_xpn_line_rate", False):
            risk += 30
            notes.append("Ethernet trunks lack IEEE 802.1AE GCM-AES-256/XPN-256 L2 link encryption")
        if not item.get("must_secure_no_cleartext_fb", False):
            risk += 25
            notes.append("MACsec configured as should-secure allows silent downgrade to cleartext frames")
        if not item.get("dci_and_closet_uplinks_covered", False):
            risk += 20
            notes.append("Dark-fiber DCI or building uplinks vulnerable to passive optical fiber tapping")
        if not item.get("mka_cak_rotation_automated", False):
            risk += 15
            notes.append("Static MKA pre-shared CAK keys never rotate automatically")
        if not item.get("mka_drop_replay_alerts_siem", False):
            risk += 10
            notes.append("MKA key-agreement drops and replay-window violations not sent to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "trunk_group": str(item.get("trunk_group", "unknown")),
            "switch_stack": str(item.get("switch_stack", "unknown")),
            "gcm_aes256_xpn_line_rate": bool(item.get("gcm_aes256_xpn_line_rate", False)),
            "must_secure_no_cleartext_fb": bool(item.get("must_secure_no_cleartext_fb", False)),
            "mka_cak_rotation_automated": bool(item.get("mka_cak_rotation_automated", False)),
            "dci_and_closet_uplinks_covered": bool(item.get("dci_and_closet_uplinks_covered", False)),
            "mka_drop_replay_alerts_siem": bool(item.get("mka_drop_replay_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_macsec_8021ae_l2_link_encryption_mka_cak_rotation_auditor",
        "standards": ["IEEE 802.1AE-2018", "NIST SP 800-53 SC-8", "NSA MACsec Guidance"],
        "total_trunks": len(results),
        "critical_trunks": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise MACsec (IEEE 802.1AE) L2 Link Encryption & MKA CAK-Rotation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Trunk Groups Audited:** {report['total_trunks']} ({report['critical_trunks']} critical)",
        "",
        "| Trunk Group | Switch Stack | AES-256 XPN | Must-Sec | MKA Rot | DCI/Uplinks | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['trunk_group']} | {r['switch_stack']} | "
            f"{'Yes' if r['gcm_aes256_xpn_line_rate'] else 'No'} | "
            f"{'Yes' if r['must_secure_no_cleartext_fb'] else 'No'} | "
            f"{'Yes' if r['mka_cak_rotation_automated'] else 'No'} | "
            f"{'Yes' if r['dci_and_closet_uplinks_covered'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/macsec-8021ae-mka-cak-rot/audit")
async def api_audit_macsec(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_macsec_8021ae_mka(body.get("items"))


@router.post("/network/macsec-8021ae-mka-cak-rot.md", response_class=PlainTextResponse)
async def md_audit_macsec(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_macsec_8021ae_mka(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
