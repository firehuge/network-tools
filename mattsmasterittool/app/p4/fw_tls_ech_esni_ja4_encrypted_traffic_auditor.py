"""Encrypted Traffic Analytics (JA4+ Fingerprinting, ECH/DoH & QUIC) Auditor.

Evaluates perimeter NGFW/NDR sensors for JA4/JA4S encrypted C2 fingerprinting,
unauthorized DoH/DoT blocking, QUIC/HTTP3 inspection or controlled fallback,
Encrypted Client Hello (ECH) governance, and outbound untrusted-cert blocking.
Aligned with NIST SP 800-52r2 and CISA Encrypted Traffic Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_JA4_ETA = [
    ("sensor_zone", "Perimeter firewall or NDR sensor zone name", "text"),
    ("inspection_platform", "Platform (PAN-OS, FortiOS, Zeek/Suricata, ExtraHop)", "text"),
    ("ja4_fingerprinting_active", "JA4/JA4S TLS client/server fingerprinting active in NDR/NGFW", "bool"),
    ("unauth_doh_dot_blocked", "Unauthorized external DoH/DoT resolvers blocked at egress", "bool"),
    ("quic_inspected_or_fallback", "QUIC/HTTP3 inspected or cleanly downgraded to inspectable TLS", "bool"),
    ("ech_policy_governed", "Encrypted Client Hello (ECH) policy explicitly governed per zone", "bool"),
    ("untrusted_outbound_certs_blocked", "Expired, self-signed and untrusted outbound TLS certs blocked", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified encrypted-traffic visibility findings", "text"),
]

_DEMO_JA4 = [
    {
        "sensor_zone": "hq-egress-ngfw-zeek-cluster",
        "inspection_platform": "PAN-OS + Zeek JA4+ NDR",
        "ja4_fingerprinting_active": True,
        "unauth_doh_dot_blocked": True,
        "quic_inspected_or_fallback": True,
        "ech_policy_governed": True,
        "untrusted_outbound_certs_blocked": True,
    },
    {
        "sensor_zone": "branch-blind-udp443-egress",
        "inspection_platform": "Basic Stateful Router",
        "ja4_fingerprinting_active": False,
        "unauth_doh_dot_blocked": False,
        "quic_inspected_or_fallback": False,
        "ech_policy_governed": False,
        "untrusted_outbound_certs_blocked": False,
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


def audit_ja4_encrypted_traffic(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_JA4
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ja4_fingerprinting_active", False):
            risk += 20
            notes.append("No JA4/JA4S encrypted C2 fingerprinting active on egress sensors")
        if not item.get("unauth_doh_dot_blocked", False):
            risk += 25
            notes.append("Endpoints can bypass DNS security via external DoH/DoT resolvers")
        if not item.get("quic_inspected_or_fallback", False):
            risk += 20
            notes.append("Uninspected UDP/443 QUIC bypasses TLS security inspection")
        if not item.get("ech_policy_governed", False):
            risk += 15
            notes.append("Encrypted Client Hello (ECH) blind-spot not governed by policy")
        if not item.get("untrusted_outbound_certs_blocked", False):
            risk += 20
            notes.append("Self-signed or expired outbound TLS certificates permitted")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sensor_zone": str(item.get("sensor_zone", "unknown")),
            "inspection_platform": str(item.get("inspection_platform", "unknown")),
            "ja4_fingerprinting_active": bool(item.get("ja4_fingerprinting_active", False)),
            "unauth_doh_dot_blocked": bool(item.get("unauth_doh_dot_blocked", False)),
            "quic_inspected_or_fallback": bool(item.get("quic_inspected_or_fallback", False)),
            "ech_policy_governed": bool(item.get("ech_policy_governed", False)),
            "untrusted_outbound_certs_blocked": bool(item.get("untrusted_outbound_certs_blocked", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_tls_ech_esni_ja4_encrypted_traffic_auditor",
        "standards": ["NIST SP 800-52r2", "CISA Encrypted Traffic Guidance"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Encrypted Traffic Analytics (JA4+, ECH/DoH & QUIC) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Sensor Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Zone | Platform | JA4+ | Block DoH | QUIC Policy | Bad Cert Block | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sensor_zone']} | {r['inspection_platform']} | "
            f"{'Yes' if r['ja4_fingerprinting_active'] else 'No'} | "
            f"{'Yes' if r['unauth_doh_dot_blocked'] else 'No'} | "
            f"{'Yes' if r['quic_inspected_or_fallback'] else 'No'} | "
            f"{'Yes' if r['untrusted_outbound_certs_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/tls-ja4-ech-encrypted-inspection/audit")
async def api_audit_ja4_eta(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ja4_encrypted_traffic(body.get("items"))


@router.post("/network/tls-ja4-ech-encrypted-inspection.md", response_class=PlainTextResponse)
async def md_audit_ja4_eta(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ja4_encrypted_traffic(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
