"""EDR/XDR-to-Firewall Automated Network Containment & Quarantine Auditor.

Evaluates CrowdStrike/SentinelOne/Defender-to-NGFW/NAC dynamic quarantine pipelines:
containment SLA (<=60s), webhook mTLS/HMAC auth, crown-jewel DC/gateway safelist,
auto-unquarantine expiry, and periodic false-positive rollback drills.
Aligned with NIST SP 800-53 IR-4, CISA Zero Trust Automation, and CIS v8 13.6.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EDR_CONTAIN = [
    ("integration", "EDR/XDR-to-Firewall integration name", "text"),
    ("edr_vendor", "EDR/XDR platform vendor", "text"),
    ("enforcement_plane", "Firewall or NAC enforcement target", "text"),
    ("containment_sla_sec", "Measured host-isolation SLA in seconds", "int"),
    ("webhook_mtls_or_hmac", "Webhook uses mTLS or HMAC-SHA256 signing", "bool"),
    ("safelist_crown_jewels", "Domain controllers and gateways safelisted from auto-block", "bool"),
    ("auto_expire_hours", "Auto-unquarantine safety TTL in hours (<=72h)", "int"),
    ("rollback_drill_days", "Days since last false-positive rollback drill", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified containment governance findings", "text"),
]

_DEMO_INTEGRATIONS = [
    {
        "integration": "corp-edr-to-panos-dag",
        "edr_vendor": "CrowdStrike Falcon",
        "enforcement_plane": "PAN-OS Dynamic Address Group",
        "containment_sla_sec": 22,
        "webhook_mtls_or_hmac": True,
        "safelist_crown_jewels": True,
        "auto_expire_hours": 24,
        "rollback_drill_days": 30,
    },
    {
        "integration": "branch-xdr-to-fortigate-fso",
        "edr_vendor": "SentinelOne Singularity",
        "enforcement_plane": "FortiGate Security Fabric",
        "containment_sla_sec": 185,
        "webhook_mtls_or_hmac": False,
        "safelist_crown_jewels": False,
        "auto_expire_hours": 240,
        "rollback_drill_days": 190,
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


def audit_edr_xdr_containment(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_INTEGRATIONS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        sla = int(item.get("containment_sla_sec", 0))
        if sla > 60:
            risk += 25
            notes.append(f"Containment SLA {sla}s exceeds 60s target (NIST IR-4)")
        if not item.get("webhook_mtls_or_hmac", False):
            risk += 30
            notes.append("Unauthenticated webhook trigger (enable mTLS or HMAC-SHA256)")
        if not item.get("safelist_crown_jewels", False):
            risk += 25
            notes.append("Missing crown-jewel safelist (DC/DNS/gateway outage risk)")
        ttl = int(item.get("auto_expire_hours", 0))
        if ttl <= 0 or ttl > 72:
            risk += 10
            notes.append(f"Auto-expire TTL {ttl}h outside 1-72h guardrail")
        drill = int(item.get("rollback_drill_days", 999))
        if drill > 90:
            risk += 10
            notes.append(f"Rollback drill stale ({drill}d > 90d)")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "integration": str(item.get("integration", "unknown")),
            "edr_vendor": str(item.get("edr_vendor", "unknown")),
            "enforcement_plane": str(item.get("enforcement_plane", "unknown")),
            "containment_sla_sec": sla,
            "webhook_mtls_or_hmac": bool(item.get("webhook_mtls_or_hmac", False)),
            "safelist_crown_jewels": bool(item.get("safelist_crown_jewels", False)),
            "auto_expire_hours": ttl,
            "rollback_drill_days": drill,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_edr_xdr_network_containment_auditor",
        "standards": ["NIST SP 800-53 IR-4", "CISA Zero Trust Automation", "CIS v8 13.6"],
        "total_integrations": len(results),
        "critical_integrations": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# EDR/XDR-to-Firewall Network Containment Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Integrations Audited:** {report['total_integrations']} ({report['critical_integrations']} critical)",
        "",
        "| Integration | EDR | Enforcement | SLA (s) | mTLS/HMAC | Safelist | Grade | Findings |",
        "| --- | --- | --- | ---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['integration']} | {r['edr_vendor']} | {r['enforcement_plane']} | "
            f"{r['containment_sla_sec']} | {'Yes' if r['webhook_mtls_or_hmac'] else 'No'} | "
            f"{'Yes' if r['safelist_crown_jewels'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/edr-xdr-network-containment/audit")
async def api_audit_edr_containment(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_edr_xdr_containment(body.get("items"))


@router.post("/network/edr-xdr-network-containment.md", response_class=PlainTextResponse)
async def md_audit_edr_containment(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_edr_xdr_containment(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
