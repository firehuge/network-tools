"""Mainframe (z/OS TN3270E / IBM MQ / CICS) Enclave Perimeter Auditor.

Evaluates Tier-0 mainframe enclaves for mandatory AT-TLS on TN3270E/CICS/MQ
ports, dedicated firewall zoning with host-IP allowlists, zero direct internet
or user-WiFi reachability, IBM MQ mTLS + CHLAUTH enforcement, and PAM bastion
control over TSO/RACF administration.
Aligned with FFIEC, PCI-DSS 4.0, and NIST SP 800-53 SC-8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MAINFRAME_NET = [
    ("mainframe_lpar", "Mainframe LPAR or enclave firewall zone name", "text"),
    ("subsystem", "Subsystem (z/OS TN3270E, IBM MQ, CICS)", "text"),
    ("attls_enforced_no_cleartext", "AT-TLS enforced on TN3270E/CICS; cleartext port 23 disabled", "bool"),
    ("dedicated_tier0_fw_zone", "Isolated in dedicated Tier-0 mainframe firewall zone", "bool"),
    ("zero_internet_or_wifi_path", "Zero routing path from internet or corporate Wi-Fi subnets", "bool"),
    ("mq_channel_mtls_chlauth", "IBM MQ channels require mTLS certificates and CHLAUTH rules", "bool"),
    ("tso_racf_via_pam_bastion", "Privileged TSO/RACF admin sessions strictly via PAM bastion", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified mainframe enclave perimeter findings", "text"),
]

_DEMO_MAINFRAMES = [
    {
        "mainframe_lpar": "zos-prod-core-banking-lpar1",
        "subsystem": "z/OS TN3270E + IBM MQ",
        "attls_enforced_no_cleartext": True,
        "dedicated_tier0_fw_zone": True,
        "zero_internet_or_wifi_path": True,
        "mq_channel_mtls_chlauth": True,
        "tso_racf_via_pam_bastion": True,
    },
    {
        "mainframe_lpar": "zos-dev-legacy-cleartext",
        "subsystem": "z/OS TN3270 + CICS",
        "attls_enforced_no_cleartext": False,
        "dedicated_tier0_fw_zone": False,
        "zero_internet_or_wifi_path": False,
        "mq_channel_mtls_chlauth": False,
        "tso_racf_via_pam_bastion": False,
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


def audit_mainframe_enclave_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MAINFRAMES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("attls_enforced_no_cleartext", False):
            risk += 30
            notes.append("Cleartext TN3270/CICS traffic allowed without AT-TLS encryption")
        if not item.get("dedicated_tier0_fw_zone", False):
            risk += 20
            notes.append("Mainframe LPAR not isolated in dedicated Tier-0 firewall zone")
        if not item.get("zero_internet_or_wifi_path", False):
            risk += 20
            notes.append("Mainframe ports reachable from corporate Wi-Fi or internet-facing zones")
        if not item.get("mq_channel_mtls_chlauth", False):
            risk += 15
            notes.append("IBM MQ channels missing mTLS or CHLAUTH allowlist rules")
        if not item.get("tso_racf_via_pam_bastion", False):
            risk += 15
            notes.append("TSO/RACF admin sessions bypass PAM bastion")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mainframe_lpar": str(item.get("mainframe_lpar", "unknown")),
            "subsystem": str(item.get("subsystem", "unknown")),
            "attls_enforced_no_cleartext": bool(item.get("attls_enforced_no_cleartext", False)),
            "dedicated_tier0_fw_zone": bool(item.get("dedicated_tier0_fw_zone", False)),
            "zero_internet_or_wifi_path": bool(item.get("zero_internet_or_wifi_path", False)),
            "mq_channel_mtls_chlauth": bool(item.get("mq_channel_mtls_chlauth", False)),
            "tso_racf_via_pam_bastion": bool(item.get("tso_racf_via_pam_bastion", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_mainframe_tn3270_mq_legacy_enclave_auditor",
        "standards": ["FFIEC", "PCI-DSS 4.0", "NIST SP 800-53 SC-8"],
        "total_lpars": len(results),
        "critical_lpars": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Mainframe (z/OS TN3270E / IBM MQ / CICS) Enclave Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mainframe LPARs Audited:** {report['total_lpars']} ({report['critical_lpars']} critical)",
        "",
        "| LPAR | Subsystem | AT-TLS | Tier-0 Zone | No Wi-Fi/Inet | MQ mTLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mainframe_lpar']} | {r['subsystem']} | "
            f"{'Yes' if r['attls_enforced_no_cleartext'] else 'No'} | "
            f"{'Yes' if r['dedicated_tier0_fw_zone'] else 'No'} | "
            f"{'Yes' if r['zero_internet_or_wifi_path'] else 'No'} | "
            f"{'Yes' if r['mq_channel_mtls_chlauth'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mainframe-tn3270-mq-enclave/audit")
async def api_audit_mainframe_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mainframe_enclave_perimeter(body.get("items"))


@router.post("/network/mainframe-tn3270-mq-enclave.md", response_class=PlainTextResponse)
async def md_audit_mainframe_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mainframe_enclave_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
