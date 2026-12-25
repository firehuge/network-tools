"""Network Device Management Plane (SNMPv3, NETCONF/RESTCONF, TACACS+/RADIUS & SSHv2) Auditor.

Evaluates network device management planes against DISA STIG Network
Infrastructure and NIST AC-17 / IA-2.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MGMT_PLANE = [
    ("device_id", "Network device identifier", "text"),
    ("vendor", "Device vendor", "text"),
    ("snmp_mode", "SNMP security level (v3_authPriv/v3_authNoPriv/v2c/v1/disabled)", "enum"),
    ("cleartext_mgmt_enabled", "Telnet or HTTP cleartext management enabled", "bool"),
    ("central_aaa_enforced", "TACACS+ or RADIUS AAA enforced with break-glass only", "bool"),
    ("ssh_strong_ciphers_only", "SSHv2 restricted to strong AEAD/CTR ciphers", "bool"),
    ("netconf_tls_only", "NETCONF/RESTCONF restricted to TLS/SSH with cert/key auth", "bool"),
    ("score", "Management plane hardening score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified management plane gaps", "list"),
]

_SAMPLE_MGMT_DEVICES: list[dict[str, Any]] = [
    {
        "device_id": "fw-core-edge-01",
        "vendor": "PaloAlto",
        "snmp_mode": "v3_authPriv",
        "cleartext_mgmt_enabled": False,
        "central_aaa_enforced": True,
        "ssh_strong_ciphers_only": True,
        "netconf_tls_only": True,
    },
    {
        "device_id": "sw-dist-bldg2-02",
        "vendor": "Cisco",
        "snmp_mode": "v2c",
        "cleartext_mgmt_enabled": False,
        "central_aaa_enforced": True,
        "ssh_strong_ciphers_only": False,
        "netconf_tls_only": True,
    },
    {
        "device_id": "rtr-wan-legacy-03",
        "vendor": "MikroTik",
        "snmp_mode": "v1",
        "cleartext_mgmt_enabled": True,
        "central_aaa_enforced": False,
        "ssh_strong_ciphers_only": False,
        "netconf_tls_only": False,
    },
]


def audit_mgmt_plane(devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = devices if isinstance(devices, list) and devices else _SAMPLE_MGMT_DEVICES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, dev in enumerate(items):
        did = str(dev.get("device_id") or f"net-dev-{idx + 1}")
        vendor = str(dev.get("vendor") or "unknown")
        snmp = str(dev.get("snmp_mode") or "v2c")
        cleartext = bool(dev.get("cleartext_mgmt_enabled", False))
        aaa = bool(dev.get("central_aaa_enforced", False))
        ssh_strong = bool(dev.get("ssh_strong_ciphers_only", False))
        netconf_tls = bool(dev.get("netconf_tls_only", True))

        score = 100
        findings: list[str] = []

        if snmp in {"v1", "v2c"}:
            score -= 25
            findings.append(f"Cleartext SNMP {snmp} community strings enabled; require SNMPv3 authPriv or disable")
        elif snmp == "v3_authNoPriv":
            score -= 15
            findings.append("SNMPv3 authNoPriv lacks encryption; upgrade to v3_authPriv (AES-128/SHA-256)")
        if cleartext:
            score -= 35
            findings.append("Telnet or cleartext HTTP management interface enabled (DISA STIG CAT I)")
        if not aaa:
            score -= 20
            findings.append("Centralized TACACS+/RADIUS AAA not enforced for administrative access (NIST AC-17)")
        if not ssh_strong:
            score -= 15
            findings.append("Weak SSHv2 CBC/SHA-1 ciphers or legacy KEX algorithms enabled")
        if not netconf_tls:
            score -= 10
            findings.append("NETCONF/RESTCONF API lacks mutual TLS / strong key enforcement")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "device_id": did,
                "vendor": vendor,
                "snmp_mode": snmp,
                "cleartext_mgmt_enabled": cleartext,
                "central_aaa_enforced": aaa,
                "ssh_strong_ciphers_only": ssh_strong,
                "netconf_tls_only": netconf_tls,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "DISA STIG Network Infrastructure / NIST AC-17",
        "devices_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_mgmt_plane_md(report: dict[str, Any]) -> str:
    lines = [
        "# Network Management Plane (SNMPv3, AAA, SSHv2 & NETCONF) Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Device | Vendor | SNMP | Cleartext Mgmt | Central AAA | Strong SSH | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['device_id']} | {r['vendor']} | {r['snmp_mode']} | {r['cleartext_mgmt_enabled']} | "
            f"{r['central_aaa_enforced']} | {r['ssh_strong_ciphers_only']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mgmt-plane-snmp-netconf/audit")
async def api_audit_mgmt_plane(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_mgmt_plane(body.get("devices")))


@router.post("/network/mgmt-plane-snmp-netconf/audit.md")
async def ui_audit_mgmt_plane_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_mgmt_plane_md(audit_mgmt_plane(body.get("devices"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
