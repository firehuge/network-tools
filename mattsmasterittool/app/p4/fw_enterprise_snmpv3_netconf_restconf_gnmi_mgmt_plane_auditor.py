"""Enterprise Network Telemetry & Management API (SNMPv3 / NETCONF / gNMI) Auditor.

Evaluates network infrastructure management APIs for SNMPv3 authPriv (SHA-256 +
AES-256, zero SNMPv1/v2c), NETCONF over SSHv2 / RESTCONF & gNMI over mTLS 1.3,
read-only vs read-write RBAC separation, isolated management VRF, and SIEM
management-API audit logging.
Aligned with DISA STIG Network Device, RFC 3414, and NIST SP 800-53 SC-8/AC-6.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MGMT_API = [
    ("device_tier", "Network device tier or management-plane group", "text"),
    ("mgmt_protocols", "Protocols (SNMPv3 authPriv, gNMI mTLS, NETCONF SSHv2, RESTCONF TLS 1.3)", "text"),
    ("snmpv3_authpriv_no_v1v2c", "SNMPv3 authPriv (SHA-256 + AES-256) enforced; SNMPv1/v2c completely disabled", "bool"),
    ("netconf_gnmi_mtls_sshv2", "NETCONF uses SSHv2 and RESTCONF/gNMI enforce TLS 1.3 + client certs", "bool"),
    ("ro_rw_rbac_separated", "Monitoring/telemetry tokens strictly read-only; write APIs isolated to automation", "bool"),
    ("isolated_oob_mgmt_vrf", "Management APIs bound exclusively to isolated out-of-band management VRF", "bool"),
    ("mgmt_api_calls_siem", "Every NETCONF/RESTCONF/gNMI mutation and SNMP auth failure sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SNMPv3, NETCONF, RESTCONF & gNMI management-plane findings", "text"),
]

_DEMO_MGMT = [
    {
        "device_tier": "dc-spine-leaf-gnmi-snmpv3",
        "mgmt_protocols": "gNMI over mTLS 1.3 + SNMPv3 authPriv (AES-256) on OOB VRF",
        "snmpv3_authpriv_no_v1v2c": True,
        "netconf_gnmi_mtls_sshv2": True,
        "ro_rw_rbac_separated": True,
        "isolated_oob_mgmt_vrf": True,
        "mgmt_api_calls_siem": True,
    },
    {
        "device_tier": "legacy-snmpv2c-public-inband",
        "mgmt_protocols": "SNMPv2c public/private + Unencrypted HTTP API on Prod VLAN",
        "snmpv3_authpriv_no_v1v2c": False,
        "netconf_gnmi_mtls_sshv2": False,
        "ro_rw_rbac_separated": False,
        "isolated_oob_mgmt_vrf": False,
        "mgmt_api_calls_siem": False,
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


def audit_mgmt_api_snmpv3_gnmi(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MGMT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("snmpv3_authpriv_no_v1v2c", False):
            risk += 30
            notes.append("Cleartext SNMPv1/v2c community strings enabled (credential & config-leak risk)")
        if not item.get("netconf_gnmi_mtls_sshv2", False):
            risk += 20
            notes.append("Management APIs (RESTCONF/gNMI/NETCONF) lack TLS 1.3 mTLS or SSHv2")
        if not item.get("ro_rw_rbac_separated", False):
            risk += 20
            notes.append("Monitoring pollers share read-write admin tokens instead of least-privilege RO")
        if not item.get("isolated_oob_mgmt_vrf", False):
            risk += 15
            notes.append("Management APIs exposed on in-band production data VLANs")
        if not item.get("mgmt_api_calls_siem", False):
            risk += 15
            notes.append("Management API mutations and SNMP auth failures not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "device_tier": str(item.get("device_tier", "unknown")),
            "mgmt_protocols": str(item.get("mgmt_protocols", "unknown")),
            "snmpv3_authpriv_no_v1v2c": bool(item.get("snmpv3_authpriv_no_v1v2c", False)),
            "netconf_gnmi_mtls_sshv2": bool(item.get("netconf_gnmi_mtls_sshv2", False)),
            "ro_rw_rbac_separated": bool(item.get("ro_rw_rbac_separated", False)),
            "isolated_oob_mgmt_vrf": bool(item.get("isolated_oob_mgmt_vrf", False)),
            "mgmt_api_calls_siem": bool(item.get("mgmt_api_calls_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_snmpv3_netconf_restconf_gnmi_mgmt_plane_auditor",
        "standards": ["DISA STIG Network Device", "RFC 3414 (SNMPv3)", "NIST SP 800-53 SC-8/AC-6"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Telemetry & Management API (SNMPv3 / NETCONF / gNMI) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Device Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| Device Tier | Protocols | SNMPv3 Only | mTLS/SSHv2 | RO/RW RBAC | OOB VRF | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['device_tier']} | {r['mgmt_protocols']} | "
            f"{'Yes' if r['snmpv3_authpriv_no_v1v2c'] else 'No'} | "
            f"{'Yes' if r['netconf_gnmi_mtls_sshv2'] else 'No'} | "
            f"{'Yes' if r['ro_rw_rbac_separated'] else 'No'} | "
            f"{'Yes' if r['isolated_oob_mgmt_vrf'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mgmt-api-snmpv3-netconf-gnmi/audit")
async def api_audit_mgmt_api(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mgmt_api_snmpv3_gnmi(body.get("items"))


@router.post("/network/mgmt-api-snmpv3-netconf-gnmi.md", response_class=PlainTextResponse)
async def md_audit_mgmt_api(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mgmt_api_snmpv3_gnmi(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
