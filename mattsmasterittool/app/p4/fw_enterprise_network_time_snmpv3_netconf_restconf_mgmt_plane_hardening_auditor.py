"""Enterprise Network Mgmt-Plane NETCONF/RESTCONF TLS & SNMPv3 Hardening Auditor.

Evaluates network device management planes for zero cleartext Telnet/HTTP/
SNMPv1/v2c/TFTP services, exclusive SNMPv3 authPriv (SHA-256 + AES), modern
NETCONF-over-SSH / RESTCONF-over-TLS 1.3 ciphers, dedicated out-of-band mgmt
VRF separation from data-plane routing, and SIEM mgmt-plane alerting.
Aligned with DISA STIG Network Device Mgmt Plane & NIST SP 800-53 CM-7/SC-8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MGMT_PLANE = [
    ("mgmt_plane_cohort", "Enterprise firewall, router or switch management-plane cohort", "text"),
    ("device_os_stack", "Device Stack (PAN-OS, FortiOS, Cisco IOS-XE/NX-OS, Arista EOS, Juniper Junos)", "text"),
    ("zero_telnet_http_snmpv1v2_tftp", "Cleartext Telnet, HTTP, SNMPv1/v2c and TFTP completely disabled fleet-wide", "bool"),
    ("snmpv3_authpriv_sha256_aes", "Monitoring uses SNMPv3 authPriv (SHA-256 + AES-128/256) exclusively", "bool"),
    ("netconf_restconf_modern_tls_ssh", "NETCONF/SSHv2 and RESTCONF/HTTPS enforce TLS 1.2/1.3 & strong AEAD ciphers (no CBC/SHA1)", "bool"),
    ("dedicated_oob_mgmt_vrf_isolated", "Management interfaces reside in dedicated OOB mgmt VRF isolated from data-plane routing", "bool"),
    ("unauth_mgmt_probes_siem", "Unauthorized management-plane connection attempts and SNMP auth failures alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network management-plane NETCONF/RESTCONF & SNMPv3 findings", "text"),
]

_DEMO_MGMT = [
    {
        "mgmt_plane_cohort": "prod-dc-core-oob-vrf-snmpv3-tls13",
        "device_os_stack": "Arista EOS + PAN-OS (OOB Mgmt VRF + SNMPv3 SHA256/AES + RESTCONF TLS 1.3)",
        "zero_telnet_http_snmpv1v2_tftp": True,
        "snmpv3_authpriv_sha256_aes": True,
        "netconf_restconf_modern_tls_ssh": True,
        "dedicated_oob_mgmt_vrf_isolated": True,
        "unauth_mgmt_probes_siem": True,
    },
    {
        "mgmt_plane_cohort": "legacy-branch-snmpv2c-telnet-inband",
        "device_os_stack": "Legacy In-Band Switches (SNMPv2c RW Public/Private + Telnet/HTTP Open)",
        "zero_telnet_http_snmpv1v2_tftp": False,
        "snmpv3_authpriv_sha256_aes": False,
        "netconf_restconf_modern_tls_ssh": False,
        "dedicated_oob_mgmt_vrf_isolated": False,
        "unauth_mgmt_probes_siem": False,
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


def audit_net_mgmt_plane_hardening(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MGMT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_telnet_http_snmpv1v2_tftp", False):
            risk += 30
            notes.append("Cleartext Telnet/HTTP/SNMPv1-v2c/TFTP exposes device credentials and running configs")
        if not item.get("snmpv3_authpriv_sha256_aes", False):
            risk += 25
            notes.append("Missing SNMPv3 authPriv leaves polling vulnerable to community-string replay/sniffing")
        if not item.get("dedicated_oob_mgmt_vrf_isolated", False):
            risk += 20
            notes.append("In-band management mixed with data-plane routing exposes mgmt APIs to lateral compromise")
        if not item.get("netconf_restconf_modern_tls_ssh", False):
            risk += 15
            notes.append("Weak SSH/TLS CBC/SHA-1 ciphers on NETCONF/RESTCONF fail FIPS/STIG crypto baselines")
        if not item.get("unauth_mgmt_probes_siem", False):
            risk += 10
            notes.append("Unauthorized management-plane probes and SNMP failures not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mgmt_plane_cohort": str(item.get("mgmt_plane_cohort", "unknown")),
            "device_os_stack": str(item.get("device_os_stack", "unknown")),
            "zero_telnet_http_snmpv1v2_tftp": bool(item.get("zero_telnet_http_snmpv1v2_tftp", False)),
            "snmpv3_authpriv_sha256_aes": bool(item.get("snmpv3_authpriv_sha256_aes", False)),
            "netconf_restconf_modern_tls_ssh": bool(item.get("netconf_restconf_modern_tls_ssh", False)),
            "dedicated_oob_mgmt_vrf_isolated": bool(item.get("dedicated_oob_mgmt_vrf_isolated", False)),
            "unauth_mgmt_probes_siem": bool(item.get("unauth_mgmt_probes_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_time_snmpv3_netconf_restconf_mgmt_plane_hardening_auditor",
        "standards": ["DISA STIG Network Mgmt Plane", "NIST SP 800-53 CM-7/SC-8"],
        "total_cohorts": len(results),
        "critical_cohorts": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Mgmt-Plane NETCONF/RESTCONF TLS & SNMPv3 Hardening Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mgmt Cohorts Audited:** {report['total_cohorts']} ({report['critical_cohorts']} critical)",
        "",
        "| Mgmt Cohort | Device Stack | No Cleartext | SNMPv3 Priv | Modern TLS/SSH | OOB VRF | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mgmt_plane_cohort']} | {r['device_os_stack']} | "
            f"{'Yes' if r['zero_telnet_http_snmpv1v2_tftp'] else 'No'} | "
            f"{'Yes' if r['snmpv3_authpriv_sha256_aes'] else 'No'} | "
            f"{'Yes' if r['netconf_restconf_modern_tls_ssh'] else 'No'} | "
            f"{'Yes' if r['dedicated_oob_mgmt_vrf_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-mgmt-plane-netconf-snmpv3-sec/audit")
async def api_audit_mgmt_plane(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_mgmt_plane_hardening(body.get("items"))


@router.post("/network/net-mgmt-plane-netconf-snmpv3-sec.md", response_class=PlainTextResponse)
async def md_audit_mgmt_plane(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_mgmt_plane_hardening(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
