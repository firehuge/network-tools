"""Enterprise Network Management Plane (TACACS+ AAA, SNMPv3 & NETCONF) Auditor.

Evaluates firewalls, routers & switches for centralized TACACS+/RADIUS command-
authorization & accounting with per-admin RBAC, SNMPv3 authPriv AES-256/SHA-256
only (zero SNMPv1/v2c community strings), TLS-encrypted NETCONF/RESTCONF/gNMI
APIs (Telnet/HTTP/SSHv1 disabled), Control Plane Policing (CoPP) + bastion-only
management ACLs, and SIEM AAA-command-audit alerting.
Aligned with DISA Network Device Management STIG & CIS Benchmark.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MGMT_PLANE = [
    ("net_mgmt_plane_tier", "Enterprise network device management plane (AAA / SNMP / API) tier", "text"),
    ("mgmt_protocol_stack", "Mgmt Stack (TACACS+ ISE/ClearPass, SNMPv3 AuthPriv AES-256, NETCONF/RESTCONF TLS)", "text"),
    ("tacacs_cmd_authz_per_admin", "Centralized TACACS+ AAA enforces per-admin RBAC & command-level accounting (no shared login)", "bool"),
    ("snmpv3_authpriv_no_v1v2c", "SNMPv3 authPriv (AES-256/SHA-256) strictly enforced; legacy SNMPv1/v2c community strings off", "bool"),
    ("tls_netconf_no_telnet_http", "SSHv2 FIPS ciphers & TLS NETCONF/RESTCONF only; Telnet, cleartext HTTP & SSHv1 disabled", "bool"),
    ("copp_bastion_mgmt_acls", "Control Plane Policing (CoPP) & strict jump-host-only management ACLs enforced", "bool"),
    ("aaa_cmd_config_diff_siem", "Every CLI command, config commit diff & AAA privilege escalation streams to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network management plane TACACS+, SNMPv3 & NETCONF findings", "text"),
]

_DEMO_MGMT = [
    {
        "net_mgmt_plane_tier": "prod-core-tacacs-snmpv3-restconf-copp",
        "mgmt_protocol_stack": "ISE TACACS+ + SNMPv3 AuthPriv AES-256 + TLS RESTCONF/SSHv2 FIPS + CoPP",
        "tacacs_cmd_authz_per_admin": True,
        "snmpv3_authpriv_no_v1v2c": True,
        "tls_netconf_no_telnet_http": True,
        "copp_bastion_mgmt_acls": True,
        "aaa_cmd_config_diff_siem": True,
    },
    {
        "net_mgmt_plane_tier": "legacy-snmpv2c-shared-admin-http-open",
        "mgmt_protocol_stack": "Local Shared Admin + SNMPv2c public/private + Cleartext HTTP/Telnet Open",
        "tacacs_cmd_authz_per_admin": False,
        "snmpv3_authpriv_no_v1v2c": False,
        "tls_netconf_no_telnet_http": False,
        "copp_bastion_mgmt_acls": False,
        "aaa_cmd_config_diff_siem": False,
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


def audit_net_mgmt_tacacs_snmpv3_netconf(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MGMT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tacacs_cmd_authz_per_admin", False):
            risk += 30
            notes.append("Shared local admin accounts without TACACS+ command accounting eliminate non-repudiation")
        if not item.get("tls_netconf_no_telnet_http", False):
            risk += 25
            notes.append("Cleartext Telnet/HTTP management interfaces expose network admin credentials on the wire")
        if not item.get("snmpv3_authpriv_no_v1v2c", False):
            risk += 20
            notes.append("SNMPv1/v2c community strings leak full routing tables & device configs (and RW allows takeover)")
        if not item.get("copp_bastion_mgmt_acls", False):
            risk += 15
            notes.append("Missing CoPP and bastion-only management ACLs leave device CPUs exposed to LAN brute-force/DoS")
        if not item.get("aaa_cmd_config_diff_siem", False):
            risk += 10
            notes.append("Network device CLI command logs and config-commit diffs not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "net_mgmt_plane_tier": str(item.get("net_mgmt_plane_tier", "unknown")),
            "mgmt_protocol_stack": str(item.get("mgmt_protocol_stack", "unknown")),
            "tacacs_cmd_authz_per_admin": bool(item.get("tacacs_cmd_authz_per_admin", False)),
            "snmpv3_authpriv_no_v1v2c": bool(item.get("snmpv3_authpriv_no_v1v2c", False)),
            "tls_netconf_no_telnet_http": bool(item.get("tls_netconf_no_telnet_http", False)),
            "copp_bastion_mgmt_acls": bool(item.get("copp_bastion_mgmt_acls", False)),
            "aaa_cmd_config_diff_siem": bool(item.get("aaa_cmd_config_diff_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_management_plane_snmpv3_netconf_tacacs_aaa_auditor",
        "standards": ["DISA Network Device Management STIG", "CIS Network Device Benchmark"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Management Plane (TACACS+ AAA, SNMPv3 & NETCONF) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mgmt Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| Mgmt Tier | Stack | TACACS+ | SNMPv3 | TLS/SSHv2 | CoPP/ACL | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['net_mgmt_plane_tier']} | {r['mgmt_protocol_stack']} | "
            f"{'Yes' if r['tacacs_cmd_authz_per_admin'] else 'No'} | "
            f"{'Yes' if r['snmpv3_authpriv_no_v1v2c'] else 'No'} | "
            f"{'Yes' if r['tls_netconf_no_telnet_http'] else 'No'} | "
            f"{'Yes' if r['copp_bastion_mgmt_acls'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-mgmt-tacacs-snmpv3-netconf-sec/audit")
async def api_audit_mgmt_plane(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_mgmt_tacacs_snmpv3_netconf(body.get("items"))


@router.post("/network/net-mgmt-tacacs-snmpv3-netconf-sec.md", response_class=PlainTextResponse)
async def md_audit_mgmt_plane(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_mgmt_tacacs_snmpv3_netconf(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
