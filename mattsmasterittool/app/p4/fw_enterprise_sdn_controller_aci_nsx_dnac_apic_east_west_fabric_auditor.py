"""Enterprise SDN Controller (Cisco ACI APIC / VMware NSX-T / Catalyst Center) Auditor.

Evaluates software-defined fabric controllers for strictly isolated OOB
management with MFA/SSO RBAC (zero shared admin accounts), hardened API tokens
& signed clustering, default-deny EPG/microseg contracts (zero vzAny permit-any
shortcuts), automated encrypted state backups, and SIEM controller-mutation alerts.
Aligned with NIST SP 800-53 AC-6/CM-3 & CIS SDN Controller Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SDN_CTRL = [
    ("sdn_controller_cluster", "Enterprise SDN fabric controller cluster (Cisco ACI APIC, VMware NSX-T, Catalyst Center)", "text"),
    ("sdn_platform_stack", "SDN Stack (Cisco ACI APIC, VMware NSX-T Manager, Cisco Catalyst Center, Arista CVP)", "text"),
    ("oob_mfa_sso_rbac_enforced", "Controller GUI/API strictly OOB-isolated with SAML/OIDC MFA RBAC (zero shared admin)", "bool"),
    ("default_deny_zero_vzany_bypass", "Zero-trust EPG/DFW contracts enforced with zero vzAny-to-vzAny permit-any shortcuts", "bool"),
    ("api_token_ttl_cluster_mtls_on", "Short-lived scoped API tokens and mTLS/signed inter-node controller clustering enforced", "bool"),
    ("encrypted_state_backup_gitops", "Automated encrypted controller config snapshots backed up off-cluster with change audit", "bool"),
    ("controller_mutation_siem", "Controller RBAC edits, contract-bypass changes and API auth failures alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SDN fabric controller control-plane & contract-hygiene findings", "text"),
]

_DEMO_SDN = [
    {
        "sdn_controller_cluster": "prod-dc-aci-apic-nsxt-hardened",
        "sdn_platform_stack": "Cisco ACI APIC + NSX-T 4.2 (OOB MFA RBAC + Zero vzAny + mTLS Cluster + Enc Backup)",
        "oob_mfa_sso_rbac_enforced": True,
        "default_deny_zero_vzany_bypass": True,
        "api_token_ttl_cluster_mtls_on": True,
        "encrypted_state_backup_gitops": True,
        "controller_mutation_siem": True,
    },
    {
        "sdn_controller_cluster": "legacy-apic-shared-admin-vzany-open",
        "sdn_platform_stack": "In-Band SDN Controller (Shared Local Admin / vzAny Permit-Any / Static API Keys)",
        "oob_mfa_sso_rbac_enforced": False,
        "default_deny_zero_vzany_bypass": False,
        "api_token_ttl_cluster_mtls_on": False,
        "encrypted_state_backup_gitops": False,
        "controller_mutation_siem": False,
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


def audit_sdn_aci_nsx_dnac_controlplane(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SDN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("oob_mfa_sso_rbac_enforced", False):
            risk += 30
            notes.append("Compromise of an in-band/shared-admin SDN controller hands attackers full data-center network control")
        if not item.get("default_deny_zero_vzany_bypass", False):
            risk += 25
            notes.append("Broad vzAny/permit-any SDN contracts nullify microsegmentation across the entire fabric")
        if not item.get("api_token_ttl_cluster_mtls_on", False):
            risk += 20
            notes.append("Long-lived static SDN API keys risk silent automated firewall-rule & route tampering")
        if not item.get("encrypted_state_backup_gitops", False):
            risk += 15
            notes.append("Missing encrypted off-cluster SDN state snapshots delays data-center recovery after outages")
        if not item.get("controller_mutation_siem", False):
            risk += 10
            notes.append("SDN controller policy mutations and RBAC escalations not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "sdn_controller_cluster": str(item.get("sdn_controller_cluster", "unknown")),
            "sdn_platform_stack": str(item.get("sdn_platform_stack", "unknown")),
            "oob_mfa_sso_rbac_enforced": bool(item.get("oob_mfa_sso_rbac_enforced", False)),
            "default_deny_zero_vzany_bypass": bool(item.get("default_deny_zero_vzany_bypass", False)),
            "api_token_ttl_cluster_mtls_on": bool(item.get("api_token_ttl_cluster_mtls_on", False)),
            "encrypted_state_backup_gitops": bool(item.get("encrypted_state_backup_gitops", False)),
            "controller_mutation_siem": bool(item.get("controller_mutation_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_sdn_controller_aci_nsx_dnac_apic_east_west_fabric_auditor",
        "standards": ["NIST SP 800-53 AC-6/CM-3", "CIS SDN Controller Hardening"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise SDN Controller (Cisco ACI APIC / VMware NSX-T / Catalyst Center) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **SDN Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| SDN Cluster | Stack | OOB MFA | Zero vzAny | API mTLS | Enc Backup | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['sdn_controller_cluster']} | {r['sdn_platform_stack']} | "
            f"{'Yes' if r['oob_mfa_sso_rbac_enforced'] else 'No'} | "
            f"{'Yes' if r['default_deny_zero_vzany_bypass'] else 'No'} | "
            f"{'Yes' if r['api_token_ttl_cluster_mtls_on'] else 'No'} | "
            f"{'Yes' if r['encrypted_state_backup_gitops'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/sdn-aci-nsx-dnac-controlplane-sec/audit")
async def api_audit_sdn_ctrl(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_sdn_aci_nsx_dnac_controlplane(body.get("items"))


@router.post("/network/sdn-aci-nsx-dnac-controlplane-sec.md", response_class=PlainTextResponse)
async def md_audit_sdn_ctrl(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_sdn_aci_nsx_dnac_controlplane(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
