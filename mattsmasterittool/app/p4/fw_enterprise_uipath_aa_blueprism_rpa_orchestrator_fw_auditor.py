"""UiPath / Automation Anywhere / Blue Prism RPA Orchestrator & Bot Enclave FW Auditor (FWV229B).

Audits firewall segmentation for enterprise Robotic Process Automation (RPA)
orchestrators and unattended bot runners: dedicated RPA bot-runner VLAN,
TLS 1.3 mTLS orchestrator control channel, PAM vault-only credential checkout,
strict destination app allowlist per bot role, and zero internet egress from
unattended bot VMs.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("rpa_platform", "Enterprise RPA orchestrator platform", "text"),
    ("bot_runner_vlan_isolated", "Unattended bot runners isolated on dedicated VLAN", "bool"),
    ("orchestrator_tls13_mtls", "Bot-to-orchestrator channel enforced over TLS 1.3 mTLS", "bool"),
    ("pam_vault_egress_only", "Bot credential fetch restricted to PAM vault", "bool"),
    ("per_bot_app_allowlist", "East-west target applications strictly allowlisted per bot", "bool"),
    ("bot_internet_egress_denied", "Direct internet egress from unattended bots denied", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _evaluate_rpa_orchestrator(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("rpa_platform") or "uipath").strip().lower()
    vlan = bool(payload.get("bot_runner_vlan_isolated", False))
    mtls = bool(payload.get("orchestrator_tls13_mtls", False))
    pam = bool(payload.get("pam_vault_egress_only", False))
    app_acl = bool(payload.get("per_bot_app_allowlist", False))
    no_inet = bool(payload.get("bot_internet_egress_denied", False))

    findings: list[str] = []
    if not vlan:
        findings.append("rpa_unattended_bots_not_isolated_in_dedicated_vlan")
    if not mtls:
        findings.append("rpa_orchestrator_control_channel_not_tls13_mtls")
    if not pam:
        findings.append("rpa_bot_credential_egress_not_pinned_to_pam_vault")
    if not app_acl:
        findings.append("rpa_bot_target_application_acl_overly_permissive")
    if not no_inet:
        findings.append("rpa_unattended_bot_direct_internet_egress_open")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "rpa_platform": platform,
        "bot_runner_vlan_isolated": vlan,
        "orchestrator_tls13_mtls": mtls,
        "pam_vault_egress_only": pam,
        "per_bot_app_allowlist": app_acl,
        "bot_internet_egress_denied": no_inet,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/uipath-aa-blueprism-rpa-orchestrator/audit")
async def api_audit_rpa_orchestrator(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_rpa_orchestrator(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
