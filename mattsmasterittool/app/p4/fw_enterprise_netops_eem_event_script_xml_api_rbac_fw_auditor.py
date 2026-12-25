"""Enterprise Network-Device Automation (EEM / Junos Event-Scripts / PAN-OS XML-API) Least-Privilege RBAC & Commit-Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_NETOPS_EEM_EVENT_SCRIPT_RBAC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['NIST SP 800-53 AC-6 / CM-3', 'CIS Network Device Management Hardening', 'CISA Network Device Persistence Guidance']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('on_box_eem_and_event_scripts_signed_and_change_controlled', 'On-box EEM applets, Tcl/Python guest-shell scripts, and Junos event/op scripts are cryptographically verified, inventoried, and blocked from ad-hoc creation', 'CRITICAL', 25, 'Audit and allowlist every EEM/event script in GitOps change control, disable unused guest-shell/Python sandboxes, and alert on any new on-box script.'), ('xml_rest_api_service_accounts_scoped_to_least_privilege_rbac', 'PAN-OS XML/REST API, FortiOS REST API, and BIG-IP iControl service accounts use scoped read-only or task-specific RBAC roles (never superuser)', 'CRITICAL', 25, 'Replace superuser API tokens with least-privilege custom admin roles bound to specific VSYS/VDOMs and explicit API endpoints.'), ('api_tokens_bound_to_mgmt_source_cidrs_and_90_day_rotation', 'Network-automation API keys are restricted to jump-host/orchestrator source CIDRs and rotated on a <= 90-day lifecycle', 'HIGH', 20, 'Enforce trusted-host IP allowlists on every automation API account and automate <= 90-day API key rotation.'), ('automated_config_commits_require_dry_run_validation_and_rollback', 'Automated firewall/router commits enforce pre-commit syntax/policy validation and automatic commit-confirmed rollback timers', 'HIGH', 15, 'Require `commit confirmed` / auto-rollback timers and automated pre-commit policy validation before pushing NetOps changes.'), ('eem_executions_and_api_config_commits_logged_to_immutable_siem', 'Every EEM applet trigger, API key usage, and automated config commit streams user/source-IP/diff logs to immutable SIEM', 'MEDIUM', 15, 'Export AAA command accounting, EEM execution logs, and API commit diffs to immutable SIEM storage.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'netops-automation-rbac-guard-01', 'platform': 'panos-fortios-iosxe-junos-netops', 'cidr': '192.0.2.233/32', 'on_box_eem_and_event_scripts_signed_and_change_controlled': True, 'xml_rest_api_service_accounts_scoped_to_least_privilege_rbac': True, 'api_tokens_bound_to_mgmt_source_cidrs_and_90_day_rotation': True, 'automated_config_commits_require_dry_run_validation_and_rollback': True, 'eem_executions_and_api_config_commits_logged_to_immutable_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for netops-eem-event-script-rbac-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('netops_controllers') or data.get("items") or [_DEFAULT_ITEM]
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [_DEFAULT_ITEM]

    results: List[Dict[str, Any]] = []
    passing = 0
    total_score = 0

    for idx, entry in enumerate(raw_items):
        item = entry if isinstance(entry, dict) else {}
        name = str(item.get("name") or f"node-{idx + 1}")
        platform = str(item.get("platform") or _DEFAULT_ITEM["platform"])
        cidr = str(item.get("cidr") or _DEFAULT_ITEM["cidr"])

        score = 0
        failed: List[Dict[str, Any]] = []
        for key, label, severity, weight, remediation in _CHECKS:
            if bool(item.get(key, False)):
                score += weight
            else:
                failed.append(
                    {
                        "check": key,
                        "label": label,
                        "severity": severity,
                        "weight": weight,
                        "remediation": remediation,
                    }
                )

        compliant = score >= 85
        if compliant:
            passing += 1
        total_score += score
        results.append(
            {
                "name": name,
                "platform": platform,
                "cidr": cidr,
                "score": score,
                "compliant": compliant,
                "failed_controls": failed,
            }
        )

    count = len(results)
    avg = round(total_score / count, 2) if count else 0.0
    return {
        "status": "ok",
        "module": 'fw_enterprise_netops_eem_event_script_xml_api_rbac_fw_auditor',
        "title": 'Enterprise Network-Device Automation (EEM / Junos Event-Scripts / PAN-OS XML-API) Least-Privilege RBAC & Commit-Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/netops-eem-event-script-rbac-sec/audit")
async def api_audit_fwv98d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Network-Device Automation (EEM / Junos Event-Scripts / PAN-OS XML-API) Least-Privilege RBAC & Commit-Guard audit."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router on FastAPI app."""
    app.include_router(router)
