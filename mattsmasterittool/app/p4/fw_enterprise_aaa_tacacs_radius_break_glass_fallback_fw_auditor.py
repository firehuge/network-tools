"""Enterprise AAA TACACS+/RADIUS Dead-Timer & Break-Glass Fallback Management Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_AAA_TACACS_BREAK_GLASS_FALLBACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8907 (The Terminal Access Controller Access-Control System Plus - TACACS+)', 'RFC 2865 / RFC 6614 (RADIUS / RadSec Dead-Server Detection)', 'NIST SP 800-53 AC-2 / IA-2 / CP-10 (Emergency Break-Glass Accounts)', 'CIS Network Device Benchmark (AAA Local Fallback & Command Accounting)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('local_fallback_triggers_only_on_aaa_unreachable_never_on_auth_reject', 'AAA authentication method lists (`group tacacs+ local`) fall back to local break-glass accounts strictly when all TACACS+/RADIUS servers are unreachable (never on explicit `REJECT`/bad password)', 'CRITICAL', 25, 'Verify AAA method lists only invoke `local` on server-timeout/unreachable and never accept local fallback after an AAA `REJECT`.'), ('redundant_aaa_servers_with_tuned_dead_timers_and_automated_probe', 'Every device configures >= 2 geographically redundant TACACS+/RadSec servers with bounded `timeout` (`<= 5s`), `deadtime` (`5-15m`), and automated `test-username` health probes', 'CRITICAL', 25, 'Configure redundant TACACS+/RadSec servers with bounded `deadtime` and automated reachability probes to prevent admin lockouts.'), ('break_glass_local_credentials_vaulted_per_device_unique_and_rotated', 'Local break-glass emergency accounts use unique per-device high-entropy secrets stored in an audited PAM vault (never shared static passwords) and rotate automatically after every use', 'HIGH', 20, 'Store unique per-device break-glass passwords in PAM with automated post-use rotation.'), ('command_authorization_and_accounting_enforced_with_local_buffer', 'TACACS+ per-command authorization and `start-stop` accounting are active on all privilege levels, with local syslog/buffer fallback if AAA accounting servers go dark', 'HIGH', 15, 'Enable TACACS+ command authorization and `start-stop` accounting with local syslog buffering during AAA outages.'), ('any_local_break_glass_login_triggers_immediate_critical_siem_page', 'Every local break-glass authentication event or AAA server-group `DEAD` transition triggers an immediate P1 SIEM/SOC page', 'MEDIUM', 15, 'Alert SOC immediately in SIEM whenever a local break-glass account logs in or an AAA group marks all servers dead.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-fw-aaa-fallback-01', 'platform': 'panos-fortios-iosxe-nxos-junos-f5-pfsense-checkpoint', 'cidr': '192.0.2.294/32', 'local_fallback_triggers_only_on_aaa_unreachable_never_on_auth_reject': True, 'redundant_aaa_servers_with_tuned_dead_timers_and_automated_probe': True, 'break_glass_local_credentials_vaulted_per_device_unique_and_rotated': True, 'command_authorization_and_accounting_enforced_with_local_buffer': True, 'any_local_break_glass_login_triggers_immediate_critical_siem_page': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for aaa-tacacs-break-glass-fallback-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('aaa_managed_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_aaa_tacacs_radius_break_glass_fallback_fw_auditor',
        "title": 'Enterprise AAA TACACS+/RADIUS Dead-Timer & Break-Glass Fallback Management Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/aaa-tacacs-break-glass-fallback-sec/audit")
async def api_audit_fwv119d(request: Request) -> Dict[str, Any]:
    """Run Enterprise AAA TACACS+/RADIUS Dead-Timer & Break-Glass Fallback Management Guard audit."""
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
