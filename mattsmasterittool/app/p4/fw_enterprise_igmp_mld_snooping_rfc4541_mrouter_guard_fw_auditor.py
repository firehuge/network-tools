"""Enterprise L2 IGMPv3/MLDv2 Snooping (RFC 4541) Rogue-Querier & Unauthorized mRouter-Port Block Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IGMP_MLD_SNOOPING_MROUTER_GUARD_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('igmp_mld_snooping_enabled_and_unknown_mcast_blocked', 'Access and distribution switches enforce IGMPv3/MLDv2 snooping on every VLAN and drop unregistered unknown multicast flooding on edge ports', 'CRITICAL', 25, 'Enable IGMP/MLD snooping globally and block unknown multicast flooding to access ports to prevent L2 bandwidth exhaustion and eavesdropping.'), ('static_mrouter_port_pinning_and_rogue_querier_guard', 'Multicast router (mRouter) learning is statically pinned to uplinks with rogue IGMP/MLD Querier Guard blocking host-port queries', 'CRITICAL', 25, 'Disable dynamic mRouter learning on host ports and enable IGMP/MLD Querier Guard so compromised endpoints cannot hijack multicast traffic.'), ('per_port_igmp_max_groups_and_profile_filter', 'Every access port enforces an explicit IGMP/MLD group-filter profile and max-group ceiling (<=16) to stop snooping-table exhaustion', 'HIGH', 20, 'Apply per-port IGMP/MLD access-group profiles and max-groups limits on all user, IoT, and server access switchports.'), ('immediate_leave_and_report_suppression_hardened', 'IGMPv3/MLDv2 snooping enforces fast-leave on single-host access ports and rate-limits unsolicited join/leave storms', 'HIGH', 15, 'Enable fast-leave on dedicated access ports and apply IGMP/MLD control-plane rate-limiting to stop join/leave CPU thrashing.'), ('rogue_querier_and_mgroup_limit_siem_alerts', 'Rogue IGMP/MLD querier detections, unauthorized group-join drops, and max-group ceiling hits stream alerts to central SIEM', 'MEDIUM', 15, 'Forward switch IGMP/MLD snooping violation and rogue-querier syslogs to SIEM for L2 multicast hijack detection.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'campus-l2-snooping-sw-01', 'platform': 'iosxe-nxos-eos-aruba-l2', 'cidr': '198.51.100.187/32', 'igmp_mld_snooping_enabled_and_unknown_mcast_blocked': True, 'static_mrouter_port_pinning_and_rogue_querier_guard': True, 'per_port_igmp_max_groups_and_profile_filter': True, 'immediate_leave_and_report_suppression_hardened': True, 'rogue_querier_and_mgroup_limit_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 4541 (IGMP/MLD Snooping)', 'RFC 3376 (IGMPv3)', 'RFC 3810 (MLDv2)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("l2_switches")
    items = [x for x in raw_items if isinstance(x, dict)] if isinstance(raw_items, list) and raw_items else [_DEFAULT_ITEM]

    findings: list[dict[str, Any]] = []
    total_possible = 0
    total_earned = 0

    for item in items:
        target = str(item.get("name") or item.get("host") or "unnamed-target")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        for key, desc, severity, weight, remediation in _CHECKS:
            total_possible += weight
            if bool(item.get(key, False)):
                total_earned += weight
            else:
                findings.append(
                    {
                        "target": target,
                        "platform": platform,
                        "cidr": cidr,
                        "control": key,
                        "severity": severity,
                        "description": desc,
                        "remediation": remediation,
                    }
                )

    score = int(round((total_earned / total_possible) * 100)) if total_possible else 0
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    if crit > 0 or score < 70:
        status = "FAIL"
    elif high > 0 or score < 90:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "score": score,
        "audited_count": len(items),
        "critical_findings": crit,
        "high_findings": high,
        "findings": findings,
        "standards": list(_STANDARDS),
    }


@router.post("/api/v1/network/igmp-mld-snooping-mrouter-guard-sec/audit")
async def audit_endpoint(request: Request) -> dict[str, Any]:
    """Authenticated audit endpoint."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router with FastAPI app."""
    app.include_router(router)
