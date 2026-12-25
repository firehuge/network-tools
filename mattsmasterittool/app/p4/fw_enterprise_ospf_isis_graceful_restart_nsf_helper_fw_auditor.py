"""Enterprise OSPF/IS-IS Graceful Restart & Non-Stop Forwarding (RFC 3623 / RFC 5306) Helper-Mode Spoofing Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OSPF_ISIS_GRACEFUL_RESTART_NSF_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('strict_lsa_checking_enabled_on_helpers', 'OSPF/IS-IS Graceful Restart helpers enforce strict LSA/LSP topology-change checking to abort GR immediately on real network faults', 'CRITICAL', 25, 'Enable strict-lsa-checking on all OSPF/OSPFv3 and IS-IS GR helper routers so spoofed or stale Grace-LSAs cannot blackhole traffic.'), ('bounded_grace_period_and_t3_timer_caps', 'Graceful Restart grace-period and IS-IS T3 hold timers are capped to bounded intervals (<=120s) to block indefinite stale-forwarding DoS', 'CRITICAL', 25, 'Cap maximum accepted Grace-LSA grace-period and IS-IS remaining-time timers to <=120s on all core and distribution routers.'), ('authenticated_grace_lsa_and_restart_tlv_only', 'Grace-LSAs and IS-IS Restart TLVs are accepted exclusively over HMAC-SHA-256 / cryptographic authenticated IGP adjacencies', 'HIGH', 20, 'Require RFC 7474 / RFC 5310 HMAC-SHA-256 authentication on every IGP interface before honoring Graceful Restart signaling.'), ('helper_mode_disabled_on_untrusted_edge_vrfs', 'IGP Graceful Restart helper mode is explicitly disabled on untrusted customer, partner, and DMZ edge interfaces', 'HIGH', 15, 'Disable GR helper support on untrusted edge and peering VRFs to prevent external neighbors from freezing forwarding state.'), ('unplanned_gr_flap_and_abort_siem_alerts', 'Repeated unplanned Graceful Restart events, Grace-LSA anomalies, and strict-LSA aborts stream alerts to NOC/SIEM', 'MEDIUM', 15, 'Export OSPF/IS-IS Graceful Restart enter/exit/abort syslog and SNMP traps to SIEM to detect control-plane spoofing or silent crashes.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'core-igp-nsf-router-01', 'platform': 'iosxr-junos-nxos-igp-nsf', 'cidr': '192.0.2.250/32', 'strict_lsa_checking_enabled_on_helpers': True, 'bounded_grace_period_and_t3_timer_caps': True, 'authenticated_grace_lsa_and_restart_tlv_only': True, 'helper_mode_disabled_on_untrusted_edge_vrfs': True, 'unplanned_gr_flap_and_abort_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 3623 (OSPF Graceful Restart)', 'RFC 5306 (IS-IS Restart Signaling)', 'RFC 5187 (OSPFv3 GR)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("igp_routers")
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


@router.post("/api/v1/network/ospf-isis-graceful-restart-nsf-sec/audit")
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
