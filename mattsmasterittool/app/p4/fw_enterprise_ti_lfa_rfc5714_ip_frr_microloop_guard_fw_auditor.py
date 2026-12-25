"""Enterprise TI-LFA / IP Fast Reroute (RFC 5714 / RFC 7490) Micro-Loop Avoidance & Repair-Path Security Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TI_LFA_IP_FRR_MICROLOOP_GUARD_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('microloop_avoidance_segment_routing_enabled', 'Core IGP routers enforce SR/TI-LFA micro-loop avoidance with bounded RIB-update delay timers to stop transient forwarding-loop DoS', 'CRITICAL', 25, 'Enable IS-IS/OSPF `microloop avoidance segment-routing` with explicit RIB-update delay so link flaps never trigger packet-amplification loops.'), ('frr_repair_path_respects_security_zone_and_srlg', 'TI-LFA / Remote-LFA backup repair paths enforce SRLG/affinity constraints so failover never bypasses firewall inspection zones', 'CRITICAL', 25, 'Apply Flex-Algo / admin-group affinity constraints to TI-LFA backup paths so post-convergence repair tunnels never route around firewalls.'), ('tiebreaker_and_max_sid_depth_msd_validated', 'TI-LFA backup label stacks respect hardware Maximum SID Depth (MSD) limits across every transit node to avoid silent packet drops', 'HIGH', 20, 'Validate IGP-advertised node MSD against TI-LFA repair-list label depth and enforce deterministic node/link-protecting tiebreakers.'), ('igp_prefix_suppression_and_bfd_fast_trigger', 'FRR triggers rely on authenticated BFD/S-BFD (<50ms) with IGP transit-link prefix suppression reducing attack surface', 'HIGH', 15, 'Pair TI-LFA with authenticated BFD and enable IS-IS/OSPF transit-link prefix suppression on core backbone point-to-point links.'), ('frr_switchover_and_microloop_drop_siem_telemetry', 'TI-LFA backup activations, MSD ceiling violations, and TTL-expired micro-loop drops stream telemetry to NOC/SIEM', 'MEDIUM', 15, 'Export FRR switchover counters and ICMP TTL-exceeded spikes to SIEM to catch routing-flap oscillation or loop attacks.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'backbone-sr-tilfa-p-01', 'platform': 'iosxr-junos-eos-sr-tilfa', 'cidr': '203.0.113.187/32', 'microloop_avoidance_segment_routing_enabled': True, 'frr_repair_path_respects_security_zone_and_srlg': True, 'tiebreaker_and_max_sid_depth_msd_validated': True, 'igp_prefix_suppression_and_bfd_fast_trigger': True, 'frr_switchover_and_microloop_drop_siem_telemetry': True}

_STANDARDS: list[str] = ['RFC 5714 (IP Fast Reroute)', 'RFC 7490 (Remote LFA)', 'RFC 8402 (SR TI-LFA)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("frr_routers")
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


@router.post("/api/v1/network/ti-lfa-ip-frr-microloop-guard-sec/audit")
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
