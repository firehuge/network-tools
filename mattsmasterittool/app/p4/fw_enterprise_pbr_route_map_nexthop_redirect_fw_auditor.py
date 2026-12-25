"""Enterprise Policy-Based Routing (PBR) Next-Hop Redirect Integrity, Fail-Closed & Firewall-Bypass Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_PBR_ROUTE_MAP_NEXTHOP_REDIRECT_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['NIST SP 800-53 SC-7', 'NIST SP 800-53 AC-4', 'CIS Router/Firewall Benchmark', 'PCI DSS Req. 1.2']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('pbr_nexthop_targets_verified_security_appliances_only', 'All active PBR route-maps / policy-based forwarding rules redirect traffic solely to verified firewall, IPS, or scrub-gateway next-hops', 'CRITICAL', 25, 'Audit every PBR set-ip-next-hop target against the approved security-gateway inventory to eliminate rogue traffic-interception redirects.'), ('pbr_fail_closed_drop_on_nexthop_unreachable', 'Security-inspection PBR policies enforce fail-closed (drop / null0) when the target firewall or IPS next-hop fails BFD/IP-SLA tracking', 'CRITICAL', 25, 'Configure PBR with BFD/IP-SLA object tracking and an explicit Null0 fallback instead of falling through to uninspected RIB routing.'), ('icmp_redirects_and_ip_source_routing_disabled', 'Routers and L3 switches globally disable IPv4/IPv6 ICMP redirects and strict/loose IP source routing so hosts cannot override PBR paths', 'HIGH', 20, 'Disable no ip redirects, no ipv6 redirects, and no ip source-route on all routed SVI and WAN interfaces.'), ('pbr_match_acls_strictly_scoped_and_change_controlled', 'PBR match ACLs avoid broad permit-any-any rules, preserve VRF isolation, and require GitOps/AAA change approval', 'HIGH', 15, 'Replace overly broad PBR match ACLs with explicit prefix-scoped rules and enforce TACACS+ authorization on route-map edits.'), ('pbr_route_map_drift_and_sla_failover_siem_alerts', 'Unauthorized PBR/PBF route-map modifications and next-hop SLA down events trigger immediate SIEM/SOAR alerts', 'MEDIUM', 15, 'Alert in SIEM on any route-map/PBF config diff or next-hop reachability drop so firewall-bypass windows are closed immediately.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-pbr-edge-01', 'platform': 'iosxe-nxos-panos-pbr', 'cidr': '198.51.100.220/32', 'pbr_nexthop_targets_verified_security_appliances_only': True, 'pbr_fail_closed_drop_on_nexthop_unreachable': True, 'icmp_redirects_and_ip_source_routing_disabled': True, 'pbr_match_acls_strictly_scoped_and_change_controlled': True, 'pbr_route_map_drift_and_sla_failover_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for pbr-route-map-nexthop-redirect-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("pbr_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_pbr_route_map_nexthop_redirect_fw_auditor",
        "title": "Enterprise Policy-Based Routing (PBR) Next-Hop Redirect Integrity, Fail-Closed & Firewall-Bypass Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/pbr-route-map-nexthop-redirect-sec/audit")
async def api_audit_fwv90b(request: Request) -> Dict[str, Any]:
    """Run Enterprise Policy-Based Routing (PBR) Next-Hop Redirect Integrity, Fail-Closed & Firewall-Bypass Guard audit."""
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
