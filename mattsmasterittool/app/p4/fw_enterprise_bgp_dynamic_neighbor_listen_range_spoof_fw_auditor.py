"""Enterprise BGP Dynamic-Neighbor (bgp listen range) Session-Cap & Passive-Listen Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_DYNAMIC_NEIGHBOR_LISTEN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4271 (BGP-4 Passive Listen & Finite State Machine)', 'RFC 7454 (BGP Operations and Security - Control-Plane Protection)', 'RFC 5925 (TCP-AO Authentication for Dynamic Peering)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('bgp_listen_range_scoped_to_minimal_overlay_or_hub_subnets', '`bgp listen range` prefixes on Route Reflectors and SD-WAN/DMVPN hubs are tightly scoped to exact spoke tunnel subnets (never `0.0.0.0/0` or `::/0`)', 'CRITICAL', 25, 'Restrict `bgp listen range` strictly to authorized spoke loopback/overlay subnets and prohibit catch-all prefixes.'), ('bgp_listen_limit_caps_total_and_per_group_dynamic_sessions', '`bgp listen limit` enforces strict global and per-peer-group maximum dynamic neighbor counts to prevent TCP/BGP memory-exhaustion DoS', 'CRITICAL', 25, 'Configure `bgp listen limit` globally and per dynamic peer-group sized to expected spoke capacity plus modest headroom.'), ('dynamic_peer_groups_enforce_auth_max_prefix_and_allowed_asns', 'Dynamic BGP peer-groups require cryptographic auth (TCP-AO / keychain), `maximum-prefix`, and explicit `alternate-as` / allowed-ASN bounds', 'HIGH', 20, 'Require TCP-AO/keychain auth, `maximum-prefix`, and explicit allowed-ASN lists on every dynamic BGP peer-group.'), ('copp_and_interface_acl_restrict_tcp_179_to_listen_ranges', 'Control-Plane Policing (CoPP) and ingress ACLs drop TCP/179 SYN packets from any IP outside the configured `bgp listen range` prefixes', 'HIGH', 15, 'Match CoPP and ingress infrastructure ACLs to the exact `bgp listen range` subnets so unauthorized TCP/179 SYNs never hit the CPU.'), ('dynamic_listen_limit_hits_and_rejected_bgp_opens_logged_siem', '`bgp listen limit` rejections, unauthorized ASN OPEN drops, and TCP/179 ACL blocks stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export dynamic BGP session-limit hits and unauthorized TCP/179 SYN drop logs into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'hub-bgp-rr-dyn-01', 'platform': 'iosxe-xr-junos-arista-frr-panos-fortios', 'cidr': '203.0.113.223/32', 'bgp_listen_range_scoped_to_minimal_overlay_or_hub_subnets': True, 'bgp_listen_limit_caps_total_and_per_group_dynamic_sessions': True, 'dynamic_peer_groups_enforce_auth_max_prefix_and_allowed_asns': True, 'copp_and_interface_acl_restrict_tcp_179_to_listen_ranges': True, 'dynamic_listen_limit_hits_and_rejected_bgp_opens_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-dynamic-neighbor-listen-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_route_reflectors') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_dynamic_neighbor_listen_range_spoof_fw_auditor',
        "title": 'Enterprise BGP Dynamic-Neighbor (bgp listen range) Session-Cap & Passive-Listen Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-dynamic-neighbor-listen-sec/audit")
async def api_audit_fwv112c(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Dynamic-Neighbor (bgp listen range) Session-Cap & Passive-Listen Guard audit."""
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
