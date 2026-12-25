"""Enterprise IPv6 FF02::1 All-Nodes Multicast & ICMPv6 Echo Amplification Drop Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_FF02_ICMPV6_AMP_DROP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4443 (Internet Control Message Protocol Version 6 - ICMPv6)', 'RFC 4890 (Recommendations for Filtering ICMPv6 Messages in Firewalls)', 'RFC 4291 (IPv6 Addressing Architecture - Link-Local Multicast FF02::1/FF02::2)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('icmpv6_echo_requests_to_multicast_ff02_1_and_ff02_2_dropped', 'Firewalls and L3 SVIs drop ICMPv6 Echo Requests (`Type 128`) addressed to `ff02::1` (All-Nodes), `ff02::2` (All-Routers), or any multicast destination (`ff00::/8`) to prevent IPv6 Smurf amplification', 'CRITICAL', 25, 'Block ICMPv6 `Type 128` (`Echo Request`) targeting `ff00::/8` multicast destinations across all gateways and firewalls.'), ('unsolicited_icmpv6_type128_echo_rate_limited_per_rfc4890', 'Perimeter firewalls enforce `RFC 4890` rate limits on external unicast ICMPv6 `Type 128` (`Echo Request`) while preserving essential `Type 2` (`Packet Too Big`) and NDP', 'CRITICAL', 25, 'Apply `RFC 4890` rate limits to external ICMPv6 `Type 128` Echo Requests while keeping `Type 2` PTB permitted.'), ('link_local_multicast_ff02_never_routed_across_l3_boundaries', 'Routers and firewalls strictly enforce link-local scope so `ff02::/16` and `fe80::/10` packets are never forwarded across L3 zone boundaries', 'HIGH', 20, 'Verify L3 boundaries never route `fe80::/10` or `ff02::/16` link-local traffic across zones.'), ('host_and_switch_stacks_ignore_multicast_icmpv6_echo_requests', 'Enterprise server/appliance OS baselines disable replying to multicast ICMPv6 Echo Requests (`icmpv6_echo_ignore_multicast=1`) to eliminate L2 host-enumeration blasts', 'HIGH', 15, 'Disable multicast ICMPv6 echo replies on managed hosts, switches, and network appliances.'), ('multicast_icmpv6_echo_floods_and_rfc4890_drops_streamed_siem', 'Dropped multicast ICMPv6 `Type 128` scans and `RFC 4890` CoPP/firewall rate-limit drops stream telemetry to SIEM/NOC', 'MEDIUM', 15, 'Forward IPv6 multicast echo-request drops and `RFC 4890` rate-limit events to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ipv6-ff02-01', 'platform': 'panos-fortios-iosxe-nxos-junos-arista-pfsense-vyos', 'cidr': '2001:db8:322::/48', 'icmpv6_echo_requests_to_multicast_ff02_1_and_ff02_2_dropped': True, 'unsolicited_icmpv6_type128_echo_rate_limited_per_rfc4890': True, 'link_local_multicast_ff02_never_routed_across_l3_boundaries': True, 'host_and_switch_stacks_ignore_multicast_icmpv6_echo_requests': True, 'multicast_icmpv6_echo_floods_and_rfc4890_drops_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-ff02-icmpv6-amp-drop-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_edge_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_ff02_all_nodes_icmpv6_echo_amp_drop_fw_auditor',
        "title": 'Enterprise IPv6 FF02::1 All-Nodes Multicast & ICMPv6 Echo Amplification Drop Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-ff02-icmpv6-amp-drop-sec/audit")
async def api_audit_fwv122b(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 FF02::1 All-Nodes Multicast & ICMPv6 Echo Amplification Drop Guard audit."""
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
