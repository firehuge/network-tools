"""Enterprise Anycast VIP BGP Route-Health-Injection (RHI) Flap & Blackhole Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ANYCAST_VIP_BGP_RHI_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4786 / BCP 126 (Operation of Anycast Services)', 'RFC 7094 (Architectural Considerations of IP Anycast)', 'RFC 5880 (BFD Fast Failure Detection for Anycast VIPs)', 'NIST SP 800-53 CP-10 / SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rhi_withdraws_vip_automatically_when_all_pool_members_fail', 'Anycast ADCs and ExaBGP/FRR RHI daemons withdraw `/32` and `/128` VIP advertisements immediately when backend application health checks fail so traffic never blackholes', 'CRITICAL', 25, 'Tie BGP Route-Health-Injection strictly to end-to-end application health monitors so dead VIPs withdraw immediately.'), ('rhi_dampening_and_min_up_hold_timer_prevent_route_flap_storms', 'RHI health monitors enforce hysteresis (`rise`/`fall` thresholds and minimum-up hold-down timers) preventing flapping backend probes from causing global BGP churn', 'CRITICAL', 25, 'Configure health-check hysteresis (`rise >= 3`, `fall >= 2`) and RHI advertisement hold-down timers on all Anycast VIPs.'), ('anycast_prefix_advertised_as_valid_24_48_with_rpki_roa_at_edge', 'Internet-facing Anycast VIPs aggregate cleanly into RPKI-valid `/24` IPv4 and `/48` IPv6 prefixes with conditional route-advertisement preventing silent upstream filtering', 'HIGH', 20, 'Publish RPKI ROAs for Anycast `/24`/`/48` blocks and use conditional BGP aggregation tied to live `/32`/`/128` RHI presence.'), ('ecmp_symmetric_hash_and_bfd_protect_tcp_anycast_sessions', 'Upstream ECMP routers use consistent/resilient 5-tuple hashing with BFD so healthy Anycast TCP sessions do not reset when a single peer node drains', 'HIGH', 15, 'Enable resilient ECMP hashing and BFD between Anycast ADCs and upstream leaf/border routers.'), ('rhi_vip_withdrawals_and_anycast_quorum_loss_alerted_siem', 'Anycast VIP RHI withdrawals, regional quorum drops, and rapid flap warnings stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Stream BGP RHI withdrawal events and Anycast regional-quorum alerts into SIEM/PagerDuty.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-anycast-rhi-01', 'platform': 'f5-citrix-netscaler-a10-avi-haproxy-exabgp-frr', 'cidr': '192.0.2.224/32', 'rhi_withdraws_vip_automatically_when_all_pool_members_fail': True, 'rhi_dampening_and_min_up_hold_timer_prevent_route_flap_storms': True, 'anycast_prefix_advertised_as_valid_24_48_with_rpki_roa_at_edge': True, 'ecmp_symmetric_hash_and_bfd_protect_tcp_anycast_sessions': True, 'rhi_vip_withdrawals_and_anycast_quorum_loss_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for anycast-vip-bgp-rhi-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('anycast_adc_clusters') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_anycast_vip_bgp_rhi_health_flap_fw_auditor',
        "title": 'Enterprise Anycast VIP BGP Route-Health-Injection (RHI) Flap & Blackhole Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/anycast-vip-bgp-rhi-sec/audit")
async def api_audit_fwv112d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Anycast VIP BGP Route-Health-Injection (RHI) Flap & Blackhole Guard audit."""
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
