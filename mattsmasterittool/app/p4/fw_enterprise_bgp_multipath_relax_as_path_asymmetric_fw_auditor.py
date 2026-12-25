"""Enterprise BGP as-path multipath-relax Multi-ISP ECMP Asymmetric-Return Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_MULTIPATH_RELAX_ECMP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7911 / RFC 4271 (BGP Multi-Path & AS_PATH Best-Path Selection)', 'RFC 2991 (Multipath Issues in Unicast and Multicast Next-Hop Selection)', 'Active-Active Stateful Firewall Symmetric-Return Design Guidance', 'NIST SP 800-53 SC-7 / CP-10']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('multipath_relax_paired_with_stateful_session_sync_or_symmetric_return', 'Any stateful firewall or edge cluster running `bgp bestpath as-path multipath-relax` enforces active-active session sync or `symmetric-return` NAT/PBF so multi-ISP return packets are never dropped as asymmetric', 'CRITICAL', 25, 'Pair `as-path multipath-relax` with stateful HA session sync or symmetric-return forwarding on all dual-ISP firewalls.'), ('maximum_paths_bounded_to_prevent_fib_ecmp_group_exhaustion', 'BGP `maximum-paths` (eBGP and iBGP) is explicitly bounded to hardware ECMP-group capacity (e.g., `<= 4-8` at WAN edge) to prevent FIB overflow during multi-ISP churn', 'CRITICAL', 25, 'Cap BGP `maximum-paths` strictly within verified ASIC ECMP next-hop group limits.'), ('multipath_candidate_paths_enforce_identical_rpki_and_security_filters', 'All ECMP candidate paths under `multipath-relax` pass identical RPKI ROV `Invalid`-drop, bogon, and community-scrubbing policies so a weak backup ISP cannot inject spoofed ECMP next-hops', 'HIGH', 20, 'Enforce uniform RPKI ROV, bogon, and prefix-list filters across every ISP participating in `multipath-relax` ECMP.'), ('resilient_5_tuple_hashing_and_bfd_protect_multi_isp_ecmp_flows', 'Hardware ECMP uses resilient 5-tuple hashing with BFD fast-failover so losing one ISP drains cleanly without resetting flows on healthy ISPs', 'HIGH', 15, 'Enable resilient 5-tuple ECMP hashing and BFD across all `multipath-relax` ISP uplinks.'), ('asymmetric_tcp_non_syn_drops_and_ecmp_group_overflows_logged_siem', 'Firewall asymmetric-path non-SYN TCP drops, ECMP next-hop group overflows, and ISP path-imbalance alerts stream to SIEM/NOC', 'MEDIUM', 15, 'Export asymmetric-routing firewall drops and ECMP FIB utilization telemetry into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ecmp-relax-01', 'platform': 'panos-fortios-iosxe-xr-junos-arista-frr', 'cidr': '192.0.2.244/32', 'multipath_relax_paired_with_stateful_session_sync_or_symmetric_return': True, 'maximum_paths_bounded_to_prevent_fib_ecmp_group_exhaustion': True, 'multipath_candidate_paths_enforce_identical_rpki_and_security_filters': True, 'resilient_5_tuple_hashing_and_bfd_protect_multi_isp_ecmp_flows': True, 'asymmetric_tcp_non_syn_drops_and_ecmp_group_overflows_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-multipath-relax-ecmp-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ecmp_bgp_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_multipath_relax_as_path_asymmetric_fw_auditor',
        "title": 'Enterprise BGP as-path multipath-relax Multi-ISP ECMP Asymmetric-Return Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-multipath-relax-ecmp-sec/audit")
async def api_audit_fwv114d(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP as-path multipath-relax Multi-ISP ECMP Asymmetric-Return Guard audit."""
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
