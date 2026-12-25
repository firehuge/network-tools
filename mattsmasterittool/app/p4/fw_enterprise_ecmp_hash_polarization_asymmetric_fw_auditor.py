"""Enterprise ECMP Hash-Polarization (RFC 2991 / RFC 7690) & Active-Active Firewall Asymmetric-Routing Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ECMP_HASH_POLARIZATION_ASYMMETRIC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 2991 (Multipath Issues in Unicast and Multicast Next-Hop Selection)', 'RFC 7690 (Close Encounters of the ICMP Type 2 Kind - ECMP)', 'RFC 6438 (Using the IPv6 Flow Label for ECMP/LAG Load Balancing)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('unique_per_tier_ecmp_hash_seed_prevents_polarization', 'Each Clos leaf/spine tier uses a distinct ECMP hash seed/salt so multi-stage fabrics do not suffer hash polarization onto a single link', 'CRITICAL', 25, 'Configure distinct per-tier ECMP hash seeds (`ip load-sharing universal <seed>`) across spine and leaf layers.'), ('symmetric_l3_l4_hash_configured_before_stateful_firewalls', 'Load-balancers and routers fronting active-active stateful firewalls enforce symmetric 5-tuple hashing so forward and return flows hit the same firewall', 'CRITICAL', 25, 'Enable symmetric ECMP/LAG hashing (`load-balance src-dst-ip-port symmetric`) on switches fronting active-active firewall clusters.'), ('resilient_ecmp_hashing_enabled_to_avoid_global_flow_rehash', 'Resilient ECMP hashing is enabled so a single link flap rehashes only affected flows rather than disrupting all active TCP/IPsec sessions', 'HIGH', 20, 'Enable resilient ECMP hashing (`ip load-sharing resilient` / `resilient-hashing`) on core and DC fabric routers.'), ('icmp_error_and_fragment_ecmp_consistency_verified', 'ECMP forwarding handles non-initial IP fragments and ICMP Path-MTU errors without breaking stateful inspection or PMTUD delivery (RFC 7690)', 'HIGH', 15, 'Ensure fragment-aware or L3-fallback hashing and anycast ICMP-error forwarding are validated per RFC 7690.'), ('asymmetric_tcp_state_drops_and_link_imbalance_monitored_siem', 'Firewall asymmetric-session drops (non-SYN TCP drops) and ECMP link-utilization skew > 25% stream alerts to SIEM/NMS', 'MEDIUM', 15, 'Monitor firewall non-SYN/asymmetric drops alongside per-member ECMP interface utilization to catch polarization early.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dc-spine-ecmp-01', 'platform': 'nxos-arista-junos-iosxe-panos-fortios', 'cidr': '192.0.2.151/32', 'unique_per_tier_ecmp_hash_seed_prevents_polarization': True, 'symmetric_l3_l4_hash_configured_before_stateful_firewalls': True, 'resilient_ecmp_hashing_enabled_to_avoid_global_flow_rehash': True, 'icmp_error_and_fragment_ecmp_consistency_verified': True, 'asymmetric_tcp_state_drops_and_link_imbalance_monitored_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ecmp-hash-polarization-asymmetric-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ecmp_fabrics') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ecmp_hash_polarization_asymmetric_fw_auditor',
        "title": 'Enterprise ECMP Hash-Polarization (RFC 2991 / RFC 7690) & Active-Active Firewall Asymmetric-Routing Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ecmp-hash-polarization-asymmetric-sec/audit")
async def api_audit_fwv105a(request: Request) -> Dict[str, Any]:
    """Run Enterprise ECMP Hash-Polarization (RFC 2991 / RFC 7690) & Active-Active Firewall Asymmetric-Routing Guard audit."""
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
