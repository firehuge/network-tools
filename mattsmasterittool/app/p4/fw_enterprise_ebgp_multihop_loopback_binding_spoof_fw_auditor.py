"""Enterprise Multi-Hop eBGP (ebgp-multihop) Loopback-Binding & Connected-Check Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_EBGP_MULTIHOP_LOOPBACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4271 (BGP-4 eBGP TTL=1 Default & Multi-Hop Peering)', 'RFC 5082 (Generalized TTL Security Mechanism - GTSM)', 'RFC 7454 (BGP Operations and Security)', 'NIST SP 800-53 SC-7 / SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ebgp_multihop_ttl_bounded_to_exact_hop_count_never_255', 'Multi-hop eBGP sessions set `ebgp-multihop` strictly to the minimum required hop count (e.g., `2`-`4`, never default `255`) or use GTSM (`ttl-security hops N`) to block remote spoofed TCP/179', 'CRITICAL', 25, 'Replace unconstrained `ebgp-multihop 255` with exact minimum hop counts or GTSM `ttl-security hops` on every multi-hop eBGP session.'), ('update_source_loopback_and_static_32_host_routes_prevent_recursive_flap', 'Multi-hop eBGP peers bind strictly to dedicated `/32`/`/128` loopbacks (`update-source Loopback0`) with pinned non-BGP host routes preventing recursive routing loops', 'CRITICAL', 25, 'Pin multi-hop eBGP peer loopbacks via static/IGP `/32`/`/128` routes and explicit `update-source` bindings.'), ('disable_connected_check_only_on_directly_attached_loopback_peers', '`disable-connected-check` is permitted only on directly connected single-hop loopback peers (preserving `TTL=1`) and never combined with unconstrained multi-hop', 'HIGH', 20, 'Audit `disable-connected-check` peers to ensure they are strictly 1-hop directly connected with `TTL=1` or GTSM.'), ('tcp_ao_and_strict_peer_loopback_acl_guard_multihop_tcp_179', "Every multi-hop eBGP session enforces cryptographic auth (TCP-AO / keychain) plus an ingress ACL permitting TCP/179 solely from the peer's exact loopback IP", 'HIGH', 15, 'Require TCP-AO authentication and exact peer-loopback ingress ACLs on all multi-hop eBGP routers.'), ('multihop_ttl_violations_and_unauthorized_tcp179_syns_logged_siem', 'GTSM TTL-violation drops, unauthorized multi-hop TCP/179 SYN attempts, and loopback reachability flaps stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export GTSM TTL drops and TCP/179 ACL denials into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ebgp-mhop-01', 'platform': 'iosxe-xr-junos-arista-frr-panos-fortios', 'cidr': '203.0.113.243/32', 'ebgp_multihop_ttl_bounded_to_exact_hop_count_never_255': True, 'update_source_loopback_and_static_32_host_routes_prevent_recursive_flap': True, 'disable_connected_check_only_on_directly_attached_loopback_peers': True, 'tcp_ao_and_strict_peer_loopback_acl_guard_multihop_tcp_179': True, 'multihop_ttl_violations_and_unauthorized_tcp179_syns_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ebgp-multihop-loopback-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('multihop_ebgp_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ebgp_multihop_loopback_binding_spoof_fw_auditor',
        "title": 'Enterprise Multi-Hop eBGP (ebgp-multihop) Loopback-Binding & Connected-Check Spoof Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ebgp-multihop-loopback-sec/audit")
async def api_audit_fwv114c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Multi-Hop eBGP (ebgp-multihop) Loopback-Binding & Connected-Check Spoof Guard audit."""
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
