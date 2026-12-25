"""Enterprise BGP ORIGIN Attribute Validation (RFC 4271) INCOMPLETE (?) Redistribution-Leak Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_ORIGIN_ATTR_RFC4271_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4271 Sec 5.1.1 (BGP-4 ORIGIN Path Attribute: IGP / EGP / INCOMPLETE)', 'RFC 7454 (BGP Operations and Security - Route Origination Hygiene)', 'MANRS Routing Security Action 1 (Prevent Propagation of Incorrect Routing Information)', 'NIST SP 800-53 SC-7 / CM-6']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('enterprise_ebgp_prefixes_originated_via_network_stmt_not_redistribute', 'All enterprise public BGP prefixes are originated via explicit `network` statements with `ORIGIN=IGP (i)` rather than `redistribute connected/static/ospf` (`ORIGIN=INCOMPLETE ?`)', 'CRITICAL', 25, 'Replace `redistribute` into BGP with explicit `network` statements backed by Null0 pull-up routes so `ORIGIN` is cleanly `IGP (i)`.'), ('igp_to_bgp_redistribution_blocked_or_strictly_prefix_list_filtered', 'No unfiltered `redistribute ospf/isis/eigrp/connected` exists on any BGP border router; any required redistribution binds an explicit allowlist prefix-list', 'CRITICAL', 25, 'Remove unfiltered IGP-to-BGP redistribution statements and require explicit allowlist prefix-lists on all border routers.'), ('deprecated_egp_origin_code_1_rejected_on_ebgp_ingress', 'eBGP ingress policies reject or normalize legacy `ORIGIN=EGP (e)` (code 1) announcements from untrusted peers to prevent best-path tie-break manipulation', 'HIGH', 20, 'Add eBGP inbound policy checks flagging or rejecting legacy `ORIGIN=EGP` announcements.'), ('outbound_ebgp_route_maps_enforce_origin_igp_and_prefix_length_bounds', 'Outbound eBGP customer/transit route-maps explicitly match authorized enterprise prefix-lists (`/24`–`/8` IPv4, `/48`–`/19` IPv6) and verify `ORIGIN=IGP`', 'HIGH', 15, 'Enforce explicit outbound eBGP prefix-lists and `ORIGIN=IGP` hygiene before announcing routes to ISPs/IXPs.'), ('unexpected_incomplete_origin_announcements_alerted_in_siem_bmp', 'Any newly originated internal prefix carrying `ORIGIN=INCOMPLETE (?)` in BMP/RIB telemetry triggers an automated SIEM/NOC route-leak alert', 'MEDIUM', 15, 'Monitor BMP/BGP RIB telemetry and alert NOC/SIEM on unexpected `ORIGIN=INCOMPLETE (?)` internal announcements.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-origin-01', 'platform': 'iosxe-iosxr-nxos-junos-arista-frr-panos-fortios', 'cidr': '192.0.2.331/32', 'enterprise_ebgp_prefixes_originated_via_network_stmt_not_redistribute': True, 'igp_to_bgp_redistribution_blocked_or_strictly_prefix_list_filtered': True, 'deprecated_egp_origin_code_1_rejected_on_ebgp_ingress': True, 'outbound_ebgp_route_maps_enforce_origin_igp_and_prefix_length_bounds': True, 'unexpected_incomplete_origin_announcements_alerted_in_siem_bmp': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-origin-attr-rfc4271-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_edge_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_origin_attr_rfc4271_incomplete_leak_fw_auditor',
        "title": 'Enterprise BGP ORIGIN Attribute Validation (RFC 4271) INCOMPLETE (?) Redistribution-Leak Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-origin-attr-rfc4271-sec/audit")
async def api_audit_fwv123a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP ORIGIN Attribute Validation (RFC 4271) INCOMPLETE (?) Redistribution-Leak Guard audit."""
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
