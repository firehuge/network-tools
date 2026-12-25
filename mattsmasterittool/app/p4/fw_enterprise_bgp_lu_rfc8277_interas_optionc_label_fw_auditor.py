"""Enterprise BGP Labeled-Unicast (RFC 8277) Inter-AS Option-C Label-Spoofing & ASBR Boundary Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_LU_RFC8277_INTERAS_OPTIONC_LABEL_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8277 (BGP-LU)', 'RFC 4364 (Inter-AS Opt-C)', 'RFC 5920 (MPLS Sec)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('asbr_strictly_filters_bgp_lu_safi_4_to_pe_loopbacks_only', 'Inter-AS Option-C ASBRs restrict BGP-LU (SAFI 4 / SAFI 128) advertisements strictly to verified PE /32 (/128) loopback prefixes', 'CRITICAL', 25, 'Apply explicit /32 loopback prefix-lists on every eBGP-LU ASBR session so internal core infrastructure prefixes are never exposed.'), ('ebgp_lu_sessions_enforce_tcp_ao_gtsm_and_max_prefix', 'All eBGP-LU peerings enforce TCP-AO (RFC 5925), GTSM TTL-Security (RFC 5082), and strict per-peer max-prefix teardown limits', 'CRITICAL', 25, 'Enable TCP-AO, GTSM ttl-security, and conservative max-prefix thresholds on all Inter-AS BGP-LU sessions.'), ('asbr_mpls_label_security_blocks_unallocated_incoming_labels', 'ASBR external interfaces enforce hardware MPLS label-binding verification dropping packets carrying labels not advertised to that peer', 'HIGH', 20, 'Enable per-peer MPLS label-switching validation / Option-C label-ACL enforcement at ASBR borders to stop cross-VRF label spoofing.'), ('nexthop_self_and_rr_multihop_ebgp_isolated_from_data_plane', 'Multihop eBGP VPNv4/v6 RR peerings enforce strict source-IP ACLs and never accept labeled traffic targeting RR loopbacks', 'HIGH', 15, 'Protect Route Reflector loopbacks with infrastructure ACLs (iACLs) allowing only authenticated peer RR TCP/179 sessions.'), ('bgp_lu_prefix_violation_and_label_spoof_siem_alerts', 'Unexpected BGP-LU SAFI-4 prefix announcements, max-prefix trips, and invalid incoming MPLS label drops stream alerts to SIEM', 'MEDIUM', 15, 'Export ASBR BGP-LU policy drops and MPLS label-error counters to SIEM to catch Inter-AS label-injection attempts.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'interas-asbr-lu-01', 'platform': 'iosxr-junos-eos-bgplu', 'cidr': '198.51.100.250/32', 'asbr_strictly_filters_bgp_lu_safi_4_to_pe_loopbacks_only': True, 'ebgp_lu_sessions_enforce_tcp_ao_gtsm_and_max_prefix': True, 'asbr_mpls_label_security_blocks_unallocated_incoming_labels': True, 'nexthop_self_and_rr_multihop_ebgp_isolated_from_data_plane': True, 'bgp_lu_prefix_violation_and_label_spoof_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-lu-rfc8277-interas-optionc-label-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("asbr_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_bgp_lu_rfc8277_interas_optionc_label_fw_auditor",
        "title": "Enterprise BGP Labeled-Unicast (RFC 8277) Inter-AS Option-C Label-Spoofing & ASBR Boundary Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-lu-rfc8277-interas-optionc-label-sec/audit")
async def api_audit_fwv93b(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Labeled-Unicast (RFC 8277) Inter-AS Option-C Label-Spoofing & ASBR Boundary Guard audit."""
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
