"""Enterprise Next-Gen BGP MVPN (RFC 6513/6514) PMSI Tunnel, Route-Type 1-7 & Multicast-VRF Leak Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_MVPN_RFC6514_PMSI_TENANT_LEAK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6513 (MVPN)', 'RFC 6514 (BGP MVPN)', 'RFC 7524 (Inter-Area MVPN)', 'NIST SP 800-53 AC-4']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mvpn_route_target_isolation_enforced_across_vrf_tenants', 'BGP MVPN (SAFI 5) Route-Types 1-7 enforce strict per-tenant Route-Target import/export policies with zero cross-VRF multicast leakage', 'CRITICAL', 25, 'Audit VRF MVPN import/export Route-Targets and enable BGP RTC (RFC 4684) to prevent cross-tenant multicast stream leakage.'), ('pmsi_tunnel_attribute_and_c_multicast_source_validated', 'PE routers validate PMSI Tunnel Attributes (I-PMSI/S-PMSI) and enforce RPF-vector / C-multicast source-group ACLs per VRF', 'CRITICAL', 25, 'Enforce per-VRF multicast boundary ACLs and validate PMSI tunnel-IDs against trusted PE originator loopbacks.'), ('s_pmsi_threshold_and_vrf_mroute_state_caps_active', 'Every MVPN VRF enforces maximum (C-S,C-G) mroute state caps and S-PMSI switchover thresholds to stop tenant control-plane DoS', 'HIGH', 20, 'Configure per-VRF multicast route limits and Type-6/Type-7 C-multicast join rate limits on all PE routers.'), ('pe_ce_pim_and_igmp_auth_enforced_on_mvpn_hand_offs', 'PE-CE multicast handoffs disable unauthorized BSR/Auto-RP propagation and filter rogue PIM/IGMP joins at the VRF edge', 'HIGH', 15, 'Enable PIM neighbor-filter and BSR-border on every PE-CE MVPN interface so a single CE cannot hijack tenant RP election.'), ('mvpn_rt_mismatch_and_mroute_limit_siem_alerts', 'MVPN Route-Type 5/6/7 policy drops, VRF mroute high-water events, and unexpected PMSI tunnel binds stream alerts to SIEM', 'MEDIUM', 15, 'Export BGP SAFI-5 policy rejections and VRF mroute-threshold syslogs to SIEM for multi-tenant multicast assurance.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-mvpn-pe-01', 'platform': 'iosxr-junos-nokia-mvpn', 'cidr': '203.0.113.250/32', 'mvpn_route_target_isolation_enforced_across_vrf_tenants': True, 'pmsi_tunnel_attribute_and_c_multicast_source_validated': True, 's_pmsi_threshold_and_vrf_mroute_state_caps_active': True, 'pe_ce_pim_and_igmp_auth_enforced_on_mvpn_hand_offs': True, 'mvpn_rt_mismatch_and_mroute_limit_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-mvpn-rfc6514-pmsi-tenant-leak-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("mvpn_pes") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_bgp_mvpn_rfc6514_pmsi_tenant_leak_fw_auditor",
        "title": "Enterprise Next-Gen BGP MVPN (RFC 6513/6514) PMSI Tunnel, Route-Type 1-7 & Multicast-VRF Leak Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-mvpn-rfc6514-pmsi-tenant-leak-sec/audit")
async def api_audit_fwv93c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Next-Gen BGP MVPN (RFC 6513/6514) PMSI Tunnel, Route-Type 1-7 & Multicast-VRF Leak Guard audit."""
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
