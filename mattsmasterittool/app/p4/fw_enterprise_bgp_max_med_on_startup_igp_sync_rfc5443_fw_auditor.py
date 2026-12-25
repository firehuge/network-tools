"""Enterprise BGP max-med on-startup & IGP-BGP Synchronization (RFC 5443 / RFC 6138) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_MAX_MED_IGP_SYNC_RFC5443_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5443 (LDP IGP Synchronization)', 'RFC 6138 (LDP IGP Synchronization for Broadcast Networks)', 'RFC 6987 (OSPF Stub Router Advertisement - max-metric router-lsa on-startup)', 'NIST SP 800-53 CP-10 / SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ospf_max_metric_on_startup_wait_for_bgp_enabled_on_transit_nodes', 'All BGP-carrying transit routers enable `max-metric router-lsa on-startup wait-for-bgp` (RFC 6987) or IS-IS `set-overload-bit on-startup wait-for-bgp` so rebooting routers never attract traffic before BGP converges', 'CRITICAL', 25, 'Configure OSPF `max-metric router-lsa on-startup wait-for-bgp` or IS-IS `set-overload-bit on-startup wait-for-bgp` on all transit routers.'), ('bgp_max_med_on_startup_protects_ebgp_edge_during_cold_boot', 'Edge BGP routers configure `bgp max-med on-startup` (`4294967294`) for a bounded startup window so upstream peers prefer healthy sibling border routers until full FIB programming completes', 'CRITICAL', 25, 'Enable `bgp max-med on-startup` with a 180-300s convergence timer on all multi-homed border routers.'), ('ldp_igp_synchronization_rfc5443_prevents_mpls_label_blackholes', 'MPLS core interfaces enforce LDP-IGP Synchronization (RFC 5443) so IGP advertises max link-metric until LDP label bindings are fully synchronized', 'HIGH', 20, 'Enable `mpls ldp sync` (RFC 5443) on all OSPF/IS-IS core MPLS transit interfaces.'), ('bgp_update_delay_and_rib_fib_sync_suppress_premature_announcements', 'BGP `update-delay` and `bgp suppress-inactive` prevent border routers from advertising routes to external ISPs before local hardware FIB entries are installed', 'HIGH', 15, 'Enable `bgp suppress-inactive` and appropriate `bgp update-delay` timers on all border routers.'), ('startup_overload_and_ldp_igp_sync_hold_events_streamed_siem', 'Startup overload-bit / `max-metric` activations, LDP-IGP sync holddowns, and cold-boot convergence durations stream telemetry to SIEM/NOC', 'MEDIUM', 15, 'Export OSPF/IS-IS overload-bit and LDP-IGP sync state transitions into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-bgp-igp-sync-01', 'platform': 'iosxe-xr-junos-arista-frr-panos-fortios', 'cidr': '192.0.2.251/32', 'ospf_max_metric_on_startup_wait_for_bgp_enabled_on_transit_nodes': True, 'bgp_max_med_on_startup_protects_ebgp_edge_during_cold_boot': True, 'ldp_igp_synchronization_rfc5443_prevents_mpls_label_blackholes': True, 'bgp_update_delay_and_rib_fib_sync_suppress_premature_announcements': True, 'startup_overload_and_ldp_igp_sync_hold_events_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-max-med-igp-sync-rfc5443-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_igp_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_max_med_on_startup_igp_sync_rfc5443_fw_auditor',
        "title": 'Enterprise BGP max-med on-startup & IGP-BGP Synchronization (RFC 5443 / RFC 6138) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-max-med-igp-sync-rfc5443-sec/audit")
async def api_audit_fwv115a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP max-med on-startup & IGP-BGP Synchronization (RFC 5443 / RFC 6138) Guard audit."""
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
