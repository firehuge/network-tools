"""Enterprise OSPF ABR Type-3/Type-5 LSA Filtering, Max-LSA Limit & Database-Overflow (RFC 1765) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OSPF_ABR_LSA_FILTER_RFC1765_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 1765 (OSPF Database Overflow)', 'RFC 2328 (OSPF Version 2)', 'RFC 5340 (OSPF for IPv6)', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('max_lsa_limit_and_warning_threshold_enforced_per_ospf_process', 'Every OSPF/OSPFv3 process enforces `max-lsa` non-self-generated LSA limits with early warning (75%) to prevent LSDB memory/SPF exhaustion', 'CRITICAL', 25, 'Configure `max-lsa <limit> 75` (with controlled ignore-time/reset-time) on every OSPF and OSPFv3 process.'), ('abr_area_filter_list_and_summarization_bound_type3_lsa_blast', 'Area Border Routers (ABRs) summarize inter-area ranges (`area range`) and apply `filter-list` prefix-lists to stop /32 host-route and rogue-prefix leakage', 'CRITICAL', 25, 'Configure OSPF ABR `area <id> range` summarization and Type-3 `filter-list` policies across all non-backbone areas.'), ('external_type5_redistribution_capped_with_prefix_list_and_tags', 'ASBR external route redistribution uses explicit prefix-list allowlists, route-tags, and `redistribute maximum-prefix` caps (zero unfiltered BGP-to-OSPF dumps)', 'HIGH', 20, 'Apply strict prefix-lists, loop-prevention route-tags, and `redistribute maximum-prefix` limits on every OSPF ASBR.'), ('spf_and_lsa_throttle_exponential_backoff_timers_configured', 'OSPF SPF calculation and LSA-generation throttling use exponential backoff timers so flapping links cannot pin router CPUs at 100%', 'HIGH', 15, 'Tune `timers throttle spf` and `timers throttle lsa all` with bounded initial/hold/max backoff intervals.'), ('max_lsa_warnings_and_unexpected_type5_spikes_streamed_siem', 'OSPF `MAXLSA` warning/overflow triggers, unexpected Type-5 LSA floods, and sustained SPF-churn events stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export OSPF `OSPF-4-FLOOD_WAR`, `MAXLSA`, and adjacency-flap syslog/gNMI events into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-core-abr-01', 'platform': 'iosxe-xr-nxos-junos-arista-panos-fortios', 'cidr': '203.0.113.171/32', 'max_lsa_limit_and_warning_threshold_enforced_per_ospf_process': True, 'abr_area_filter_list_and_summarization_bound_type3_lsa_blast': True, 'external_type5_redistribution_capped_with_prefix_list_and_tags': True, 'spf_and_lsa_throttle_exponential_backoff_timers_configured': True, 'max_lsa_warnings_and_unexpected_type5_spikes_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ospf-abr-lsa-filter-rfc1765-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ospf_abr_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ospf_abr_lsa_filter_max_lsa_rfc1765_fw_auditor',
        "title": 'Enterprise OSPF ABR Type-3/Type-5 LSA Filtering, Max-LSA Limit & Database-Overflow (RFC 1765) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ospf-abr-lsa-filter-rfc1765-sec/audit")
async def api_audit_fwv107c(request: Request) -> Dict[str, Any]:
    """Run Enterprise OSPF ABR Type-3/Type-5 LSA Filtering, Max-LSA Limit & Database-Overflow (RFC 1765) Guard audit."""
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
