"""Enterprise BGP AS-Path Prepending Hygiene & Excessive-Prepend Hijack-Exposure Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_AS_PATH_PREPENDING_HYGIENE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IETF GROW AS-Path Prepending Operational Guidance (draft-ietf-grow-as-path-prepending)', 'RFC 7908 / MANRS Routing Security Hygiene', 'RFC 4271 (BGP-4 AS_PATH Attribute Bounds)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('outbound_as_path_prepend_capped_at_5_or_fewer_self_asns', 'Outbound eBGP traffic-engineering policies cap self-ASN prepending at <= 5 repetitions (never 10-50x) to prevent global hijack exposure and router FIB bloat', 'CRITICAL', 25, 'Cap outbound eBGP AS-Path prepending at <= 3-5 repetitions and prefer ISP TE communities or RPKI-valid more-specifics where needed.'), ('inbound_excessive_as_path_length_limit_enforced_max_as_limit', 'Inbound eBGP policies enforce `bgp maxas-limit` (<= 50-75 ASNs) to drop malformed, excessively prepended, or memory-exhausting AS_PATH updates', 'CRITICAL', 25, 'Configure `bgp maxas-limit` (e.g., 50 or 75) on all Internet-facing eBGP peering sessions.'), ('foreign_asn_prepending_prohibited_only_own_asn_prepended', "Outbound route-maps strictly prepend only the organization's own ASN (never third-party ASNs) so RPKI ASPA and loop-detection remain intact", 'HIGH', 20, 'Audit all outbound BGP route-maps to ensure only the local organization ASN is ever prepended.'), ('upstream_te_communities_used_instead_of_extreme_prepending', 'Backup ISP traffic engineering uses upstream provider `LOCAL_PREF` / `NO_EXPORT` TE communities rather than >5x AS-Path prepending', 'HIGH', 15, 'Use ISP-documented backup/lower-local-pref BGP communities instead of extreme AS-Path prepending.'), ('maxas_limit_drops_and_prepend_drift_streamed_to_siem', 'Inbound `maxas-limit` drops and unexpected outbound prepend length drifts stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export `maxas-limit` rejection counters and BGP route-map prepend-policy audits into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-bgp-prepend-01', 'platform': 'iosxe-xr-junos-arista-frr-bird-panos', 'cidr': '192.0.2.211/32', 'outbound_as_path_prepend_capped_at_5_or_fewer_self_asns': True, 'inbound_excessive_as_path_length_limit_enforced_max_as_limit': True, 'foreign_asn_prepending_prohibited_only_own_asn_prepended': True, 'upstream_te_communities_used_instead_of_extreme_prepending': True, 'maxas_limit_drops_and_prepend_drift_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-as-path-prepending-hygiene-sec."""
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
        "module": 'fw_enterprise_bgp_as_path_prepending_hygiene_cap_fw_auditor',
        "title": 'Enterprise BGP AS-Path Prepending Hygiene & Excessive-Prepend Hijack-Exposure Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-as-path-prepending-hygiene-sec/audit")
async def api_audit_fwv111a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP AS-Path Prepending Hygiene & Excessive-Prepend Hijack-Exposure Guard audit."""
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
