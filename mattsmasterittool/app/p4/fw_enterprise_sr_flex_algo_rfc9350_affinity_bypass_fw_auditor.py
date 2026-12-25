"""Enterprise Segment Routing Flex-Algo (RFC 9350) FAD Election, Admin-Group Affinity & Security-Plane Bypass Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SR_FLEX_ALGO_RFC9350_AFFINITY_BYPASS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/T11/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9350 (IGP Flex-Algo)', 'RFC 8402 (SR Architecture)', 'RFC 8667 (IS-IS SR)', 'NIST SP 800-53 AC-4']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('igp_crypto_auth_enforced_on_all_flex_algo_fad_flooding', 'IS-IS (RFC 5310 HMAC-SHA256) or OSPFv2/v3 cryptographic auth protects all Flex-Algo Definition (FAD) TLV flooding across the IGP domain', 'CRITICAL', 25, 'Enforce HMAC-SHA256 IGP authentication on every SR-MPLS/SRv6 adjacency so rogue routers cannot win FAD priority election.'), ('fad_priority_pinned_on_hardened_route_reflectors_only', 'Flex-Algo Definition (FAD) advertisement with highest priority is restricted to hardened core/RR nodes; edge nodes run passive-FAD only', 'CRITICAL', 25, 'Pin Flex-Algo FAD origination exclusively to hardened core/RR routers and disable FAD advertising on untrusted edge nodes.'), ('exclude_any_affinity_prevents_unencrypted_or_bypass_links', 'Security-sensitive Flex-Algo slices (128-255) enforce exclude-any administrative-group affinities blocking unencrypted or non-MACsec links', 'HIGH', 20, 'Tag unencrypted/untrusted links with a dedicated admin-group bit and enforce exclude-any in regulated Flex-Algo FADs.'), ('srgb_and_flex_algo_prefix_sid_ranges_collision_free', 'SRGB blocks and per-Flex-Algo Prefix-SID ranges are strictly non-overlapping and filtered at ASBR/ABR boundaries', 'HIGH', 15, 'Audit SRGB consistency and filter unauthorized Flex-Algo Prefix-SID announcements at every IGP area/AS border.'), ('fad_winner_change_and_affinity_drift_siem_alerts', 'Any Flex-Algo FAD winning-router change, metric-type alteration, or link-affinity drift streams immediate alerts to SIEM/NOC', 'MEDIUM', 15, 'Stream IGP Flex-Algo FAD change events to SIEM so unexpected traffic-engineering plane shifts are caught immediately.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-sr-flexalgo-rr-01', 'platform': 'iosxr-junos-eos-sr', 'cidr': '192.0.2.231/32', 'igp_crypto_auth_enforced_on_all_flex_algo_fad_flooding': True, 'fad_priority_pinned_on_hardened_route_reflectors_only': True, 'exclude_any_affinity_prevents_unencrypted_or_bypass_links': True, 'srgb_and_flex_algo_prefix_sid_ranges_collision_free': True, 'fad_winner_change_and_affinity_drift_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for sr-flex-algo-rfc9350-affinity-bypass-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("sr_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_sr_flex_algo_rfc9350_affinity_bypass_fw_auditor",
        "title": "Enterprise Segment Routing Flex-Algo (RFC 9350) FAD Election, Admin-Group Affinity & Security-Plane Bypass Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/sr-flex-algo-rfc9350-affinity-bypass-sec/audit")
async def api_audit_fwv91d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Segment Routing Flex-Algo (RFC 9350) FAD Election, Admin-Group Affinity & Security-Plane Bypass Guard audit."""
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
