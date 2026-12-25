"""Enterprise BGP Large Communities (RFC 8092) & Inbound Community-Scrubbing Policy-Signaling Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_LARGE_COMMUNITIES_RFC8092_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8092 (BGP Large Communities Attribute)', 'RFC 8195 (Use of BGP Large Communities)', 'RFC 7454 (BGP Operations and Security Section 11)', 'NIST SP 800-189 (Resilient Interdomain Traffic Exchange)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('inbound_ebgp_strips_internal_local_asn_large_communities', "Inbound eBGP policies strip all Large Communities matching the organization's own Global-Administrator ASN so external peers cannot trigger internal actions", 'CRITICAL', 25, 'Add an inbound eBGP community-delete rule stripping `LOCAL_ASN:*:*` standard and Large Communities on every external session.'), ('unauthorized_blackhole_and_prepends_blocked_from_untrusted_peers', 'Signaling communities for RTBH blackholing, Local-Pref override, and AS-path prepending are accepted only from authorized customer/scrubbing peers', 'CRITICAL', 25, 'Restrict RTBH and Local-Pref signaling communities to explicitly allowlisted customer prefix-sets and authenticated scrubbing partners.'), ('well_known_no_export_and_graceful_shutdown_honored_correctly', 'Well-known communities (`NO_EXPORT`, `NO_ADVERTISE`, `GRACEFUL_SHUTDOWN` RFC 8326) are enforced consistently without accidental leak to transit peers', 'HIGH', 20, 'Verify outbound eBGP policies honor `NO_EXPORT` and RFC 8326 `GRACEFUL_SHUTDOWN` across all edge routers.'), ('max_community_count_bounded_to_prevent_update_bloat_dos', 'Inbound BGP UPDATEs enforce a maximum standard/large community count limit so malformed peers cannot trigger memory/CPU exhaustion', 'HIGH', 15, 'Configure inbound BGP community-count limits (e.g., <= 100 communities per prefix) on all eBGP transit and IXP sessions.'), ('stripped_spoofed_community_events_streamed_to_siem', 'Inbound spoofed internal-ASN community matches and community-limit drops stream telemetry alerts to SIEM/NOC', 'MEDIUM', 15, 'Log and export BGP community-scrubbing hits and unexpected RTBH signaling attempts to SIEM for peering anomaly detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'peering-edge-bgp-01', 'platform': 'iosxe-xr-junos-arista-frr-panos', 'cidr': '192.0.2.104/32', 'inbound_ebgp_strips_internal_local_asn_large_communities': True, 'unauthorized_blackhole_and_prepends_blocked_from_untrusted_peers': True, 'well_known_no_export_and_graceful_shutdown_honored_correctly': True, 'max_community_count_bounded_to_prevent_update_bloat_dos': True, 'stripped_spoofed_community_events_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-large-communities-rfc8092-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_community_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_large_communities_rfc8092_strip_fw_auditor',
        "title": 'Enterprise BGP Large Communities (RFC 8092) & Inbound Community-Scrubbing Policy-Signaling Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-large-communities-rfc8092-sec/audit")
async def api_audit_fwv104a(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP Large Communities (RFC 8092) & Inbound Community-Scrubbing Policy-Signaling Guard audit."""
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
