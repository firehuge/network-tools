"""Enterprise BGP allowas-in & as-override (RFC 4364) Multi-Homed CE Routing-Loop & Cost-Community Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_ALLOWAS_IN_AS_OVERRIDE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4364 (BGP/MPLS IP VPNs)', 'RFC 4271 (BGP AS_PATH Loop Detection)', 'RFC 4360 (BGP Extended Communities / SoO)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('allowas_in_strictly_bounded_to_1_and_paired_with_soo_community', 'Any BGP neighbor using `allowas-in` caps occurrence count to `1` and enforces RFC 4360 Site-of-Origin (SoO) extended-community loop prevention', 'CRITICAL', 25, 'Cap `allowas-in 1` and attach matching Site-of-Origin (SoO) extended communities on every dual-homed CE/PE link.'), ('as_override_restricted_to_explicit_hub_spoke_or_soo_protected_ces', 'PE `as-override` is applied only on verified single-homed or SoO-protected CE VPN sites so dual-homed sites cannot bounce prefixes back into the MPLS core', 'CRITICAL', 25, 'Audit every `as-override` PE neighbor and enforce Site-of-Origin (SoO) filters on all multi-homed enterprise sites.'), ('internet_ebgp_peers_strictly_prohibit_allowas_in_and_as_override', 'Public internet eBGP sessions never enable `allowas-in` or `as-override`, preserving native RFC 4271 AS_PATH loop detection', 'HIGH', 20, 'Remove `allowas-in` and `as-override` from every public internet eBGP peer-group.'), ('inbound_prefix_list_blocks_own_local_site_prefixes_from_reentry', 'Multi-homed CE routers explicitly deny their own locally originated site prefixes on inbound WAN eBGP prefix-lists as defense-in-depth', 'HIGH', 15, 'Add explicit deny rules for local site CIDRs at the top of inbound WAN eBGP prefix-lists on every dual-homed CE.'), ('soo_loop_drops_and_as_path_churn_alerts_streamed_to_siem', 'SoO loop-prevention drops, unexpected self-ASN prefix reflections, and rapid BGP path-churn events stream alerts to SIEM/BMP', 'MEDIUM', 15, 'Forward SoO route-rejection logs and BMP AS_PATH loop-anomaly alerts into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-mpls-ce-soo-guard-01', 'platform': 'iosxe-iosxr-junos-panos-bgp', 'cidr': '192.0.2.217/32', 'allowas_in_strictly_bounded_to_1_and_paired_with_soo_community': True, 'as_override_restricted_to_explicit_hub_spoke_or_soo_protected_ces': True, 'internet_ebgp_peers_strictly_prohibit_allowas_in_and_as_override': True, 'inbound_prefix_list_blocks_own_local_site_prefixes_from_reentry': True, 'soo_loop_drops_and_as_path_churn_alerts_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-allowas-in-as-override-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('mpls_ce_peers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_allowas_in_as_override_loop_guard_fw_auditor',
        "title": 'Enterprise BGP allowas-in & as-override (RFC 4364) Multi-Homed CE Routing-Loop & Cost-Community Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-allowas-in-as-override-sec/audit")
async def api_audit_fwv102d(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP allowas-in & as-override (RFC 4364) Multi-Homed CE Routing-Loop & Cost-Community Guard audit."""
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
