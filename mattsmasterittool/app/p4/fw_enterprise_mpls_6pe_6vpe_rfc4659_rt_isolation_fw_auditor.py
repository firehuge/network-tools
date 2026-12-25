"""Enterprise MPLS 6PE (RFC 4798) & 6VPE (RFC 4659) IPv6-over-MPLS Explicit-Null, RT-Filter & Edge Label-Leak Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MPLS_6PE_6VPE_RFC4659_RT_ISOLATION_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4798 (6PE)', 'RFC 4659 (6VPE)', 'RFC 5920 (MPLS Sec)', 'NIST SP 800-119']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv6_explicit_null_label_2_and_vpnv6_isolation_enforced', '6PE/6VPE PE routers preserve IPv6 Explicit-Null (Label 2) or per-VRF VPNv6 labels and never leak global IPv6 routes into tenant 6VPE VRFs', 'CRITICAL', 25, 'Separate global 6PE (SAFI 4) from tenant 6VPE (SAFI 128) routing tables and enforce strict Route-Target export/import filters.'), ('pe_ce_ipv6_unicast_rpf_and_prefix_limit_active', 'All 6PE/6VPE PE-CE interfaces enforce strict IPv6 uRPF, bogon/ULA/link-local prefix filtering, and per-CE max-prefix limits', 'CRITICAL', 25, 'Apply IPv6 uRPF and explicit inbound prefix-lists on every 6PE/6VPE CE peering to block spoofed IPv6 transit.'), ('ipv4_mapped_ipv6_nexthop_validation_and_iacl_enforced', 'MP-BGP ::ffff:IPv4 next-hops resolve strictly to verified PE loopbacks protected by infrastructure ACLs against external IPv6 packets', 'HIGH', 20, 'Filter IPv4-mapped IPv6 addresses (::ffff:0:0/96) at all external CE/internet borders and protect PE loopbacks with iACLs.'), ('ipv6_extension_header_and_rh0_filtered_at_6pe_edge', '6PE/6VPE edge interfaces drop deprecated IPv6 Routing Header Type 0 (RH0) and oversized extension-header chains before MPLS imposition', 'HIGH', 15, 'Enforce hardware IPv6 extension-header filtering at PE ingress so fragmented or RH0 packets cannot bypass edge ACLs.'), ('6vpe_rt_leak_and_ipv6_label_error_siem_alerts', 'Unauthorized 6VPE Route-Target imports, CE max-prefix breaches, and IPv4-mapped address drops stream alerts to central SIEM', 'MEDIUM', 15, 'Export 6PE/6VPE BGP policy drops and IPv6 edge ACL violations into SIEM for dual-stack MPLS visibility.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-6vpe-pe-01', 'platform': 'iosxr-junos-eos-6vpe', 'cidr': '2001:db8:93::/48', 'ipv6_explicit_null_label_2_and_vpnv6_isolation_enforced': True, 'pe_ce_ipv6_unicast_rpf_and_prefix_limit_active': True, 'ipv4_mapped_ipv6_nexthop_validation_and_iacl_enforced': True, 'ipv6_extension_header_and_rh0_filtered_at_6pe_edge': True, '6vpe_rt_leak_and_ipv6_label_error_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mpls-6pe-6vpe-rfc4659-rt-isolation-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("pe_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_mpls_6pe_6vpe_rfc4659_rt_isolation_fw_auditor",
        "title": "Enterprise MPLS 6PE (RFC 4798) & 6VPE (RFC 4659) IPv6-over-MPLS Explicit-Null, RT-Filter & Edge Label-Leak Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mpls-6pe-6vpe-rfc4659-rt-isolation-sec/audit")
async def api_audit_fwv93d(request: Request) -> Dict[str, Any]:
    """Run Enterprise MPLS 6PE (RFC 4798) & 6VPE (RFC 4659) IPv6-over-MPLS Explicit-Null, RT-Filter & Edge Label-Leak Guard audit."""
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
