"""Enterprise ICMPv6 Router-Renumbering (RFC 2894) & Node-Information Query (RFC 4620) Perimeter Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ICMPV6_RENUMBERING_RFC2894_NIQ_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4890 (Recommendations for Filtering ICMPv6 Messages in Firewalls)', 'RFC 2894 (Router Renumbering for IPv6 - ICMPv6 Type 138)', 'RFC 4620 (IPv6 Node Information Queries - ICMPv6 Types 139/140)', 'NIST SP 800-119 (Secure Deployment of IPv6)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('icmpv6_type138_router_renumbering_blocked_at_all_perimeters', 'Perimeter and internal zone firewalls unconditionally drop ICMPv6 Type 138 (Router Renumbering, RFC 2894) per RFC 4890 Section 4.3.5', 'CRITICAL', 25, 'Block ICMPv6 Type 138 (Router Renumbering) inbound and outbound on all IPv6 firewall policies.'), ('icmpv6_type139_140_node_information_queries_dropped', 'Firewalls drop ICMPv6 Types 139 and 140 (IPv6 Node Information Queries/Replies, RFC 4620) to block hostname and address-list reconnaissance', 'CRITICAL', 25, 'Drop ICMPv6 Types 139 and 140 at every perimeter and inter-zone firewall boundary per RFC 4890.'), ('icmpv6_mobile_ipv6_haad_and_prefix_discovery_144_147_filtered', 'Unused Mobile IPv6 ICMPv6 Types 144-147 (Home Agent Address Discovery & Mobile Prefix Solicitation/Advertisement) are blocked at perimeter firewalls', 'HIGH', 20, 'Drop unused ICMPv6 Types 144-147 on enterprise IPv6 firewalls unless Mobile IPv6 is explicitly deployed.'), ('essential_rfc4890_icmpv6_errors_preserved_without_overblocking', 'Essential RFC 4890 ICMPv6 types (Type 1 Dest-Unreach, Type 2 Packet-Too-Big, Type 3 Time-Exceeded, Type 4 Param-Problem) remain permitted and rate-limited', 'HIGH', 15, 'Verify RFC 4890 essential ICMPv6 error types (1, 2, 3, 4) are explicitly allowed while exotic/deprecated types are dropped.'), ('blocked_exotic_icmpv6_recon_types_streamed_to_siem', 'Dropped ICMPv6 Type 138/139/140/144-147 reconnaissance and spoofing attempts stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Log denied non-essential ICMPv6 type hits and forward them to SIEM for IPv6 reconnaissance detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-v6-perimeter-fw-01', 'platform': 'panos-fortios-junos-iosxe-asa-ftd-pfsense', 'cidr': '2001:db8:108::1/128', 'icmpv6_type138_router_renumbering_blocked_at_all_perimeters': True, 'icmpv6_type139_140_node_information_queries_dropped': True, 'icmpv6_mobile_ipv6_haad_and_prefix_discovery_144_147_filtered': True, 'essential_rfc4890_icmpv6_errors_preserved_without_overblocking': True, 'blocked_exotic_icmpv6_recon_types_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for icmpv6-renumbering-rfc2894-niq-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_icmpv6_renumbering_rfc2894_niq_rfc4620_fw_auditor',
        "title": 'Enterprise ICMPv6 Router-Renumbering (RFC 2894) & Node-Information Query (RFC 4620) Perimeter Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/icmpv6-renumbering-rfc2894-niq-sec/audit")
async def api_audit_fwv108d(request: Request) -> Dict[str, Any]:
    """Run Enterprise ICMPv6 Router-Renumbering (RFC 2894) & Node-Information Query (RFC 4620) Perimeter Guard audit."""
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
