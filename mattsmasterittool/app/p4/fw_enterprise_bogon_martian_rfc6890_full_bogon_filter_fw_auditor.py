"""Enterprise IPv4/IPv6 Full-Bogon & Special-Purpose Martian (RFC 6890) Ingress/Egress Perimeter Filter Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BOGON_MARTIAN_RFC6890_FILTER_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6890 (Special-Purpose IP Address Registries)', 'RFC 8190 (Updates to Special-Purpose IP Registries)', 'Team Cymru Fullbogons Best Practices', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rfc6890_ipv4_special_purpose_martians_dropped_inbound_and_outbound', 'Internet perimeter firewalls and border routers drop all RFC 6890 IPv4 special-purpose/martian ranges (RFC 1918, CGNAT, loopback, link-local, documentation, reserved) inbound and outbound', 'CRITICAL', 25, 'Apply RFC 6890 IPv4 martian ingress/egress prefix filters and firewall zone blocks on every internet-facing interface.'), ('rfc6890_ipv6_ula_link_local_and_doc_prefixes_filtered_at_wan', 'IPv6 internet borders block RFC 4193 ULA (`fc00::/7`), link-local (`fe80::/10`), documentation (`2001:db8::/32`), and unallocated IANA IPv6 space', 'CRITICAL', 25, 'Enforce RFC 6890 IPv6 martian and ULA/documentation prefix filters on all external IPv6 eBGP and firewall policies.'), ('automated_full_bogon_feed_refreshed_without_stale_lockout', 'Dynamic unallocated full-bogon feeds (Team Cymru / IANA RIR) refresh automatically with fail-open safety checks so newly allocated RIR blocks are never blackholed', 'HIGH', 20, 'Automate authenticated full-bogon feed updates via EDL/BGP with feed-freshness checks and stale-feed safeguards.'), ('egress_antispoof_prevents_internal_rfc1918_and_ula_leakage', 'Egress perimeter policies verify outbound traffic originates exclusively from authorized organization public CIDR allocations', 'HIGH', 15, 'Configure strict egress source-prefix allowlists matching owned PA/PI public prefixes on all internet exit firewalls.'), ('bogon_martian_drops_and_egress_leak_hits_streamed_to_siem', 'Inbound martian spoof spikes and outbound RFC 1918/ULA egress-leak attempts stream real-time alerts to SIEM', 'MEDIUM', 15, 'Log denied martian/bogon perimeter hits to SIEM to surface misconfigured NAT rules or spoofed DDoS traffic.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-edge-bogon-filter-01', 'platform': 'panos-fortios-iosxr-junos-bogon', 'cidr': '192.0.2.204/32', 'rfc6890_ipv4_special_purpose_martians_dropped_inbound_and_outbound': True, 'rfc6890_ipv6_ula_link_local_and_doc_prefixes_filtered_at_wan': True, 'automated_full_bogon_feed_refreshed_without_stale_lockout': True, 'egress_antispoof_prevents_internal_rfc1918_and_ula_leakage': True, 'bogon_martian_drops_and_egress_leak_hits_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bogon-martian-rfc6890-filter-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('edge_perimeters') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bogon_martian_rfc6890_full_bogon_filter_fw_auditor',
        "title": 'Enterprise IPv4/IPv6 Full-Bogon & Special-Purpose Martian (RFC 6890) Ingress/Egress Perimeter Filter Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bogon-martian-rfc6890-filter-sec/audit")
async def api_audit_fwv101d(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv4/IPv6 Full-Bogon & Special-Purpose Martian (RFC 6890) Ingress/Egress Perimeter Filter Guard audit."""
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
