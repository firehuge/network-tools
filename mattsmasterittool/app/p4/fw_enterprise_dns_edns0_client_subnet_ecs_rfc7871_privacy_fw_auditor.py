"""Enterprise DNS EDNS0 Client-Subnet (ECS, RFC 7871) Privacy & Split-Horizon Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_ECS_RFC7871_PRIVACY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7871 (Client Subnet in DNS Queries - EDNS0 Option Code 8)', 'RFC 9156 / Privacy-Preserving Recursive DNS Best Practices', 'NSA / CISA Enterprise Protective DNS Privacy Guidance', 'NIST SP 800-53 SC-7 / SC-20']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('rfc1918_and_ula_private_subnets_never_forwarded_in_edns0_ecs', 'Enterprise recursive resolvers and DNS forwarders strip or never attach internal RFC 1918 / IPv6 ULA client subnets in outbound `EDNS0` `ECS` (`Option 8`, RFC 7871) queries', 'CRITICAL', 25, 'Configure DNS resolvers to strip internal RFC 1918/ULA prefixes from outbound `EDNS0` `ECS` options.'), ('outbound_ecs_truncated_to_24_ipv4_or_56_ipv6_and_allowlisted_only', 'Where `ECS` is enabled for geo-DNS CDN optimization, resolvers send `ECS` strictly to allowlisted CDN authorities with prefix length capped at `/24` IPv4 or `/56` IPv6', 'CRITICAL', 25, 'Restrict outbound `ECS` strictly to allowlisted geo-DNS domains and cap prefix length to `/24` (IPv4) and `/56` (IPv6).'), ('untrusted_external_ecs_options_stripped_on_internal_resolvers', 'Internal authoritative/recursive DNS views ignore or strip spoofed `ECS` options from untrusted clients to prevent cache-partitioning DoS and split-horizon view bypass', 'HIGH', 20, 'Disable accepting `ECS` from untrusted client subnets on internal DNS resolvers and views.'), ('firewall_dns_inspection_validates_ecs_option_bounds_rfc7871', 'Perimeter firewall DNS inspection validates `EDNS0` Option 8 family/prefix-length bounds to drop malformed `ECS` parser-crash payloads', 'HIGH', 15, 'Enable strict `EDNS0` option-length validation on firewall DNS-Security profiles.'), ('private_subnet_ecs_leak_and_ecs_cache_exhaustion_alerted_siem', 'Detected private-IP `ECS` leakage attempts and `ECS` cache-entry exhaustion spikes stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Monitor DNS resolver `ECS` cache size and alert on any outbound private-subnet `ECS` option.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-dns-ecs-01', 'platform': 'unbound-bind9-infoblox-f5-gtm-panos-fortios', 'cidr': '198.51.100.282/32', 'rfc1918_and_ula_private_subnets_never_forwarded_in_edns0_ecs': True, 'outbound_ecs_truncated_to_24_ipv4_or_56_ipv6_and_allowlisted_only': True, 'untrusted_external_ecs_options_stripped_on_internal_resolvers': True, 'firewall_dns_inspection_validates_ecs_option_bounds_rfc7871': True, 'private_subnet_ecs_leak_and_ecs_cache_exhaustion_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-ecs-rfc7871-privacy-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('enterprise_dns_resolvers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_edns0_client_subnet_ecs_rfc7871_privacy_fw_auditor',
        "title": 'Enterprise DNS EDNS0 Client-Subnet (ECS, RFC 7871) Privacy & Split-Horizon Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-ecs-rfc7871-privacy-sec/audit")
async def api_audit_fwv118b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS EDNS0 Client-Subnet (ECS, RFC 7871) Privacy & Split-Horizon Guard audit."""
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
