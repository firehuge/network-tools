"""Enterprise DNS Rebinding (RFC 1918/ULA Response Filtering), Split-Horizon & NXDOMAIN Flood Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_REBINDING_RFC1918_NXDOMAIN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 1918 (Private Internet Address Space Rebinding Protection)', 'RFC 8020 (NXDOMAIN: There Really Is Nothing Underneath)', 'RFC 8198 (Aggressive Use of DNSSEC-Validated Cache)', 'NIST SP 800-81-2 (Secure Domain Name System Deployment)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('dns_rebinding_protection_blocks_rfc1918_loopback_ula_answers', 'Recursive DNS resolvers and DNS firewalls drop external A/AAAA answers resolving to RFC 1918, loopback (127.0.0.0/8, ::1), link-local, or ULA ranges', 'CRITICAL', 25, 'Enable DNS rebinding protection (`private-address` in Unbound / RPZ / firewall DNS-security) for all external domains.'), ('split_horizon_internal_zones_isolated_from_public_resolvers', 'Internal corporate split-horizon DNS zones (`.internal`, AD domains) never leak to external public resolvers and reject external authoritative queries', 'CRITICAL', 25, 'Enforce split-horizon view ACLs and conditional forwarders so internal names never query or leak to public DNS.'), ('nxdomain_random_subdomain_water_torture_rate_limited', 'DNS Response Rate Limiting (RRL) and per-client NXDOMAIN quotas mitigate random-subdomain (water-torture) resolver exhaustion attacks', 'HIGH', 20, 'Enable DNS RRL and per-client NXDOMAIN rate caps on recursive and authoritative DNS gateways.'), ('aggressive_nsec_rfc8198_and_qname_minimization_rfc9156_enabled', 'Resolvers enable Aggressive NSEC caching (RFC 8198) and QNAME Minimization (RFC 9156) to cut upstream NXDOMAIN storms and metadata leakage', 'HIGH', 15, 'Enable RFC 8198 aggressive NSEC caching and RFC 9156 QNAME minimization on enterprise recursive resolvers.'), ('rebinding_blocks_and_nxdomain_spike_anomalies_logged_siem', 'Blocked DNS rebinding responses, DGA-like NXDOMAIN bursts, and split-horizon leak attempts stream alerts to SIEM', 'MEDIUM', 15, 'Export DNS rebinding drop logs and high-ratio NXDOMAIN client telemetry to SIEM for DGA/C2 and SSRF detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'recursive-dns-fw-01', 'platform': 'panos-fortios-infoblox-unbound-bind-pfsense', 'cidr': '192.0.2.144/32', 'dns_rebinding_protection_blocks_rfc1918_loopback_ula_answers': True, 'split_horizon_internal_zones_isolated_from_public_resolvers': True, 'nxdomain_random_subdomain_water_torture_rate_limited': True, 'aggressive_nsec_rfc8198_and_qname_minimization_rfc9156_enabled': True, 'rebinding_blocks_and_nxdomain_spike_anomalies_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-rebinding-rfc1918-nxdomain-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('dns_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_rebinding_rfc1918_nxdomain_guard_fw_auditor',
        "title": 'Enterprise DNS Rebinding (RFC 1918/ULA Response Filtering), Split-Horizon & NXDOMAIN Flood Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-rebinding-rfc1918-nxdomain-sec/audit")
async def api_audit_fwv104d(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS Rebinding (RFC 1918/ULA Response Filtering), Split-Horizon & NXDOMAIN Flood Guard audit."""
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
