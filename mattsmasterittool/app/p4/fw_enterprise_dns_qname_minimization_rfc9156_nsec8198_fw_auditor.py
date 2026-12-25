"""Enterprise DNS QNAME Minimization (RFC 9156) & Aggressive NSEC Caching (RFC 8198) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_QNAME_MIN_RFC9156_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9156 (DNS Query Name Minimisation to Improve Privacy)', 'RFC 8198 (Aggressive Use of DNSSEC-Validated Cache - NSEC/NSEC3)', 'NSA / CISA Protective DNS Resolver Hardening Guidance', 'NIST SP 800-53 SC-20 / SC-21']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('qname_minimization_rfc9156_enabled_on_all_recursive_resolvers', 'All enterprise recursive DNS resolvers enable `RFC 9156` QNAME minimization (`qname-minimization relaxed|strict`) so full internal subdomain labels are never leaked to root/TLD servers', 'CRITICAL', 25, 'Enable `qname-minimization` (`RFC 9156`) on all enterprise recursive DNS resolvers.'), ('aggressive_nsec_nsec3_caching_rfc8198_enabled_against_random_subdomain_dos', 'DNSSEC-validating recursive resolvers enable `RFC 8198` aggressive NSEC/NSEC3 negative caching (`synth-from-dnssec yes;`) to neutralize random-subdomain water-torture DoS floods', 'CRITICAL', 25, 'Enable `RFC 8198` aggressive NSEC/NSEC3 synthesis (`aggressive-nsec: yes` / `synth-from-dnssec yes`) on validating resolvers.'), ('dnssec_validation_active_to_back_rfc8198_cache_synthesis', 'Recursive resolvers enforce DNSSEC validation with current root trust anchors (`RFC 5011` automated rollover) so `RFC 8198` NSEC proofs are cryptographically verified', 'HIGH', 20, 'Enable DNSSEC validation with automated `RFC 5011` root trust-anchor rollover on all recursive resolvers.'), ('outbound_root_tld_recursion_restricted_to_authorized_resolvers', 'Perimeter firewalls restrict outbound UDP/TCP 53 recursion exclusively to hardened enterprise recursive resolvers, blocking direct endpoint DNS egress', 'HIGH', 15, 'Block direct outbound UDP/TCP 53 from endpoint zones and force DNS through hardened enterprise resolvers.'), ('nxdomain_water_torture_spikes_and_servfail_rates_logged_siem', 'High `NXDOMAIN` water-torture rates, `RFC 8198` cache-synthesis hit ratios, and DNSSEC `SERVFAIL` anomalies stream metrics to SIEM/NOC', 'MEDIUM', 15, 'Monitor `NXDOMAIN` spikes, `RFC 8198` synthesis counts, and `SERVFAIL` rates in SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'corp-recursive-dns-01', 'platform': 'unbound-bind9-infoblox-powerdns-knot-resolver', 'cidr': '203.0.113.273/32', 'qname_minimization_rfc9156_enabled_on_all_recursive_resolvers': True, 'aggressive_nsec_nsec3_caching_rfc8198_enabled_against_random_subdomain_dos': True, 'dnssec_validation_active_to_back_rfc8198_cache_synthesis': True, 'outbound_root_tld_recursion_restricted_to_authorized_resolvers': True, 'nxdomain_water_torture_spikes_and_servfail_rates_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-qname-min-rfc9156-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('recursive_resolvers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_qname_minimization_rfc9156_nsec8198_fw_auditor',
        "title": 'Enterprise DNS QNAME Minimization (RFC 9156) & Aggressive NSEC Caching (RFC 8198) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-qname-min-rfc9156-sec/audit")
async def api_audit_fwv117c(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS QNAME Minimization (RFC 9156) & Aggressive NSEC Caching (RFC 8198) Guard audit."""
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
