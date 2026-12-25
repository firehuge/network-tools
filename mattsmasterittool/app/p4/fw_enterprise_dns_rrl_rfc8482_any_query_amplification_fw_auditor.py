"""Enterprise DNS Response Rate Limiting (RRL) & ANY Query (RFC 8482) Amplification Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_RRL_RFC8482_ANY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8482 (Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY)', 'ISC BIND / DNS Response Rate Limiting (RRL) BCP', 'RFC 5358 (Preventing Use of Recursive Nameservers in Reflector Attacks)', 'NIST SP 800-53 SC-5 / SC-20']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('dns_rrl_responses_per_second_and_slip_ratio_enforced', 'All public-facing authoritative DNS servers enforce Response Rate Limiting (`RRL`: `responses-per-second` <= 10-20, `slip 2` TCP-fallback truncation)', 'CRITICAL', 25, 'Enable DNS `rate-limit { responses-per-second 10; slip 2; };` on all public authoritative DNS servers.'), ('rfc8482_minimal_any_hinfo_response_enabled_on_authoritative_dns', 'Authoritative DNS servers implement `RFC 8482` minimal `ANY` (`QTYPE=255`) responses (`HINFO "RFC8482"` or single RRset) instead of returning full zone amplification payloads', 'CRITICAL', 25, 'Enable `RFC 8482` minimal `ANY` responses (`minimal-any yes;`) on all authoritative DNS servers and ADCs.'), ('open_recursion_disabled_on_all_external_facing_dns_listeners', 'Public authoritative DNS listeners disable recursion (`recursion no;` / `RFC 5358`) so external spoofed UDP/53 queries cannot weaponize internal resolvers', 'HIGH', 20, 'Disable open DNS recursion on all externally reachable DNS views and separate recursive resolvers from authoritative servers.'), ('dns_udp_response_amplification_ratio_and_tc_tcp_fallback_tested', 'Edge DDoS/firewall DNS profiles cap UDP/53 response amplification ratios and allow legitimate `TC=1` truncated clients to retry over TCP/53', 'HIGH', 15, 'Verify perimeter firewalls allow TCP/53 fallback for `TC=1` responses while enforcing UDP/53 RRL caps.'), ('rrl_drop_slip_spikes_and_any_floods_streamed_siem', 'DNS `RRL` drop/slip spikes and high-volume `QTYPE=ANY` reflection bursts stream real-time telemetry to SIEM/SOC', 'MEDIUM', 15, 'Export DNS `RRL` drop/slip and `ANY`-query rate metrics to SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-auth-dns-01', 'platform': 'bind9-infoblox-f5-gtm-nsd-knot-cloudflare-route53', 'cidr': '198.51.100.272/32', 'dns_rrl_responses_per_second_and_slip_ratio_enforced': True, 'rfc8482_minimal_any_hinfo_response_enabled_on_authoritative_dns': True, 'open_recursion_disabled_on_all_external_facing_dns_listeners': True, 'dns_udp_response_amplification_ratio_and_tc_tcp_fallback_tested': True, 'rrl_drop_slip_spikes_and_any_floods_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-rrl-rfc8482-any-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('authoritative_dns_edges') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_rrl_rfc8482_any_query_amplification_fw_auditor',
        "title": 'Enterprise DNS Response Rate Limiting (RRL) & ANY Query (RFC 8482) Amplification Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-rrl-rfc8482-any-sec/audit")
async def api_audit_fwv117b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS Response Rate Limiting (RRL) & ANY Query (RFC 8482) Amplification Guard audit."""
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
