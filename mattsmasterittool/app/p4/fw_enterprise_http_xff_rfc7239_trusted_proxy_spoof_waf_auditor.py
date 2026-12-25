"""Enterprise Reverse-Proxy X-Forwarded-For / Forwarded (RFC 7239) IP-Spoofing Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_HTTP_XFF_RFC7239_PROXY_SPOOF_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7239 (Forwarded HTTP Extension)', 'OWASP Improper Client-IP Trust & X-Forwarded-For Spoofing Prevention', 'CISA / NIST Edge Reverse-Proxy & WAF Hardening Guidance', 'NIST SP 800-53 AU-3 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('edge_proxies_strip_untrusted_client_xff_and_forwarded_headers', 'Internet-facing edge proxies/WAFs strip or overwrite untrusted incoming `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, and `Forwarded` headers before appending the true TCP peer IP', 'CRITICAL', 25, 'Configure Internet-facing proxies to overwrite incoming `X-Forwarded-For`/`X-Real-IP`/`Forwarded` headers with the actual TCP client IP.'), ('downstream_apps_trust_xff_strictly_from_explicit_proxy_cidrs', 'Internal ADCs and application servers parse `X-Forwarded-For` / `Forwarded` solely from explicitly pinned edge-proxy CIDRs (never trusting `0.0.0.0/0` or rightmost-unverified hops)', 'CRITICAL', 25, 'Configure `set_real_ip_from` / trusted-proxy CIDRs strictly to verified edge WAF/ADC subnets and use rightmost-untrusted hop extraction.'), ('rate_limiters_and_ip_allowlists_never_bypassable_via_forged_xff', 'WAF rate-limiting, GeoIP blocking, and admin-portal IP allowlists evaluate verified edge-appended client IPs so forged `X-Forwarded-For: 127.0.0.1` headers cannot bypass access controls', 'HIGH', 20, 'Verify WAF rate-limiters and admin allowlists key on edge-verified client IPs rather than raw client-supplied `X-Forwarded-For` headers.'), ('direct_to_origin_bypass_blocked_via_mtls_or_edge_cidr_acls', 'Origin firewalls block direct Internet access to backend web tiers using CDN/WAF egress CIDR ACLs or Authenticated Origin Pulls (mTLS) so attackers cannot bypass edge header stripping', 'HIGH', 15, 'Enforce Authenticated Origin Pulls (mTLS) and origin firewall ACLs permitting HTTPS solely from edge WAF/CDN egress CIDRs.'), ('spoofed_xff_private_ip_injections_and_origin_bypass_logged_siem', 'Requests arriving from the Internet with forged `127.0.0.1`/RFC-1918 `X-Forwarded-For` headers or direct-to-origin firewall blocks stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Log forged external `X-Forwarded-For` header injections and direct-to-origin firewall denials into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-waf-xff-01', 'platform': 'f5-nginx-envoy-haproxy-cloudflare-aws-alb-fortiweb', 'cidr': '192.0.2.254/32', 'edge_proxies_strip_untrusted_client_xff_and_forwarded_headers': True, 'downstream_apps_trust_xff_strictly_from_explicit_proxy_cidrs': True, 'rate_limiters_and_ip_allowlists_never_bypassable_via_forged_xff': True, 'direct_to_origin_bypass_blocked_via_mtls_or_edge_cidr_acls': True, 'spoofed_xff_private_ip_injections_and_origin_bypass_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for http-xff-rfc7239-proxy-spoof-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('reverse_proxies') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_http_xff_rfc7239_trusted_proxy_spoof_waf_auditor',
        "title": 'Enterprise Reverse-Proxy X-Forwarded-For / Forwarded (RFC 7239) IP-Spoofing Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/http-xff-rfc7239-proxy-spoof-sec/audit")
async def api_audit_fwv115d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Reverse-Proxy X-Forwarded-For / Forwarded (RFC 7239) IP-Spoofing Guard audit."""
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
