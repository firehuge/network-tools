"""Enterprise HTTP Reverse-Proxy Security-Header Perimeter (Sec-Fetch-*, nosniff, Permissions-Policy) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_HTTP_PROXY_SEC_HEADERS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['W3C Fetch Metadata Request Headers (Sec-Fetch-Site / Sec-Fetch-Mode / Sec-Fetch-Dest)', 'OWASP Secure Headers Project (X-Content-Type-Options, Referrer-Policy, Permissions-Policy)', 'RFC 9110 (HTTP Semantics - Perimeter Proxy Header Hygiene)', 'NIST SP 800-53 SC-7 / SI-10']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('x_content_type_options_nosniff_and_frame_ancestors_enforced_at_edge', "All perimeter reverse proxies and WAFs inject/enforce `X-Content-Type-Options: nosniff` and `Content-Security-Policy: frame-ancestors 'none'|'self'` on every response", 'CRITICAL', 25, 'Enforce `X-Content-Type-Options: nosniff` and CSP `frame-ancestors` globally on all perimeter reverse-proxy VIPs.'), ('fetch_metadata_sec_fetch_site_csrf_guard_active_on_state_changing_routes', 'Edge WAF/proxy policies validate `Sec-Fetch-Site` / `Sec-Fetch-Mode` Fetch Metadata headers on state-changing `POST`/`PUT`/`DELETE` requests to block cross-site CSRF/XS-Leak abuse', 'CRITICAL', 25, 'Enable `Sec-Fetch-Site` Fetch Metadata validation on state-changing endpoints at the edge WAF/reverse proxy.'), ('strict_referrer_policy_and_permissions_policy_enforced_by_default', 'Reverse proxies enforce `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`) and a restrictive `Permissions-Policy` disabling unused camera/mic/geolocation APIs', 'HIGH', 20, 'Set default `Referrer-Policy` and restrictive `Permissions-Policy` headers on all public HTTP VIPs.'), ('backend_server_version_and_x_powered_by_headers_stripped_at_edge', 'Reverse proxies strip internal `Server`, `X-Powered-By`, and `X-AspNet-Version` fingerprinting headers before responses leave the DMZ', 'HIGH', 15, 'Strip internal backend `Server` and `X-Powered-By` response headers at the perimeter reverse proxy.'), ('sec_fetch_csrf_blocks_and_missing_security_header_drift_logged_siem', 'Blocked cross-site `Sec-Fetch-*` requests and synthetic probes detecting missing edge security headers stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Export edge WAF `Sec-Fetch-*` blocks and security-header drift alerts to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-waf-sec-headers-01', 'platform': 'f5-bigip-cloudflare-envoy-nginx-haproxy-aws-waf-azure-fd', 'cidr': '203.0.113.304/32', 'x_content_type_options_nosniff_and_frame_ancestors_enforced_at_edge': True, 'fetch_metadata_sec_fetch_site_csrf_guard_active_on_state_changing_routes': True, 'strict_referrer_policy_and_permissions_policy_enforced_by_default': True, 'backend_server_version_and_x_powered_by_headers_stripped_at_edge': True, 'sec_fetch_csrf_blocks_and_missing_security_header_drift_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for http-proxy-sec-headers-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('reverse_proxy_vips') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_http_reverse_proxy_sec_fetch_nosniff_headers_fw_auditor',
        "title": 'Enterprise HTTP Reverse-Proxy Security-Header Perimeter (Sec-Fetch-*, nosniff, Permissions-Policy) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/http-proxy-sec-headers-sec/audit")
async def api_audit_fwv120d(request: Request) -> Dict[str, Any]:
    """Run Enterprise HTTP Reverse-Proxy Security-Header Perimeter (Sec-Fetch-*, nosniff, Permissions-Policy) Guard audit."""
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
