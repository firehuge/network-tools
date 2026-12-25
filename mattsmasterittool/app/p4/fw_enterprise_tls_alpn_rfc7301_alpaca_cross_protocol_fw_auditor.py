"""Enterprise TLS ALPN (RFC 7301) Protocol-Confusion (ALPACA) & SNI-Mismatch Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TLS_ALPN_RFC7301_ALPACA_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7301 (Transport Layer Security Application-Layer Protocol Negotiation - ALPN)', 'ALPACA Cross-Protocol TLS Attack Mitigation (USENIX Security / IETF)', 'RFC 9110 / RFC 9113 (HTTP/2 & HTTPS SNI-to-Host Authority Consistency)', 'NIST SP 800-53 SC-8 / SI-10']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tls_alpn_strict_protocol_matching_enforced_against_alpaca', 'All TLS terminators (HTTPS, IMAPS, SMTPS, FTPS, LDAPS) enforce strict `RFC 7301` `ALPN` protocol matching and abort handshakes (`no_application_protocol` alert 120) on mismatched ALPN offers', 'CRITICAL', 25, 'Enforce strict `RFC 7301` ALPN validation (`no_application_protocol` fatal alert on mismatch) across all TLS services.'), ('wildcard_tls_certs_not_shared_across_https_and_non_http_services', 'Enterprise TLS certificates (especially wildcard `*.example.com` certs) are never reused between public HTTPS apps and non-HTTP TLS services (FTPS/SMTPS/IMAPS) to eliminate ALPACA confusion', 'CRITICAL', 25, 'Issue dedicated per-protocol/per-service SAN certificates instead of sharing wildcard certificates across HTTP and mail/FTP servers.'), ('tls_sni_hostname_strictly_matches_http_host_authority_header', 'Reverse proxies and WAFs reject HTTP/1.1 `Host` or HTTP/2 `:authority` headers that do not match the negotiated TLS `SNI` (`HTTP 421 Misdirected Request`)', 'HIGH', 20, 'Configure reverse proxies to reject SNI-to-Host mismatches with `421 Misdirected Request`.'), ('non_http_tls_services_enforce_strict_command_error_disconnect_cap', 'SMTPS/IMAPS/FTPS edge gateways disconnect immediately after `<= 3` invalid protocol commands so cross-protocol HTTP requests cannot be smuggled into mail/FTP sessions', 'HIGH', 15, 'Set strict invalid-command disconnect thresholds (`<= 3`) on all SMTPS/IMAPS/FTPS perimeter servers.'), ('alpn_mismatch_aborts_and_http_421_sni_conflicts_logged_siem', 'TLS `ALPN` fatal alert 120 aborts and `HTTP 421` SNI-to-Host mismatch blocks stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Export TLS `ALPN` mismatch aborts and `HTTP 421` SNI-conflict events into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-tls-alpn-01', 'platform': 'f5-bigip-envoy-nginx-haproxy-cloudflare-panos-fortios', 'cidr': '203.0.113.323/32', 'tls_alpn_strict_protocol_matching_enforced_against_alpaca': True, 'wildcard_tls_certs_not_shared_across_https_and_non_http_services': True, 'tls_sni_hostname_strictly_matches_http_host_authority_header': True, 'non_http_tls_services_enforce_strict_command_error_disconnect_cap': True, 'alpn_mismatch_aborts_and_http_421_sni_conflicts_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tls-alpn-rfc7301-alpaca-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tls_edge_proxies') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tls_alpn_rfc7301_alpaca_cross_protocol_fw_auditor',
        "title": 'Enterprise TLS ALPN (RFC 7301) Protocol-Confusion (ALPACA) & SNI-Mismatch Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tls-alpn-rfc7301-alpaca-sec/audit")
async def api_audit_fwv122c(request: Request) -> Dict[str, Any]:
    """Run Enterprise TLS ALPN (RFC 7301) Protocol-Confusion (ALPACA) & SNI-Mismatch Guard audit."""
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
