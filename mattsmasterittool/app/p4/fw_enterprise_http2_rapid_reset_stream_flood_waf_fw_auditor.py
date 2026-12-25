"""Enterprise HTTP/2 Rapid-Reset (RFC 9113 / CVE-2023-44487) & Stream-Concurrency WAF Flood Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_HTTP2_RAPID_RESET_STREAM_FLOOD_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9113 (HTTP/2 - SETTINGS_MAX_CONCURRENT_STREAMS & RST_STREAM)', 'CVE-2023-44487 (HTTP/2 Rapid Reset DDoS Mitigation)', 'CISA / NIST HTTP/2 Edge Proxy Hardening Guidance', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('http2_rst_stream_rate_limit_and_goaway_teardown_enforced', 'Edge proxies, ADCs, and WAFs enforce per-connection `RST_STREAM` rate limits and immediately send `GOAWAY` + TCP close on rapid-reset abuse (CVE-2023-44487)', 'CRITICAL', 25, 'Patch HTTP/2 stacks and enable strict `RST_STREAM` frame-rate limits with automatic `GOAWAY` connection teardown.'), ('max_concurrent_streams_bounded_to_100_or_lower_per_conn', 'HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` is capped (<= 100) on external VIPs to bound per-connection backend fan-out', 'CRITICAL', 25, 'Set `SETTINGS_MAX_CONCURRENT_STREAMS` <= 100 on all Internet-facing HTTP/2 reverse proxies and ADCs.'), ('http2_continuation_flood_and_hpack_header_list_size_capped', '`SETTINGS_MAX_HEADER_LIST_SIZE` and `CONTINUATION` frame counts are strictly capped to block HTTP/2 CONTINUATION-flood (CVE-2024-27316) CPU exhaustion', 'HIGH', 20, 'Cap `SETTINGS_MAX_HEADER_LIST_SIZE` (<= 16-32 KB) and maximum `CONTINUATION` frames per header block.'), ('http2_ping_and_settings_control_frame_flood_limits_active', 'Control-frame (`PING`, `SETTINGS`, `WINDOW_UPDATE`, empty `DATA`) flood protection limits are enabled per connection', 'HIGH', 15, 'Enable HTTP/2 control-frame flood protection (`keepalive_requests`, `PING`/`SETTINGS` frame caps) on all edge listeners.'), ('rapid_reset_goaway_and_stream_abuse_events_streamed_siem', 'HTTP/2 `ENHANCE_YOUR_CALM` `GOAWAY` terminations and rapid-reset source IPs stream alerts to SIEM/WAF blocklists', 'MEDIUM', 15, 'Stream HTTP/2 `ENHANCE_YOUR_CALM` / `RST_STREAM` flood logs into SIEM and automated edge rate-limiters.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-waf-http2-01', 'platform': 'f5-nginx-envoy-haproxy-panos-fortiweb-cloudflare', 'cidr': '192.0.2.191/32', 'http2_rst_stream_rate_limit_and_goaway_teardown_enforced': True, 'max_concurrent_streams_bounded_to_100_or_lower_per_conn': True, 'http2_continuation_flood_and_hpack_header_list_size_capped': True, 'http2_ping_and_settings_control_frame_flood_limits_active': True, 'rapid_reset_goaway_and_stream_abuse_events_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for http2-rapid-reset-stream-flood-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('http2_vips') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_http2_rapid_reset_stream_flood_waf_fw_auditor',
        "title": 'Enterprise HTTP/2 Rapid-Reset (RFC 9113 / CVE-2023-44487) & Stream-Concurrency WAF Flood Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/http2-rapid-reset-stream-flood-sec/audit")
async def api_audit_fwv109a(request: Request) -> Dict[str, Any]:
    """Run Enterprise HTTP/2 Rapid-Reset (RFC 9113 / CVE-2023-44487) & Stream-Concurrency WAF Flood Guard audit."""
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
