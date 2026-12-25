"""Enterprise TCP Timestamps / PAWS (RFC 7323) & ECN (RFC 3168) Covert-Flag Normalization Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_PAWS_TIMESTAMPS_RFC7323_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7323 (TCP Extensions for High Performance - PAWS & Window Scale)', 'RFC 3168 (Explicit Congestion Notification ECN)', 'RFC 8961 (Requirements for Time-Based Loss Detection)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tcp_timestamp_zero_and_paws_violations_dropped_or_normalized', 'Perimeter firewalls validate RFC 7323 TCP Timestamp options and drop or normalize invalid TSval=0 / PAWS sequence-wrap anomalies', 'CRITICAL', 25, 'Enable stateful TCP option normalization to reject malformed TSval/TSecr headers and PAWS sequence-wrap injections.'), ('tcp_timestamp_randomization_prevents_host_uptime_fingerprinting', 'TCP timestamp offsets are randomized per-connection on edge proxies/NAT gateways so external scanners cannot fingerprint host uptime', 'CRITICAL', 25, 'Enable per-flow TCP timestamp offset randomization (`tcp-timestamp-offset` / RFC 7323 Appendix A) on external VIPs and NAT edges.'), ('tcp_window_scale_clamped_against_rfc7323_out_of_range_shift', 'TCP Window-Scale shift counts > 14 (invalid per RFC 7323 Section 2.3) are clamped or dropped to block stack-evasion attacks', 'HIGH', 20, 'Configure TCP normalization to clamp or drop SYN packets advertising Window-Scale shift values greater than 14.'), ('reserved_tcp_flags_and_ecn_covert_bits_scrubbed_at_perimeter', 'Reserved TCP header bits and unauthorized ECN CWR/ECE/NS covert-channel flag combinations are cleared or dropped at untrusted boundaries', 'HIGH', 15, 'Enable perimeter TCP flag scrubbing (`clear-reserved-bits` / ECN policy enforcement) to prevent covert signaling and IDS evasion.'), ('tcp_option_normalization_drops_and_paws_rejects_logged_siem', 'TCP PAWS drops, invalid Window-Scale rejections, and reserved-flag scrub events stream telemetry to SIEM', 'MEDIUM', 15, 'Forward firewall TCP normalization drop counters and anomaly logs to SIEM for fingerprinting and evasion alerting.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'perimeter-tcp-norm-01', 'platform': 'panos-fortios-asa-ftd-f5-pfsense', 'cidr': '203.0.113.40/32', 'tcp_timestamp_zero_and_paws_violations_dropped_or_normalized': True, 'tcp_timestamp_randomization_prevents_host_uptime_fingerprinting': True, 'tcp_window_scale_clamped_against_rfc7323_out_of_range_shift': True, 'reserved_tcp_flags_and_ecn_covert_bits_scrubbed_at_perimeter': True, 'tcp_option_normalization_drops_and_paws_rejects_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-paws-timestamps-rfc7323-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tcp_scrubbers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tcp_paws_timestamps_rfc7323_ecn_fw_auditor',
        "title": 'Enterprise TCP Timestamps / PAWS (RFC 7323) & ECN (RFC 3168) Covert-Flag Normalization Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-paws-timestamps-rfc7323-sec/audit")
async def api_audit_fwv103d(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP Timestamps / PAWS (RFC 7323) & ECN (RFC 3168) Covert-Flag Normalization Guard audit."""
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
