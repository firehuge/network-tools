"""Enterprise TCP SYN-Cookies (RFC 4987), SACK-Panic / Low-MSS Exhaustion & TCP-Reset Spoofing Perimeter Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_SYN_COOKIE_RFC4987_SACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4987 (TCP SYN Flooding Defenses)', 'RFC 5961 (Blind TCP In-Window Mitigation)', 'RFC 2018 (TCP SACK)', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('hardware_syn_cookies_or_syn_proxy_enabled_on_untrusted_zones', 'Perimeter firewalls and ADCs enforce RFC 4987 SYN-Cookies / SYN-Proxy thresholds on all internet-facing VIPs and security zones', 'CRITICAL', 25, 'Enable zone-protection SYN-Cookie / SYN-Proxy thresholds on every internet-facing firewall interface and load-balancer VIP.'), ('low_mss_and_sack_panic_fragmentation_floods_dropped', 'Perimeter TCP scrubbers drop suspiciously low TCP MSS (< 536 bytes) and excessive SACK-block reassembly attacks to prevent kernel/state exhaustion', 'CRITICAL', 25, 'Configure minimum TCP MSS enforcement (>= 536 bytes) and SACK anomaly scrubbing on edge firewalls and Linux/BSD gateways.'), ('rfc5961_strict_seq_validation_and_challenge_ack_enforced', 'TCP stacks enforce RFC 5961 exact-sequence RST/SYN validation and rate-limited Challenge-ACKs to defeat blind off-path connection resets', 'HIGH', 20, 'Enable RFC 5961 strict TCP sequence checking and Challenge-ACK rate limiting on border firewalls and critical gateways.'), ('half_open_and_idle_tcp_session_timeouts_bounded_per_source', 'Per-source-IP concurrent half-open connection caps and bounded SYN-RECV / FIN-WAIT timeouts prevent state-table starvation', 'HIGH', 15, 'Apply per-source SYN-rate policers and aggressive incomplete-handshake timeouts on internet-facing firewall policies.'), ('syn_flood_activations_and_tcp_scrub_drops_logged_to_siem', 'SYN-Cookie activation events, low-MSS drops, and RFC 5961 RST anomalies stream real-time DDoS alerts to SIEM', 'MEDIUM', 15, 'Export SYN-Cookie activation counters and TCP anomaly drop telemetry into SIEM for automated DDoS escalation.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'inet-edge-tcp-scrubber-01', 'platform': 'panos-fortios-f5-bigip-tcp', 'cidr': '198.51.100.231/32', 'hardware_syn_cookies_or_syn_proxy_enabled_on_untrusted_zones': True, 'low_mss_and_sack_panic_fragmentation_floods_dropped': True, 'rfc5961_strict_seq_validation_and_challenge_ack_enforced': True, 'half_open_and_idle_tcp_session_timeouts_bounded_per_source': True, 'syn_flood_activations_and_tcp_scrub_drops_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-syn-cookie-rfc4987-sack-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('perimeter_stacks') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tcp_syn_cookie_rfc4987_sack_panic_fw_auditor',
        "title": 'Enterprise TCP SYN-Cookies (RFC 4987), SACK-Panic / Low-MSS Exhaustion & TCP-Reset Spoofing Perimeter Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-syn-cookie-rfc4987-sack-sec/audit")
async def api_audit_fwv98b(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP SYN-Cookies (RFC 4987), SACK-Panic / Low-MSS Exhaustion & TCP-Reset Spoofing Perimeter Guard audit."""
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
