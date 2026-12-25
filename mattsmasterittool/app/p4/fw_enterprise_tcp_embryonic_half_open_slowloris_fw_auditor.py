"""Enterprise TCP Embryonic / Half-Open Connection Caps, Slowloris Idle-Timeout & Zone-Flood Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_EMBRYONIC_HALF_OPEN_SLOWLORIS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4987 (TCP SYN Flooding Attacks and Common Mitigations)', 'RFC 5405 / RFC 8085 (UDP/TCP Unicast State-Table Protection)', 'OWASP Application-Layer Slow-HTTP DoS Mitigation', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('per_vip_and_per_source_embryonic_half_open_limits_enforced', 'Perimeter firewalls and ADCs enforce per-destination VIP and per-source IP TCP embryonic (half-open) connection limits to protect session tables', 'CRITICAL', 25, 'Configure per-source and per-VIP `embryonic-conn-max` / DoS Protection profiles on all Internet-facing firewall zones.'), ('strict_tcp_half_open_and_unverified_session_timeouts_tuned', 'Half-open TCP handshake timeouts (<= 10-15s) and half-closed FIN/RST cleanup timers are tightly bounded to reclaim state quickly under attack', 'CRITICAL', 25, 'Tighten firewall `tcp-half-open` (<= 15s) and `tcp-half-closed` (<= 60s) session timers on untrusted edge zones.'), ('slowloris_http_header_timeout_and_min_data_rate_enforced', 'Reverse proxies, WAFs, and L7 firewalls enforce strict HTTP header-completion timeouts (<= 10-15s) and minimum payload read rates against Slowloris/SlowPOST', 'HIGH', 20, 'Enable HTTP header-timeout (<= 15s) and minimum request-body byte-rate thresholds on all public web VIPs/WAFs.'), ('aggressive_session_table_aging_triggers_above_75pct_capacity', 'Firewalls enable automatic aggressive session aging (RED/early-eviction) when global or per-zone state-table utilization exceeds 75%', 'HIGH', 15, 'Configure zone-protection aggressive-aging high/low watermarks so state-table pressure evicts idle flows before dropping new legitimate traffic.'), ('embryonic_limit_drops_and_state_table_pressure_alerted_siem', 'Embryonic connection drops, Slowloris resets, and firewall session-table > 70% utilization alerts stream to SIEM/SOC', 'MEDIUM', 15, 'Stream DoS-profile embryonic drop counters and firewall session-table utilization telemetry to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dmz-perimeter-fw-01', 'platform': 'panos-fortios-asa-ftd-f5-junos-pfsense', 'cidr': '192.0.2.174/32', 'per_vip_and_per_source_embryonic_half_open_limits_enforced': True, 'strict_tcp_half_open_and_unverified_session_timeouts_tuned': True, 'slowloris_http_header_timeout_and_min_data_rate_enforced': True, 'aggressive_session_table_aging_triggers_above_75pct_capacity': True, 'embryonic_limit_drops_and_state_table_pressure_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-embryonic-half-open-slowloris-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('perimeter_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tcp_embryonic_half_open_slowloris_fw_auditor',
        "title": 'Enterprise TCP Embryonic / Half-Open Connection Caps, Slowloris Idle-Timeout & Zone-Flood Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-embryonic-half-open-slowloris-sec/audit")
async def api_audit_fwv107d(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP Embryonic / Half-Open Connection Caps, Slowloris Idle-Timeout & Zone-Flood Guard audit."""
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
