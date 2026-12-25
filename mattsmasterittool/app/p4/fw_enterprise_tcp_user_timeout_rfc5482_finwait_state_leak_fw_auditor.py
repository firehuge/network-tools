"""Enterprise TCP USER_TIMEOUT (RFC 5482) & Firewall FIN-WAIT / RST State-Leak Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_RFC5482_FINWAIT_STATE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5482 (TCP User Timeout Option - UTO)', 'RFC 9293 (Transmission Control Protocol - FIN-WAIT-1/2 & TIME-WAIT State Machine)', 'RFC 7857 (Updates to NAT Behavioral Requirements)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('firewall_fin_wait_and_time_wait_timers_bounded_against_orphan_leaks', 'Stateful firewalls bound TCP `FIN-WAIT` (`<= 60-120s`), `CLOSE-WAIT` (`<= 60-120s`), and `TIME-WAIT` (`<= 15-30s`) timers so half-closed orphan sockets never exhaust session tables', 'CRITICAL', 25, 'Tune firewall TCP `FIN-WAIT`, `CLOSE-WAIT`, and `TIME-WAIT` timers to prevent orphan connection state-table exhaustion.'), ('tcp_user_timeout_rfc5482_option_bounded_and_validated_at_edge', 'Load balancers and firewalls bound/validate `RFC 5482` `TCP_USER_TIMEOUT` (`Option 28`) values so malicious peers cannot pin dead sessions open indefinitely', 'CRITICAL', 25, 'Cap or strip extreme `RFC 5482` `TCP_USER_TIMEOUT` options at perimeter proxies and firewalls.'), ('rst_on_session_eviction_or_idle_timeout_controlled_by_zone_policy', 'Zone policies explicitly control whether idle-evicted TCP sessions send clean `RST` notifications to internal apps (preventing hung DB/API pools) while staying silent toward untrusted Internet scanners', 'HIGH', 20, 'Configure explicit internal-only TCP `RST` on session-timeout eviction while keeping external zones silent.'), ('per_source_ip_half_closed_and_fin_wait_session_quota_active', 'DoS protection profiles cap concurrent `FIN-WAIT` / half-closed sessions per source IP to neutralize slow-close (`FIN-WAIT-1` zero-window) table-fill attacks', 'HIGH', 15, 'Apply per-source-IP concurrent session and half-closed/zero-window DoS quotas on public VIPs.'), ('session_table_saturation_and_fin_wait_spike_alerts_streamed_siem', 'Firewall session-table >75% utilization and abnormal `FIN-WAIT`/`TIME-WAIT` ratio spikes stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Monitor firewall TCP state-bucket ratios and alert SIEM on `FIN-WAIT` / session-table saturation spikes.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-fw-finwait-01', 'platform': 'panos-fortios-pfsense-f5-checkpoint-aws-nfw-linux', 'cidr': '192.0.2.311/32', 'firewall_fin_wait_and_time_wait_timers_bounded_against_orphan_leaks': True, 'tcp_user_timeout_rfc5482_option_bounded_and_validated_at_edge': True, 'rst_on_session_eviction_or_idle_timeout_controlled_by_zone_policy': True, 'per_source_ip_half_closed_and_fin_wait_session_quota_active': True, 'session_table_saturation_and_fin_wait_spike_alerts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-rfc5482-finwait-state-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('stateful_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tcp_user_timeout_rfc5482_finwait_state_leak_fw_auditor',
        "title": 'Enterprise TCP USER_TIMEOUT (RFC 5482) & Firewall FIN-WAIT / RST State-Leak Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-rfc5482-finwait-state-sec/audit")
async def api_audit_fwv121a(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP USER_TIMEOUT (RFC 5482) & Firewall FIN-WAIT / RST State-Leak Guard audit."""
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
