"""Enterprise Stateful Firewall Session-Timeout Alignment (RFC 5382 / RFC 7857) & Zombie-Flow Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_STATEFUL_TIMEOUT_RFC5382_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5382 / BCP 142 (NAT Behavioral Requirements for TCP - Session Timeouts)', 'RFC 7857 (Updates to NAT Behavioral Requirements - Transitory/Closing Timeouts)', 'RFC 4787 (NAT Behavioral Requirements for Unicast UDP)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tcp_transitory_syn_and_half_closed_timeouts_tightly_bounded', 'Firewalls bound TCP transitory states (`SYN-SENT`/`SYN-RCVD` <= 15-30s, `FIN-WAIT`/`TIME-WAIT` <= 30-120s per RFC 7857) to stop half-open and zombie-flow session-table exhaustion', 'CRITICAL', 25, 'Tighten firewall TCP handshake (<= 15-30s) and closing/half-closed timeouts (<= 60-120s) on all external and DMZ zones.'), ('established_tcp_idle_timeout_aligned_with_app_keepalives_not_infinite', 'Established TCP idle timeouts are explicitly bounded (default <= 3600s; scoped per-app overrides only for verified DB/ERP keepalive profiles, never global `infinite`)', 'CRITICAL', 25, 'Remove global multi-day or infinite TCP idle timeouts and align application-specific timeouts with TCP keepalive intervals.'), ('udp_and_icmp_unreplied_session_timeouts_kept_short_against_floods', 'Unreplied UDP (`<= 15-30s`) and ICMP (`<= 5-10s`) session timeouts are kept minimal while DNS/QUIC/VPN UDP profiles use scoped per-service timers per RFC 4787', 'HIGH', 20, 'Set tight unreplied UDP (<= 30s) and ICMP (<= 10s) session timeouts with dedicated application-scoped profiles for DNS and IPsec.'), ('aggressive_session_aging_and_per_zone_session_quotas_enabled', 'Firewalls enable aggressive session-table aging (high-water mark <= 75-80%) and per-zone/per-vsys session quotas so one noisy tenant cannot exhaust global state tables', 'HIGH', 15, 'Configure aggressive session aging thresholds and per-zone/per-vsys maximum session quotas.'), ('session_table_high_watermark_and_aggressive_aging_logged_siem', 'Session-table utilization >75%, aggressive-aging activations, and per-zone quota drops stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Export firewall session-table utilization, aggressive-aging events, and quota-drop counters into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-fw-timeouts-01', 'platform': 'panos-fortios-f5-pfsense-checkpoint-asa-ftd', 'cidr': '203.0.113.253/32', 'tcp_transitory_syn_and_half_closed_timeouts_tightly_bounded': True, 'established_tcp_idle_timeout_aligned_with_app_keepalives_not_infinite': True, 'udp_and_icmp_unreplied_session_timeouts_kept_short_against_floods': True, 'aggressive_session_aging_and_per_zone_session_quotas_enabled': True, 'session_table_high_watermark_and_aggressive_aging_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-stateful-timeout-rfc5382-sec."""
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
        "module": 'fw_enterprise_tcp_stateful_fw_timeout_rfc5382_rfc7857_auditor',
        "title": 'Enterprise Stateful Firewall Session-Timeout Alignment (RFC 5382 / RFC 7857) & Zombie-Flow Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-stateful-timeout-rfc5382-sec/audit")
async def api_audit_fwv115c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Stateful Firewall Session-Timeout Alignment (RFC 5382 / RFC 7857) & Zombie-Flow Guard audit."""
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
