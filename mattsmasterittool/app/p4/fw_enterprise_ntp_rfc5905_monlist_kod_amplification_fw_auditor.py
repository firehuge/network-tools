"""Enterprise NTP monlist (CVE-2013-5211) & Kiss-o'-Death (KoD, RFC 5905) Amplification Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_NTP_RFC5905_MONLIST_KOD_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5905 (Network Time Protocol Version 4: Protocol and Algorithms Specification)', 'CVE-2013-5211 (NTP Mode 7 monlist DRDoS Amplification)', 'CISA / US-CERT NTP Amplification Mitigation Guidance', 'NIST SP 800-53 AU-8 / SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ntp_mode6_and_mode7_monlist_control_queries_disabled_and_dropped', 'All NTP servers and perimeter firewalls disable/drop NTP Mode 6 (`ntpq`) and Mode 7 (`monlist`, CVE-2013-5211) control packets (`noquery` / `disable monitor`)', 'CRITICAL', 25, 'Configure `restrict default kod nomodify notrap nopeer noquery` and drop inbound/outbound NTP Mode 6/7 at perimeter firewalls.'), ('inbound_udp_123_blocked_on_untrusted_perimeter_interfaces', 'Perimeter firewalls block unsolicited inbound UDP/123 to internal subnets and permit outbound NTP strictly from designated internal stratum-1/2 time servers', 'CRITICAL', 25, 'Block unsolicited inbound UDP/123 at edge firewalls and restrict outbound UDP/123 solely to authoritative internal NTP servers.'), ('ntp_kod_rate_limiting_and_authenticated_kod_handling_active', 'Authoritative NTP servers enforce `kod` / `limited` rate caps without honoring unauthenticated spoofed `KoD` (`DENY`/`RSTR`) packets from untrusted peers', 'HIGH', 20, 'Enable NTP rate-limiting and ignore unauthenticated `KoD` packets from untrusted sources.'), ('symmetric_active_mode1_and_broadcast_mode5_disabled_on_edge', 'NTP symmetric-active (Mode 1) and unauthenticated broadcast/multicast (Mode 5) associations are disabled on all edge and campus routers', 'HIGH', 15, 'Disable NTP broadcast/multicast and symmetric-active modes (`nopeer`) on all network devices.'), ('ntp_mode7_drops_and_stratum_drift_alerts_streamed_siem', 'Dropped NTP Mode 6/7 probe packets, `KoD` rate-limit triggers, and >500ms clock-offset events stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward NTP amplification drop counters and stratum-drift alarms to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-ntp-edge-01', 'platform': 'panos-fortios-iosxe-nxos-junos-chrony-ntpd', 'cidr': '192.0.2.271/32', 'ntp_mode6_and_mode7_monlist_control_queries_disabled_and_dropped': True, 'inbound_udp_123_blocked_on_untrusted_perimeter_interfaces': True, 'ntp_kod_rate_limiting_and_authenticated_kod_handling_active': True, 'symmetric_active_mode1_and_broadcast_mode5_disabled_on_edge': True, 'ntp_mode7_drops_and_stratum_drift_alerts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ntp-rfc5905-monlist-kod-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ntp_edge_nodes') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ntp_rfc5905_monlist_kod_amplification_fw_auditor',
        "title": "Enterprise NTP monlist (CVE-2013-5211) & Kiss-o'-Death (KoD, RFC 5905) Amplification Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ntp-rfc5905-monlist-kod-sec/audit")
async def api_audit_fwv117a(request: Request) -> Dict[str, Any]:
    """Run Enterprise NTP monlist (CVE-2013-5211) & Kiss-o'-Death (KoD, RFC 5905) Amplification Guard audit."""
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
