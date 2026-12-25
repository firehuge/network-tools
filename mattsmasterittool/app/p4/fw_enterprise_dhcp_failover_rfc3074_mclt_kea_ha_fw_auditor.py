"""Enterprise DHCPv4 Failover (RFC 3074 / ISC-Kea HA) MCLT & Split-Brain Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DHCP_FAILOVER_MCLT_KEA_HA_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3074 (DHC Load Balancing Algorithm)', 'IETF DHCP Failover Protocol (MCLT & Partner-Down State Machine)', 'ISC Kea HA / Infoblox Grid High-Availability Security Guidance', 'NIST SP 800-53 CP-10 / SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('dhcp_failover_control_channel_encrypted_with_mtls_or_ipsec', 'DHCP HA/Failover peer synchronization channels (ISC Kea HTTP API / TCP 647/847) enforce mutual TLS (mTLS) or IPsec inside a dedicated management VRF', 'CRITICAL', 25, 'Enable mutual TLS (mTLS) or IPsec on all DHCP failover/HA synchronization ports and isolate them to management VRFs.'), ('mclt_and_auto_partner_down_timers_bounded_against_split_brain', 'Maximum Client Lead Time (`MCLT` <= 1800-3600s) and `auto-partner-down` timers are explicitly tuned so transient WAN blips never trigger split-brain duplicate-IP assignments', 'CRITICAL', 25, 'Tune `MCLT` (<= 3600s) and conservative `auto-partner-down` thresholds with verified NTP clock sync across DHCP HA peers.'), ('dhcp_pool_utilization_headroom_survives_single_peer_loss', 'Every DHCP scope maintains >= 25-30% free-lease headroom and balanced 50/50 split (or hot-standby) so a single surviving server never exhausts leases during peer maintenance', 'HIGH', 20, 'Right-size DHCP pools to keep utilization < 70% so a single surviving failover peer handles full subnet demand.'), ('ntp_authenticated_clock_skew_between_dhcp_peers_under_1_second', 'DHCP failover peers synchronize to authenticated stratum-1/2 NTP/NTS sources with clock skew < 1 second so lease-expiry timestamps never drift', 'HIGH', 15, 'Enforce authenticated NTP/NTS time sync across all DHCP failover nodes and alert on skew > 1 second.'), ('partner_down_transitions_and_pool_exhaustion_alerts_streamed_siem', 'DHCP `communications-interrupted`, `partner-down` transitions, and >80% pool-utilization thresholds stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Export DHCP failover state transitions and high-utilization warnings into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-dhcp-ha-01', 'platform': 'isc-kea-infoblox-windows-dhcp-pfsense-bluecat', 'cidr': '192.0.2.261/32', 'dhcp_failover_control_channel_encrypted_with_mtls_or_ipsec': True, 'mclt_and_auto_partner_down_timers_bounded_against_split_brain': True, 'dhcp_pool_utilization_headroom_survives_single_peer_loss': True, 'ntp_authenticated_clock_skew_between_dhcp_peers_under_1_second': True, 'partner_down_transitions_and_pool_exhaustion_alerts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dhcp-failover-mclt-kea-ha-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('dhcp_ha_clusters') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dhcp_failover_rfc3074_mclt_kea_ha_fw_auditor',
        "title": 'Enterprise DHCPv4 Failover (RFC 3074 / ISC-Kea HA) MCLT & Split-Brain Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dhcp-failover-mclt-kea-ha-sec/audit")
async def api_audit_fwv116a(request: Request) -> Dict[str, Any]:
    """Run Enterprise DHCPv4 Failover (RFC 3074 / ISC-Kea HA) MCLT & Split-Brain Guard audit."""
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
