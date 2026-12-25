"""Enterprise L2 Storm-Control (Broadcast/Multicast/Unknown-Unicast) & IEEE 802.3x Pause-Frame Flood Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_L2_STORM_CONTROL_8023X_PAUSE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IEEE 802.3x (Ethernet Flow Control)', 'IEEE 802.1Q (L2 Bridging)', 'CIS Switch L2 Hardening Benchmark', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('broadcast_multicast_and_unknown_unicast_storm_control_enabled', 'All campus and datacenter access ports enforce L2 storm-control rising/falling thresholds for broadcast, multicast, and unknown-unicast traffic', 'CRITICAL', 25, 'Configure `storm-control broadcast/multicast/unicast level` caps on every access and distribution switch port.'), ('ieee_8023x_pause_frame_receive_disabled_on_untrusted_ports', 'IEEE 802.3x Ethernet PAUSE frame receive (`flowcontrol receive off`) is disabled on untrusted host ports so a single compromised endpoint cannot stall an entire switch ASIC queue', 'CRITICAL', 25, 'Disable `flowcontrol receive` on all user/server access ports to prevent malicious 0x8808 PAUSE-frame head-of-line blocking.'), ('storm_control_action_enforces_trap_or_errdisable_with_recovery', 'Storm-control threshold breaches trigger deterministic drop/trap or errdisable-with-cooldown rather than silent best-effort forwarding', 'HIGH', 20, 'Set `storm-control action trap` or `shutdown` with bounded `errdisable recovery` timers on high-risk access ports.'), ('unknown_unicast_flood_blocking_enabled_on_sensitive_vlans', 'Sensitive server/OT/DMZ VLANs enable Unknown-Unicast Flood Blocking (UUFB) and MAC-table aging parity with ARP timers to stop MAC-overflow sniffing', 'HIGH', 15, 'Enable Unknown-Unicast Flood Blocking and align MAC aging timers with gateway ARP timeouts on critical VLANs.'), ('storm_control_triggers_and_pause_frame_spikes_streamed_to_siem', 'L2 storm-control traps, errdisable events, and unexpected 0x8808 PAUSE-frame bursts stream real-time alerts to SIEM/NPM', 'MEDIUM', 15, 'Forward switch storm-control SNMP traps and PAUSE-frame drop counters into SIEM for L2 DoS detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-access-storm-guard-01', 'platform': 'iosxe-nxos-arista-junos-l2', 'cidr': '192.0.2.201/32', 'broadcast_multicast_and_unknown_unicast_storm_control_enabled': True, 'ieee_8023x_pause_frame_receive_disabled_on_untrusted_ports': True, 'storm_control_action_enforces_trap_or_errdisable_with_recovery': True, 'unknown_unicast_flood_blocking_enabled_on_sensitive_vlans': True, 'storm_control_triggers_and_pause_frame_spikes_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for l2-storm-control-8023x-pause-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('access_switches') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_l2_storm_control_8023x_pause_flood_fw_auditor',
        "title": 'Enterprise L2 Storm-Control (Broadcast/Multicast/Unknown-Unicast) & IEEE 802.3x Pause-Frame Flood Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/l2-storm-control-8023x-pause-sec/audit")
async def api_audit_fwv101a(request: Request) -> Dict[str, Any]:
    """Run Enterprise L2 Storm-Control (Broadcast/Multicast/Unknown-Unicast) & IEEE 802.3x Pause-Frame Flood Guard audit."""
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
