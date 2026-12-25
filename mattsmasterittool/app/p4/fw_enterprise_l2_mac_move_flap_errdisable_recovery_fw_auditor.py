"""Enterprise L2 MAC-Move / Flap-Detection, Errdisable Auto-Recovery & Loop-Suppression Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_L2_MAC_MOVE_FLAP_ERRDISABLE_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IEEE 802.1Q (Bridges and Bridged Networks)', 'RFC 7432 (BGP MPLS-Based Ethernet VPN MAC Mobility)', 'CIS Cisco IOS-XE / NX-OS Switch Hardening Benchmark', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mac_move_notification_and_flap_threshold_detection_enabled', 'Access and distribution switches enable MAC-move detection with strict flap thresholds (e.g., >= 5 moves in 10s) to catch L2 loops and MAC-spoofing', 'CRITICAL', 25, 'Enable `mac address-table notification mac-move` and EVPN/L2 MAC-flap suppression thresholds across all switch tiers.'), ('errdisable_action_isolates_looped_or_flapping_access_ports', 'Sustained MAC-flap or loopback-detection violations automatically errdisable or quarantine the offending access port without impacting uplinks', 'CRITICAL', 25, 'Configure `errdisable detect cause loopback` and MAC-flap port-shutdown action on untrusted access interfaces.'), ('errdisable_recovery_interval_bounded_with_flap_backoff', 'Errdisable auto-recovery uses bounded timers (>= 300s) and excludes security-violation causes (BPDU-guard / MAC-spoof) from blind auto-re-enable', 'HIGH', 20, 'Configure selective `errdisable recovery cause` policies with >= 300s interval and keep security-triggered shutdowns manual-review.'), ('per_vlan_and_per_port_mac_table_limits_prevent_cam_flooding', 'Per-port and per-VLAN MAC address table limits prevent rogue switches or CAM-overflow tools from turning switches into broadcast hubs', 'HIGH', 15, 'Enforce per-port MAC limits (`switchport port-security maximum`) and per-VLAN MAC-table caps on access switches.'), ('mac_flap_storms_and_errdisable_events_streamed_to_siem', 'MAC-move flap storms, CAM-table high-water marks, and errdisable port-shutdown events stream real-time alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward `MACFLAP_NOTIF` and `PM-4-ERR_DISABLE` syslog/SNMP traps to SIEM for immediate L2 loop or spoof response.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-access-sw-01', 'platform': 'iosxe-nxos-arista-junos-fortiswitch', 'cidr': '203.0.113.161/32', 'mac_move_notification_and_flap_threshold_detection_enabled': True, 'errdisable_action_isolates_looped_or_flapping_access_ports': True, 'errdisable_recovery_interval_bounded_with_flap_backoff': True, 'per_vlan_and_per_port_mac_table_limits_prevent_cam_flooding': True, 'mac_flap_storms_and_errdisable_events_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for l2-mac-move-flap-errdisable-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('l2_switches') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_l2_mac_move_flap_errdisable_recovery_fw_auditor',
        "title": 'Enterprise L2 MAC-Move / Flap-Detection, Errdisable Auto-Recovery & Loop-Suppression Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/l2-mac-move-flap-errdisable-sec/audit")
async def api_audit_fwv106c(request: Request) -> Dict[str, Any]:
    """Run Enterprise L2 MAC-Move / Flap-Detection, Errdisable Auto-Recovery & Loop-Suppression Guard audit."""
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
