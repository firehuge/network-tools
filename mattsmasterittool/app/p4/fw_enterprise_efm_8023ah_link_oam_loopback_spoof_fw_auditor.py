"""Enterprise IEEE 802.3ah EFM Ethernet Link OAM Remote-Loopback & Dying-Gasp Spoofing Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_EFM_8023AH_LINK_OAM_LOOPBACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/T11/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['IEEE 802.3ah (EFM OAM)', 'IEEE 802.3 Clause 57', 'MEF 30.1', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('remote_loopback_responder_disabled_on_untrusted_ports', 'IEEE 802.3ah EFM remote-loopback responder mode is disabled on all customer/access UNI ports so peers cannot blackhole production links', 'CRITICAL', 25, 'Disable ethernet oam remote-loopback supported on untrusted edge/UNI ports to prevent forged loopback-enable DoS.'), ('slow_protocol_0x8809_oampdu_filtered_on_host_ports', 'Untrusted host access ports drop Slow Protocol EtherType 0x8809 (subtype 0x03 OAMPDU) frames in hardware', 'CRITICAL', 25, 'Disable EFM Link OAM and filter destination MAC 01:80:C2:00:00:02 on all non-carrier host switchports.'), ('efm_oampdu_rate_limited_to_10fps_spec_in_copp', 'Control-Plane Policing (CoPP) enforces the IEEE 802.3 Clause 57 10-frames-per-second OAMPDU rate cap', 'HIGH', 20, 'Enforce hardware CoPP rate-limiting on OAMPDUs so flooded Information or Event-Notification frames cannot starve switch CPUs.'), ('dying_gasp_and_critical_event_action_validated', 'Remote Dying-Gasp and Critical-Event link-down actions are enabled only on verified carrier NNI handoffs with dampening timers', 'HIGH', 15, 'Restrict automatic error-disable on remote dying-gasp/critical-event OAMPDUs to authenticated carrier circuits with dampening.'), ('efm_remote_loopback_and_rogue_oampdu_siem_alerts', 'Unauthorized EFM loopback requests, unexpected OAM peering, and critical-event link flaps stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export EFM OAM state transitions and denied loopback-control syslogs to SIEM for rapid link-tampering detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-uni-efm-01', 'platform': 'iosxr-iosxe-junos-efm', 'cidr': '192.0.2.230/32', 'remote_loopback_responder_disabled_on_untrusted_ports': True, 'slow_protocol_0x8809_oampdu_filtered_on_host_ports': True, 'efm_oampdu_rate_limited_to_10fps_spec_in_copp': True, 'dying_gasp_and_critical_event_action_validated': True, 'efm_remote_loopback_and_rogue_oampdu_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for efm-8023ah-link-oam-loopback-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("efm_links") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_efm_8023ah_link_oam_loopback_spoof_fw_auditor",
        "title": "Enterprise IEEE 802.3ah EFM Ethernet Link OAM Remote-Loopback & Dying-Gasp Spoofing Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/efm-8023ah-link-oam-loopback-sec/audit")
async def api_audit_fwv91a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IEEE 802.3ah EFM Ethernet Link OAM Remote-Loopback & Dying-Gasp Spoofing Guard audit."""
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
