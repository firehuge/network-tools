"""Enterprise GMPLS LMP (RFC 4204) Optical Control-Channel IPsec Auth & Out-of-Band Plane Isolation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_GMPLS_LMP_RFC4204_OPTICAL_CTRL_IPSEC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4204 (LMP)', 'RFC 3945 (GMPLS)', 'RFC 5920 (MPLS/GMPLS Sec)', 'NIST SP 800-53 SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('lmp_udp_701_control_channel_protected_by_ipsec_esp', 'All GMPLS Link Management Protocol (LMP, UDP port 701) control channels mandate IPsec ESP (RFC 4204 Sec. 11) with AES-256-GCM', 'CRITICAL', 25, 'Enable IPsec ESP protection on every LMP UDP/701 optical control channel so attackers cannot forge ChannelStatus or LinkSummary tears.'), ('optical_control_plane_isolated_in_dedicated_oob_vrf', 'GMPLS/LMP optical control channels (DCN/OSC) run in a dedicated out-of-band VRF/network completely unreachable from data-plane VRFs', 'CRITICAL', 25, 'Air-gap or strictly VRF-isolate the optical DCN/LMP control plane from customer and internet routing tables.'), ('udp_701_blocked_at_all_perimeter_and_pe_data_interfaces', 'All perimeter firewalls and PE data-plane ACLs explicitly deny UDP port 701 (LMP) and RSVP-TE optical signaling from untrusted peers', 'HIGH', 20, 'Block UDP/701 on every non-DCN interface to eliminate remote optical control-plane spoofing or DoS.'), ('lmp_test_message_link_verification_authenticated_and_bounded', 'LMP Link-Connectivity Verification (BeginVerify/Test) uses verified interface-ID mappings and bounded verify-interval timers', 'HIGH', 15, 'Restrict LMP Link-Verification to explicitly provisioned TE links and alert on unexpected remote interface-ID mismatches.'), ('lmp_fault_localization_and_ipsec_sa_drop_siem_alerts', 'LMP ChannelStatus fault-localization events, IPsec SA negotiation failures, and unauthorized UDP/701 hits stream to SIEM/NOC', 'MEDIUM', 15, 'Stream LMP control-channel drops and optical-plane authentication failures to SIEM for rapid fiber/control-plane incident response.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dwdm-gmpls-lmp-01', 'platform': 'iosxr-ciena-infinera-gmpls', 'cidr': '192.0.2.241/32', 'lmp_udp_701_control_channel_protected_by_ipsec_esp': True, 'optical_control_plane_isolated_in_dedicated_oob_vrf': True, 'udp_701_blocked_at_all_perimeter_and_pe_data_interfaces': True, 'lmp_test_message_link_verification_authenticated_and_bounded': True, 'lmp_fault_localization_and_ipsec_sa_drop_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for gmpls-lmp-rfc4204-optical-ctrl-ipsec-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("optical_nodes") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_gmpls_lmp_rfc4204_optical_ctrl_ipsec_fw_auditor",
        "title": "Enterprise GMPLS LMP (RFC 4204) Optical Control-Channel IPsec Auth & Out-of-Band Plane Isolation Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/gmpls-lmp-rfc4204-optical-ctrl-ipsec-sec/audit")
async def api_audit_fwv92d(request: Request) -> Dict[str, Any]:
    """Run Enterprise GMPLS LMP (RFC 4204) Optical Control-Channel IPsec Auth & Out-of-Band Plane Isolation Guard audit."""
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
