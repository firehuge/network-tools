"""Enterprise DetNet (RFC 8655) & IEEE 802.1 TSN PREOF Replication/Elimination Frame-Injection & Gate-Timing Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DETNET_RFC8655_TSN_PREOF_INJECTION_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8655 (DetNet Arch)', 'RFC 9055 (DetNet Security)', 'IEEE 802.1Qci (PSFP)', 'IEC 62443-3-3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ieee_8021qci_psfp_per_stream_filtering_and_policing_active', 'TSN/DetNet edge switches enforce IEEE 802.1Qci Per-Stream Filtering and Policing (PSFP) dropping out-of-window or oversized frames', 'CRITICAL', 25, 'Enable IEEE 802.1Qci PSFP stream gates and max-SDU meters at every DetNet/TSN ingress port to stop babbling-idiot or spoofed bursts.'), ('preof_sequence_number_window_and_macsec_integrity_enforced', 'Packet Replication, Elimination, and Ordering Functions (PREOF) pair strict sequence-number replay windows with MACsec/IPsec integrity', 'CRITICAL', 25, 'Protect DetNet PREOF flows with MACsec (802.1AE) or IPsec integrity so attackers cannot forge future sequence numbers to cause drops.'), ('ptp_8021as_time_sync_authenticated_for_qbv_gate_schedules', 'IEEE 802.1AS gPTP / PTPv2 clock synchronization driving 802.1Qbv time-aware shapers enforces BMCA pinning and cryptographic TLV auth', 'HIGH', 20, 'Pin gPTP Grandmaster ports and enable PTP security TLVs so forged sync frames cannot desynchronize deterministic time slots.'), ('cnc_cuc_controller_southbound_tls_and_rbac_isolated', 'Centralized Network Configuration (CNC) and CUC controller links use mTLS 1.3 inside an isolated OT/DetNet management VRF', 'HIGH', 15, 'Isolate TSN/DetNet CNC-to-switch NETCONF/YANG channels in an OOB VRF with mutual TLS client certificates.'), ('psfp_gate_violation_and_preof_seq_anomaly_siem_alerts', 'IEEE 802.1Qci stream-gate closure drops, PREOF out-of-order spikes, and gPTP offset alarms stream to SIEM/OT-SOC', 'MEDIUM', 15, 'Forward PSFP gate-drop counters and PREOF sequence-anomaly alerts to SIEM for real-time deterministic-network tamper detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'ot-detnet-tsn-edge-01', 'platform': 'iosxe-ie-hirschmann-tsn', 'cidr': '198.51.100.252/32', 'ieee_8021qci_psfp_per_stream_filtering_and_policing_active': True, 'preof_sequence_number_window_and_macsec_integrity_enforced': True, 'ptp_8021as_time_sync_authenticated_for_qbv_gate_schedules': True, 'cnc_cuc_controller_southbound_tls_and_rbac_isolated': True, 'psfp_gate_violation_and_preof_seq_anomaly_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for detnet-rfc8655-tsn-preof-injection-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("detnet_nodes") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_detnet_rfc8655_tsn_preof_injection_fw_auditor",
        "title": "Enterprise DetNet (RFC 8655) & IEEE 802.1 TSN PREOF Replication/Elimination Frame-Injection & Gate-Timing Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/detnet-rfc8655-tsn-preof-injection-sec/audit")
async def api_audit_fwv94b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DetNet (RFC 8655) & IEEE 802.1 TSN PREOF Replication/Elimination Frame-Injection & Gate-Timing Guard audit."""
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
