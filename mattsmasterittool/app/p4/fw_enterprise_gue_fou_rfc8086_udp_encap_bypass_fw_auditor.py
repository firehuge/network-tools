"""Enterprise Generic UDP Encapsulation (GUE) & Foo-Over-UDP (FOU, RFC 8086) Perimeter Drop & Inspection-Bypass Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_GUE_FOU_RFC8086_UDP_ENCAP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8086 (GRE-in-UDP)', 'draft-ietf-intarea-gue (GUE)', 'NIST SP 800-53 SC-7', 'CIS Network Firewall Controls']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('untrusted_perimeter_drops_unauthorized_gue_fou_udp_ports', 'Perimeter firewalls block unauthorized GUE (UDP 6080) and FOU / GRE-in-UDP (UDP 4754/4755) encapsulation outside explicit peer allowlists', 'CRITICAL', 25, 'Deny UDP 6080, 4754, 4755, and custom FOU ports at untrusted internet/WAN borders unless explicitly allowlisted to authenticated tunnel peers.'), ('inner_packet_deep_inspection_and_decap_parity_enforced', 'NGFW decapsulates or inspects inner IPv4/IPv6 headers and L4/L7 payloads inside permitted GUE/FOU tunnels so lateral threats cannot bypass policy', 'CRITICAL', 25, 'Enable tunnel content inspection or terminate GUE/FOU at an inspection gateway with identical IPS, App-ID, and segmentation rules.'), ('gue_fou_outer_source_ip_urpf_and_ipsec_binding_verified', 'Strict uRPF and IPsec/WireGuard transport protection bind permitted GUE/FOU outer UDP headers to verified peer IPs', 'HIGH', 20, 'Enforce strict uRPF and require IPsec transport or WireGuard underneath any cross-trust-zone GUE/FOU encapsulation.'), ('gue_private_flags_and_fragmented_udp_encap_anomalies_blocked', 'Malformed GUE version/control-flag packets, nested encapsulation loops, and fragmented outer UDP tunnel packets are dropped', 'HIGH', 15, 'Enable anomaly protection to drop malformed GUE headers, excessive nesting depth, and tiny/overlapping outer UDP fragments.'), ('unauthorized_udp_encap_hits_and_tunnel_drift_streamed_to_siem', 'Blocked GUE/FOU probe hits and new UDP-encap flow anomalies export structured telemetry to SIEM', 'MEDIUM', 15, 'Forward denied UDP tunnel hits and unexpected high-entropy UDP-encap flows into SIEM for covert-channel detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ngfw-gue-guard-01', 'platform': 'panos-fortios-ebpf-gue', 'cidr': '192.0.2.210/32', 'untrusted_perimeter_drops_unauthorized_gue_fou_udp_ports': True, 'inner_packet_deep_inspection_and_decap_parity_enforced': True, 'gue_fou_outer_source_ip_urpf_and_ipsec_binding_verified': True, 'gue_private_flags_and_fragmented_udp_encap_anomalies_blocked': True, 'unauthorized_udp_encap_hits_and_tunnel_drift_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for gue-fou-rfc8086-udp-encap-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('udp_tunnels') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_gue_fou_rfc8086_udp_encap_bypass_fw_auditor',
        "title": 'Enterprise Generic UDP Encapsulation (GUE) & Foo-Over-UDP (FOU, RFC 8086) Perimeter Drop & Inspection-Bypass Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/gue-fou-rfc8086-udp-encap-sec/audit")
async def api_audit_fwv96a(request: Request) -> Dict[str, Any]:
    """Run Enterprise Generic UDP Encapsulation (GUE) & Foo-Over-UDP (FOU, RFC 8086) Perimeter Drop & Inspection-Bypass Guard audit."""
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
