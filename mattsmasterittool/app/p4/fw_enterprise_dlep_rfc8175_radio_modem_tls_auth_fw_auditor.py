"""Enterprise DLEP (RFC 8175) Dynamic Link Exchange Protocol Radio/SATCOM TLS Peer-Auth & Metric-Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DLEP_RFC8175_RADIO_MODEM_TLS_AUTH_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8175 (DLEP)', 'RFC 8757 (DLEP Control-Plane)', 'NIST SP 800-53 SC-8', 'DoD Tactical Net Hardening']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('dlep_tcp_854_protected_by_mutual_tls_or_ipsec', 'All DLEP (TCP port 854) router-to-radio/SATCOM modem sessions enforce mutual TLS 1.3 or IPsec ESP authentication', 'CRITICAL', 25, 'Require mTLS or IPsec transport mode for every DLEP TCP/854 session so rogue RF modems cannot hijack routing metrics.'), ('udp_854_dlep_discovery_scoped_to_dedicated_point_to_point_vlan', 'DLEP UDP/854 multicast peer-discovery (224.0.0.117 / ff02::1:7) is confined to dedicated point-to-point router-modem VLANs with TTL=1', 'CRITICAL', 25, 'Isolate DLEP discovery to dedicated P2P modem transit links and block UDP/TCP 854 across all corporate/WAN zones.'), ('dlep_metric_bounds_and_dampening_prevent_route_flap', 'Routers clamp DLEP-reported MDR/CDR/latency/RLQ metrics within sane bounds and apply dampening to prevent spoofed-metric blackholing', 'HIGH', 20, 'Configure min/max DLEP metric thresholds and hold-down dampening so malicious or erratic modem metrics cannot flap IGP/SD-WAN paths.'), ('static_modem_peer_allowlist_and_session_limit_enforced', 'DLEP routers allow sessions solely from statically allowlisted modem IPs/certificates and cap concurrent DLEP sessions per interface', 'HIGH', 15, 'Pin allowed DLEP peer addresses and X.509 SANs per radio interface and reject unexpected peer-offer messages.'), ('dlep_auth_failure_and_metric_anomaly_siem_alerts', 'Failed DLEP TLS/IPsec handshakes, unexpected peer-discovery frames, and extreme RLQ metric swings stream alerts to SIEM', 'MEDIUM', 15, 'Export DLEP session drops and unauthorized TCP/UDP 854 attempts to SIEM for tactical/SATCOM link security monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'satcom-dlep-edge-01', 'platform': 'iosxe-frr-tactical-dlep', 'cidr': '203.0.113.240/32', 'dlep_tcp_854_protected_by_mutual_tls_or_ipsec': True, 'udp_854_dlep_discovery_scoped_to_dedicated_point_to_point_vlan': True, 'dlep_metric_bounds_and_dampening_prevent_route_flap': True, 'static_modem_peer_allowlist_and_session_limit_enforced': True, 'dlep_auth_failure_and_metric_anomaly_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dlep-rfc8175-radio-modem-tls-auth-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("dlep_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_dlep_rfc8175_radio_modem_tls_auth_fw_auditor",
        "title": "Enterprise DLEP (RFC 8175) Dynamic Link Exchange Protocol Radio/SATCOM TLS Peer-Auth & Metric-Spoof Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dlep-rfc8175-radio-modem-tls-auth-sec/audit")
async def api_audit_fwv92c(request: Request) -> Dict[str, Any]:
    """Run Enterprise DLEP (RFC 8175) Dynamic Link Exchange Protocol Radio/SATCOM TLS Peer-Auth & Metric-Spoof Guard audit."""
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
