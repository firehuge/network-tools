"""Enterprise IPsec IKEv2 NAT-T (RFC 3948), IKE Fragmentation (RFC 7383) & DPD Hardening Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IKEV2_NATT_RFC3948_FRAG_RFC7383_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7383 (Internet Key Exchange Protocol Version 2 Message Fragmentation)', 'RFC 3948 (UDP Encapsulation of IPsec ESP Packets NAT-T)', 'RFC 7296 (Internet Key Exchange Protocol Version 2 IKEv2)', 'NIST SP 800-77 Rev 1 (IPsec VPNs)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ikev2_message_fragmentation_rfc7383_enabled_for_cert_chains', 'IKEv2 message fragmentation (RFC 7383) is enabled on all certificate-based VPN gateways so large X.509/PQC cert chains never suffer IP-layer fragmentation drops', 'CRITICAL', 25, 'Enable RFC 7383 IKEv2 fragmentation (`fragmentation` / `ike-fragmentation`) with MTU <= 1280 on all IKEv2 profiles.'), ('ikev2_cookie_challenge_rfc7296_enforced_against_init_floods', 'IKEv2 COOKIE challenge (RFC 7296 Section 2.6) triggers automatically under half-open IKE_SA_INIT flood pressure to protect DH CPU resources', 'CRITICAL', 25, 'Enable IKEv2 stateless cookie challenge thresholds on all external UDP 500/4500 VPN listeners.'), ('natt_udp4500_keepalive_interval_tuned_for_upstream_nat_state', 'NAT-T (RFC 3948) UDP 4500 keepalive interval is tuned (e.g., 15-20s) to preserve upstream carrier/NAT translation state without silent tunnel blackholes', 'HIGH', 20, 'Configure NAT-T keepalive timers (<= 20s) on all NAT-traversed site-to-site and remote-access IPsec tunnels.'), ('dpd_liveness_timers_bounded_for_rapid_ha_tunnel_failover', 'IKEv2 Dead-Peer-Detection (DPD) / liveness probes use bounded intervals (e.g., 10s interval / 3 retries) for fast stale-SA teardown and failover', 'HIGH', 15, 'Configure deterministic IKEv2 DPD/liveness timers (10s/3 retries) with automatic stale-SA clear and backup-peer failover.'), ('ike_cookie_triggers_dpd_timeouts_and_frag_drops_logged_siem', 'IKEv2 cookie-challenge activations, DPD peer-down events, and malformed IKE fragment drops stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export IKEv2 DPD teardown, cookie-challenge, and fragment-reassembly failure logs into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-ikev2-vpn-01', 'platform': 'panos-fortios-iosxe-asa-ftd-junos-strongswan', 'cidr': '192.0.2.171/32', 'ikev2_message_fragmentation_rfc7383_enabled_for_cert_chains': True, 'ikev2_cookie_challenge_rfc7296_enforced_against_init_floods': True, 'natt_udp4500_keepalive_interval_tuned_for_upstream_nat_state': True, 'dpd_liveness_timers_bounded_for_rapid_ha_tunnel_failover': True, 'ike_cookie_triggers_dpd_timeouts_and_frag_drops_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ikev2-natt-rfc3948-frag-rfc7383-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ikev2_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ikev2_natt_rfc3948_frag_rfc7383_dpd_fw_auditor',
        "title": 'Enterprise IPsec IKEv2 NAT-T (RFC 3948), IKE Fragmentation (RFC 7383) & DPD Hardening Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ikev2-natt-rfc3948-frag-rfc7383-sec/audit")
async def api_audit_fwv107a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPsec IKEv2 NAT-T (RFC 3948), IKE Fragmentation (RFC 7383) & DPD Hardening Guard audit."""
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
