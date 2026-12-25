"""Enterprise IKEv2 MOBIKE (RFC 4555) Roaming IP-Update & Multi-Homed Tunnel Hijack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IKEV2_MOBIKE_RFC4555_ROAMING_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4555 (IKEv2 Mobility and Multihoming Protocol - MOBIKE)', 'RFC 7296 (Internet Key Exchange Protocol Version 2 - IKEv2)', 'NIST SP 800-77 Rev. 1 (Guide to IPsec VPNs)', 'NIST SP 800-53 SC-8 / IA-3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mobike_disabled_on_static_site_to_site_ipsec_tunnels', 'Static site-to-site IPsec VPN tunnels disable `MOBIKE` (`RFC 4555`) and bind peer gateways strictly to authenticated static public IPs so an off-path attacker cannot redirect tunnel endpoints', 'CRITICAL', 25, 'Disable `MOBIKE` on all static site-to-site IPsec tunnels and pin peer gateway IPs explicitly.'), ('remote_access_mobike_requires_return_routability_cookie2_check', 'Remote-access VPN gateways that allow `MOBIKE` roaming enforce `RFC 4555` Section 3.7 `COOKIE2` return-routability verification before shifting ESP traffic to a new client IP', 'CRITICAL', 25, 'Require `COOKIE2` return-routability verification on all MOBIKE-enabled remote-access VPN gateways.'), ('mobike_update_sa_addresses_rate_limited_and_geo_checked', 'VPN gateways rate-limit `UPDATE_SA_ADDRESSES` notifications per IKE SA and flag rapid impossible-travel geo-IP shifts during an active VPN session', 'HIGH', 20, 'Rate-limit MOBIKE `UPDATE_SA_ADDRESSES` transitions and alert on impossible-travel IP changes mid-session.'), ('ikev2_cert_or_eap_tls_auth_and_pfs_required_for_roaming_clients', 'MOBIKE-enabled roaming clients authenticate via mutual X.509 device certificates / EAP-TLS (never shared group PSK) with PFS enabled on CHILD_SA rekeys', 'HIGH', 15, 'Enforce mutual certificate/EAP-TLS authentication and PFS on all MOBIKE remote-access profiles.'), ('mobike_endpoint_ip_shifts_and_return_routability_failures_logged_siem', 'All MOBIKE peer-IP address transitions and failed `COOKIE2` return-routability checks stream real-time telemetry to SIEM/SOC', 'MEDIUM', 15, 'Export MOBIKE `UPDATE_SA_ADDRESSES` transitions and `COOKIE2` verification failures into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ikev2-mobike-01', 'platform': 'panos-fortios-strongswan-iosxe-junos-pfsense-checkpoint', 'cidr': '192.0.2.301/32', 'mobike_disabled_on_static_site_to_site_ipsec_tunnels': True, 'remote_access_mobike_requires_return_routability_cookie2_check': True, 'mobike_update_sa_addresses_rate_limited_and_geo_checked': True, 'ikev2_cert_or_eap_tls_auth_and_pfs_required_for_roaming_clients': True, 'mobike_endpoint_ip_shifts_and_return_routability_failures_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ikev2-mobike-rfc4555-roaming-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('vpn_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ikev2_mobike_rfc4555_roaming_hijack_fw_auditor',
        "title": 'Enterprise IKEv2 MOBIKE (RFC 4555) Roaming IP-Update & Multi-Homed Tunnel Hijack Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ikev2-mobike-rfc4555-roaming-sec/audit")
async def api_audit_fwv120a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IKEv2 MOBIKE (RFC 4555) Roaming IP-Update & Multi-Homed Tunnel Hijack Guard audit."""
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
