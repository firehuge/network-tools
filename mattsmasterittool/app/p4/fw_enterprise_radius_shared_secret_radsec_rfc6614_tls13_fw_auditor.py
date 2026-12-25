"""Enterprise RADIUS Shared-Secret Entropy (RFC 2865) & RadSec (RFC 6614 TLS 1.3) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_RADIUS_SECRET_RADSEC_RFC6614_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6614 (Transport Layer Security Encryption for RADIUS - RadSec TCP/2083)', 'RFC 2865 / RFC 9765 (RADIUS Shared-Secret Entropy & TLS/DTLS Migration)', 'NIST SP 800-53 IA-5 / SC-8', 'PCI DSS v4.0 Req 8.3 / 4.2 (Strong Crypto for AAA Authentication)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('radsec_rfc6614_tls_tcp2083_enabled_for_wan_and_cloud_aaa_links', 'All WAN, multi-site, and cloud-hosted RADIUS links use `RadSec` (`RFC 6614` TCP/2083 over mutual TLS 1.2/1.3) or IPsec rather than legacy UDP/1812 MD5', 'CRITICAL', 25, 'Migrate cross-site and cloud RADIUS traffic to `RadSec` (`RFC 6614` TCP/2083 mTLS) or encapsulate inside IPsec.'), ('legacy_udp_radius_shared_secrets_unique_per_nas_and_ge_32_chars', 'Where legacy LAN UDP/1812 RADIUS remains required, every NAS uses a unique, randomly generated >= 32-character shared secret (never global/default secrets)', 'CRITICAL', 25, 'Rotate all legacy UDP RADIUS shared secrets to unique per-device >= 32-character vaulted secrets.'), ('radsec_client_and_server_certs_issued_by_internal_pki_with_crl_ocsp', 'RadSec mutual-TLS certificates are issued by the enterprise internal PKI with <= 397-day validity and automated renewal/revocation checks', 'HIGH', 20, 'Issue dedicated internal-PKI mutual-TLS certificates for all RadSec servers and NAS clients with automated rotation.'), ('firewall_restricts_udp1812_1813_and_tcp2083_to_explicit_nas_cidrs', 'Firewalls restrict UDP 1812/1813 and TCP 2083 strictly to documented management-VLAN NAS client IPs (never `any` or user subnets)', 'HIGH', 15, 'Restrict firewall access to RADIUS/RadSec ports exclusively to approved NAS management IPs.'), ('bad_shared_secret_and_radsec_tls_handshake_failures_alerted_siem', 'RADIUS bad-authenticator (`shared secret mismatch`) bursts and RadSec mTLS handshake failures stream real-time alerts to SIEM/SOC', 'MEDIUM', 15, 'Alert SOC in SIEM on RADIUS shared-secret verification failures and RadSec mTLS errors.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-radsec-client-01', 'platform': 'ise-clearpass-freeradius-panos-fortios-iosxe-junos-aruba', 'cidr': '192.0.2.321/32', 'radsec_rfc6614_tls_tcp2083_enabled_for_wan_and_cloud_aaa_links': True, 'legacy_udp_radius_shared_secrets_unique_per_nas_and_ge_32_chars': True, 'radsec_client_and_server_certs_issued_by_internal_pki_with_crl_ocsp': True, 'firewall_restricts_udp1812_1813_and_tcp2083_to_explicit_nas_cidrs': True, 'bad_shared_secret_and_radsec_tls_handshake_failures_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for radius-secret-radsec-rfc6614-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('radius_clients') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_radius_shared_secret_radsec_rfc6614_tls13_fw_auditor',
        "title": 'Enterprise RADIUS Shared-Secret Entropy (RFC 2865) & RadSec (RFC 6614 TLS 1.3) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/radius-secret-radsec-rfc6614-sec/audit")
async def api_audit_fwv122a(request: Request) -> Dict[str, Any]:
    """Run Enterprise RADIUS Shared-Secret Entropy (RFC 2865) & RadSec (RFC 6614 TLS 1.3) Guard audit."""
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
