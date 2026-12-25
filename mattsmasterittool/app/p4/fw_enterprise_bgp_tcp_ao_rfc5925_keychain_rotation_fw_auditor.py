"""Enterprise BGP TCP-AO (RFC 5925 / RFC 5926) Keychain Rotation & Legacy TCP-MD5 Sunset Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BGP_TCP_AO_RFC5925_KEYCHAIN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5925 (The TCP Authentication Option TCP-AO)', 'RFC 5926 (Cryptographic Algorithms for TCP-AO)', 'RFC 7454 (BGP Operations and Security)', 'NIST SP 800-189 / FIPS 140-3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tcp_ao_hmac_sha256_or_aes_128_cmac_enabled_on_bgp_peers', 'BGP peers authenticate TCP segments using TCP-AO (RFC 5925) with HMAC-SHA-256-96 or AES-128-CMAC-96 (RFC 5926) rather than unauthenticated or MD5 sessions', 'CRITICAL', 25, 'Migrate BGP peer authentication from legacy TCP-MD5 (RFC 2385) or cleartext to TCP-AO with HMAC-SHA-256 or AES-128-CMAC.'), ('overlapping_keychain_hitless_rotation_schedule_configured', 'TCP-AO keychains define overlapping send/accept lifetimes (SendID/RecvID) so periodic key rotation completes hitlessly without resetting BGP sessions', 'CRITICAL', 25, 'Configure overlapping send/accept windows in TCP-AO keychains and rotate BGP authentication keys on a documented cadence.'), ('unique_per_peer_pre_shared_keys_stored_encrypted_type6_or_vault', 'Each BGP neighbor uses a unique high-entropy keychain secret stored with Type-6/AES encryption or secrets vault (zero shared global BGP passwords)', 'HIGH', 20, 'Replace shared BGP peer secrets with unique per-neighbor secrets encrypted with AES/Type-6 in device configs.'), ('legacy_tcp_md5_rfc2385_sessions_tracked_with_sunset_waiver', 'Any remaining legacy TCP-MD5 peer (where upstream ISP lacks TCP-AO) is paired with GTSM (RFC 5082) and tracked for TCP-AO migration', 'HIGH', 15, 'Pair unavoidable legacy TCP-MD5 external sessions with strict GTSM TTL-security and peer-IP ACLs until TCP-AO is supported.'), ('tcp_ao_mac_verification_failures_and_key_expiry_alerted_siem', 'TCP-AO MAC verification failures, unknown KeyID drops, and keychain-expiration warnings (< 14 days) stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export TCP-AO authentication failure logs and upcoming keychain-expiry checks into SIEM/NMS.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-core-bgp-ao-01', 'platform': 'iosxe-xr-nxos-junos-arista-frr', 'cidr': '198.51.100.161/32', 'tcp_ao_hmac_sha256_or_aes_128_cmac_enabled_on_bgp_peers': True, 'overlapping_keychain_hitless_rotation_schedule_configured': True, 'unique_per_peer_pre_shared_keys_stored_encrypted_type6_or_vault': True, 'legacy_tcp_md5_rfc2385_sessions_tracked_with_sunset_waiver': True, 'tcp_ao_mac_verification_failures_and_key_expiry_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for bgp-tcp-ao-rfc5925-keychain-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('bgp_auth_peers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_bgp_tcp_ao_rfc5925_keychain_rotation_fw_auditor',
        "title": 'Enterprise BGP TCP-AO (RFC 5925 / RFC 5926) Keychain Rotation & Legacy TCP-MD5 Sunset Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/bgp-tcp-ao-rfc5925-keychain-sec/audit")
async def api_audit_fwv106b(request: Request) -> Dict[str, Any]:
    """Run Enterprise BGP TCP-AO (RFC 5925 / RFC 5926) Keychain Rotation & Legacy TCP-MD5 Sunset Guard audit."""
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
