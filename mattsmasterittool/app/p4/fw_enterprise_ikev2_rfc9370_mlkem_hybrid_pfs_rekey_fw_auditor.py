"""Enterprise IKEv2 Multiple Key Exchanges (RFC 9370) Hybrid ML-KEM PFS & Child-SA Rekey Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IKEV2_RFC9370_MLKEM_PFS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9370 (Multiple Key Exchanges in IKEv2 - ADDKE Hybrid Post-Quantum)', 'RFC 9242 (Intermediate Exchange in IKEv2 - IKE_INTERMEDIATE)', 'NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024) & NSA CNSA 2.0', 'RFC 7296 (IKEv2 Child-SA Perfect Forward Secrecy)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ikev2_rfc9370_hybrid_mlkem_or_dh19_20_21_pfs_enforced_on_all_sas', 'Site-to-site and remote-access IKEv2 VPN gateways enforce RFC 9370 hybrid `ML-KEM` (`ADDKE1`) + ECDH (`DH19`/`DH20`/`DH21`) or strong ECDH PFS on both IKE_SA and CREATE_CHILD_SA', 'CRITICAL', 25, 'Enable IKEv2 RFC 9370 `IKE_INTERMEDIATE` + `ML-KEM-768`/`1024` hybrid key exchange (or DH Group 19/20/21 minimum) with PFS on all Child-SAs.'), ('legacy_dh_groups_1_2_5_14_and_sha1_cbc_proposals_stripped', 'All IKEv2 crypto profiles strip weak Diffie-Hellman groups (`DH1`/`2`/`5`/`14`), `3DES`, `AES-CBC`, and `SHA-1` in favor of `AES-256-GCM-16` / `ChaCha20-Poly1305`', 'CRITICAL', 25, 'Remove DH Groups 1/2/5/14 and non-AEAD ciphers from every IKEv2 and IPsec ESP crypto profile.'), ('child_sa_rekey_lifetimes_bounded_by_time_and_byte_volume', 'IPsec Child-SAs enforce bounded rekey lifetimes (<= 3600s time and <= 10-50 GB data volume) with make-before-break hitless rekeying', 'HIGH', 20, 'Configure bounded Child-SA time (<= 1 hour) and data-volume rekey limits with make-before-break rekeying.'), ('ike_intermediate_fragmentation_rfc7383_enabled_for_large_pqc_keys', 'IKEv2 Fragmentation (RFC 7383) is enabled alongside RFC 9242/9370 so larger `ML-KEM` public keys and certificates never blackhole across 1500-byte WAN paths', 'HIGH', 15, 'Enable RFC 7383 IKEv2 fragmentation (`ike-fragmentation`) on every gateway negotiating hybrid PQC key exchanges.'), ('ike_pfs_rekey_failures_and_crypto_downgrades_streamed_siem', 'IKEv2 proposal mismatches, Child-SA rekey failures, and PQC/ECDH fallback events stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Forward IKEv2 proposal-rejection and Child-SA rekey-failure telemetry into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-vpn-ike9370-01', 'platform': 'panos-fortios-strongswan-iosxe-junos-f5-vyos', 'cidr': '192.0.2.231/32', 'ikev2_rfc9370_hybrid_mlkem_or_dh19_20_21_pfs_enforced_on_all_sas': True, 'legacy_dh_groups_1_2_5_14_and_sha1_cbc_proposals_stripped': True, 'child_sa_rekey_lifetimes_bounded_by_time_and_byte_volume': True, 'ike_intermediate_fragmentation_rfc7383_enabled_for_large_pqc_keys': True, 'ike_pfs_rekey_failures_and_crypto_downgrades_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ikev2-rfc9370-mlkem-pfs-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipsec_vpn_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ikev2_rfc9370_mlkem_hybrid_pfs_rekey_fw_auditor',
        "title": 'Enterprise IKEv2 Multiple Key Exchanges (RFC 9370) Hybrid ML-KEM PFS & Child-SA Rekey Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ikev2-rfc9370-mlkem-pfs-sec/audit")
async def api_audit_fwv113a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IKEv2 Multiple Key Exchanges (RFC 9370) Hybrid ML-KEM PFS & Child-SA Rekey Guard audit."""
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
