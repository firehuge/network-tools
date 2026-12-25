"""Enterprise IPsec ESP Anti-Replay Window (RFC 4303) & 64-Bit Extended Sequence Number (ESN, RFC 4304) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPSEC_ESP_ESN_RFC4303_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4303 (IP Encapsulating Security Payload ESP)', 'RFC 4304 (Extended Sequence Number ESN Addendum)', 'RFC 6479 (IPsec Anti-Replay Algorithm Without Bit Shifting)', 'NIST SP 800-77 Rev 1 (IPsec VPNs)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('esp_anti_replay_window_enabled_and_sized_for_link_rate', 'IPsec ESP anti-replay protection is enabled on all tunnels with window size >= 64 packets (or >= 1024 on 10G+ QoS-reordered links)', 'CRITICAL', 25, 'Enable ESP anti-replay (`set replay-window` / `crypto ipsec security-association replay window-size 1024`) on every IPsec SA.'), ('extended_sequence_numbers_64bit_esn_enabled_high_rate', '64-bit Extended Sequence Numbers (ESN, RFC 4304) are negotiated on >= 1 Gbps IPsec tunnels to prevent 32-bit sequence wrap before rekey', 'CRITICAL', 25, 'Enable ESN (`esn` in IKEv2 child SA proposal) on all high-throughput IPsec VPN gateways.'), ('sa_volume_and_time_rekey_limits_enforced_before_wrap', 'Both byte-volume and time-based SA lifetimes trigger rekey well before 2^32 packets or cipher block-wear thresholds', 'HIGH', 20, 'Configure strict IPsec SA rekey lifetimes (e.g., <= 3600s and byte-count cap) to prevent sequence exhaustion and key wear.'), ('aead_aes_gcm_or_hmac_sha256_integrity_mandatory', 'ESP transforms require authenticated encryption (AES-256-GCM) or SHA-256/384 HMAC integrity (zero NULL-auth or SHA-1/MD5 ESP SAs)', 'HIGH', 15, 'Remove legacy SHA-1/MD5 and encryption-only ESP transforms; standardize on AES-256-GCM-16.'), ('esp_replay_drop_and_icv_failure_counters_streamed_siem', 'ESP anti-replay drops, ICV authentication failures, and SA sequence-wrap warnings stream real-time alerts to SIEM', 'MEDIUM', 15, 'Export IPsec ESP replay-drop and ICV-mismatch syslog/telemetry events into SIEM for replay-attack detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-ipsec-gw-01', 'platform': 'panos-fortios-iosxe-junos-strongswan', 'cidr': '198.51.100.10/32', 'esp_anti_replay_window_enabled_and_sized_for_link_rate': True, 'extended_sequence_numbers_64bit_esn_enabled_high_rate': True, 'sa_volume_and_time_rekey_limits_enforced_before_wrap': True, 'aead_aes_gcm_or_hmac_sha256_integrity_mandatory': True, 'esp_replay_drop_and_icv_failure_counters_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipsec-esp-esn-rfc4303-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipsec_tunnels') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipsec_esp_esn_rfc4303_anti_replay_fw_auditor',
        "title": 'Enterprise IPsec ESP Anti-Replay Window (RFC 4303) & 64-Bit Extended Sequence Number (ESN, RFC 4304) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipsec-esp-esn-rfc4303-sec/audit")
async def api_audit_fwv103a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPsec ESP Anti-Replay Window (RFC 4303) & 64-Bit Extended Sequence Number (ESN, RFC 4304) Guard audit."""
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
