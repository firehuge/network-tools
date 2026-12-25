"""Enterprise OSPFv2/v3 Cryptographic Auth SHA-256/512 (RFC 5709 / RFC 7474) & Replay Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OSPF_SHA256_RFC5709_RFC7474_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5709 (OSPFv2 HMAC-SHA Cryptographic Authentication)', 'RFC 7474 (Security Extension for OSPFv2 When Using Manual Key Management)', 'RFC 7166 (Supporting Authentication Trailer for OSPFv3 - HMAC-SHA-256)', 'NSA / NIST SP 800-53 SC-8 / IA-3']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ospfv2_hmac_sha256_or_sha512_keychain_enforced_no_cleartext_md5', 'All OSPFv2 adjacencies enforce RFC 5709 `HMAC-SHA-256` or `HMAC-SHA-512` via rotating keychains, retiring cleartext and legacy MD5 authentication', 'CRITICAL', 25, 'Migrate all OSPFv2 interfaces from cleartext/MD5 to RFC 5709 `HMAC-SHA-256`/`HMAC-SHA-512` keychains.'), ('ospfv3_auth_trailer_rfc7166_or_ipsec_esp_enforced_on_ipv6', 'All OSPFv3 IPv6 adjacencies enforce RFC 7166 `HMAC-SHA-256` Authentication Trailer or IPsec ESP (RFC 4552) with zero unauthenticated hellos', 'CRITICAL', 25, 'Enable RFC 7166 Authentication Trailer (`HMAC-SHA-256`) or IPsec ESP on all OSPFv3 interfaces.'), ('passive_interface_default_blocks_rogue_ospf_adjacencies_on_user_vlans', '`passive-interface default` is enabled on every OSPF process so only explicitly approved router-to-router P2P links can form adjacencies', 'HIGH', 20, 'Enable `passive-interface default` and `no passive-interface` strictly on authorized routed transit links.'), ('keychain_hitless_rotation_and_rfc7474_replay_seq_guard_active', 'OSPF keychains schedule overlapping accept/send lifetimes for hitless rotation and maintain monotonic cryptographic sequence numbers (RFC 7474) across restarts', 'HIGH', 15, 'Configure overlapping OSPF keychain lifetimes (<= 90-180 days) and verify non-volatile sequence-number preservation.'), ('ospf_auth_failure_and_bad_seq_drops_streamed_to_siem', 'OSPF authentication failures, key-ID mismatches, and cryptographic sequence replay drops stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward `OSPF_AUTH_FAILURE` and replay-sequence drop syslog/SNMP traps into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-ospf-rtr-01', 'platform': 'iosxe-xr-junos-arista-frr-panos-fortios-vyos', 'cidr': '203.0.113.213/32', 'ospfv2_hmac_sha256_or_sha512_keychain_enforced_no_cleartext_md5': True, 'ospfv3_auth_trailer_rfc7166_or_ipsec_esp_enforced_on_ipv6': True, 'passive_interface_default_blocks_rogue_ospf_adjacencies_on_user_vlans': True, 'keychain_hitless_rotation_and_rfc7474_replay_seq_guard_active': True, 'ospf_auth_failure_and_bad_seq_drops_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ospf-sha256-rfc5709-rfc7474-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ospf_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ospf_sha256_rfc5709_rfc7474_crypto_auth_fw_auditor',
        "title": 'Enterprise OSPFv2/v3 Cryptographic Auth SHA-256/512 (RFC 5709 / RFC 7474) & Replay Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ospf-sha256-rfc5709-rfc7474-sec/audit")
async def api_audit_fwv111c(request: Request) -> Dict[str, Any]:
    """Run Enterprise OSPFv2/v3 Cryptographic Auth SHA-256/512 (RFC 5709 / RFC 7474) & Replay Guard audit."""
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
