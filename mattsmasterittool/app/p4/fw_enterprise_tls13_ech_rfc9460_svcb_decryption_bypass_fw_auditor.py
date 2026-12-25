"""Enterprise TLS 1.3 Encrypted Client Hello (ECH, RFC 9460) Decryption-Bypass & Inspection Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TLS13_ECH_RFC9460_BYPASS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 9460 (Service Binding and Parameter Specification via the DNS - HTTPS/SVCB RR)', 'IETF draft-ietf-tls-esni (TLS Encrypted Client Hello - ECH)', 'NSA / CISA Guidance on Enterprise TLS Inspection & Encrypted SNI Governance', 'NIST SP 800-53 SC-7 / SI-4']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('enterprise_dns_and_fw_govern_https_svcb_echconfig_records', 'Protective DNS resolvers and firewall DNS-Security profiles govern `HTTPS`/`SVCB` (`Type 65`/`64`, RFC 9460) `ech=` parameters on inspected zones so unmanaged ECH cannot blind SNI-based URL/DLP controls', 'CRITICAL', 25, 'Configure enterprise Protective DNS / firewall DNS profiles to strip or govern unmanaged `HTTPS`/`SVCB` `ech=` records on TLS-inspected zones.'), ('ngfw_tls_decryption_handles_ech_explicitly_without_silent_bypass', 'Next-Gen Firewalls and SWG proxies explicitly inspect or reject unexpected TLS 1.3 `encrypted_client_hello` (`0xfe0d`) extensions on managed corporate endpoints rather than failing open', 'CRITICAL', 25, 'Enable explicit TLS 1.3 ECH handling policy on NGFW/SWG TLS-decryption profiles to prevent silent URL/IPS bypass.'), ('managed_browser_policies_align_ech_and_doh_with_enterprise_ca', 'Managed endpoint browser policies align ECH and DoH behavior with enterprise TLS inspection and trusted corporate root CAs', 'HIGH', 20, 'Enforce managed browser enterprise policies aligning ECH/DoH settings with corporate TLS inspection requirements.'), ('privacy_exempt_categories_health_finance_bypass_decryption_explicitly', 'Regulated privacy categories (healthcare, banking, personal HR) are explicitly bypassed from TLS decryption via documented category allowlists rather than ad-hoc ECH evasion', 'HIGH', 15, 'Maintain an audited TLS decryption no-decrypt category list for regulated healthcare/financial destinations.'), ('unmanaged_ech_handshakes_and_sni_mismatch_blocks_logged_siem', 'Blocked unmanaged ECH handshakes, outer-vs-inner SNI mismatches, and `Type 65` ECH-strip counts stream telemetry to SIEM/SOC', 'MEDIUM', 15, 'Export TLS 1.3 ECH policy blocks and SNI-mismatch events into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ssl-ech-fw-01', 'platform': 'panos-fortios-zscaler-netskope-f5-proxy-squid', 'cidr': '192.0.2.264/32', 'enterprise_dns_and_fw_govern_https_svcb_echconfig_records': True, 'ngfw_tls_decryption_handles_ech_explicitly_without_silent_bypass': True, 'managed_browser_policies_align_ech_and_doh_with_enterprise_ca': True, 'privacy_exempt_categories_health_finance_bypass_decryption_explicitly': True, 'unmanaged_ech_handshakes_and_sni_mismatch_blocks_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tls13-ech-rfc9460-bypass-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tls_inspection_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_tls13_ech_rfc9460_svcb_decryption_bypass_fw_auditor',
        "title": 'Enterprise TLS 1.3 Encrypted Client Hello (ECH, RFC 9460) Decryption-Bypass & Inspection Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tls13-ech-rfc9460-bypass-sec/audit")
async def api_audit_fwv116d(request: Request) -> Dict[str, Any]:
    """Run Enterprise TLS 1.3 Encrypted Client Hello (ECH, RFC 9460) Decryption-Bypass & Inspection Guard audit."""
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
