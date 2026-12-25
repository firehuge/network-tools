"""Enterprise SMTP STARTTLS (RFC 3207) Stripping & Cipher-Downgrade Mail-Relay Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SMTP_STARTTLS_RFC3207_STRIP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3207 (SMTP Service Extension for Secure SMTP over Transport Layer Security - STARTTLS)', 'RFC 8461 / RFC 7672 (MTA-STS & DANE Strict TLS Enforcement Against STARTTLS Stripping)', 'CVE-2011-0411 / Command-Injection Across STARTTLS Boundary Mitigation', 'NIST SP 800-53 SC-8 / SC-13']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('starttls_plaintext_command_injection_pipeline_buffer_flushed', 'All perimeter MTAs and email firewalls flush buffered pre-TLS pipelined commands immediately upon `STARTTLS` (`RFC 3207`), blocking `CVE-2011-0411` plaintext command injection', 'CRITICAL', 25, 'Verify all perimeter MTAs and firewall SMTP proxies discard any pre-TLS pipelined bytes after `STARTTLS`.'), ('mandatory_tls_enforced_for_partner_gov_and_mta_sts_domains', 'Outbound MTAs enforce mandatory TLS (`encrypt`/`verify` via `MTA-STS` `RFC 8461`, `DANE` `RFC 7672`, or explicit partner TLS policy) so active `STARTTLS` stripping fails closed', 'CRITICAL', 25, 'Enable `MTA-STS` / `DANE` and explicit mandatory-TLS partner policies on all outbound enterprise MTAs.'), ('perimeter_fw_smtp_alg_never_strips_250_starttls_banner', 'Perimeter firewalls disable legacy cleartext SMTP ALG / `fixup protocol smtp` rules that corrupt or strip `250-STARTTLS` advertisements in `EHLO` banners', 'HIGH', 20, 'Disable legacy firewall SMTP inspection/fixup rules that strip or mangle `250-STARTTLS` capability announcements.'), ('smtp_tls_enforces_tls12_plus_and_disables_sslv3_rc4_export_ciphers', 'Inbound and outbound SMTP `STARTTLS` profiles enforce TLS 1.2/1.3 with AEAD/ECDHE ciphers and disable SSLv3, TLS 1.0/1.1, RC4, 3DES, and anonymous DH', 'HIGH', 15, 'Harden MTA `STARTTLS` cipher suites to TLS 1.2/1.3 ECDHE + AEAD only.'), ('starttls_downgrade_failures_and_cleartext_fallbacks_logged_siem', 'Failed `STARTTLS` negotiations, unexpected cleartext SMTP fallbacks, and certificate verification errors stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Export MTA `STARTTLS` failure and cleartext-fallback telemetry into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-mta-starttls-01', 'platform': 'postfix-exchange-proofpoint-mimecast-ironport-fortimail', 'cidr': '203.0.113.333/32', 'starttls_plaintext_command_injection_pipeline_buffer_flushed': True, 'mandatory_tls_enforced_for_partner_gov_and_mta_sts_domains': True, 'perimeter_fw_smtp_alg_never_strips_250_starttls_banner': True, 'smtp_tls_enforces_tls12_plus_and_disables_sslv3_rc4_export_ciphers': True, 'starttls_downgrade_failures_and_cleartext_fallbacks_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for smtp-starttls-rfc3207-strip-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('mail_relays') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_smtp_starttls_rfc3207_stripping_downgrade_fw_auditor',
        "title": 'Enterprise SMTP STARTTLS (RFC 3207) Stripping & Cipher-Downgrade Mail-Relay Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/smtp-starttls-rfc3207-strip-sec/audit")
async def api_audit_fwv123c(request: Request) -> Dict[str, Any]:
    """Run Enterprise SMTP STARTTLS (RFC 3207) Stripping & Cipher-Downgrade Mail-Relay Guard audit."""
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
