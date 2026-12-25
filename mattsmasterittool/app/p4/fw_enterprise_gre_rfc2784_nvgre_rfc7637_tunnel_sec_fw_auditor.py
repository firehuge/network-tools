"""Enterprise GRE (RFC 2784 / IP Proto 47) & NVGRE (RFC 7637) Unencrypted Tunnel Block & Key-Spoofing Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_GRE_NVGRE_UNENCRYPTED_TUNNEL_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('raw_ip_proto_47_blocked_at_untrusted_perimeter', 'Untrusted internet and partner perimeter ACLs drop raw unencrypted IP protocol 47 (GRE) packets unless explicitly pinned to IPsec', 'CRITICAL', 25, 'Deny IP protocol 47 on all untrusted WAN/edge firewall zones and allow GRE exclusively inside IPsec ESP transport/tunnel SAs.'), ('gre_over_ipsec_esp_and_rfc2890_key_seq_enforced', 'All operational GRE/mGRE tunnels are encrypted with IPsec ESP (AES-256-GCM) and bind RFC 2890 tunnel keys + sequence validation', 'CRITICAL', 25, 'Attach IPsec protection profiles to every GRE tunnel interface and enforce per-tunnel keys to block cleartext injection.'), ('nvgre_vsid_tenant_boundary_isolated_to_underlay_vrf', 'Data-center NVGRE (RFC 7637) VSID overlay traffic is confined to a dedicated non-routable underlay VRF unreachable from tenant/edge networks', 'HIGH', 20, 'Isolate NVGRE hypervisor VTEP underlay subnets from tenant and internet routing tables with strict border-leaf ACLs.'), ('gre_keepalive_spoof_guard_and_pmtud_mss_clamp', 'GRE endpoints disable unauthenticated remote keepalive reflection and enforce TCP MSS clamping + strict tunnel-source validation', 'HIGH', 15, 'Disable unauthenticated GRE keepalive responders on untrusted interfaces and clamp TCP MSS to avoid fragmentation-based evasion.'), ('unauthorized_proto_47_and_vsid_drop_siem_alerts', 'Unauthorized IP protocol 47 hits, mismatched GRE keys, and rogue NVGRE VSID drops stream alerts to central SIEM', 'MEDIUM', 15, 'Log and alert on all denied protocol-47 and invalid GRE-key packets in SIEM to catch covert-tunnel exfiltration attempts.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'wan-gre-ipsec-gw-01', 'platform': 'iosxe-panos-fortios-gre', 'cidr': '192.0.2.195/32', 'raw_ip_proto_47_blocked_at_untrusted_perimeter': True, 'gre_over_ipsec_esp_and_rfc2890_key_seq_enforced': True, 'nvgre_vsid_tenant_boundary_isolated_to_underlay_vrf': True, 'gre_keepalive_spoof_guard_and_pmtud_mss_clamp': True, 'unauthorized_proto_47_and_vsid_drop_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 2784 (GRE)', 'RFC 2890 (GRE Key/Seq)', 'RFC 7637 (NVGRE)', 'NIST SP 800-53 SC-8']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("gre_gateways")
    items = [x for x in raw_items if isinstance(x, dict)] if isinstance(raw_items, list) and raw_items else [_DEFAULT_ITEM]

    findings: list[dict[str, Any]] = []
    total_possible = 0
    total_earned = 0

    for item in items:
        target = str(item.get("name") or item.get("host") or "unnamed-target")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        for key, desc, severity, weight, remediation in _CHECKS:
            total_possible += weight
            if bool(item.get(key, False)):
                total_earned += weight
            else:
                findings.append(
                    {
                        "target": target,
                        "platform": platform,
                        "cidr": cidr,
                        "control": key,
                        "severity": severity,
                        "description": desc,
                        "remediation": remediation,
                    }
                )

    score = int(round((total_earned / total_possible) * 100)) if total_possible else 0
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    if crit > 0 or score < 70:
        status = "FAIL"
    elif high > 0 or score < 90:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "score": score,
        "audited_count": len(items),
        "critical_findings": crit,
        "high_findings": high,
        "findings": findings,
        "standards": list(_STANDARDS),
    }


@router.post("/api/v1/network/gre-nvgre-unencrypted-tunnel-sec/audit")
async def audit_endpoint(request: Request) -> dict[str, Any]:
    """Authenticated audit endpoint."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router with FastAPI app."""
    app.include_router(router)
