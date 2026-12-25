"""Enterprise MPLS LDP (RFC 5036) & Targeted-LDP TCP-AO/MD5 Auth, GTSM & Label-Space Boundary Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MPLS_LDP_TARGETED_SESSION_AUTH_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('ldp_tcp_646_md5_or_tcp_ao_auth_enforced', 'All MPLS LDP TCP/646 peerings require TCP-AO or MD5 cryptographic authentication with per-peer keychains', 'CRITICAL', 25, 'Enable TCP-AO or MD5 authentication on every MPLS LDP peering so rogue nodes cannot inject forged label bindings.'), ('targeted_ldp_hello_accept_strict_acl_only', 'Targeted-LDP UDP/646 discovery accepts Hellos exclusively from an explicit loopback /32 allowlist (default reject unsolicited tLDP)', 'CRITICAL', 25, 'Configure `mpls ldp discovery targeted-hello accept from <ACL>` and block UDP/TCP 646 at all untrusted customer/NNI boundaries.'), ('ldp_gtsm_ttl_255_and_label_advertise_filter', 'Directly connected LDP sessions enforce RFC 6720 GTSM (TTL=255) and explicit label-advertisement prefix-lists (loopbacks only)', 'HIGH', 20, 'Enable LDP GTSM and restrict LDP FEC label advertisements to core loopback /32 prefixes rather than full customer routing tables.'), ('ldp_igp_sync_and_session_protection_bounded', 'MPLS LDP-IGP synchronization (RFC 5443) and session-protection hold timers are configured to prevent transient blackholes', 'HIGH', 15, 'Enable LDP-IGP sync on core P/PE links with bounded holddown timers so traffic never enters unlabeled blackhole paths.'), ('ldp_auth_fail_and_unsolicited_tldp_siem_alerts', 'LDP TCP/646 authentication failures, unsolicited targeted-LDP probes, and unexpected label-session flaps stream alerts to SIEM', 'MEDIUM', 15, 'Export MPLS LDP session-down, auth-failure, and CoPP UDP/646 drop counters to NOC/SIEM for rapid label-spoofing detection.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'core-mpls-ldp-pe-01', 'platform': 'iosxr-junos-eos-mpls-ldp', 'cidr': '192.0.2.187/32', 'ldp_tcp_646_md5_or_tcp_ao_auth_enforced': True, 'targeted_ldp_hello_accept_strict_acl_only': True, 'ldp_gtsm_ttl_255_and_label_advertise_filter': True, 'ldp_igp_sync_and_session_protection_bounded': True, 'ldp_auth_fail_and_unsolicited_tldp_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 5036 (MPLS LDP)', 'RFC 5920 (MPLS Security)', 'RFC 6720 (LDP GTSM)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("ldp_routers")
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


@router.post("/api/v1/network/mpls-ldp-targeted-session-auth-sec/audit")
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
