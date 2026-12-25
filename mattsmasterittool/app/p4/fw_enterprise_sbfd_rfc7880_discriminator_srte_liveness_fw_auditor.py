"""Enterprise Seamless BFD (S-BFD RFC 7880 / RFC 7881) Discriminator Anti-Spoofing & SR-TE Liveness Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SBFD_DISCRIMINATOR_SRTE_LIVENESS_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('udp_7784_sbfd_reflector_edge_acl_blocked', 'Perimeter and customer-facing interfaces block external UDP/7784 Seamless BFD reflector packets so outsiders cannot spoof liveness', 'CRITICAL', 25, 'Drop UDP destination port 7784 at all ASBR, NNI, and customer-edge ACLs while permitting S-BFD only between loopback /32 prefixes.'), ('igp_bgp_ls_advertised_discriminator_binding', 'S-BFD initiator sessions bind strictly to globally unique local discriminators advertised via authenticated IS-IS/OSPF/BGP-LS TLVs', 'CRITICAL', 25, 'Bind S-BFD discriminators to authenticated IGP/BGP-LS reflector advertisements and reject unadvertised or colliding discriminators.'), ('sbfd_reflector_cpp_rate_limit_and_gtsm', 'S-BFD stateless reflectors enforce Control-Plane Policing (CoPP) rate limits and TTL/GTSM checks to prevent UDP reflection amplification', 'HIGH', 20, 'Apply hardware CoPP policers and strict source-prefix filters on S-BFD UDP/7784 reflectors to stop spoofed packet amplification.'), ('srte_policy_sbfd_multiplier_and_dampening', 'SR-TE candidate-path S-BFD liveness enforces bounded detect-multipliers (>=3) and flap dampening to avoid micro-burst blackholing', 'HIGH', 15, 'Configure S-BFD multiplier >=3 and SR-TE path-invalidation hold-down timers to prevent false failovers under transient congestion.'), ('sbfd_reflector_drop_and_srte_switchover_siem', 'S-BFD reflector CoPP drops, unknown-discriminator probes, and SR-TE liveness failovers stream telemetry to central SIEM', 'MEDIUM', 15, 'Forward S-BFD state-down and CoPP drop counters via gNMI/syslog to NOC/SIEM for rapid SR-TE and spoof-probe detection.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'srte-sbfd-reflector-01', 'platform': 'iosxr-junos-eos-sbfd-srte', 'cidr': '198.51.100.251/32', 'udp_7784_sbfd_reflector_edge_acl_blocked': True, 'igp_bgp_ls_advertised_discriminator_binding': True, 'sbfd_reflector_cpp_rate_limit_and_gtsm': True, 'srte_policy_sbfd_multiplier_and_dampening': True, 'sbfd_reflector_drop_and_srte_switchover_siem': True}

_STANDARDS: list[str] = ['RFC 7880 (Seamless BFD)', 'RFC 7881 (S-BFD IPv4/IPv6/MPLS)', 'RFC 7882 (S-BFD Use Cases)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("sbfd_nodes")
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


@router.post("/api/v1/network/sbfd-discriminator-srte-liveness-sec/audit")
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
