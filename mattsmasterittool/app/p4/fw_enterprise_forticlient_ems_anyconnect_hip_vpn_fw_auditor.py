"""Enterprise FortiClient EMS / Cisco Secure Client / GlobalProtect HIP VPN Firewall Auditor (FWV225B).

Audits firewall segmentation and endpoint-posture enforcement for enterprise VPN
endpoint management servers (FortiClient EMS, Cisco AnyConnect/Secure Client ISE posture,
Palo Alto GlobalProtect HIP):
- EMS telemetry TCP/8013 mTLS & reverse-proxy isolation (never directly exposed to internet)
- Mandatory HIP/posture quarantine VLAN enforcement before full corporate access
- Split-tunnel DNS leak prevention and full-tunnel enforcement for privileged groups
- Admin console 443/8443 isolated to PAW/management VLAN and CRL/OCSP egress pinning
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("platform", "VPN endpoint posture platform (forticlient_ems, cisco_secure_client, globalprotect_hip)", "text"),
    ("telemetry_proxy_isolated", "Whether EMS/posture telemetry TCP/8013 is behind DMZ proxy with mTLS", "bool"),
    ("hip_quarantine_enforced", "Whether non-compliant endpoints are quarantined by firewall policy", "bool"),
    ("split_dns_leak_blocked", "Whether VPN split-tunnel DNS leaks are blocked", "bool"),
    ("admin_console_isolated", "Whether EMS/VPN management console is isolated to admin VLAN", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_ems_hip_vpn(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "forticlient_ems").strip().lower()
    telemetry_proxy_isolated = bool(payload.get("telemetry_proxy_isolated", False))
    hip_quarantine_enforced = bool(payload.get("hip_quarantine_enforced", False))
    split_dns_leak_blocked = bool(payload.get("split_dns_leak_blocked", False))
    admin_console_isolated = bool(payload.get("admin_console_isolated", False))
    crl_ocsp_pinned = bool(payload.get("crl_ocsp_pinned", False))

    findings: list[dict[str, Any]] = []
    if not telemetry_proxy_isolated:
        findings.append({
            "id": "FWV225B-001",
            "severity": "critical",
            "title": "Endpoint posture telemetry port (TCP/8013) directly exposed to internet",
            "detail": f"Place {platform} telemetry behind DMZ proxy/WAF with mTLS; never DNAT directly to internal EMS.",
        })
    if not hip_quarantine_enforced:
        findings.append({
            "id": "FWV225B-002",
            "severity": "high",
            "title": "Failed HIP/endpoint posture checks do not trigger firewall quarantine",
            "detail": "Enforce dynamic quarantine policy on VPN firewall when EDR/disk-encryption/patch posture fails.",
        })
    if not split_dns_leak_blocked:
        findings.append({
            "id": "FWV225B-003",
            "severity": "high",
            "title": "VPN clients leak internal DNS or bypass protective DNS via split-tunnel",
            "detail": "Force DNS resolution inside VPN tunnel and block unauthorized external UDP/53 and DoH.",
        })
    if not admin_console_isolated:
        findings.append({
            "id": "FWV225B-004",
            "severity": "critical",
            "title": "EMS/VPN posture admin console reachable from general user VLANs",
            "detail": f"Restrict {platform} admin HTTPS/SSH strictly to PAW/security-admin CIDR.",
        })
    if not crl_ocsp_pinned:
        findings.append({
            "id": "FWV225B-005",
            "severity": "medium",
            "title": "VPN certificate revocation (CRL/OCSP) egress unpinned or fail-open",
            "detail": "Pin CRL/OCSP responder egress on VPN gateway and alert on revocation lookup failures.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.forticlient_ems_anyconnect_hip_vpn.v1",
        "platform": platform,
        "telemetry_proxy_isolated": telemetry_proxy_isolated,
        "hip_quarantine_enforced": hip_quarantine_enforced,
        "split_dns_leak_blocked": split_dns_leak_blocked,
        "admin_console_isolated": admin_console_isolated,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/forticlient-ems-anyconnect-hip-vpn/audit")
async def api_audit_ems_hip_vpn(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_ems_hip_vpn(payload))


@router.get("/network/forticlient-ems-anyconnect-hip-vpn/report.md")
async def md_report_ems_hip_vpn(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_ems_hip_vpn({"platform": "forticlient_ems", "telemetry_proxy_isolated": True, "hip_quarantine_enforced": True, "split_dns_leak_blocked": True, "admin_console_isolated": True, "crl_ocsp_pinned": True})
    lines = [
        "# VPN Endpoint-Posture (EMS/HIP) Firewall Audit Report",
        f"- Platform: `{res['platform']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
