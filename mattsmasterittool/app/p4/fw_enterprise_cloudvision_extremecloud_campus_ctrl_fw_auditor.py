"""Enterprise Arista CloudVision (CVP) / ExtremeCloud IQ Campus-Fabric Firewall Auditor (FWV224D).

Audits firewall segmentation and telemetry encryption for campus/DC switch controllers
(Arista CloudVision Portal/CVaaS, ExtremeCloud IQ):
- TerminAttr/gNMI streaming telemetry TCP/9910 mTLS enforcement
- Zero-Touch Provisioning (ZTP) DHCP/HTTP bootstrap VLAN isolation
- Cloud-controller outbound egress CIDR pinning
- Switch-to-switch management-plane lateral movement block and change-control API lockdown
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("vendor", "Campus controller vendor (arista_cvp, extremecloud_iq)", "text"),
    ("terminattr_mtls_enforced", "Whether TerminAttr/gNMI TCP/9910 uses mTLS certs", "bool"),
    ("ztp_vlan_isolated", "Whether ZTP bootstrap traffic is isolated from prod VLANs", "bool"),
    ("cloud_egress_pinned", "Whether controller SaaS egress is pinned to vendor CIDRs", "bool"),
    ("change_api_isolated", "Whether change-control API is restricted to admin/CI CIDRs", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_campus_ctrl(payload: dict[str, Any]) -> dict[str, Any]:
    vendor = str(payload.get("vendor") or "arista_cvp").strip().lower()
    terminattr_mtls_enforced = bool(payload.get("terminattr_mtls_enforced", False))
    ztp_vlan_isolated = bool(payload.get("ztp_vlan_isolated", False))
    cloud_egress_pinned = bool(payload.get("cloud_egress_pinned", False))
    change_api_isolated = bool(payload.get("change_api_isolated", False))
    mgmt_lateral_blocked = bool(payload.get("mgmt_lateral_blocked", False))

    findings: list[dict[str, Any]] = []
    if not terminattr_mtls_enforced:
        findings.append({
            "id": "FWV224D-001",
            "severity": "high",
            "title": "Switch streaming telemetry (TerminAttr/gNMI 9910) lacks mTLS",
            "detail": f"Enforce client-certificate mTLS between switches and {vendor} telemetry ingest.",
        })
    if not ztp_vlan_isolated:
        findings.append({
            "id": "FWV224D-002",
            "severity": "high",
            "title": "Zero-Touch Provisioning (ZTP) bootstrap reachable from production VLANs",
            "detail": "Restrict ZTP DHCP option-67/HTTPS bootstrap strictly to staging/onboarding VLAN.",
        })
    if not cloud_egress_pinned:
        findings.append({
            "id": "FWV224D-003",
            "severity": "medium",
            "title": "Campus controller cloud-management egress not pinned to vendor CIDRs",
            "detail": f"Allowlist only documented {vendor} SaaS control-plane IPs on perimeter firewalls.",
        })
    if not change_api_isolated:
        findings.append({
            "id": "FWV224D-004",
            "severity": "critical",
            "title": "Fabric change-control API accessible outside NetOps admin/CI VLAN",
            "detail": f"Restrict {vendor} change-control and configlet push APIs strictly to PAW/CI CIDRs.",
        })
    if not mgmt_lateral_blocked:
        findings.append({
            "id": "FWV224D-005",
            "severity": "medium",
            "title": "Switch management VLAN permits unrestricted peer-to-peer lateral traffic",
            "detail": "Apply private-VLAN or firewall isolation so switches communicate only with controllers and AAA.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.cloudvision_extremecloud_campus_ctrl.v1",
        "vendor": vendor,
        "terminattr_mtls_enforced": terminattr_mtls_enforced,
        "ztp_vlan_isolated": ztp_vlan_isolated,
        "cloud_egress_pinned": cloud_egress_pinned,
        "change_api_isolated": change_api_isolated,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/cloudvision-extremecloud-campus-ctrl/audit")
async def api_audit_campus_ctrl(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_campus_ctrl(payload))


@router.get("/network/cloudvision-extremecloud-campus-ctrl/report.md")
async def md_report_campus_ctrl(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_campus_ctrl({"vendor": "arista_cvp", "terminattr_mtls_enforced": True, "ztp_vlan_isolated": True, "cloud_egress_pinned": True, "change_api_isolated": True, "mgmt_lateral_blocked": True})
    lines = [
        "# Campus-Fabric Controller Firewall Audit Report",
        f"- Vendor: `{res['vendor']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
