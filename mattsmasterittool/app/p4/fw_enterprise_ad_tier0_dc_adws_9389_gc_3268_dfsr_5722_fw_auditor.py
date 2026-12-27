"""Enterprise Active Directory Tier-0 DC (ADWS 9389, GC 3268/3269, DFSR 5722 & RPC 135) Firewall Auditor.

Standard: Microsoft AD Tier-0 Model / CIS Windows Server / NIST SP 800-53 SC-7 / AC-4
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_AD_TIER0_ADWS9389_GC3268_DFSR5722_FW_SEC = [
    ('device_name', 'Internal segmentation or Tier-0 DC firewall hostname', 'text'),
    ('gc_3268_cleartext_blocked_3269_enforced', 'True when cleartext GC 3268 is blocked and TLS GC 3269 is enforced', 'bool'),
    ('adws_9389_restricted_to_tier0_paws', 'True when ADWS 9389 is restricted to Tier-0 PAW subnets', 'bool'),
    ('dfsr_5722_dc_to_dc_only', 'True when DFSR 5722 and DRSUAPI replication are DC-to-DC only', 'bool'),
    ('dc_outbound_wan_egress_blocked', 'True when Domain Controllers are blocked from direct WAN egress', 'bool'),
    ('tier0_dc_probes_logged_siem', 'True when unauthorized Tier-0 DC probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('gc_3268_cleartext_blocked_3269_enforced', 'Cleartext Global Catalog TCP 3268 Blocked; TLS GC 3269 Enforced', 25, 'Block cleartext Global Catalog TCP 3268 across non-DC VLANs and require TLS-encrypted LDAPS GC TCP 3269.'),
    ('adws_9389_restricted_to_tier0_paws', 'AD Web Services TCP 9389 Restricted Strictly to Tier-0 Admin PAW Subnets', 25, 'Restrict ADWS TCP 9389 to hardened Tier-0 Privileged Access Workstations so compromised endpoints cannot enumerate AD via PowerShell.'),
    ('dfsr_5722_dc_to_dc_only', 'DFSR Replication TCP 5722 & Inter-DC RPC Restricted Strictly to DC-to-DC Traffic', 25, 'Permit DFSR TCP 5722 and DRSUAPI replication exclusively between authenticated Domain Controller IPs to block DCSync from member hosts.'),
    ('dc_outbound_wan_egress_blocked', 'Domain Controllers Blocked from Direct Internet/WAN Egress', 15, 'Deny all direct outbound internet HTTP/HTTPS/DNS egress from Tier-0 Domain Controllers; route updates only via internal WSUS/proxy.'),
    ('tier0_dc_probes_logged_siem', 'Unauthorized Tier-0 DC Port Probes (135/3268/5722/9389) Logged to SOC SIEM', 10, 'Stream all denied connections targeting Tier-0 DC ports to SOC SIEM as high-priority BloodHound/DCSync recon alerts.'),
]


def _grade(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "low"
    if score >= 80:
        return "B", "low"
    if score >= 70:
        return "C", "medium"
    if score >= 60:
        return "D", "high"
    return "F", "critical"


def audit_target(item: dict) -> dict:
    score = 0
    findings = []
    res = {'device_name': str(item.get('device_name') or "unnamed-target.example.com")}
    for key, label, weight, remediation in CHECKS:
        passed = bool(item.get(key, False))
        res[key] = passed
        if passed:
            score += weight
        else:
            findings.append({"control": key, "label": label, "weight": weight, "remediation": remediation})
    grade, risk = _grade(score)
    res["score"] = score
    res["grade"] = grade
    res["risk_level"] = risk
    res["findings"] = findings
    return res


def run_audit(payload: dict) -> dict:
    raw_items = payload.get("items") or payload.get("targets")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [{'device_name': 'fw-tier0-ad-01.example.com', 'gc_3268_cleartext_blocked_3269_enforced': True, 'adws_9389_restricted_to_tier0_paws': True, 'dfsr_5722_dc_to_dc_only': True, 'dc_outbound_wan_egress_blocked': True, 'tier0_dc_probes_logged_siem': True}, {'device_name': 'fw-legacy-ad-02.example.net', 'gc_3268_cleartext_blocked_3269_enforced': False, 'adws_9389_restricted_to_tier0_paws': False, 'dfsr_5722_dc_to_dc_only': False, 'dc_outbound_wan_egress_blocked': False, 'tier0_dc_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV153A',
        "title": 'Enterprise Active Directory Tier-0 DC (ADWS 9389, GC 3268/3269, DFSR 5722 & RPC 135) Firewall Auditor',
        "standard": 'Microsoft AD Tier-0 Model / CIS Windows Server / NIST SP 800-53 SC-7 / AC-4',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/ad-tier0-adws9389-gc3268-dfsr5722-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _ = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(run_audit(payload))


@router.get("/network/ad-tier0-adws9389-gc3268-dfsr5722-fw-sec/report.md")
async def md_report():
    report = run_audit({})
    lines = [
        f"# {report['title']}",
        "",
        f"- Standard: {report['standard']}",
        f"- Average Score: {report['average_score']}/100 (Grade {report['grade']}, Risk: {report['risk_level']})",
        "",
        "| Target | Score | Grade | Risk | Findings |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for item in report["items"]:
        lines.append(
            f"| {item['device_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)
