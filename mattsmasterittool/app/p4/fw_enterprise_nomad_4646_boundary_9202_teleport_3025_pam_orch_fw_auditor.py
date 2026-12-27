"""Enterprise HashiCorp Nomad (4646/4647), Boundary (9200/9202) & Teleport (3025) PAM/Orchestrator Firewall Auditor.

Standard: NIST SP 800-207 Zero Trust / NIST SP 800-53 AC-2 / SC-7 / SC-8
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_NOMAD4646_BOUNDARY9202_TELEPORT3025_PAM_FW_SEC = [
    ('device_name', 'PAM or orchestrator-plane firewall hostname', 'text'),
    ('nomad_4646_4648_mtls_cluster_only', 'True when Nomad 4646-4648 are isolated with mandatory mTLS', 'bool'),
    ('boundary_9200_9202_controller_segmented', 'True when Boundary controller 9200 and worker 9202 are segmented', 'bool'),
    ('teleport_auth_3025_isolated_proxy_only', 'True when Teleport Auth 3025 is isolated behind Proxy 443/3080', 'bool'),
    ('target_hosts_block_direct_ssh_rdp_bypass', 'True when target subnets block direct SSH/RDP bypass outside PAM proxies', 'bool'),
    ('pam_orch_probes_logged_siem', 'True when unauthorized PAM/orchestrator probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('nomad_4646_4648_mtls_cluster_only', 'HashiCorp Nomad HTTP (4646), RPC (4647) & Serf (4648) Isolated with Mandatory mTLS', 25, 'Block Nomad 4646-4648 from WAN and campus zones; enforce mTLS and ACL tokens strictly from admin PAWs and cluster peers.'),
    ('boundary_9200_9202_controller_segmented', 'HashiCorp Boundary Controller API (9200) & Worker Proxy (9202) Segmented', 25, 'Isolate Boundary controller 9200/9201 from public WAN and restrict worker 9202 egress strictly to authorized target subnets.'),
    ('teleport_auth_3025_isolated_proxy_only', 'Teleport Auth Server TCP 3025 Isolated Strictly Behind Proxy Service (3080/443)', 25, 'Block direct client access to Teleport Auth TCP 3025; expose only MFA/SSO-protected Proxy HTTPS 443 and reverse-tunnel 3024.'),
    ('target_hosts_block_direct_ssh_rdp_bypass', 'Managed Target Subnets Block Direct SSH/RDP Bypass Outside PAM Workers/Proxies', 15, 'Drop direct SSH 22 and RDP 3389 to managed servers from user VLANs so all privileged sessions traverse audited PAM proxies.'),
    ('pam_orch_probes_logged_siem', 'Unauthorized TCP 3025/4646/4647/9200/9202 Probes Logged to SOC SIEM', 10, 'Log denied connections targeting Nomad, Boundary, and Teleport control-plane ports to SOC SIEM for PAM-compromise alerting.'),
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
        raw_items = [{'device_name': 'fw-pam-plane-01.example.com', 'nomad_4646_4648_mtls_cluster_only': True, 'boundary_9200_9202_controller_segmented': True, 'teleport_auth_3025_isolated_proxy_only': True, 'target_hosts_block_direct_ssh_rdp_bypass': True, 'pam_orch_probes_logged_siem': True}, {'device_name': 'fw-legacy-pam-02.example.org', 'nomad_4646_4648_mtls_cluster_only': False, 'boundary_9200_9202_controller_segmented': False, 'teleport_auth_3025_isolated_proxy_only': False, 'target_hosts_block_direct_ssh_rdp_bypass': False, 'pam_orch_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV155B',
        "title": 'Enterprise HashiCorp Nomad (4646/4647), Boundary (9200/9202) & Teleport (3025) PAM/Orchestrator Firewall Auditor',
        "standard": 'NIST SP 800-207 Zero Trust / NIST SP 800-53 AC-2 / SC-7 / SC-8',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/nomad4646-boundary9202-teleport3025-pam-fw-sec/audit")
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


@router.get("/network/nomad4646-boundary9202-teleport3025-pam-fw-sec/report.md")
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
