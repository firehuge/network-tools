"""Enterprise Harbor, JFrog Artifactory (8081/8082) & Sonatype Nexus Artifact-Registry Firewall Auditor.

Standard: SLSA Level 3 / NIST SP 800-218 SSDF / OWASP Supply Chain / NIST SP 800-53 SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HARBOR_ARTIFACTORY_NEXUS8081_REGISTRY_FW_SEC = [
    ('device_name', 'Artifact-registry or supply-chain firewall hostname', 'text'),
    ('registry_push_restricted_to_ci_runners', 'True when registry push/write access is restricted to verified CI runner CIDRs', 'bool'),
    ('prod_clusters_pull_only_signed_registry', 'True when production clusters are pull-only to internal registry and blocked from public registries', 'bool'),
    ('artifactory_nexus_admin_8081_isolated', 'True when Artifactory/Nexus backend 8081 and admin APIs are isolated behind TLS proxy', 'bool'),
    ('upstream_remote_mirror_egress_allowlisted', 'True when registry upstream mirror egress is strictly FQDN-allowlisted', 'bool'),
    ('registry_push_anomalies_logged_siem', 'True when unauthorized registry push attempts and egress denies are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('registry_push_restricted_to_ci_runners', 'Artifact/Container Registry Write/Push Endpoints Restricted Strictly to Verified CI Runner CIDRs', 25, 'Allow HTTP PUT/POST/PATCH pushes to Harbor, Artifactory, and Nexus solely from authenticated CI/CD build-runner subnets.'),
    ('prod_clusters_pull_only_signed_registry', 'Production Clusters Permitted Pull-Only Access to Internal Registry (Public DockerHub/PyPI Blocked)', 25, 'Block production workloads from pulling directly from public DockerHub, npm, or PyPI; enforce pull-only access to the vetted internal registry.'),
    ('artifactory_nexus_admin_8081_isolated', 'Artifactory Router (8082), Core (8081) & Nexus Admin Ports Isolated Behind TLS Proxy', 25, 'Block direct access to backend Artifactory 8081 and Nexus HTTP 8081; serve only HTTPS 443 with SSO and isolate admin APIs to SecOps VRF.'),
    ('upstream_remote_mirror_egress_allowlisted', 'Registry Upstream Remote-Cache Egress Allowlisted Strictly to Official Vendor Domains', 15, 'Restrict outbound firewall egress from the registry proxy strictly to official upstream mirror FQDNs to prevent SSRF and dependency confusion.'),
    ('registry_push_anomalies_logged_siem', 'Unauthorized Registry Push Attempts & Upstream Egress Denies Logged to SOC SIEM', 10, 'Log denied artifact-push attempts and anomalous registry egress to SOC SIEM for supply-chain poisoning detection.'),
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
        raw_items = [{'device_name': 'fw-registry-sc-01.example.com', 'registry_push_restricted_to_ci_runners': True, 'prod_clusters_pull_only_signed_registry': True, 'artifactory_nexus_admin_8081_isolated': True, 'upstream_remote_mirror_egress_allowlisted': True, 'registry_push_anomalies_logged_siem': True}, {'device_name': 'fw-legacy-repo-02.example.net', 'registry_push_restricted_to_ci_runners': False, 'prod_clusters_pull_only_signed_registry': False, 'artifactory_nexus_admin_8081_isolated': False, 'upstream_remote_mirror_egress_allowlisted': False, 'registry_push_anomalies_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV155C',
        "title": 'Enterprise Harbor, JFrog Artifactory (8081/8082) & Sonatype Nexus Artifact-Registry Firewall Auditor',
        "standard": 'SLSA Level 3 / NIST SP 800-218 SSDF / OWASP Supply Chain / NIST SP 800-53 SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/harbor-artifactory-nexus8081-registry-fw-sec/audit")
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


@router.get("/network/harbor-artifactory-nexus8081-registry-fw-sec/report.md")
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
