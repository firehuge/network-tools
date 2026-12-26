"""Enterprise HashiCorp Vault (8200/8201) & Consul (8500/8300) Secrets/Mesh Control-Plane Firewall Auditor.

Standard: NIST SP 800-53 SC-12 / SC-7 / Zero Trust Architecture SP 800-207
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_VAULT8200_CONSUL8500_SECRETS_FW_SEC = [
    ('device_name', 'Secrets-plane firewall or zero-trust gateway hostname', 'text'),
    ('vault_8200_tls_internal_only', 'True when Vault API 8200 enforces TLS and zero WAN exposure', 'bool'),
    ('vault_cluster_8201_peer_only', 'True when Vault HA cluster port 8201 is restricted to peer nodes only', 'bool'),
    ('consul_8500_http_blocked_8501_mtls', 'True when cleartext Consul 8500 is blocked and HTTPS 8501 uses mTLS/ACLs', 'bool'),
    ('consul_rpc_serf_8300_8302_isolated', 'True when Consul RPC 8300 and Serf 8301-8302 are cluster-only with encryption', 'bool'),
    ('secrets_plane_probes_logged_siem', 'True when unauthorized Vault/Consul probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('vault_8200_tls_internal_only', 'Vault API TCP 8200 Enforces TLS 1.2+ & Zero Public WAN Exposure', 25, 'Block TCP 8200 at external perimeters; allow internal workload access over TLS 1.2+ with AppRole/OIDC/K8s auth only.'),
    ('vault_cluster_8201_peer_only', 'Vault HA Cluster Port TCP 8201 Restricted Strictly to Vault Peer Nodes', 25, 'Restrict TCP 8201 strictly between Vault cluster server IPs to protect Raft consensus and request forwarding.'),
    ('consul_8500_http_blocked_8501_mtls', 'Cleartext Consul HTTP 8500 Blocked; HTTPS 8501 Enforces ACL Tokens & mTLS', 25, 'Disable/block cleartext Consul 8500 and require HTTPS 8501 with default-deny ACL tokens and mTLS.'),
    ('consul_rpc_serf_8300_8302_isolated', 'Consul Server RPC (8300) & Serf Gossip (8301/8302) Isolated with Gossip Encryption', 15, 'Restrict TCP 8300 and TCP/UDP 8301-8302 to cluster member subnets only with AES-GCM gossip encryption enabled.'),
    ('secrets_plane_probes_logged_siem', 'Unauthorized Vault 8200/8201 & Consul 8500/8300 Probes Logged to SIEM', 10, 'Log all denied connections to Vault and Consul control-plane ports immediately to SOC SIEM as high-priority alerts.'),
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
        raw_items = [{'device_name': 'fw-secrets-plane-01.example.com', 'vault_8200_tls_internal_only': True, 'vault_cluster_8201_peer_only': True, 'consul_8500_http_blocked_8501_mtls': True, 'consul_rpc_serf_8300_8302_isolated': True, 'secrets_plane_probes_logged_siem': True}, {'device_name': 'fw-legacy-consul-02.example.org', 'vault_8200_tls_internal_only': False, 'vault_cluster_8201_peer_only': False, 'consul_8500_http_blocked_8501_mtls': False, 'consul_rpc_serf_8300_8302_isolated': False, 'secrets_plane_probes_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV151D',
        "title": 'Enterprise HashiCorp Vault (8200/8201) & Consul (8500/8300) Secrets/Mesh Control-Plane Firewall Auditor',
        "standard": 'NIST SP 800-53 SC-12 / SC-7 / Zero Trust Architecture SP 800-207',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/vault8200-consul8500-secrets-fw-sec/audit")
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


@router.get("/network/vault8200-consul8500-secrets-fw-sec/report.md")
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
