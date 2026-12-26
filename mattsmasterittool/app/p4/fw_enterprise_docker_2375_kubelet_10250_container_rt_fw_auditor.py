"""Enterprise Docker (TCP 2375) & Kubernetes Kubelet (TCP 10250/10255) Container-Runtime Perimeter Firewall Auditor.

Standard: CIS Kubernetes Benchmark / CIS Docker Benchmark / NIST SP 800-190 / SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DOCKER2375_KUBELET10250_RT_FW_SEC = [
    ('device_name', 'Cluster firewall or CNI segmentation gateway hostname', 'text'),
    ('docker_tcp2375_blocked', 'True when cleartext Docker TCP 2375 is blocked globally', 'bool'),
    ('kubelet_ro_10255_blocked', 'True when unauthenticated Kubelet read-only TCP 10255 is blocked', 'bool'),
    ('kubelet_10250_cp_only', 'True when Kubelet TCP 10250 is restricted to control-plane API servers only', 'bool'),
    ('etcd_2379_2380_cp_only', 'True when etcd TCP 2379-2380 are isolated to control-plane nodes only', 'bool'),
    ('container_rt_probes_logged', 'True when unauthorized container-runtime probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('docker_tcp2375_blocked', 'Unauthenticated Cleartext Docker Daemon TCP 2375 Blocked Globally', 25, 'Deny TCP 2375 across all network zones; bind Docker strictly to local Unix socket or mTLS TCP 2376 inside management VRFs.'),
    ('kubelet_ro_10255_blocked', 'Unauthenticated Kubelet Read-Only Port TCP 10255 Blocked Globally', 25, 'Disable --read-only-port (set 0) and block TCP 10255 across all firewall and CNI network policies.'),
    ('kubelet_10250_cp_only', 'Kubelet API TCP 10250 Restricted Strictly to Control-Plane API Servers', 25, 'Allow TCP 10250 only from Kubernetes API server control-plane IPs with mTLS client-cert authentication; block pod/WAN access.'),
    ('etcd_2379_2380_cp_only', 'etcd Client/Peer Ports TCP 2379-2380 Isolated to Control-Plane Nodes Only', 15, 'Segment TCP 2379 and 2380 strictly between Kubernetes control-plane nodes with peer/client mTLS.'),
    ('container_rt_probes_logged', 'Unauthorized TCP 2375/2379/10250/10255 Probes Logged to SOC SIEM', 10, 'Log denied container-runtime API probes to SIEM to catch cryptojacking and cluster-takeover scanners.'),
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
        raw_items = [{'device_name': 'fw-k8s-edge-01.example.com', 'docker_tcp2375_blocked': True, 'kubelet_ro_10255_blocked': True, 'kubelet_10250_cp_only': True, 'etcd_2379_2380_cp_only': True, 'container_rt_probes_logged': True}, {'device_name': 'fw-legacy-docker-02.example.org', 'docker_tcp2375_blocked': False, 'kubelet_ro_10255_blocked': False, 'kubelet_10250_cp_only': False, 'etcd_2379_2380_cp_only': False, 'container_rt_probes_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV150B',
        "title": 'Enterprise Docker (TCP 2375) & Kubernetes Kubelet (TCP 10250/10255) Container-Runtime Perimeter Firewall Auditor',
        "standard": 'CIS Kubernetes Benchmark / CIS Docker Benchmark / NIST SP 800-190 / SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/docker2375-kubelet10250-rt-fw-sec/audit")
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


@router.get("/network/docker2375-kubelet10250-rt-fw-sec/report.md")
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
