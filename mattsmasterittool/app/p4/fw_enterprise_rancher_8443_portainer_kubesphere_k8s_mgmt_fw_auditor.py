"""Rancher 8443, Portainer & KubeSphere Multi-Cluster K8s-Mgmt Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide, NIST SP 800-53 SC-7.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_RANCHER8443_PORTAINER_KUBESPHERE_K8S_MGMT_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('KMGT-01', 'Rancher Management Server TCP 8443 Exposed to Untrusted WAN', 'critical', 'Restrict Rancher management server strictly to OOB platform-admin subnets and downstream cluster agents.'), ('KMGT-02', 'Portainer UI/API TCP 9000 / Edge TCP 8000 Exposed Broadly', 'critical', 'Block cleartext Portainer 9000 and restrict TLS management/edge tunnel strictly to approved cluster IPs.'), ('KMGT-03', 'KubeSphere Console TCP 30880 Exposed to Untrusted or User Zones', 'critical', 'Restrict KubeSphere console NodePort/Ingress strictly to platform-admin subnets with SSO/MFA.'), ('KMGT-04', 'Multi-Cluster Mgmt Plane Permitted Arbitrary Outbound WAN Egress', 'high', 'Allowlist only required Helm/OCI registry FQDNs from K8s management planes; deny arbitrary WAN.'), ('KMGT-05', 'Unencrypted Cleartext Docker/Containerd Socket Forwarding Permitted', 'critical', 'Block TCP 2375/9000 cleartext container-management protocols across all firewall zones.'), ('KMGT-06', 'K8s-Mgmt Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all multi-cluster management allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*8443.*rancher.*action\\s+allow|rancher.*from\\s+(?:untrust|any).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:portainer|tcp-9000|tcp-8000).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*30880.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+k8s-mgmt\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-2375.*action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide, NIST SP 800-53 SC-7",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/rancher8443-portainer-kubesphere-k8s-mgmt-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Rancher 8443, Portainer & KubeSphere Multi-Cluster K8s-Mgmt Firewall Auditor")
    esc_std = html.escape("CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide, NIST SP 800-53 SC-7")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/rancher8443-portainer-kubesphere-k8s-mgmt-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Rancher 8443, Portainer & KubeSphere Multi-Cluster K8s-Mgmt Firewall Auditor", "", "Standards: CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening Guide, NIST SP 800-53 SC-7", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/rancher8443-portainer-kubesphere-k8s-mgmt-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)
