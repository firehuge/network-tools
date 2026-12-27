"""MetalLB, Cilium Hubble 4245 & kube-vip Kubernetes Speaker Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening, RFC 4271.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_METALLB_HUBBLE4245_KUBE_VIP_K8S_SPEAKER_FW_SEC = [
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

_CHECKS = [('KSPK-01', 'MetalLB / kube-vip BGP TCP 179 Permitted From Arbitrary Subnets', 'critical', 'Restrict BGP TCP 179 strictly to explicit ToR leaf-router /32 peers with TCP-MD5/AO and GTSM TTL=1.'), ('KSPK-02', 'Cilium Hubble Relay TCP 4245 or Hubble UI 12000 Exposed Broadly', 'critical', 'Restrict Hubble Relay 4245 and Hubble UI 12000 strictly to OOB platform-ops subnets over mTLS.'), ('KSPK-03', 'MetalLB Memberlist Gossip TCP/UDP 7946 Exposed Outside K8s Node VLAN', 'high', 'Keep MetalLB speaker memberlist 7946 strictly inside the private Kubernetes node subnet.'), ('KSPK-04', 'MetalLB / kube-vip Speaker Metrics TCP 7472/2112 Exposed to User/WAN Zones', 'high', 'Restrict speaker Prometheus metrics strictly to the internal monitoring scraper /32.'), ('KSPK-05', 'Unrestricted Outbound WAN Egress Permitted From K8s Speaker Nodes', 'medium', 'Limit K8s ingress-speaker egress strictly to approved container registries and control plane.'), ('KSPK-06', 'K8s Speaker Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all MetalLB, Hubble, and kube-vip firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*tcp-179.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:4245|12000).*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*7946.*action\\s+allow', re.I)),
    (3, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:7472|2112).*action\\s+allow', re.I)),
    (4, re.compile('from\\s+k8s-speaker\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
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
        "standards": "CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening, RFC 4271",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/metallb-hubble4245-kube-vip-k8s-speaker-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("MetalLB, Cilium Hubble 4245 & kube-vip Kubernetes Speaker Firewall Auditor")
    esc_std = html.escape("CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening, RFC 4271")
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


@router.get("/network/metallb-hubble4245-kube-vip-k8s-speaker-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# MetalLB, Cilium Hubble 4245 & kube-vip Kubernetes Speaker Firewall Auditor", "", "Standards: CIS Kubernetes Benchmark, NSA/CISA Kubernetes Hardening, RFC 4271", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/metallb-hubble4245-kube-vip-k8s-speaker-fw-sec/audit")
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
