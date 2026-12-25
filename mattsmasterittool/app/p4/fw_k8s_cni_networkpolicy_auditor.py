"""Kubernetes CNI NetworkPolicy & East-West Pod Micro-Segmentation Auditor.

Audits Kubernetes namespaces against the NSA/CISA Kubernetes Hardening Guide
and CIS Kubernetes Benchmark for:
- Missing default-deny ingress and default-deny egress NetworkPolicies
- Unblocked cloud metadata service (IMDS) from application pods
- Non-eBPF / unenforced CNI network policy engine
- Unrestricted pod egress lacking FQDN/CIDR allow-listing
- Missing kube-system / control-plane isolation.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_K8S_CNI_NETPOL = [
    ("namespaces_evaluated", "Total Kubernetes namespaces audited", "int"),
    ("k8s_netpol_score", "Kubernetes CNI east-west micro-segmentation score (0-100)", "int"),
    ("missing_default_deny", "Namespaces lacking default-deny ingress/egress NetworkPolicy", "int"),
    ("imds_exposed_namespaces", "Namespaces allowing pod access to cloud metadata (IMDS)", "int"),
    ("unenforced_cni_namespaces", "Namespaces without active CNI NetworkPolicy enforcement", "int"),
    ("nsa_cisa_compliant", "True when score >= 85 and zero IMDS/default-deny criticals", "bool"),
]


def audit_k8s_cni_networkpolicies(namespaces: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(namespaces or [])
    findings: list[dict[str, Any]] = []
    no_deny = 0
    imds_exp = 0
    no_cni = 0
    penalties = 0

    for ns in items:
        name = str(ns.get("name", "default"))
        deny_in = bool(ns.get("default_deny_ingress", False))
        deny_out = bool(ns.get("default_deny_egress", False))
        cni_ok = bool(ns.get("cni_ebpf_enforced", False))
        fqdn_out = bool(ns.get("egress_fqdn_restricted", False))
        ks_iso = bool(ns.get("kube_system_isolated", False))
        imds_blk = bool(ns.get("metadata_imds_blocked", False))

        issues: list[str] = []
        sev = "low"

        if not cni_ok:
            no_cni += 1
            penalties += 30
            sev = "critical"
            issues.append("CNI plugin does not enforce NetworkPolicy (policies are no-op)")
        if not imds_blk:
            imds_exp += 1
            penalties += 25
            sev = "critical"
            issues.append("Cloud metadata endpoint (IMDS) not blocked from pod egress")
        if not deny_in or not deny_out:
            no_deny += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("Missing default-deny ingress and/or egress NetworkPolicy")
        if not fqdn_out:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("Pod egress lacks FQDN/CIDR allow-list restriction")
        if not ks_iso:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("Control-plane / kube-system namespace access not isolated")

        if issues:
            findings.append({"namespace": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "namespaces_evaluated": len(items),
        "k8s_netpol_score": score,
        "missing_default_deny": no_deny,
        "imds_exposed_namespaces": imds_exp,
        "unenforced_cni_namespaces": no_cni,
        "nsa_cisa_compliant": score >= 85 and no_cni == 0 and imds_exp == 0,
        "findings": findings,
    }


def render_k8s_cni_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Kubernetes CNI NetworkPolicy & East-West Micro-Segmentation Audit",
        f"- **Namespaces Audited:** `{res['namespaces_evaluated']}` | **Score:** `{res['k8s_netpol_score']}/100` (NSA/CISA Ready: `{res['nsa_cisa_compliant']}`)",
        f"- **Unenforced CNI:** `{res['unenforced_cni_namespaces']}` | **IMDS Exposed:** `{res['imds_exposed_namespaces']}` | **Missing Default-Deny:** `{res['missing_default_deny']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['namespace']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-cni-networkpolicy/audit")
async def api_audit_k8s_cni(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_k8s_cni_networkpolicies(body.get("namespaces"))
    return JSONResponse(res)


@router.post("/network/k8s-cni-networkpolicy/audit.md")
async def ui_audit_k8s_cni_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_k8s_cni_networkpolicies(body.get("namespaces"))
    return PlainTextResponse(render_k8s_cni_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
