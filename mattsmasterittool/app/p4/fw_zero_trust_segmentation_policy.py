"""Zero-Trust Policy-as-Code, Identity-Aware Micro-Perimeter & Continuous-Verification Auditor (NIST SP 800-207).

Audits OPA/Rego, Cilium, Palo Alto User-ID/App-ID, Illumio, and Terraform/GitOps network policies:
- Explicit default-deny / implicit-deny baseline with zero implicit trust by IP/subnet alone.
- Identity-aware & application-layer (L7 App-ID / SPIFFE / User-ID) policy matching.
- Continuous session verification & dynamic risk-based re-authentication / quarantine triggers.
- Policy-as-Code GitOps review, automated CI validation, and drift detection.
- Short-lived workload credentials / mTLS SPIFFE-IDs replacing static firewall IP allowlists.
- Policy-evaluation deny/allow telemetry streamed to SIEM/SOAR.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_ZERO_TRUST_POLICY = (
    ("vendor", "Detected or specified Zero-Trust policy engine / platform"),
    ("zt_policy_score", "NIST SP 800-207 / DoD ZTRA Zero-Trust policy score (0-100)", "int"),
    ("zt_policy_grade", "Zero-Trust policy letter grade (A-F)"),
    ("nist_800_207_ready", "Whether Zero-Trust policy meets NIST SP 800-207 & DoD ZTRA baseline", "bool"),
    ("checks", "Per-control default-deny, identity-aware & GitOps check outcomes", "list"),
    ("recommendations", "Prioritized Zero-Trust policy hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("package ", "default allow = false", "rego", "opa")):
        return "opa_rego"
    if any(k in low for k in ("ciliumnetworkpolicy", "spiffe", "hubble")):
        return "cilium_ebpf"
    if any(k in low for k in ("user-id", "app-id", "pan-os", "dynamic-address-group")):
        return "paloalto_zt"
    if any(k in low for k in ("illumio", "terraform", "gitops")):
        return "gitops_zt_policy"
    return "generic"


def audit_zero_trust_segmentation_policy(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit NIST SP 800-207 default-deny, identity-aware L7, continuous verification, and GitOps."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty Zero-Trust network policy configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    default_allow = bool(re.search(r"\b(?:default\s+allow\s*=\s*true|default-action\s+allow|permit\s+ip\s+any\s+any)\b", low))
    default_deny = (
        bool(
            re.search(
                r"\b(?:default\s+allow\s*=\s*false|default-deny|default-action\s+deny|implicit-deny|action:\s*deny)\b",
                low,
            )
        )
        and not default_allow
    )

    identity_aware_l7 = bool(
        re.search(
            r"\b(?:user-id|app-id|spiffe|serviceaccount|identity-based|workload-identity|jwt-claim)\b",
            low,
        )
    )

    continuous_verify = bool(
        re.search(
            r"\b(?:continuous-verification|risk-score|dynamic-quarantine|session-reauth|posture-recheck|soar-tag)\b",
            low,
        )
    )

    gitops_pac = bool(
        re.search(
            r"\b(?:gitops|policy-as-code|terraform|conftest|opa\s+test|drift-check|signed-commit)\b",
            low,
        )
    )

    ephemeral_creds = bool(
        re.search(
            r"\b(?:short-lived|ephemeral-cert|spiffe-id|mtls|jit-access|dynamic-address-group)\b",
            low,
        )
    )

    zt_logging = bool(
        re.search(r"\b(?:syslog|siem|hubble|decision-log|policy-audit-log|soar)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "explicit_default_deny_zero_implicit_trust",
            "status": "pass" if default_deny else "fail",
            "detail": (
                "Explicit default-deny baseline enforced (zero implicit IP/subnet trust)"
                if default_deny
                else "Default-allow / `permit any any` detected or explicit default-deny missing"
            ),
        },
        {
            "check": "identity_and_app_layer_policy_enforcement",
            "status": "pass" if identity_aware_l7 else "fail",
            "detail": (
                "Policies bind to verified user/workload identity and L7 App-ID (NIST SP 800-207)"
                if identity_aware_l7
                else "Identity-aware / L7 workload policy matching not detected"
            ),
        },
        {
            "check": "continuous_verification_and_dynamic_quarantine",
            "status": "pass" if continuous_verify else "fail",
            "detail": (
                "Continuous risk-based session verification and automated quarantine configured"
                if continuous_verify
                else "Continuous verification / dynamic risk-quarantine triggers not detected"
            ),
        },
        {
            "check": "policy_as_code_gitops_ci_and_drift_guard",
            "status": "pass" if gitops_pac else "warn",
            "detail": (
                "Policy-as-Code GitOps workflow with automated CI tests and drift detection"
                if gitops_pac
                else "Policy-as-Code GitOps / CI drift validation not detected"
            ),
        },
        {
            "check": "ephemeral_workload_mtls_and_jit_access",
            "status": "pass" if ephemeral_creds else "warn",
            "detail": (
                "Short-lived mTLS SPIFFE/JIT workload credentials replace static IP allowlists"
                if ephemeral_creds
                else "Ephemeral mTLS / JIT dynamic workload identity not detected"
            ),
        },
        {
            "check": "policy_decision_telemetry_to_siem_soar",
            "status": "pass" if zt_logging else "warn",
            "detail": (
                "Zero-Trust PDP/PEP policy decision logs streamed to SIEM/SOAR"
                if zt_logging
                else "Policy decision SIEM/SOAR telemetry not detected"
            ),
        },
    ]

    weights = {
        "explicit_default_deny_zero_implicit_trust": (30, "Enforce explicit default-deny (`default allow = false`) across every policy enforcement point (NIST SP 800-207)."),
        "identity_and_app_layer_policy_enforcement": (25, "Replace IP-only rules with verified user/workload identity (SPIFFE/User-ID) and L7 App-ID enforcement."),
        "continuous_verification_and_dynamic_quarantine": (15, "Wire EDR/SIEM risk scores into continuous session re-evaluation and dynamic quarantine tags."),
        "policy_as_code_gitops_ci_and_drift_guard": (10, "Manage Zero-Trust policies as code in Git with automated OPA/conftest CI checks and drift alerts."),
        "ephemeral_workload_mtls_and_jit_access": (10, "Adopt short-lived SPIFFE/mTLS workload identities and JIT dynamic access groups."),
        "policy_decision_telemetry_to_siem_soar": (10, "Stream all PDP/PEP allow/deny decision logs to SIEM/SOAR for continuous visibility."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "zt_policy_score": score,
        "zt_policy_grade": _grade(score),
        "nist_800_207_ready": default_deny and identity_aware_l7 and continuous_verify and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_zero_trust_segmentation_policy_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Zero-Trust Policy-as-Code & Identity-Aware Micro-Perimeter Audit (NIST SP 800-207)",
        "",
        f"- **Platform:** `{res['vendor']}` | **Zero-Trust Policy Score:** **{res['zt_policy_score']} / 100 ({res['zt_policy_grade']})**",
        f"- **NIST SP 800-207 / DoD ZTRA Ready:** `{'YES' if res['nist_800_207_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/zero-trust-segmentation-policy/audit")
async def api_network_zero_trust_policy_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_zero_trust_segmentation_policy(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/zero-trust-segmentation-policy/audit.md")
async def ui_network_zero_trust_policy_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_zero_trust_segmentation_policy(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Zero-Trust policy audit ({res['vendor']}, {res['zt_policy_score']}/100)")
    return Response(
        render_zero_trust_segmentation_policy_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-zero-trust-policy-audit.md"'},
    )
