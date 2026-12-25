"""Network Deception, Canary Tokens & Internal Honeypot Containment Auditor (MITRE Engage / NIST SC-26 / SC-30).

Audits deception platforms (Thinkst Canary, Illusive/Proofpoint identity deception, FortiDeceptor, Acalvio, open-source honeypots):
- Decoy egress-deny policy with zero internet escape from honeypot segments.
- Lateral-movement containment ACLs isolating decoys from production VLANs/VRFs.
- Zero real production credentials, keys, or secrets planted on decoys (synthetic canary tokens only).
- Automated NAC / SOAR quarantine of any host that touches a decoy.
- Out-of-band (OOB) deception management separation from production data planes.
- High-fidelity SIEM / webhook alerting on every decoy interaction.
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

COLS_NETWORK_DECEPTION = (
    ("vendor", "Detected or specified network deception / honeypot platform"),
    ("deception_score", "MITRE Engage / NIST SC-26 network deception containment score (0-100)", "int"),
    ("deception_grade", "Network deception containment letter grade (A-F)"),
    ("mitre_engage_ready", "Whether deception deployment meets MITRE Engage & NIST SC-26 containment baseline", "bool"),
    ("checks", "Per-control egress-deny, containment, credential, quarantine & alerting check outcomes", "list"),
    ("recommendations", "Prioritized network deception hardening actions", "list"),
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
    if any(k in low for k in ("thinkst", "canarytoken", "canary token")):
        return "thinkst_canary"
    if any(k in low for k in ("fortideceptor", "fortinet deception")):
        return "fortinet_fortideceptor"
    if any(k in low for k in ("illusive", "proofpoint identity")):
        return "illusive_identity_deception"
    if any(k in low for k in ("cowrie", "dionaea", "t-pot", "opencanary")):
        return "opensource_honeypot"
    return "multi_vendor_deception"


def audit_network_deception_honeypot(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit network deception, canary token & internal honeypot containment against MITRE Engage / NIST SC-26."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Decoy Egress-Deny / Zero Internet Escape
    has_egress = bool(re.search(r"egress[-_ ]?deny|deny[-_ ]?(?:all[-_ ]?)?(?:outbound|egress)|no[-_ ]?internet[-_ ]?escape|block[-_ ]?(?:decoy[-_ ]?)?(?:outbound|internet)|zero[-_ ]?egress", low))
    if has_egress:
        checks.append({"control": "decoy_egress_deny", "status": "pass", "detail": "Decoy segments enforce egress-deny with zero internet escape"})
    else:
        score -= 20
        checks.append({"control": "decoy_egress_deny", "status": "fail", "detail": "No decoy egress-deny policy detected; compromised honeypots could reach the internet"})
        recs.append("Deny all outbound internet traffic from decoy/honeypot segments so an attacker who lands on a decoy has zero internet escape.")

    # 2. Lateral-Movement Containment ACLs
    has_lateral = bool(re.search(r"lateral[-_ ]?(?:movement[-_ ]?)?(?:containment|isolation|acl)|containment[-_ ]?acl|isolation[-_ ]?(?:vlan|vrf)|decoy[-_ ]?(?:vlan|vrf)[-_ ]?isolat|microseg", low))
    if has_lateral:
        checks.append({"control": "lateral_movement_containment", "status": "pass", "detail": "Lateral-movement containment ACLs isolate decoys from production"})
    else:
        score -= 20
        checks.append({"control": "lateral_movement_containment", "status": "fail", "detail": "No lateral-movement containment ACL or decoy isolation detected"})
        recs.append("Place decoys in isolated VLANs/VRFs with containment ACLs that block east-west pivots into production segments.")

    # 3. Zero Real Production Credentials on Decoys
    has_synth = bool(re.search(r"synthetic[-_ ]?(?:credential|canary)|canary[-_ ]?token|no[-_ ]?(?:real[-_ ]?)?production[-_ ]?credentials|fake[-_ ]?credentials|decoy[-_ ]?credentials", low))
    real_creds = bool(re.search(r"(?:production|real|domain[-_ ]?admin)[-_ ]?credentials?[-_ ]?(?:on|planted|stored)|prod[-_ ]?(?:password|secret)[-_ ]?(?:on[-_ ]?decoy|planted)", low))
    if has_synth and not real_creds:
        checks.append({"control": "no_production_credentials", "status": "pass", "detail": "Decoys carry only synthetic canary credentials; no real production secrets"})
    else:
        score -= 20
        checks.append({"control": "no_production_credentials", "status": "fail", "detail": "Decoys may hold real production credentials or lack synthetic canary tokens"})
        recs.append("Plant only synthetic canary tokens and fake credentials on decoys; never reuse real production, service-account, or domain-admin secrets.")

    # 4. Automated NAC / SOAR Quarantine on Decoy Touch
    has_quar = bool(re.search(r"soar|nac[-_ ]?(?:quarantine|isolate)|quarantine|isolate[-_ ]?on[-_ ]?touch|auto[-_ ]?(?:isolate|quarantine|contain)", low))
    if has_quar:
        checks.append({"control": "automated_quarantine_on_touch", "status": "pass", "detail": "Automated NAC/SOAR quarantine triggers when a host touches a decoy"})
    else:
        score -= 15
        checks.append({"control": "automated_quarantine_on_touch", "status": "fail", "detail": "No automated NAC/SOAR quarantine on decoy interaction detected"})
        recs.append("Wire decoy-touch events to NAC/SOAR playbooks that automatically quarantine the offending host or port.")

    # 5. OOB Deception Management Separation
    has_oob = bool(re.search(r"oob[-_ ]?(?:mgmt|management)|out[-_ ]?of[-_ ]?band|management[-_ ]?(?:separation|vrf|vlan)|deception[-_ ]?management[-_ ]?(?:separat|isolat)", low))
    if has_oob:
        checks.append({"control": "oob_deception_management", "status": "pass", "detail": "Deception management plane separated out-of-band from production"})
    else:
        score -= 15
        checks.append({"control": "oob_deception_management", "status": "fail", "detail": "No out-of-band separation for deception management detected"})
        recs.append("Manage deception consoles over a dedicated OOB management VRF/VLAN separated from production and decoy data planes.")

    # 6. High-Fidelity SIEM / Webhook Alerting
    has_alert = bool(re.search(r"siem|syslog|webhook|high[-_ ]?fidelity|splunk|sentinel|alert[-_ ]?forward", low))
    if has_alert:
        checks.append({"control": "high_fidelity_siem_alerting", "status": "pass", "detail": "High-fidelity decoy interaction alerts forwarded to SIEM/webhook"})
    else:
        score -= 10
        checks.append({"control": "high_fidelity_siem_alerting", "status": "fail", "detail": "No SIEM or webhook alerting for decoy interactions detected"})
        recs.append("Forward every decoy interaction as a high-fidelity alert to the central SIEM and incident-response webhooks.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "deception_score": score,
        "deception_grade": _grade(score),
        "mitre_engage_ready": score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_network_deception_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Network Deception, Canary Tokens & Internal Honeypot Containment Audit (MITRE Engage / NIST SC-26)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **Deception Containment Score:** **{res['deception_score']} / 100 ({res['deception_grade']})**",
        f"- **MITRE Engage Ready:** `{'YES' if res['mitre_engage_ready'] else 'NO'}`",
        "",
        "| Control | Status | Detail |",
        "| --- | :---: | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['control']}` | {c['status'].upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/deception-honeypot/audit")
async def api_network_deception_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_network_deception_honeypot(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/deception-honeypot/audit.md")
async def ui_network_deception_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_network_deception_honeypot(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Network Deception & Honeypot Containment Audit ({res['deception_score']}/100)")
    return Response(
        render_network_deception_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-network-deception-audit.md"'},
    )
