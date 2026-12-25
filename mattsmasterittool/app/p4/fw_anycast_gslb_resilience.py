"""Global Server Load Balancing (GSLB), Anycast BGP/DNS Failover & Multi-Region Edge Auditor (NIST CP-10 / SC-5).

Audits F5 BIG-IP DNS/GTM, Citrix NetScaler GSLB, Cloudflare/AWS Route 53 GSLB, and Anycast BGP edges:
- Multi-POP active-active health monitors with automated BGP/DNS route withdrawal on origin failure.
- Low DNS failover TTLs (<= 60s) for rapid RPO/RTO regional traffic drain.
- Cryptographic GSLB iQuery/MEP sync encryption & TSIG/DNSSEC protection on delegated wide-IPs.
- DDoS scrubbing / Anycast blackhole (RTBH/FlowSpec) failover integration.
- Geo-fencing & strict origin-health quorum checks preventing split-brain traffic blackholing.
- GSLB pool failover & Anycast BGP withdrawal events streamed to SIEM.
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

COLS_ANYCAST_GSLB = (
    ("vendor", "Detected or specified GSLB / Anycast edge platform"),
    ("gslb_resilience_score", "NIST CP-10 / SC-5 GSLB & Anycast edge resilience score (0-100)", "int"),
    ("gslb_resilience_grade", "GSLB & Anycast resilience letter grade (A-F)"),
    ("cp10_gslb_ready", "Whether GSLB & Anycast edge meets NIST CP-10 & SC-5 resilience baseline", "bool"),
    ("checks", "Per-control health-monitor, TTL, sync-crypto & scrubbing check outcomes", "list"),
    ("recommendations", "Prioritized GSLB & Anycast resilience hardening actions", "list"),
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
    if any(k in low for k in ("gtm wideip", "iquery", "big-ip dns", "ltm")):
        return "f5_bigip_dns"
    if any(k in low for k in ("route53", "health_check", "failover_routing_policy")):
        return "aws_route53_gslb"
    if any(k in low for k in ("cloudflare", "anycast", "load_balancer")):
        return "cloudflare_anycast"
    if any(k in low for k in ("gslb vserver", "netscaler", "mep")):
        return "citrix_gslb"
    return "multi_vendor_gslb"


def audit_anycast_gslb_resilience(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit GSLB & Anycast BGP/DNS multi-region edge configuration against NIST CP-10 / SC-5."""
    txt = (config_text or "").strip()
    if not txt:
        raise ValueError("Provide non-empty config_text")

    low = txt.lower()
    plat = _detect_vendor(txt, vendor)
    checks: list[dict[str, Any]] = []
    recs: list[str] = []
    score = 100

    # 1. Multi-POP Health Monitors & Auto Route Withdrawal
    has_health = bool(re.search(r"health[-_ ]?check|monitor\s+\S+|bgp[-_ ]?withdraw|prober-pool|fallback-mode", low))
    if has_health:
        checks.append({"control": "multi_pop_health_withdrawal", "status": "pass", "detail": "Automated multi-POP health monitoring & route withdrawal configured"})
    else:
        score -= 25
        checks.append({"control": "multi_pop_health_withdrawal", "status": "fail", "detail": "No multi-POP health monitor or automated failover detected"})
        recs.append("Configure active multi-POP health probes with automated BGP/DNS route withdrawal on origin failure.")

    # 2. Low Failover TTL (<= 60s)
    ttl_match = re.search(r"\bttl\s*[:=]?\s*(\d+)", low)
    has_low_ttl = bool(ttl_match and int(ttl_match.group(1)) <= 60)
    if has_low_ttl:
        checks.append({"control": "low_failover_ttl", "status": "pass", "detail": f"Failover DNS TTL is <= 60s ({ttl_match.group(1)}s)"})
    else:
        score -= 15
        checks.append({"control": "low_failover_ttl", "status": "fail", "detail": "Missing low DNS failover TTL (<= 60s) or high TTL slows recovery"})
        recs.append("Set GSLB wide-IP / failover record TTLs to <= 60 seconds to keep regional failover RTO under one minute.")

    # 3. Encrypted GSLB Sync (iQuery/MEP TLS) & DNSSEC/TSIG
    has_sync_sec = bool(re.search(r"iquery.*tls|mep.*secure|dnssec|tsig|tls\s+1\.[23]|mtls", low))
    if has_sync_sec:
        checks.append({"control": "gslb_sync_and_dnssec", "status": "pass", "detail": "Encrypted GSLB control-plane sync and/or DNSSEC/TSIG enabled"})
    else:
        score -= 20
        checks.append({"control": "gslb_sync_and_dnssec", "status": "fail", "detail": "No encrypted iQuery/MEP sync or DNSSEC/TSIG detected"})
        recs.append("Encrypt GSLB iQuery/MEP inter-site sync with TLS 1.2+/mTLS and sign delegated wide-IPs with DNSSEC.")

    # 4. Anycast DDoS Scrubbing / FlowSpec / RTBH Integration
    has_scrub = bool(re.search(r"scrubbing|flowspec|rtbh|anycast|ddos-failover|bgp-community", low))
    if has_scrub:
        checks.append({"control": "anycast_ddos_scrubbing", "status": "pass", "detail": "Anycast DDoS scrubbing / FlowSpec / RTBH mitigation integrated"})
    else:
        score -= 15
        checks.append({"control": "anycast_ddos_scrubbing", "status": "fail", "detail": "No Anycast DDoS scrubbing or FlowSpec/RTBH failover detected"})
        recs.append("Integrate Anycast BGP scrubbing / FlowSpec or RTBH communities for volumetric DDoS absorption across POPs.")

    # 5. Quorum & Split-Brain Protection
    has_quorum = bool(re.search(r"quorum|multi-region|active-active|geo-?fenc|region-failover|minimum-up", low))
    if has_quorum:
        checks.append({"control": "quorum_split_brain_guard", "status": "pass", "detail": "Multi-region quorum / minimum-up split-brain guard configured"})
    else:
        score -= 15
        checks.append({"control": "quorum_split_brain_guard", "status": "fail", "detail": "No multi-region quorum or split-brain guard detected"})
        recs.append("Require multi-region prober quorum and minimum-up thresholds to prevent false-positive split-brain blackholing.")

    # 6. GSLB Failover Telemetry to SIEM
    has_siem = bool(re.search(r"syslog|siem|log-failover|audit-log|hsl|remote-logging", low))
    if has_siem:
        checks.append({"control": "gslb_failover_siem_logging", "status": "pass", "detail": "GSLB failover and BGP withdrawal events streamed to SIEM"})
    else:
        score -= 10
        checks.append({"control": "gslb_failover_siem_logging", "status": "fail", "detail": "No GSLB failover or Anycast SIEM logging detected"})
        recs.append("Stream GSLB pool state changes, health-probe transitions, and BGP withdrawals to central SIEM.")

    score = max(0, min(100, score))
    return {
        "vendor": plat,
        "gslb_resilience_score": score,
        "gslb_resilience_grade": _grade(score),
        "cp10_gslb_ready": score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_anycast_gslb_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# GSLB & Anycast BGP/DNS Multi-Region Resilience Audit (NIST CP-10 / SC-5)",
        "",
        f"- **Platform:** `{res['vendor']}`",
        f"- **GSLB Resilience Score:** **{res['gslb_resilience_score']} / 100 ({res['gslb_resilience_grade']})**",
        f"- **NIST CP-10 / SC-5 Ready:** `{'YES' if res['cp10_gslb_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/anycast-gslb-resilience/audit")
async def api_anycast_gslb_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_anycast_gslb_resilience(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/anycast-gslb-resilience/audit.md")
async def ui_anycast_gslb_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_anycast_gslb_resilience(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported GSLB & Anycast Resilience Audit ({res['gslb_resilience_score']}/100)")
    return Response(
        render_anycast_gslb_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-anycast-gslb-audit.md"'},
    )
