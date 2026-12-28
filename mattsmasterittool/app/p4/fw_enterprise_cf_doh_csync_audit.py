"""FWV255A: Live Cloudflare DoH RFC 7477 CSYNC Child-to-Parent Delegation Sync Auditor."""
from __future__ import annotations

import http.client
import json
import re
import time
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("domain", "Queried domain name", "text"),
    ("http_status", "Cloudflare DoH HTTP status code", "int"),
    ("dns_status", "DNS RCODE status", "int"),
    ("dnssec_ad", "DNSSEC Authenticated Data flag", "bool"),
    ("csync_record_count", "Number of RFC 7477 CSYNC records returned", "int"),
    ("immediate_sync_enabled", "True when CSYNC flags include IMMEDIATE bit (1)", "bool"),
    ("soaminimum_enforced", "True when CSYNC flags include SOAMINIMUM bit (2)", "bool"),
    ("latency_ms", "Live DoH query latency in milliseconds", "int"),
    ("posture_score", "DNS CSYNC delegation sync posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable RFC 7477 CSYNC security findings", "list"),
    ("verification_tier", "Verification tier label", "text"),
]

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def _query_cf_doh_csync(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], int]:
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=CSYNC"
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FWV255A/1.0"})
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return resp.status, data, int((time.monotonic() - t0) * 1000)
    finally:
        conn.close()


def audit_cf_doh_csync(domain: str = "cloudflare.com", sample_response: dict[str, Any] | None = None) -> dict[str, Any]:
    dom = (domain or "cloudflare.com").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        dom = "cloudflare.com"
    if sample_response is not None:
        http_status, data, latency_ms = 200, sample_response, 0
        tier = "Simulated / automated tests"
    else:
        http_status, data, latency_ms = _query_cf_doh_csync(dom)
        tier = "Live-tested (public / dev API)"

    dns_status = int(data.get("Status", -1)) if isinstance(data, dict) else -1
    ad_flag = bool(data.get("AD", False)) if isinstance(data, dict) else False
    answers = data.get("Answer", []) if isinstance(data, dict) else []
    csync_recs = [a for a in answers if int(a.get("type", 0)) == 62]

    immediate = False
    soamin = False
    for rec in csync_recs:
        parts = str(rec.get("data", "")).strip().split()
        if len(parts) >= 2:
            try:
                flags = int(parts[1])
                if flags & 1:
                    immediate = True
                if flags & 2:
                    soamin = True
            except ValueError:
                pass

    findings: list[str] = []
    score = 100
    if http_status != 200:
        findings.append(f"Cloudflare DoH returned HTTP {http_status} for {dom} CSYNC query.")
        score -= 40
    if not ad_flag:
        findings.append(f"DNSSEC AD flag is False for {dom}; RFC 7477 CSYNC MUST NOT be processed without DNSSEC validation.")
        score -= 30
    if csync_recs and not ad_flag:
        findings.append(f"Unsigned CSYNC record(s) published on {dom}; parent registry delegation sync is vulnerable without DNSSEC.")
        score -= 25
    if immediate and not soamin:
        findings.append(f"CSYNC on {dom} sets IMMEDIATE without SOAMINIMUM replay guard; set SOAMINIMUM (flag bit 2) per RFC 7477.")
        score -= 20

    score = max(0, min(100, score))
    severity = "HIGH" if (csync_recs and not ad_flag) else ("MEDIUM" if (not ad_flag or (immediate and not soamin) or http_status != 200) else "PASS")
    return {
        "domain": dom,
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": ad_flag,
        "csync_record_count": len(csync_recs),
        "immediate_sync_enabled": immediate,
        "soaminimum_enforced": soamin,
        "latency_ms": latency_ms,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": tier,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH RFC 7477 CSYNC Delegation Sync Audit: `{res['domain']}`",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **DNSSEC AD:** `{res['dnssec_ad']}` | **CSYNC Records:** `{res['csync_record_count']}` | **SOAMINIMUM:** `{res['soaminimum_enforced']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["No unsafe CSYNC delegation sync posture detected."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-csync/audit")
async def api_audit_cf_doh_csync(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_cf_doh_csync(
        domain=str(payload.get("domain", "cloudflare.com")),
        sample_response=payload.get("sample_response") if isinstance(payload.get("sample_response"), dict) else None,
    )
    return JSONResponse(res)


@router.get("/network/cf-doh-csync/audit.md")
async def ui_audit_cf_doh_csync_md(request: Request, domain: str = "cloudflare.com"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    return PlainTextResponse(render_markdown(audit_cf_doh_csync(domain=domain)), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
