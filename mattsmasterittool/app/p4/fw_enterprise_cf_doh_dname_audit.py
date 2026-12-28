"""FWV254A: Live Cloudflare DoH RFC 6672 DNAME Subtree Redirection & DNSSEC Auditor."""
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
    ("dname_record_count", "Number of RFC 6672 DNAME records returned", "int"),
    ("dname_targets", "Subtree alias targets from DNAME records", "list"),
    ("external_subtree_redirect", "True when a DNAME target points outside the parent zone", "bool"),
    ("latency_ms", "Live DoH query latency in milliseconds", "int"),
    ("posture_score", "DNS DNAME redirection posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable DNAME security findings", "list"),
    ("verification_tier", "Verification tier label", "text"),
]

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def _query_cf_doh_dname(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], int]:
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=DNAME"
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FWV254A/1.0"})
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return resp.status, data, int((time.monotonic() - t0) * 1000)
    finally:
        conn.close()


def audit_cf_doh_dname(domain: str = "cloudflare.com", sample_response: dict[str, Any] | None = None) -> dict[str, Any]:
    dom = (domain or "cloudflare.com").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        dom = "cloudflare.com"
    if sample_response is not None:
        http_status, data, latency_ms = 200, sample_response, 0
        tier = "Simulated / automated tests"
    else:
        http_status, data, latency_ms = _query_cf_doh_dname(dom)
        tier = "Live-tested (public / dev API)"

    dns_status = int(data.get("Status", -1)) if isinstance(data, dict) else -1
    ad_flag = bool(data.get("AD", False)) if isinstance(data, dict) else False
    answers = data.get("Answer", []) if isinstance(data, dict) else []
    dname_recs = [a for a in answers if int(a.get("type", 0)) == 39]
    targets = [str(r.get("data", "")).strip().lower().rstrip(".") for r in dname_recs if str(r.get("data", "")).strip()]

    apex = ".".join(dom.split(".")[-2:])
    ext_redirect = any(not (t == apex or t.endswith("." + apex)) for t in targets)

    findings: list[str] = []
    score = 100
    if http_status != 200:
        findings.append(f"Cloudflare DoH returned HTTP {http_status} for {dom} DNAME query.")
        score -= 40
    if not ad_flag:
        findings.append(f"DNSSEC AD flag is False for {dom}; DNAME subtree delegation is not DNSSEC-authenticated.")
        score -= 25
    if ext_redirect:
        findings.append(
            f"Domain {dom} publishes RFC 6672 DNAME subtree alias(es) pointing outside {apex} ({', '.join(targets[:3])}); verify third-party DNS takeover risk."
        )
        score -= 35
    elif dname_recs and not ad_flag:
        findings.append(f"Unsigned DNAME record(s) found on {dom}; enable DNSSEC to protect subtree redirection.")
        score -= 15

    score = max(0, min(100, score))
    severity = "HIGH" if ext_redirect else ("MEDIUM" if (not ad_flag or http_status != 200) else "PASS")
    return {
        "domain": dom,
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": ad_flag,
        "dname_record_count": len(dname_recs),
        "dname_targets": targets,
        "external_subtree_redirect": ext_redirect,
        "latency_ms": latency_ms,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": tier,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH RFC 6672 DNAME Subtree Redirection Audit: `{res['domain']}`",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **DNSSEC AD:** `{res['dnssec_ad']}` | **DNAME Records:** `{res['dname_record_count']}` | **External Redirect:** `{res['external_subtree_redirect']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["No risky DNAME subtree redirection detected."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-dname/audit")
async def api_audit_cf_doh_dname(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_cf_doh_dname(
        domain=str(payload.get("domain", "cloudflare.com")),
        sample_response=payload.get("sample_response") if isinstance(payload.get("sample_response"), dict) else None,
    )
    return JSONResponse(res)


@router.get("/network/cf-doh-dname/audit.md")
async def ui_audit_cf_doh_dname_md(request: Request, domain: str = "cloudflare.com"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    return PlainTextResponse(render_markdown(audit_cf_doh_dname(domain=domain)), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
