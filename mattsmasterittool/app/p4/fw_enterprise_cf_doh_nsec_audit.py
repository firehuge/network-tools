"""FWV253A: Live Cloudflare DoH RFC 4034 NSEC Zone-Walking Exposure Auditor."""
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
    ("nsec_record_count", "Number of NSEC records returned", "int"),
    ("next_domain_names", "Next-domain targets exposed in NSEC records", "list"),
    ("zone_walking_exposed", "True when NSEC records expose zone-walking chain", "bool"),
    ("latency_ms", "Live DoH query latency in milliseconds", "int"),
    ("posture_score", "DNS zone-walking posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable DNSSEC NSEC exposure findings", "list"),
    ("verification_tier", "Verification tier label", "text"),
]

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def _query_cf_doh_nsec(domain: str, timeout: float = 8.0) -> tuple[int, dict[str, Any], int]:
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        path = f"/dns-query?name={quote(domain, safe='')}&type=NSEC"
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FWV253A/1.0"})
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        data = json.loads(raw) if raw.strip().startswith("{") else {}
        return resp.status, data, int((time.monotonic() - t0) * 1000)
    finally:
        conn.close()


def audit_cf_doh_nsec(domain: str = "cloudflare.com", sample_response: dict[str, Any] | None = None) -> dict[str, Any]:
    dom = (domain or "cloudflare.com").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        dom = "cloudflare.com"
    if sample_response is not None:
        http_status, data, latency_ms = 200, sample_response, 0
        tier = "Simulated / automated tests"
    else:
        http_status, data, latency_ms = _query_cf_doh_nsec(dom)
        tier = "Live-tested (public / dev API)"

    dns_status = int(data.get("Status", -1)) if isinstance(data, dict) else -1
    ad_flag = bool(data.get("AD", False)) if isinstance(data, dict) else False
    answers = data.get("Answer", []) if isinstance(data, dict) else []
    nsec_recs = [a for a in answers if int(a.get("type", 0)) == 47]
    next_domains = []
    for rec in nsec_recs:
        rdata = str(rec.get("data", "")).strip()
        if rdata:
            next_domains.append(rdata.split()[0].rstrip("."))

    zone_walking = len(nsec_recs) > 0
    findings: list[str] = []
    score = 100
    if http_status != 200:
        findings.append(f"Cloudflare DoH returned HTTP {http_status} for {dom} NSEC query.")
        score -= 40
    if not ad_flag:
        findings.append(f"DNSSEC AD flag is False for {dom}; NSEC/NSEC3 proof is not DNSSEC-validated.")
        score -= 25
    if zone_walking:
        findings.append(
            f"Zone {dom} returned {len(nsec_recs)} RFC 4034 NSEC record(s) exposing next-domain chain "
            f"({', '.join(next_domains[:3])}); migrate to NSEC3 (RFC 5155) or NSEC5 / black-lies to prevent zone walking."
        )
        score -= 35

    score = max(0, min(100, score))
    severity = "HIGH" if zone_walking else ("MEDIUM" if not ad_flag or http_status != 200 else "PASS")
    return {
        "domain": dom,
        "http_status": http_status,
        "dns_status": dns_status,
        "dnssec_ad": ad_flag,
        "nsec_record_count": len(nsec_recs),
        "next_domain_names": next_domains,
        "zone_walking_exposed": zone_walking,
        "latency_ms": latency_ms,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": tier,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# Cloudflare DoH RFC 4034 NSEC Zone-Walking Audit: `{res['domain']}`",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **DNSSEC AD:** `{res['dnssec_ad']}` | **NSEC Records:** `{res['nsec_record_count']}` | **Zone-Walking Exposed:** `{res['zone_walking_exposed']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["No NSEC zone-walking exposure detected."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cf-doh-nsec/audit")
async def api_audit_cf_doh_nsec(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_cf_doh_nsec(
        domain=str(payload.get("domain", "cloudflare.com")),
        sample_response=payload.get("sample_response") if isinstance(payload.get("sample_response"), dict) else None,
    )
    return JSONResponse(res)


@router.get("/network/cf-doh-nsec/audit.md")
async def ui_audit_cf_doh_nsec_md(request: Request, domain: str = "cloudflare.com"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    return PlainTextResponse(render_markdown(audit_cf_doh_nsec(domain=domain)), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
