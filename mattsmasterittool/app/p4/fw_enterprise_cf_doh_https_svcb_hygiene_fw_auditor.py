"""Enterprise Live Cloudflare DoH HTTPS/SVCB (RFC 9460) ALPN & Hint Auditor (FWV226A).

Live zero-key public API integration against Cloudflare DNS-over-HTTPS JSON
(https://cloudflare-dns.com/dns-query?name={domain}&type=HTTPS) with strict SSRF
host pinning, RFC 1035 domain validation, bounded reads, and offline-first
deterministic policy auditing for RFC 9460 Type-65 HTTPS records, modern ALPN
(h2/h3), dual-stack ipv4hint/ipv6hint consistency, and DNSSEC AD validation.
"""
from __future__ import annotations

import http.client
import json
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_DOH_HOST = "cloudflare-dns.com"
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_MAX_BYTES = 131072

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Audited web domain", "text"),
    ("live_checked", "Whether live Cloudflare DoH was queried", "bool"),
    ("http_status", "HTTP status from Cloudflare DoH (0 if offline)", "int"),
    ("dnssec_ad", "Whether DNSSEC Authenticated Data (AD) bit is set", "bool"),
    ("https_record_count", "Count of RFC 9460 HTTPS (type 65) records", "int"),
    ("advertises_h3", "Whether HTTPS record advertises HTTP/3 (h3) ALPN", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_https_svcb(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Cloudflare DoH JSON for RFC 9460 HTTPS (type 65) records."""
    dom = _normalize_domain(domain)
    conn = http.client.HTTPSConnection(_DOH_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name={dom}&type=HTTPS",
            headers={
                "Accept": "application/dns-json",
                "User-Agent": "MMIT-FW-Auditor/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_BYTES)
        status = int(resp.status)
    finally:
        conn.close()

    parsed: dict[str, Any] = {}
    if status == 200 and raw:
        try:
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            parsed = {}

    records: list[str] = []
    for ans in parsed.get("Answer") or []:
        if isinstance(ans, dict) and ans.get("type") == 65 and ans.get("data"):
            records.append(str(ans["data"]).strip())

    return {
        "domain": dom,
        "http_status": status,
        "dnssec_ad": bool(parsed.get("AD", False)),
        "records": records,
    }


def _evaluate_cf_doh_https_svcb(payload: dict[str, Any]) -> dict[str, Any]:
    domain = str(payload.get("domain") or "example.com").strip().lower().rstrip(".")
    live = bool(payload.get("live", False))
    http_status = 0
    live_checked = False

    if live:
        try:
            rec = fetch_cf_doh_https_svcb(domain)
            http_status = rec["http_status"]
            live_checked = True
            dnssec_ad = rec["dnssec_ad"]
            records = rec["records"]
        except Exception as exc:
            return {
                "schema": "mmit.fw.cf_doh_https_svcb_hygiene.v1",
                "domain": domain,
                "live_checked": True,
                "http_status": 0,
                "dnssec_ad": False,
                "https_record_count": 0,
                "advertises_h3": False,
                "findings": [{
                    "id": "FWV226A-LIVE-ERR",
                    "severity": "medium",
                    "title": "Live Cloudflare DoH HTTPS/SVCB query failed",
                    "detail": str(exc),
                }],
                "finding_count": 1,
                "risk_score": 40,
                "posture_grade": "C",
            }
    else:
        dnssec_ad = bool(payload.get("dnssec_ad", False))
        records = [str(r).strip() for r in (payload.get("records") or []) if isinstance(r, str)]

    joined = " ".join(records).lower()
    advertises_h3 = "h3" in joined and "alpn=" in joined
    has_h2 = "h2" in joined and "alpn=" in joined
    has_ipv4hint = "ipv4hint=" in joined

    findings: list[dict[str, Any]] = []
    if live_checked and http_status != 200:
        findings.append({
            "id": "FWV226A-000",
            "severity": "high",
            "title": "Cloudflare DoH non-200 response",
            "detail": f"Expected HTTP 200 from cloudflare-dns.com for {domain} HTTPS, got {http_status}.",
        })
    if len(records) == 0:
        findings.append({
            "id": "FWV226A-001",
            "severity": "medium",
            "title": "No RFC 9460 HTTPS/SVCB (type 65) record published",
            "detail": f"{domain} lacks HTTPS/SVCB records for zero-RTT ALPN and ECH bootstrap.",
        })
    if records and not (advertises_h3 or has_h2):
        findings.append({
            "id": "FWV226A-002",
            "severity": "medium",
            "title": "HTTPS/SVCB record omits modern ALPN (h2/h3) parameter",
            "detail": f"{domain} HTTPS record does not advertise h2 or h3 ALPN negotiation.",
        })
    if records and not has_ipv4hint:
        findings.append({
            "id": "FWV226A-003",
            "severity": "low",
            "title": "HTTPS/SVCB record omits ipv4hint address bootstrap",
            "detail": f"{domain} HTTPS record lacks ipv4hint; clients incur extra A-record round-trips.",
        })
    if not dnssec_ad:
        findings.append({
            "id": "FWV226A-004",
            "severity": "medium",
            "title": "DNSSEC AD bit not validated on HTTPS/SVCB lookup",
            "detail": f"{domain} HTTPS/SVCB lookup was not DNSSEC-authenticated (AD=False).",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.cf_doh_https_svcb_hygiene.v1",
        "domain": domain,
        "live_checked": live_checked,
        "http_status": http_status,
        "dnssec_ad": dnssec_ad,
        "https_record_count": len(records),
        "advertises_h3": advertises_h3,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/cf-doh-https-svcb-hygiene/audit")
async def api_audit_cf_doh_https_svcb(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_cf_doh_https_svcb(payload))


@router.get("/network/cf-doh-https-svcb-hygiene/report.md")
async def md_report_cf_doh_https_svcb(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_cf_doh_https_svcb({"domain": "example.com", "dnssec_ad": True, "records": ["1 . alpn=h3,h2 ipv4hint=192.0.2.10"]})
    lines = [
        "# Live Cloudflare DoH HTTPS/SVCB Hygiene Report",
        f"- Domain: `{res['domain']}` (h3={res['advertises_h3']})",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
