"""Enterprise Live Cloudflare DoH TLS-RPT (RFC 8460) & DNSSEC Hygiene Auditor (FWV225A).

Live zero-key public API integration against Cloudflare DNS-over-HTTPS JSON
(https://cloudflare-dns.com/dns-query?name=_smtp._tls.{domain}&type=TXT) with strict
SSRF host pinning, RFC 1035 domain validation, bounded reads, and offline-first
deterministic policy auditing for RFC 8460 v=TLSRPTv1 syntax, valid rua= URI
targets (mailto:/https:), single-record uniqueness, and DNSSEC AD validation.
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
_RUA_RE = re.compile(r"(?:^|;\s*)rua=([^;\s]+)")
_MAX_BYTES = 131072

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Audited email domain", "text"),
    ("live_checked", "Whether live Cloudflare DoH was queried", "bool"),
    ("http_status", "HTTP status from Cloudflare DoH (0 if offline)", "int"),
    ("dnssec_ad", "Whether DNSSEC Authenticated Data (AD) bit is set", "bool"),
    ("tlsrpt_record_count", "Count of v=TLSRPTv1 TXT records found", "int"),
    ("rua_target_count", "Count of valid mailto:/https: rua reporting URIs", "int"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_tlsrpt(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Cloudflare DoH JSON for _smtp._tls.{domain} TXT."""
    dom = _normalize_domain(domain)
    conn = http.client.HTTPSConnection(_DOH_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name=_smtp._tls.{dom}&type=TXT",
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

    txt_records: list[str] = []
    for ans in parsed.get("Answer") or []:
        if isinstance(ans, dict) and ans.get("data"):
            txt_records.append(str(ans["data"]).strip().strip('"'))

    return {
        "domain": dom,
        "http_status": status,
        "dnssec_ad": bool(parsed.get("AD", False)),
        "txt_records": txt_records,
    }


def _evaluate_cf_doh_tlsrpt(payload: dict[str, Any]) -> dict[str, Any]:
    domain = str(payload.get("domain") or "example.com").strip().lower().rstrip(".")
    live = bool(payload.get("live", False))
    http_status = 0
    live_checked = False

    if live:
        try:
            rec = fetch_cf_doh_tlsrpt(domain)
            http_status = rec["http_status"]
            live_checked = True
            dnssec_ad = rec["dnssec_ad"]
            txt_records = rec["txt_records"]
        except Exception as exc:
            return {
                "schema": "mmit.fw.cf_doh_tlsrpt_hygiene.v1",
                "domain": domain,
                "live_checked": True,
                "http_status": 0,
                "dnssec_ad": False,
                "tlsrpt_record_count": 0,
                "rua_target_count": 0,
                "findings": [{
                    "id": "FWV225A-LIVE-ERR",
                    "severity": "medium",
                    "title": "Live Cloudflare DoH TLS-RPT query failed",
                    "detail": str(exc),
                }],
                "finding_count": 1,
                "risk_score": 40,
                "posture_grade": "C",
            }
    else:
        dnssec_ad = bool(payload.get("dnssec_ad", False))
        txt_records = [str(r).strip().strip('"') for r in (payload.get("txt_records") or []) if isinstance(r, str)]

    rpt_records = [r for r in txt_records if r.startswith("v=TLSRPTv1")]
    rua_targets: list[str] = []
    if rpt_records:
        m = _RUA_RE.search(rpt_records[0])
        if m:
            for uri in m.group(1).split(","):
                u = uri.strip()
                if u.startswith("mailto:") or u.startswith("https://"):
                    rua_targets.append(u)

    findings: list[dict[str, Any]] = []
    if live_checked and http_status != 200:
        findings.append({
            "id": "FWV225A-000",
            "severity": "high",
            "title": "Cloudflare DoH non-200 response",
            "detail": f"Expected HTTP 200 from cloudflare-dns.com for _smtp._tls.{domain}, got {http_status}.",
        })
    if len(rpt_records) == 0:
        findings.append({
            "id": "FWV225A-001",
            "severity": "high",
            "title": "Missing RFC 8460 _smtp._tls TLS-RPT TXT record",
            "detail": f"{domain} lacks v=TLSRPTv1 reporting; SMTP TLS negotiation failures go unseen.",
        })
    elif len(rpt_records) > 1:
        findings.append({
            "id": "FWV225A-002",
            "severity": "high",
            "title": "Multiple v=TLSRPTv1 TXT records violate RFC 8460",
            "detail": f"{domain} publishes {len(rpt_records)} TLS-RPT records; RFC 8460 requires exactly one.",
        })
    if rpt_records and len(rua_targets) == 0:
        findings.append({
            "id": "FWV225A-003",
            "severity": "medium",
            "title": "TLS-RPT record lacks valid mailto: or https:// rua URI",
            "detail": f"Record '{rpt_records[0]}' has no valid RFC 8460 rua reporting destination.",
        })
    if not dnssec_ad:
        findings.append({
            "id": "FWV225A-004",
            "severity": "medium",
            "title": "DNSSEC AD bit not validated on _smtp._tls lookup",
            "detail": f"_smtp._tls.{domain} was not DNSSEC-authenticated (AD=False).",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.cf_doh_tlsrpt_hygiene.v1",
        "domain": domain,
        "live_checked": live_checked,
        "http_status": http_status,
        "dnssec_ad": dnssec_ad,
        "tlsrpt_record_count": len(rpt_records),
        "rua_target_count": len(rua_targets),
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/cf-doh-tlsrpt-hygiene/audit")
async def api_audit_cf_doh_tlsrpt(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_cf_doh_tlsrpt(payload))


@router.get("/network/cf-doh-tlsrpt-hygiene/report.md")
async def md_report_cf_doh_tlsrpt(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_cf_doh_tlsrpt({"domain": "example.com", "dnssec_ad": True, "txt_records": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com;"]})
    lines = [
        "# Live Cloudflare DoH TLS-RPT Hygiene Report",
        f"- Domain: `{res['domain']}` (rua targets: {res['rua_target_count']})",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
