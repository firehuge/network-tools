"""Enterprise Live Cloudflare DoH MTA-STS (RFC 8461) & DNSSEC Hygiene Auditor (FWV224A).

Live zero-key public API integration against Cloudflare DNS-over-HTTPS JSON
(https://cloudflare-dns.com/dns-query?name=_mta-sts.{domain}&type=TXT) with strict
SSRF host pinning, RFC 1035 domain validation, bounded reads, and offline-first
deterministic policy auditing for RFC 8461 v=STSv1 syntax, policy id presence,
single-record uniqueness, and DNSSEC AD validation.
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
_STS_ID_RE = re.compile(r"(?:^|;\s*)id=([A-Za-z0-9]{1,32})(?:\s*;|\s*$)")
_MAX_BYTES = 131072

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("domain", "Audited email domain", "text"),
    ("live_checked", "Whether live Cloudflare DoH was queried", "bool"),
    ("http_status", "HTTP status from Cloudflare DoH (0 if offline)", "int"),
    ("dnssec_ad", "Whether DNSSEC Authenticated Data (AD) bit is set", "bool"),
    ("sts_record_count", "Count of v=STSv1 TXT records found", "int"),
    ("sts_policy_id", "Parsed RFC 8461 policy id token", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _normalize_domain(raw: str) -> str:
    dom = (raw or "").strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(dom):
        raise ValueError("Invalid domain name")
    return dom


def fetch_cf_doh_mta_sts(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Cloudflare DoH JSON for _mta-sts.{domain} TXT."""
    dom = _normalize_domain(domain)
    conn = http.client.HTTPSConnection(_DOH_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?name=_mta-sts.{dom}&type=TXT",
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


def _evaluate_cf_doh_mta_sts(payload: dict[str, Any]) -> dict[str, Any]:
    domain = str(payload.get("domain") or "example.com").strip().lower().rstrip(".")
    live = bool(payload.get("live", False))
    http_status = 0
    live_checked = False

    if live:
        try:
            rec = fetch_cf_doh_mta_sts(domain)
            http_status = rec["http_status"]
            live_checked = True
            dnssec_ad = rec["dnssec_ad"]
            txt_records = rec["txt_records"]
        except Exception as exc:
            return {
                "schema": "mmit.fw.cf_doh_mta_sts_hygiene.v1",
                "domain": domain,
                "live_checked": True,
                "http_status": 0,
                "dnssec_ad": False,
                "sts_record_count": 0,
                "sts_policy_id": "",
                "findings": [{
                    "id": "FWV224A-LIVE-ERR",
                    "severity": "medium",
                    "title": "Live Cloudflare DoH MTA-STS query failed",
                    "detail": str(exc),
                }],
                "finding_count": 1,
                "risk_score": 40,
                "posture_grade": "C",
            }
    else:
        dnssec_ad = bool(payload.get("dnssec_ad", False))
        txt_records = [str(r).strip().strip('"') for r in (payload.get("txt_records") or []) if isinstance(r, str)]

    sts_records = [r for r in txt_records if r.startswith("v=STSv1")]
    sts_policy_id = ""
    if sts_records:
        m = _STS_ID_RE.search(sts_records[0])
        if m:
            sts_policy_id = m.group(1)

    findings: list[dict[str, Any]] = []
    if live_checked and http_status != 200:
        findings.append({
            "id": "FWV224A-000",
            "severity": "high",
            "title": "Cloudflare DoH non-200 response",
            "detail": f"Expected HTTP 200 from cloudflare-dns.com for _mta-sts.{domain}, got {http_status}.",
        })
    if len(sts_records) == 0:
        findings.append({
            "id": "FWV224A-001",
            "severity": "high",
            "title": "Missing RFC 8461 _mta-sts TXT record",
            "detail": f"{domain} publishes no v=STSv1 record; SMTP STARTTLS downgrade attacks are unmitigated.",
        })
    elif len(sts_records) > 1:
        findings.append({
            "id": "FWV224A-002",
            "severity": "high",
            "title": "Multiple v=STSv1 TXT records violate RFC 8461",
            "detail": f"{domain} has {len(sts_records)} _mta-sts records; RFC 8461 requires exactly one.",
        })
    if sts_records and not sts_policy_id:
        findings.append({
            "id": "FWV224A-003",
            "severity": "medium",
            "title": "Malformed _mta-sts record missing valid id= token",
            "detail": f"Record '{sts_records[0]}' lacks an alphanumeric RFC 8461 id= policy version token.",
        })
    if not dnssec_ad:
        findings.append({
            "id": "FWV224A-004",
            "severity": "medium",
            "title": "DNSSEC AD bit not validated on _mta-sts lookup",
            "detail": f"_mta-sts.{domain} was not DNSSEC-authenticated (AD=False).",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.cf_doh_mta_sts_hygiene.v1",
        "domain": domain,
        "live_checked": live_checked,
        "http_status": http_status,
        "dnssec_ad": dnssec_ad,
        "sts_record_count": len(sts_records),
        "sts_policy_id": sts_policy_id,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/cf-doh-mta-sts-hygiene/audit")
async def api_audit_cf_doh_mta_sts(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_cf_doh_mta_sts(payload))


@router.get("/network/cf-doh-mta-sts-hygiene/report.md")
async def md_report_cf_doh_mta_sts(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_cf_doh_mta_sts({"domain": "example.com", "dnssec_ad": True, "txt_records": ["v=STSv1; id=2026122701;"]})
    lines = [
        "# Live Cloudflare DoH MTA-STS Hygiene Report",
        f"- Domain: `{res['domain']}` (`id={res['sts_policy_id']}`)",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)
