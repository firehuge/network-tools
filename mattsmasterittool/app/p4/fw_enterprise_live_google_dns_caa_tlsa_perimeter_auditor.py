"""Live Google Public DNS DoH CAA / DANE-TLSA & Certificate Perimeter Enforcement Auditor (FWV169A).

Audits domain Certificate Authority Authorization (RFC 8659 CAA), DANE-TLSA (RFC 6698),
wildcard issuance guardrails, and perimeter firewall TLS-inspection bypass posture.
Supports live zero-key verification against Google Public DNS over HTTPS (`dns.google/resolve`).
"""
from __future__ import annotations

import html
import http.client
import json
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_KEY = "fw_enterprise_live_google_dns_caa_tlsa_perimeter_auditor"
ROUTE_BASE = "/network/live-google-dns-caa-tlsa-perimeter-fw-sec"
API_BASE = "/api/v1/network/live-google-dns-caa-tlsa-perimeter-fw-sec"

COLS_LIVE_GOOGLE_DNS_CAA_TLSA_PERIMETER_FW_SEC = [
    ("domain", "Audited public or perimeter domain name", "text"),
    ("caa_count", "Number of RFC 8659 CAA records observed", "int"),
    ("issue_cas", "Authorized certificate authorities listed in CAA issue tags", "text"),
    ("issuewild_restricted", "Whether wildcard issuance is explicitly restricted via issuewild", "bool"),
    ("iodef_reporting", "Whether CAA iodef violation reporting is configured", "bool"),
    ("tlsa_present", "Whether DANE-TLSA record is published for edge TLS service", "bool"),
    ("tls_inspect_bypass_risk", "Whether perimeter firewall allows unauthenticated TLS inspection bypass", "bool"),
    ("live_http_status", "HTTP status code from live dns.google DoH lookup (0 when offline)", "int"),
    ("risk_score", "Computed risk score from 0 (hardened) to 100 (critical exposure)", "int"),
    ("severity", "Normalized severity bucket (PASS, LOW, MEDIUM, HIGH, CRITICAL)", "enum"),
    ("finding", "Concise technical finding and remediation summary", "text"),
]

_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


def query_live_google_dns_caa(domain: str, timeout: float = 8.0) -> dict[str, Any]:
    """Query Google Public DNS DoH (`dns.google/resolve`) for RFC 8659 CAA records (zero-key)."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean or not _DOMAIN_RE.match(clean):
        return {"ok": False, "status": 0, "domain": clean, "records": [], "error": "invalid domain"}
    qs = urllib.parse.urlencode({"name": clean, "type": "CAA"})
    conn = http.client.HTTPSConnection("dns.google", 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/resolve?{qs}",
            headers={"User-Agent": "MMIT-FW-CAA-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(262144).decode("utf-8", errors="replace")
        if resp.status != 200:
            return {"ok": False, "status": resp.status, "domain": clean, "records": [], "error": f"HTTP {resp.status}"}
        data = json.loads(raw)
        answers = data.get("Answer") or []
        records = [str(a.get("data", "")).strip() for a in answers if a.get("data")]
        return {
            "ok": True,
            "status": resp.status,
            "domain": clean,
            "ad_authenticated": bool(data.get("AD")),
            "records": records,
            "error": "",
        }
    except Exception as exc:
        return {"ok": False, "status": 0, "domain": clean, "records": [], "error": str(exc)[:160]}
    finally:
        conn.close()


def _default_fixtures() -> list[dict[str, Any]]:
    return [
        {
            "domain": "edge-gw.example.com",
            "caa_records": ['0 issue "letsencrypt.org"', '0 issuewild ";"', '0 iodef "mailto:secops@example.com"'],
            "tlsa_present": True,
            "tls_inspect_bypass_risk": False,
        },
        {
            "domain": "vpn-portal.example.org",
            "caa_records": ['0 issue "digicert.com"'],
            "tlsa_present": False,
            "tls_inspect_bypass_risk": False,
        },
        {
            "domain": "legacy-api.example.net",
            "caa_records": [],
            "tlsa_present": False,
            "tls_inspect_bypass_risk": True,
        },
    ]


def evaluate_live_google_dns_caa_tlsa(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    live_mode = bool(body.get("live_lookup", False))
    entries = body.get("domains")
    if not isinstance(entries, list) or not entries:
        entries = _default_fixtures()

    rows: list[dict[str, Any]] = []
    for item in entries[:50]:
        if isinstance(item, str):
            item = {"domain": item}
        if not isinstance(item, dict):
            continue
        domain = str(item.get("domain", "")).strip().lower() or "edge-gw.example.com"
        caa_records = list(item.get("caa_records") or [])
        live_status = 0
        if live_mode and not caa_records:
            res = query_live_google_dns_caa(domain)
            live_status = int(res.get("status") or 0)
            if res.get("ok"):
                caa_records = list(res.get("records") or [])

        issue_cas: list[str] = []
        issuewild_restricted = False
        iodef_reporting = False
        for rec in caa_records:
            low = rec.lower()
            if " issue " in f" {low} ":
                issue_cas.append(rec.split('"')[1] if '"' in rec else rec)
            if "issuewild" in low:
                issuewild_restricted = True
            if "iodef" in low:
                iodef_reporting = True

        tlsa_present = bool(item.get("tlsa_present", False))
        bypass_risk = bool(item.get("tls_inspect_bypass_risk", False))

        risk = 0
        notes: list[str] = []
        if not caa_records:
            risk += 45
            notes.append("No RFC 8659 CAA record; any public CA may issue edge certificates")
        else:
            if not issuewild_restricted:
                risk += 15
                notes.append("Missing issuewild restriction allows unintended wildcard issuance")
            if not iodef_reporting:
                risk += 10
                notes.append("No CAA iodef reporting URI configured")
        if not tlsa_present:
            risk += 10
            notes.append("No DANE-TLSA pin published")
        if bypass_risk:
            risk += 35
            notes.append("Perimeter firewall permits unauthenticated TLS-inspection bypass for domain")

        risk = min(100, risk)
        if risk >= 75:
            sev = "CRITICAL"
        elif risk >= 50:
            sev = "HIGH"
        elif risk >= 25:
            sev = "MEDIUM"
        elif risk > 0:
            sev = "LOW"
        else:
            sev = "PASS"

        rows.append(
            {
                "domain": domain,
                "caa_count": len(caa_records),
                "issue_cas": ", ".join(sorted(set(issue_cas))) if issue_cas else "none",
                "issuewild_restricted": issuewild_restricted,
                "iodef_reporting": iodef_reporting,
                "tlsa_present": tlsa_present,
                "tls_inspect_bypass_risk": bypass_risk,
                "live_http_status": live_status,
                "risk_score": risk,
                "severity": sev,
                "finding": "; ".join(notes) if notes else "CAA issue/issuewild/iodef + DANE-TLSA and firewall TLS inspection posture hardened",
            }
        )

    critical_count = sum(1 for r in rows if r["severity"] == "CRITICAL")
    high_count = sum(1 for r in rows if r["severity"] == "HIGH")
    avg_risk = round(sum(r["risk_score"] for r in rows) / max(1, len(rows)), 1)
    return {
        "module": MODULE_KEY,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "live_lookup": live_mode,
        "summary": {
            "total_domains": len(rows),
            "critical": critical_count,
            "high": high_count,
            "average_risk": avg_risk,
        },
        "rows": rows,
    }


def _render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Live Google Public DNS DoH CAA / DANE-TLSA & Certificate Perimeter Audit",
        "",
        f"- Domains Audited: {s['total_domains']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}",
        "",
        "| Domain | CAA Records | Authorized CAs | Wildcard Lock | iodef | TLSA | Bypass Risk | Risk | Severity | Finding |",
        "| --- | ---: | --- | --- | --- | --- | --- | ---: | --- | --- |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['domain']} | {r['caa_count']} | {r['issue_cas']} | {r['issuewild_restricted']} | "
            f"{r['iodef_reporting']} | {r['tlsa_present']} | {r['tls_inspect_bypass_risk']} | "
            f"{r['risk_score']} | {r['severity']} | {r['finding']} |"
        )
    return "\n".join(lines) + "\n"


@router.get(ROUTE_BASE, response_class=HTMLResponse)
async def ui_live_google_dns_caa_tlsa(request: Request) -> HTMLResponse:
    report = evaluate_live_google_dns_caa_tlsa({})
    s = report["summary"]
    rows_html = "".join(
        "<tr>"
        f"<td>{html.escape(str(r['domain']))}</td>"
        f"<td>{r['caa_count']}</td>"
        f"<td>{html.escape(str(r['issue_cas']))}</td>"
        f"<td>{r['issuewild_restricted']}</td>"
        f"<td>{r['tlsa_present']}</td>"
        f"<td>{r['risk_score']}</td>"
        f"<td>{html.escape(str(r['severity']))}</td>"
        f"<td>{html.escape(str(r['finding']))}</td>"
        "</tr>"
        for r in report["rows"]
    )
    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>Live Google DNS DoH CAA &amp; DANE-TLSA Perimeter Auditor</title></head><body>"
        "<main><h1>Live Google DNS DoH CAA / DANE-TLSA &amp; Certificate Perimeter Auditor</h1>"
        f"<p>Domains: {s['total_domains']} | Critical: {s['critical']} | High: {s['high']} | Avg Risk: {s['average_risk']}</p>"
        f"<p><a href=\"{ROUTE_BASE}/report.md\">Export Markdown Report</a></p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Domain</th><th scope=\"col\">CAA</th><th scope=\"col\">CAs</th>"
        "<th scope=\"col\">Wildcard Lock</th><th scope=\"col\">TLSA</th>"
        "<th scope=\"col\">Risk</th><th scope=\"col\">Severity</th><th scope=\"col\">Finding</th>"
        f"</tr></thead><tbody>{rows_html}</tbody></table></main></body></html>"
    )
    return HTMLResponse(page)


@router.get(f"{ROUTE_BASE}/report.md", response_class=PlainTextResponse)
async def ui_live_google_dns_caa_tlsa_md(request: Request) -> PlainTextResponse:
    return PlainTextResponse(_render_markdown(evaluate_live_google_dns_caa_tlsa({})), media_type="text/markdown")


@router.post(f"{API_BASE}/audit")
async def api_live_google_dns_caa_tlsa_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _orgs = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(evaluate_live_google_dns_caa_tlsa(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
