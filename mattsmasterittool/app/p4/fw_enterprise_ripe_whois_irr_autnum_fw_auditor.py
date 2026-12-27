"""Live Zero-Key RIPE Stat WHOIS & IRR Aut-Num Authority Auditor.

Queries RIPE NCC's public zero-key RIPE Stat WHOIS API over HTTPS
(stat.ripe.net/data/whois/data.json?resource=AS<n>) to verify authoritative RIR
WHOIS registration (ASName/OrgName/Authorities) and Internet Routing Registry
(IRR) aut-num policy records for perimeter BGP governance and anti-hijack
hygiene. Supports deterministic offline snapshots for air-gapped CI.
"""
from __future__ import annotations

import html
import http.client
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV197A"
PAGE_TITLE = "RIPE Stat WHOIS & IRR Aut-Num Authority Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-8, RFC 2622 RPSL/IRR Routing Policy, MANRS Action 3"

COLS_RIPE_WHOIS_IRR = [
    ("asn", "Evaluated Autonomous System Number", "text"),
    ("as_name", "Observed Authoritative RIR ASName", "text"),
    ("authorities", "Authoritative RIR / Registry Sources", "list"),
    ("whois_record_count", "RIR WHOIS Record Blocks", "int"),
    ("irr_record_count", "IRR Routing-Policy Record Blocks", "int"),
    ("live_queried", "Live RIPE Stat WHOIS API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "WHOIS & IRR Authority Findings", "list"),
]

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)

_DEFAULT_SAMPLE = {
    "asn": "AS64512",
    "expected_as_name": "EXAMPLE-AS",
    "expected_authority": "arin",
    "require_irr": False,
    "live": False,
    "snapshot": {
        "authorities": ["arin"],
        "records": [[{"key": "ASNumber", "value": "64512"}, {"key": "ASName", "value": "EXAMPLE-AS"}]],
        "irr_records": [[{"key": "aut-num", "value": "AS64512"}]],
    },
}


def _normalize_asn(raw: str) -> str:
    m = _ASN_RE.match(str(raw or "").strip())
    if not m:
        raise ValueError(f"Invalid ASN: {raw!r}")
    num = int(m.group(1))
    if num <= 0 or num > 4294967295:
        raise ValueError(f"ASN out of 32-bit range: {num}")
    return f"AS{num}"


def fetch_ripe_whois(asn: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live WHOIS/IRR records from stat.ripe.net (SSRF-locked)."""
    clean_asn = _normalize_asn(asn)
    path = f"/data/whois/data.json?{urllib.parse.urlencode({'resource': clean_asn})}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Accept": "application/json",
                "User-Agent": "MMIT-FW-Audit/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(1048576)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(parsed, dict) or parsed.get("status") != "ok":
            raise RuntimeError("RIPE Stat returned non-ok status")
        data = parsed.get("data")
        return data if isinstance(data, dict) else {}
    finally:
        conn.close()


def _extract_as_name(records: list[Any]) -> str:
    for block in records:
        if not isinstance(block, list):
            continue
        for kv in block:
            if not isinstance(kv, dict):
                continue
            k = str(kv.get("key") or "").strip().lower()
            if k in ("asname", "as-name"):
                val = str(kv.get("value") or "").strip()
                if val:
                    return val
    return ""


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    raw_asn = str(cfg.get("asn") or "AS64512").strip()
    expected_as_name = str(cfg.get("expected_as_name") or "").strip().upper()
    expected_authority = str(cfg.get("expected_authority") or "").strip().lower()
    require_irr = bool(cfg.get("require_irr", False))
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        asn = _normalize_asn(raw_asn)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "asn": raw_asn,
            "as_name": "",
            "authorities": [],
            "whois_record_count": 0,
            "irr_record_count": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "WHIR-00",
                "severity": "critical",
                "title": "Invalid ASN Format",
                "detail": str(exc),
                "remediation": "Supply a valid 16-bit or 32-bit ASN (e.g., AS13335).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_whois(asn)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "asn": asn,
                "as_name": "",
                "authorities": [],
                "whois_record_count": 0,
                "irr_record_count": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "WHIR-01",
                    "severity": "high",
                    "title": "Live RIPE Stat WHOIS Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {asn}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    records = snap.get("records") if isinstance(snap.get("records"), list) else []
    irr_records = snap.get("irr_records") if isinstance(snap.get("irr_records"), list) else []
    authorities = [str(a).strip().lower() for a in (snap.get("authorities") or []) if str(a).strip()]
    as_name = _extract_as_name(records)

    if not records:
        findings.append({
            "check_id": "WHIR-02",
            "severity": "critical",
            "title": "No Authoritative RIR WHOIS Registration Found",
            "detail": f"{asn} returned 0 RIR WHOIS record blocks.",
            "remediation": "Verify ASN registration with the authoritative RIR and reject unallocated ASNs in eBGP.",
        })

    if expected_as_name and as_name.upper() != expected_as_name:
        findings.append({
            "check_id": "WHIR-03",
            "severity": "high",
            "title": "WHOIS ASName Attribution Drift",
            "detail": f"Expected ASName '{expected_as_name}', observed '{as_name or 'none'}'.",
            "remediation": "Investigate unexpected ASN transfer or stale perimeter peering inventory.",
        })

    if expected_authority and expected_authority not in authorities:
        findings.append({
            "check_id": "WHIR-04",
            "severity": "high",
            "title": "Authoritative RIR Mismatch",
            "detail": f"Expected authority '{expected_authority}', observed {authorities}.",
            "remediation": "Reconcile ASN RIR jurisdiction against peering-policy filters.",
        })

    if require_irr and not irr_records:
        findings.append({
            "check_id": "WHIR-05",
            "severity": "medium",
            "title": "Missing IRR Aut-Num Routing Policy Object",
            "detail": f"{asn} has 0 IRR aut-num policy records published.",
            "remediation": "Publish signed IRR aut-num and route/route6 objects per MANRS Action 3.",
        })

    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "asn": asn,
        "as_name": as_name,
        "authorities": authorities,
        "whois_record_count": len(records),
        "irr_record_count": len(irr_records),
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **ASN**: `{res.get('asn')}` | **ASName**: `{res.get('as_name')}` | **Authorities**: `{res.get('authorities')}` | **Status**: `{res.get('status')}`",
        f"- **Records**: whois=`{res.get('whois_record_count')}` | irr=`{res.get('irr_record_count')}` | **Live**: `{res.get('live_queried')}`",
        f"- **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (RIR WHOIS & IRR authority records verified).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} ({f['remediation']})")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-whois-irr", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>WHOIS and IRR records verified</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>ASN: <code>{html.escape(sample['asn'])}</code> | ASName: <strong>{html.escape(sample['as_name'])}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-whois-irr.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-whois-irr/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
