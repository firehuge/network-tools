"""Live Zero-Key RIPE Stat IANA Registry-Info & Bogon/Special-Use Auditor.

Queries RIPE NCC's public zero-key RIPE Stat IANA Registry-Info API over HTTPS
(stat.ripe.net/data/iana-registry-info/data.json?resource=<prefix>) to verify
authoritative IANA IPv4/IPv6 global registry designation (ARIN/RIPE/APNIC/
LACNIC/AFRINIC), allocation status (ALLOCATED vs RESERVED/UNALLOCATED/LEGACY),
and RDAP/WHOIS registry metadata for firewall perimeter and bogon-filter audits.
Supports deterministic offline snapshots for air-gapped CI.
"""
from __future__ import annotations

import html
import http.client
import ipaddress
import json
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV195A"
PAGE_TITLE = "RIPE Stat IANA Registry-Info & Bogon/Special-Use Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-8, RFC 6890 Special-Purpose IP Registries, BCP 38 Bogon Filtering"

COLS_RIPE_IANA_REGISTRY = [
    ("prefix", "Evaluated IP Prefix (CIDR)", "text"),
    ("iana_block", "Authoritative IANA Covering Block", "text"),
    ("designation", "IANA Registry Designation (RIR / Special)", "text"),
    ("allocation_status", "IANA Allocation Status", "text"),
    ("rdap_url", "Authoritative RIR RDAP Endpoint", "text"),
    ("live_queried", "Live RIPE Stat IANA Registry API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "IANA Registry & Bogon Policy Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "expected_designation": "APNIC",
    "live": False,
    "snapshot": {
        "resources": [
            {
                "resource": "192.0.2.0/24",
                "description": "APNIC (Status: ALLOCATED)",
                "details": {
                    "Designation": "APNIC",
                    "Date": "2010-01",
                    "WHOIS": "whois.apnic.net",
                    "RDAP": "https://rdap.apnic.net/",
                    "Status [1]": "ALLOCATED",
                },
            }
        ]
    },
}


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network(str(raw or "").strip(), strict=False)
    return str(net)


def fetch_ripe_iana_registry(prefix: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live IANA registry info from stat.ripe.net (SSRF-locked)."""
    clean_pfx = _validate_prefix(prefix)
    path = f"/data/iana-registry-info/data.json?{urllib.parse.urlencode({'resource': clean_pfx})}"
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


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    raw_pfx = str(cfg.get("prefix") or "192.0.2.0/24").strip()
    expected_designation = str(cfg.get("expected_designation") or "").strip().upper()
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        prefix = _validate_prefix(raw_pfx)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "prefix": raw_pfx,
            "iana_block": "",
            "designation": "",
            "allocation_status": "",
            "rdap_url": "",
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "IANA-00",
                "severity": "critical",
                "title": "Invalid IP Prefix Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4 or IPv6 CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_iana_registry(prefix)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "prefix": prefix,
                "iana_block": "",
                "designation": "",
                "allocation_status": "",
                "rdap_url": "",
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "IANA-01",
                    "severity": "high",
                    "title": "Live RIPE Stat IANA Registry-Info Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {prefix}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    resources = snap.get("resources") if isinstance(snap.get("resources"), list) else []
    primary = resources[0] if resources and isinstance(resources[0], dict) else {}
    details = primary.get("details") if isinstance(primary.get("details"), dict) else {}

    iana_block = str(primary.get("resource") or "").strip()
    designation = str(details.get("Designation") or "").strip().upper()
    alloc_status = str(details.get("Status [1]") or details.get("Status") or "").strip().upper()
    rdap_url = str(details.get("RDAP") or "").strip()

    if not resources:
        findings.append({
            "check_id": "IANA-02",
            "severity": "critical",
            "title": "No IANA Registry Record Found (Unallocated Bogon Space)",
            "detail": f"Prefix {prefix} returned 0 IANA registry entries.",
            "remediation": "Drop unallocated bogon prefixes at perimeter firewalls per BCP 38.",
        })

    if alloc_status in ("RESERVED", "UNALLOCATED", "SPECIAL"):
        findings.append({
            "check_id": "IANA-03",
            "severity": "critical",
            "title": "IANA Reserved / Unallocated / Special-Purpose Prefix Exposed",
            "detail": f"Prefix {prefix} maps to IANA status '{alloc_status}' ({designation or 'unknown'}).",
            "remediation": "Block RFC 6890 special-purpose and unallocated IANA space on WAN interfaces.",
        })
    elif alloc_status == "LEGACY":
        findings.append({
            "check_id": "IANA-04",
            "severity": "medium",
            "title": "Legacy Pre-RIR IANA Space Requires Explicit Ownership Verification",
            "detail": f"Prefix {prefix} is classified as LEGACY under {designation or 'IANA'}.",
            "remediation": "Verify RPKI ROA and RIR legacy registration before permitting BGP/edge routing.",
        })

    if expected_designation and designation != expected_designation:
        findings.append({
            "check_id": "IANA-05",
            "severity": "high",
            "title": "IANA RIR Designation Mismatch",
            "detail": f"Expected IANA designation '{expected_designation}', observed '{designation or 'none'}'.",
            "remediation": "Reconcile perimeter IP inventory against authoritative IANA/RIR records.",
        })

    if resources and not rdap_url:
        findings.append({
            "check_id": "IANA-06",
            "severity": "medium",
            "title": "Missing Authoritative RIR RDAP Endpoint in IANA Record",
            "detail": f"IANA record for {prefix} ({iana_block}) lists no RDAP URL.",
            "remediation": "Cross-check prefix ownership via RIR WHOIS/IRR before allowlisting.",
        })

    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "prefix": prefix,
        "iana_block": iana_block,
        "designation": designation,
        "allocation_status": alloc_status,
        "rdap_url": rdap_url,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Prefix**: `{res.get('prefix')}` | **IANA Block**: `{res.get('iana_block')}` | **Designation**: `{res.get('designation')}` | **Status**: `{res.get('status')}`",
        f"- **Allocation**: `{res.get('allocation_status')}` | **RDAP**: `{res.get('rdap_url')}` | **Live**: `{res.get('live_queried')}`",
        f"- **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (IANA registry designation and allocation status verified).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} ({f['remediation']})")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-iana-registry", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>IANA registry status verified</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Prefix: <code>{html.escape(sample['prefix'])}</code> | Block: <code>{html.escape(sample['iana_block'])}</code> | Designation: <strong>{html.escape(sample['designation'])}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-iana-registry.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-iana-registry/audit")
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
