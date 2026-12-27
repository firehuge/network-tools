"""Live Zero-Key RIPE Stat Address-Space-Hierarchy & RIR Sub-Allocation Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Address-Space-Hierarchy API over
HTTPS (stat.ripe.net/data/address-space-hierarchy/data.json?resource=<prefix>)
to verify RIR registry ownership, exact/parent inetnum hierarchy, netname/org
attribution, and unexpected more-specific sub-allocations for firewall
perimeter prefixes. Supports deterministic offline snapshots for air-gapped CI.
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

MODULE_CODE = "FWV194A"
PAGE_TITLE = "RIPE Stat Address-Space-Hierarchy & RIR Sub-Allocation Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-8, RFC 7020 RIR IP Registry Ownership, MANRS Anti-Spoofing"

COLS_RIPE_ADDR_HIERARCHY = [
    ("prefix", "Evaluated IP Prefix (CIDR)", "text"),
    ("rir", "Authoritative Regional Internet Registry", "text"),
    ("exact_matches", "Exact RIR Inetnum Object Count", "int"),
    ("parent_allocations", "Less-Specific Parent Allocation Count", "int"),
    ("more_specific_count", "More-Specific Child Sub-Allocation Count", "int"),
    ("primary_netname", "Primary Observed RIR Netname", "text"),
    ("primary_status", "Primary RIR Assignment Status", "text"),
    ("live_queried", "Live RIPE Stat API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Address-Space Hierarchy & Ownership Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "expected_rir": "ripe",
    "expected_netname": "EXAMPLE-NET",
    "max_more_specific": 0,
    "live": False,
    "snapshot": {
        "rir": "ripe",
        "exact": [{"inetnum": "192.0.2.0 - 192.0.2.255", "netname": "EXAMPLE-NET", "country": "NL", "status": "ASSIGNED PA", "org": "ORG-EX1-RIPE"}],
        "less_specific": [{"inetnum": "192.0.2.0 - 192.0.2.255", "netname": "EXAMPLE-ALLOC", "status": "ALLOCATED PA"}],
        "more_specific": [],
    },
}


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network(str(raw or "").strip(), strict=False)
    return str(net)


def fetch_ripe_addr_hierarchy(prefix: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live address-space-hierarchy from stat.ripe.net (SSRF-locked)."""
    clean_pfx = _validate_prefix(prefix)
    path = f"/data/address-space-hierarchy/data.json?{urllib.parse.urlencode({'resource': clean_pfx})}"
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
    expected_rir = str(cfg.get("expected_rir") or "").strip().lower()
    expected_netname = str(cfg.get("expected_netname") or "").strip().upper()
    max_more_specific = cfg.get("max_more_specific")
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        prefix = _validate_prefix(raw_pfx)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "prefix": raw_pfx,
            "rir": "",
            "exact_matches": 0,
            "parent_allocations": 0,
            "more_specific_count": 0,
            "primary_netname": "",
            "primary_status": "",
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "ASHR-00",
                "severity": "critical",
                "title": "Invalid IP Prefix Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4 or IPv6 CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_addr_hierarchy(prefix)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "prefix": prefix,
                "rir": "",
                "exact_matches": 0,
                "parent_allocations": 0,
                "more_specific_count": 0,
                "primary_netname": "",
                "primary_status": "",
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "ASHR-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Address-Space-Hierarchy Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {prefix}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    rir = str(snap.get("rir") or "").strip().lower()
    exact_list = snap.get("exact") if isinstance(snap.get("exact"), list) else []
    less_list = snap.get("less_specific") if isinstance(snap.get("less_specific"), list) else []
    more_list = snap.get("more_specific") if isinstance(snap.get("more_specific"), list) else []

    primary = exact_list[0] if exact_list and isinstance(exact_list[0], dict) else (
        less_list[0] if less_list and isinstance(less_list[0], dict) else {}
    )
    primary_netname = str(primary.get("netname") or "").strip().upper()
    primary_status = str(primary.get("status") or "").strip().upper()

    if not exact_list and not less_list:
        findings.append({
            "check_id": "ASHR-02",
            "severity": "critical",
            "title": "No Authoritative RIR Allocation Found (Potential Bogon / Unallocated Space)",
            "detail": f"Prefix {prefix} has 0 exact and 0 less-specific RIR inetnum records.",
            "remediation": "Verify prefix assignment with your RIR and block unallocated bogon space at edge firewalls.",
        })

    if expected_rir and rir != expected_rir:
        findings.append({
            "check_id": "ASHR-03",
            "severity": "high",
            "title": "RIR Ownership Mismatch",
            "detail": f"Expected RIR '{expected_rir}' for {prefix}, observed '{rir or 'none'}'.",
            "remediation": "Confirm RIR transfer status and update firewall perimeter ownership inventory.",
        })

    if expected_netname and primary_netname != expected_netname:
        findings.append({
            "check_id": "ASHR-04",
            "severity": "high",
            "title": "RIR Netname Attribution Drift",
            "detail": f"Expected netname '{expected_netname}', observed '{primary_netname or 'none'}'.",
            "remediation": "Investigate unexpected RIR inetnum reassignment or stale CMDB perimeter records.",
        })

    if max_more_specific is not None and len(more_list) > int(max_more_specific):
        findings.append({
            "check_id": "ASHR-05",
            "severity": "medium",
            "title": "Unexpected More-Specific RIR Sub-Allocations Detected",
            "detail": f"Observed {len(more_list)} more-specific child sub-allocations (limit {int(max_more_specific)}).",
            "remediation": "Audit child inetnum delegations for unauthorized sub-assignments or shadow edge zones.",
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
        "rir": rir,
        "exact_matches": len(exact_list),
        "parent_allocations": len(less_list),
        "more_specific_count": len(more_list),
        "primary_netname": primary_netname,
        "primary_status": primary_status,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Prefix**: `{res.get('prefix')}` | **RIR**: `{res.get('rir')}` | **Netname**: `{res.get('primary_netname')}` | **Status**: `{res.get('status')}`",
        f"- **Hierarchy**: exact=`{res.get('exact_matches')}` | parents=`{res.get('parent_allocations')}` | more-specific=`{res.get('more_specific_count')}` | **Live**: `{res.get('live_queried')}`",
        f"- **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (RIR address-space hierarchy verified).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} ({f['remediation']})")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-addr-hierarchy", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>RIR address-space hierarchy verified</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Prefix: <code>{html.escape(sample['prefix'])}</code> | RIR: <strong>{html.escape(sample['rir'])}</strong> | Netname: <strong>{html.escape(sample['primary_netname'])}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-addr-hierarchy.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-addr-hierarchy/audit")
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
