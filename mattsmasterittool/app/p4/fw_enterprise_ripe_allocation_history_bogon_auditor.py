"""Live Zero-Key RIPE Stat RIR Allocation-History & Bogon-Space Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Allocation-History API over HTTPS
(stat.ripe.net/data/allocation-history/data.json?resource=<prefix>) to verify
whether a public IP prefix holds an active Regional Internet Registry (RIR)
ASSIGNED/ALLOCATED record (vs unallocated/IANA-reserved bogon space), check
expected RIR custody, and inspect allocation timeline history. Supports
deterministic offline snapshots for air-gapped audits and CI.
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

MODULE_CODE = "FWV189A"
PAGE_TITLE = "RIPE Stat RIR Allocation-History & Bogon-Space Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, BCP 38 / RFC 2827 Bogon Filtering, RFC 7454 BGP Operations Security"

COLS_RIPE_ALLOCATION_HISTORY = [
    ("prefix", "Evaluated IP Prefix (CIDR)", "text"),
    ("active_rirs", "Active Non-IANA RIR Custodians", "list"),
    ("latest_status", "Latest RIR Allocation Status", "text"),
    ("timeline_events", "Total Allocation Timeline Transitions", "int"),
    ("live_queried", "Live RIPE Stat Allocation-History API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Allocation-History & Bogon Findings", "list"),
]

_ACTIVE_STATUSES = {"ASSIGNED", "ALLOCATED", "ALLOCATED PA", "ALLOCATED PI", "ASSIGNED PA", "ASSIGNED PI", "DIRECT ALLOCATION", "DIRECT ASSIGNMENT"}
_RIR_NAMES = {"ARIN", "RIPE", "APNIC", "LACNIC", "AFRINIC"}

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "expected_rir": "ARIN",
    "live": False,
    "snapshot": {
        "results": {
            "IANA": [{"resource": "192.0.0.0/8", "status": "ARIN", "timelines": [{"starttime": "2010-01-01T00:00:00", "endtime": "2026-12-26T00:00:00"}]}],
            "ARIN": [{"resource": "192.0.2.0/24", "status": "ASSIGNED", "timelines": [{"starttime": "2015-01-01T00:00:00", "endtime": "2026-12-26T00:00:00"}]}],
        },
    },
}


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network(str(raw or "").strip(), strict=False)
    return str(net)


def fetch_ripe_allocation_history(prefix: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live allocation-history data from stat.ripe.net (SSRF-locked)."""
    clean_pfx = _validate_prefix(prefix)
    path = f"/data/allocation-history/data.json?{urllib.parse.urlencode({'resource': clean_pfx})}"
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
        raw = resp.read(524288)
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
    expected_rir = str(cfg.get("expected_rir") or "").strip().upper()
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        prefix = _validate_prefix(raw_pfx)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "prefix": raw_pfx,
            "active_rirs": [],
            "latest_status": "INVALID",
            "timeline_events": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "ALOC-00",
                "severity": "critical",
                "title": "Invalid IP Prefix Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4 or IPv6 CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_allocation_history(prefix)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "prefix": prefix,
                "active_rirs": [],
                "latest_status": "ERROR",
                "timeline_events": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "ALOC-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Allocation-History Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {prefix}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    results = snap.get("results") if isinstance(snap.get("results"), dict) else {}
    active_rirs: list[str] = []
    latest_status = "UNALLOCATED"
    timeline_events = 0

    for rir_key, entries in results.items():
        if not isinstance(entries, list):
            continue
        rir_upper = str(rir_key).strip().upper()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            tls = entry.get("timelines") if isinstance(entry.get("timelines"), list) else []
            timeline_events += len(tls)
            st = str(entry.get("status") or "").strip().upper()
            if rir_upper in _RIR_NAMES:
                if rir_upper not in active_rirs:
                    active_rirs.append(rir_upper)
                if st:
                    latest_status = st
            elif latest_status == "UNALLOCATED" and st:
                latest_status = st

    active_rirs.sort()

    if not active_rirs:
        findings.append({
            "check_id": "ALOC-02",
            "severity": "critical",
            "title": "Prefix Lacks Active RIR Delegation (Unallocated / Bogon Space)",
            "detail": f"Prefix {prefix} has no active RIR delegation record (latest status: {latest_status}).",
            "remediation": "Drop unallocated/bogon prefixes at WAN perimeter firewalls and BGP ingress filters (BCP 38).",
        })
    elif latest_status not in _ACTIVE_STATUSES:
        findings.append({
            "check_id": "ALOC-03",
            "severity": "high",
            "title": "Prefix Allocation Status Is Not Assigned/Allocated",
            "detail": f"Prefix {prefix} under RIR(s) {', '.join(active_rirs)} reports status '{latest_status}'.",
            "remediation": "Verify RIR delegation status and block reserved/available/unassigned blocks at perimeter.",
        })

    if expected_rir and expected_rir not in active_rirs:
        findings.append({
            "check_id": "ALOC-04",
            "severity": "high",
            "title": "RIR Custody Mismatch Against Expected Registry",
            "detail": f"Expected RIR {expected_rir} for {prefix}, but observed {', '.join(active_rirs) or 'none'}.",
            "remediation": "Reconcile IPAM/firewall geo-registry policy with authoritative RIR transfer records.",
        })

    if timeline_events == 0:
        findings.append({
            "check_id": "ALOC-05",
            "severity": "medium",
            "title": "No Allocation Timeline History Observed",
            "detail": f"Prefix {prefix} returned 0 timeline intervals in allocation-history.",
            "remediation": "Confirm prefix syntax and check authoritative RIR WHOIS/RDAP records.",
        })

    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "prefix": prefix,
        "active_rirs": active_rirs,
        "latest_status": latest_status,
        "timeline_events": timeline_events,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Prefix**: `{res.get('prefix')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Active RIRs**: `{', '.join(res.get('active_rirs') or []) or 'none'}` | **Latest Status**: `{res.get('latest_status')}` | **Timeline Events**: `{res.get('timeline_events')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (RIR allocation-history & bogon posture passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-allocation-history", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>RIR allocation-history check passed</td><td>Maintain BCP 38 bogon filtering</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Prefix: <code>{html.escape(sample['prefix'])}</code> | RIRs: <strong>{html.escape(', '.join(sample['active_rirs']) or 'none')}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-allocation-history.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-allocation-history/audit")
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
