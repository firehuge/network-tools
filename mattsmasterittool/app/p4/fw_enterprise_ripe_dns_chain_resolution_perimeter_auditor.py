"""Live Zero-Key RIPE Stat DNS-Chain Resolution & Authoritative-NS Perimeter Auditor.

Queries RIPE NCC's public zero-key RIPE Stat DNS-Chain API over HTTPS
(stat.ripe.net/data/dns-chain/data.json?resource=<domain>) to verify forward DNS
resolution nodes, authoritative nameserver diversity, resolver reachability, and
expected authoritative NS suffix/domain alignment for perimeter firewall egress
and public service zones. Supports deterministic offline snapshots for air-gapped
audits and CI.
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

MODULE_CODE = "FWV183A"
PAGE_TITLE = "RIPE Stat DNS-Chain Resolution & Authoritative-NS Perimeter Auditor"
STANDARDS = "NIST SP 800-81-2 DNS Security, NIST SP 800-53 SC-7/SC-20, RFC 2182 Authoritative NS Redundancy"

COLS_RIPE_DNS_CHAIN_PERIMETER = [
    ("domain", "Evaluated DNS Domain", "text"),
    ("forward_ip_count", "Resolved Forward IP Count", "int"),
    ("forward_ips", "Resolved Forward IP Addresses", "list"),
    ("authoritative_ns_count", "Authoritative Nameserver Count", "int"),
    ("authoritative_nameservers", "Authoritative Nameservers", "list"),
    ("resolver_count", "Recursive/Delegation Resolver IPs", "int"),
    ("live_queried", "Live RIPE Stat DNS-Chain API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "DNS-Chain & Authoritative-NS Findings", "list"),
]

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)

_DEFAULT_SAMPLE = {
    "domain": "example.com",
    "min_authoritative_ns": 2,
    "expected_ns_suffix": "example.net",
    "live": False,
    "snapshot": {
        "resource": "example.com",
        "forward_nodes": {
            "example.com": ["192.0.2.10", "2001:db8::10"],
        },
        "reverse_nodes": {
            "192.0.2.10": ["web01.example.com"],
        },
        "authoritative_nameservers": [
            "ns1.example.net",
            "ns2.example.net",
        ],
        "nameservers": ["198.51.100.53", "203.0.113.53"],
    },
}


def _validate_domain(raw: str) -> str:
    dom = str(raw or "").strip().rstrip(".").lower()
    if not _DOMAIN_RE.match(dom):
        raise ValueError(f"Invalid DNS domain: {raw!r}")
    return dom


def fetch_ripe_dns_chain(domain: str, timeout: int = 12) -> dict[str, Any]:
    """Fetch live DNS-Chain data from stat.ripe.net (SSRF-locked)."""
    clean_dom = _validate_domain(domain)
    qs = urllib.parse.urlencode({"resource": clean_dom})
    path = f"/data/dns-chain/data.json?{qs}"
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
    raw_domain = str(cfg.get("domain") or "example.com").strip()
    min_ns = max(1, int(cfg.get("min_authoritative_ns") or 2))
    expected_ns_suffix = str(cfg.get("expected_ns_suffix") or "").strip().lower().lstrip(".")
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        domain = _validate_domain(raw_domain)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "domain": raw_domain,
            "forward_ip_count": 0,
            "forward_ips": [],
            "authoritative_ns_count": 0,
            "authoritative_nameservers": [],
            "resolver_count": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "DNSCH-00",
                "severity": "critical",
                "title": "Invalid DNS Domain Format",
                "detail": str(exc),
                "remediation": "Provide a valid FQDN (e.g., example.com) without scheme or path.",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_dns_chain(domain)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "domain": domain,
                "forward_ip_count": 0,
                "forward_ips": [],
                "authoritative_ns_count": 0,
                "authoritative_nameservers": [],
                "resolver_count": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "DNSCH-01",
                    "severity": "high",
                    "title": "Live RIPE Stat DNS-Chain Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {domain}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    fwd_nodes = snap.get("forward_nodes") if isinstance(snap.get("forward_nodes"), dict) else {}
    fwd_ips: list[str] = []
    for _host, vals in fwd_nodes.items():
        if isinstance(vals, list):
            for v in vals:
                s = str(v).strip()
                if s and s not in fwd_ips:
                    fwd_ips.append(s)

    auth_ns_raw = snap.get("authoritative_nameservers")
    auth_ns = sorted({str(x).strip().rstrip(".").lower() for x in (auth_ns_raw if isinstance(auth_ns_raw, list) else []) if str(x).strip()})
    resolvers_raw = snap.get("nameservers")
    resolvers = [str(x).strip() for x in (resolvers_raw if isinstance(resolvers_raw, list) else []) if str(x).strip()]

    if not fwd_ips:
        findings.append({
            "check_id": "DNSCH-02",
            "severity": "critical",
            "title": "No Forward A/AAAA Resolution Nodes Returned",
            "detail": f"Domain {domain} returned 0 forward resolution IPs in DNS-Chain (possible dangling DNS or NXDOMAIN).",
            "remediation": "Verify authoritative A/AAAA records and remove stale firewall FQDN objects.",
        })

    if len(auth_ns) < min_ns:
        findings.append({
            "check_id": "DNSCH-03",
            "severity": "high",
            "title": "Insufficient Authoritative Nameserver Redundancy",
            "detail": f"Domain {domain} has {len(auth_ns)} authoritative NS (minimum required: {min_ns}, RFC 2182).",
            "remediation": "Publish at least two geographically/topologically diverse authoritative nameservers.",
        })

    if expected_ns_suffix:
        mismatched = [ns for ns in auth_ns if not (ns == expected_ns_suffix or ns.endswith("." + expected_ns_suffix))]
        if mismatched or not auth_ns:
            findings.append({
                "check_id": "DNSCH-04",
                "severity": "high",
                "title": "Authoritative Nameserver Provider Drift Detected",
                "detail": f"Expected NS suffix *.{expected_ns_suffix}; unexpected NS: {mismatched or ['none']}.",
                "remediation": "Verify registrar NS delegation and alert on unauthorized DNS hijacking.",
            })

    if not resolvers:
        findings.append({
            "check_id": "DNSCH-05",
            "severity": "medium",
            "title": "Missing Delegation Nameserver IP Set",
            "detail": f"No delegation nameserver IP records were reported for {domain}.",
            "remediation": "Confirm glue/NS A/AAAA records and perimeter UDP/TCP 53 allowlists.",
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
        "domain": domain,
        "forward_ip_count": len(fwd_ips),
        "forward_ips": fwd_ips[:20],
        "authoritative_ns_count": len(auth_ns),
        "authoritative_nameservers": auth_ns[:12],
        "resolver_count": len(resolvers),
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Domain**: `{res.get('domain')}`",
        f"- **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Forward IPs ({res.get('forward_ip_count')})**: `{', '.join(res.get('forward_ips') or []) or 'none'}`",
        f"- **Authoritative NS ({res.get('authoritative_ns_count')})**: `{', '.join(res.get('authoritative_nameservers') or []) or 'none'}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (DNS-Chain perimeter posture passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-dns-chain-perimeter", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>DNS-Chain perimeter checks passed</td><td>Maintain RFC 2182 NS diversity</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Sample Domain: <code>{html.escape(sample['domain'])}</code> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-dns-chain-perimeter.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-dns-chain-perimeter/audit")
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
