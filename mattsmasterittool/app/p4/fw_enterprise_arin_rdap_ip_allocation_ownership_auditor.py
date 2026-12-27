"""Live Zero-Key ARIN RDAP IP-Block Allocation, Org-Handle & Ownership Auditor.

Queries ARIN's public zero-key RDAP IP registry over HTTPS
(rdap.arin.net/registry/ip/<ip>) to verify authoritative netblock handle,
allocation status, CIDR block, origin ASNs, and expected organization ownership
for perimeter firewall allowlist or egress IPs. Supports deterministic offline
snapshots for air-gapped audits and CI.
"""
from __future__ import annotations

import html
import http.client
import ipaddress
import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV182A"
PAGE_TITLE = "ARIN RDAP IP-Block Allocation & Org-Handle Ownership Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-8, RFC 7483/9083 RDAP, CISA Perimeter Hygiene"

COLS_ARIN_RDAP_IP_ALLOCATION_OWNERSHIP = [
    ("ip", "Evaluated Perimeter IP Address", "text"),
    ("handle", "RDAP Netblock Handle", "text"),
    ("net_name", "Registered Network Name", "text"),
    ("cidrs", "Authoritative RDAP CIDRs", "list"),
    ("origin_asns", "RDAP Origin ASNs", "list_int"),
    ("rdap_status", "RDAP Allocation Status", "list"),
    ("live_queried", "Live ARIN RDAP API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "IP Allocation & Ownership Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "ip": "192.0.2.10",
    "expected_net_name": "EXAMPLE-NET",
    "expected_origin_asn": 64512,
    "live": False,
    "snapshot": {
        "handle": "NET-192-0-2-0-1",
        "name": "EXAMPLE-NET",
        "status": ["active"],
        "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}],
        "arin_originas0_originautnums": [64512],
    },
}


def _validate_ip(raw: str) -> str:
    return str(ipaddress.ip_address(str(raw or "").strip()))


def fetch_arin_rdap_ip(ip_addr: str, timeout: int = 10) -> dict[str, Any]:
    """Fetch live RDAP IP allocation record from rdap.arin.net (SSRF-locked)."""
    clean_ip = _validate_ip(ip_addr)
    path = f"/registry/ip/{clean_ip}"
    conn = http.client.HTTPSConnection("rdap.arin.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={"User-Agent": "MMIT-Firewall-Audit/1.0", "Accept": "application/rdap+json"},
        )
        resp = conn.getresponse()
        raw = resp.read(262144)
        if resp.status != 200:
            raise RuntimeError(f"ARIN RDAP HTTP {resp.status}")
        return json.loads(raw.decode("utf-8", "replace"))
    finally:
        conn.close()


def audit_arin_rdap_ip_ownership(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Audit perimeter IP allocation handle, status, CIDR, and expected org/ASN ownership."""
    cfg = dict(_DEFAULT_SAMPLE)
    if isinstance(payload, dict):
        cfg.update(payload)

    ip_addr = _validate_ip(cfg.get("ip") or "192.0.2.10")
    expected_name = str(cfg.get("expected_net_name") or "").strip().upper()
    expected_asn = int(cfg.get("expected_origin_asn") or 0)
    want_live = bool(cfg.get("live", False))

    live_queried = False
    live_error = ""
    if want_live:
        try:
            data = fetch_arin_rdap_ip(ip_addr)
            live_queried = True
        except Exception as exc:
            live_error = str(exc)
            data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}
    else:
        data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    handle = str(data.get("handle") or "").strip()
    net_name = str(data.get("name") or "").strip()
    rdap_status = [str(s).lower() for s in (data.get("status") or []) if str(s).strip()]

    cidrs: list[str] = []
    for c in data.get("cidr0_cidrs") or []:
        if isinstance(c, dict):
            pfx = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if pfx and length is not None:
                cidrs.append(f"{pfx}/{length}")

    origin_asns: list[int] = []
    for a in data.get("arin_originas0_originautnums") or []:
        try:
            origin_asns.append(int(a))
        except (TypeError, ValueError):
            pass

    findings: list[dict[str, str]] = []
    if not handle:
        findings.append({
            "id": "RDAP-01",
            "severity": "critical",
            "title": "Missing Authoritative RDAP Netblock Handle",
            "detail": f"IP {ip_addr} returned no RDAP handle (unallocated or bogon space).",
            "remediation": "Verify IP ownership and block unallocated/bogon addresses at the WAN perimeter.",
        })
    if rdap_status and "active" not in rdap_status and "allocated" not in rdap_status:
        findings.append({
            "id": "RDAP-02",
            "severity": "high",
            "title": "RDAP Allocation Status Not Active",
            "detail": f"IP {ip_addr} ({handle}) has RDAP status {rdap_status}.",
            "remediation": "Review transferred, revoked, or inactive IP blocks before allowing firewall transit.",
        })
    if expected_name and expected_name not in net_name.upper():
        findings.append({
            "id": "RDAP-03",
            "severity": "high",
            "title": "Registered Network Name Does Not Match Expected Owner",
            "detail": f"Expected '{expected_name}' in netblock name for {ip_addr}, observed '{net_name}'.",
            "remediation": "Re-verify partner/vendor IP ownership before permitting allowlist firewall rules.",
        })
    if expected_asn > 0 and origin_asns and expected_asn not in origin_asns:
        findings.append({
            "id": "RDAP-04",
            "severity": "high",
            "title": "RDAP Origin ASN Mismatch Against Policy",
            "detail": f"Expected AS{expected_asn} for {ip_addr}, RDAP lists {origin_asns}.",
            "remediation": "Reconcile RDAP origin ASN with RPKI ROA and firewall partner-allowlist metadata.",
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
        "ip": ip_addr,
        "handle": handle,
        "net_name": net_name,
        "cidrs": cidrs,
        "origin_asns": origin_asns,
        "rdap_status": rdap_status,
        "live_queried": live_queried,
        "live_error": live_error,
        "status": status,
        "findings": findings,
    }


@router.get("/network/arin-rdap-ip-allocation-ownership", response_class=HTMLResponse)
async def arin_rdap_ip_page(request: Request) -> HTMLResponse:
    sample = audit_arin_rdap_ip_ownership()
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['id'])}</th>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>All ARIN RDAP IP ownership checks passed</td><td>info</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Sample IP: <code>{html.escape(sample['ip'])}</code> | "
        f"Handle: <code>{html.escape(sample['handle'])}</code> | "
        f"Owner: <strong>{html.escape(sample['net_name'])}</strong> | "
        f"Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/arin-rdap-ip-allocation-ownership/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/arin-rdap-ip-allocation-ownership/export.md", response_class=PlainTextResponse)
async def arin_rdap_ip_md() -> PlainTextResponse:
    sample = audit_arin_rdap_ip_ownership()
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        f"- IP: `{sample['ip']}`",
        f"- Handle: `{sample['handle']}`",
        f"- Network Name: `{sample['net_name']}`",
        f"- CIDRs: `{sample['cidrs']}`",
        f"- Status: `{sample['status']}`",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/arin-rdap-ip-allocation-ownership/audit")
async def arin_rdap_ip_audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_arin_rdap_ip_ownership(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)
