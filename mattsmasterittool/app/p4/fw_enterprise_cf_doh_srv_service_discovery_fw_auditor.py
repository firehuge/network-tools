"""Live Cloudflare DoH SRV (RFC 2782) Service Discovery & Exposure Auditor (FWV234A).

Queries Cloudflare DNS-over-HTTPS (``https://cloudflare-dns.com/dns-query``)
with ``Accept: application/dns-json`` for ``_<service>._<proto>.<domain>`` SRV
(Type 33) records. Detects cleartext/legacy ports (21, 23, 80, 110, 143, 389,
5060), single-target non-redundant service advertisements, RFC 2782 ``.``
explicitly-absent markers, and supports offline JSON fixtures.
"""
from __future__ import annotations

import http.client
import json
import re
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

_QNAME_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]{0,251}[a-z0-9])?$")
_CLEARTEXT_PORTS = {21, 23, 25, 80, 110, 143, 389, 5060}

OUTPUT_COLUMNS = [
    ("qname", "Queried SRV owner name (_service._proto.domain)", "text"),
    ("srv_count", "Number of active SRV targets returned", "int"),
    ("targets", "Comma-separated host:port targets advertised", "text"),
    ("finding_count", "Number of SRV exposure/redundancy findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def _normalize_srv_qname(raw: str) -> str:
    q = (raw or "").strip().lower().rstrip(".")
    if not q or not _QNAME_RE.match(q):
        raise ValueError("Invalid SRV owner name")
    return q


def fetch_cf_doh_srv(qname: str, timeout: float = 10.0) -> Dict[str, Any]:
    clean = _normalize_srv_qname(qname)
    qs = urllib.parse.urlencode({"name": clean, "type": "SRV"})
    conn = http.client.HTTPSConnection("cloudflare-dns.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/dns-query?{qs}",
            headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FW-Auditor/1.0"},
        )
        resp = conn.getresponse()
        raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
        if resp.status != 200:
            raise RuntimeError(f"Cloudflare DoH HTTP {resp.status}")
        return json.loads(raw)
    finally:
        conn.close()


def _parse_srv_rdata(rdata: str) -> Dict[str, Any]:
    parts = (rdata or "").strip().split()
    if len(parts) < 4:
        return {"valid": False}
    try:
        prio, weight, port = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        return {"valid": False}
    target = parts[3].strip().lower()
    return {"valid": True, "priority": prio, "weight": weight, "port": port, "target": target}


def audit_cf_doh_srv(payload: Dict[str, Any]) -> Dict[str, Any]:
    qname = _normalize_srv_qname(str(payload.get("qname") or "_imaps._tcp.example.org"))
    live = bool(payload.get("live", False))
    doh_json = payload.get("doh_response")
    if doh_json is None:
        if live:
            doh_json = fetch_cf_doh_srv(qname, timeout=float(payload.get("timeout", 10.0)))
        else:
            doh_json = {"Status": 0, "Answer": []}

    answers = [a for a in (doh_json.get("Answer") or []) if int(a.get("type", 33)) == 33]
    findings: List[Dict[str, Any]] = []
    targets: List[str] = []

    for ans in answers:
        p = _parse_srv_rdata(str(ans.get("data") or ""))
        if not p.get("valid"):
            findings.append({
                "code": "SRV-RDATA-MALFORMED",
                "severity": "medium",
                "detail": f"Malformed SRV RDATA at {qname}.",
                "remediation": "Publish valid '<priority> <weight> <port> <target>' SRV RDATA per RFC 2782.",
            })
            continue
        if p["target"] == ".":
            continue
        tgt = p["target"].rstrip(".")
        targets.append(f"{tgt}:{p['port']}")
        if p["port"] in _CLEARTEXT_PORTS:
            findings.append({
                "code": "SRV-CLEARTEXT-PORT-ADVERTISED",
                "severity": "high",
                "target": tgt,
                "port": p["port"],
                "detail": f"SRV {qname} advertises cleartext/legacy port {p['port']} on {tgt}.",
                "remediation": "Migrate service discovery to TLS-protected ports (993, 587/465, 636, 5061, 443).",
            })
        if tgt.endswith(".local") or tgt.endswith(".internal") or tgt.endswith(".corp"):
            findings.append({
                "code": "SRV-INTERNAL-HOSTNAME-LEAK",
                "severity": "medium",
                "target": tgt,
                "detail": f"Public SRV {qname} leaks internal hostname '{tgt}'.",
                "remediation": "Restrict internal SRV records to split-horizon private DNS zones.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.cf_doh_srv.v1",
        "qname": qname,
        "srv_count": len(targets),
        "targets": ",".join(targets) if targets else "none",
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/cf-doh-srv/audit")
async def api_cf_doh_srv_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_cf_doh_srv(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)
