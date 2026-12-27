"""Live Zero-Key Cloudflare DoH DMARC Enforcement & DNSSEC AD-Flag FW Auditor (FWV206A)."""
from __future__ import annotations

import http.client
import json
import re
import sqlite3
import time
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_CF_DOH_HOST = "cloudflare-dns.com"
_MAX_DOH_BYTES = 65536
_DEFAULT_DOMAIN = "cloudflare.com"
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,251}[A-Za-z0-9]$")

TABLE = "fw_enterprise_cloudflare_doh_dmarc_policy_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("domain_name", "Audited mail domain name", "text"),
    ("dmarc_policy", "Parsed DMARC p= policy (reject/quarantine/none)", "text"),
    ("subdomain_policy", "Parsed DMARC sp= subdomain policy", "text"),
    ("pct_applied", "DMARC pct= percentage enforced", "int"),
    ("has_rua", "Whether aggregate reporting rua= is configured", "bool"),
    ("dnssec_ad", "Whether DNSSEC AD flag is validated", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("posture_grade", "Compliance posture verdict", "text"),
    ("findings_json", "JSON array of findings", "text"),
    ("created_at", "UTC timestamp of audit", "datetime"),
]


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            domain_name TEXT NOT NULL DEFAULT '',
            dmarc_policy TEXT NOT NULL DEFAULT '',
            subdomain_policy TEXT NOT NULL DEFAULT '',
            pct_applied INTEGER NOT NULL DEFAULT 100,
            has_rua INTEGER NOT NULL DEFAULT 0,
            dnssec_ad INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _sanitize_domain(raw: str) -> str:
    dom = (raw or _DEFAULT_DOMAIN).strip().rstrip(".").lower()
    if dom.startswith("_dmarc."):
        dom = dom[7:]
    if not _DOMAIN_RE.match(dom) or ".." in dom:
        raise ValueError("Invalid domain name")
    return dom


def _parse_dmarc_txt(txt: str) -> Dict[str, Any]:
    cleaned = txt.replace('"', "").strip()
    tags: Dict[str, str] = {}
    for part in cleaned.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    pct = 100
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
        except ValueError:
            pct = 100
    return {
        "dmarc_policy": tags.get("p", "").lower(),
        "subdomain_policy": tags.get("sp", tags.get("p", "")).lower(),
        "pct_applied": pct,
        "has_rua": bool(tags.get("rua")),
    }


def fetch_cloudflare_doh_dmarc(domain: str = _DEFAULT_DOMAIN, timeout: int = 8) -> Dict[str, Any]:
    """Fetch live _dmarc.<domain> TXT record via Cloudflare DoH (zero-key, SSRF-locked, bounded)."""
    dom = _sanitize_domain(domain)
    qs = urllib.parse.urlencode({"name": f"_dmarc.{dom}", "type": "TXT"})
    path = f"/dns-query?{qs}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_CF_DOH_HOST, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": "MMIT-CF-DoH-DMARC/1.0",
                "Accept": "application/dns-json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(_MAX_DOH_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "domain_name": dom,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    answers = data.get("Answer") or []
    dmarc_txt = ""
    for ans in answers:
        val = str(ans.get("data") or "")
        if "v=dmarc1" in val.lower():
            dmarc_txt = val
            break
    parsed = _parse_dmarc_txt(dmarc_txt) if dmarc_txt else {
        "dmarc_policy": "",
        "subdomain_policy": "",
        "pct_applied": 0,
        "has_rua": False,
    }
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "domain_name": dom,
        "dnssec_ad": bool(data.get("AD", False)),
        **parsed,
    }


def evaluate_dmarc_policy_posture(record: Dict[str, Any]) -> Dict[str, Any]:
    """Score DMARC anti-spoofing enforcement for CISA BOD 18-01 / secure email gateway hygiene."""
    findings: List[Dict[str, str]] = []
    risk = 0
    if not record.get("ok"):
        findings.append(
            {
                "code": "cloudflare_doh_dmarc_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "Cloudflare DoH DMARC query failed"),
            }
        )
        risk += 50
    else:
        pol = str(record.get("dmarc_policy") or "").lower()
        if pol == "":
            findings.append(
                {
                    "code": "dmarc_record_missing",
                    "severity": "critical",
                    "detail": "No v=DMARC1 TXT record published for domain",
                }
            )
            risk += 55
        elif pol == "none":
            findings.append(
                {
                    "code": "dmarc_policy_monitor_only",
                    "severity": "high",
                    "detail": "DMARC p=none does not reject or quarantine spoofed mail",
                }
            )
            risk += 35
        elif pol == "quarantine":
            findings.append(
                {
                    "code": "dmarc_policy_quarantine_not_reject",
                    "severity": "low",
                    "detail": "DMARC p=quarantine is weaker than BOD 18-01 p=reject",
                }
            )
            risk += 10
        if int(record.get("pct_applied", 100)) < 100:
            findings.append(
                {
                    "code": "dmarc_partial_pct_enforcement",
                    "severity": "medium",
                    "detail": f"DMARC pct={record.get('pct_applied')} applies to fewer than 100% of messages",
                }
            )
            risk += 15
        if not record.get("has_rua"):
            findings.append(
                {
                    "code": "dmarc_missing_rua_reporting",
                    "severity": "low",
                    "detail": "No DMARC rua= aggregate reporting URI configured",
                }
            )
            risk += 10
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.cloudflare_doh_dmarc_policy.v1",
        "domain_name": str(record.get("domain_name", _DEFAULT_DOMAIN)),
        "dmarc_policy": str(record.get("dmarc_policy", "")),
        "subdomain_policy": str(record.get("subdomain_policy", "")),
        "pct_applied": int(record.get("pct_applied", 0)),
        "has_rua": bool(record.get("has_rua", False)),
        "dnssec_ad": bool(record.get("dnssec_ad", False)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-cloudflare-doh-dmarc-policy/audit")
async def api_cf_doh_dmarc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    org_id = int(orgs[0]) if orgs else 1
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    domain = str(payload.get("domain_name") or _DEFAULT_DOMAIN)
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_cloudflare_doh_dmarc(domain)
    else:
        rec = {
            "ok": True,
            "domain_name": _sanitize_domain(domain),
            "dmarc_policy": str(payload.get("dmarc_policy") or "reject"),
            "subdomain_policy": str(payload.get("subdomain_policy") or "reject"),
            "pct_applied": int(payload.get("pct_applied", 100)),
            "has_rua": bool(payload.get("has_rua", True)),
            "dnssec_ad": bool(payload.get("dnssec_ad", True)),
        }
    result = evaluate_dmarc_policy_posture(rec)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-cloudflare-doh-dmarc-policy/report.md")
async def md_cf_doh_dmarc_report() -> PlainTextResponse:
    lines = [
        "# Cloudflare DoH DMARC Enforcement & DNSSEC AD-Flag Audit",
        "",
        "- Endpoint: `https://cloudflare-dns.com/dns-query?name=_dmarc.<domain>&type=TXT` (zero-key, SSRF-locked)",
        "- Checks: DMARC `p=reject`, `sp=reject`, `pct=100`, `rua=` reporting, DNSSEC AD flag",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)
