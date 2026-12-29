"""Enterprise BGP RPKI & Multi-Cloud Egress Prefix Intelligence.

Offline-first SQLite cache with opt-in live sync against 4 zero-key official
network intelligence feeds:
  - RIPEstat RPKI ROA Validation (`https://stat.ripe.net/data/rpki-validation/data.json`)
  - AWS Official IP Ranges (`https://ip-ranges.amazonaws.com/ip-ranges.json`)
  - Google Cloud Official IP Ranges (`https://www.gstatic.com/ipranges/cloud.json`)
  - Cloudflare Official Edge IP Ranges (`https://api.cloudflare.com/client/v4/ips`)

All outbound calls use strict static HTTPS allow-listed URLs (no user-supplied
hostnames), bounded timeouts, and never run unless explicitly requested.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from ..db import conn, now
from ..main import render, require, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS net_intel_cloud_prefixes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    cidr TEXT NOT NULL,
    ip_version INTEGER NOT NULL DEFAULT 4,
    service TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    sync_token TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(provider, cidr, service, region)
);
CREATE INDEX IF NOT EXISTS idx_net_intel_cloud_prov ON net_intel_cloud_prefixes(provider, ip_version);

CREATE TABLE IF NOT EXISTS net_intel_rpki_cache (
    asn INTEGER NOT NULL,
    prefix TEXT NOT NULL,
    status TEXT NOT NULL,
    validating_roas_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL,
    PRIMARY KEY (asn, prefix)
);

CREATE TABLE IF NOT EXISTS net_intel_rdap_cache (
    ip TEXT PRIMARY KEY,
    handle TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    cidrs_json TEXT NOT NULL DEFAULT '[]',
    org_name TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_asn_cache (
    asn INTEGER PRIMARY KEY,
    holder TEXT NOT NULL DEFAULT '',
    announced INTEGER NOT NULL DEFAULT 0,
    prefix_count INTEGER NOT NULL DEFAULT 0,
    sample_prefixes_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_ipinfo_cache (
    ip TEXT PRIMARY KEY,
    org TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT '',
    anycast INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_peeringdb_cache (
    asn INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    aka TEXT NOT NULL DEFAULT '',
    website TEXT NOT NULL DEFAULT '',
    info_type TEXT NOT NULL DEFAULT '',
    info_traffic TEXT NOT NULL DEFAULT '',
    policy_general TEXT NOT NULL DEFAULT '',
    ix_count INTEGER NOT NULL DEFAULT 0,
    fac_count INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_github_release_cache (
    repo TEXT PRIMARY KEY,
    tag_name TEXT NOT NULL DEFAULT '',
    release_name TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    html_url TEXT NOT NULL DEFAULT '',
    prerelease INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_ioc_feed (
    source TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    indicator TEXT NOT NULL,
    threat_type TEXT NOT NULL DEFAULT '',
    malware TEXT NOT NULL DEFAULT '',
    confidence INTEGER NOT NULL DEFAULT 75,
    first_seen TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (source, ioc_type, indicator)
);
CREATE INDEX IF NOT EXISTS idx_net_intel_ioc_type ON net_intel_ioc_feed(ioc_type, confidence);

CREATE TABLE IF NOT EXISTS net_intel_domain_posture_cache (
    domain TEXT PRIMARY KEY,
    dnssec_valid INTEGER NOT NULL DEFAULT 0,
    caa_records_json TEXT NOT NULL DEFAULT '[]',
    mx_records_json TEXT NOT NULL DEFAULT '[]',
    spf_record TEXT NOT NULL DEFAULT '',
    dmarc_record TEXT NOT NULL DEFAULT '',
    dmarc_policy TEXT NOT NULL DEFAULT '',
    mta_sts_record TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL DEFAULT 0,
    grade TEXT NOT NULL DEFAULT 'F',
    bod_18_01_compliant INTEGER NOT NULL DEFAULT 0,
    findings_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_tls_audit_cache (
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    tls_version TEXT NOT NULL DEFAULT '',
    cipher_name TEXT NOT NULL DEFAULT '',
    cipher_bits INTEGER NOT NULL DEFAULT 0,
    cert_subject TEXT NOT NULL DEFAULT '',
    cert_issuer TEXT NOT NULL DEFAULT '',
    cert_not_after TEXT NOT NULL DEFAULT '',
    days_remaining INTEGER NOT NULL DEFAULT 0,
    san_count INTEGER NOT NULL DEFAULT 0,
    nist_800_52_compliant INTEGER NOT NULL DEFAULT 0,
    score INTEGER NOT NULL DEFAULT 0,
    grade TEXT NOT NULL DEFAULT 'F',
    findings_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL,
    PRIMARY KEY (host, port)
);

CREATE TABLE IF NOT EXISTS net_intel_http_headers_cache (
    host TEXT PRIMARY KEY,
    status_code INTEGER NOT NULL DEFAULT 0,
    hsts TEXT NOT NULL DEFAULT '',
    csp_present INTEGER NOT NULL DEFAULT 0,
    x_content_type_options TEXT NOT NULL DEFAULT '',
    x_frame_options TEXT NOT NULL DEFAULT '',
    referrer_policy TEXT NOT NULL DEFAULT '',
    permissions_policy_present INTEGER NOT NULL DEFAULT 0,
    server_header TEXT NOT NULL DEFAULT '',
    owasp_baseline_pass INTEGER NOT NULL DEFAULT 0,
    score INTEGER NOT NULL DEFAULT 0,
    grade TEXT NOT NULL DEFAULT 'F',
    findings_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_perimeter_audit_cache (
    domain TEXT PRIMARY KEY,
    resolved_ip TEXT NOT NULL DEFAULT '',
    cloud_providers_json TEXT NOT NULL DEFAULT '[]',
    domain_score INTEGER NOT NULL DEFAULT 0,
    tls_score INTEGER NOT NULL DEFAULT 0,
    http_score INTEGER NOT NULL DEFAULT 0,
    overall_score INTEGER NOT NULL DEFAULT 0,
    overall_grade TEXT NOT NULL DEFAULT 'F',
    bod_18_01_compliant INTEGER NOT NULL DEFAULT 0,
    nist_800_52_compliant INTEGER NOT NULL DEFAULT 0,
    owasp_baseline_pass INTEGER NOT NULL DEFAULT 0,
    federal_ready INTEGER NOT NULL DEFAULT 0,
    top_findings_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_urlscan_cache (
    domain TEXT PRIMARY KEY,
    total_hits INTEGER NOT NULL DEFAULT 0,
    recent_scans_json TEXT NOT NULL DEFAULT '[]',
    unique_ips_json TEXT NOT NULL DEFAULT '[]',
    unique_asns_json TEXT NOT NULL DEFAULT '[]',
    latest_scan_at TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_mitre_catalog_cache (
    collection_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    modified TEXT NOT NULL DEFAULT '',
    stix_url TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_bgp_origin_cache (
    asn INTEGER NOT NULL,
    prefix TEXT NOT NULL,
    rpki_status TEXT NOT NULL DEFAULT 'unknown',
    asn_holder TEXT NOT NULL DEFAULT '',
    asn_announced INTEGER NOT NULL DEFAULT 0,
    peeringdb_name TEXT NOT NULL DEFAULT '',
    ix_count INTEGER NOT NULL DEFAULT 0,
    fac_count INTEGER NOT NULL DEFAULT 0,
    cloud_providers_json TEXT NOT NULL DEFAULT '[]',
    score INTEGER NOT NULL DEFAULT 0,
    grade TEXT NOT NULL DEFAULT 'F',
    hijack_risk TEXT NOT NULL DEFAULT 'high',
    manrs_ready INTEGER NOT NULL DEFAULT 0,
    findings_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL,
    PRIMARY KEY (asn, prefix)
);
"""

PROVIDERS: dict[str, dict[str, str]] = {
    "aws": {
        "label": "Amazon Web Services (AWS)",
        "url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    },
    "cloudflare": {
        "label": "Cloudflare Edge",
        "url": "https://api.cloudflare.com/client/v4/ips",
    },
    "gcp": {
        "label": "Google Cloud (GCP)",
        "url": "https://www.gstatic.com/ipranges/cloud.json",
    },
    "github": {
        "label": "GitHub Meta (Actions / Hooks / Git)",
        "url": "https://api.github.com/meta",
    },
    "atlassian": {
        "label": "Atlassian Cloud (Jira / Confluence / Bitbucket)",
        "url": "https://ip-ranges.atlassian.com/",
    },
    "fastly": {
        "label": "Fastly CDN Edge",
        "url": "https://api.fastly.com/public-ip-list",
    },
    "oracle": {
        "label": "Oracle Cloud Infrastructure (OCI)",
        "url": "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
    },
}

_RIPESTAT_RPKI_BASE = "https://stat.ripe.net/data/rpki-validation/data.json"
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)

COLS_RPKI = (
    ("asn", "Autonomous System Number", "int"),
    ("prefix", "CIDR prefix checked", "text"),
    ("status", "RPKI ROA validation status (valid, invalid, unknown)", "text"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of validation", "text"),
)

COLS_CLOUD_MATCH = (
    ("query", "Input IP address or CIDR prefix", "text"),
    ("matched", "Whether input falls inside at least one cached cloud prefix", "bool"),
    ("match_count", "Number of matching cloud prefix records", "int"),
)


_ALLOWED_INTEL_HOSTS = frozenset({
    "stat.ripe.net",
    "ip-ranges.amazonaws.com",
    "www.gstatic.com",
    "api.cloudflare.com",
    "rdap.org",
    "rdap.arin.net",
    "rdap.db.ripe.net",
    "rdap.apnic.net",
    "rdap.lacnic.net",
    "rdap.afrinic.net",
    "ipinfo.io",
    "api.ipinfo.io",
    "www.peeringdb.com",
    "api.github.com",
    "threatfox-api.abuse.ch",
    "urlhaus-api.abuse.ch",
    "docs.oracle.com",
    "api.fastly.com",
    "ip-ranges.atlassian.com",
})


def _fetch_json(
    url: str,
    timeout: int = 10,
    *,
    headers: Optional[dict[str, str]] = None,
    post_body: Optional[bytes] = None,
    max_bytes: int = 25 * 1024 * 1024,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_INTEL_HOSTS:
        raise ValueError("URL host not in static HTTPS allow-list")
    hdrs = {"User-Agent": "MMIT-NetIntel/0.71", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn_h = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=timeout)
    try:
        conn_h.request("POST" if post_body is not None else "GET", path, body=post_body, headers=hdrs)
        resp = conn_h.getresponse()
        raw = resp.read(max_bytes)
        if resp.status >= 400:
            raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, None)
    finally:
        conn_h.close()
    return json.loads(raw.decode("utf-8"))


def parse_asn(val: Any) -> int:
    m = _ASN_RE.match(str(val or "").strip())
    if not m:
        raise ValueError("Invalid ASN (expected integer or AS<number>)")
    asn = int(m.group(1))
    if asn < 1 or asn > 4294967295:
        raise ValueError("ASN out of valid 32-bit range")
    return asn


def parse_prefix(val: str) -> str:
    net = ipaddress.ip_network(str(val or "").strip(), strict=False)
    return str(net)


def parse_cloud_feed(provider: str, payload: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    p = provider.strip().lower()
    rows: list[dict[str, Any]] = []
    if p == "aws":
        tok = str(payload.get("syncToken") or payload.get("createDate") or "")
        for item in payload.get("prefixes") or []:
            cidr = item.get("ip_prefix")
            if cidr:
                rows.append({"cidr": cidr, "ip_version": 4, "service": str(item.get("service") or ""), "region": str(item.get("region") or "")})
        for item in payload.get("ipv6_prefixes") or []:
            cidr = item.get("ipv6_prefix")
            if cidr:
                rows.append({"cidr": cidr, "ip_version": 6, "service": str(item.get("service") or ""), "region": str(item.get("region") or "")})
        return tok, rows
    if p == "gcp":
        tok = str(payload.get("syncToken") or payload.get("creationTime") or "")
        for item in payload.get("prefixes") or []:
            if item.get("ipv4Prefix"):
                rows.append({"cidr": item["ipv4Prefix"], "ip_version": 4, "service": str(item.get("service") or "Google Cloud"), "region": str(item.get("scope") or "")})
            elif item.get("ipv6Prefix"):
                rows.append({"cidr": item["ipv6Prefix"], "ip_version": 6, "service": str(item.get("service") or "Google Cloud"), "region": str(item.get("scope") or "")})
        return tok, rows
    if p == "cloudflare":
        res = payload.get("result") or {}
        tok = str(res.get("etag") or "")
        for cidr in res.get("ipv4_cidrs") or []:
            rows.append({"cidr": cidr, "ip_version": 4, "service": "Cloudflare Edge", "region": "global"})
        for cidr in res.get("ipv6_cidrs") or []:
            rows.append({"cidr": cidr, "ip_version": 6, "service": "Cloudflare Edge", "region": "global"})
        return tok, rows
    if p == "github":
        tok = str(payload.get("verifiable_password_authentication", "")) or "github-meta"
        for cat in ("hooks", "web", "api", "git", "packages", "actions", "dependabot"):
            for raw_cidr in payload.get(cat) or []:
                try:
                    net = ipaddress.ip_network(str(raw_cidr).strip(), strict=False)
                except ValueError:
                    continue
                rows.append({"cidr": str(net), "ip_version": net.version, "service": cat, "region": "global"})
        return tok, rows
    if p == "oracle":
        tok = str(payload.get("last_updated_timestamp") or "oci")
        for reg in payload.get("regions") or []:
            rname = str(reg.get("region") or "global")
            for item in reg.get("cidrs") or []:
                raw_cidr = str(item.get("cidr") or "").strip()
                try:
                    net = ipaddress.ip_network(raw_cidr, strict=False)
                except ValueError:
                    continue
                tags = item.get("tags") or []
                svc = str(tags[0]) if tags else "OCI"
                rows.append({"cidr": str(net), "ip_version": net.version, "service": svc, "region": rname})
        return tok, rows
    if p == "fastly":
        tok = "fastly-public-ip-list"
        for raw_cidr in (payload.get("addresses") or []) + (payload.get("ipv6_addresses") or []):
            try:
                net = ipaddress.ip_network(str(raw_cidr).strip(), strict=False)
            except ValueError:
                continue
            rows.append({"cidr": str(net), "ip_version": net.version, "service": "Fastly CDN", "region": "global"})
        return tok, rows
    if p == "atlassian":
        tok = str(payload.get("syncToken") or payload.get("creationDate") or "atlassian")
        for item in payload.get("items") or []:
            raw_cidr = str(item.get("cidr") or "").strip()
            try:
                net = ipaddress.ip_network(raw_cidr, strict=False)
            except ValueError:
                continue
            prods = item.get("product") or []
            regs = item.get("region") or []
            svc = str(prods[0]) if prods else "atlassian"
            reg = str(regs[0]) if regs else "global"
            rows.append({"cidr": str(net), "ip_version": net.version, "service": svc, "region": reg})
        return tok, rows
    raise ValueError(f"Unsupported cloud provider '{provider}'")


def store_cloud_prefixes(provider: str, sync_token: str, rows: list[dict[str, Any]]) -> int:
    p = provider.strip().lower()
    ts = now()
    with conn() as c:
        c.execute("DELETE FROM net_intel_cloud_prefixes WHERE provider=?", (p,))
        c.executemany(
            "INSERT OR IGNORE INTO net_intel_cloud_prefixes(provider, cidr, ip_version, service, region, sync_token, updated_at) VALUES(?,?,?,?,?,?,?)",
            [(p, r["cidr"], int(r["ip_version"]), r.get("service", ""), r.get("region", ""), sync_token, ts) for r in rows],
        )
    return len(rows)


def sync_cloud_prefixes(provider: str, *, fetcher=_fetch_json) -> dict[str, Any]:
    p = provider.strip().lower()
    if p not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'; choose one of: {', '.join(sorted(PROVIDERS))}")
    payload = fetcher(PROVIDERS[p]["url"])
    tok, rows = parse_cloud_feed(p, payload)
    count = store_cloud_prefixes(p, tok, rows)
    return {"provider": p, "label": PROVIDERS[p]["label"], "sync_token": tok, "prefix_count": count}


def match_ip_against_cloud_prefixes(query: str, provider: str = "") -> dict[str, Any]:
    raw = str(query or "").strip()
    target = ipaddress.ip_network(raw, strict=False)
    ver = target.version
    p_clean = provider.strip().lower()
    sql = "SELECT provider, cidr, service, region, sync_token, updated_at FROM net_intel_cloud_prefixes WHERE ip_version=?"
    params: list[Any] = [ver]
    if p_clean:
        if p_clean not in PROVIDERS:
            raise ValueError(f"Unsupported provider '{provider}'")
        sql += " AND provider=?"
        params.append(p_clean)
    matches: list[dict[str, Any]] = []
    with conn() as c:
        for row in c.execute(sql, params).fetchall():
            try:
                net = ipaddress.ip_network(row["cidr"], strict=False)
            except ValueError:
                continue
            if target.subnet_of(net):
                matches.append({
                    "provider": row["provider"],
                    "cidr": row["cidr"],
                    "service": row["service"],
                    "region": row["region"],
                    "sync_token": row["sync_token"],
                    "updated_at": row["updated_at"],
                })
    return {"query": str(target), "matched": bool(matches), "match_count": len(matches), "matches": matches}


def check_rpki(asn_raw: Any, prefix_raw: str, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    asn = parse_asn(asn_raw)
    prefix = parse_prefix(prefix_raw)
    with conn() as c:
        cached = c.execute(
            "SELECT asn, prefix, status, validating_roas_json, checked_at FROM net_intel_rpki_cache WHERE asn=? AND prefix=?",
            (asn, prefix),
        ).fetchone()
    if cached and not live:
        return {
            "asn": int(cached["asn"]),
            "prefix": cached["prefix"],
            "status": cached["status"],
            "validating_roas": json.loads(cached["validating_roas_json"] or "[]"),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {
            "asn": asn,
            "prefix": prefix,
            "status": "unknown",
            "validating_roas": [],
            "cached": False,
            "checked_at": "",
        }
    q = urllib.parse.urlencode({"resource": str(asn), "prefix": prefix})
    payload = fetcher(f"{_RIPESTAT_RPKI_BASE}?{q}")
    data = payload.get("data") or {}
    status = str(data.get("status") or "unknown").lower()
    roas = data.get("validating_roas") or []
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_rpki_cache(asn, prefix, status, validating_roas_json, checked_at) VALUES(?,?,?,?,?)",
            (asn, prefix, status, json.dumps(roas), ts),
        )
    return {
        "asn": asn,
        "prefix": prefix,
        "status": status,
        "validating_roas": roas,
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/rpki")
def api_network_intel_rpki(request: Request, asn: str = "", prefix: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = check_rpki(asn, prefix, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"RIPEstat RPKI lookup failed: {exc}")
    return JSONResponse(res)


@router.get("/api/v1/network/intel/cloud-match")
def api_network_intel_cloud_match(request: Request, ip: str = "", provider: str = "", sync: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    sync_summary: list[dict[str, Any]] = []
    try:
        if sync:
            targets = [provider.strip().lower()] if provider.strip() else sorted(PROVIDERS.keys())
            for p in targets:
                sync_summary.append(sync_cloud_prefixes(p))
        res = match_ip_against_cloud_prefixes(ip, provider=provider)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Cloud prefix feed sync failed: {exc}")
    if sync_summary:
        res["synced"] = sync_summary
    return JSONResponse(res)


_RIPESTAT_ASN_OVERVIEW = "https://stat.ripe.net/data/as-overview/data.json"
_RIPESTAT_ASN_PREFIXES = "https://stat.ripe.net/data/announced-prefixes/data.json"
_RDAP_IP_BASE = "https://rdap.org/ip/"

COLS_RDAP = (
    ("ip", "Queried IP address", "text"),
    ("handle", "RIR network handle", "text"),
    ("name", "Registered network name", "text"),
    ("country", "Registered ISO country code", "text"),
    ("org_name", "Registered organization or entity name", "text"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)

COLS_ASN = (
    ("asn", "Autonomous System Number", "int"),
    ("holder", "Registered AS holder / organization", "text"),
    ("announced", "Whether the AS is currently announced in global BGP", "bool"),
    ("prefix_count", "Total announced BGP prefixes", "int"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def _extract_rdap_org(payload: dict[str, Any]) -> str:
    for ent in payload.get("entities") or []:
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for row in vcard[1]:
                if isinstance(row, list) and len(row) >= 4 and row[0] == "fn" and row[3]:
                    return str(row[3]).strip()
    return str(payload.get("name") or "").strip()


def lookup_rdap_ip(ip_raw: str, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    ip_str = str(ipaddress.ip_address(str(ip_raw or "").strip()))
    with conn() as c:
        cached = c.execute(
            "SELECT ip, handle, name, country, cidrs_json, org_name, checked_at FROM net_intel_rdap_cache WHERE ip=?",
            (ip_str,),
        ).fetchone()
    if cached and not live:
        return {
            "ip": cached["ip"],
            "handle": cached["handle"],
            "name": cached["name"],
            "country": cached["country"],
            "cidrs": json.loads(cached["cidrs_json"] or "[]"),
            "org_name": cached["org_name"],
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {"ip": ip_str, "handle": "", "name": "", "country": "", "cidrs": [], "org_name": "", "cached": False, "checked_at": ""}

    payload = fetcher(f"{_RDAP_IP_BASE}{urllib.parse.quote(ip_str, safe=':')}")
    cidrs: list[str] = []
    for c_item in payload.get("cidr0_cidrs") or []:
        if c_item.get("v4prefix") and c_item.get("length") is not None:
            cidrs.append(f"{c_item['v4prefix']}/{c_item['length']}")
        elif c_item.get("v6prefix") and c_item.get("length") is not None:
            cidrs.append(f"{c_item['v6prefix']}/{c_item['length']}")
    handle = str(payload.get("handle") or "")
    name = str(payload.get("name") or "")
    country = str(payload.get("country") or "")
    org_name = _extract_rdap_org(payload)
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_rdap_cache(ip, handle, name, country, cidrs_json, org_name, checked_at) VALUES(?,?,?,?,?,?,?)",
            (ip_str, handle, name, country, json.dumps(cidrs), org_name, ts),
        )
    return {
        "ip": ip_str,
        "handle": handle,
        "name": name,
        "country": country,
        "cidrs": cidrs,
        "org_name": org_name,
        "cached": False,
        "checked_at": ts,
    }


def lookup_asn_overview(asn_raw: Any, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    asn = parse_asn(asn_raw)
    with conn() as c:
        cached = c.execute(
            "SELECT asn, holder, announced, prefix_count, sample_prefixes_json, checked_at FROM net_intel_asn_cache WHERE asn=?",
            (asn,),
        ).fetchone()
    if cached and not live:
        return {
            "asn": int(cached["asn"]),
            "holder": cached["holder"],
            "announced": bool(cached["announced"]),
            "prefix_count": int(cached["prefix_count"]),
            "sample_prefixes": json.loads(cached["sample_prefixes_json"] or "[]"),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {"asn": asn, "holder": "", "announced": False, "prefix_count": 0, "sample_prefixes": [], "cached": False, "checked_at": ""}

    q = urllib.parse.urlencode({"resource": f"AS{asn}"})
    ov = (fetcher(f"{_RIPESTAT_ASN_OVERVIEW}?{q}").get("data") or {})
    pf = (fetcher(f"{_RIPESTAT_ASN_PREFIXES}?{q}").get("data") or {})
    prefixes = [str(x.get("prefix")) for x in (pf.get("prefixes") or []) if x.get("prefix")]
    holder = str(ov.get("holder") or "")
    announced = bool(ov.get("announced"))
    sample = prefixes[:25]
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_asn_cache(asn, holder, announced, prefix_count, sample_prefixes_json, checked_at) VALUES(?,?,?,?,?,?)",
            (asn, holder, 1 if announced else 0, len(prefixes), json.dumps(sample), ts),
        )
    return {
        "asn": asn,
        "holder": holder,
        "announced": announced,
        "prefix_count": len(prefixes),
        "sample_prefixes": sample,
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/rdap")
def api_network_intel_rdap(request: Request, ip: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_rdap_ip(ip, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"RDAP IP lookup failed: {exc}")
    return JSONResponse(res)


@router.get("/api/v1/network/intel/asn")
def api_network_intel_asn(request: Request, asn: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_asn_overview(asn, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"RIPEstat ASN lookup failed: {exc}")
    return JSONResponse(res)


COLS_IPINFO = (
    ("ip", "Queried IP address", "text"),
    ("org", "ASN and organization string", "text"),
    ("city", "City name", "text"),
    ("region", "State or region", "text"),
    ("country", "ISO country code", "text"),
    ("timezone", "IANA timezone", "text"),
    ("anycast", "Whether IP is anycast", "bool"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def lookup_ipinfo(ip_raw: str, *, live: bool = False, token: str = "", fetcher=_fetch_json) -> dict[str, Any]:
    ip_str = str(ipaddress.ip_address(str(ip_raw or "").strip()))
    with conn() as c:
        cached = c.execute(
            "SELECT ip, org, city, region, country, timezone, anycast, checked_at FROM net_intel_ipinfo_cache WHERE ip=?",
            (ip_str,),
        ).fetchone()
    if cached and not live:
        return {
            "ip": cached["ip"],
            "org": cached["org"],
            "city": cached["city"],
            "region": cached["region"],
            "country": cached["country"],
            "timezone": cached["timezone"],
            "anycast": bool(cached["anycast"]),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {"ip": ip_str, "org": "", "city": "", "region": "", "country": "", "timezone": "", "anycast": False, "cached": False, "checked_at": ""}

    tok = (token or os.environ.get("IPINFO_API_TOKEN") or "").strip()
    qs = f"?{urllib.parse.urlencode({'token': tok})}" if tok else ""
    payload = fetcher(f"https://ipinfo.io/{urllib.parse.quote(ip_str, safe=':')}/json{qs}")
    org = str(payload.get("org") or "")
    city = str(payload.get("city") or "")
    region = str(payload.get("region") or "")
    country = str(payload.get("country") or "")
    tz = str(payload.get("timezone") or "")
    anycast = bool(payload.get("anycast"))
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_ipinfo_cache(ip, org, city, region, country, timezone, anycast, checked_at) VALUES(?,?,?,?,?,?,?,?)",
            (ip_str, org, city, region, country, tz, 1 if anycast else 0, ts),
        )
    return {
        "ip": ip_str,
        "org": org,
        "city": city,
        "region": region,
        "country": country,
        "timezone": tz,
        "anycast": anycast,
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/ipinfo")
def api_network_intel_ipinfo(request: Request, ip: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_ipinfo(ip, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"IPinfo lookup failed: {exc}")
    return JSONResponse(res)


COLS_PEERINGDB = (
    ("asn", "Autonomous System Number", "int"),
    ("name", "Network organization name in PeeringDB", "text"),
    ("info_type", "Network type (Content, NSP, Enterprise, etc.)", "text"),
    ("info_traffic", "Self-reported traffic volume tier", "text"),
    ("policy_general", "Peering policy (Open, Selective, Restrictive)", "text"),
    ("ix_count", "Number of Internet Exchange Points present", "int"),
    ("fac_count", "Number of colocation facilities present", "int"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def lookup_peeringdb_asn(asn_raw: Any, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    asn = parse_asn(asn_raw)
    with conn() as c:
        cached = c.execute(
            "SELECT asn, name, aka, website, info_type, info_traffic, policy_general, ix_count, fac_count, checked_at FROM net_intel_peeringdb_cache WHERE asn=?",
            (asn,),
        ).fetchone()
    if cached and not live:
        return {
            "asn": int(cached["asn"]),
            "name": cached["name"],
            "aka": cached["aka"],
            "website": cached["website"],
            "info_type": cached["info_type"],
            "info_traffic": cached["info_traffic"],
            "policy_general": cached["policy_general"],
            "ix_count": int(cached["ix_count"]),
            "fac_count": int(cached["fac_count"]),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {
            "asn": asn, "name": "", "aka": "", "website": "", "info_type": "",
            "info_traffic": "", "policy_general": "", "ix_count": 0, "fac_count": 0,
            "cached": False, "checked_at": "",
        }
    q = urllib.parse.urlencode({"asn": str(asn)})
    payload = fetcher(f"https://www.peeringdb.com/api/net?{q}")
    rows = payload.get("data") or []
    row = rows[0] if rows else {}
    name = str(row.get("name") or "")
    aka = str(row.get("aka") or "")
    website = str(row.get("website") or "")
    info_type = str(row.get("info_type") or "")
    info_traffic = str(row.get("info_traffic") or "")
    policy = str(row.get("policy_general") or "")
    ix_count = int(row.get("ix_count") or 0)
    fac_count = int(row.get("fac_count") or 0)
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_peeringdb_cache(asn, name, aka, website, info_type, info_traffic, policy_general, ix_count, fac_count, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (asn, name, aka, website, info_type, info_traffic, policy, ix_count, fac_count, ts),
        )
    return {
        "asn": asn, "name": name, "aka": aka, "website": website, "info_type": info_type,
        "info_traffic": info_traffic, "policy_general": policy, "ix_count": ix_count,
        "fac_count": fac_count, "cached": False, "checked_at": ts,
    }


@router.get("/api/v1/network/intel/peeringdb")
def api_network_intel_peeringdb(request: Request, asn: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_peeringdb_asn(asn, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"PeeringDB lookup failed: {exc}")
    return JSONResponse(res)



_GH_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$")

CURATED_INFRA_REPOS: dict[str, str] = {
    "FRRouting/frr": "FRRouting (BGP/OSPF Routing Stack)",
    "ansible/ansible": "Ansible Automation",
    "caddyserver/caddy": "Caddy TLS Reverse Proxy",
    "grafana/grafana": "Grafana Observability",
    "hashicorp/terraform": "HashiCorp Terraform",
    "netbox-community/netbox": "NetBox IPAM / DCIM",
    "opnsense/core": "OPNsense Firewall",
    "prometheus/prometheus": "Prometheus Monitoring",
    "tailscale/tailscale": "Tailscale Mesh VPN",
}

COLS_DOMAIN_POSTURE = (
    ("domain", "Normalized domain name"),
    ("dnssec_valid", "Whether DNSSEC AD/DS validation passed", "bool"),
    ("caa_records", "Published CAA certificate authority authorization records", "list"),
    ("mx_records", "Published MX mail exchanger records", "list"),
    ("spf_record", "SPF v=spf1 TXT record"),
    ("dmarc_record", "DMARC v=DMARC1 TXT record"),
    ("dmarc_policy", "Parsed DMARC enforcement policy (reject, quarantine, none)"),
    ("mta_sts_record", "MTA-STS v=STSv1 TXT record"),
    ("score", "Domain & email security posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)"),
    ("bod_18_01_compliant", "CISA BOD 18-01 compliance (DNSSEC + DMARC p=reject)", "bool"),
    ("findings", "Actionable remediation findings", "list"),
    ("source", "cache, cache_miss, or live"),
    ("checked_at", "UTC timestamp of last check"),
)

COLS_TLS_AUDIT = (
    ("host", "Target hostname or IP"),
    ("port", "Target TCP port", "int"),
    ("tls_version", "Negotiated TLS protocol version"),
    ("cipher_name", "Negotiated cipher suite name"),
    ("cipher_bits", "Symmetric cipher key strength in bits", "int"),
    ("cert_subject", "Leaf certificate subject common name"),
    ("cert_issuer", "Leaf certificate issuer common name"),
    ("cert_not_after", "Leaf certificate expiration timestamp"),
    ("days_remaining", "Days until leaf certificate expires", "int"),
    ("san_count", "Number of Subject Alternative Names on leaf cert", "int"),
    ("nist_800_52_compliant", "NIST SP 800-52 Rev 2 compliance (TLS 1.2+, AEAD, cert >30d)", "bool"),
    ("score", "TLS endpoint security score (0-100)", "int"),
    ("grade", "Letter grade (A-F)"),
    ("findings", "Actionable remediation findings", "list"),
    ("source", "cache, cache_miss, or live"),
    ("checked_at", "UTC timestamp of last check"),
)

COLS_HTTP_HEADERS = (
    ("host", "Target HTTPS hostname"),
    ("status_code", "HTTP response status code", "int"),
    ("hsts", "Strict-Transport-Security header value"),
    ("csp_present", "Whether Content-Security-Policy header is present", "bool"),
    ("x_content_type_options", "X-Content-Type-Options header value"),
    ("x_frame_options", "X-Frame-Options header value"),
    ("referrer_policy", "Referrer-Policy header value"),
    ("permissions_policy_present", "Whether Permissions-Policy header is present", "bool"),
    ("server_header", "Server response header if disclosed"),
    ("owasp_baseline_pass", "Whether endpoint meets OWASP security header baseline (>=80)", "bool"),
    ("score", "HTTP security headers score (0-100)", "int"),
    ("grade", "Letter grade (A-F)"),
    ("findings", "Actionable remediation findings", "list"),
    ("source", "cache, cache_miss, or live"),
    ("checked_at", "UTC timestamp of last check"),
)

COLS_PERIMETER_AUDIT = (
    ("domain", "Normalized external domain"),
    ("resolved_ip", "Primary IPv4 address resolved for the domain"),
    ("cloud_providers", "Matched cloud edge/egress providers from local prefix cache", "list"),
    ("domain_score", "Domain & email security posture score (0-100)", "int"),
    ("tls_score", "TLS cipher & certificate score (0-100)", "int"),
    ("http_score", "HTTP security headers score (0-100)", "int"),
    ("overall_score", "Weighted unified external perimeter score (0-100)", "int"),
    ("overall_grade", "Unified letter grade (A-F)"),
    ("bod_18_01_compliant", "CISA BOD 18-01 compliance (DNSSEC + DMARC p=reject)", "bool"),
    ("nist_800_52_compliant", "NIST SP 800-52 Rev 2 TLS compliance", "bool"),
    ("owasp_baseline_pass", "OWASP HTTP security header baseline pass (>=80)", "bool"),
    ("federal_ready", "All three federal/enterprise pillars passing (BOD 18-01 + NIST 800-52 + OWASP)", "bool"),
    ("top_findings", "Prioritized remediation actions across DNS, TLS, and HTTP pillars", "list"),
    ("source", "cache, cache_miss, or live"),
    ("checked_at", "UTC timestamp of last check"),
)

COLS_URLSCAN = (
    ("domain", "Normalized queried domain"),
    ("total_hits", "Total public urlscan.io sightings for this domain", "int"),
    ("recent_scans", "Up to 5 recent public urlscan.io scan summaries", "list"),
    ("unique_ips", "Unique IP addresses observed in recent scans", "list"),
    ("unique_asns", "Unique ASNs observed in recent scans", "list"),
    ("latest_scan_at", "Timestamp of the most recent public scan"),
    ("source", "cache, cache_miss, or live"),
    ("checked_at", "UTC timestamp of last check"),
)

COLS_MITRE_ATTACK = (
    ("enterprise_version", "Latest cached MITRE ATT&CK Enterprise STIX 2.1 version"),
    ("coverage_score", "Network/perimeter defense coverage score (0-100)", "int"),
    ("grade", "Coverage letter grade (A-F)"),
    ("covered_count", "Techniques with all mapped MMIT controls active", "int"),
    ("partial_count", "Techniques with at least one mapped MMIT control active", "int"),
    ("gap_count", "Techniques with no mapped MMIT controls active yet", "int"),
    ("total_techniques", "Total network/perimeter ATT&CK techniques evaluated", "int"),
    ("tactic_summary", "Per-tactic coverage breakdown", "list"),
    ("techniques", "Mapped Enterprise ATT&CK network techniques with control status", "list"),
    ("collections", "Cached MITRE ATT&CK STIX 2.1 collection versions", "list"),
    ("source", "cache or live"),
    ("checked_at", "UTC timestamp of last catalog check"),
)

COLS_BGP_ORIGIN_AUDIT = (
    ("asn", "Validated Autonomous System Number", "int"),
    ("prefix", "Normalized CIDR prefix audited"),
    ("rpki_status", "RPKI ROA validation status (valid, invalid, unknown)"),
    ("asn_holder", "RIPEstat ASN holder organization"),
    ("asn_announced", "Whether ASN is currently announced in global BGP", "bool"),
    ("peeringdb_name", "PeeringDB network name if registered"),
    ("ix_count", "Number of Internet Exchange Points in PeeringDB", "int"),
    ("fac_count", "Number of colocation facilities in PeeringDB", "int"),
    ("cloud_providers", "Matching official cloud providers from local prefix cache", "list"),
    ("score", "BGP routing security & MANRS readiness score (0-100)", "int"),
    ("grade", "Letter grade (A-F)"),
    ("hijack_risk", "Estimated BGP hijack/leak risk (low, medium, high)"),
    ("manrs_ready", "NIST SP 800-189 / MANRS readiness (RPKI valid + announced + PeeringDB)", "bool"),
    ("findings", "Prioritized routing security recommendations", "list"),
    ("source", "cache, cache_miss, or live"),
    ("checked_at", "UTC timestamp of last audit"),
)

COLS_INTEL_SUMMARY = (
    ("cache_counts", "Row counts across all SQLite network intelligence tables", "object"),
    ("perimeter_total", "Cached external perimeter scorecards", "int"),
    ("perimeter_federal_ready", "Cached domains passing all 3 federal/enterprise pillars", "int"),
    ("bgp_audits_total", "Cached BGP MANRS origin audits", "int"),
    ("bgp_manrs_ready", "Cached BGP origins passing MANRS readiness", "int"),
    ("mitre_coverage_score", "MITRE ATT&CK network defense coverage score (0-100)", "int"),
    ("mitre_grade", "MITRE ATT&CK network defense coverage grade (A-F)"),
    ("mitre_enterprise_version", "Cached MITRE ATT&CK Enterprise STIX 2.1 version"),
)

COLS_PUBLIC_BLOCKLIST_SYNC = (
    ("feed", "Requested feed key or 'all'"),
    ("synced_by_feed", "Count of valid IPs/CIDRs synced per zero-key feed", "object"),
    ("total_synced", "Total valid indicators synced in this call", "int"),
    ("total_cached", "Total indicators now cached in net_intel_ioc_feed", "int"),
    ("synced_at", "UTC ISO timestamp of sync"),
)

COLS_PERIMETER_SCOREBOARD = (
    ("total_domains", "Number of external domains in the perimeter scoreboard", "int"),
    ("avg_score", "Mean external perimeter score across domains (0-100)", "int"),
    ("avg_grade", "Fleet-wide perimeter letter grade (A-F)"),
    ("federal_ready_count", "Domains passing BOD 18-01 + NIST 800-52 + OWASP", "int"),
    ("bod_18_01_pass_count", "Domains passing CISA BOD 18-01", "int"),
    ("nist_800_52_pass_count", "Domains passing NIST SP 800-52 Rev 2 TLS", "int"),
    ("owasp_pass_count", "Domains passing OWASP HTTP security headers", "int"),
    ("domains", "Per-domain perimeter scorecards ranked worst-first", "list"),
    ("priority_remediations", "Top deduplicated remediation actions across the fleet", "list"),
)

COLS_GITHUB_RELEASE = (
    ("repo", "GitHub repository in owner/repo format", "text"),
    ("tag_name", "Latest published release tag", "text"),
    ("release_name", "Release display title", "text"),
    ("published_at", "Upstream release publish timestamp (UTC ISO)", "text"),
    ("html_url", "Canonical GitHub release URL", "text"),
    ("current_version", "Caller-supplied installed version (if provided)", "text"),
    ("drift_status", "Version comparison (up_to_date, upgrade_available, ahead, unknown)", "text"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def _version_tuple(raw: str) -> tuple[int, ...] | None:
    s = str(raw or "").strip()
    if not s:
        return None
    m = re.search(r"(\d+(?:\.\d+){1,3})", s)
    if not m:
        return None
    return tuple(int(part) for part in m.group(1).split("."))


def compare_release_versions(current_version: str, latest_tag: str) -> str:
    cur_t = _version_tuple(current_version)
    lat_t = _version_tuple(latest_tag)
    if not cur_t or not lat_t:
        return "unknown"
    n = max(len(cur_t), len(lat_t))
    cur_p = cur_t + (0,) * (n - len(cur_t))
    lat_p = lat_t + (0,) * (n - len(lat_t))
    if cur_p == lat_p:
        return "up_to_date"
    return "upgrade_available" if cur_p < lat_p else "ahead"


def parse_github_repo(repo_raw: Any) -> str:
    repo = str(repo_raw or "").strip().strip("/")
    if not _GH_REPO_RE.match(repo) or ".." in repo:
        raise ValueError("Invalid GitHub repository (expected owner/repo)")
    return repo


def lookup_github_release(
    repo_raw: Any,
    *,
    current_version: str = "",
    live: bool = False,
    fetcher=_fetch_json,
) -> dict[str, Any]:
    repo = parse_github_repo(repo_raw)
    cur = str(current_version or "").strip()[:64]
    with conn() as c:
        cached = c.execute(
            "SELECT repo, tag_name, release_name, published_at, html_url, prerelease, checked_at "
            "FROM net_intel_github_release_cache WHERE repo=?",
            (repo,),
        ).fetchone()
    if cached and not live:
        tag = cached["tag_name"]
        return {
            "repo": cached["repo"],
            "tag_name": tag,
            "release_name": cached["release_name"],
            "published_at": cached["published_at"],
            "html_url": cached["html_url"],
            "prerelease": bool(cached["prerelease"]),
            "current_version": cur,
            "drift_status": compare_release_versions(cur, tag),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {
            "repo": repo,
            "tag_name": "",
            "release_name": "",
            "published_at": "",
            "html_url": "",
            "prerelease": False,
            "current_version": cur,
            "drift_status": "unknown",
            "cached": False,
            "checked_at": "",
        }
    owner, name = repo.split("/", 1)
    url = f"https://api.github.com/repos/{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(name, safe='')}/releases/latest"
    payload = fetcher(url)
    tag = str(payload.get("tag_name") or "")
    rel_name = str(payload.get("name") or tag)
    pub = str(payload.get("published_at") or "")
    html_url = str(payload.get("html_url") or "")
    if html_url and not html_url.startswith("https://github.com/"):
        html_url = ""
    prerelease = bool(payload.get("prerelease"))
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_github_release_cache"
            "(repo, tag_name, release_name, published_at, html_url, prerelease, checked_at) VALUES(?,?,?,?,?,?,?)",
            (repo, tag, rel_name, pub, html_url, 1 if prerelease else 0, ts),
        )
    return {
        "repo": repo,
        "tag_name": tag,
        "release_name": rel_name,
        "published_at": pub,
        "html_url": html_url,
        "prerelease": prerelease,
        "current_version": cur,
        "drift_status": compare_release_versions(cur, tag),
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/github-release")
def api_network_intel_github_release(
    request: Request,
    repo: str = "",
    current_version: str = "",
    live: bool = False,
):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_github_release(repo, current_version=current_version, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"GitHub release lookup failed: {exc}")
    return JSONResponse(res)



_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")

EDL_FORMATS: dict[str, str] = {
    "fortigate": "FortiGate External Threat Feed (plain lines)",
    "iosxe": "Cisco IOS-XE object-group network",
    "mikrotik": "MikroTik RouterOS /ip firewall address-list",
    "panos": "Palo Alto PAN-OS External Dynamic List (EDL)",
    "pfsense": "pfSense pfBlockerNG Feed (plain lines)",
    "plain": "Plain-Text IOC List (1 per line)",
    "vyos": "VyOS firewall address-group CLI",
}

COLS_IOC_SYNC = (
    ("feed", "Synced feed selector (all, threatfox, urlhaus)", "text"),
    ("threatfox_synced", "Number of ThreatFox IOCs upserted", "int"),
    ("urlhaus_synced", "Number of URLhaus IOCs upserted", "int"),
    ("total_cached", "Total IOC records in local SQLite cache", "int"),
    ("synced_at", "UTC ISO timestamp of sync", "text"),
)


def _normalize_ioc(raw_val: str, hint_type: str = "") -> tuple[str, str] | None:
    s = str(raw_val or "").strip()
    if not s or len(s) > 512:
        return None
    ht = (hint_type or "").lower()
    if ht == "ip:port":
        host = s.rsplit(":", 1)[0].strip("[]") if ":" in s else s
        try:
            return ("ip", str(ipaddress.ip_address(host)))
        except ValueError:
            return None
    if ht == "ip" or (not ht and not s.startswith("http")):
        try:
            return ("ip", str(ipaddress.ip_address(s.strip("[]"))))
        except ValueError:
            pass
    if ht == "url" or s.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(s)
        if parsed.scheme in ("http", "https") and parsed.hostname:
            return ("url", s)
        return None
    if _DOMAIN_RE.match(s.lower()):
        return ("domain", s.lower())
    return None


def sync_abusech_iocs(
    feed: str = "all",
    *,
    days: int = 1,
    limit: int = 100,
    auth_key: str = "",
    fetcher=_fetch_json,
) -> dict[str, Any]:
    """Opt-in live sync of abuse.ch ThreatFox & URLhaus IOC feeds into local SQLite cache."""
    f = (feed or "all").strip().lower()
    if f not in ("all", "threatfox", "urlhaus"):
        raise ValueError("Invalid feed (expected all, threatfox, or urlhaus)")
    key = (auth_key or os.environ.get("ABUSECH_AUTH_KEY") or "").strip()
    if not key:
        raise ValueError("ABUSECH_AUTH_KEY is not configured")
    d = max(1, min(int(days), 7))
    lim = max(1, min(int(limit), 500))
    ts = now()
    tf_count = 0
    uh_count = 0
    rows: list[tuple[str, str, str, str, str, int, str, str]] = []

    if f in ("all", "threatfox"):
        body = json.dumps({"query": "get_iocs", "days": d}).encode("utf-8")
        payload = fetcher(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": key, "Content-Type": "application/json"},
            post_body=body,
            max_bytes=4 * 1024 * 1024,
        )
        data = payload.get("data") or []
        if isinstance(data, list):
            for item in data[:lim]:
                if not isinstance(item, dict):
                    continue
                norm = _normalize_ioc(str(item.get("ioc") or ""), str(item.get("ioc_type") or ""))
                if not norm:
                    continue
                ioc_type, indicator = norm
                conf = int(item.get("confidence_level") or 75)
                rows.append((
                    "threatfox",
                    ioc_type,
                    indicator,
                    str(item.get("threat_type") or "")[:64],
                    str(item.get("malware_printable") or item.get("malware") or "")[:64],
                    max(0, min(100, conf)),
                    str(item.get("first_seen") or "")[:32],
                    ts,
                ))
                tf_count += 1

    if f in ("all", "urlhaus"):
        payload = fetcher(
            f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{lim}/",
            headers={"Auth-Key": key},
            max_bytes=4 * 1024 * 1024,
        )
        urls = payload.get("urls") or []
        if isinstance(urls, list):
            for item in urls[:lim]:
                if not isinstance(item, dict):
                    continue
                u = str(item.get("url") or "").strip()
                norm = _normalize_ioc(u, "url")
                if norm:
                    rows.append((
                        "urlhaus",
                        norm[0],
                        norm[1],
                        str(item.get("threat") or "malware_download")[:64],
                        ",".join(str(t) for t in (item.get("tags") or [])[:3])[:64],
                        85,
                        str(item.get("date_added") or "")[:32],
                        ts,
                    ))
                    uh_count += 1
                    host = urllib.parse.urlparse(norm[1]).hostname or ""
                    hnorm = _normalize_ioc(host)
                    if hnorm and hnorm[0] in ("ip", "domain"):
                        rows.append((
                            "urlhaus",
                            hnorm[0],
                            hnorm[1],
                            str(item.get("threat") or "malware_download")[:64],
                            ",".join(str(t) for t in (item.get("tags") or [])[:3])[:64],
                            85,
                            str(item.get("date_added") or "")[:32],
                            ts,
                        ))

    with conn() as c:
        if rows:
            c.executemany(
                "INSERT OR REPLACE INTO net_intel_ioc_feed"
                "(source, ioc_type, indicator, threat_type, malware, confidence, first_seen, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                rows,
            )
        total = c.execute("SELECT COUNT(*) FROM net_intel_ioc_feed").fetchone()[0]
    return {
        "feed": f,
        "threatfox_synced": tf_count,
        "urlhaus_synced": uh_count,
        "total_cached": int(total),
        "synced_at": ts,
    }


def render_firewall_edl(
    kind: str = "ip",
    fmt: str = "plain",
    *,
    min_confidence: int = 50,
    limit: int = 500,
) -> tuple[str, int]:
    """Render cached IOC indicators as a vendor-native Firewall External Dynamic List or blocklist CLI."""
    k = (kind or "ip").strip().lower()
    if k not in ("ip", "domain", "url"):
        raise ValueError("Invalid kind (expected ip, domain, or url)")
    f = (fmt or "plain").strip().lower()
    if f not in EDL_FORMATS:
        raise ValueError(f"Unsupported EDL format: {fmt}")
    if f in ("mikrotik", "vyos", "iosxe") and k != "ip":
        raise ValueError(f"Format '{f}' requires kind='ip'")
    mc = max(0, min(int(min_confidence), 100))
    lim = max(1, min(int(limit), 5000))

    with conn() as c:
        rows = c.execute(
            "SELECT indicator, source, malware, confidence FROM net_intel_ioc_feed "
            "WHERE ioc_type=? AND confidence>=? ORDER BY confidence DESC, indicator ASC LIMIT ?",
            (k, mc, lim),
        ).fetchall()

    seen: set[str] = set()
    uniq: list[tuple[str, str, str]] = []
    for r in rows:
        ind = str(r["indicator"])
        if ind not in seen:
            seen.add(ind)
            uniq.append((ind, str(r["source"]), str(r["malware"] or "")))

    if f in ("plain", "panos", "fortigate", "pfsense"):
        body = "\n".join(ind for ind, _, _ in uniq) + ("\n" if uniq else "")
        return body, len(uniq)
    if f == "mikrotik":
        lines = [
            f'/ip firewall address-list add list=MMIT-IOC-BLOCK address={ind} comment="{src}:{re.sub(r"[^A-Za-z0-9._-]+", "-", mal)[:32]}"'
            for ind, src, mal in uniq
        ]
        return ("\n".join(lines) + ("\n" if lines else "")), len(uniq)
    if f == "vyos":
        lines = [f"set firewall group address-group MMIT-IOC-BLOCK address {ind}" for ind, _, _ in uniq]
        return ("\n".join(lines) + ("\n" if lines else "")), len(uniq)
    # iosxe
    lines = ["object-group network MMIT-IOC-BLOCK"] + [f" host {ind}" for ind, _, _ in uniq]
    return ("\n".join(lines) + "\n"), len(uniq)



PUBLIC_BLOCKLIST_FEEDS: dict[str, dict[str, Any]] = {
    "cins_badguys": {
        "label": "CINSscore CI Army Badguys",
        "host": "cinsscore.com",
        "path": "/list/ci-badguys.txt",
        "threat_type": "malicious_scanner",
        "confidence": 85,
    },
    "feodo_c2": {
        "label": "abuse.ch Feodo Tracker Botnet C2 (Recommended IPv4)",
        "host": "feodotracker.abuse.ch",
        "path": "/downloads/ipblocklist_recommended.txt",
        "threat_type": "botnet_c2",
        "confidence": 98,
    },
    "emerging_threats": {
        "label": "Emerging Threats Compromised IPs",
        "host": "rules.emergingthreats.net",
        "path": "/blockrules/compromised-ips.txt",
        "threat_type": "compromised_host",
        "confidence": 90,
    },
    "spamhaus_drop": {
        "label": "Spamhaus DROP (IPv4 Hijacked Netblocks)",
        "host": "www.spamhaus.org",
        "path": "/drop/drop.txt",
        "threat_type": "hijacked_netblock",
        "confidence": 95,
    },
    "spamhaus_dropv6": {
        "label": "Spamhaus DROPv6 (IPv6 Hijacked Netblocks)",
        "host": "www.spamhaus.org",
        "path": "/drop/dropv6.txt",
        "threat_type": "hijacked_netblock_v6",
        "confidence": 95,
    },
    "tor_exits": {
        "label": "Tor Bulk Exit Nodes",
        "host": "check.torproject.org",
        "path": "/torbulkexitlist",
        "threat_type": "tor_exit_node",
        "confidence": 85,
    },
}


def _fetch_public_blocklist_text(host: str, path: str) -> str:
    """Fetch a zero-key plain-text blocklist over pinned HTTPS (no redirects, 2 MiB cap)."""
    hc = http.client.HTTPSConnection(host, 443, timeout=12)
    try:
        hc.request("GET", path, headers={"User-Agent": "MMIT-NetIntel/0.78", "Accept": "text/plain"})
        resp = hc.getresponse()
        if resp.status != 200:
            raise ValueError(f"{host}{path} returned HTTP {resp.status}")
        raw = resp.read(2 * 1024 * 1024)
    finally:
        hc.close()
    return raw.decode("utf-8", errors="replace")


def parse_public_blocklist(text: str, *, limit: int = 250) -> list[str]:
    """Parse plain-text IP/CIDR blocklist lines (handling # and ; comments) into validated indicators."""
    lim = max(1, min(int(limit), 2000))
    out: list[str] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        clean = line.split(";", 1)[0].split("#", 1)[0].strip()
        if not clean:
            continue
        tok = clean.split()[0]
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue
        ind = str(net.network_address) if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128) else str(net)
        if ind not in seen:
            seen.add(ind)
            out.append(ind)
            if len(out) >= lim:
                break
    return out


def sync_public_blocklist(
    feed: str = "all",
    *,
    limit: int = 250,
    fetcher=None,
) -> dict[str, Any]:
    """Opt-in zero-key sync of Spamhaus DROP, Tor Exits, Emerging Threats, and CINSscore into net_intel_ioc_feed."""
    f = (feed or "all").strip().lower()
    if f == "all":
        targets = sorted(PUBLIC_BLOCKLIST_FEEDS.keys())
    elif f in PUBLIC_BLOCKLIST_FEEDS:
        targets = [f]
    else:
        raise ValueError(f"Unsupported public blocklist feed '{feed}'; choose 'all' or one of: {', '.join(sorted(PUBLIC_BLOCKLIST_FEEDS))}")

    lim = max(1, min(int(limit), 2000))
    ts = now()
    synced_by_feed: dict[str, int] = {}
    rows: list[tuple[Any, ...]] = []
    for key in targets:
        meta = PUBLIC_BLOCKLIST_FEEDS[key]
        text = fetcher(meta["host"], meta["path"]) if fetcher is not None else _fetch_public_blocklist_text(meta["host"], meta["path"])
        inds = parse_public_blocklist(text, limit=lim)
        synced_by_feed[key] = len(inds)
        for ind in inds:
            rows.append((key, "ip", ind, meta["threat_type"], meta["label"][:64], int(meta["confidence"]), ts, ts))

    with conn() as c:
        if rows:
            c.executemany(
                "INSERT OR REPLACE INTO net_intel_ioc_feed"
                "(source, ioc_type, indicator, threat_type, malware, confidence, first_seen, updated_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                rows,
            )
        total = c.execute("SELECT COUNT(*) FROM net_intel_ioc_feed").fetchone()[0]
    return {
        "feed": f,
        "synced_by_feed": synced_by_feed,
        "total_synced": sum(synced_by_feed.values()),
        "total_cached": int(total),
        "synced_at": ts,
    }


@router.post("/api/v1/network/intel/public-blocklist-sync")
def api_network_intel_public_blocklist_sync(request: Request, feed: str = "all", limit: int = 250):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = sync_public_blocklist(feed=feed, limit=limit)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Public blocklist sync failed: {exc}")
    return JSONResponse(res)


@router.post("/api/v1/network/intel/ioc-sync")
def api_network_intel_ioc_sync(request: Request, feed: str = "all", days: int = 1, limit: int = 100):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = sync_abusech_iocs(feed=feed, days=days, limit=limit)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"abuse.ch IOC sync failed: {exc}")
    return JSONResponse(res)



def render_cloud_egress_edl(
    provider: str = "",
    *,
    service: str = "",
    ip_version: int = 4,
    fmt: str = "panos",
    limit: int = 1000,
) -> tuple[str, int]:
    """Render cached official cloud egress prefixes (AWS, GCP, Cloudflare, GitHub) as a vendor-native Firewall EDL."""
    prov = (provider or "").strip().lower()
    if prov and prov not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'; choose one of: {', '.join(sorted(PROVIDERS))}")
    f = (fmt or "panos").strip().lower()
    if f not in EDL_FORMATS:
        raise ValueError(f"Unsupported EDL format: {fmt}")
    ipv = int(ip_version)
    if ipv not in (0, 4, 6):
        raise ValueError("ip_version must be 4, 6, or 0 (both)")
    if f in ("mikrotik", "vyos", "iosxe") and ipv == 6:
        raise ValueError(f"Format '{f}' requires IPv4 prefixes (ip_version=4)")
    lim = max(1, min(int(limit), 5000))
    svc = (service or "").strip().lower()

    prov_f = prov or None
    if ipv in (4, 6):
        ipv_f: Optional[int] = ipv
    elif f in ("mikrotik", "vyos", "iosxe"):
        ipv_f = 4
    else:
        ipv_f = None
    svc_f = svc or None

    with conn() as c:
        rows = c.execute(
            "SELECT cidr, provider, service, region FROM net_intel_cloud_prefixes "
            "WHERE (? IS NULL OR provider=?) AND (? IS NULL OR ip_version=?) AND (? IS NULL OR LOWER(service)=?) "
            "ORDER BY provider ASC, service ASC, cidr ASC LIMIT ?",
            (prov_f, prov_f, ipv_f, ipv_f, svc_f, svc_f, lim),
        ).fetchall()

    seen: set[str] = set()
    uniq: list[tuple[str, str, str]] = []
    for r in rows:
        cidr = str(r["cidr"])
        if cidr not in seen:
            seen.add(cidr)
            uniq.append((cidr, str(r["provider"]), str(r["service"] or "")))

    group_tag = f"MMIT-CLOUD-ALLOW-{(prov or 'ALL').upper()}"
    if f in ("plain", "panos", "fortigate", "pfsense"):
        body = "\n".join(c for c, _, _ in uniq) + ("\n" if uniq else "")
        return body, len(uniq)
    if f == "mikrotik":
        lines = [
            f'/ip firewall address-list add list={group_tag} address={c} comment="{pr}:{re.sub(r"[^A-Za-z0-9._-]+", "-", sv)[:28]}"'
            for c, pr, sv in uniq
        ]
        return ("\n".join(lines) + ("\n" if lines else "")), len(uniq)
    if f == "vyos":
        lines = [f"set firewall group network-group {group_tag} network {c}" for c, _, _ in uniq]
        return ("\n".join(lines) + ("\n" if lines else "")), len(uniq)
    # iosxe
    lines = [f"object-group network {group_tag}"]
    for c, _, _ in uniq:
        net = ipaddress.ip_network(c, strict=False)
        lines.append(f" {net.network_address} {net.netmask}")
    return ("\n".join(lines) + ("\n" if uniq else "")), len(uniq)


@router.get("/api/v1/network/intel/cloud-edl")
def api_network_intel_cloud_edl(
    request: Request,
    provider: str = "",
    service: str = "",
    ip_version: int = 4,
    fmt: str = "panos",
    limit: int = 1000,
):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body, count = render_cloud_egress_edl(
            provider=provider, service=service, ip_version=ip_version, fmt=fmt, limit=limit
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return PlainTextResponse(
        body,
        headers={
            "X-MMIT-EDL-Count": str(count),
            "X-MMIT-EDL-Format": fmt.strip().lower(),
            "X-MMIT-Cloud-Provider": (provider or "all").strip().lower(),
        },
    )


@router.get("/api/v1/network/intel/edl")
def api_network_intel_edl(
    request: Request,
    kind: str = "ip",
    fmt: str = "plain",
    min_confidence: int = 50,
    limit: int = 500,
):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body, count = render_firewall_edl(kind=kind, fmt=fmt, min_confidence=min_confidence, limit=limit)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return PlainTextResponse(
        body,
        headers={
            "Cache-Control": "no-store",
            "X-IOC-Count": str(count),
            "Content-Disposition": f'inline; filename="mmit-edl-{kind}-{fmt}.txt"',
        },
    )



_DOH_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_DOH_BASE = "https://cloudflare-dns.com/dns-query"


def _normalize_domain(domain: str) -> str:
    d = (domain or "").strip().lower().rstrip(".")
    if not d or len(d) > 253 or not _DOH_DOMAIN_RE.match(d):
        raise ValueError(f"Invalid domain name: {domain!r}")
    return d


def _doh_query(name: str, rtype: str, *, fetcher=None) -> dict[str, Any]:
    url = f"{_DOH_BASE}?name={urllib.parse.quote(name)}&type={urllib.parse.quote(rtype)}"
    if fetcher is not None:
        return fetcher(url)
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("DoH endpoint must be HTTPS")
    path = f"{parsed.path or '/'}?{parsed.query}" if parsed.query else (parsed.path or "/")
    conn_h = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=10)
    try:
        conn_h.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-NetIntel/0.71"})
        resp = conn_h.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, None)
    finally:
        conn_h.close()
    return json.loads(raw.decode("utf-8", errors="replace"))


def _extract_txt_values(payload: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for ans in payload.get("Answer") or []:
        if int(ans.get("type") or 0) == 16:
            raw = str(ans.get("data") or "").strip()
            # Cloudflare DoH wraps TXT chunks in quotes; join adjacent quoted chunks.
            if raw.startswith('"') and raw.endswith('"'):
                raw = raw[1:-1].replace('" "', "").replace('\"', '"')
            out.append(raw)
    return out


def _score_domain_posture(
    *,
    dnssec_valid: bool,
    caa_records: list[str],
    spf_record: str,
    dmarc_record: str,
    dmarc_policy: str,
    mta_sts_record: str,
) -> tuple[int, str, bool, list[str]]:
    score = 0
    findings: list[str] = []

    if dnssec_valid:
        score += 25
    else:
        findings.append("DNSSEC is not validated (AD=false / no DS record); required by CISA BOD 18-01.")

    if caa_records:
        score += 15
    else:
        findings.append("No CAA record published; add CAA records to restrict authorized certificate authorities.")

    spf_low = spf_record.lower()
    if spf_record:
        if "-all" in spf_low:
            score += 20
        elif "~all" in spf_low:
            score += 14
            findings.append("SPF uses softfail (~all); tighten to hardfail (-all) once authorized senders are verified.")
        else:
            score += 8
            findings.append("SPF record lacks strict -all or ~all enforcement.")
    else:
        findings.append("No SPF (v=spf1) TXT record found.")

    if dmarc_policy == "reject":
        score += 25
    elif dmarc_policy == "quarantine":
        score += 18
        findings.append("DMARC policy is p=quarantine; upgrade to p=reject for full CISA BOD 18-01 compliance.")
    elif dmarc_record:
        score += 8
        findings.append("DMARC policy is p=none (monitor only); enforce p=quarantine or p=reject.")
    else:
        findings.append("No DMARC (_dmarc) TXT record found; required by CISA BOD 18-01.")

    if mta_sts_record:
        score += 15
    else:
        findings.append("No MTA-STS (_mta-sts) record published for inbound SMTP TLS enforcement.")

    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    bod_18_01 = bool(dnssec_valid and dmarc_policy == "reject")
    return score, grade, bod_18_01, findings


def check_domain_posture(domain: str, *, live: bool = False, fetcher=None) -> dict[str, Any]:
    """Offline-first Domain & Email Security Posture check (DNSSEC, CAA, MX, SPF, DMARC, MTA-STS, CISA BOD 18-01)."""
    dom = _normalize_domain(domain)
    if not live:
        with conn() as c:
            row = c.execute(
                "SELECT * FROM net_intel_domain_posture_cache WHERE domain=?",
                (dom,),
            ).fetchone()
        if row:
            return {
                "domain": row["domain"],
                "dnssec_valid": bool(row["dnssec_valid"]),
                "caa_records": json.loads(row["caa_records_json"] or "[]"),
                "mx_records": json.loads(row["mx_records_json"] or "[]"),
                "spf_record": row["spf_record"],
                "dmarc_record": row["dmarc_record"],
                "dmarc_policy": row["dmarc_policy"],
                "mta_sts_record": row["mta_sts_record"],
                "score": int(row["score"]),
                "grade": row["grade"],
                "bod_18_01_compliant": bool(row["bod_18_01_compliant"]),
                "findings": json.loads(row["findings_json"] or "[]"),
                "source": "cache",
                "checked_at": row["checked_at"],
            }
        return {
            "domain": dom,
            "dnssec_valid": False,
            "caa_records": [],
            "mx_records": [],
            "spf_record": "",
            "dmarc_record": "",
            "dmarc_policy": "",
            "mta_sts_record": "",
            "score": 0,
            "grade": "F",
            "bod_18_01_compliant": False,
            "findings": ["Not cached locally; re-run with live=true to query DNS-over-HTTPS."],
            "source": "cache_miss",
            "checked_at": "",
        }

    ds_res = _doh_query(dom, "DS", fetcher=fetcher)
    caa_res = _doh_query(dom, "CAA", fetcher=fetcher)
    mx_res = _doh_query(dom, "MX", fetcher=fetcher)
    txt_res = _doh_query(dom, "TXT", fetcher=fetcher)
    dmarc_res = _doh_query(f"_dmarc.{dom}", "TXT", fetcher=fetcher)
    sts_res = _doh_query(f"_mta-sts.{dom}", "TXT", fetcher=fetcher)

    dnssec_valid = bool(ds_res.get("AD") or (ds_res.get("Answer") and any(int(a.get("type") or 0) == 43 for a in ds_res.get("Answer") or [])))
    caa_records = [str(a.get("data") or "") for a in (caa_res.get("Answer") or []) if int(a.get("type") or 0) == 257]
    mx_records = [str(a.get("data") or "") for a in (mx_res.get("Answer") or []) if int(a.get("type") or 0) == 15]
    spf_candidates = [t for t in _extract_txt_values(txt_res) if t.lower().startswith("v=spf1")]
    spf_record = spf_candidates[0] if spf_candidates else ""
    dmarc_candidates = [t for t in _extract_txt_values(dmarc_res) if t.lower().startswith("v=dmarc1")]
    dmarc_record = dmarc_candidates[0] if dmarc_candidates else ""
    m_pol = re.search(r"(?:^|;\s*)p=(reject|quarantine|none)\b", dmarc_record, re.IGNORECASE)
    dmarc_policy = m_pol.group(1).lower() if m_pol else ""
    sts_candidates = [t for t in _extract_txt_values(sts_res) if t.lower().startswith("v=stsv1")]
    mta_sts_record = sts_candidates[0] if sts_candidates else ""

    score, grade, bod_18_01, findings = _score_domain_posture(
        dnssec_valid=dnssec_valid,
        caa_records=caa_records,
        spf_record=spf_record,
        dmarc_record=dmarc_record,
        dmarc_policy=dmarc_policy,
        mta_sts_record=mta_sts_record,
    )
    ts = now()
    with conn() as c:
        c.execute(
            """INSERT OR REPLACE INTO net_intel_domain_posture_cache
            (domain, dnssec_valid, caa_records_json, mx_records_json, spf_record, dmarc_record,
             dmarc_policy, mta_sts_record, score, grade, bod_18_01_compliant, findings_json, checked_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                dom,
                1 if dnssec_valid else 0,
                json.dumps(caa_records),
                json.dumps(mx_records),
                spf_record,
                dmarc_record,
                dmarc_policy,
                mta_sts_record,
                score,
                grade,
                1 if bod_18_01 else 0,
                json.dumps(findings),
                ts,
            ),
        )
    return {
        "domain": dom,
        "dnssec_valid": dnssec_valid,
        "caa_records": caa_records,
        "mx_records": mx_records,
        "spf_record": spf_record,
        "dmarc_record": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "mta_sts_record": mta_sts_record,
        "score": score,
        "grade": grade,
        "bod_18_01_compliant": bod_18_01,
        "findings": findings,
        "source": "live",
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/domain-posture")
def api_network_intel_domain_posture(request: Request, domain: str, live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = check_domain_posture(domain, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Domain posture lookup failed: {exc}")
    return JSONResponse(res)



def _parse_x509_cn(tuples) -> str:
    for rdn in tuples or ():
        for k, v in rdn:
            if k == "commonName":
                return str(v)
    return ""


def _score_tls_audit(
    *,
    tls_version: str,
    cipher_name: str,
    cipher_bits: int,
    days_remaining: int,
) -> tuple[int, str, bool, list[str]]:
    score = 0
    findings: list[str] = []
    tv = (tls_version or "").strip()
    cn = (cipher_name or "").upper()

    if tv == "TLSv1.3":
        score += 45
    elif tv == "TLSv1.2":
        score += 35
        findings.append("Endpoint negotiated TLSv1.2; enable TLSv1.3 for modern forward secrecy and lower handshake latency.")
    else:
        findings.append(f"Deprecated TLS version negotiated ({tv or 'unknown'}); NIST SP 800-52 Rev 2 requires TLSv1.2 or TLSv1.3.")

    is_aead = any(tok in cn for tok in ("GCM", "CHACHA20", "CCM"))
    if is_aead and cipher_bits >= 128:
        score += 30
    elif cipher_bits >= 128:
        score += 18
        findings.append(f"Cipher {cipher_name} is not AEAD (GCM/CHACHA20); prefer AEAD ciphers per NIST SP 800-52 Rev 2.")
    else:
        findings.append(f"Weak cipher negotiated ({cipher_name}, {cipher_bits}-bit); require >=128-bit AEAD.")

    if days_remaining >= 30:
        score += 25
    elif days_remaining > 0:
        score += 12
        findings.append(f"Certificate expires in {days_remaining} day(s); rotate immediately (recommend >=30 days runway).")
    else:
        findings.append("Certificate is expired or invalid.")

    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    nist_ok = bool(tv in ("TLSv1.2", "TLSv1.3") and is_aead and cipher_bits >= 128 and days_remaining >= 30)
    return score, grade, nist_ok, findings


def audit_tls_endpoint(host: str, port: int = 443, *, live: bool = False, probe=None) -> dict[str, Any]:
    """Offline-first TLS protocol, cipher suite, and leaf certificate grader (NIST SP 800-52 Rev 2)."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or any(ch in h for ch in (" ", "/", "@", ":")):
        raise ValueError(f"Invalid host: {host!r}")
    p_num = int(port)
    if p_num < 1 or p_num > 65535:
        raise ValueError(f"Invalid port: {port}")

    if not live:
        with conn() as c:
            row = c.execute(
                "SELECT * FROM net_intel_tls_audit_cache WHERE host=? AND port=?",
                (h, p_num),
            ).fetchone()
        if row:
            return {
                "host": row["host"],
                "port": int(row["port"]),
                "tls_version": row["tls_version"],
                "cipher_name": row["cipher_name"],
                "cipher_bits": int(row["cipher_bits"]),
                "cert_subject": row["cert_subject"],
                "cert_issuer": row["cert_issuer"],
                "cert_not_after": row["cert_not_after"],
                "days_remaining": int(row["days_remaining"]),
                "san_count": int(row["san_count"]),
                "nist_800_52_compliant": bool(row["nist_800_52_compliant"]),
                "score": int(row["score"]),
                "grade": row["grade"],
                "findings": json.loads(row["findings_json"] or "[]"),
                "source": "cache",
                "checked_at": row["checked_at"],
            }
        return {
            "host": h, "port": p_num, "tls_version": "", "cipher_name": "", "cipher_bits": 0,
            "cert_subject": "", "cert_issuer": "", "cert_not_after": "", "days_remaining": 0,
            "san_count": 0, "nist_800_52_compliant": False, "score": 0, "grade": "F",
            "findings": ["Not cached locally; re-run with live=true to inspect TLS endpoint."],
            "source": "cache_miss", "checked_at": "",
        }

    if probe is not None:
        info = probe(h, p_num)
    else:
        ctx = ssl.create_default_context()
        with socket.create_connection((h, p_num), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=h) as ssock:
                tv = ssock.version() or ""
                ciph = ssock.cipher() or ("", "", 0)
                cert = ssock.getpeercert() or {}
        not_after = str(cert.get("notAfter") or "")
        days_rem = 0
        if not_after:
            try:
                exp_ts = ssl.cert_time_to_seconds(not_after)
                days_rem = int((exp_ts - time.time()) // 86400)
            except Exception:
                days_rem = 0
        info = {
            "tls_version": tv,
            "cipher_name": str(ciph[0] or ""),
            "cipher_bits": int(ciph[2] or 0),
            "cert_subject": _parse_x509_cn(cert.get("subject")),
            "cert_issuer": _parse_x509_cn(cert.get("issuer")),
            "cert_not_after": not_after,
            "days_remaining": days_rem,
            "san_count": len(cert.get("subjectAltName") or ()),
        }

    score, grade, nist_ok, findings = _score_tls_audit(
        tls_version=info["tls_version"],
        cipher_name=info["cipher_name"],
        cipher_bits=int(info["cipher_bits"]),
        days_remaining=int(info["days_remaining"]),
    )
    ts = now()
    with conn() as c:
        c.execute(
            """INSERT OR REPLACE INTO net_intel_tls_audit_cache
            (host, port, tls_version, cipher_name, cipher_bits, cert_subject, cert_issuer,
             cert_not_after, days_remaining, san_count, nist_800_52_compliant, score, grade,
             findings_json, checked_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                h, p_num, info["tls_version"], info["cipher_name"], int(info["cipher_bits"]),
                info["cert_subject"], info["cert_issuer"], info["cert_not_after"],
                int(info["days_remaining"]), int(info["san_count"]),
                1 if nist_ok else 0, score, grade, json.dumps(findings), ts,
            ),
        )
    return {
        "host": h, "port": p_num, "tls_version": info["tls_version"], "cipher_name": info["cipher_name"],
        "cipher_bits": int(info["cipher_bits"]), "cert_subject": info["cert_subject"],
        "cert_issuer": info["cert_issuer"], "cert_not_after": info["cert_not_after"],
        "days_remaining": int(info["days_remaining"]), "san_count": int(info["san_count"]),
        "nist_800_52_compliant": nist_ok, "score": score, "grade": grade,
        "findings": findings, "source": "live", "checked_at": ts,
    }


def _score_http_headers(hdrs: dict[str, str]) -> tuple[int, str, bool, list[str]]:
    score = 0
    findings: list[str] = []
    hsts = hdrs.get("strict-transport-security", "")
    csp = hdrs.get("content-security-policy", "")
    xcto = hdrs.get("x-content-type-options", "")
    xfo = hdrs.get("x-frame-options", "")
    refp = hdrs.get("referrer-policy", "")
    permp = hdrs.get("permissions-policy", "")

    if hsts and "max-age=" in hsts.lower():
        score += 25
    else:
        findings.append("Missing Strict-Transport-Security (HSTS) header.")

    if csp:
        score += 25
    else:
        findings.append("Missing Content-Security-Policy (CSP) header.")

    if xcto.strip().lower() == "nosniff":
        score += 15
    else:
        findings.append("Missing X-Content-Type-Options: nosniff header.")

    if xfo or ("frame-ancestors" in csp.lower()):
        score += 15
    else:
        findings.append("Missing clickjacking defense (X-Frame-Options or CSP frame-ancestors).")

    if refp:
        score += 10
    else:
        findings.append("Missing Referrer-Policy header.")

    if permp:
        score += 10
    else:
        findings.append("Missing Permissions-Policy header.")

    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return score, grade, score >= 80, findings


def audit_http_headers(host: str, *, live: bool = False, probe=None) -> dict[str, Any]:
    """Offline-first HTTPS Security Headers & OWASP Posture Grader (HSTS, CSP, XFO, XCTO, Referrer, Permissions)."""
    h = _normalize_domain(host)
    if not live:
        with conn() as c:
            row = c.execute(
                "SELECT * FROM net_intel_http_headers_cache WHERE host=?",
                (h,),
            ).fetchone()
        if row:
            return {
                "host": row["host"],
                "status_code": int(row["status_code"]),
                "hsts": row["hsts"],
                "csp_present": bool(row["csp_present"]),
                "x_content_type_options": row["x_content_type_options"],
                "x_frame_options": row["x_frame_options"],
                "referrer_policy": row["referrer_policy"],
                "permissions_policy_present": bool(row["permissions_policy_present"]),
                "server_header": row["server_header"],
                "owasp_baseline_pass": bool(row["owasp_baseline_pass"]),
                "score": int(row["score"]),
                "grade": row["grade"],
                "findings": json.loads(row["findings_json"] or "[]"),
                "source": "cache",
                "checked_at": row["checked_at"],
            }
        return {
            "host": h, "status_code": 0, "hsts": "", "csp_present": False,
            "x_content_type_options": "", "x_frame_options": "", "referrer_policy": "",
            "permissions_policy_present": False, "server_header": "",
            "owasp_baseline_pass": False, "score": 0, "grade": "F",
            "findings": ["Not cached locally; re-run with live=true to inspect HTTPS security headers."],
            "source": "cache_miss", "checked_at": "",
        }

    if probe is not None:
        status_code, raw_hdrs = probe(h)
    else:
        conn_h = http.client.HTTPSConnection(h, 443, timeout=10)
        try:
            conn_h.request("GET", "/", headers={"User-Agent": "MMIT-NetIntel/0.73"})
            resp = conn_h.getresponse()
            resp.read(4096)
            status_code = int(getattr(resp, "status", 200))
            raw_hdrs = dict(resp.getheaders())
        finally:
            conn_h.close()

    hdrs = {str(k).lower(): str(v) for k, v in (raw_hdrs or {}).items()}
    score, grade, owasp_ok, findings = _score_http_headers(hdrs)
    ts = now()
    hsts = hdrs.get("strict-transport-security", "")[:240]
    csp_present = bool(hdrs.get("content-security-policy", ""))
    xcto = hdrs.get("x-content-type-options", "")[:64]
    xfo = hdrs.get("x-frame-options", "")[:64]
    refp = hdrs.get("referrer-policy", "")[:120]
    permp = bool(hdrs.get("permissions-policy", ""))
    srv = hdrs.get("server", "")[:120]

    with conn() as c:
        c.execute(
            """INSERT OR REPLACE INTO net_intel_http_headers_cache
            (host, status_code, hsts, csp_present, x_content_type_options, x_frame_options,
             referrer_policy, permissions_policy_present, server_header, owasp_baseline_pass,
             score, grade, findings_json, checked_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                h, status_code, hsts, 1 if csp_present else 0, xcto, xfo, refp,
                1 if permp else 0, srv, 1 if owasp_ok else 0, score, grade,
                json.dumps(findings), ts,
            ),
        )
    return {
        "host": h, "status_code": status_code, "hsts": hsts, "csp_present": csp_present,
        "x_content_type_options": xcto, "x_frame_options": xfo, "referrer_policy": refp,
        "permissions_policy_present": permp, "server_header": srv,
        "owasp_baseline_pass": owasp_ok, "score": score, "grade": grade,
        "findings": findings, "source": "live", "checked_at": ts,
    }


@router.get("/api/v1/network/intel/tls-audit")
def api_network_intel_tls_audit(request: Request, host: str, port: int = 443, live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = audit_tls_endpoint(host, port=port, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"TLS audit failed: {exc}")
    return JSONResponse(res)


@router.get("/api/v1/network/intel/http-headers")
def api_network_intel_http_headers(request: Request, host: str, live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = audit_http_headers(host, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"HTTP header audit failed: {exc}")
    return JSONResponse(res)



def audit_external_perimeter(
    domain: str,
    *,
    live: bool = False,
    doh_fetcher=None,
    tls_probe=None,
    http_probe=None,
    ip_resolver=None,
) -> dict[str, Any]:
    """1-Click Unified External Attack-Surface & Executive Perimeter Scorecard (BOD 18-01 + NIST 800-52 + OWASP + Cloud Edge)."""
    dom = _normalize_domain(domain)
    if not live:
        with conn() as c:
            row = c.execute(
                "SELECT * FROM net_intel_perimeter_audit_cache WHERE domain=?",
                (dom,),
            ).fetchone()
        if row:
            return {
                "domain": row["domain"],
                "resolved_ip": row["resolved_ip"],
                "cloud_providers": json.loads(row["cloud_providers_json"] or "[]"),
                "domain_score": int(row["domain_score"]),
                "tls_score": int(row["tls_score"]),
                "http_score": int(row["http_score"]),
                "overall_score": int(row["overall_score"]),
                "overall_grade": row["overall_grade"],
                "bod_18_01_compliant": bool(row["bod_18_01_compliant"]),
                "nist_800_52_compliant": bool(row["nist_800_52_compliant"]),
                "owasp_baseline_pass": bool(row["owasp_baseline_pass"]),
                "federal_ready": bool(row["federal_ready"]),
                "top_findings": json.loads(row["top_findings_json"] or "[]"),
                "source": "cache",
                "checked_at": row["checked_at"],
            }
        return {
            "domain": dom, "resolved_ip": "", "cloud_providers": [],
            "domain_score": 0, "tls_score": 0, "http_score": 0,
            "overall_score": 0, "overall_grade": "F",
            "bod_18_01_compliant": False, "nist_800_52_compliant": False,
            "owasp_baseline_pass": False, "federal_ready": False,
            "top_findings": ["Not cached locally; re-run with live=true for a 1-click unified perimeter audit."],
            "source": "cache_miss", "checked_at": "",
        }

    dom_res = check_domain_posture(dom, live=True, fetcher=doh_fetcher)
    tls_res = audit_tls_endpoint(dom, port=443, live=True, probe=tls_probe)
    http_res = audit_http_headers(dom, live=True, probe=http_probe)

    resolved_ip = ""
    if ip_resolver is not None:
        resolved_ip = str(ip_resolver(dom) or "")
    else:
        try:
            resolved_ip = socket.gethostbyname(dom)
        except Exception:
            resolved_ip = ""

    cloud_provs: list[str] = []
    if resolved_ip:
        try:
            m = match_ip_against_cloud_prefixes(resolved_ip)
            cloud_provs = sorted({str(x.get("provider") or "") for x in (m.get("matches") or []) if x.get("provider")})
        except Exception:
            cloud_provs = []

    d_sc = int(dom_res["score"])
    t_sc = int(tls_res["score"])
    h_sc = int(http_res["score"])
    overall = round(d_sc * 0.35 + t_sc * 0.35 + h_sc * 0.30)
    grade = "A" if overall >= 90 else "B" if overall >= 80 else "C" if overall >= 70 else "D" if overall >= 60 else "F"
    bod_ok = bool(dom_res["bod_18_01_compliant"])
    nist_ok = bool(tls_res["nist_800_52_compliant"])
    owasp_ok = bool(http_res["owasp_baseline_pass"])
    fed_ready = bool(bod_ok and nist_ok and owasp_ok)

    top_findings: list[str] = []
    for prefix, flist in (("TLS", tls_res["findings"]), ("DNS/Email", dom_res["findings"]), ("HTTP", http_res["findings"])):
        for item in flist:
            top_findings.append(f"[{prefix}] {item}")
    top_findings = top_findings[:10]

    ts = now()
    with conn() as c:
        c.execute(
            """INSERT OR REPLACE INTO net_intel_perimeter_audit_cache
            (domain, resolved_ip, cloud_providers_json, domain_score, tls_score, http_score,
             overall_score, overall_grade, bod_18_01_compliant, nist_800_52_compliant,
             owasp_baseline_pass, federal_ready, top_findings_json, checked_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                dom, resolved_ip, json.dumps(cloud_provs), d_sc, t_sc, h_sc,
                overall, grade, 1 if bod_ok else 0, 1 if nist_ok else 0,
                1 if owasp_ok else 0, 1 if fed_ready else 0, json.dumps(top_findings), ts,
            ),
        )
    return {
        "domain": dom, "resolved_ip": resolved_ip, "cloud_providers": cloud_provs,
        "domain_score": d_sc, "tls_score": t_sc, "http_score": h_sc,
        "overall_score": overall, "overall_grade": grade,
        "bod_18_01_compliant": bod_ok, "nist_800_52_compliant": nist_ok,
        "owasp_baseline_pass": owasp_ok, "federal_ready": fed_ready,
        "top_findings": top_findings, "source": "live", "checked_at": ts,
    }


@router.get("/api/v1/network/intel/perimeter-audit")
def api_network_intel_perimeter_audit(request: Request, domain: str, live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = audit_external_perimeter(domain, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Perimeter audit failed: {exc}")
    return JSONResponse(res)



def lookup_urlscan_domain(domain: str, *, size: int = 5, live: bool = False, fetcher=None) -> dict[str, Any]:
    """Offline-first zero-key urlscan.io Public Search domain exposure & sighting lookup."""
    dom = _normalize_domain(domain)
    sz = max(1, min(int(size), 10))
    if not live:
        with conn() as c:
            row = c.execute(
                "SELECT * FROM net_intel_urlscan_cache WHERE domain=?",
                (dom,),
            ).fetchone()
        if row:
            return {
                "domain": row["domain"],
                "total_hits": int(row["total_hits"]),
                "recent_scans": json.loads(row["recent_scans_json"] or "[]"),
                "unique_ips": json.loads(row["unique_ips_json"] or "[]"),
                "unique_asns": json.loads(row["unique_asns_json"] or "[]"),
                "latest_scan_at": row["latest_scan_at"],
                "source": "cache",
                "checked_at": row["checked_at"],
            }
        return {
            "domain": dom, "total_hits": 0, "recent_scans": [], "unique_ips": [],
            "unique_asns": [], "latest_scan_at": "", "source": "cache_miss", "checked_at": "",
        }

    url = f"https://urlscan.io/api/v1/search/?q={urllib.parse.quote('domain:' + dom)}&size={sz}"
    if fetcher is not None:
        payload = fetcher(url)
    else:
        parsed_u = urllib.parse.urlparse(url)
        path_u = f"{parsed_u.path or '/'}?{parsed_u.query}" if parsed_u.query else (parsed_u.path or "/")
        conn_h = http.client.HTTPSConnection("urlscan.io", 443, timeout=12)
        try:
            conn_h.request("GET", path_u, headers={"Accept": "application/json", "User-Agent": "MMIT-NetIntel/0.75"})
            resp = conn_h.getresponse()
            raw = resp.read()
            if resp.status >= 400:
                raise urllib.error.HTTPError(url, resp.status, resp.reason, resp.headers, None)
        finally:
            conn_h.close()
        payload = json.loads(raw.decode("utf-8", errors="replace"))

    total_hits = int(payload.get("total") or 0)
    results = payload.get("results") or []
    recent: list[dict[str, Any]] = []
    ips: set[str] = set()
    asns: set[str] = set()
    latest_at = ""
    for item in results[:sz]:
        task = item.get("task") or {}
        page = item.get("page") or {}
        t_time = str(task.get("time") or "")
        if t_time and not latest_at:
            latest_at = t_time
        ip = str(page.get("ip") or "")
        asn = str(page.get("asn") or "")
        if ip:
            ips.add(ip)
        if asn:
            asns.add(asn)
        recent.append({
            "time": t_time,
            "url": str(page.get("url") or task.get("url") or "")[:200],
            "ip": ip,
            "asn": asn,
            "asnname": str(page.get("asnname") or "")[:80],
            "status": str(page.get("status") or ""),
            "result_url": str(item.get("result") or "")[:200],
        })

    ts = now()
    uniq_ips = sorted(ips)
    uniq_asns = sorted(asns)
    with conn() as c:
        c.execute(
            """INSERT OR REPLACE INTO net_intel_urlscan_cache
            (domain, total_hits, recent_scans_json, unique_ips_json, unique_asns_json, latest_scan_at, checked_at)
            VALUES (?,?,?,?,?,?,?)""",
            (dom, total_hits, json.dumps(recent), json.dumps(uniq_ips), json.dumps(uniq_asns), latest_at, ts),
        )
    return {
        "domain": dom, "total_hits": total_hits, "recent_scans": recent,
        "unique_ips": uniq_ips, "unique_asns": uniq_asns, "latest_scan_at": latest_at,
        "source": "live", "checked_at": ts,
    }


@router.get("/api/v1/network/intel/urlscan")
def api_network_intel_urlscan(request: Request, domain: str, size: int = 5, live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_urlscan_domain(domain, size=size, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"urlscan.io lookup failed: {exc}")
    return JSONResponse(res)



MITRE_NETWORK_TECHNIQUES: tuple[dict[str, Any], ...] = (
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "controls": ("perimeter_audits", "http_headers", "iocs"),
        "firewall_mitigation": "Enforce strict perimeter ingress filtering, OWASP headers, and automated EDL blocking.",
    },
    {
        "id": "T1133",
        "name": "External Remote Services",
        "tactic": "Initial Access",
        "controls": ("tls_audits", "perimeter_audits"),
        "firewall_mitigation": "Restrict SSH/RDP/admin ports to management enclaves and enforce NIST SP 800-52 Rev 2 TLS.",
    },
    {
        "id": "T1595",
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "controls": ("urlscan", "iocs"),
        "firewall_mitigation": "Monitor public scan sightings (urlscan.io) and block known scanner/botnet IOCs via EDL.",
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "controls": ("perimeter_audits", "cloud_prefixes"),
        "firewall_mitigation": "Eliminate overly permissive any-any rules and attribute unexpected cloud-edge scanners.",
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "controls": ("tls_audits", "cloud_prefixes"),
        "firewall_mitigation": "Segment east-west admin services and enforce authenticated encrypted remote management.",
    },
    {
        "id": "T1562.004",
        "name": "Impair Defenses: Disable or Modify System Firewall",
        "tactic": "Defense Evasion",
        "controls": ("perimeter_audits", "github_releases"),
        "firewall_mitigation": "Detect unauthorized firewall policy drift, enforce logging, and track firmware release drift.",
    },
    {
        "id": "T1557",
        "name": "Adversary-in-the-Middle",
        "tactic": "Credential Access",
        "controls": ("tls_audits", "domain_posture", "http_headers"),
        "firewall_mitigation": "Enforce DNSSEC, CAA, HSTS preload, and modern TLS 1.3 cipher suites.",
    },
    {
        "id": "T1040",
        "name": "Network Sniffing",
        "tactic": "Credential Access",
        "controls": ("tls_audits", "domain_posture"),
        "firewall_mitigation": "Eliminate cleartext management protocols and enforce encrypted transport (MTA-STS / TLS 1.3).",
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "controls": ("iocs", "domain_posture", "urlscan"),
        "firewall_mitigation": "Sync ThreatFox/URLhaus C2 indicators into vendor-native firewall EDLs and validate domain posture.",
    },
    {
        "id": "T1572",
        "name": "Protocol Tunneling",
        "tactic": "Command and Control",
        "controls": ("iocs", "cloud_prefixes"),
        "firewall_mitigation": "Restrict egress to approved destinations and block known C2/tunnel endpoints via EDL.",
    },
    {
        "id": "T1090",
        "name": "Proxy",
        "tactic": "Command and Control",
        "controls": ("iocs", "cloud_prefixes", "rpki"),
        "firewall_mitigation": "Validate BGP RPKI origin integrity, attribute cloud-hosted proxies, and enforce egress EDLs.",
    },
    {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "controls": ("domain_posture", "iocs", "cloud_prefixes"),
        "firewall_mitigation": "Enforce DNS/egress controls, DMARC p=reject, and outbound C2 blocklists.",
    },
)

_MITRE_STIX_HOST = "raw.githubusercontent.com"
_MITRE_STIX_PATH = "/mitre-attack/attack-stix-data/master/index.json"


def _fetch_mitre_stix_index() -> dict[str, Any]:
    """Fetch official MITRE ATT&CK STIX 2.1 index.json over pinned HTTPS (no redirects, 2 MiB cap)."""
    hc = http.client.HTTPSConnection(_MITRE_STIX_HOST, 443, timeout=12)
    try:
        hc.request(
            "GET",
            _MITRE_STIX_PATH,
            headers={"User-Agent": "MMIT-NetIntel/0.76", "Accept": "application/json"},
        )
        resp = hc.getresponse()
        if resp.status != 200:
            raise ValueError(f"MITRE ATT&CK STIX index returned HTTP {resp.status}")
        raw = resp.read(2 * 1024 * 1024)
    finally:
        hc.close()
    return json.loads(raw.decode("utf-8", errors="replace"))


def sync_mitre_attack_catalog(*, fetcher=None) -> dict[str, Any]:
    """Opt-in live sync of MITRE ATT&CK STIX 2.1 collection versions into SQLite cache."""
    payload = fetcher() if fetcher is not None else _fetch_mitre_stix_index()
    cols = payload.get("collections") if isinstance(payload, dict) else []
    if not isinstance(cols, list) or not cols:
        raise ValueError("MITRE ATT&CK index contained no collections")
    ts = now()
    stored: list[dict[str, Any]] = []
    enterprise_ver = ""
    with conn() as c:
        for col in cols:
            if not isinstance(col, dict):
                continue
            cid = str(col.get("id") or "").strip()[:128]
            name = str(col.get("name") or "").strip()[:128]
            if not cid or not name:
                continue
            vers = col.get("versions") if isinstance(col.get("versions"), list) else []
            latest = vers[0] if vers and isinstance(vers[0], dict) else {}
            ver = str(latest.get("version") or "").strip()[:32]
            mod = str(latest.get("modified") or "").strip()[:64]
            surl = str(latest.get("url") or "").strip()[:256]
            c.execute(
                """INSERT OR REPLACE INTO net_intel_mitre_catalog_cache
                (collection_id, name, version, modified, stix_url, checked_at)
                VALUES (?,?,?,?,?,?)""",
                (cid, name, ver, mod, surl, ts),
            )
            entry = {
                "collection_id": cid,
                "name": name,
                "version": ver,
                "modified": mod,
                "stix_url": surl,
                "checked_at": ts,
            }
            stored.append(entry)
            if "enterprise" in name.lower() and ver:
                enterprise_ver = ver
    return {
        "source": "live",
        "collection_count": len(stored),
        "enterprise_version": enterprise_ver,
        "collections": stored,
        "checked_at": ts,
    }


def get_mitre_attack_matrix(
    *, tactic: str = "", live: bool = False, fetcher=None
) -> dict[str, Any]:
    """Offline-first MITRE ATT&CK network/perimeter defense coverage matrix with opt-in STIX 2.1 sync."""
    source = "cache"
    if live:
        sync_mitre_attack_catalog(fetcher=fetcher)
        source = "live"

    stats = _cache_stats()
    with conn() as c:
        rows = c.execute(
            "SELECT collection_id, name, version, modified, stix_url, checked_at "
            "FROM net_intel_mitre_catalog_cache ORDER BY name ASC"
        ).fetchall()
    collections = [dict(r) for r in rows]
    enterprise_ver = ""
    checked_at = ""
    for col in collections:
        if col.get("checked_at") and col["checked_at"] > checked_at:
            checked_at = col["checked_at"]
        if "enterprise" in str(col.get("name") or "").lower() and col.get("version"):
            enterprise_ver = str(col["version"])

    tactic_filter = tactic.strip().lower()
    techniques: list[dict[str, Any]] = []
    tactic_buckets: dict[str, dict[str, int]] = {}
    covered_count = 0
    partial_count = 0
    gap_count = 0
    earned_pts = 0.0

    for tech in MITRE_NETWORK_TECHNIQUES:
        if tactic_filter and tactic_filter not in tech["tactic"].lower():
            continue
        ctrls = list(tech["controls"])
        active = [k for k in ctrls if stats.get(k, 0) > 0]
        missing = [k for k in ctrls if stats.get(k, 0) <= 0]
        if len(active) == len(ctrls):
            status = "covered"
            covered_count += 1
            earned_pts += 1.0
        elif active:
            status = "partial"
            partial_count += 1
            earned_pts += 0.5
        else:
            status = "gap"
            gap_count += 1
        techniques.append({
            "id": tech["id"],
            "name": tech["name"],
            "tactic": tech["tactic"],
            "status": status,
            "active_controls": active,
            "missing_controls": missing,
            "firewall_mitigation": tech["firewall_mitigation"],
        })
        b = tactic_buckets.setdefault(
            tech["tactic"], {"covered": 0, "partial": 0, "gap": 0, "total": 0}
        )
        b[status] += 1
        b["total"] += 1

    total_tech = len(techniques)
    score = round((earned_pts / total_tech) * 100) if total_tech else 0
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    tactic_summary = [
        {"tactic": t_name, **counts}
        for t_name, counts in sorted(tactic_buckets.items())
    ]

    return {
        "enterprise_version": enterprise_ver or "offline-curated",
        "coverage_score": score,
        "grade": grade,
        "covered_count": covered_count,
        "partial_count": partial_count,
        "gap_count": gap_count,
        "total_techniques": total_tech,
        "tactic_summary": tactic_summary,
        "techniques": techniques,
        "collections": collections,
        "source": source,
        "checked_at": checked_at,
    }


@router.get("/api/v1/network/intel/mitre-attack")
def api_network_intel_mitre_attack(request: Request, tactic: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = get_mitre_attack_matrix(tactic=tactic, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"MITRE ATT&CK lookup failed: {exc}")
    return JSONResponse(res)



def audit_bgp_origin(
    asn_raw: Any,
    prefix_raw: str,
    *,
    live: bool = False,
    fetcher=_fetch_json,
) -> dict[str, Any]:
    """Unified 1-click BGP Route-Hijack & MANRS / NIST SP 800-189 Readiness Scorecard."""
    asn = parse_asn(asn_raw)
    prefix = parse_prefix(prefix_raw)

    if not live:
        with conn() as c:
            row = c.execute(
                "SELECT * FROM net_intel_bgp_origin_cache WHERE asn=? AND prefix=?",
                (asn, prefix),
            ).fetchone()
        if row:
            return {
                "asn": int(row["asn"]),
                "prefix": row["prefix"],
                "rpki_status": row["rpki_status"],
                "asn_holder": row["asn_holder"],
                "asn_announced": bool(row["asn_announced"]),
                "peeringdb_name": row["peeringdb_name"],
                "ix_count": int(row["ix_count"]),
                "fac_count": int(row["fac_count"]),
                "cloud_providers": json.loads(row["cloud_providers_json"] or "[]"),
                "score": int(row["score"]),
                "grade": row["grade"],
                "hijack_risk": row["hijack_risk"],
                "manrs_ready": bool(row["manrs_ready"]),
                "findings": json.loads(row["findings_json"] or "[]"),
                "source": "cache",
                "checked_at": row["checked_at"],
            }
        return {
            "asn": asn,
            "prefix": prefix,
            "rpki_status": "unknown",
            "asn_holder": "",
            "asn_announced": False,
            "peeringdb_name": "",
            "ix_count": 0,
            "fac_count": 0,
            "cloud_providers": [],
            "score": 0,
            "grade": "F",
            "hijack_risk": "high",
            "manrs_ready": False,
            "findings": ["No cached BGP origin audit for this ASN/prefix; re-run with live=true."],
            "source": "cache_miss",
            "checked_at": "",
        }

    rpki = check_rpki(asn, prefix, live=True, fetcher=fetcher)
    asn_ov = lookup_asn_overview(asn, live=True, fetcher=fetcher)
    try:
        pdb = lookup_peeringdb_asn(asn, live=True, fetcher=fetcher)
    except Exception:
        pdb = {"name": "", "ix_count": 0, "fac_count": 0}
    cloud_m = match_ip_against_cloud_prefixes(prefix)
    cloud_provs = sorted({str(m.get("provider") or "") for m in (cloud_m.get("matches") or []) if m.get("provider")})

    rpki_status = str(rpki.get("status") or "unknown").lower()
    asn_holder = str(asn_ov.get("holder") or "")[:160]
    asn_announced = bool(asn_ov.get("announced"))
    pdb_name = str(pdb.get("name") or "")[:160]
    ix_count = int(pdb.get("ix_count") or 0)
    fac_count = int(pdb.get("fac_count") or 0)

    score = 0
    findings: list[str] = []
    if rpki_status == "valid":
        score += 55
    elif rpki_status == "unknown":
        score += 15
        findings.append("No RPKI ROA found (status=unknown); publish a signed ROA at your RIR for NIST SP 800-189 / MANRS compliance.")
    else:
        findings.append("RPKI ROA validation is INVALID; potential BGP hijack or misconfigured origin ASN — investigate immediately.")

    if asn_announced:
        score += 20
    else:
        findings.append("Origin ASN is not currently announced in global BGP routing tables.")

    if pdb_name:
        score += 15
        if ix_count > 0 or fac_count > 0:
            score += 10
        else:
            findings.append("PeeringDB record exists but lists 0 IXPs/facilities; update peering footprint for IRR/MANRS transparency.")
    else:
        findings.append("ASN not found in PeeringDB; register network profile and IRR AS-SET for MANRS coordination.")

    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    manrs_ready = (rpki_status == "valid") and asn_announced and bool(pdb_name)
    if rpki_status == "valid" and asn_announced:
        hijack_risk = "low"
    elif rpki_status == "unknown":
        hijack_risk = "medium"
    else:
        hijack_risk = "high"

    ts = now()
    with conn() as c:
        c.execute(
            """INSERT OR REPLACE INTO net_intel_bgp_origin_cache
            (asn, prefix, rpki_status, asn_holder, asn_announced, peeringdb_name,
             ix_count, fac_count, cloud_providers_json, score, grade, hijack_risk,
             manrs_ready, findings_json, checked_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                asn, prefix, rpki_status, asn_holder, 1 if asn_announced else 0,
                pdb_name, ix_count, fac_count, json.dumps(cloud_provs),
                score, grade, hijack_risk, 1 if manrs_ready else 0,
                json.dumps(findings), ts,
            ),
        )
    return {
        "asn": asn,
        "prefix": prefix,
        "rpki_status": rpki_status,
        "asn_holder": asn_holder,
        "asn_announced": asn_announced,
        "peeringdb_name": pdb_name,
        "ix_count": ix_count,
        "fac_count": fac_count,
        "cloud_providers": cloud_provs,
        "score": score,
        "grade": grade,
        "hijack_risk": hijack_risk,
        "manrs_ready": manrs_ready,
        "findings": findings,
        "source": "live",
        "checked_at": ts,
    }


def get_network_intel_summary() -> dict[str, Any]:
    """Single-call executive rollup across all cached Network & Cyber Intelligence tables."""
    stats = _cache_stats()
    mitre = get_mitre_attack_matrix(live=False)
    p_total = 0
    p_fed = 0
    b_total = 0
    b_manrs = 0
    try:
        with conn() as c:
            p_total = c.execute("SELECT COUNT(*) FROM net_intel_perimeter_audit_cache").fetchone()[0]
            p_fed = c.execute("SELECT COUNT(*) FROM net_intel_perimeter_audit_cache WHERE federal_ready=1").fetchone()[0]
            b_total = c.execute("SELECT COUNT(*) FROM net_intel_bgp_origin_cache").fetchone()[0]
            b_manrs = c.execute("SELECT COUNT(*) FROM net_intel_bgp_origin_cache WHERE manrs_ready=1").fetchone()[0]
    except Exception:
        pass
    return {
        "cache_counts": stats,
        "perimeter_total": int(p_total),
        "perimeter_federal_ready": int(p_fed),
        "bgp_audits_total": int(b_total),
        "bgp_manrs_ready": int(b_manrs),
        "mitre_coverage_score": int(mitre["coverage_score"]),
        "mitre_grade": str(mitre["grade"]),
        "mitre_enterprise_version": str(mitre["enterprise_version"]),
    }


@router.get("/api/v1/network/intel/bgp-origin-audit")
def api_network_intel_bgp_origin_audit(request: Request, asn: str, prefix: str, live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = audit_bgp_origin(asn, prefix, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"BGP origin audit failed: {exc}")
    return JSONResponse(res)


@router.get("/api/v1/network/intel/summary")
def api_network_intel_summary(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    return JSONResponse(get_network_intel_summary())



def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def get_perimeter_scoreboard(*, limit: int = 100) -> dict[str, Any]:
    """Return all cached external perimeter audits ranked worst-first with fleet federal-readiness KPIs."""
    lim = max(1, min(int(limit), 500))
    with conn() as c:
        rows = c.execute(
            "SELECT * FROM net_intel_perimeter_audit_cache "
            "ORDER BY overall_score ASC, domain ASC LIMIT ?",
            (lim,),
        ).fetchall()

    items: list[dict[str, Any]] = []
    rems: list[str] = []
    seen_rems: set[str] = set()
    fed_cnt = bod_cnt = nist_cnt = owasp_cnt = 0
    score_sum = 0

    for r in rows:
        finds = json.loads(r["top_findings_json"] or "[]")
        item = {
            "domain": r["domain"],
            "resolved_ip": r["resolved_ip"],
            "cloud_providers": json.loads(r["cloud_providers_json"] or "[]"),
            "domain_score": int(r["domain_score"]),
            "tls_score": int(r["tls_score"]),
            "http_score": int(r["http_score"]),
            "overall_score": int(r["overall_score"]),
            "overall_grade": r["overall_grade"],
            "bod_18_01_compliant": bool(r["bod_18_01_compliant"]),
            "nist_800_52_compliant": bool(r["nist_800_52_compliant"]),
            "owasp_baseline_pass": bool(r["owasp_baseline_pass"]),
            "federal_ready": bool(r["federal_ready"]),
            "top_findings": finds,
            "checked_at": r["checked_at"],
        }
        items.append(item)
        score_sum += item["overall_score"]
        if item["federal_ready"]:
            fed_cnt += 1
        if item["bod_18_01_compliant"]:
            bod_cnt += 1
        if item["nist_800_52_compliant"]:
            nist_cnt += 1
        if item["owasp_baseline_pass"]:
            owasp_cnt += 1
        for ftxt in finds:
            key = f"{item['domain']}: {ftxt}"
            if key not in seen_rems and len(rems) < 15:
                seen_rems.add(key)
                rems.append(key)

    total = len(items)
    avg_sc = round(score_sum / total) if total else 0
    return {
        "total_domains": total,
        "avg_score": avg_sc,
        "avg_grade": _grade_for_score(avg_sc) if total else "F",
        "federal_ready_count": fed_cnt,
        "bod_18_01_pass_count": bod_cnt,
        "nist_800_52_pass_count": nist_cnt,
        "owasp_pass_count": owasp_cnt,
        "domains": items,
        "priority_remediations": rems,
    }


def audit_perimeter_batch(
    domains_raw: list[str] | str,
    *,
    live: bool = False,
    doh_fetcher=None,
    tls_probe=None,
    http_probe=None,
    ip_resolver=None,
) -> dict[str, Any]:
    """Run external perimeter audits across up to 10 domains and return a ranked fleet scoreboard."""
    if isinstance(domains_raw, str):
        raw_list = [x.strip() for x in re.split(r"[,;\s]+", domains_raw) if x.strip()]
    else:
        raw_list = [str(x).strip() for x in (domains_raw or []) if str(x).strip()]
    if not raw_list:
        raise ValueError("Provide at least one domain to audit")
    seen: set[str] = set()
    targets: list[str] = []
    for d in raw_list:
        norm = _normalize_domain(d)
        if norm not in seen:
            seen.add(norm)
            targets.append(norm)
        if len(targets) >= 10:
            break

    results = [
        audit_external_perimeter(
            dom,
            live=live,
            doh_fetcher=doh_fetcher,
            tls_probe=tls_probe,
            http_probe=http_probe,
            ip_resolver=ip_resolver,
        )
        for dom in targets
    ]
    results.sort(key=lambda x: (int(x.get("overall_score", 0)), str(x.get("domain", ""))))
    total = len(results)
    avg_sc = round(sum(int(r.get("overall_score", 0)) for r in results) / total) if total else 0
    rems: list[str] = []
    for r in results:
        for ftxt in r.get("top_findings") or []:
            if len(rems) < 15:
                rems.append(f"{r['domain']}: {ftxt}")
    return {
        "total_domains": total,
        "avg_score": avg_sc,
        "avg_grade": _grade_for_score(avg_sc) if total else "F",
        "federal_ready_count": sum(1 for r in results if r.get("federal_ready")),
        "bod_18_01_pass_count": sum(1 for r in results if r.get("bod_18_01_compliant")),
        "nist_800_52_pass_count": sum(1 for r in results if r.get("nist_800_52_compliant")),
        "owasp_pass_count": sum(1 for r in results if r.get("owasp_baseline_pass")),
        "domains": results,
        "priority_remediations": rems,
    }


@router.get("/api/v1/network/intel/perimeter-scoreboard")
def api_network_intel_perimeter_scoreboard(request: Request, limit: int = 100):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    return JSONResponse(get_perimeter_scoreboard(limit=limit))


@router.post("/api/v1/network/intel/perimeter-batch")
def api_network_intel_perimeter_batch(request: Request, domains: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = audit_perimeter_batch(domains, live=live)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Batch perimeter audit failed: {exc}")
    return JSONResponse(res)


def _cache_stats() -> dict[str, int]:
    out = {"cloud_prefixes": 0, "rpki": 0, "rdap": 0, "asn": 0, "ipinfo": 0, "peeringdb": 0, "github_releases": 0, "iocs": 0, "domain_posture": 0, "tls_audits": 0, "http_headers": 0, "perimeter_audits": 0, "urlscan": 0, "mitre_catalog": 0, "bgp_origin": 0}
    try:
        with conn() as c:
            out["cloud_prefixes"] = c.execute("SELECT COUNT(*) FROM net_intel_cloud_prefixes").fetchone()[0]
            out["rpki"] = c.execute("SELECT COUNT(*) FROM net_intel_rpki_cache").fetchone()[0]
            out["rdap"] = c.execute("SELECT COUNT(*) FROM net_intel_rdap_cache").fetchone()[0]
            out["asn"] = c.execute("SELECT COUNT(*) FROM net_intel_asn_cache").fetchone()[0]
            out["ipinfo"] = c.execute("SELECT COUNT(*) FROM net_intel_ipinfo_cache").fetchone()[0]
            out["peeringdb"] = c.execute("SELECT COUNT(*) FROM net_intel_peeringdb_cache").fetchone()[0]
            out["github_releases"] = c.execute("SELECT COUNT(*) FROM net_intel_github_release_cache").fetchone()[0]
            out["iocs"] = c.execute("SELECT COUNT(*) FROM net_intel_ioc_feed").fetchone()[0]
            out["domain_posture"] = c.execute("SELECT COUNT(*) FROM net_intel_domain_posture_cache").fetchone()[0]
            out["tls_audits"] = c.execute("SELECT COUNT(*) FROM net_intel_tls_audit_cache").fetchone()[0]
            out["http_headers"] = c.execute("SELECT COUNT(*) FROM net_intel_http_headers_cache").fetchone()[0]
            out["perimeter_audits"] = c.execute("SELECT COUNT(*) FROM net_intel_perimeter_audit_cache").fetchone()[0]
            out["urlscan"] = c.execute("SELECT COUNT(*) FROM net_intel_urlscan_cache").fetchone()[0]
            out["mitre_catalog"] = c.execute("SELECT COUNT(*) FROM net_intel_mitre_catalog_cache").fetchone()[0]
            out["bgp_origin"] = c.execute("SELECT COUNT(*) FROM net_intel_bgp_origin_cache").fetchone()[0]
    except Exception:
        pass
    return out


@router.get("/network/intel", response_class=HTMLResponse)
def ui_network_intel(request: Request, u=Depends(user)):
    require(u, "Network", "ISSO", "Auditor", "Server")
    return render(
        request,
        "net_intel.html",
        u,
        stats=_cache_stats(),
        providers=sorted(PROVIDERS.items()),
        infra_repos=sorted(CURATED_INFRA_REPOS.items(), key=lambda kv: kv[1].lower()),
        result=None,
        result_kind="",
        error="",
        form_action="cloud_match",
        form_ip="",
        form_asn="",
        form_prefix="",
        form_provider="",
        edl_formats=sorted(EDL_FORMATS.items()),
        form_repo="",
        form_current_version="",
        form_edl_kind="ip",
        form_edl_fmt="panos",
        form_domain="",
        form_live=False,
    )


@router.post("/network/intel", response_class=HTMLResponse)
def ui_network_intel_post(
    request: Request,
    action: str = Form("cloud_match"),
    ip: str = Form(""),
    asn: str = Form(""),
    prefix: str = Form(""),
    provider: str = Form(""),
    repo: str = Form(""),
    current_version: str = Form(""),
    edl_kind: str = Form("ip"),
    edl_fmt: str = Form("panos"),
    domain: str = Form(""),
    live: str = Form(""),
    u=Depends(user),
):
    require(u, "Network", "ISSO", "Auditor", "Server")
    is_live = live.strip().lower() in ("1", "true", "on", "yes")
    result = None
    error = ""
    try:
        if action == "rpki":
            result = check_rpki(asn, prefix, live=is_live)
        elif action == "rdap":
            result = lookup_rdap_ip(ip, live=is_live)
        elif action == "asn":
            result = lookup_asn_overview(asn, live=is_live)
        elif action == "ipinfo":
            result = lookup_ipinfo(ip, live=is_live)
        elif action == "peeringdb":
            result = lookup_peeringdb_asn(asn, live=is_live)
        elif action == "github_release":
            result = lookup_github_release(repo, current_version=current_version, live=is_live)
        elif action == "domain_posture":
            result = check_domain_posture(domain, live=is_live)
        elif action == "tls_audit":
            result = audit_tls_endpoint(domain, port=443, live=is_live)
        elif action == "http_headers":
            result = audit_http_headers(domain, live=is_live)
        elif action == "perimeter_audit":
            result = audit_external_perimeter(domain, live=is_live)
        elif action == "perimeter_scoreboard":
            result = get_perimeter_scoreboard(limit=100)
        elif action == "urlscan":
            result = lookup_urlscan_domain(domain, live=is_live)
        elif action == "mitre_attack":
            result = get_mitre_attack_matrix(live=is_live)
        elif action == "bgp_origin_audit":
            result = audit_bgp_origin(asn, prefix, live=is_live)
        elif action == "sync_iocs":
            result = sync_abusech_iocs(feed="all", days=1, limit=100)
        elif action == "sync_public_blocklists":
            result = sync_public_blocklist(feed="all", limit=250)
        elif action == "edl":
            edl_body, edl_count = render_firewall_edl(kind=edl_kind, fmt=edl_fmt)
            result = {"kind": edl_kind, "format": edl_fmt, "count": edl_count, "preview": edl_body[:4000]}
        elif action == "cloud_edl":
            edl_body, edl_count = render_cloud_egress_edl(provider=provider, fmt=edl_fmt)
            result = {"provider": provider or "all", "format": edl_fmt, "count": edl_count, "preview": edl_body[:4000]}
        elif action == "sync_cloud":
            targets = [provider.strip().lower()] if provider.strip() else sorted(PROVIDERS.keys())
            result = {"synced": [sync_cloud_prefixes(p) for p in targets]}
        else:
            result = match_ip_against_cloud_prefixes(ip, provider=provider)
    except Exception as exc:
        error = str(exc)
    return render(
        request,
        "net_intel.html",
        u,
        stats=_cache_stats(),
        providers=sorted(PROVIDERS.items()),
        infra_repos=sorted(CURATED_INFRA_REPOS.items(), key=lambda kv: kv[1].lower()),
        result=result,
        result_kind=action,
        error=error,
        form_action=action,
        form_ip=ip,
        form_asn=asn,
        form_prefix=prefix,
        form_provider=provider,
        edl_formats=sorted(EDL_FORMATS.items()),
        form_repo=repo,
        form_current_version=current_version,
        form_edl_kind=edl_kind,
        form_edl_fmt=edl_fmt,
        form_domain=domain,
        form_live=is_live,
    )


# ── Pillar 160: Network & Cloud Prefix / RPKI Intelligence Freshness ───────
def audit_net_intel_cache_freshness() -> dict:
    from ..db import q as _q
    from datetime import datetime, timezone, timedelta

    now_dt = datetime.now(timezone.utc)
    cutoff_14d = (now_dt - timedelta(days=14)).strftime("%Y-%m-%d")
    cutoff_30d = (now_dt - timedelta(days=30)).strftime("%Y-%m-%d")
    findings = []

    try:
        rpki = _q("SELECT asn, prefix, status, checked_at FROM net_intel_rpki_cache")
    except Exception:
        rpki = []
    try:
        prefixes = _q("SELECT provider, cidr, updated_at FROM net_intel_cloud_prefixes")
    except Exception:
        prefixes = []
    try:
        domains = _q("SELECT domain, dnssec_valid, dmarc_policy FROM net_intel_domain_posture_cache")
    except Exception:
        domains = []
    try:
        iocs = _q("SELECT source, indicator, updated_at FROM net_intel_ioc_feed")
    except Exception:
        iocs = []

    rpki_invalid = [r for r in rpki if str(r.get("status") or "").lower() == "invalid"]
    rpki_stale = [r for r in rpki if not str(r.get("checked_at") or "") or str(r.get("checked_at") or "")[:10] < cutoff_14d]
    stale_prefixes = [p for p in prefixes if not str(p.get("updated_at") or "") or str(p.get("updated_at") or "")[:10] < cutoff_30d]
    weak_domains = [
        d for d in domains
        if int(d.get("dnssec_valid") or 0) == 0 or str(d.get("dmarc_policy") or "").lower() in ("", "none")
    ]
    stale_iocs = [i for i in iocs if not str(i.get("updated_at") or "") or str(i.get("updated_at") or "")[:10] < cutoff_14d]

    if rpki_invalid:
        findings.append({
            "id": "NINTEL-001", "severity": "critical",
            "title": f"{len(rpki_invalid)} BGP prefixes failed RPKI ROA origin validation (status=invalid)",
            "detail": f"Invalid prefixes: {', '.join('AS' + str(r.get('asn')) + ':' + str(r.get('prefix')) for r in rpki_invalid[:5])}",
            "recommendation": "Investigate RPKI-invalid announcements immediately and publish/correct ROAs at the RIR.",
        })
    if weak_domains:
        findings.append({
            "id": "NINTEL-002", "severity": "high",
            "title": f"{len(weak_domains)} audited domains lack valid DNSSEC or enforcing DMARC policy",
            "detail": f"Domains: {', '.join(str(d.get('domain') or '') for d in weak_domains[:5])}",
            "recommendation": "Enable DNSSEC signing and enforce DMARC p=quarantine or p=reject on all public domains.",
        })
    if rpki_stale:
        findings.append({
            "id": "NINTEL-003", "severity": "medium",
            "title": f"{len(rpki_stale)} cached RPKI validation entries are older than 14 days",
            "detail": "Stale RPKI cache may miss recently revoked or modified ROAs.",
            "recommendation": "Schedule automated RPKI cache refresh at least weekly.",
        })
    if stale_prefixes:
        findings.append({
            "id": "NINTEL-004", "severity": "medium",
            "title": f"{len(stale_prefixes)} cloud provider prefix records are older than 30 days",
            "detail": f"Providers: {', '.join(sorted({str(p.get('provider') or '') for p in stale_prefixes})[:5])}",
            "recommendation": "Re-sync AWS/Azure/GCP/Cloudflare IP prefix feeds monthly.",
        })
    if stale_iocs:
        findings.append({
            "id": "NINTEL-005", "severity": "low",
            "title": f"{len(stale_iocs)} network threat IOC feed records are older than 14 days",
            "detail": f"Sources: {', '.join(sorted({str(i.get('source') or '') for i in stale_iocs})[:5])}",
            "recommendation": "Refresh external threat IOC feeds regularly to prevent stale blocklists.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "net_intel_cache_freshness",
        "title": "Network & Cloud Prefix / RPKI Intelligence Freshness",
        "framework": "NIST SC-7 / CISA SCuBA / MANRS RPKI",
        "score": score, "grade": grade,
        "summary": {
            "rpki_entries": len(rpki),
            "rpki_invalid": len(rpki_invalid),
            "rpki_stale": len(rpki_stale),
            "cloud_prefixes": len(prefixes),
            "stale_cloud_prefixes": len(stale_prefixes),
            "audited_domains": len(domains),
            "weak_domains": len(weak_domains),
            "ioc_records": len(iocs),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_net_intel_freshness_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. Network intelligence caches and domain posture are fresh.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/net-intel-cache-freshness-audit")
def api_net_intel_cache_freshness_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_net_intel_cache_freshness()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_net_intel_freshness_md(res), media_type="text/markdown")
    return JSONResponse(res)
