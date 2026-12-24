"""Unified CMDB 360-degree Deep Search (/cmdb/search and /api/v1/cmdb/search).

Single-box, tenant-scoped lookup across assets (hostname, IP, serial, vendor,
model, OS), MAC addresses and DHCP/IPAM leases, installed packages, CVEs and
findings, TLS certificates (CN, SANs, serial, SHA-256 thumbprint), listening
ports and services, subnets and VLANs, tickets, change requests, and network
config backups (with automatic secret-line redaction on config snippets).
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response

from ..db import q
from ..main import T, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

CATEGORIES = (
    "assets",
    "macs",
    "packages",
    "cves",
    "certs",
    "ports",
    "subnets",
    "tickets",
    "changes",
    "configs",
)

CATEGORY_LABELS = {
    "assets": "Assets & Hardware",
    "macs": "MACs & IP Leases",
    "packages": "Installed Packages",
    "cves": "CVEs & Findings",
    "certs": "TLS Certificates",
    "ports": "Listening Ports & Services",
    "subnets": "Subnets & VLANs",
    "tickets": "Tickets",
    "changes": "Changes",
    "configs": "Config Backups",
}

MAX_QUERY_LEN = 200
MAX_LIMIT = 100
DEFAULT_LIMIT = 25

_SECRET_LINE_RE = re.compile(
    r"(?i)\b(password|passwd|secret|pre-shared-key|psk|community|api[_-]?key|token|private[_-]?key|wpa[_-]?passphrase|radius[_-]?key|tacacs[_-]?key|snmp[_-]?auth|md5\s+7|enc\s+7)\b"
)
_HEX_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?:[:.\-]?[0-9a-fA-F]{2}){5}$")
_PORT_PREFIX_RE = re.compile(r"^(?:port:|:)(\d{1,5})$", re.IGNORECASE)
_VLAN_PREFIX_RE = re.compile(r"^vlan:(\d{1,4})$", re.IGNORECASE)


def _has_table(name: str) -> bool:
    rows = q("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,))
    return bool(rows)


def _org_ok(row: Any, allowed: Optional[set[int]]) -> bool:
    if allowed is None or 0 in allowed:
        return True
    try:
        oid = row["org_id"]
    except (KeyError, IndexError, TypeError):
        return True
    if oid is None:
        return True
    return int(oid) in allowed


def _allowed_orgs_for_user(u: dict[str, Any]) -> Optional[set[int]]:
    try:
        from . import tenancy as ten
        if ten.is_platform_admin_user(u.get("username") or ""):
            return None
        if hasattr(ten, "user_orgs"):
            oids = set(int(x) for x in (ten.user_orgs(u) or []))
            return oids if oids else None
        oid = u.get("org_id")
        if oid:
            return {int(oid)}
    except Exception:
        pass
    return None


def _mac_variants(raw: str) -> list[str]:
    s = raw.strip()
    if not _HEX_MAC_RE.match(s):
        return []
    hx = re.sub(r"[^0-9a-fA-F]", "", s).lower()
    colon = ":".join(hx[i:i + 2] for i in range(0, 12, 2))
    dash = "-".join(hx[i:i + 2] for i in range(0, 12, 2))
    dot = ".".join(hx[i:i + 4] for i in range(0, 12, 4))
    return [colon, dash, dot, hx]


def _redact_config_snippet(body: str, needle: str) -> str:
    if not body or not needle:
        return ""
    low = needle.lower()
    hits: list[str] = []
    for line in body.splitlines():
        if low in line.lower():
            clean = "[REDACTED SECRET LINE]" if _SECRET_LINE_RE.search(line) else line.strip()[:140]
            hits.append(clean)
            if len(hits) >= 2:
                break
    return " | ".join(hits)


def _parse_int_target(raw: str, prefix_re: re.Pattern[str], lo: int, hi: int) -> Optional[int]:
    m = prefix_re.match(raw)
    if m:
        val = int(m.group(1))
        return val if lo <= val <= hi else None
    if raw.isdigit():
        val = int(raw)
        return val if lo <= val <= hi else None
    return None


def _like(s: str) -> str:
    escaped = s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _safe_q(sql: str, params: tuple[Any, ...]) -> list[Any]:
    try:
        return q(sql, params)
    except Exception:
        return []


def deep_search(
    query: str,
    *,
    category: str = "",
    limit: int = DEFAULT_LIMIT,
    allowed_orgs: Optional[set[int]] = None,
) -> dict[str, Any]:
    """Run unified 360-degree CMDB search across all operational tables."""
    raw = (query or "").strip()[:MAX_QUERY_LEN]
    lim = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    fetch_lim = min(lim * 4, 400)
    cat = (category or "").strip().lower()
    if cat and cat not in CATEGORIES:
        cat = ""
    cats = (cat,) if cat else CATEGORIES

    results: dict[str, list[dict[str, Any]]] = {c: [] for c in CATEGORIES}
    if not raw:
        return {
            "query": "",
            "category": cat,
            "limit": lim,
            "total": 0,
            "counts": {c: 0 for c in CATEGORIES},
            "results": results,
        }

    pat = _like(raw)
    macs = _mac_variants(raw)
    hex_clean = re.sub(r"[^0-9a-fA-F]", "", raw).lower()
    hex_pat = _like(hex_clean) if len(hex_clean) >= 6 else pat
    port_num = _parse_int_target(raw, _PORT_PREFIX_RE, 1, 65535)
    vlan_num = _parse_int_target(raw, _VLAN_PREFIX_RE, 1, 4094)
    id_num = int(raw) if raw.isdigit() else -1

    # 1. Assets & hardware
    if "assets" in cats and _has_table("assets"):
        rows = _safe_q(
            """SELECT a.id, a.name, a.type, a.vendor, a.model, a.os_version, a.serial,
                      a.ip, a.site, a.owner_group, a.status, a.org_id
               FROM assets a
               WHERE a.name LIKE ? ESCAPE '\\' OR a.ip LIKE ? ESCAPE '\\' OR a.serial LIKE ? ESCAPE '\\'
                  OR a.vendor LIKE ? ESCAPE '\\' OR a.model LIKE ? ESCAPE '\\'
                  OR a.os_version LIKE ? ESCAPE '\\' OR a.site LIKE ? ESCAPE '\\'
                  OR a.owner_group LIKE ? ESCAPE '\\' OR a.type LIKE ? ESCAPE '\\'
               ORDER BY a.name LIMIT ?""",
            (pat, pat, pat, pat, pat, pat, pat, pat, pat, fetch_lim),
        )
        results["assets"] = [
            {
                "id": r["id"],
                "name": r["name"] or "",
                "type": r["type"] or "",
                "vendor": r["vendor"] or "",
                "model": r["model"] or "",
                "os_version": r["os_version"] or "",
                "serial": r["serial"] or "",
                "ip": r["ip"] or "",
                "site": r["site"] or "",
                "owner_group": r["owner_group"] or "",
                "status": r["status"] or "",
                "href": f"/assets/{r['id']}",
            }
            for r in rows
            if _org_ok(r, allowed_orgs)
        ][:lim]

    # 2. MACs & IP leases
    if "macs" in cats:
        mac_hits: list[dict[str, Any]] = []
        if _has_table("agent_nics"):
            if macs:
                m0, m1, m2, m3 = (_like(x) for x in macs)
                rows = _safe_q(
                    """SELECT n.asset_id, a.name AS asset_name, n.iface, n.mac, n.cidrs_json, n.state, n.org_id
                       FROM agent_nics n LEFT JOIN assets a ON a.id = n.asset_id
                       WHERE LOWER(n.mac) LIKE ? ESCAPE '\\' OR LOWER(n.mac) LIKE ? ESCAPE '\\'
                          OR LOWER(n.mac) LIKE ? ESCAPE '\\' OR LOWER(n.mac) LIKE ? ESCAPE '\\'
                       ORDER BY a.name, n.iface LIMIT ?""",
                    (m0, m1, m2, m3, fetch_lim),
                )
            else:
                rows = _safe_q(
                    """SELECT n.asset_id, a.name AS asset_name, n.iface, n.mac, n.cidrs_json, n.state, n.org_id
                       FROM agent_nics n LEFT JOIN assets a ON a.id = n.asset_id
                       WHERE n.mac LIKE ? ESCAPE '\\' OR n.cidrs_json LIKE ? ESCAPE '\\'
                          OR n.iface LIKE ? ESCAPE '\\' OR a.name LIKE ? ESCAPE '\\'
                       ORDER BY a.name, n.iface LIMIT ?""",
                    (pat, pat, pat, pat, fetch_lim),
                )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                mac_hits.append({
                    "source": "agent_nic",
                    "asset_id": r["asset_id"],
                    "asset_name": r["asset_name"] or "",
                    "mac": r["mac"] or "",
                    "ip_or_cidr": r["cidrs_json"] or "",
                    "iface": r["iface"] or "",
                    "state": r["state"] or "",
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/assets",
                })
        if len(mac_hits) < lim and _has_table("ipam_dhcp_leases"):
            if macs:
                m0, m1, m2, m3 = (_like(x) for x in macs)
                rows = _safe_q(
                    """SELECT ip, mac, hostname, state, source FROM ipam_dhcp_leases
                       WHERE LOWER(mac) LIKE ? ESCAPE '\\' OR LOWER(mac) LIKE ? ESCAPE '\\'
                          OR LOWER(mac) LIKE ? ESCAPE '\\' OR LOWER(mac) LIKE ? ESCAPE '\\'
                       ORDER BY ip LIMIT ?""",
                    (m0, m1, m2, m3, lim),
                )
            else:
                rows = _safe_q(
                    """SELECT ip, mac, hostname, state, source FROM ipam_dhcp_leases
                       WHERE mac LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR hostname LIKE ? ESCAPE '\\'
                       ORDER BY ip LIMIT ?""",
                    (pat, pat, pat, lim),
                )
            for r in rows:
                mac_hits.append({
                    "source": "dhcp_lease",
                    "asset_id": None,
                    "asset_name": r["hostname"] or "",
                    "mac": r["mac"] or "",
                    "ip_or_cidr": r["ip"] or "",
                    "iface": r["source"] or "",
                    "state": r["state"] or "",
                    "href": "/ipam",
                })
        results["macs"] = mac_hits[:lim]

    # 3. Installed packages
    if "packages" in cats and _has_table("asset_packages"):
        rows = _safe_q(
            """SELECT p.asset_id, a.name AS asset_name, a.ip, a.org_id, p.name, p.version, p.kind, p.last_seen
               FROM asset_packages p LEFT JOIN assets a ON a.id = p.asset_id
               WHERE p.name LIKE ? ESCAPE '\\' OR p.version LIKE ? ESCAPE '\\' OR p.kind LIKE ? ESCAPE '\\'
               ORDER BY p.name, a.name LIMIT ?""",
            (pat, pat, pat, fetch_lim),
        )
        results["packages"] = [
            {
                "asset_id": r["asset_id"],
                "asset_name": r["asset_name"] or "",
                "ip": r["ip"] or "",
                "name": r["name"] or "",
                "version": r["version"] or "",
                "kind": r["kind"] or "",
                "last_seen": r["last_seen"] or "",
                "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/assets",
            }
            for r in rows
            if _org_ok(r, allowed_orgs)
        ][:lim]

    # 4. CVEs & security findings
    if "cves" in cats:
        cve_hits: list[dict[str, Any]] = []
        if _has_table("asset_cves") and _has_table("cves"):
            rows = _safe_q(
                """SELECT ac.asset_id, a.name AS asset_name, a.org_id, ac.cve_id, ac.status,
                          c.severity, c.cvss, c.kev, c.summary
                   FROM asset_cves ac
                   LEFT JOIN cves c ON c.cve_id = ac.cve_id
                   LEFT JOIN assets a ON a.id = ac.asset_id
                   WHERE ac.cve_id LIKE ? ESCAPE '\\' OR c.summary LIKE ? ESCAPE '\\' OR a.name LIKE ? ESCAPE '\\'
                   ORDER BY COALESCE(c.kev,0) DESC, COALESCE(c.cvss,0) DESC, ac.cve_id LIMIT ?""",
                (pat, pat, pat, fetch_lim),
            )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                cve_hits.append({
                    "source": "cve",
                    "asset_id": r["asset_id"],
                    "asset_name": r["asset_name"] or "",
                    "cve_id": r["cve_id"] or "",
                    "severity": r["severity"] or "",
                    "cvss": r["cvss"],
                    "kev": bool(r["kev"]),
                    "status": r["status"] or "",
                    "summary": (r["summary"] or "")[:160],
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/cves",
                })
        if len(cve_hits) < lim and _has_table("findings"):
            rows = _safe_q(
                """SELECT f.id, f.asset_id, a.name AS asset_name, a.org_id, f.cve, f.ref, f.title, f.severity, f.status
                   FROM findings f LEFT JOIN assets a ON a.id = f.asset_id
                   WHERE f.cve LIKE ? ESCAPE '\\' OR f.ref LIKE ? ESCAPE '\\' OR f.title LIKE ? ESCAPE '\\'
                   ORDER BY f.id DESC LIMIT ?""",
                (pat, pat, pat, fetch_lim),
            )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                cve_hits.append({
                    "source": "finding",
                    "asset_id": r["asset_id"],
                    "asset_name": r["asset_name"] or "",
                    "cve_id": r["cve"] or r["ref"] or "",
                    "severity": r["severity"] or "",
                    "cvss": None,
                    "kev": False,
                    "status": r["status"] or "",
                    "summary": (r["title"] or "")[:160],
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/findings",
                })
        results["cves"] = cve_hits[:lim]

    # 5. TLS Certificates
    if "certs" in cats:
        cert_hits: list[dict[str, Any]] = []
        if _has_table("certs"):
            rows = _safe_q(
                """SELECT c.id, c.name, c.host, c.port, c.subject, c.sans, c.issuer, c.serial,
                          c.not_after, c.status, c.asset_id, c.org_id
                   FROM certs c
                   WHERE c.name LIKE ? ESCAPE '\\' OR c.host LIKE ? ESCAPE '\\' OR c.subject LIKE ? ESCAPE '\\'
                      OR c.sans LIKE ? ESCAPE '\\' OR c.issuer LIKE ? ESCAPE '\\'
                      OR REPLACE(LOWER(COALESCE(c.serial,'')),':','') LIKE ? ESCAPE '\\'
                   ORDER BY c.not_after LIMIT ?""",
                (pat, pat, pat, pat, pat, hex_pat, fetch_lim),
            )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                cert_hits.append({
                    "source": "inventory",
                    "id": r["id"],
                    "asset_id": r["asset_id"],
                    "name": r["name"] or r["host"] or "",
                    "subject": r["subject"] or "",
                    "sans": (r["sans"] or "")[:140],
                    "issuer": r["issuer"] or "",
                    "thumbprint_or_serial": r["serial"] or "",
                    "not_after": r["not_after"] or "",
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/certs",
                })
        if len(cert_hits) < lim and _has_table("agent_local_certs"):
            rows = _safe_q(
                """SELECT lc.asset_id, a.name AS asset_name, lc.org_id, lc.path, lc.subject,
                          lc.issuer, lc.sans_json, lc.sha256, lc.not_after
                   FROM agent_local_certs lc LEFT JOIN assets a ON a.id = lc.asset_id
                   WHERE lc.subject LIKE ? ESCAPE '\\' OR lc.sans_json LIKE ? ESCAPE '\\'
                      OR lc.issuer LIKE ? ESCAPE '\\' OR lc.path LIKE ? ESCAPE '\\'
                      OR LOWER(COALESCE(lc.sha256,'')) LIKE ? ESCAPE '\\'
                   ORDER BY lc.not_after LIMIT ?""",
                (pat, pat, pat, pat, hex_pat, fetch_lim),
            )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                cert_hits.append({
                    "source": "agent_local",
                    "id": None,
                    "asset_id": r["asset_id"],
                    "name": f"{r['asset_name'] or ''}:{r['path'] or ''}",
                    "subject": r["subject"] or "",
                    "sans": (r["sans_json"] or "")[:140],
                    "issuer": r["issuer"] or "",
                    "thumbprint_or_serial": (r["sha256"] or "")[:24],
                    "not_after": r["not_after"] or "",
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/certs",
                })
        results["certs"] = cert_hits[:lim]

    # 6. Listening Ports & Services
    if "ports" in cats:
        port_hits: list[dict[str, Any]] = []
        if _has_table("agent_listeners"):
            if port_num is not None:
                rows = _safe_q(
                    """SELECT l.asset_id, a.name AS asset_name, l.org_id, l.proto, l.bind_addr,
                              l.port, l.process_name, l.unit_name
                       FROM agent_listeners l LEFT JOIN assets a ON a.id = l.asset_id
                       WHERE l.port = ?
                       ORDER BY l.port, a.name LIMIT ?""",
                    (port_num, fetch_lim),
                )
            else:
                rows = _safe_q(
                    """SELECT l.asset_id, a.name AS asset_name, l.org_id, l.proto, l.bind_addr,
                              l.port, l.process_name, l.unit_name
                       FROM agent_listeners l LEFT JOIN assets a ON a.id = l.asset_id
                       WHERE l.process_name LIKE ? ESCAPE '\\' OR l.unit_name LIKE ? ESCAPE '\\'
                          OR l.bind_addr LIKE ? ESCAPE '\\' OR l.proto LIKE ? ESCAPE '\\'
                       ORDER BY l.port, a.name LIMIT ?""",
                    (pat, pat, pat, pat, fetch_lim),
                )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                port_hits.append({
                    "source": "agent_listener",
                    "asset_id": r["asset_id"],
                    "asset_name": r["asset_name"] or "",
                    "port": r["port"],
                    "proto": r["proto"] or "tcp",
                    "service": r["process_name"] or r["unit_name"] or "",
                    "detail": r["bind_addr"] or "",
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/assets",
                })
        if len(port_hits) < lim and _has_table("asset_ports"):
            if port_num is not None:
                rows = _safe_q(
                    """SELECT p.asset_id, a.name AS asset_name, a.org_id, p.port, p.proto,
                              p.service, p.product, p.version
                       FROM asset_ports p LEFT JOIN assets a ON a.id = p.asset_id
                       WHERE p.port = ?
                       ORDER BY p.port, a.name LIMIT ?""",
                    (port_num, fetch_lim),
                )
            else:
                rows = _safe_q(
                    """SELECT p.asset_id, a.name AS asset_name, a.org_id, p.port, p.proto,
                              p.service, p.product, p.version
                       FROM asset_ports p LEFT JOIN assets a ON a.id = p.asset_id
                       WHERE p.service LIKE ? ESCAPE '\\' OR p.product LIKE ? ESCAPE '\\' OR p.version LIKE ? ESCAPE '\\'
                       ORDER BY p.port, a.name LIMIT ?""",
                    (pat, pat, pat, fetch_lim),
                )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                port_hits.append({
                    "source": "scan_port",
                    "asset_id": r["asset_id"],
                    "asset_name": r["asset_name"] or "",
                    "port": r["port"],
                    "proto": r["proto"] or "tcp",
                    "service": r["service"] or "",
                    "detail": f"{r['product'] or ''} {r['version'] or ''}".strip(),
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/assets",
                })
        if len(port_hits) < lim and port_num is None and _has_table("asset_services"):
            rows = _safe_q(
                """SELECT s.asset_id, a.name AS asset_name, a.org_id, s.name, s.display, s.status
                   FROM asset_services s LEFT JOIN assets a ON a.id = s.asset_id
                   WHERE s.name LIKE ? ESCAPE '\\' OR s.display LIKE ? ESCAPE '\\'
                   ORDER BY s.name, a.name LIMIT ?""",
                (pat, pat, fetch_lim),
            )
            for r in rows:
                if not _org_ok(r, allowed_orgs):
                    continue
                port_hits.append({
                    "source": "service",
                    "asset_id": r["asset_id"],
                    "asset_name": r["asset_name"] or "",
                    "port": None,
                    "proto": "svc",
                    "service": r["name"] or "",
                    "detail": f"{r['display'] or ''} ({r['status'] or ''})".strip(),
                    "href": f"/assets/{r['asset_id']}" if r["asset_id"] else "/assets",
                })
        results["ports"] = port_hits[:lim]

    # 7. Subnets & VLANs
    if "subnets" in cats and _has_table("subnets"):
        if vlan_num is not None:
            rows = _safe_q(
                """SELECT s.id, s.site, s.vlan_id, s.vlan_name, s.cidr, s.gateway, s.description, s.org_id
                   FROM subnets s
                   WHERE s.vlan_id = ? OR s.cidr LIKE ? ESCAPE '\\' OR s.vlan_name LIKE ? ESCAPE '\\' OR s.description LIKE ? ESCAPE '\\'
                   ORDER BY s.site, s.vlan_id, s.cidr LIMIT ?""",
                (vlan_num, pat, pat, pat, fetch_lim),
            )
        else:
            rows = _safe_q(
                """SELECT s.id, s.site, s.vlan_id, s.vlan_name, s.cidr, s.gateway, s.description, s.org_id
                   FROM subnets s
                   WHERE s.cidr LIKE ? ESCAPE '\\' OR s.vlan_name LIKE ? ESCAPE '\\'
                      OR s.gateway LIKE ? ESCAPE '\\' OR s.site LIKE ? ESCAPE '\\' OR s.description LIKE ? ESCAPE '\\'
                   ORDER BY s.site, s.vlan_id, s.cidr LIMIT ?""",
                (pat, pat, pat, pat, pat, fetch_lim),
            )
        results["subnets"] = [
            {
                "id": r["id"],
                "site": r["site"] or "",
                "vlan_id": r["vlan_id"],
                "vlan_name": r["vlan_name"] or "",
                "cidr": r["cidr"] or "",
                "gateway": r["gateway"] or "",
                "description": r["description"] or "",
                "href": "/ipam",
            }
            for r in rows
            if _org_ok(r, allowed_orgs)
        ][:lim]

    # 8. Tickets
    if "tickets" in cats and _has_table("tickets"):
        rows = _safe_q(
            """SELECT t.id, t.title, t.status, t.priority, t.requester, t.assignee, t.created, t.org_id
               FROM tickets t
               WHERE t.id = ? OR t.title LIKE ? ESCAPE '\\' OR t.description LIKE ? ESCAPE '\\'
                  OR t.requester LIKE ? ESCAPE '\\' OR t.assignee LIKE ? ESCAPE '\\'
               ORDER BY t.id DESC LIMIT ?""",
            (id_num, pat, pat, pat, pat, fetch_lim),
        )
        results["tickets"] = [
            {
                "id": r["id"],
                "title": r["title"] or "",
                "status": r["status"] or "",
                "priority": r["priority"] or "",
                "requester": r["requester"] or "",
                "assignee": r["assignee"] or "",
                "created": r["created"] or "",
                "href": f"/tickets/{r['id']}",
            }
            for r in rows
            if _org_ok(r, allowed_orgs)
        ][:lim]

    # 9. Changes
    if "changes" in cats and _has_table("changes"):
        rows = _safe_q(
            """SELECT ch.id, ch.title, ch.change_type, ch.risk, ch.status, ch.requester, ch.start, ch.org_id
               FROM changes ch
               WHERE ch.id = ? OR ch.title LIKE ? ESCAPE '\\' OR ch.description LIKE ? ESCAPE '\\'
                  OR ch.requester LIKE ? ESCAPE '\\'
               ORDER BY ch.id DESC LIMIT ?""",
            (id_num, pat, pat, pat, fetch_lim),
        )
        results["changes"] = [
            {
                "id": r["id"],
                "title": r["title"] or "",
                "change_type": r["change_type"] or "",
                "risk": r["risk"] or "",
                "status": r["status"] or "",
                "requester": r["requester"] or "",
                "start": r["start"] or "",
                "href": f"/changes/{r['id']}",
            }
            for r in rows
            if _org_ok(r, allowed_orgs)
        ][:lim]

    # 10. Config backups (secret-redacted snippets)
    if "configs" in cats and _has_table("cfg_versions"):
        rows = _safe_q(
            """SELECT v.id, v.asset_id, a.name AS asset_name, a.org_id, v.ts, v.sha, v.source, v.note, v.body
               FROM cfg_versions v LEFT JOIN assets a ON a.id = v.asset_id
               WHERE v.sha LIKE ? ESCAPE '\\' OR v.note LIKE ? ESCAPE '\\' OR v.source LIKE ? ESCAPE '\\'
                  OR a.name LIKE ? ESCAPE '\\' OR v.body LIKE ? ESCAPE '\\'
               ORDER BY v.id DESC LIMIT ?""",
            (pat, pat, pat, pat, pat, fetch_lim),
        )
        results["configs"] = [
            {
                "id": r["id"],
                "asset_id": r["asset_id"],
                "asset_name": r["asset_name"] or "",
                "ts": r["ts"] or "",
                "sha": (r["sha"] or "")[:16],
                "source": r["source"] or "",
                "note": r["note"] or "",
                "snippet": _redact_config_snippet(r["body"] or "", raw),
                "href": f"/netcfg/{r['asset_id']}" if r["asset_id"] else "/netcfg",
            }
            for r in rows
            if _org_ok(r, allowed_orgs)
        ][:lim]

    counts = {c: len(results[c]) for c in CATEGORIES}
    return {
        "query": raw,
        "category": cat,
        "limit": lim,
        "total": sum(counts.values()),
        "counts": counts,
        "results": results,
    }


@router.get("/cmdb/search", response_class=HTMLResponse)
def page_cmdb_search(
    request: Request,
    q_text: str = "",
    q: str = "",
    category: str = "",
    limit: int = DEFAULT_LIMIT,
    u=Depends(user),
):
    query_val = (q or q_text or "").strip()
    allowed = _allowed_orgs_for_user(u)
    data = deep_search(query_val, category=category, limit=limit, allowed_orgs=allowed)
    return T.TemplateResponse(
        request,
        "cmdb_search.html",
        {
            "u": u,
            "query": data["query"],
            "category": data["category"],
            "limit": data["limit"],
            "total": data["total"],
            "counts": data["counts"],
            "results": data["results"],
            "categories": CATEGORIES,
            "category_labels": CATEGORY_LABELS,
        },
    )


@router.get("/api/v1/cmdb/search")
def api_cmdb_search(
    request: Request,
    q: str = "",
    category: str = "",
    limit: int = DEFAULT_LIMIT,
    org_id: Optional[int] = None,
):
    auth_hdr = (request.headers.get("authorization") or "").strip()
    allowed: Optional[set[int]] = None
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "assets:read")
        allowed_set = set(int(x) for x in (apiq.allowed_orgs(tok) or []))
        if not allowed_set:
            raise ApiError(403, "forbidden", "Token has no organization access")
        if org_id is not None:
            if int(org_id) not in allowed_set and 0 not in allowed_set:
                raise ApiError(403, "forbidden", "Organization not permitted for this token")
            allowed = {int(org_id)}
        else:
            allowed = None if 0 in allowed_set else allowed_set
    elif request.cookies:
        u = user(request)
        if not u:
            raise ApiError(401, "unauthorized", "Authentication required")
        allowed = _allowed_orgs_for_user(u)
        if org_id is not None and allowed is not None and int(org_id) not in allowed:
            raise ApiError(403, "forbidden", "Organization not permitted")
        if org_id is not None:
            allowed = {int(org_id)}
    else:
        apiq.authenticate(request, "assets:read")

    data = deep_search(q, category=category, limit=limit, allowed_orgs=allowed)
    return Response(json.dumps(data), media_type="application/json")
