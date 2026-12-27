"""End-to-End Application Path Tracing & SPOF Change Impact.

Offline simulation engine over cached MMIT data:
  DNS -> Perimeter Router/Firewall (DNAT + security policy + HA) -> Load Balancer VIP/Pool
  -> Target Host Network/Routes -> Host Firewall -> Listening Socket.

Integrates with Service Dependency Map & Change Management blast-radius to flag
Single Points of Failure (High Outage Risk) vs. High-Availability hops (Reduced Redundancy),
provides SSP/ATO CSV & offline SVG exports, and exposes tenant-scoped /api/v1 parity.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any, Optional
from xml.sax.saxutils import escape as _xml_esc

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from ..db import ex, now, q
from ..main import audit, render, require, user
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Network", "Server", "ISSO", "Admin", "Auditor", "PM", "Help Desk")
WRITE_ROLES = ("Network", "Server", "ISSO", "Admin")

VALID_PROTOCOLS = ("tcp", "udp", "icmp")
HA_REDUNDANCIES = frozenset(("ha_active_standby", "ha_active_active", "pool_multi"))
SPOF_REDUNDANCIES = frozenset(("spof", "pool_single"))
HEALTHY_MEMBER_STATES = frozenset(("up", "healthy", "enabled", "active", "online"))

STAGE_LABELS = {
    "dns": "DNS Resolution",
    "router": "Router",
    "firewall": "Perimeter Firewall",
    "load_balancer": "Load Balancer VIP",
    "host_network": "Target Host Network",
    "host_firewall": "Host Firewall",
    "listener": "Application Listener",
}

REDUNDANCY_LABELS = {
    "spof": "Single Point of Failure",
    "pool_single": "Single Pool Member (SPOF)",
    "ha_active_standby": "HA Active-Standby",
    "ha_active_active": "HA Active-Active",
    "pool_multi": "Multi-Member Pool (HA)",
    "unknown": "Unknown Redundancy",
}

WELL_KNOWN_PORTS = {
    "http": ("tcp", 80),
    "https": ("tcp", 443),
    "ssh": ("tcp", 22),
    "dns": ("udp", 53),
    "smtp": ("tcp", 25),
    "ldaps": ("tcp", 636),
    "ldap": ("tcp", 389),
    "rdp": ("tcp", 3389),
    "sql": ("tcp", 1433),
    "mssql": ("tcp", 1433),
    "postgres": ("tcp", 5432),
    "mysql": ("tcp", 3306),
    "ntp": ("udp", 123),
    "snmp": ("udp", 161),
    "syslog": ("udp", 514),
    "ftp": ("tcp", 21),
    "telnet": ("tcp", 23),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS path_traces(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL DEFAULT 0,
  name TEXT DEFAULT '',
  source_cidr TEXT NOT NULL,
  dest_fqdn TEXT DEFAULT '',
  dest_ip TEXT DEFAULT '',
  dest_port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp',
  status TEXT NOT NULL DEFAULT 'unknown',
  spof_count INTEGER NOT NULL DEFAULT 0,
  has_ha INTEGER NOT NULL DEFAULT 0,
  summary_json TEXT DEFAULT '{}',
  created_by TEXT DEFAULT '',
  created_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_pathtrace_org ON path_traces(org_id);

CREATE TABLE IF NOT EXISTS path_trace_hops(
  id INTEGER PRIMARY KEY,
  trace_id INTEGER NOT NULL,
  hop_order INTEGER NOT NULL,
  stage TEXT NOT NULL,
  asset_id INTEGER,
  device_name TEXT DEFAULT '',
  input_tuple TEXT DEFAULT '',
  translated_tuple TEXT DEFAULT '',
  verdict TEXT NOT NULL DEFAULT 'unknown',
  matched_rule TEXT DEFAULT '',
  redundancy TEXT NOT NULL DEFAULT 'unknown',
  evidence_json TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ix_pathtrace_hops_tid ON path_trace_hops(trace_id, hop_order);
CREATE INDEX IF NOT EXISTS ix_pathtrace_hops_asset ON path_trace_hops(asset_id);

CREATE TABLE IF NOT EXISTS pathtrace_dns_records(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL DEFAULT 0,
  fqdn TEXT NOT NULL,
  record_type TEXT NOT NULL DEFAULT 'A',
  value TEXT NOT NULL,
  provider TEXT DEFAULT 'internal',
  created_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_pt_dns_org_fqdn ON pathtrace_dns_records(org_id, fqdn);

CREATE TABLE IF NOT EXISTS pathtrace_nat_rules(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL DEFAULT 0,
  asset_id INTEGER,
  rule_name TEXT NOT NULL,
  orig_dst TEXT NOT NULL,
  orig_port TEXT DEFAULT 'any',
  trans_dst TEXT NOT NULL,
  trans_port TEXT DEFAULT '',
  protocol TEXT DEFAULT 'any',
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_pt_nat_org ON pathtrace_nat_rules(org_id);

CREATE TABLE IF NOT EXISTS pathtrace_lb_vips(
  id INTEGER PRIMARY KEY,
  org_id INTEGER NOT NULL DEFAULT 0,
  asset_id INTEGER,
  vip_name TEXT NOT NULL,
  vip_ip TEXT NOT NULL,
  vip_port INTEGER NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp',
  pool_name TEXT DEFAULT '',
  members_json TEXT DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS ix_pt_lb_org_vip ON pathtrace_lb_vips(org_id, vip_ip, vip_port);
"""


# ---------------------------------------------------------------- Helpers
def _table_exists(name: str) -> bool:
    row = q(
        "SELECT 1 AS ok FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
        one=True,
    )
    return bool(row)


def _table_columns(name: str) -> set[str]:
    if not _table_exists(name):
        return set()
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
        return set()
    rows = q(f"PRAGMA table_info({name})")
    return {str(r.get("name") or "") for r in rows}


def _can_write(u) -> bool:
    if not u:
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    role = (u.get("role") or "").strip().lower()
    groups = {g.strip() for g in (u.get("groups") or "").split(",") if g.strip()}
    if role in ("customer", "readonly", "viewer") or "Customer" in groups:
        return False
    try:
        mems = q("SELECT role FROM org_members WHERE username=?", (u["username"],))
        if mems and all((m.get("role") or "").lower() in ("readonly", "viewer") for m in mems):
            return False
    except Exception:
        pass
    return bool(groups & set(WRITE_ROLES)) or role == "admin"


def _user_scope(u) -> tuple[Optional[int], Optional[set[int]]]:
    """Return (primary_org_id, allowed_orgs) for a web user. (None, None) = platform admin."""
    if not u:
        return None, set()
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return None, None
    sc = ten.scope_for_user(u["username"])
    if sc is None:
        return None, None
    allowed = {int(x) for x in (sc.get("allowed") or set())}
    primary = min(allowed) if allowed else None
    return primary, allowed


def _allowed_set(tok) -> set[int]:
    return {int(i) for i in (tok.get("allowed") or [])}


def _org_clause(col: str, org_id: Optional[int], allowed_orgs: Optional[set[int]]) -> tuple[str, list[Any]]:
    if allowed_orgs is not None:
        if not allowed_orgs:
            return "1=0", []
        ids = sorted(int(x) for x in allowed_orgs)
        marks = ",".join("?" for _ in ids)
        return f"{col} IN ({marks})", ids
    if org_id is not None:
        return f"{col}=?", [int(org_id)]
    return "1=1", []


_ZERO_IPV4 = str(ipaddress.IPv4Address(0))


def _org_scope(org_id: Optional[int], allowed_orgs: Optional[set[int]]) -> tuple[str, Any]:
    if allowed_orgs is not None:
        return "in", json.dumps(sorted(int(x) for x in allowed_orgs))
    if org_id is not None:
        return "eq", int(org_id)
    return "all", None


def _parse_net(val: str):
    s = (val or "").strip()
    if not s or s.lower() in ("any", "all", "*", "0.0.0.0/0", "::/0"):
        return None
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def _ip_matches_expr(ip_or_cidr: str, expr: Any) -> bool:
    """Match an IP/CIDR against a firewall rule address expression (list or string)."""
    if expr is None:
        return True
    if isinstance(expr, (list, tuple, set)):
        if not expr:
            return True
        return any(_ip_matches_expr(ip_or_cidr, item) for item in expr)
    s = str(expr).strip()
    if not s or s.lower() in ("any", "all", "*", "0.0.0.0/0", "::/0", "internet", "external"):
        return True
    # Range a.b.c.d-e.f.g.h
    if "-" in s and "/" not in s:
        a_s, _, b_s = s.partition("-")
        try:
            a_ip = ipaddress.ip_address(a_s.strip())
            b_ip = ipaddress.ip_address(b_s.strip())
            t_net = _parse_net(ip_or_cidr)
            if t_net is None:
                return True
            return a_ip <= t_net.network_address and t_net.broadcast_address <= b_ip
        except ValueError:
            pass
    t_net = _parse_net(ip_or_cidr)
    r_net = _parse_net(s)
    if t_net is None or r_net is None:
        return s.lower() == (ip_or_cidr or "").strip().lower()
    if t_net.version != r_net.version:
        return False
    return t_net.overlaps(r_net)


def _port_matches_expr(protocol: str, port: int, expr: Any) -> bool:
    """Match (protocol, port) against firewall service/port expressions."""
    if expr is None:
        return True
    if isinstance(expr, (list, tuple, set)):
        if not expr:
            return True
        return any(_port_matches_expr(protocol, port, item) for item in expr)
    s = str(expr).strip().lower()
    if not s or s in ("any", "all", "*", "application-default", "any/any"):
        return True
    proto = (protocol or "tcp").strip().lower()
    if s in WELL_KNOWN_PORTS:
        wp_proto, wp_port = WELL_KNOWN_PORTS[s]
        return wp_proto == proto and wp_port == int(port)
    # Format: tcp/443, tcp/8000-8080, 443, 8000-8080, tcp_443, service-https
    for wk, (wp_proto, wp_port) in WELL_KNOWN_PORTS.items():
        if s.endswith(f"-{wk}") or s.endswith(f"_{wk}") or s == f"svc-{wk}":
            if wp_proto == proto and wp_port == int(port):
                return True
    r_proto = None
    port_part = s
    if "/" in s:
        p0, _, p1 = s.partition("/")
        if p0 in ("tcp", "udp", "icmp"):
            r_proto = p0
            port_part = p1
    elif "_" in s:
        p0, _, p1 = s.partition("_")
        if p0 in ("tcp", "udp", "icmp"):
            r_proto = p0
            port_part = p1
    if r_proto and r_proto != proto:
        return False
    if port_part in ("any", "*", "all", ""):
        return True
    for piece in port_part.split(","):
        piece = piece.strip()
        if "-" in piece:
            lo_s, _, hi_s = piece.partition("-")
            if lo_s.isdigit() and hi_s.isdigit():
                if int(lo_s) <= int(port) <= int(hi_s):
                    return True
        elif piece.isdigit() and int(piece) == int(port):
            return True
    return False


def _normalize_action(action: str) -> str:
    a = (action or "").strip().lower()
    if a in ("allow", "permit", "accept", "pass", "fasttrack"):
        return "allow"
    if a in ("deny", "drop", "reject", "block", "reset-client", "reset-server", "reset-both", "tarpit"):
        return "deny"
    return "unknown"


def _detect_asset_ha(asset_row: dict, org_assets: list[dict]) -> str:
    """Detect HA posture from asset metadata (tags, notes, model, cluster naming)."""
    blob = " ".join(
        str(asset_row.get(k) or "")
        for k in ("tags", "notes", "model", "name", "type", "role")
    ).lower()
    if any(k in blob for k in ("ha:active-active", "active-active", "active_active")):
        return "ha_active_active"
    if any(
        k in blob
        for k in (
            "ha:active-standby",
            "active-standby",
            "active_standby",
            "ha-pair",
            "ha_pair",
            "ha_peer",
            "ha-peer",
            "cluster",
            "vrrp",
            "hsrp",
            "carp",
            "failover",
        )
    ):
        return "ha_active_standby"
    # Check if tags share an explicit ha-group:<name> with another asset in same org
    m = re.search(r"ha[-_]?group[:=]([a-z0-9._-]+)", blob)
    if m:
        grp = m.group(0)
        peers = [
            a for a in org_assets
            if int(a["id"]) != int(asset_row["id"])
            and grp in (str(a.get("tags") or "") + " " + str(a.get("notes") or "")).lower()
        ]
        if peers:
            return "ha_active_standby"
    return "spof"


def _csv_safe(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


# ---------------------------------------------------------------- Offline Solver
def _resolve_dns(fqdn: str, org_id: Optional[int], allowed_orgs: Optional[set[int]]) -> tuple[Optional[str], list[dict]]:
    """Resolve FQDN against cached pathtrace_dns_records (handles CNAME chaining)."""
    mode, oparam = _org_scope(org_id, allowed_orgs)
    cur = (fqdn or "").strip().lower().rstrip(".")
    visited = set()
    chain = []
    for _ in range(6):
        if not cur or cur in visited:
            break
        visited.add(cur)
        if mode == "in":
            rows = q(
                "SELECT * FROM pathtrace_dns_records WHERE org_id IN (SELECT value FROM json_each(?)) AND LOWER(RTRIM(fqdn, '.'))=? ORDER BY id",
                (oparam, cur),
            )
        elif mode == "eq":
            rows = q(
                "SELECT * FROM pathtrace_dns_records WHERE org_id=? AND LOWER(RTRIM(fqdn, '.'))=? ORDER BY id",
                (oparam, cur),
            )
        else:
            rows = q(
                "SELECT * FROM pathtrace_dns_records WHERE LOWER(RTRIM(fqdn, '.'))=? ORDER BY id",
                (cur,),
            )
        if not rows:
            break
        a_recs = [r for r in rows if (r.get("record_type") or "A").upper() in ("A", "AAAA")]
        if a_recs:
            chain.extend(a_recs)
            return str(a_recs[0]["value"]).strip(), chain
        cnames = [r for r in rows if (r.get("record_type") or "").upper() == "CNAME"]
        if cnames:
            chain.append(cnames[0])
            cur = str(cnames[0]["value"]).strip().lower().rstrip(".")
        else:
            break
    return None, chain


def _match_nat(
    dst_ip: str,
    dst_port: int,
    protocol: str,
    org_id: Optional[int],
    allowed_orgs: Optional[set[int]],
) -> Optional[dict]:
    mode, oparam = _org_scope(org_id, allowed_orgs)
    if mode == "in":
        rows = q("SELECT * FROM pathtrace_nat_rules WHERE org_id IN (SELECT value FROM json_each(?)) AND COALESCE(enabled,1)=1 ORDER BY id", (oparam,))
    elif mode == "eq":
        rows = q("SELECT * FROM pathtrace_nat_rules WHERE org_id=? AND COALESCE(enabled,1)=1 ORDER BY id", (oparam,))
    else:
        rows = q("SELECT * FROM pathtrace_nat_rules WHERE COALESCE(enabled,1)=1 ORDER BY id")
    proto = (protocol or "tcp").strip().lower()
    for r in rows:
        r_proto = (r.get("protocol") or "any").strip().lower()
        if r_proto not in ("any", "*", "") and r_proto != proto:
            continue
        if not _ip_matches_expr(dst_ip, r.get("orig_dst")):
            continue
        if not _port_matches_expr(proto, dst_port, r.get("orig_port") or "any"):
            continue
        return r
    return None


def _eval_firewall_assets(
    src_cidr: str,
    pre_nat_ip: str,
    pre_nat_port: int,
    post_nat_ip: str,
    post_nat_port: int,
    protocol: str,
    nat_rule: Optional[dict],
    org_assets: list[dict],
) -> list[dict]:
    """Evaluate perimeter firewall policies from latest fw_analyses for tenant assets."""
    hops = []
    if not org_assets:
        return hops
    assets_by_id = {int(a["id"]): a for a in org_assets}
    fw_rows = []
    if _table_exists("fw_analyses"):
        ids_json = json.dumps(sorted(assets_by_id.keys()))
        # Latest analysis per asset
        fw_rows = q(
            """SELECT f.* FROM fw_analyses f
                INNER JOIN (
                    SELECT asset_id, MAX(id) AS max_id
                    FROM fw_analyses
                    WHERE asset_id IN (SELECT value FROM json_each(?))
                    GROUP BY asset_id
                ) latest ON f.id = latest.max_id
                ORDER BY f.asset_id""",
            (ids_json,),
        )

    evaluated_assets = set()
    for fa in fw_rows:
        aid = int(fa["asset_id"])
        asset = assets_by_id.get(aid)
        if not asset:
            continue
        evaluated_assets.add(aid)
        addrs, groups, svcs = {}, {}, {}
        try:
            raw_blob = json.loads(fa.get("rules") or "[]")
        except Exception:
            raw_blob = []
        if isinstance(raw_blob, dict):
            rules = raw_blob.get("rules") or []
            addrs = raw_blob.get("addrs") or {}
            groups = raw_blob.get("groups") or {}
            svcs = raw_blob.get("svcs") or {}
        elif isinstance(raw_blob, list):
            rules = raw_blob
        else:
            rules = []
        from . import fwrules as _FW
        ha_state = _detect_asset_ha(asset, org_assets)
        matched = None
        for r in rules:
            if not isinstance(r, dict):
                continue
            if r.get("enabled") is False:
                continue
            src_raw = r.get("src", "any")
            src_expr = _FW._resolve(src_raw if isinstance(src_raw, list) else [src_raw], addrs, groups) if (addrs or groups) else src_raw
            if not _ip_matches_expr(src_cidr, src_expr):
                continue
            # Match against either pre-NAT or post-NAT destination (PAN-OS uses pre-NAT dst, FortiGate/Junos/pfSense vary)
            dst_raw = r.get("dst", "any")
            dst_expr = _FW._resolve(dst_raw if isinstance(dst_raw, list) else [dst_raw], addrs, groups) if (addrs or groups) else dst_raw
            dst_ok = _ip_matches_expr(pre_nat_ip, dst_expr) or _ip_matches_expr(post_nat_ip, dst_expr)
            if not dst_ok:
                continue
            svc_raw = r.get("svc", r.get("port", "any"))
            if (fa.get("fmt") or "").lower().startswith("pan") and isinstance(svc_raw, list) and all(str(s).lower() == "application-default" for s in svc_raw):
                svc_raw = r.get("app") or ["any"]
            svc_expr = _FW._resolve(svc_raw if isinstance(svc_raw, list) else [svc_raw], svcs, groups) if (svcs or groups) else svc_raw
            port_ok = _port_matches_expr(protocol, pre_nat_port, svc_expr) or _port_matches_expr(
                protocol, post_nat_port, svc_expr
            )
            if not port_ok:
                continue
            matched = r
            break

        if matched is not None:
            act = _normalize_action(str(matched.get("action") or "allow"))
            rname = str(matched.get("name") or "unnamed-rule")
            translated = ""
            if nat_rule and (nat_rule.get("asset_id") in (None, aid) or pre_nat_ip != post_nat_ip or pre_nat_port != post_nat_port):
                translated = f"{src_cidr} -> {post_nat_ip}:{post_nat_port}/{protocol}"
                rname = f"{nat_rule['rule_name']} + {rname}"
            hops.append({
                "stage": "firewall",
                "asset_id": aid,
                "device_name": asset.get("name") or f"Firewall #{aid}",
                "input_tuple": f"{src_cidr} -> {pre_nat_ip}:{pre_nat_port}/{protocol}",
                "translated_tuple": translated,
                "verdict": act if act in ("allow", "deny") else "unknown",
                "matched_rule": rname,
                "redundancy": ha_state,
                "evidence": {
                    "format": fa.get("fmt") or "",
                    "analysis_id": fa.get("id"),
                    "rule": matched,
                    "nat_rule": nat_rule["rule_name"] if nat_rule else None,
                    "vendor": asset.get("vendor") or "",
                },
            })
            if act == "deny":
                return hops

    # If NAT matched on a firewall asset that had no fw_analyses rows, still record the NAT hop
    if nat_rule and nat_rule.get("asset_id") and int(nat_rule["asset_id"]) not in evaluated_assets:
        aid = int(nat_rule["asset_id"])
        asset = assets_by_id.get(aid)
        if asset:
            hops.append({
                "stage": "firewall",
                "asset_id": aid,
                "device_name": asset.get("name") or f"Firewall #{aid}",
                "input_tuple": f"{src_cidr} -> {pre_nat_ip}:{pre_nat_port}/{protocol}",
                "translated_tuple": f"{src_cidr} -> {post_nat_ip}:{post_nat_port}/{protocol}",
                "verdict": "nat",
                "matched_rule": nat_rule["rule_name"],
                "redundancy": _detect_asset_ha(asset, org_assets),
                "evidence": {"nat_rule": nat_rule},
            })
    elif nat_rule and not hops:
        hops.append({
            "stage": "firewall",
            "asset_id": nat_rule.get("asset_id"),
            "device_name": "Perimeter NAT Gateway",
            "input_tuple": f"{src_cidr} -> {pre_nat_ip}:{pre_nat_port}/{protocol}",
            "translated_tuple": f"{src_cidr} -> {post_nat_ip}:{post_nat_port}/{protocol}",
            "verdict": "nat",
            "matched_rule": nat_rule["rule_name"],
            "redundancy": "unknown",
            "evidence": {"nat_rule": nat_rule},
        })

    return hops


def _eval_load_balancer(
    dst_ip: str,
    dst_port: int,
    protocol: str,
    org_id: Optional[int],
    allowed_orgs: Optional[set[int]],
    org_assets: list[dict],
) -> tuple[Optional[dict], list[dict]]:
    """Match F5 BIG-IP / LB VIP and inspect healthy pool members."""
    mode, oparam = _org_scope(org_id, allowed_orgs)
    proto_l = (protocol or "tcp").lower()
    if mode == "in":
        vip = q(
            """SELECT * FROM pathtrace_lb_vips
               WHERE org_id IN (SELECT value FROM json_each(?)) AND COALESCE(enabled,1)=1
                 AND vip_ip=? AND vip_port=? AND LOWER(protocol)=?
               ORDER BY id LIMIT 1""",
            (oparam, dst_ip, int(dst_port), proto_l),
            one=True,
        )
    elif mode == "eq":
        vip = q(
            """SELECT * FROM pathtrace_lb_vips
               WHERE org_id=? AND COALESCE(enabled,1)=1
                 AND vip_ip=? AND vip_port=? AND LOWER(protocol)=?
               ORDER BY id LIMIT 1""",
            (oparam, dst_ip, int(dst_port), proto_l),
            one=True,
        )
    else:
        vip = q(
            """SELECT * FROM pathtrace_lb_vips
               WHERE COALESCE(enabled,1)=1
                 AND vip_ip=? AND vip_port=? AND LOWER(protocol)=?
               ORDER BY id LIMIT 1""",
            (dst_ip, int(dst_port), proto_l),
            one=True,
        )
    if not vip:
        return None, []
    try:
        members = json.loads(vip.get("members_json") or "[]")
    except Exception:
        members = []
    if not isinstance(members, list):
        members = []
    healthy = [
        m for m in members
        if isinstance(m, dict) and str(m.get("status") or "up").strip().lower() in HEALTHY_MEMBER_STATES
    ]
    assets_by_id = {int(a["id"]): a for a in org_assets}
    lb_asset = assets_by_id.get(int(vip["asset_id"])) if vip.get("asset_id") else None
    dev_name = (lb_asset.get("name") if lb_asset else None) or vip.get("vip_name") or "Load Balancer"

    if len(healthy) >= 2:
        verdict = "forward"
        redundancy = "pool_multi"
    elif len(healthy) == 1:
        verdict = "forward"
        redundancy = "pool_single"
    else:
        verdict = "deny"
        redundancy = "spof"

    trans = ""
    if healthy:
        m0 = healthy[0]
        trans = f"{m0.get('ip')}:{m0.get('port', dst_port)}/{protocol} ({len(healthy)}/{len(members)} healthy)"

    hop = {
        "stage": "load_balancer",
        "asset_id": int(vip["asset_id"]) if vip.get("asset_id") else None,
        "device_name": dev_name,
        "input_tuple": f"{dst_ip}:{dst_port}/{protocol}",
        "translated_tuple": trans,
        "verdict": verdict,
        "matched_rule": f"VIP {vip['vip_name']} -> Pool {vip.get('pool_name') or 'default'} ({len(healthy)} healthy)",
        "redundancy": redundancy,
        "evidence": {
            "vip_id": vip["id"],
            "vip_name": vip["vip_name"],
            "pool_name": vip.get("pool_name") or "",
            "healthy_count": len(healthy),
            "total_members": len(members),
            "members": members,
        },
    }
    return hop, healthy


def _find_target_host(
    target_ip: str,
    target_asset_id: Optional[int],
    org_assets: list[dict],
    org_id: Optional[int],
    allowed_orgs: Optional[set[int]],
) -> tuple[Optional[dict], dict]:
    """Match target IP against assets.ip or B-92 agent_nics (graceful when absent)."""
    assets_by_id = {int(a["id"]): a for a in org_assets}
    nic_evidence: dict[str, Any] = {}

    if target_asset_id and int(target_asset_id) in assets_by_id:
        host = assets_by_id[int(target_asset_id)]
    else:
        host = next((a for a in org_assets if (a.get("ip") or "").strip() == target_ip), None)

    # Check B-92 agent_nics if present
    if _table_exists("agent_nics"):
        cols = _table_columns("agent_nics")
        ip_col = next((c for c in ("ip", "ip_addr", "ipv4", "address", "cidr") if c in cols), None)
        if ip_col and "asset_id" in cols:
            _NIC_SQL = {
                ("ip", "all"): "SELECT * FROM agent_nics WHERE (ip=? OR ip LIKE ?) LIMIT 5",
                ("ip", "eq"): "SELECT * FROM agent_nics WHERE org_id=? AND (ip=? OR ip LIKE ?) LIMIT 5",
                ("ip", "in"): "SELECT * FROM agent_nics WHERE org_id IN (SELECT value FROM json_each(?)) AND (ip=? OR ip LIKE ?) LIMIT 5",
                ("ip_addr", "all"): "SELECT * FROM agent_nics WHERE (ip_addr=? OR ip_addr LIKE ?) LIMIT 5",
                ("ip_addr", "eq"): "SELECT * FROM agent_nics WHERE org_id=? AND (ip_addr=? OR ip_addr LIKE ?) LIMIT 5",
                ("ip_addr", "in"): "SELECT * FROM agent_nics WHERE org_id IN (SELECT value FROM json_each(?)) AND (ip_addr=? OR ip_addr LIKE ?) LIMIT 5",
                ("ipv4", "all"): "SELECT * FROM agent_nics WHERE (ipv4=? OR ipv4 LIKE ?) LIMIT 5",
                ("ipv4", "eq"): "SELECT * FROM agent_nics WHERE org_id=? AND (ipv4=? OR ipv4 LIKE ?) LIMIT 5",
                ("ipv4", "in"): "SELECT * FROM agent_nics WHERE org_id IN (SELECT value FROM json_each(?)) AND (ipv4=? OR ipv4 LIKE ?) LIMIT 5",
                ("address", "all"): "SELECT * FROM agent_nics WHERE (address=? OR address LIKE ?) LIMIT 5",
                ("address", "eq"): "SELECT * FROM agent_nics WHERE org_id=? AND (address=? OR address LIKE ?) LIMIT 5",
                ("address", "in"): "SELECT * FROM agent_nics WHERE org_id IN (SELECT value FROM json_each(?)) AND (address=? OR address LIKE ?) LIMIT 5",
                ("cidr", "all"): "SELECT * FROM agent_nics WHERE (cidr=? OR cidr LIKE ?) LIMIT 5",
                ("cidr", "eq"): "SELECT * FROM agent_nics WHERE org_id=? AND (cidr=? OR cidr LIKE ?) LIMIT 5",
                ("cidr", "in"): "SELECT * FROM agent_nics WHERE org_id IN (SELECT value FROM json_each(?)) AND (cidr=? OR cidr LIKE ?) LIMIT 5",
            }
            nmode, noparam = _org_scope(org_id, allowed_orgs) if "org_id" in cols else ("all", None)
            nparams = (target_ip, f"{target_ip}/%") if nmode == "all" else (noparam, target_ip, f"{target_ip}/%")
            nic_rows = q(_NIC_SQL[(ip_col, nmode)], nparams)
            if nic_rows:
                nic_evidence["nic"] = dict(nic_rows[0])
                if host is None and nic_rows[0].get("asset_id") is not None:
                    host = assets_by_id.get(int(nic_rows[0]["asset_id"]))

    # Attach route snapshot if B-92 agent_routes exists
    if host and _table_exists("agent_routes"):
        rcols = _table_columns("agent_routes")
        if "asset_id" in rcols:
            r_rows = q("SELECT * FROM agent_routes WHERE asset_id=? LIMIT 5", (int(host["id"]),))
            if r_rows:
                nic_evidence["routes_count"] = len(r_rows)

    return host, nic_evidence


def _eval_host_firewall(
    host_asset: dict,
    src_cidr: str,
    target_port: int,
    protocol: str,
) -> Optional[dict]:
    """Check B-91 host_fw_rules / host_fw_hosts when tables are present."""
    if not _table_exists("host_fw_rules"):
        return None
    cols = _table_columns("host_fw_rules")
    if "asset_id" not in cols:
        return None
    rules = q("SELECT * FROM host_fw_rules WHERE asset_id=? ORDER BY id", (int(host_asset["id"]),))
    if not rules:
        return None
    mode = "observe"
    if _table_exists("host_fw_hosts"):
        hcols = _table_columns("host_fw_hosts")
        if "asset_id" in hcols:
            hrow = q("SELECT * FROM host_fw_hosts WHERE asset_id=? LIMIT 1", (int(host_asset["id"]),), one=True)
            if hrow:
                mode = str(hrow.get("mode") or "observe")

    proto = (protocol or "tcp").lower()
    for r in rules:
        direction = str(r.get("direction") or "inbound").lower()
        if direction not in ("inbound", "in", "input"):
            continue
        r_proto = str(r.get("proto") or r.get("protocol") or "any").lower()
        if r_proto not in ("any", "*", "") and r_proto != proto:
            continue
        if not _ip_matches_expr(src_cidr, r.get("remote_cidr") or r.get("src_cidr") or "any"):
            continue
        if not _port_matches_expr(proto, target_port, r.get("port") or r.get("dst_port") or "any"):
            continue
        act = _normalize_action(str(r.get("action") or "allow"))
        return {
            "stage": "host_firewall",
            "asset_id": int(host_asset["id"]),
            "device_name": f"{host_asset.get('name') or 'Host'} (Host Firewall)",
            "input_tuple": f"{src_cidr} -> :{target_port}/{proto}",
            "translated_tuple": "",
            "verdict": act if act in ("allow", "deny") else "unknown",
            "matched_rule": str(r.get("name") or r.get("comment") or f"host-fw-{r.get('id')}"),
            "redundancy": "unknown",
            "evidence": {"mode": mode, "rule_id": r.get("id")},
        }
    return None


def _eval_host_listener(
    host_asset: dict,
    target_ip: str,
    target_port: int,
    protocol: str,
    org_id: Optional[int],
    allowed_orgs: Optional[set[int]],
    via_multi_pool: bool,
) -> Optional[dict]:
    """Confirm listening socket from B-92 agent_listeners or asset_ports (graceful when absent)."""
    proto = (protocol or "tcp").lower()
    aid = int(host_asset["id"])
    redundancy = "pool_multi" if via_multi_pool else "unknown"

    # Prefer B-92 agent_listeners
    if _table_exists("agent_listeners"):
        cols = _table_columns("agent_listeners")
        if "asset_id" in cols and "port" in cols:
            lmode, loparam = _org_scope(org_id, allowed_orgs) if "org_id" in cols else ("all", None)
            if lmode == "in":
                rows = q("SELECT * FROM agent_listeners WHERE org_id IN (SELECT value FROM json_each(?)) AND asset_id=? ORDER BY id", (loparam, aid))
            elif lmode == "eq":
                rows = q("SELECT * FROM agent_listeners WHERE org_id=? AND asset_id=? ORDER BY id", (loparam, aid))
            else:
                rows = q("SELECT * FROM agent_listeners WHERE asset_id=? ORDER BY id", (aid,))
            if rows:
                for r in rows:
                    r_proto = str(r.get("proto") or "tcp").lower()
                    if r_proto != proto:
                        continue
                    if int(r.get("port") or 0) != int(target_port):
                        continue
                    state = str(r.get("state") or "LISTEN").upper()
                    if state not in ("LISTEN", "LISTENING", "UNCONN", "OPEN"):
                        continue
                    bind = str(r.get("bind_addr") or _ZERO_IPV4).strip()
                    if bind not in (_ZERO_IPV4, "::", "*", "", target_ip):
                        continue
                    proc = str(r.get("process_name") or "").strip()
                    unit = str(r.get("unit_name") or "").strip()
                    rule_desc = proc or f"{proto}/{target_port}"
                    if unit:
                        rule_desc = f"{rule_desc} ({unit})"
                    return {
                        "stage": "listener",
                        "asset_id": aid,
                        "device_name": host_asset.get("name") or f"Host #{aid}",
                        "input_tuple": f"{target_ip}:{target_port}/{proto}",
                        "translated_tuple": "",
                        "verdict": "listening",
                        "matched_rule": f"{rule_desc} on {bind}:{target_port}",
                        "redundancy": redundancy,
                        "evidence": {
                            "source": "agent_listeners",
                            "bind_addr": bind,
                            "pid": r.get("pid"),
                            "process_name": proc,
                            "unit_name": unit,
                            "state": state,
                        },
                    }
                # Host has listener telemetry, but target port is not listening
                return {
                    "stage": "listener",
                    "asset_id": aid,
                    "device_name": host_asset.get("name") or f"Host #{aid}",
                    "input_tuple": f"{target_ip}:{target_port}/{proto}",
                    "translated_tuple": "",
                    "verdict": "not_listening",
                    "matched_rule": f"No active {proto.upper()}/{target_port} socket reported",
                    "redundancy": redundancy,
                    "evidence": {"source": "agent_listeners", "checked_listeners": len(rows)},
                }

    # Fallback: existing asset_ports table
    if _table_exists("asset_ports"):
        prows = q("SELECT * FROM asset_ports WHERE asset_id=?", (aid,))
        if prows:
            hit = next(
                (r for r in prows if int(r.get("port") or 0) == int(target_port) and str(r.get("proto") or "tcp").lower() == proto),
                None,
            )
            if hit:
                return {
                    "stage": "listener",
                    "asset_id": aid,
                    "device_name": host_asset.get("name") or f"Host #{aid}",
                    "input_tuple": f"{target_ip}:{target_port}/{proto}",
                    "translated_tuple": "",
                    "verdict": "listening",
                    "matched_rule": f"{hit.get('service') or proto}/{target_port}",
                    "redundancy": redundancy,
                    "evidence": {"source": "asset_ports", "port": target_port, "proto": proto},
                }
            return {
                "stage": "listener",
                "asset_id": aid,
                "device_name": host_asset.get("name") or f"Host #{aid}",
                "input_tuple": f"{target_ip}:{target_port}/{proto}",
                "translated_tuple": "",
                "verdict": "not_listening",
                "matched_rule": f"Port {proto.upper()}/{target_port} not in known asset ports",
                "redundancy": redundancy,
                "evidence": {"source": "asset_ports", "checked_ports": len(prows)},
            }

    return None


def run_trace(
    source_cidr: str,
    dest_port: int,
    protocol: str = "tcp",
    dest_fqdn: str = "",
    dest_ip: str = "",
    name: str = "",
    org_id: Optional[int] = None,
    allowed_orgs: Optional[set[int]] = None,
    save: bool = True,
    actor: str = "system",
) -> dict:
    """Run offline end-to-end application path trace against cached MMIT data."""
    src = (source_cidr or "").strip()
    if not src:
        raise ValueError("Source IP or CIDR is required.")
    if src.lower() not in ("any", "0.0.0.0/0", "::/0"):
        try:
            ipaddress.ip_network(src, strict=False)
        except ValueError:
            raise ValueError("Source must be a valid IPv4/IPv6 address or CIDR.")

    proto = (protocol or "tcp").strip().lower()
    if proto not in VALID_PROTOCOLS:
        raise ValueError(f"Protocol must be one of: {', '.join(VALID_PROTOCOLS)}")

    try:
        dport = int(dest_port)
    except (TypeError, ValueError):
        raise ValueError("Destination port must be an integer between 1 and 65535.")
    if dport < 1 or dport > 65535:
        raise ValueError("Destination port must be between 1 and 65535.")

    fqdn = (dest_fqdn or "").strip().lower().rstrip(".")
    dip = (dest_ip or "").strip()
    if not fqdn and not dip:
        raise ValueError("Provide a target hostname (FQDN) or destination IP address.")
    if dip:
        try:
            ipaddress.ip_address(dip)
        except ValueError:
            raise ValueError("Destination IP must be a valid IPv4 or IPv6 address.")

    # Resolve effective org scope
    eff_org = org_id
    if eff_org is None and allowed_orgs:
        eff_org = sorted(int(x) for x in allowed_orgs)[0]
    if eff_org is None:
        eff_org = 0

    amode, aoparam = _org_scope(org_id, allowed_orgs)
    if amode == "in":
        org_assets = q("SELECT * FROM assets WHERE COALESCE(demo,0)=0 AND org_id IN (SELECT value FROM json_each(?)) ORDER BY id", (aoparam,))
    elif amode == "eq":
        org_assets = q("SELECT * FROM assets WHERE COALESCE(demo,0)=0 AND org_id=? ORDER BY id", (aoparam,))
    else:
        org_assets = q("SELECT * FROM assets WHERE COALESCE(demo,0)=0 ORDER BY id")

    hops: list[dict] = []
    cur_ip = dip
    cur_port = dport
    halted = False
    denied = False

    # 1. DNS Hop
    if fqdn:
        resolved_ip, chain = _resolve_dns(fqdn, org_id=org_id, allowed_orgs=allowed_orgs)
        if resolved_ip:
            cur_ip = resolved_ip
            a_count = sum(1 for r in chain if (r.get("record_type") or "A").upper() in ("A", "AAAA"))
            hops.append({
                "stage": "dns",
                "asset_id": None,
                "device_name": f"DNS ({chain[0].get('provider') or 'internal'})",
                "input_tuple": f"{fqdn}:{dport}/{proto}",
                "translated_tuple": f"{cur_ip}:{dport}/{proto}",
                "verdict": "forward",
                "matched_rule": " -> ".join(f"{r.get('record_type','A')} {r['fqdn']}={r['value']}" for r in chain),
                "redundancy": "ha_active_active" if a_count >= 2 else "unknown",
                "evidence": {"records": [{"fqdn": r["fqdn"], "type": r["record_type"], "value": r["value"]} for r in chain]},
            })
        elif cur_ip:
            hops.append({
                "stage": "dns",
                "asset_id": None,
                "device_name": "DNS (fallback to explicit IP)",
                "input_tuple": f"{fqdn}:{dport}/{proto}",
                "translated_tuple": f"{cur_ip}:{dport}/{proto}",
                "verdict": "forward",
                "matched_rule": f"No cached DNS record; using explicit IP {cur_ip}",
                "redundancy": "unknown",
                "evidence": {"fallback_ip": cur_ip},
            })
        else:
            hops.append({
                "stage": "dns",
                "asset_id": None,
                "device_name": "DNS Resolver",
                "input_tuple": f"{fqdn}:{dport}/{proto}",
                "translated_tuple": "",
                "verdict": "unknown",
                "matched_rule": f"No cached DNS record found for {fqdn}",
                "redundancy": "unknown",
                "evidence": {"fqdn": fqdn},
            })
            halted = True

    # 2. Perimeter / Firewall Hops (DNAT + Security Policy)
    if not halted and cur_ip:
        nat_rule = _match_nat(cur_ip, cur_port, proto, org_id=org_id, allowed_orgs=allowed_orgs)
        post_ip = cur_ip
        post_port = cur_port
        if nat_rule:
            post_ip = str(nat_rule["trans_dst"]).strip()
            tp = str(nat_rule.get("trans_port") or "").strip()
            if tp.isdigit():
                post_port = int(tp)
        fw_hops = _eval_firewall_assets(
            src_cidr=src,
            pre_nat_ip=cur_ip,
            pre_nat_port=cur_port,
            post_nat_ip=post_ip,
            post_nat_port=post_port,
            protocol=proto,
            nat_rule=nat_rule,
            org_assets=org_assets,
        )
        for fh in fw_hops:
            hops.append(fh)
            if fh["verdict"] == "deny":
                denied = True
                halted = True
                break
        if not halted:
            cur_ip, cur_port = post_ip, post_port

    # 3. Load Balancer Hop (F5 BIG-IP VIP -> Pool -> Members)
    via_multi_pool = False
    target_asset_id = None
    if not halted and cur_ip:
        lb_hop, healthy_members = _eval_load_balancer(
            cur_ip, cur_port, proto, org_id=org_id, allowed_orgs=allowed_orgs, org_assets=org_assets
        )
        if lb_hop:
            hops.append(lb_hop)
            if lb_hop["verdict"] == "deny":
                denied = True
                halted = True
            else:
                via_multi_pool = lb_hop["redundancy"] == "pool_multi"
                if healthy_members:
                    m0 = healthy_members[0]
                    cur_ip = str(m0.get("ip") or cur_ip).strip()
                    if str(m0.get("port") or "").isdigit():
                        cur_port = int(m0["port"])
                    if m0.get("asset_id") is not None:
                        target_asset_id = int(m0["asset_id"])

    # 4. Target Host Network, Host Firewall, and Listener Hops
    if not halted and cur_ip:
        host_asset, nic_ev = _find_target_host(
            cur_ip, target_asset_id, org_assets, org_id=org_id, allowed_orgs=allowed_orgs
        )
        if host_asset:
            host_redundancy = "pool_multi" if via_multi_pool else _detect_asset_ha(host_asset, org_assets)
            hops.append({
                "stage": "host_network",
                "asset_id": int(host_asset["id"]),
                "device_name": host_asset.get("name") or f"Host #{host_asset['id']}",
                "input_tuple": f"{src} -> {cur_ip}:{cur_port}/{proto}",
                "translated_tuple": "",
                "verdict": "forward",
                "matched_rule": f"Host interface matched ({cur_ip})",
                "redundancy": host_redundancy,
                "evidence": {"host_ip": cur_ip, **nic_ev},
            })
            hfw_hop = _eval_host_firewall(host_asset, src, cur_port, proto)
            if hfw_hop:
                hops.append(hfw_hop)
                if hfw_hop["verdict"] == "deny":
                    denied = True
                    halted = True
            if not halted:
                list_hop = _eval_host_listener(
                    host_asset, cur_ip, cur_port, proto,
                    org_id=org_id, allowed_orgs=allowed_orgs, via_multi_pool=via_multi_pool,
                )
                if list_hop:
                    hops.append(list_hop)

    # Compute status, SPOF count, HA presence
    spof_hops = [h for h in hops if h["redundancy"] in SPOF_REDUNDANCIES]
    ha_hops = [h for h in hops if h["redundancy"] in HA_REDUNDANCIES]
    spof_count = len(spof_hops)
    has_ha = bool(ha_hops)

    verdicts = [h["verdict"] for h in hops]
    if denied or "deny" in verdicts:
        status = "deny"
    elif "not_listening" in verdicts:
        status = "partial"
    elif "listening" in verdicts:
        status = "allow"
    elif "allow" in verdicts:
        status = "allow"
    elif any(v in ("forward", "nat") for v in verdicts):
        status = "partial"
    else:
        status = "unknown"

    trace_name = (name or "").strip()[:120] or f"{src} -> {fqdn or dip}:{dport}/{proto.upper()}"
    summary = {
        "status": status,
        "hop_count": len(hops),
        "spof_count": spof_count,
        "has_ha": has_ha,
        "spof_devices": [h["device_name"] for h in spof_hops],
        "ha_devices": [h["device_name"] for h in ha_hops],
        "final_ip": cur_ip,
        "final_port": cur_port,
    }
    ts = now()
    trace_id = None

    if save:
        trace_id = ex(
            """INSERT INTO path_traces
               (org_id, name, source_cidr, dest_fqdn, dest_ip, dest_port, protocol, status, spof_count, has_ha, summary_json, created_by, created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                int(eff_org),
                trace_name,
                src,
                fqdn,
                cur_ip or dip,
                dport,
                proto,
                status,
                spof_count,
                1 if has_ha else 0,
                json.dumps(summary),
                actor or "",
                ts,
            ),
        )
        for idx, h in enumerate(hops, start=1):
            ex(
                """INSERT INTO path_trace_hops
                   (trace_id, hop_order, stage, asset_id, device_name, input_tuple, translated_tuple, verdict, matched_rule, redundancy, evidence_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    int(trace_id),
                    idx,
                    h["stage"],
                    h.get("asset_id"),
                    h.get("device_name") or "",
                    h.get("input_tuple") or "",
                    h.get("translated_tuple") or "",
                    h.get("verdict") or "unknown",
                    h.get("matched_rule") or "",
                    h.get("redundancy") or "unknown",
                    json.dumps(h.get("evidence") or {}),
                ),
            )
        audit(
            {"username": actor or "system"},
            "pathtrace_run",
            target=f"trace={trace_id} {trace_name} status={status} spofs={spof_count}",
            outcome="success",
            event_type="network",
        )

    out_hops = []
    for idx, h in enumerate(hops, start=1):
        out_hops.append({
            "hop_order": idx,
            "stage": h["stage"],
            "stage_label": STAGE_LABELS.get(h["stage"], h["stage"]),
            "asset_id": h.get("asset_id"),
            "device_name": h.get("device_name") or "",
            "input_tuple": h.get("input_tuple") or "",
            "translated_tuple": h.get("translated_tuple") or "",
            "verdict": h.get("verdict") or "unknown",
            "matched_rule": h.get("matched_rule") or "",
            "redundancy": h.get("redundancy") or "unknown",
            "redundancy_label": REDUNDANCY_LABELS.get(h.get("redundancy") or "unknown", "Unknown"),
            "evidence": h.get("evidence") or {},
        })

    return {
        "id": int(trace_id) if trace_id is not None else None,
        "org_id": int(eff_org),
        "name": trace_name,
        "source_cidr": src,
        "dest_fqdn": fqdn,
        "dest_ip": cur_ip or dip,
        "dest_port": dport,
        "protocol": proto,
        "status": status,
        "spof_count": spof_count,
        "has_ha": has_ha,
        "summary": summary,
        "hops": out_hops,
        "created_by": actor or "",
        "created_at": ts,
    }


def list_traces(org_id: Optional[int] = None, allowed_orgs: Optional[set[int]] = None, limit: int = 100) -> list[dict]:
    mode, oparam = _org_scope(org_id, allowed_orgs)
    if mode == "in":
        rows = q("SELECT * FROM path_traces WHERE org_id IN (SELECT value FROM json_each(?)) ORDER BY id DESC LIMIT ?", (oparam, int(limit)))
    elif mode == "eq":
        rows = q("SELECT * FROM path_traces WHERE org_id=? ORDER BY id DESC LIMIT ?", (oparam, int(limit)))
    else:
        rows = q("SELECT * FROM path_traces ORDER BY id DESC LIMIT ?", (int(limit),))
    out = []
    for r in rows:
        out.append({
            "id": int(r["id"]),
            "org_id": int(r["org_id"]),
            "name": r.get("name") or "",
            "source_cidr": r.get("source_cidr") or "",
            "dest_fqdn": r.get("dest_fqdn") or "",
            "dest_ip": r.get("dest_ip") or "",
            "dest_port": int(r["dest_port"]),
            "protocol": r.get("protocol") or "tcp",
            "status": r.get("status") or "unknown",
            "spof_count": int(r.get("spof_count") or 0),
            "has_ha": bool(r.get("has_ha")),
            "created_by": r.get("created_by") or "",
            "created_at": r.get("created_at") or "",
        })
    return out


def get_trace(trace_id: int, org_id: Optional[int] = None, allowed_orgs: Optional[set[int]] = None) -> Optional[dict]:
    row = q("SELECT * FROM path_traces WHERE id=?", (int(trace_id),), one=True)
    if not row:
        return None
    roid = int(row["org_id"])
    if allowed_orgs is not None:
        if roid not in allowed_orgs:
            return None
    elif org_id is not None and roid != int(org_id):
        return None

    hop_rows = q("SELECT * FROM path_trace_hops WHERE trace_id=? ORDER BY hop_order", (int(trace_id),))
    hops = []
    for h in hop_rows:
        try:
            ev = json.loads(h.get("evidence_json") or "{}")
        except Exception:
            ev = {}
        hops.append({
            "hop_order": int(h["hop_order"]),
            "stage": h["stage"],
            "stage_label": STAGE_LABELS.get(h["stage"], h["stage"]),
            "asset_id": int(h["asset_id"]) if h.get("asset_id") is not None else None,
            "device_name": h.get("device_name") or "",
            "input_tuple": h.get("input_tuple") or "",
            "translated_tuple": h.get("translated_tuple") or "",
            "verdict": h.get("verdict") or "unknown",
            "matched_rule": h.get("matched_rule") or "",
            "redundancy": h.get("redundancy") or "unknown",
            "redundancy_label": REDUNDANCY_LABELS.get(h.get("redundancy") or "unknown", "Unknown"),
            "evidence": ev,
        })
    try:
        summary = json.loads(row.get("summary_json") or "{}")
    except Exception:
        summary = {}
    return {
        "id": int(row["id"]),
        "org_id": roid,
        "name": row.get("name") or "",
        "source_cidr": row.get("source_cidr") or "",
        "dest_fqdn": row.get("dest_fqdn") or "",
        "dest_ip": row.get("dest_ip") or "",
        "dest_port": int(row["dest_port"]),
        "protocol": row.get("protocol") or "tcp",
        "status": row.get("status") or "unknown",
        "spof_count": int(row.get("spof_count") or 0),
        "has_ha": bool(row.get("has_ha")),
        "summary": summary,
        "hops": hops,
        "created_by": row.get("created_by") or "",
        "created_at": row.get("created_at") or "",
    }


# ---------------------------------------------------------------- B-34 Service Map & SPOF Hook
def link_trace_to_service_map(
    trace_id: int,
    org_id: Optional[int] = None,
    allowed_orgs: Optional[set[int]] = None,
    actor: str = "system",
) -> dict:
    """Create or update service_dependencies edges between consecutive asset hops with redundancy metadata."""
    from . import servicedep as SD

    trace = get_trace(trace_id, org_id=org_id, allowed_orgs=allowed_orgs)
    if not trace:
        raise LookupError("Path trace not found")

    # Deduplicate consecutive hops referencing the same asset_id while preserving order and worst redundancy
    asset_hops: list[dict] = []
    for h in trace["hops"]:
        aid = h.get("asset_id")
        if aid is None:
            continue
        if asset_hops and asset_hops[-1]["asset_id"] == aid:
            # Prefer SPOF if either hop on this asset is a SPOF
            if h["redundancy"] in SPOF_REDUNDANCIES:
                asset_hops[-1]["redundancy"] = h["redundancy"]
            continue
        asset_hops.append({
            "asset_id": int(aid),
            "device_name": h["device_name"],
            "stage": h["stage"],
            "redundancy": h["redundancy"],
        })

    created = 0
    updated = 0
    linked_edges = []
    eff_org = int(trace["org_id"])
    for i in range(len(asset_hops) - 1):
        src_h = asset_hops[i]
        dst_h = asset_hops[i + 1]
        if src_h["asset_id"] == dst_h["asset_id"]:
            continue
        is_spof = src_h["redundancy"] in SPOF_REDUNDANCIES
        crit = "High" if is_spof else "Medium"
        note = (
            f"[pathtrace:{trace['id']}] redundancy={src_h['redundancy']}; "
            f"stage={src_h['stage']}; trace={trace['name']}"
        )[:500]
        try:
            rec = SD.create_dependency(
                org_id=eff_org,
                source_type="asset",
                source_id=src_h["asset_id"],
                target_type="asset",
                target_id=dst_h["asset_id"],
                rel_type="routes_for",
                criticality=crit,
                notes=note,
                actor=actor,
                allowed_orgs=allowed_orgs,
            )
            created += 1
            linked_edges.append({"id": rec["id"], "source_id": src_h["asset_id"], "target_id": dst_h["asset_id"], "redundancy": src_h["redundancy"], "action": "created"})
        except FileExistsError:
            ex(
                """UPDATE service_dependencies
                   SET criticality=?, notes=?
                   WHERE org_id=? AND source_type='asset' AND source_id=? AND target_type='asset' AND target_id=? AND rel_type='routes_for'""",
                (crit, note, eff_org, src_h["asset_id"], dst_h["asset_id"]),
            )
            updated += 1
            linked_edges.append({"source_id": src_h["asset_id"], "target_id": dst_h["asset_id"], "redundancy": src_h["redundancy"], "action": "updated"})

    audit(
        {"username": actor or "system"},
        "pathtrace_link_service_map",
        target=f"trace={trace['id']} created={created} updated={updated}",
        outcome="success",
        event_type="configuration",
    )
    return {
        "trace_id": int(trace["id"]),
        "created_edges": created,
        "updated_edges": updated,
        "edges": linked_edges,
    }


def spof_assessment_for_assets(
    asset_ids: list[int],
    org_id: Optional[int] = None,
    allowed_orgs: Optional[set[int]] = None,
) -> dict:
    """Evaluate SPOF vs HA posture for a set of assets from service_dependencies notes & path_trace_hops."""
    clean_ids = sorted({int(x) for x in (asset_ids or []) if x is not None})
    if not clean_ids:
        return {"level": "none", "banner": "", "spof_hops": [], "ha_hops": []}

    spof_items = []
    ha_items = []
    seen = set()

    # 1. Check service_dependencies notes for [pathtrace:...] redundancy tags
    if _table_exists("service_dependencies"):
        smode, soparam = _org_scope(org_id, allowed_orgs)
        cids_json = json.dumps(clean_ids)
        if smode == "in":
            rows = q(
                """SELECT source_id, target_id, notes FROM service_dependencies
                   WHERE org_id IN (SELECT value FROM json_each(?)) AND source_type='asset'
                     AND source_id IN (SELECT value FROM json_each(?)) AND notes LIKE '%redundancy=%'""",
                (soparam, cids_json),
            )
        elif smode == "eq":
            rows = q(
                """SELECT source_id, target_id, notes FROM service_dependencies
                   WHERE org_id=? AND source_type='asset'
                     AND source_id IN (SELECT value FROM json_each(?)) AND notes LIKE '%redundancy=%'""",
                (soparam, cids_json),
            )
        else:
            rows = q(
                """SELECT source_id, target_id, notes FROM service_dependencies
                   WHERE source_type='asset'
                     AND source_id IN (SELECT value FROM json_each(?)) AND notes LIKE '%redundancy=%'""",
                (cids_json,),
            )
        for r in rows:
            m = re.search(r"redundancy=([a-z_]+)", r.get("notes") or "")
            if not m:
                continue
            red = m.group(1)
            key = (int(r["source_id"]), red)
            if key in seen:
                continue
            seen.add(key)
            entry = {"asset_id": int(r["source_id"]), "redundancy": red, "source": "service_dependencies"}
            if red in SPOF_REDUNDANCIES:
                spof_items.append(entry)
            elif red in HA_REDUNDANCIES:
                ha_items.append(entry)

    # 2. Check path_trace_hops directly (tenant-scoped via path_traces)
    if _table_exists("path_trace_hops") and _table_exists("path_traces"):
        hmode, hoparam = _org_scope(org_id, allowed_orgs)
        cids_json = json.dumps(clean_ids)
        if hmode == "in":
            hrows = q(
                """SELECT h.asset_id, h.device_name, h.stage, h.redundancy, t.id AS trace_id, t.name AS trace_name
                   FROM path_trace_hops h
                   JOIN path_traces t ON t.id = h.trace_id
                   WHERE t.org_id IN (SELECT value FROM json_each(?)) AND h.asset_id IN (SELECT value FROM json_each(?))
                   ORDER BY t.id DESC""",
                (hoparam, cids_json),
            )
        elif hmode == "eq":
            hrows = q(
                """SELECT h.asset_id, h.device_name, h.stage, h.redundancy, t.id AS trace_id, t.name AS trace_name
                   FROM path_trace_hops h
                   JOIN path_traces t ON t.id = h.trace_id
                   WHERE t.org_id=? AND h.asset_id IN (SELECT value FROM json_each(?))
                   ORDER BY t.id DESC""",
                (hoparam, cids_json),
            )
        else:
            hrows = q(
                """SELECT h.asset_id, h.device_name, h.stage, h.redundancy, t.id AS trace_id, t.name AS trace_name
                   FROM path_trace_hops h
                   JOIN path_traces t ON t.id = h.trace_id
                   WHERE h.asset_id IN (SELECT value FROM json_each(?))
                   ORDER BY t.id DESC""",
                (cids_json,),
            )
        for h in hrows:
            red = h.get("redundancy") or "unknown"
            key = (int(h["asset_id"]), red)
            if key in seen:
                continue
            seen.add(key)
            entry = {
                "asset_id": int(h["asset_id"]),
                "device_name": h.get("device_name") or "",
                "stage": h.get("stage") or "",
                "redundancy": red,
                "trace_id": int(h["trace_id"]),
                "trace_name": h.get("trace_name") or "",
                "source": "path_traces",
            }
            if red in SPOF_REDUNDANCIES:
                spof_items.append(entry)
            elif red in HA_REDUNDANCIES:
                ha_items.append(entry)

    if spof_items:
        return {
            "level": "high",
            "banner": "High Outage Risk (Single-Threaded Hop)",
            "spof_hops": spof_items,
            "ha_hops": ha_items,
        }
    if ha_items:
        return {
            "level": "ha",
            "banner": "Reduced Redundancy (HA Available)",
            "spof_hops": [],
            "ha_hops": ha_items,
        }
    return {"level": "none", "banner": "", "spof_hops": [], "ha_hops": []}


# ---------------------------------------------------------------- SSP / ATO Exports
def build_trace_csv(trace: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([
        "Hop", "Stage", "Device", "Input Tuple", "Translated Tuple",
        "Verdict", "Matched Rule", "Redundancy", "Trace Status",
    ])
    for h in trace.get("hops", []):
        w.writerow([
            _csv_safe(h["hop_order"]),
            _csv_safe(h.get("stage_label") or h["stage"]),
            _csv_safe(h["device_name"]),
            _csv_safe(h["input_tuple"]),
            _csv_safe(h["translated_tuple"]),
            _csv_safe(h["verdict"]),
            _csv_safe(h["matched_rule"]),
            _csv_safe(h.get("redundancy_label") or h["redundancy"]),
            _csv_safe(trace.get("status") or ""),
        ])
    return buf.getvalue()


def build_trace_svg(trace: dict) -> str:
    """Offline server-rendered boundary data-flow SVG (zero inline style=, zero external URLs)."""
    hops = trace.get("hops") or []
    box_w, box_h, gap, pad = 190, 84, 34, 24
    count = max(len(hops), 1)
    width = pad * 2 + count * box_w + (count - 1) * gap
    height = 170

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" class="pt-svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-label="Application path flow diagram">',
        f'<rect x="0" y="0" width="{width}" height="{height}" fill="#f8fafc" rx="8"/>',
        f'<text x="{pad}" y="22" font-family="sans-serif" font-size="12" font-weight="600" fill="#0f172a">'
        f'{_xml_esc(trace.get("name") or "Application Path Trace")} '
        f'({ _xml_esc((trace.get("status") or "unknown").upper()) })</text>',
    ]
    y = 44
    for idx, h in enumerate(hops):
        x = pad + idx * (box_w + gap)
        verdict = h.get("verdict") or "unknown"
        red = h.get("redundancy") or "unknown"
        if verdict == "deny":
            stroke, fill = "#dc2626", "#fef2f2"
        elif red in SPOF_REDUNDANCIES:
            stroke, fill = "#d97706", "#fffbeb"
        elif verdict in ("allow", "listening", "forward", "nat"):
            stroke, fill = "#16a34a", "#f0fdf4"
        else:
            stroke, fill = "#64748b", "#ffffff"

        parts.append(
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
        )
        stage_lbl = _xml_esc((h.get("stage_label") or h["stage"])[:26])
        dev_lbl = _xml_esc((h.get("device_name") or "Hop")[:26])
        verd_lbl = _xml_esc(f"{verdict.upper()} | {REDUNDANCY_LABELS.get(red, red)}"[:30])
        rule_lbl = _xml_esc((h.get("matched_rule") or "")[:30])
        parts.append(
            f'<text x="{x + 10}" y="{y + 20}" font-family="sans-serif" font-size="10" font-weight="600" fill="#475569">{stage_lbl}</text>'
        )
        parts.append(
            f'<text x="{x + 10}" y="{y + 38}" font-family="sans-serif" font-size="12" font-weight="700" fill="#0f172a">{dev_lbl}</text>'
        )
        parts.append(
            f'<text x="{x + 10}" y="{y + 56}" font-family="sans-serif" font-size="10" fill="{stroke}">{verd_lbl}</text>'
        )
        parts.append(
            f'<text x="{x + 10}" y="{y + 72}" font-family="sans-serif" font-size="9" fill="#64748b">{rule_lbl}</text>'
        )
        if idx < len(hops) - 1:
            x1 = x + box_w
            x2 = x + box_w + gap
            ym = y + box_h // 2
            parts.append(f'<line x1="{x1}" y1="{ym}" x2="{x2 - 6}" y2="{ym}" stroke="#64748b" stroke-width="2"/>')
            parts.append(f'<polygon points="{x2 - 6},{ym - 5} {x2},{ym} {x2 - 6},{ym + 5}" fill="#64748b"/>')

    parts.append("</svg>")
    return "\n".join(parts)


# ---------------------------------------------------------------- Web UI routes
@router.get("/pathtrace", response_class=HTMLResponse)
def pathtrace_page(
    request: Request,
    u=Depends(user),
    trace_id: str = "",
    msg: str = "",
):
    require(u, *VIEW_ROLES)
    oid, allowed = _user_scope(u)
    traces = list_traces(org_id=oid, allowed_orgs=allowed, limit=50)
    active = None
    if str(trace_id or "").isdigit():
        active = get_trace(int(trace_id), org_id=oid, allowed_orgs=allowed)
    elif traces:
        active = get_trace(traces[0]["id"], org_id=oid, allowed_orgs=allowed)
    svg_markup = build_trace_svg(active) if active else ""
    return render(
        request,
        "pathtrace.html",
        u,
        traces=traces,
        active=active,
        svg_markup=svg_markup,
        can_write=_can_write(u),
        msg=msg,
    )


@router.post("/pathtrace/run")
def pathtrace_run_ui(
    request: Request,
    u=Depends(user),
    source_cidr: str = Form(...),
    dest_fqdn: str = Form(""),
    dest_ip: str = Form(""),
    dest_port: int = Form(443),
    protocol: str = Form("tcp"),
    name: str = Form(""),
    save_trace: str = Form("1"),
):
    require(u, *VIEW_ROLES)
    oid, allowed = _user_scope(u)
    do_save = str(save_trace or "").strip().lower() not in ("0", "false", "no")
    try:
        res = run_trace(
            source_cidr=source_cidr,
            dest_fqdn=dest_fqdn,
            dest_ip=dest_ip,
            dest_port=dest_port,
            protocol=protocol,
            name=name,
            org_id=oid,
            allowed_orgs=allowed,
            save=do_save,
            actor=u["username"],
        )
    except ValueError as e:
        return go("/pathtrace", str(e))
    if do_save and res.get("id"):
        return go(f"/pathtrace?trace_id={res['id']}", f"Path trace completed ({res['status']})")
    traces = list_traces(org_id=oid, allowed_orgs=allowed, limit=50)
    return render(
        request,
        "pathtrace.html",
        u,
        traces=traces,
        active=res,
        svg_markup=build_trace_svg(res),
        can_write=_can_write(u),
        msg=f"Unsaved simulation completed ({res['status']})",
    )


@router.post("/pathtrace/{tid:int}/link-service")
def pathtrace_link_ui(tid: int, u=Depends(user)):
    require(u, *WRITE_ROLES)
    if not _can_write(u):
        raise HTTPException(403, "Not permitted to update service dependencies")
    oid, allowed = _user_scope(u)
    try:
        res = link_trace_to_service_map(tid, org_id=oid, allowed_orgs=allowed, actor=u["username"])
    except LookupError:
        raise HTTPException(404, "Path trace not found")
    return go(
        f"/pathtrace?trace_id={tid}",
        f"Linked to service dependency map ({res['created_edges']} created, {res['updated_edges']} updated)",
    )


@router.get("/pathtrace/{tid:int}/export.csv")
def pathtrace_export_csv(tid: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    oid, allowed = _user_scope(u)
    trace = get_trace(tid, org_id=oid, allowed_orgs=allowed)
    if not trace:
        raise HTTPException(404, "Path trace not found")
    data = build_trace_csv(trace)
    return Response(
        content=data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="pathtrace-{tid}.csv"'},
    )


@router.get("/pathtrace/{tid:int}/diagram.svg")
def pathtrace_export_svg(tid: int, u=Depends(user)):
    require(u, *VIEW_ROLES)
    oid, allowed = _user_scope(u)
    trace = get_trace(tid, org_id=oid, allowed_orgs=allowed)
    if not trace:
        raise HTTPException(404, "Path trace not found")
    svg = build_trace_svg(trace)
    return Response(
        content=svg,
        media_type="image/svg+xml; charset=utf-8",
        headers={"Content-Disposition": f'inline; filename="pathtrace-{tid}.svg"'},
    )


# ---------------------------------------------------------------- /api/v1 parity
COLS_TRACES = [
    ("id", "Path trace ID", "int"),
    ("org_id", "Customer", "int"),
    ("name", "Trace name"),
    ("source_cidr", "Source IP or CIDR"),
    ("dest_fqdn", "Target hostname (FQDN)"),
    ("dest_ip", "Resolved or target IP address"),
    ("dest_port", "Destination port", "int"),
    ("protocol", "Protocol (tcp, udp, icmp)"),
    ("status", "Overall path verdict (allow, deny, partial, unknown)"),
    ("spof_count", "Number of single-point-of-failure hops", "int"),
    ("has_ha", "Whether high-availability or multi-member hops are present", "bool"),
    ("created_by", "Created by"),
    ("created_at", "Created timestamp"),
]


COLS_LINK = [
    ("trace_id", "Path trace ID", "int"),
    ("created_edges", "Created dependency edges", "int"),
    ("updated_edges", "Updated dependency edges", "int"),
]


class PathTraceLinkIn(BaseModel):
    confirm: bool = Field(True, description="Confirm linking traced asset hops into the service dependency map")


class PathTraceRunIn(BaseModel):
    source_cidr: str = Field(..., description="Source IP address or CIDR (e.g. 198.51.100.10/32)")
    dest_fqdn: Optional[str] = Field("", description="Target hostname (FQDN) resolved against cached DNS records")
    dest_ip: Optional[str] = Field("", description="Explicit target IPv4/IPv6 address (e.g. 203.0.113.20)")
    dest_port: int = Field(443, ge=1, le=65535, description="Destination TCP/UDP port")
    protocol: str = Field("tcp", description="Network protocol: tcp, udp, or icmp")
    name: Optional[str] = Field("", description="Optional human-readable label for the trace")
    save: bool = Field(False, description="When true, saves the trace snapshot in MMIT")
    org_id: Optional[int] = Field(None, ge=1, description="Customer ID (defaults to token customer)")


@router.get("/api/v1/pathtrace")
def api_list_pathtraces(request: Request):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = _allowed_set(tok)
    rows = list_traces(allowed_orgs=allowed, limit=1000) if allowed else []
    return apiq.listing_py(request, tok, "Path traces", rows, COLS_TRACES, tuple(c[0] for c in COLS_TRACES))


@router.get("/api/v1/pathtrace/{tid}")
def api_get_pathtrace(request: Request, tid: int):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = _allowed_set(tok)
    trace = get_trace(tid, allowed_orgs=allowed)
    if not trace:
        raise apiq.ApiError(404, "not_found", "Path trace not found")
    apiq.log_read(tok, f"pathtrace {tid}", len(trace["hops"]))
    return trace


@router.post("/api/v1/pathtrace/run")
def api_run_pathtrace(request: Request, body: PathTraceRunIn):
    from . import apiq

    tok = ten.api_auth(request, "assets:read")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is not None and int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested customer is outside token scope")
    try:
        res = run_trace(
            source_cidr=body.source_cidr,
            dest_fqdn=body.dest_fqdn or "",
            dest_ip=body.dest_ip or "",
            dest_port=body.dest_port,
            protocol=body.protocol,
            name=body.name or "",
            org_id=int(target_org) if target_org is not None else None,
            allowed_orgs=allowed,
            save=bool(body.save),
            actor=f"api:{tok['client_id']}",
        )
    except ValueError as e:
        raise apiq.ApiError(400, "invalid_pathtrace", str(e))
    apiq.log_read(tok, f"pathtrace run {res['status']}", len(res["hops"]))
    return res


@router.post("/api/v1/pathtrace/{tid}/link-service")
def api_link_pathtrace(request: Request, tid: int):
    from . import apiq

    tok = ten.api_auth(request, "assets:write")
    allowed = _allowed_set(tok)
    try:
        res = link_trace_to_service_map(tid, allowed_orgs=allowed, actor=f"api:{tok['client_id']}")
    except LookupError:
        raise apiq.ApiError(404, "not_found", "Path trace not found")
    return res


# ── Pillar 114: Critical Service Path-Trace SPOF & HA Resilience Auditor ──────

def audit_path_trace_spof_resilience(*, top_n: int = 25) -> dict:
    """Audit path_traces for single points of failure (spof_count > 0), non-HA critical paths, and blocked/error traces."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        traces = [dict(r) for r in q("SELECT id, name, source_cidr, dest_ip, dest_port, status, spof_count, has_ha FROM path_traces ORDER BY id DESC LIMIT 500")]
    except Exception:
        traces = []
    spofs = [t for t in traces if int(t.get("spof_count") or 0) > 0]
    no_ha = [t for t in traces if int(t.get("has_ha") or 0) == 0]
    blocked = [t for t in traces if (t.get("status") or "").lower() in ("blocked", "denied", "error", "unreachable")]
    findings = []
    for t in spofs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "service_path_spof_detected",
            "trace_id": t.get("id"),
            "detail": f"Path trace '{t.get('name')}' ({t.get('source_cidr')} -> {t.get('dest_ip')}:{t.get('dest_port')}) has {t.get('spof_count')} single point(s) of failure.",
        })
    for t in no_ha[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "service_path_lacks_ha",
            "trace_id": t.get("id"),
            "detail": f"Path trace '{t.get('name')}' has no high-availability redundancy (has_ha=0).",
        })
    for t in blocked[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "service_path_blocked_or_error",
            "trace_id": t.get("id"),
            "detail": f"Path trace '{t.get('name')}' ended with status '{t.get('status')}'.",
        })
    score = 100
    score -= min(45, len(spofs) * 15)
    score -= min(30, len(no_ha) * 10)
    score -= min(25, len(blocked) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.path_trace_spof_resilience.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_traces": len(traces),
            "traces_with_spof": len(spofs),
            "traces_without_ha": len(no_ha),
            "blocked_or_error_traces": len(blocked),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/path-trace-spof-resilience-audit")
def api_path_trace_spof_resilience_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_path_trace_spof_resilience(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Critical Service Path-Trace SPOF & HA Resilience ({data['grade']} / {data['score']})",
            f"- Traces: {sm['total_traces']} | With SPOF: {sm['traces_with_spof']} | Without HA: {sm['traces_without_ha']} | Blocked/Error: {sm['blocked_or_error_traces']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
