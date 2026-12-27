"""Agent Telemetry Suite: listening ports & process-to-service mapping, host NICs & route tables,
local admin / sudoers / SSH authorized_keys hygiene (metadata/fingerprints only), local TLS certificates,
package/SBOM snapshot summaries, and File Integrity Monitoring (FIM) enrichment."""
from __future__ import annotations

import datetime as dt
import json
import re
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .. import agents
from ..db import conn, ex, now, q
from ..main import audit, render, require, user
from . import tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Network", "Server", "ISSO", "Admin", "Auditor")

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.I)
WEAK_SSH_KEY_TYPES = frozenset({"ssh-dss", "ssh-rsa-sha1", "ecdsa-sha2-nistp192"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_listeners(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  proto TEXT NOT NULL DEFAULT 'tcp',
  bind_addr TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 0,
  pid INTEGER DEFAULT 0,
  process_name TEXT DEFAULT '',
  unit_name TEXT DEFAULT '',
  state TEXT DEFAULT 'LISTEN',
  collected_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ag_list_asset ON agent_listeners(asset_id);
CREATE INDEX IF NOT EXISTS ix_ag_list_org ON agent_listeners(org_id);

CREATE TABLE IF NOT EXISTS agent_nics(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  iface TEXT NOT NULL,
  mac TEXT DEFAULT '',
  state TEXT DEFAULT '',
  cidrs_json TEXT DEFAULT '[]',
  mtu INTEGER DEFAULT 0,
  speed TEXT DEFAULT '',
  collected_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ag_nics_asset ON agent_nics(asset_id);
CREATE INDEX IF NOT EXISTS ix_ag_nics_org ON agent_nics(org_id);

CREATE TABLE IF NOT EXISTS agent_routes(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  destination TEXT NOT NULL,
  gateway TEXT DEFAULT '',
  iface TEXT DEFAULT '',
  metric INTEGER DEFAULT 0,
  proto TEXT DEFAULT '',
  scope TEXT DEFAULT '',
  collected_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ag_routes_asset ON agent_routes(asset_id);
CREATE INDEX IF NOT EXISTS ix_ag_routes_org ON agent_routes(org_id);

CREATE TABLE IF NOT EXISTS agent_hygiene(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  principal TEXT DEFAULT '',
  detail TEXT DEFAULT '',
  severity TEXT DEFAULT 'Info',
  fingerprint TEXT DEFAULT '',
  collected_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ag_hyg_asset ON agent_hygiene(asset_id);
CREATE INDEX IF NOT EXISTS ix_ag_hyg_org ON agent_hygiene(org_id);

CREATE TABLE IF NOT EXISTS agent_local_certs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  path TEXT NOT NULL,
  subject TEXT DEFAULT '',
  issuer TEXT DEFAULT '',
  not_after TEXT DEFAULT '',
  days_left INTEGER,
  sans_json TEXT DEFAULT '[]',
  sha256 TEXT DEFAULT '',
  collected_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ag_lcert_asset ON agent_local_certs(asset_id);
CREATE INDEX IF NOT EXISTS ix_ag_lcert_org ON agent_local_certs(org_id);

CREATE TABLE IF NOT EXISTS agent_sbom_snapshots(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL UNIQUE,
  pkg_manager TEXT DEFAULT '',
  pkg_count INTEGER DEFAULT 0,
  top_packages_json TEXT DEFAULT '[]',
  collected_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ag_sbom_org ON agent_sbom_snapshots(org_id);
"""


def _allowed_orgs(u):
    if not u:
        return set()
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return None
    try:
        sc = ten.scope_for_user(u["username"])
        if sc is None:
            return None
        if isinstance(sc, dict):
            return {int(x) for x in (sc.get("allowed") or ())}
        return {int(x) for x in sc} if sc else set()
    except Exception:
        return set()


def _can_view(u) -> bool:
    if not u:
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    groups = {g.strip() for g in (u.get("groups") or "").split(",") if g.strip()}
    role = (u.get("role") or "").strip().lower()
    if role in ("customer",) or "Customer" in groups:
        return False
    return bool(groups & set(VIEW_ROLES)) or role == "admin"


def _scrub_text(val: Any, limit: int = 240) -> str:
    s = str(val or "").strip()
    if PRIVATE_KEY_RE.search(s):
        return "[redacted-private-key-refused]"
    return s[:limit]


def _days_left(not_after: str) -> int | None:
    if not not_after:
        return None
    s = not_after.strip()
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%b %d %H:%M:%S %Y %Z",
        "%b  %d %H:%M:%S %Y %Z",
    ):
        try:
            parsed = dt.datetime.strptime(s, fmt)
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(dt.timezone.utc).replace(tzinfo=None)
            delta = parsed - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
            return int(delta.days)
        except ValueError:
            continue
    return None


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def record_telemetry(asset_id: int, payload: dict[str, Any], platform: str = "linux") -> dict[str, int]:
    """Store normalized host telemetry snapshot for an asset. Partial payloads only replace the sections included."""
    if not isinstance(payload, dict):
        raise ValueError("telemetry payload must be a JSON object")
    asset = q("SELECT id, name, org_id FROM assets WHERE id=?", (int(asset_id),), one=True)
    if not asset:
        raise ValueError("unknown asset_id")
    org_id = asset.get("org_id")
    ts = now()
    counts: dict[str, int] = {}

    with conn() as c:
        if isinstance(payload.get("listeners"), list):
            c.execute("DELETE FROM agent_listeners WHERE asset_id=?", (int(asset_id),))
            n = 0
            for item in payload["listeners"][:1000]:
                if not isinstance(item, dict):
                    continue
                port = _safe_int(item.get("port"), 0)
                if port < 1 or port > 65535:
                    continue
                proto = _scrub_text(item.get("proto") or "tcp", 16).lower()
                if proto not in ("tcp", "tcp6", "udp", "udp6"):
                    proto = "tcp"
                c.execute(
                    "INSERT INTO agent_listeners(org_id,asset_id,proto,bind_addr,port,pid,process_name,unit_name,state,collected_ts) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        org_id,
                        int(asset_id),
                        proto,
                        _scrub_text(item.get("bind_addr") or item.get("addr") or "", 128),
                        port,
                        max(0, _safe_int(item.get("pid"), 0)),
                        _scrub_text(item.get("process_name") or item.get("process") or "", 128),
                        _scrub_text(item.get("unit_name") or item.get("service") or "", 128),
                        _scrub_text(item.get("state") or "LISTEN", 32),
                        ts,
                    ),
                )
                n += 1
            counts["listeners"] = n

        if isinstance(payload.get("nics"), list):
            c.execute("DELETE FROM agent_nics WHERE asset_id=?", (int(asset_id),))
            n = 0
            for item in payload["nics"][:256]:
                if not isinstance(item, dict):
                    continue
                iface = _scrub_text(item.get("iface") or item.get("name") or "", 64)
                if not iface:
                    continue
                cidrs = item.get("cidrs") if isinstance(item.get("cidrs"), list) else []
                clean_cidrs = [_scrub_text(x, 64) for x in cidrs[:32] if x]
                c.execute(
                    "INSERT INTO agent_nics(org_id,asset_id,iface,mac,state,cidrs_json,mtu,speed,collected_ts) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        org_id,
                        int(asset_id),
                        iface,
                        _scrub_text(item.get("mac") or "", 32),
                        _scrub_text(item.get("state") or "", 32),
                        json.dumps(clean_cidrs),
                        max(0, _safe_int(item.get("mtu"), 0)),
                        _scrub_text(item.get("speed") or "", 32),
                        ts,
                    ),
                )
                n += 1
            counts["nics"] = n

        if isinstance(payload.get("routes"), list):
            c.execute("DELETE FROM agent_routes WHERE asset_id=?", (int(asset_id),))
            n = 0
            for item in payload["routes"][:512]:
                if not isinstance(item, dict):
                    continue
                dst = _scrub_text(item.get("destination") or item.get("dst") or "", 64)
                if not dst:
                    continue
                c.execute(
                    "INSERT INTO agent_routes(org_id,asset_id,destination,gateway,iface,metric,proto,scope,collected_ts) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        org_id,
                        int(asset_id),
                        dst,
                        _scrub_text(item.get("gateway") or item.get("gw") or "", 64),
                        _scrub_text(item.get("iface") or item.get("dev") or "", 64),
                        max(0, _safe_int(item.get("metric"), 0)),
                        _scrub_text(item.get("proto") or "", 32),
                        _scrub_text(item.get("scope") or "", 32),
                        ts,
                    ),
                )
                n += 1
            counts["routes"] = n

        if isinstance(payload.get("hygiene"), list):
            c.execute("DELETE FROM agent_hygiene WHERE asset_id=?", (int(asset_id),))
            n = 0
            for item in payload["hygiene"][:512]:
                if not isinstance(item, dict):
                    continue
                kind = _scrub_text(item.get("kind") or "", 32)
                if kind not in ("admin_member", "sudoers_finding", "ssh_authorized_keys"):
                    continue
                detail = _scrub_text(item.get("detail") or "", 300)
                fp = _scrub_text(item.get("fingerprint") or "", 128)
                sev = _scrub_text(item.get("severity") or "Info", 16)
                if sev not in ("Critical", "High", "Medium", "Low", "Info"):
                    sev = "Info"
                if kind == "ssh_authorized_keys":
                    low = detail.lower()
                    if any(w in low for w in WEAK_SSH_KEY_TYPES):
                        sev = "High"
                c.execute(
                    "INSERT INTO agent_hygiene(org_id,asset_id,kind,principal,detail,severity,fingerprint,collected_ts) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        org_id,
                        int(asset_id),
                        kind,
                        _scrub_text(item.get("principal") or item.get("user") or "", 128),
                        detail,
                        sev,
                        fp,
                        ts,
                    ),
                )
                n += 1
            counts["hygiene"] = n

        if isinstance(payload.get("local_certs"), list):
            c.execute("DELETE FROM agent_local_certs WHERE asset_id=?", (int(asset_id),))
            n = 0
            for item in payload["local_certs"][:256]:
                if not isinstance(item, dict):
                    continue
                path = _scrub_text(item.get("path") or item.get("target") or "", 260)
                if not path or path.lower().endswith(".key"):
                    continue
                na = _scrub_text(item.get("not_after") or "", 64)
                dl = item.get("days_left")
                days_left = _safe_int(dl, 0) if dl is not None else _days_left(na)
                sans = item.get("sans") if isinstance(item.get("sans"), list) else []
                clean_sans = [_scrub_text(x, 128) for x in sans[:32] if x]
                c.execute(
                    "INSERT INTO agent_local_certs(org_id,asset_id,path,subject,issuer,not_after,days_left,sans_json,sha256,collected_ts) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        org_id,
                        int(asset_id),
                        path,
                        _scrub_text(item.get("subject") or "", 240),
                        _scrub_text(item.get("issuer") or "", 240),
                        na,
                        days_left,
                        json.dumps(clean_sans),
                        _scrub_text(item.get("sha256") or "", 96),
                        ts,
                    ),
                )
                n += 1
            counts["local_certs"] = n

        if isinstance(payload.get("sbom"), dict) and payload["sbom"]:
            sb = payload["sbom"]
            top = sb.get("top_packages") if isinstance(sb.get("top_packages"), list) else sb.get("packages") if isinstance(sb.get("packages"), list) else []
            clean_top = []
            for p in top[:100]:
                if isinstance(p, dict):
                    clean_top.append({
                        "name": _scrub_text(p.get("name") or "", 128),
                        "version": _scrub_text(p.get("version") or "", 64),
                    })
                elif isinstance(p, str):
                    clean_top.append({"name": _scrub_text(p, 128), "version": ""})
            pkg_count = max(len(clean_top), _safe_int(sb.get("pkg_count"), len(clean_top)))
            c.execute(
                "INSERT INTO agent_sbom_snapshots(org_id,asset_id,pkg_manager,pkg_count,top_packages_json,collected_ts) "
                "VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(asset_id) DO UPDATE SET org_id=excluded.org_id, pkg_manager=excluded.pkg_manager, "
                "pkg_count=excluded.pkg_count, top_packages_json=excluded.top_packages_json, collected_ts=excluded.collected_ts",
                (
                    org_id,
                    int(asset_id),
                    _scrub_text(sb.get("pkg_manager") or platform, 32),
                    pkg_count,
                    json.dumps(clean_top),
                    ts,
                ),
            )
            counts["sbom_packages"] = pkg_count

    return counts


def get_host_listeners(asset_id: int) -> list[dict[str, Any]]:
    """Normalized listener query helper for dependency mapping and exposure cross-checks."""
    return list(
        q(
            "SELECT proto, bind_addr, port, pid, process_name, unit_name, state, collected_ts "
            "FROM agent_listeners WHERE asset_id=? ORDER BY port, proto",
            (int(asset_id),),
        )
    )


def get_host_network(asset_id: int) -> dict[str, Any]:
    """Normalized NIC & route table helper for end-to-end path tracing."""
    nics = []
    for r in q("SELECT iface, mac, state, cidrs_json, mtu, speed, collected_ts FROM agent_nics WHERE asset_id=? ORDER BY iface", (int(asset_id),)):
        row = dict(r)
        try:
            row["cidrs"] = json.loads(row.get("cidrs_json") or "[]")
        except ValueError:
            row["cidrs"] = []
        nics.append(row)
    routes = list(
        q(
            "SELECT destination, gateway, iface, metric, proto, scope, collected_ts "
            "FROM agent_routes WHERE asset_id=? ORDER BY metric, destination",
            (int(asset_id),),
        )
    )
    return {"nics": nics, "routes": routes}


def _fim_status_map(asset_names: list[str]) -> dict[str, dict[str, Any]]:
    """Enrich telemetry assets with linked File Integrity Monitoring status when fim tables exist."""
    if not asset_names:
        return {}
    out: dict[str, dict[str, Any]] = {}
    try:
        hosts = q("SELECT id, name, os, last_seen FROM fim_hosts")
    except Exception:
        return {}
    by_lower = {(h.get("name") or "").lower(): h for h in hosts}
    for name in asset_names:
        h = by_lower.get((name or "").lower()) or by_lower.get((name or "").split(".")[0].lower())
        if not h:
            continue
        files_n = (q("SELECT COUNT(*) n FROM fim_baseline WHERE host_id=?", (h["id"],), one=True) or {}).get("n", 0)
        open_n = (q("SELECT COUNT(*) n FROM fim_events WHERE host_id=? AND status='open'", (h["id"],), one=True) or {}).get("n", 0)
        out[name] = {
            "fim_host_id": h["id"],
            "name": h["name"],
            "os": h.get("os") or "",
            "last_seen": h.get("last_seen") or "",
            "files": files_n,
            "open_events": open_n,
        }
    return out


def _scoped_assets(allowed_orgs) -> list[dict[str, Any]]:
    rows = q("SELECT id, name, ip, site, org_id FROM assets WHERE COALESCE(demo,0)=0 ORDER BY name")
    if allowed_orgs is None:
        return list(rows)
    return [r for r in rows if r.get("org_id") is not None and int(r["org_id"]) in allowed_orgs]


def _scope_rows(rows: list[dict[str, Any]], asset_map: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        aid = int(r["asset_id"])
        if aid not in asset_map:
            continue
        d = dict(r)
        d["asset_name"] = asset_map[aid]["name"]
        out.append(d)
    return out


@router.post("/api/agent/telemetry")
async def api_agent_telemetry(request: Request, x_agent_token: str = Header(...)):
    data = await request.json()
    if not isinstance(data, dict):
        raise HTTPException(400, "JSON object required")
    g, aid = agents.auth(x_agent_token, request.client.host if request.client else None, data.get("version"))
    if not aid:
        raise HTTPException(401, "bad or revoked agent key")
    payload = data.get("telemetry") if isinstance(data.get("telemetry"), dict) else data
    counts = record_telemetry(aid, payload, platform=str(data.get("platform") or "linux"))
    return JSONResponse({"ok": True, "asset_id": aid, "recorded": counts})


@router.get("/api/agent-telemetry/summary")
def api_telemetry_summary(u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    allowed = _allowed_orgs(u)
    assets = _scoped_assets(allowed)
    amap = {int(a["id"]): a for a in assets}
    listeners = _scope_rows(q("SELECT * FROM agent_listeners"), amap)
    nics = _scope_rows(q("SELECT * FROM agent_nics"), amap)
    routes = _scope_rows(q("SELECT * FROM agent_routes"), amap)
    hygiene = _scope_rows(q("SELECT * FROM agent_hygiene"), amap)
    certs = _scope_rows(q("SELECT * FROM agent_local_certs"), amap)
    sboms = _scope_rows(q("SELECT * FROM agent_sbom_snapshots"), amap)
    reporting_ids = {int(r["asset_id"]) for r in (listeners + nics + routes + hygiene + certs + sboms)}
    expiring = [c for c in certs if c.get("days_left") is not None and int(c["days_left"]) <= 30]
    fim_map = _fim_status_map([a["name"] for a in assets])
    return JSONResponse({
        "hosts_reporting": len(reporting_ids),
        "listeners": len(listeners),
        "nics": len(nics),
        "routes": len(routes),
        "hygiene_findings": len(hygiene),
        "local_certs": len(certs),
        "certs_expiring_30d": len(expiring),
        "sbom_snapshots": len(sboms),
        "sbom_total_packages": sum(int(s.get("pkg_count") or 0) for s in sboms),
        "fim_linked_hosts": len(fim_map),
        "fim_open_events": sum(int(v.get("open_events") or 0) for v in fim_map.values()),
    })


@router.get("/api/agent-telemetry/asset/{aid}")
def api_telemetry_asset(aid: int, u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    allowed = _allowed_orgs(u)
    asset = q("SELECT id, name, ip, site, org_id FROM assets WHERE id=? AND COALESCE(demo,0)=0", (int(aid),), one=True)
    if not asset:
        raise HTTPException(404, "asset not found")
    if allowed is not None and (asset.get("org_id") is None or int(asset["org_id"]) not in allowed):
        raise HTTPException(404, "asset not found")
    net = get_host_network(aid)
    hygiene = list(q("SELECT kind, principal, detail, severity, fingerprint, collected_ts FROM agent_hygiene WHERE asset_id=? ORDER BY id", (aid,)))
    certs = []
    for c in q("SELECT path, subject, issuer, not_after, days_left, sans_json, sha256, collected_ts FROM agent_local_certs WHERE asset_id=? ORDER BY days_left", (aid,)):
        d = dict(c)
        try:
            d["sans"] = json.loads(d.get("sans_json") or "[]")
        except ValueError:
            d["sans"] = []
        certs.append(d)
    sbom_row = q("SELECT pkg_manager, pkg_count, top_packages_json, collected_ts FROM agent_sbom_snapshots WHERE asset_id=?", (aid,), one=True)
    sbom = None
    if sbom_row:
        sbom = dict(sbom_row)
        try:
            sbom["top_packages"] = json.loads(sbom.get("top_packages_json") or "[]")
        except ValueError:
            sbom["top_packages"] = []
    fim = _fim_status_map([asset["name"]]).get(asset["name"])
    return JSONResponse({
        "asset": {"id": asset["id"], "name": asset["name"], "ip": asset.get("ip") or "", "site": asset.get("site") or ""},
        "listeners": get_host_listeners(aid),
        "nics": net["nics"],
        "routes": net["routes"],
        "hygiene": hygiene,
        "local_certs": certs,
        "sbom": sbom,
        "fim": fim,
    })


@router.get("/agent-telemetry", response_class=HTMLResponse)
def page_agent_telemetry(request: Request, asset_id: int = 0, tab: str = "listeners", u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    allowed = _allowed_orgs(u)
    assets = _scoped_assets(allowed)
    amap = {int(a["id"]): a for a in assets}
    if asset_id and int(asset_id) not in amap:
        asset_id = 0

    def _filt(sql: str):
        if asset_id:
            return _scope_rows(q(sql + " WHERE asset_id=?", (int(asset_id),)), amap)
        return _scope_rows(q(sql), amap)

    listeners = _filt("SELECT * FROM agent_listeners")
    nics = _filt("SELECT * FROM agent_nics")
    for n in nics:
        try:
            n["cidrs"] = json.loads(n.get("cidrs_json") or "[]")
        except ValueError:
            n["cidrs"] = []
    routes = _filt("SELECT * FROM agent_routes")
    hygiene = _filt("SELECT * FROM agent_hygiene")
    certs = _filt("SELECT * FROM agent_local_certs")
    for c in certs:
        try:
            c["sans"] = json.loads(c.get("sans_json") or "[]")
        except ValueError:
            c["sans"] = []
    sboms = _filt("SELECT * FROM agent_sbom_snapshots")
    for s in sboms:
        try:
            s["top_packages"] = json.loads(s.get("top_packages_json") or "[]")
        except ValueError:
            s["top_packages"] = []

    target_assets = [amap[int(asset_id)]] if asset_id else assets
    fim_map = _fim_status_map([a["name"] for a in target_assets])
    reporting_ids = {int(r["asset_id"]) for r in (listeners + nics + routes + hygiene + certs + sboms)}
    expiring_n = sum(1 for c in certs if c.get("days_left") is not None and int(c["days_left"]) <= 30)
    high_hyg_n = sum(1 for h in hygiene if h.get("severity") in ("Critical", "High"))

    valid_tabs = ("listeners", "network", "hygiene", "certs_sbom", "fim")
    active_tab = tab if tab in valid_tabs else "listeners"

    return render(
        request,
        "agent_telemetry.html",
        u,
        assets=assets,
        asset_id=asset_id,
        active_tab=active_tab,
        listeners=listeners,
        nics=nics,
        routes=routes,
        hygiene=hygiene,
        certs=certs,
        sboms=sboms,
        fim_rows=list(fim_map.values()),
        stats={
            "hosts": len(reporting_ids),
            "listeners": len(listeners),
            "nics": len(nics),
            "routes": len(routes),
            "hygiene": len(hygiene),
            "high_hygiene": high_hyg_n,
            "certs": len(certs),
            "expiring": expiring_n,
            "sbom_pkgs": sum(int(s.get("pkg_count") or 0) for s in sboms),
            "fim_open": sum(int(v.get("open_events") or 0) for v in fim_map.values()),
        },
    )


# ------------------------------------------------------------------ Prometheus / OpenMetrics Exporter

def _safe_rows(sql: str) -> list[dict]:
    try:
        return [dict(r) for r in q(sql)]
    except Exception:
        return []


def render_prometheus_metrics(allowed_org_ids: set[int] | None = None) -> str:
    """Render org-scoped MMIT fleet, SBOM/OSV, threat-intel, cloud-radar, and ticket gauges in Prometheus text 0.0.4 format."""
    def _in_scope(oid) -> bool:
        if allowed_org_ids is None:
            return True
        if 0 in allowed_org_ids:
            return True
        return oid is not None and int(oid) in allowed_org_ids

    def _bucket(rows: list[dict], org_col: str = "org_id", value_fn=None) -> dict[int, float]:
        out: dict[int, float] = {}
        for r in rows:
            raw_oid = r.get(org_col)
            if not _in_scope(raw_oid):
                continue
            oid = int(raw_oid) if raw_oid is not None else 0
            inc = float(value_fn(r)) if value_fn else 1.0
            out[oid] = out.get(oid, 0.0) + inc
        return out

    assets_by_org = _bucket(_safe_rows("SELECT id, org_id FROM assets"))
    sboms_by_org = _bucket(_safe_rows("SELECT asset_id, org_id FROM agent_sbom_snapshots"))
    osv_rows = _safe_rows("SELECT org_id, vuln_count FROM sbom_osv_findings")
    osv_vuln_pkgs = _bucket([r for r in osv_rows if int(r.get("vuln_count") or 0) > 0])
    osv_adv_total = _bucket(osv_rows, value_fn=lambda r: int(r.get("vuln_count") or 0))
    certs_exp_30d = _bucket([
        r for r in _safe_rows("SELECT org_id, days_left FROM agent_local_certs")
        if r.get("days_left") is not None and int(r["days_left"]) <= 30
    ])
    iocs_by_org = _bucket(_safe_rows("SELECT org_id FROM threat_intel_iocs"))
    cloud_degraded = _bucket([
        r for r in _safe_rows("SELECT org_id, indicator, active_incidents FROM sp_upstream_providers")
        if str(r.get("indicator") or "none") not in ("none", "operational") or int(r.get("active_incidents") or 0) > 0
    ])
    tickets_open = _bucket([
        r for r in _safe_rows("SELECT org_id, status FROM tickets")
        if str(r.get("status") or "").lower() not in ("closed", "resolved", "done")
    ])

    metrics = [
        ("mmit_assets_total", "Total managed CMDB assets per organization", assets_by_org),
        ("mmit_sbom_snapshots_total", "Agent 2.5.0 SBOM snapshots collected per organization", sboms_by_org),
        ("mmit_sbom_osv_vulnerable_packages", "Packages with >=1 OSV.dev advisory per organization", osv_vuln_pkgs),
        ("mmit_sbom_osv_advisories_total", "Total matched OSV.dev advisories across agent SBOMs per organization", osv_adv_total),
        ("mmit_local_certs_expiring_30d", "Agent-discovered TLS certificates expiring within 30 days per organization", certs_exp_30d),
        ("mmit_threat_iocs_total", "Synced threat-intelligence IOCs per organization", iocs_by_org),
        ("mmit_upstream_cloud_degraded", "Upstream Cloud & SaaS providers currently degraded per organization", cloud_degraded),
        ("mmit_tickets_open_total", "Open ITSM tickets per organization", tickets_open),
    ]

    lines: list[str] = []
    for name, help_text, buckets in metrics:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        if not buckets:
            lines.append(f'{name}{{org_id="0"}} 0')
        else:
            for oid in sorted(buckets):
                val = buckets[oid]
                val_str = str(int(val)) if val == int(val) else f"{val:.4f}"
                lines.append(f'{name}{{org_id="{oid}"}} {val_str}')
    return "\n".join(lines) + "\n"


@router.get("/api/v1/metrics/prometheus")
def api_metrics_prometheus(request: Request):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq
    from .apiq import ApiError

    # Support either Bearer API token (assets:read) or authenticated web session
    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "assets:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        body = render_prometheus_metrics(allowed)
    else:
        u = user(request)
        require(u, *VIEW)
        allowed = None if u.get("is_platform_admin") else set(ten.view_orgs(u))
        body = render_prometheus_metrics(allowed)
    return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8")


# ------------------------------------------------------------------ Executive / CTO Enterprise Readiness Posture

def compute_executive_posture(allowed_org_ids: set[int] | None = None) -> dict:
    """Compute org-scoped 0-100 Enterprise Readiness Score (A-F) across fleet, supply-chain, certs/threat, and cloud/ops."""
    def _in_scope(r: dict) -> bool:
        if allowed_org_ids is None or 0 in allowed_org_ids:
            return True
        oid = r.get("org_id")
        return oid is not None and int(oid) in allowed_org_ids

    assets = [r for r in _safe_rows("SELECT id, org_id, status FROM assets") if _in_scope(r)]
    sboms = [r for r in _safe_rows("SELECT asset_id, org_id, pkg_count FROM agent_sbom_snapshots") if _in_scope(r)]
    osv = [r for r in _safe_rows("SELECT org_id, asset_id, pkg_name, vuln_count, max_epss, kev_hits FROM sbom_osv_findings") if _in_scope(r)]
    certs = [r for r in _safe_rows("SELECT org_id, days_left FROM agent_local_certs") if _in_scope(r)]
    shadow_certs = [
        r for r in _safe_rows("SELECT org_id, shadow_cert FROM cert_ct_discoveries")
        if _in_scope(r) and int(r.get("shadow_cert") or 0) == 1
    ]
    iocs = [r for r in _safe_rows("SELECT org_id, feed FROM threat_intel_iocs") if _in_scope(r)]
    upstream = [r for r in _safe_rows("SELECT org_id, provider_name, indicator, active_incidents FROM sp_upstream_providers") if _in_scope(r)]
    tickets = [
        r for r in _safe_rows("SELECT org_id, status, priority FROM tickets")
        if _in_scope(r) and str(r.get("status") or "").lower() not in ("closed", "resolved", "done")
    ]

    vuln_pkgs = sum(1 for r in osv if int(r.get("vuln_count") or 0) > 0)
    total_advisories = sum(int(r.get("vuln_count") or 0) for r in osv)
    expiring_30d = sum(1 for r in certs if r.get("days_left") is not None and int(r["days_left"]) <= 30)
    degraded_cloud = [
        r.get("provider_name") or "unknown"
        for r in upstream
        if str(r.get("indicator") or "none") not in ("none", "operational") or int(r.get("active_incidents") or 0) > 0
    ]

    score = 100
    actions: list[str] = []
    if vuln_pkgs > 0:
        ded = min(25, vuln_pkgs * 2)
        score -= ded
        actions.append(f"Patch {vuln_pkgs} vulnerable OS/agent package(s) ({total_advisories} OSV.dev advisories)")
    if expiring_30d > 0:
        ded = min(20, expiring_30d * 5)
        score -= ded
        actions.append(f"Renew {expiring_30d} local TLS certificate(s) expiring within 30 days")
    if len(shadow_certs) > 0:
        ded = min(15, len(shadow_certs) * 3)
        score -= ded
        actions.append(f"Review {len(shadow_certs)} shadow certificate(s) discovered in public CT logs")
    if degraded_cloud:
        ded = min(15, len(degraded_cloud) * 5)
        score -= ded
        actions.append(f"Monitor {len(degraded_cloud)} degraded upstream cloud/SaaS provider(s): {', '.join(degraded_cloud[:4])}")
    if len(tickets) > 10:
        ded = min(10, (len(tickets) - 10) // 2 + 2)
        score -= ded
        actions.append(f"Burn down {len(tickets)} open ITSM tickets")
    if assets and not sboms:
        score -= 10
        actions.append("Enroll Agent 2.5.0 SBOM snapshots across managed servers")

    eol_rows = [r for r in _safe_rows("SELECT org_id, status FROM asset_eol_status") if _in_scope(r)]
    eol_assets = sum(1 for r in eol_rows if r.get("status") == "eol")
    approaching_eol = sum(1 for r in eol_rows if r.get("status") == "approaching_eol")
    supported_eol = sum(1 for r in eol_rows if r.get("status") == "supported")
    high_epss_pkgs = sum(1 for r in osv if float(r.get("max_epss") or 0.0) >= 0.10)
    kev_pkgs = sum(1 for r in osv if int(r.get("kev_hits") or 0) > 0)
    if kev_pkgs > 0:
        score -= min(20, kev_pkgs * 8)
        actions.insert(0, f"Urgently patch {kev_pkgs} package(s) matching CISA KEV active exploitation")
    elif high_epss_pkgs > 0:
        score -= min(12, high_epss_pkgs * 3)
        actions.insert(0, f"Prioritize {high_epss_pkgs} high-EPSS (>=10%) vulnerable package(s) from Agent SBOMs")
    if eol_assets > 0:
        score -= min(15, eol_assets * 5)
        actions.append(f"Replace or upgrade {eol_assets} End-of-Life OS server(s) flagged by EOL Radar")
    elif approaching_eol > 0:
        score -= min(8, approaching_eol * 2)
        actions.append(f"Plan OS upgrades for {approaching_eol} server(s) approaching EOL within 180 days")

    score = max(0, min(100, int(score)))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    if not actions:
        actions.append("All monitored fleet, SBOM, certificate, and upstream cloud controls are green")

    return {
        "score": score,
        "grade": grade,
        "generated_at": now(),
        "pillars": {
            "fleet": {
                "assets_total": len(assets),
                "sbom_snapshots": len(sboms),
                "eol_assets": eol_assets,
                "approaching_eol_assets": approaching_eol,
                "supported_eol_assets": supported_eol,
            },
            "supply_chain": {
                "osv_packages_scanned": len(osv),
                "vulnerable_packages": vuln_pkgs,
                "total_advisories": total_advisories,
                "high_epss_packages": high_epss_pkgs,
                "kev_matched_packages": kev_pkgs,
            },
            "certs_and_threat": {
                "local_certs_expiring_30d": expiring_30d,
                "shadow_certs_ct": len(shadow_certs),
                "threat_iocs_synced": len(iocs),
            },
            "cloud_and_ops": {
                "upstream_providers_tracked": len(upstream),
                "upstream_degraded_count": len(degraded_cloud),
                "upstream_degraded": degraded_cloud,
                "open_tickets": len(tickets),
            },
        },
        "top_actions": actions[:5],
    }


@router.get("/api/v1/executive/posture")
def api_executive_posture(request: Request):
    from fastapi.responses import JSONResponse
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "assets:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        data = compute_executive_posture(allowed)
    else:
        u = user(request)
        require(u, *VIEW)
        allowed = None if u.get("is_platform_admin") else set(ten.view_orgs(u))
        data = compute_executive_posture(allowed)
    return JSONResponse(data)


# ------------------------------------------------------------------ Fleet OS Lifecycle / EOL Radar (endoflife.date)

_EOL_SCHEMA = """
CREATE TABLE IF NOT EXISTS asset_eol_status (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER,
    asset_id INTEGER NOT NULL UNIQUE,
    asset_name TEXT NOT NULL DEFAULT '',
    os_version TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    cycle TEXT NOT NULL DEFAULT '',
    eol_date TEXT NOT NULL DEFAULT '',
    days_to_eol INTEGER,
    status TEXT NOT NULL DEFAULT 'unknown',
    latest_version TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_asset_eol_org ON asset_eol_status(org_id, status);
"""

_EOL_ALLOWED_HOSTS = frozenset({"endoflife.date"})
_EOL_MAX_BYTES = 2 * 1024 * 1024
_EOL_PRODUCTS = frozenset({"ubuntu", "rocky-linux", "rhel", "fedora", "debian", "windows-server"})


def ensure_eol_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_EOL_SCHEMA)


def parse_os_product_cycle(os_version: str) -> tuple[str, str] | None:
    """Map CMDB os_version string to an endoflife.date (product, cycle) pair."""
    import re
    s = (os_version or "").strip()
    if not s:
        return None
    low = s.lower()
    if "ubuntu" in low:
        m = re.search(r"(\d{2}\.\d{2})", low)
        return ("ubuntu", m.group(1)) if m else None
    if "rocky" in low:
        m = re.search(r"(\d+)", low)
        return ("rocky-linux", m.group(1)) if m else None
    if "red hat" in low or "rhel" in low:
        m = re.search(r"(\d+)", low)
        return ("rhel", m.group(1)) if m else None
    if "fedora" in low:
        m = re.search(r"(\d+)", low)
        return ("fedora", m.group(1)) if m else None
    if "debian" in low:
        m = re.search(r"(\d+)", low)
        return ("debian", m.group(1)) if m else None
    if "windows server" in low:
        m = re.search(r"(20\d{2})", low)
        return ("windows-server", m.group(1)) if m else None
    return None


def fetch_eol_product(product: str, *, base_url: str = "https://endoflife.date", timeout: int = 12) -> list[dict]:
    import urllib.parse
    import httpx

    prod = (product or "").strip().lower()
    if prod not in _EOL_PRODUCTS:
        raise ValueError(f"Unsupported EOL product: {prod}")
    url = (base_url or "https://endoflife.date").rstrip("/") + f"/api/{prod}.json"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _EOL_ALLOWED_HOSTS:
        raise ValueError("EOL base URL must be https://endoflife.date")

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", "User-Agent": "MMIT-EOL-Radar/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _EOL_MAX_BYTES:
                    raise ValueError("endoflife.date response exceeded 2 MiB limit")
            data = json.loads(buf.decode("utf-8", errors="replace"))
            return data if isinstance(data, list) else []


def sync_fleet_os_eol(
    org_ids: set[int] | None = None,
    *,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Correlate CMDB asset OS versions against live endoflife.date release cycles."""
    from datetime import date

    ensure_eol_schema()
    from .. import db as _db
    assets = _db.q("SELECT id, name, os_version, org_id FROM assets WHERE COALESCE(os_version,'') != ''")
    scoped = [
        a for a in assets
        if org_ids is None or (a.get("org_id") is not None and int(a["org_id"]) in org_ids)
    ]

    parsed_assets = []
    products_needed: set[str] = set()
    for a in scoped:
        pc = parse_os_product_cycle(a.get("os_version") or "")
        if pc:
            parsed_assets.append((a, pc[0], pc[1]))
            products_needed.add(pc[0])

    fn = fetcher or fetch_eol_product
    catalog: dict[str, dict[str, dict]] = {}
    errors: list[str] = []
    for prod in sorted(products_needed):
        try:
            cycles = fn(prod)
            catalog[prod] = {str(c.get("cycle") or ""): c for c in cycles if isinstance(c, dict)}
        except Exception as exc:
            errors.append(f"{prod}: {str(exc)[:100]}")

    today = date.today()
    checked = 0
    counts = {"eol": 0, "approaching_eol": 0, "supported": 0, "unknown": 0}
    ts = _db.now()
    for a, prod, cyc in parsed_assets:
        info = catalog.get(prod, {}).get(cyc)
        if not info:
            status, eol_str, days_left, latest = "unknown", "", None, ""
        else:
            raw_eol = info.get("eol")
            latest = str(info.get("latest") or "")
            if raw_eol is True:
                status, eol_str, days_left = "eol", "reached", -1
            elif raw_eol is False or not raw_eol:
                status, eol_str, days_left = "supported", "active", None
            else:
                eol_str = str(raw_eol)[:10]
                try:
                    dt = date.fromisoformat(eol_str)
                    days_left = (dt - today).days
                    if days_left < 0:
                        status = "eol"
                    elif days_left <= 180:
                        status = "approaching_eol"
                    else:
                        status = "supported"
                except ValueError:
                    status, days_left = "unknown", None
        counts[status] = counts.get(status, 0) + 1
        _db.ex(
            "INSERT INTO asset_eol_status(org_id, asset_id, asset_name, os_version, product, cycle, eol_date, days_to_eol, status, latest_version, checked_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(asset_id) DO UPDATE SET org_id=excluded.org_id, asset_name=excluded.asset_name, "
            "os_version=excluded.os_version, product=excluded.product, cycle=excluded.cycle, eol_date=excluded.eol_date, "
            "days_to_eol=excluded.days_to_eol, status=excluded.status, latest_version=excluded.latest_version, checked_at=excluded.checked_at",
            (a.get("org_id"), int(a["id"]), a.get("name") or "", a.get("os_version") or "", prod, cyc, eol_str, days_left, status, latest, ts),
        )
        checked += 1

    if audit_user is not None:
        audit(audit_user, f"Fleet OS EOL sync: checked={checked} eol={counts['eol']} approaching={counts['approaching_eol']}")
    return {
        "provider": "endoflife.date",
        "assets_checked": checked,
        "products_queried": sorted(catalog.keys()),
        "summary": counts,
        "errors": errors,
        "checked_at": ts,
    }


@router.post("/assets/eol-sync")
def assets_eol_sync_route(u=Depends(user)):
    require(u, *EDIT)
    oids = None if u.get("is_platform_admin") else {o["id"] for o in _ten().writable_orgs(u)}
    if oids is not None and not oids:
        raise HTTPException(403, "Read-only tenant role")
    res = sync_fleet_os_eol(oids, audit_user=u)
    return JSONResponse(res)


@router.get("/api/v1/assets/eol-radar")
def api_assets_eol_radar(request: Request, org: int = 0):
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        tok = apiq.authenticate(request, "assets:read")
        allowed = set(apiq.allowed_orgs(tok))
        if not allowed:
            raise ApiError(403, "forbidden", "Token has no organization access")
        view = None if 0 in allowed else allowed
    else:
        u = user(request)
        require(u, *VIEW)
        v = _ten().view_orgs(u, org)
        view = None if v is None else set(v)

    ensure_eol_schema()
    from .. import db as _db
    rows = _db.q(
        "SELECT org_id, asset_id, asset_name, os_version, product, cycle, eol_date, days_to_eol, status, latest_version, checked_at "
        "FROM asset_eol_status ORDER BY CASE status WHEN 'eol' THEN 0 WHEN 'approaching_eol' THEN 1 WHEN 'supported' THEN 2 ELSE 3 END, asset_name ASC"
    )
    items = [
        dict(r) for r in rows
        if view is None or (r.get("org_id") is not None and int(r["org_id"]) in view)
    ]
    summary = {"eol": 0, "approaching_eol": 0, "supported": 0, "unknown": 0}
    for it in items:
        summary[it["status"]] = summary.get(it["status"], 0) + 1
    if auth_hdr.lower().startswith("bearer "):
        col_names = ["org_id", "asset_id", "asset_name", "os_version", "product", "cycle", "eol_date", "days_to_eol", "status", "latest_version", "checked_at"]
        col_specs = [(c, c, "int" if c in ("org_id", "asset_id", "days_to_eol") else "text") for c in col_names]
        return apiq.listing_py(request, tok, "asset_eol_status", items, col_specs, set(col_names))
    return JSONResponse({"assets": items, "summary": summary, "count": len(items)})


@router.get("/executive/posture", response_class=HTMLResponse)
def executive_posture_page(request: Request, org: int = 0, msg: str = "", u=Depends(user)):
    from .. import db as _db
    require(u, *VIEW)
    v = _ten().view_orgs(u, org)
    allowed = None if v is None else set(v)
    ensure_eol_schema()
    posture = compute_executive_posture(allowed)
    eol_rows = _db.q(
        "SELECT asset_name, os_version, product, cycle, eol_date, days_to_eol, status, latest_version, checked_at "
        "FROM asset_eol_status ORDER BY CASE status WHEN 'eol' THEN 0 WHEN 'approaching_eol' THEN 1 WHEN 'supported' THEN 2 ELSE 3 END, asset_name ASC LIMIT 50"
    )
    return page(
        request,
        "exec_posture.html",
        u=u,
        msg=msg,
        posture=posture,
        eol_rows=eol_rows,
        can_edit=u["role"] in EDIT,
    )


# ---------------------------------------------------------------------------
# Pillar 71: Endpoint Agent Telemetry Freshness, Local Cert & SBOM Hygiene Auditor
# ---------------------------------------------------------------------------
def audit_agent_telemetry_hygiene(org_id=None) -> dict:
    """Audit endpoint agent hygiene findings, local certs, SBOM freshness, and EOL status."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    if org_id is not None:
        hyg_rows = _safe("SELECT id, asset_id, kind, principal, detail, severity, collected_ts FROM agent_hygiene WHERE org_id=?", (org_id,))
        cert_rows = _safe("SELECT id, asset_id, path, subject, not_after, days_left, collected_ts FROM agent_local_certs WHERE org_id=?", (org_id,))
        sbom_rows = _safe("SELECT id, asset_id, pkg_manager, pkg_count, collected_ts FROM agent_sbom_snapshots WHERE org_id=?", (org_id,))
        eol_rows = _safe("SELECT id, asset_id, asset_name, product, cycle, status, days_to_eol FROM asset_eol_status WHERE org_id=?", (org_id,))
    else:
        hyg_rows = _safe("SELECT id, asset_id, kind, principal, detail, severity, collected_ts FROM agent_hygiene")
        cert_rows = _safe("SELECT id, asset_id, path, subject, not_after, days_left, collected_ts FROM agent_local_certs")
        sbom_rows = _safe("SELECT id, asset_id, pkg_manager, pkg_count, collected_ts FROM agent_sbom_snapshots")
        eol_rows = _safe("SELECT id, asset_id, asset_name, product, cycle, status, days_to_eol FROM asset_eol_status")

    findings = []
    score = 100

    for h in hyg_rows:
        sev = (h.get("severity") or "").lower()
        if sev == "critical":
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "AGENT_HYGIENE_CRITICAL",
                "asset_id": h.get("asset_id"),
                "detail": f"Critical agent hygiene issue ({h.get('kind')}) on asset {h.get('asset_id')}: {h.get('detail') or h.get('principal')}",
                "remediation": "Remediate critical endpoint hygiene finding and verify next telemetry heartbeat.",
            })
        elif sev == "high":
            score -= 10
            findings.append({
                "severity": "high",
                "code": "AGENT_HYGIENE_HIGH",
                "asset_id": h.get("asset_id"),
                "detail": f"High-severity agent hygiene issue ({h.get('kind')}) on asset {h.get('asset_id')}",
                "remediation": "Address high-severity endpoint hygiene finding per CIS/NIST baseline.",
            })

    expired_certs = 0
    expiring_certs = 0
    for c in cert_rows:
        dl = c.get("days_left")
        if dl is None:
            continue
        if int(dl) <= 0:
            expired_certs += 1
            score -= 20
            findings.append({
                "severity": "critical",
                "code": "AGENT_LOCAL_CERT_EXPIRED",
                "asset_id": c.get("asset_id"),
                "detail": f"Local host certificate {c.get('path')} expired ({dl}d left) on asset {c.get('asset_id')}.",
                "remediation": "Rotate expired local certificate via automated PKI renewal immediately.",
            })
        elif int(dl) <= 14:
            expiring_certs += 1
            score -= 8
            findings.append({
                "severity": "medium",
                "code": "AGENT_LOCAL_CERT_EXPIRING",
                "asset_id": c.get("asset_id"),
                "detail": f"Local host certificate {c.get('path')} expires in {dl}d on asset {c.get('asset_id')}.",
                "remediation": "Schedule automated certificate renewal before expiry window.",
            })

    stale_sboms = 0
    for s in sbom_rows:
        ts_raw = (s.get("collected_ts") or "").strip()
        if ts_raw:
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_d = (now - dt).days
                if age_d > 30:
                    stale_sboms += 1
                    score -= 8
                    findings.append({
                        "severity": "medium",
                        "code": "AGENT_SBOM_STALE",
                        "asset_id": s.get("asset_id"),
                        "detail": f"SBOM snapshot for asset {s.get('asset_id')} is {age_d}d old (>30d).",
                        "remediation": "Verify endpoint agent connectivity and refresh package SBOM snapshot.",
                    })
            except Exception:
                pass

    eol_hosts = 0
    for e in eol_rows:
        st = (e.get("status") or "").lower()
        if st == "eol" or (e.get("days_to_eol") is not None and int(e["days_to_eol"]) <= 0):
            eol_hosts += 1
            score -= 15
            findings.append({
                "severity": "high",
                "code": "AGENT_HOST_OS_EOL",
                "asset_id": e.get("asset_id"),
                "detail": f"Host {e.get('asset_name') or e.get('asset_id')} runs end-of-life {e.get('product')} {e.get('cycle')}.",
                "remediation": "Upgrade or decommission EOL operating system to maintain security patch support.",
            })

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["NIST SP 800-53 SI-7", "NIST SP 800-53 CM-8", "CIS Control 1 & 2", "CISA BOD 23-01"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "hygiene_records": len(hyg_rows),
            "local_certs": len(cert_rows),
            "expired_certs": expired_certs,
            "expiring_certs": expiring_certs,
            "sbom_snapshots": len(sbom_rows),
            "stale_sboms": stale_sboms,
            "eol_hosts": eol_hosts,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


@router.get("/api/v1/compliance/agent-telemetry-hygiene-audit")
def api_v1_agent_telemetry_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_agent_telemetry_hygiene(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# Endpoint Agent Telemetry, Local Cert & SBOM Hygiene Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Local Certs:** {s['local_certs']} (Expired: {s['expired_certs']}, Expiring <=14d: {s['expiring_certs']})",
            f"- **SBOM Snapshots:** {s['sbom_snapshots']} (Stale >30d: {s['stale_sboms']}) | **EOL Hosts:** {s['eol_hosts']}",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)
