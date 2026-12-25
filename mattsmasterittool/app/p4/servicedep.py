"""Service Dependency Map & Change Blast-Radius.

Tenant-scoped (org_id) dependency edges between assets and business services (applications),
cycle-safe BFS upstream/downstream blast-radius engine, Change Management preview integration,
clean offline SVG dependency map, and /api/v1 parity.
"""
from __future__ import annotations
from collections import deque
import sqlite3
from typing import Optional
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from .. import db
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Network", "Server", "ISSO", "Admin", "Auditor", "PM", "Help Desk")
WRITE_ROLES = ("Network", "Server", "ISSO", "Admin")

VALID_TYPES = ("asset", "service")
REL_TYPES = (
    ("depends_on", "Depends on"),
    ("hosts", "Hosts"),
    ("routes_for", "Routes traffic for"),
    ("authenticates", "Authenticates"),
    ("backs_up", "Backs up"),
)
REL_LABEL = dict(REL_TYPES)
REL_KEYS = frozenset(REL_LABEL)

CRIT_LEVELS = ("Critical", "High", "Medium", "Low")
CRIT_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

SCHEMA = """
CREATE TABLE IF NOT EXISTS service_dependencies(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  source_type TEXT NOT NULL,
  source_id INTEGER NOT NULL,
  target_type TEXT NOT NULL,
  target_id INTEGER NOT NULL,
  rel_type TEXT NOT NULL DEFAULT 'depends_on',
  criticality TEXT NOT NULL DEFAULT 'Medium',
  notes TEXT DEFAULT '',
  created_by TEXT DEFAULT '',
  created_ts TEXT DEFAULT '',
  UNIQUE(org_id, source_type, source_id, target_type, target_id, rel_type)
);
CREATE INDEX IF NOT EXISTS ix_svcdep_org ON service_dependencies(org_id);
CREATE INDEX IF NOT EXISTS ix_svcdep_src ON service_dependencies(source_type, source_id);
CREATE INDEX IF NOT EXISTS ix_svcdep_tgt ON service_dependencies(target_type, target_id);
"""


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


def _user_org(u):
    if not u:
        return None
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return None
    if u.get("org_id") is not None:
        return int(u["org_id"])
    try:
        sc = ten.scope_for_user(u["username"])
        if sc:
            return int(sorted(sc)[0])
    except Exception:
        pass
    return None


def _entity_lookup(entity_type: str, entity_id: int, allowed_orgs=None):
    """Return dict(type, id, name, org_id, site, criticality) or None if missing / out of tenant scope."""
    if entity_type == "asset":
        row = q("SELECT id, name, type, site, criticality, org_id FROM assets WHERE id=? AND COALESCE(demo,0)=0", (int(entity_id),), one=True)
        if not row:
            return None
        if allowed_orgs is not None:
            oid = row.get("org_id")
            if oid is None or int(oid) not in allowed_orgs:
                return None
        return {
            "type": "asset",
            "id": int(row["id"]),
            "name": row.get("name") or f"Asset #{row['id']}",
            "org_id": row.get("org_id"),
            "site": row.get("site") or "",
            "criticality": row.get("criticality") or "Medium",
        }
    if entity_type == "service":
        row = q("SELECT id, name, owner_group FROM applications WHERE id=?", (int(entity_id),), one=True)
        if not row:
            return None
        return {
            "type": "service",
            "id": int(row["id"]),
            "name": row.get("name") or f"Service #{row['id']}",
            "org_id": None,
            "site": row.get("owner_group") or "",
            "criticality": "High",
        }
    return None


def _all_entities_map(allowed_orgs=None):
    assets = {}
    for r in q("SELECT id, name, type, site, criticality, org_id FROM assets WHERE COALESCE(demo,0)=0"):
        if allowed_orgs is not None:
            oid = r.get("org_id")
            if oid is None or int(oid) not in allowed_orgs:
                continue
        assets[int(r["id"])] = {
            "type": "asset",
            "id": int(r["id"]),
            "name": r.get("name") or f"Asset #{r['id']}",
            "org_id": r.get("org_id"),
            "site": r.get("site") or "",
            "criticality": r.get("criticality") or "Medium",
        }
    services = {}
    for r in q("SELECT id, name, owner_group FROM applications"):
        services[int(r["id"])] = {
            "type": "service",
            "id": int(r["id"]),
            "name": r.get("name") or f"Service #{r['id']}",
            "org_id": None,
            "site": r.get("owner_group") or "",
            "criticality": "High",
        }
    return assets, services


def _resolve_node_meta(ntype: str, nid: int, assets_map: dict, services_map: dict):
    if ntype == "asset":
        return assets_map.get(int(nid)) or {
            "type": "asset", "id": int(nid), "name": f"Asset #{nid}", "org_id": None, "site": "", "criticality": "Medium"
        }
    return services_map.get(int(nid)) or {
        "type": "service", "id": int(nid), "name": f"Service #{nid}", "org_id": None, "site": "", "criticality": "Medium"
    }


def _directed_impact(edge: dict):
    """Return (provider_node, consumer_node) where changing provider impacts consumer downstream."""
    src = (edge["source_type"], int(edge["source_id"]))
    tgt = (edge["target_type"], int(edge["target_id"]))
    if edge["rel_type"] == "depends_on":
        return tgt, src
    return src, tgt


def create_dependency(
    org_id,
    source_type: str,
    source_id: int,
    target_type: str,
    target_id: int,
    rel_type: str = "depends_on",
    criticality: str = "Medium",
    notes: str = "",
    actor: str = "system",
    allowed_orgs=None,
):
    st = (source_type or "").strip().lower()
    tt = (target_type or "").strip().lower()
    rt = (rel_type or "depends_on").strip().lower()
    cr = (criticality or "Medium").strip().capitalize()
    if cr not in CRIT_LEVELS:
        raise ValueError(f"Criticality must be one of: {', '.join(CRIT_LEVELS)}")
    if st not in VALID_TYPES or tt not in VALID_TYPES:
        raise ValueError("Entity type must be 'asset' or 'service'")
    if rt not in REL_KEYS:
        raise ValueError(f"Relationship type must be one of: {', '.join(sorted(REL_KEYS))}")
    sid = int(source_id)
    tid = int(target_id)
    if (st, sid) == (tt, tid):
        raise ValueError("An item cannot depend on itself.")

    src = _entity_lookup(st, sid, allowed_orgs=allowed_orgs)
    if not src:
        raise LookupError("Source item not found")
    tgt = _entity_lookup(tt, tid, allowed_orgs=allowed_orgs)
    if not tgt:
        raise LookupError("Target item not found")

    # Resolve effective org_id and enforce single-tenant boundary between two assets
    eff_org = org_id
    if src["org_id"] is not None and tgt["org_id"] is not None and int(src["org_id"]) != int(tgt["org_id"]):
        raise LookupError("Cannot link items from different customers")
    if eff_org is None:
        eff_org = src["org_id"] if src["org_id"] is not None else tgt["org_id"]
    if eff_org is not None:
        if src["org_id"] is not None and int(src["org_id"]) != int(eff_org):
            raise LookupError("Source item is outside this customer")
        if tgt["org_id"] is not None and int(tgt["org_id"]) != int(eff_org):
            raise LookupError("Target item is outside this customer")
    if eff_org is None:
        eff_org = 0

    clean_notes = (notes or "").strip()[:500]
    ts = now()
    try:
        dep_id = ex(
            """INSERT INTO service_dependencies
               (org_id, source_type, source_id, target_type, target_id, rel_type, criticality, notes, created_by, created_ts)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (int(eff_org), st, sid, tt, tid, rt, cr, clean_notes, actor or "", ts),
        )
    except sqlite3.IntegrityError:
        raise FileExistsError("This dependency already exists.")

    audit({"username": actor or "system"}, "service_dep_add", target=f"{st}:{sid} {rt} {tt}:{tid} ({cr})", outcome="success", event_type="configuration")
    return {
        "id": int(dep_id),
        "org_id": int(eff_org),
        "source_type": st,
        "source_id": sid,
        "source_name": src["name"],
        "target_type": tt,
        "target_id": tid,
        "target_name": tgt["name"],
        "rel_type": rt,
        "rel_label": REL_LABEL[rt],
        "criticality": cr,
        "notes": clean_notes,
        "created_by": actor or "",
        "created_ts": ts,
    }


def delete_dependency(dep_id: int, org_id=None, allowed_orgs=None, actor: str = "system"):
    row = q("SELECT * FROM service_dependencies WHERE id=?", (int(dep_id),), one=True)
    if not row:
        raise LookupError("Dependency not found")
    roid = row.get("org_id")
    if allowed_orgs is not None:
        if roid is None or int(roid) not in allowed_orgs:
            raise LookupError("Dependency not found")
    elif org_id is not None and roid is not None and int(roid) != int(org_id):
        raise LookupError("Dependency not found")
    ex("DELETE FROM service_dependencies WHERE id=?", (int(dep_id),))
    audit({"username": actor or "system"}, "service_dep_delete", target=f"id={dep_id} {row['source_type']}:{row['source_id']} {row['rel_type']} {row['target_type']}:{row['target_id']}", outcome="success", event_type="configuration")
    return {"deleted": True, "id": int(dep_id)}


def list_dependencies(org_id=None, allowed_orgs=None):
    rows = q("SELECT * FROM service_dependencies ORDER BY id")
    assets_map, services_map = _all_entities_map(allowed_orgs=allowed_orgs)
    out = []
    for r in rows:
        roid = r.get("org_id")
        if allowed_orgs is not None:
            if roid is None or int(roid) not in allowed_orgs:
                continue
        elif org_id is not None and roid is not None and int(roid) != int(org_id):
            continue
        sm = _resolve_node_meta(r["source_type"], r["source_id"], assets_map, services_map)
        tm = _resolve_node_meta(r["target_type"], r["target_id"], assets_map, services_map)
        out.append({
            "id": int(r["id"]),
            "org_id": int(roid) if roid is not None else 0,
            "source_type": r["source_type"],
            "source_id": int(r["source_id"]),
            "source_name": sm["name"],
            "target_type": r["target_type"],
            "target_id": int(r["target_id"]),
            "target_name": tm["name"],
            "rel_type": r["rel_type"],
            "rel_label": REL_LABEL.get(r["rel_type"], r["rel_type"]),
            "criticality": r.get("criticality") or "Medium",
            "notes": r.get("notes") or "",
            "created_by": r.get("created_by") or "",
            "created_ts": r.get("created_ts") or "",
        })
    out.sort(key=lambda x: (x["source_name"].lower(), x["target_name"].lower(), x["rel_type"], x["id"]))
    return out


def _impact_tier(max_crit: str, total_downstream: int) -> str:
    if total_downstream <= 0:
        return "None"
    if max_crit == "Critical" or total_downstream >= 10:
        return "Critical"
    if max_crit == "High" or total_downstream >= 5:
        return "High"
    if max_crit == "Medium" or total_downstream >= 2:
        return "Medium"
    return "Low"


def _build_svg_layout(seed_nodes: list, upstream: list, downstream: list, edges: list):
    """Compute clean deterministic SVG coordinates (left=upstream, middle=focus, right=downstream) with zero inline styles."""
    columns = []
    if upstream:
        columns.append(("Upstream dependencies", upstream[:12], "up"))
    if seed_nodes:
        columns.append(("Selected item(s)", seed_nodes[:12], "seed"))
    if downstream:
        columns.append(("Downstream impact", downstream[:12], "down"))
    if not columns:
        return {"nodes": [], "edges": [], "width": 640, "height": 140}

    col_w = 240
    box_w = 190
    box_h = 44
    gap_y = 18
    pad_x = 24
    pad_y = 36
    max_rows = max(len(c[1]) for c in columns)
    width = pad_x * 2 + len(columns) * col_w
    height = max(160, pad_y + max_rows * (box_h + gap_y) + 24)

    pos = {}
    svg_nodes = []
    for ci, (title, items, role) in enumerate(columns):
        x = pad_x + ci * col_w
        for ri, item in enumerate(items):
            y = pad_y + ri * (box_h + gap_y)
            key = (item["type"], int(item["id"]))
            pos[key] = (x, y)
            label = item["name"] if len(item["name"]) <= 24 else item["name"][:23] + "…"
            sub = f"{item['type'].title()} · {item.get('criticality') or 'Medium'}"
            svg_nodes.append({
                "key": f"{item['type']}:{item['id']}",
                "x": x, "y": y, "w": box_w, "h": box_h,
                "tx": x + 10, "ty": y + 18, "sy": y + 34,
                "label": label, "sub": sub, "role": role,
                "crit": (item.get("criticality") or "Medium").lower(),
            })

    svg_edges = []
    seen_e = set()
    for e in edges:
        prov, cons = _directed_impact(e)
        if prov in pos and cons in pos:
            ek = (prov, cons, e["rel_type"])
            if ek in seen_e:
                continue
            seen_e.add(ek)
            x1, y1 = pos[prov]
            x2, y2 = pos[cons]
            sx = x1 + box_w if x2 >= x1 else x1
            ex_ = x2 if x2 >= x1 else x2 + box_w
            sy = y1 + box_h // 2
            ey = y2 + box_h // 2
            svg_edges.append({
                "x1": sx, "y1": sy, "x2": ex_, "y2": ey,
                "mx": (sx + ex_) // 2, "my": (sy + ey) // 2 - 4,
                "label": REL_LABEL.get(e["rel_type"], e["rel_type"]),
            })
    return {"nodes": svg_nodes, "edges": svg_edges, "width": width, "height": height}




def _safe_q_dep(sql: str, params: tuple = ()):
    try:
        return q(sql, params)
    except Exception:
        return []


def collect_blast_context(asset_ids, assets_map: dict, allowed_orgs=None) -> dict:
    """Enrich blast-radius assets with Agent 2.5.0 listening ports, local TLS certs, and DCIM rack/PDU power."""
    clean_ids = sorted({int(i) for i in (asset_ids or []) if str(i).isdigit()})
    empty_summary = {
        "listening_ports_count": 0,
        "exposed_ports_count": 0,
        "local_certs_count": 0,
        "expiring_certs_count": 0,
        "racks_count": 0,
        "single_feed_racks_count": 0,
        "shared_rack_peers_count": 0,
        "total_pdu_watts": 0.0,
    }
    if not clean_ids:
        return {
            "listening_ports": [],
            "local_certs": [],
            "power_exposure": [],
            "summary": empty_summary,
        }

    id_set = set(clean_ids)
    allowed = {int(x) for x in allowed_orgs} if allowed_orgs is not None else None

    def _row_org_ok(r) -> bool:
        if allowed is None:
            return True
        oid = r.get("org_id") if isinstance(r, dict) else None
        return oid is None or int(oid) in allowed

    def _aname(aid: int) -> str:
        meta = assets_map.get(int(aid))
        if meta and meta.get("name"):
            return meta["name"]
        return f"Asset #{aid}"

    # 1) Agent 2.5.0 listening ports (static SQL, filtered in Python to avoid dynamic IN clause)
    listening_ports = []
    for r in _safe_q_dep(
        """SELECT asset_id, org_id, proto, bind_addr, port, process_name, unit_name, state, collected_ts
           FROM agent_listeners
           ORDER BY asset_id, port, proto
           LIMIT 2000"""
    ):
        aid = int(r["asset_id"])
        if aid not in id_set or not _row_org_ok(r):
            continue
        bind = (r.get("bind_addr") or "").strip()
        if bind in ("*", ""):
            exposed = True
        else:
            try:
                import ipaddress
                exposed = ipaddress.ip_address(bind).is_unspecified
            except ValueError:
                exposed = False
        listening_ports.append({
            "asset_id": aid,
            "asset_name": _aname(aid),
            "proto": (r.get("proto") or "tcp").lower(),
            "bind_addr": bind or "*",
            "port": int(r.get("port") or 0),
            "process_name": r.get("process_name") or "",
            "unit_name": r.get("unit_name") or "",
            "exposed": exposed,
            "collected_ts": r.get("collected_ts") or "",
        })

    # 2) Agent 2.5.0 local TLS certificates
    local_certs = []
    for r in _safe_q_dep(
        """SELECT asset_id, org_id, path, subject, issuer, not_after, days_left, sha256, collected_ts
           FROM agent_local_certs
           ORDER BY COALESCE(days_left, 99999) ASC, asset_id ASC
           LIMIT 2000"""
    ):
        aid = int(r["asset_id"])
        if aid not in id_set or not _row_org_ok(r):
            continue
        dl = r.get("days_left")
        dl_int = int(dl) if dl is not None else None
        local_certs.append({
            "asset_id": aid,
            "asset_name": _aname(aid),
            "path": r.get("path") or "",
            "subject": r.get("subject") or "",
            "issuer": r.get("issuer") or "",
            "not_after": r.get("not_after") or "",
            "days_left": dl_int,
            "expired": dl_int is not None and dl_int < 0,
            "expiring_soon": dl_int is not None and dl_int <= 30,
            "sha256_short": (r.get("sha256") or "")[:16],
            "collected_ts": r.get("collected_ts") or "",
        })

    # 3) DCIM rack mounting, PDU power feeds, latest readings, and co-located rack peers
    mounts_all = _safe_q_dep(
        """SELECT m.asset_id, m.rack_id, m.u_start, m.u_size, m.label,
                  rk.name AS rack_name, rk.power_kw,
                  rw.name AS row_name, rm.name AS room_name, st.name AS site_name,
                  a.name AS asset_name, a.org_id AS org_id
           FROM dcim_mounts m
           LEFT JOIN dcim_racks rk ON rk.id = m.rack_id
           LEFT JOIN dcim_rows rw ON rw.id = rk.row_id
           LEFT JOIN dcim_rooms rm ON rm.id = rw.room_id
           LEFT JOIN dcim_sites st ON st.id = rm.site_id
           LEFT JOIN assets a ON a.id = m.asset_id
           WHERE m.asset_id IS NOT NULL
           ORDER BY m.rack_id, m.u_start
           LIMIT 2000"""
    )
    rack_peers_map: dict[int, list[dict]] = {}
    impacted_mounts = []
    for m in mounts_all:
        if not _row_org_ok(m):
            continue
        rid = int(m["rack_id"]) if m.get("rack_id") is not None else None
        aid = int(m["asset_id"])
        if rid is not None:
            rack_peers_map.setdefault(rid, []).append({
                "asset_id": aid,
                "name": m.get("asset_name") or _aname(aid),
            })
        if aid in id_set:
            impacted_mounts.append(m)

    # Latest PDU reading per pdu_id
    latest_reading: dict[int, float] = {}
    for rd in _safe_q_dep(
        """SELECT pdu_id, w, ts
           FROM dcim_pdu_readings
           ORDER BY ts DESC
           LIMIT 2000"""
    ):
        pid = int(rd["pdu_id"])
        if pid not in latest_reading and rd.get("w") is not None:
            latest_reading[pid] = float(rd["w"])

    pdus_by_rack: dict[int, list[dict]] = {}
    for pdu in _safe_q_dep(
        """SELECT p.id, p.rack_id, p.name, p.feed, p.outlets, p.measured_w,
                  c.panel, c.name AS circuit_name, c.volts, c.amps
           FROM dcim_pdus p
           LEFT JOIN dcim_circuits c ON c.id = p.circuit_id
           ORDER BY p.rack_id, p.feed, p.name
           LIMIT 1000"""
    ):
        if pdu.get("rack_id") is None:
            continue
        pid = int(pdu["id"])
        rid = int(pdu["rack_id"])
        watts = latest_reading.get(pid)
        if watts is None and pdu.get("measured_w") is not None:
            watts = float(pdu["measured_w"])
        pdus_by_rack.setdefault(rid, []).append({
            "id": pid,
            "name": pdu.get("name") or f"PDU #{pid}",
            "feed": (pdu.get("feed") or "A").strip().upper(),
            "circuit": pdu.get("circuit_name") or "",
            "panel": pdu.get("panel") or "",
            "volts": pdu.get("volts"),
            "amps": pdu.get("amps"),
            "watts": round(watts, 1) if watts is not None else None,
        })

    power_exposure = []
    seen_racks: set[int] = set()
    single_feed_racks: set[int] = set()
    shared_peer_ids: set[int] = set()
    counted_pdu_ids: set[int] = set()
    total_pdu_watts = 0.0

    for m in impacted_mounts:
        aid = int(m["asset_id"])
        rid = int(m["rack_id"]) if m.get("rack_id") is not None else None
        pdus = pdus_by_rack.get(rid, []) if rid is not None else []
        feeds = sorted({p["feed"] for p in pdus if p.get("feed")})
        if len(feeds) >= 2:
            redundancy = f"Redundant ({'+'.join(feeds)})"
            is_spof = False
        elif len(feeds) == 1:
            redundancy = f"Single-feed SPOF ({feeds[0]})"
            is_spof = True
        else:
            redundancy = "Unmapped"
            is_spof = False

        if rid is not None:
            seen_racks.add(rid)
            if is_spof:
                single_feed_racks.add(rid)
        for pdu in pdus:
            if pdu["id"] not in counted_pdu_ids and pdu["watts"] is not None:
                counted_pdu_ids.add(pdu["id"])
                total_pdu_watts += float(pdu["watts"])

        peers = [
            peer for peer in (rack_peers_map.get(rid, []) if rid is not None else [])
            if peer["asset_id"] not in id_set
        ]
        for peer in peers:
            shared_peer_ids.add(peer["asset_id"])

        loc_parts = [x for x in (m.get("site_name"), m.get("room_name"), m.get("row_name"), m.get("rack_name")) if x]
        u_start = m.get("u_start")
        u_size = m.get("u_size") or 1
        u_label = f"U{u_start} ({u_size}U)" if u_start is not None else ""
        power_exposure.append({
            "asset_id": aid,
            "asset_name": _aname(aid),
            "rack_id": rid,
            "rack_name": m.get("rack_name") or "",
            "location": " / ".join(loc_parts) or "Unassigned",
            "u_slot": u_label,
            "pdus": pdus,
            "feeds": feeds,
            "redundancy": redundancy,
            "power_spof": is_spof,
            "shared_rack_peers": peers,
        })

    summary = {
        "listening_ports_count": len(listening_ports),
        "exposed_ports_count": sum(1 for x in listening_ports if x["exposed"]),
        "local_certs_count": len(local_certs),
        "expiring_certs_count": sum(1 for x in local_certs if x["expiring_soon"]),
        "racks_count": len(seen_racks),
        "single_feed_racks_count": len(single_feed_racks),
        "shared_rack_peers_count": len(shared_peer_ids),
        "total_pdu_watts": round(total_pdu_watts, 1),
    }
    return {
        "listening_ports": listening_ports,
        "local_certs": local_certs,
        "power_exposure": power_exposure,
        "summary": summary,
    }


def compute_blast_radius(seeds, org_id=None, allowed_orgs=None, max_depth: int = 8):
    """Cycle-safe BFS blast-radius traversal from one or more (entity_type, entity_id) seeds."""
    depth_cap = max(1, min(int(max_depth or 8), 16))
    clean_seeds = []
    seen_seed = set()
    for st, sid in (seeds or []):
        if st in VALID_TYPES:
            key = (st, int(sid))
            if key not in seen_seed:
                seen_seed.add(key)
                clean_seeds.append(key)

    edges = list_dependencies(org_id=org_id, allowed_orgs=allowed_orgs)
    assets_map, services_map = _all_entities_map(allowed_orgs=allowed_orgs)

    down_adj = {}
    up_adj = {}
    for e in edges:
        prov, cons = _directed_impact(e)
        down_adj.setdefault(prov, []).append((cons, e))
        up_adj.setdefault(cons, []).append((prov, e))

    # Downstream BFS (cycle-safe with visited set)
    down_visited = set(clean_seeds)
    q_down = deque((s, 0, []) for s in clean_seeds)
    downstream = []
    cycles_detected = 0
    max_depth_reached = 0
    relevant_edges = []

    while q_down:
        cur, d, path = q_down.popleft()
        if d >= depth_cap:
            continue
        for nxt, edge in down_adj.get(cur, ()):
            relevant_edges.append(edge)
            if nxt in down_visited:
                cycles_detected += 1
                continue
            down_visited.add(nxt)
            nd = d + 1
            if nd > max_depth_reached:
                max_depth_reached = nd
            meta = _resolve_node_meta(nxt[0], nxt[1], assets_map, services_map)
            edge_crit = edge.get("criticality") or "Medium"
            node_crit = meta.get("criticality") or "Medium"
            eff_crit = edge_crit if CRIT_RANK.get(edge_crit, 0) >= CRIT_RANK.get(node_crit, 0) else node_crit
            nxt_path = path + [meta["name"]]
            downstream.append({
                "type": nxt[0],
                "id": nxt[1],
                "name": meta["name"],
                "site": meta["site"],
                "depth": nd,
                "criticality": eff_crit,
                "via_rel": edge["rel_type"],
                "via_label": REL_LABEL.get(edge["rel_type"], edge["rel_type"]),
                "path": " -> ".join(nxt_path),
            })
            q_down.append((nxt, nd, nxt_path))

    # Upstream BFS (cycle-safe with visited set)
    up_visited = set(clean_seeds)
    q_up = deque((s, 0) for s in clean_seeds)
    upstream = []
    while q_up:
        cur, d = q_up.popleft()
        if d >= depth_cap:
            continue
        for prev, edge in up_adj.get(cur, ()):
            relevant_edges.append(edge)
            if prev in up_visited:
                continue
            up_visited.add(prev)
            nd = d + 1
            meta = _resolve_node_meta(prev[0], prev[1], assets_map, services_map)
            upstream.append({
                "type": prev[0],
                "id": prev[1],
                "name": meta["name"],
                "site": meta["site"],
                "depth": nd,
                "criticality": edge.get("criticality") or meta.get("criticality") or "Medium",
                "via_rel": edge["rel_type"],
                "via_label": REL_LABEL.get(edge["rel_type"], edge["rel_type"]),
            })
            q_up.append((prev, nd))

    downstream.sort(key=lambda x: (x["depth"], -CRIT_RANK.get(x["criticality"], 0), x["name"].lower()))
    upstream.sort(key=lambda x: (x["depth"], -CRIT_RANK.get(x["criticality"], 0), x["name"].lower()))

    seed_nodes = []
    for st, sid in clean_seeds:
        meta = _resolve_node_meta(st, sid, assets_map, services_map)
        seed_nodes.append({
            "type": st, "id": sid, "name": meta["name"], "site": meta["site"], "criticality": meta["criticality"],
        })

    direct_cnt = sum(1 for x in downstream if x["depth"] == 1)
    trans_cnt = sum(1 for x in downstream if x["depth"] > 1)
    total_down = len(downstream)
    imp_assets = sum(1 for x in downstream if x["type"] == "asset")
    imp_services = sum(1 for x in downstream if x["type"] == "service")
    max_crit = max((x["criticality"] for x in downstream), key=lambda c: CRIT_RANK.get(c, 0), default="None")
    tier = _impact_tier(max_crit, total_down)

    if total_down == 0:
        summary = "No downstream dependencies recorded for the selected item(s)."
    else:
        summary = (
            f"Changing {len(clean_seeds)} item(s) may impact {total_down} downstream item(s) "
            f"({imp_assets} device(s), {imp_services} service(s); {direct_cnt} direct, {trans_cnt} indirect). "
            f"Highest impact level: {tier}."
        )

    svg = _build_svg_layout(seed_nodes, upstream, downstream, relevant_edges)
    spof_info = {"level": "none", "banner": "", "spof_hops": [], "ha_hops": []}
    try:
        from . import pathtrace as _pt
        seed_asset_ids = [sid for st, sid in clean_seeds if st == "asset"]
        if seed_asset_ids:
            spof_info = _pt.spof_assessment_for_assets(seed_asset_ids, org_id=org_id, allowed_orgs=allowed_orgs)
    except Exception:
        pass
    blast_asset_ids = [sid for st, sid in clean_seeds if st == "asset"] + [
        int(x["id"]) for x in downstream if x["type"] == "asset"
    ]
    telemetry_ctx = collect_blast_context(blast_asset_ids, assets_map, allowed_orgs=allowed_orgs)
    return {
        "spof_risk": spof_info,
        "spof_level": spof_info["level"],
        "spof_banner": spof_info["banner"],
        "telemetry": telemetry_ctx,
        "seeds": seed_nodes,
        "upstream": upstream,
        "downstream": downstream,
        "upstream_count": len(upstream),
        "direct_downstream_count": direct_cnt,
        "transitive_downstream_count": trans_cnt,
        "total_downstream_count": total_down,
        "impacted_assets_count": imp_assets,
        "impacted_services_count": imp_services,
        "max_criticality": max_crit,
        "impact_tier": tier,
        "max_depth": depth_cap,
        "max_depth_reached": max_depth_reached,
        "cycles_detected": cycles_detected,
        "summary": summary,
        "svg": svg,
    }


def change_blast_radius(change_id: int, org_id=None, allowed_orgs=None, max_depth: int = 8):
    """Compute blast-radius across all assets and services linked to a change request."""
    items = q("SELECT kind, ref_id FROM change_items WHERE change_id=? ORDER BY kind, ref_id", (int(change_id),))
    seeds = [(x["kind"], int(x["ref_id"])) for x in items if x["kind"] in VALID_TYPES]
    return compute_blast_radius(seeds, org_id=org_id, allowed_orgs=allowed_orgs, max_depth=max_depth)


# ---------------------------------------------------------------- Web UI routes
@router.get("/service-map", response_class=HTMLResponse)
def service_map_page(
    request: Request,
    u=Depends(user),
    focus_type: str = "",
    focus_id: str = "",
    msg: str = "",
):
    require(u, *VIEW_ROLES)
    oid = _user_org(u)
    deps = list_dependencies(org_id=oid)
    assets = q("SELECT id, name, type, site FROM assets WHERE COALESCE(demo,0)=0 ORDER BY name")
    services = q("SELECT id, name, owner_group FROM applications ORDER BY name")

    blast = None
    ft = (focus_type or "").strip().lower()
    fid = int(focus_id) if str(focus_id or "").isdigit() else None
    if ft in VALID_TYPES and fid is not None:
        if _entity_lookup(ft, fid, allowed_orgs={oid} if oid is not None else None):
            blast = compute_blast_radius([(ft, fid)], org_id=oid)
    elif deps:
        # Default preview on the first provider node so the visual map is immediately helpful
        prov, _ = _directed_impact(deps[0])
        blast = compute_blast_radius([prov], org_id=oid)
        ft, fid = prov[0], prov[1]

    return render(
        request,
        "service_map.html",
        u,
        deps=deps,
        assets=assets,
        services=services,
        rel_types=REL_TYPES,
        crit_levels=CRIT_LEVELS,
        can_write=_can_write(u),
        blast=blast,
        focus_type=ft,
        focus_id=fid,
        msg=msg,
    )


@router.post("/service-map/add")
def service_map_add(
    request: Request,
    u=Depends(user),
    source_type: str = Form("asset"),
    source_id: int = Form(...),
    target_type: str = Form("service"),
    target_id: int = Form(...),
    rel_type: str = Form("depends_on"),
    criticality: str = Form("Medium"),
    notes: str = Form(""),
):
    require(u, *WRITE_ROLES)
    if not _can_write(u):
        raise HTTPException(403, "Not permitted to edit service dependencies")
    oid = _user_org(u)
    allowed = {oid} if oid is not None else None
    try:
        create_dependency(
            org_id=oid,
            source_type=source_type,
            source_id=source_id,
            target_type=target_type,
            target_id=target_id,
            rel_type=rel_type,
            criticality=criticality,
            notes=notes,
            actor=u["username"],
            allowed_orgs=allowed,
        )
    except ValueError as e:
        return go("/service-map", str(e))
    except FileExistsError as e:
        return go("/service-map", str(e))
    except LookupError as e:
        raise HTTPException(404, str(e))
    return go("/service-map", "Dependency added")


@router.post("/service-map/{dep_id:int}/delete")
def service_map_delete(dep_id: int, u=Depends(user)):
    require(u, *WRITE_ROLES)
    if not _can_write(u):
        raise HTTPException(403, "Not permitted to delete service dependencies")
    oid = _user_org(u)
    try:
        delete_dependency(dep_id, org_id=oid, actor=u["username"])
    except LookupError:
        raise HTTPException(404, "Dependency not found")
    return go("/service-map", "Dependency removed")


# ---------------------------------------------------------------- /api/v1 parity
COLS_DEPS = [
    ("id", "Dependency number", "int"),
    ("org_id", "Customer", "int"),
    ("source_type", "Source type (asset or service)"),
    ("source_id", "Source ID", "int"),
    ("source_name", "Source name"),
    ("target_type", "Target type (asset or service)"),
    ("target_id", "Target ID", "int"),
    ("target_name", "Target name"),
    ("rel_type", "Relationship type"),
    ("rel_label", "Plain-English relationship label"),
    ("criticality", "Criticality (Critical, High, Medium, Low)"),
    ("notes", "Notes"),
    ("created_by", "Created by"),
    ("created_ts", "Created at"),
]


class DependencyIn(BaseModel):
    source_type: str = Field(..., description="'asset' or 'service'")
    source_id: int = Field(..., ge=1, description="Numeric ID of the source asset or service")
    target_type: str = Field(..., description="'asset' or 'service'")
    target_id: int = Field(..., ge=1, description="Numeric ID of the target asset or service")
    rel_type: str = Field("depends_on", description="depends_on, hosts, routes_for, authenticates, or backs_up")
    criticality: str = Field("Medium", description="Critical, High, Medium, or Low")
    notes: Optional[str] = Field("", max_length=500, description="Optional notes")
    org_id: Optional[int] = Field(None, description="Optional customer ID within token scope")


def _allowed_set(tok):
    return {int(i) for i in (tok.get("allowed") or [])}


def _blast_api_payload(res: dict):
    return {
        "seeds": res["seeds"],
        "upstream": res["upstream"],
        "downstream": res["downstream"],
        "upstream_count": res["upstream_count"],
        "direct_downstream_count": res["direct_downstream_count"],
        "transitive_downstream_count": res["transitive_downstream_count"],
        "total_downstream_count": res["total_downstream_count"],
        "impacted_assets_count": res["impacted_assets_count"],
        "impacted_services_count": res["impacted_services_count"],
        "max_criticality": res["max_criticality"],
        "impact_tier": res["impact_tier"],
        "max_depth": res["max_depth"],
        "max_depth_reached": res["max_depth_reached"],
        "cycles_detected": res["cycles_detected"],
        "summary": res["summary"],
        "telemetry": res.get("telemetry") or {},
    }


@router.get("/api/v1/dependencies")
def api_list_dependencies(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "assets:read")
    allowed = _allowed_set(tok)
    rows = list_dependencies(allowed_orgs=allowed) if allowed else []
    return apiq.listing_py(request, tok, "Service dependencies", rows, COLS_DEPS, tuple(c[0] for c in COLS_DEPS))


@router.post("/api/v1/dependencies", status_code=201)
async def api_create_dependency(request: Request, body: DependencyIn):
    from . import apiq
    tok = ten.api_auth(request, "assets:write")
    allowed = _allowed_set(tok)
    target_org = body.org_id if body.org_id is not None else tok.get("org_id")
    if target_org is not None and int(target_org) not in allowed:
        raise apiq.ApiError(403, "forbidden", "Requested customer is outside token scope")

    def _do():
        try:
            rec = create_dependency(
                org_id=target_org,
                source_type=body.source_type,
                source_id=body.source_id,
                target_type=body.target_type,
                target_id=body.target_id,
                rel_type=body.rel_type,
                criticality=body.criticality,
                notes=body.notes or "",
                actor=f"api:{tok['client_id']}",
                allowed_orgs=allowed,
            )
        except ValueError as e:
            raise apiq.ApiError(400, "invalid_dependency", str(e))
        except FileExistsError as e:
            raise apiq.ApiError(409, "duplicate_dependency", str(e))
        except LookupError as e:
            raise apiq.ApiError(404, "not_found", str(e))
        return 201, rec, {"Location": f"/api/v1/dependencies/{rec['id']}"}

    return apiq.idempotent(request, tok, body.model_dump(), _do)


@router.delete("/api/v1/dependencies/{dep_id}")
def api_delete_dependency(request: Request, dep_id: int):
    from . import apiq
    tok = ten.api_auth(request, "assets:write")
    allowed = _allowed_set(tok)
    try:
        return delete_dependency(dep_id, allowed_orgs=allowed, actor=f"api:{tok['client_id']}")
    except LookupError:
        raise apiq.ApiError(404, "not_found", "Dependency not found")


@router.get("/api/v1/dependencies/blast-radius")
def api_dependency_blast_radius(request: Request):
    from . import apiq
    tok = ten.api_auth(request, "assets:read")
    allowed = _allowed_set(tok)
    etype = (request.query_params.get("entity_type") or "").strip().lower()
    eid_raw = (request.query_params.get("entity_id") or "").strip()
    md_raw = (request.query_params.get("max_depth") or "8").strip()
    if etype not in VALID_TYPES:
        raise apiq.ApiError(400, "invalid_parameter", "entity_type must be 'asset' or 'service'")
    if not eid_raw.isdigit():
        raise apiq.ApiError(400, "invalid_parameter", "entity_id must be a positive integer")
    if not md_raw.isdigit():
        raise apiq.ApiError(400, "invalid_parameter", "max_depth must be an integer")
    eid = int(eid_raw)
    if not _entity_lookup(etype, eid, allowed_orgs=allowed):
        raise apiq.ApiError(404, "not_found", "Item not found")
    res = compute_blast_radius([(etype, eid)], allowed_orgs=allowed, max_depth=int(md_raw))
    apiq.log_read(tok, f"blast-radius {etype}:{eid}", res["total_downstream_count"])
    return _blast_api_payload(res)


@router.get("/api/v1/changes/{cid}/blast-radius")
def api_change_blast_radius(request: Request, cid: int):
    from . import apiq
    tok = ten.api_auth(request, "changes:read")
    allowed = _allowed_set(tok)
    ch = q("SELECT id, org_id FROM changes WHERE id=?", (int(cid),), one=True)
    if not ch:
        raise apiq.ApiError(404, "not_found", "Change request not found")
    coid = ch.get("org_id")
    if coid is None or int(coid) not in allowed:
        raise apiq.ApiError(404, "not_found", "Change request not found")
    md_raw = (request.query_params.get("max_depth") or "8").strip()
    if not md_raw.isdigit():
        raise apiq.ApiError(400, "invalid_parameter", "max_depth must be an integer")
    res = change_blast_radius(cid, allowed_orgs=allowed, max_depth=int(md_raw))
    apiq.log_read(tok, f"change blast-radius {cid}", res["total_downstream_count"])
    return _blast_api_payload(res)


def audit_service_dependency_spof(
    spof_fanin_threshold: int = 3,
) -> dict:
    """NIST SP 800-53 CP-2 / CP-10 / SC-5, ISO 22301 & SOC 2 A1.2 Service Dependency SPOF, Blast-Radius & Cycle Resilience Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    spof_fanin_threshold = max(2, min(int(spof_fanin_threshold or 3), 100))

    try:
        edges = q(
            "SELECT id, org_id, source_type, source_id, target_type, target_id, rel_type, criticality, notes FROM service_dependencies"
        )
    except Exception:
        edges = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    crit_fanin: dict[str, set[str]] = {}
    backed_up_targets: set[str] = set()
    critical_targets: set[str] = set()
    adj: dict[str, list[str]] = {}

    for e in edges:
        src = f"{e.get('source_type')}:{e.get('source_id')}"
        dst = f"{e.get('target_type')}:{e.get('target_id')}"
        rel = str(e.get("rel_type") or "depends_on").strip().lower()
        crit = str(e.get("criticality") or "Medium").strip()
        notes = str(e.get("notes") or "").strip()

        adj.setdefault(src, []).append(dst)
        if rel == "backs_up":
            backed_up_targets.add(dst)
            continue

        if crit in ("Critical", "High"):
            crit_fanin.setdefault(dst, set()).add(src)
        if crit == "Critical":
            critical_targets.add(dst)
            if not notes:
                _add(
                    "low",
                    "NIST CP-2 / CM-8",
                    "SVCDEP_CRITICAL_UNDOCUMENTED",
                    f"dep:{e.get('id')}:{src}->{dst}",
                    f"Critical dependency edge {src} -[{rel}]-> {dst} has no failover or runbook notes.",
                    "Document failover architecture, RTO/RPO, and contact ownership in the dependency notes.",
                )

    for dst, callers in sorted(crit_fanin.items()):
        if len(callers) >= spof_fanin_threshold:
            _add(
                "high",
                "NIST CP-10 / SC-5 / ISO 22301",
                "SVCDEP_CRITICAL_SPOF_FANIN",
                dst,
                f"Target '{dst}' is a high-blast-radius SPOF with {len(callers)} Critical/High inbound dependencies (threshold {spof_fanin_threshold}).",
                "Introduce active-active clustering, redundant upstream nodes, or regional failover to eliminate single-node cascade risk.",
            )

    # Cycle detection (3-color DFS)
    color: dict[str, int] = {}
    cycle_nodes: set[str] = set()

    def _dfs(u: str):
        color[u] = 1
        for v in adj.get(u, ()):
            st = color.get(v, 0)
            if st == 1:
                cycle_nodes.add(v)
            elif st == 0:
                _dfs(v)
        color[u] = 2

    for node in list(adj.keys()):
        if color.get(node, 0) == 0:
            _dfs(node)

    for cnode in sorted(cycle_nodes):
        _add(
            "critical",
            "NIST CP-10 / SOC 2 A1.2",
            "SVCDEP_CIRCULAR_DEPENDENCY",
            cnode,
            f"Circular service dependency cycle detected involving '{cnode}', risking cold-start / DR recovery deadlock.",
            "Break the dependency cycle by introducing an asynchronous queue, static fallback, or bootstrap tier.",
        )

    for ctarget in sorted(critical_targets):
        if ctarget not in backed_up_targets:
            _add(
                "medium",
                "NIST CP-9 / CP-2",
                "SVCDEP_CRITICAL_NO_BACKUP_EDGE",
                ctarget,
                f"Critical dependency target '{ctarget}' has no mapped 'backs_up' recovery dependency.",
                "Map the authoritative backup/replication asset with a 'backs_up' relationship for DR completeness.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 CP-2 / CP-10 / SC-5",
            "ISO 22301 Business Continuity & Blast-Radius Resilience",
            "SOC 2 A1.2 Availability & Recovery Dependencies",
        ],
        "thresholds": {
            "spof_fanin_threshold": spof_fanin_threshold,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "edges_audited": len(edges),
            "critical_targets": len(critical_targets),
            "spof_targets": sum(1 for c in crit_fanin.values() if len(c) >= spof_fanin_threshold),
            "cycle_nodes": len(cycle_nodes),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _service_dependency_spof_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Service Dependency SPOF, Blast-Radius & Cycle Resilience Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Topology:** edges={s['edges_audited']}, critical_targets={s['critical_targets']}, spof_targets={s['spof_targets']}, cycle_nodes={s['cycle_nodes']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CP-10 / ISO 22301 | CLEAN | service_dependencies | Zero SPOF fan-in, circular dependency, or unbacked critical target findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/service-dependency-spof-audit")
def api_service_dependency_spof_audit(
    request: Request,
    spof_fanin_threshold: int = 3,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_service_dependency_spof(spof_fanin_threshold=spof_fanin_threshold)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_service_dependency_spof_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
