"""DCIM: sites → rooms → rows → racks; rack elevation (front/rear, U positions, drag or assign CMDB assets); power (panel circuits → PDUs,
capacity with 80 % derate, allocated vs measured); patch panels; port-to-port cables with end-to-end trace through panels; space/power/cooling
capacity reports. Ties: asset page shows location + cabling; traced asset↔asset cables feed the topology map (proto 'cable')."""
import math, json
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go

SCHEMA = """
CREATE TABLE IF NOT EXISTS dcim_sites(id INTEGER PRIMARY KEY, name TEXT UNIQUE, address TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS dcim_rooms(id INTEGER PRIMARY KEY, site_id INTEGER, name TEXT, cooling_kw REAL DEFAULT 0, notes TEXT);
CREATE TABLE IF NOT EXISTS dcim_rows(id INTEGER PRIMARY KEY, room_id INTEGER, name TEXT);
CREATE TABLE IF NOT EXISTS dcim_racks(id INTEGER PRIMARY KEY, row_id INTEGER, name TEXT, u_height INTEGER DEFAULT 42, power_kw REAL DEFAULT 0, position INTEGER DEFAULT 0, notes TEXT);
CREATE TABLE IF NOT EXISTS dcim_mounts(id INTEGER PRIMARY KEY, rack_id INTEGER, asset_id INTEGER, label TEXT, kind TEXT DEFAULT 'device', u_start INTEGER, u_size INTEGER DEFAULT 1,
  face TEXT DEFAULT 'full', power_w REAL DEFAULT 0, ports INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS dcim_circuits(id INTEGER PRIMARY KEY, room_id INTEGER, panel TEXT, name TEXT, volts REAL DEFAULT 208, amps REAL DEFAULT 30, phase INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS dcim_pdus(id INTEGER PRIMARY KEY, rack_id INTEGER, circuit_id INTEGER, name TEXT, feed TEXT DEFAULT 'A', outlets INTEGER DEFAULT 24, measured_w REAL, asset_id INTEGER);
CREATE TABLE IF NOT EXISTS dcim_cables(id INTEGER PRIMARY KEY, a_mount INTEGER, a_port TEXT, b_mount INTEGER, b_port TEXT, label TEXT, ctype TEXT, color TEXT, length_m REAL, created TEXT, who TEXT);
"""
router = APIRouter()
ROLES = ("Network", "Server", "ISSO", "Help Desk")
EDIT = ("Network", "Server", "ISSO")
DERATE = 0.8

def circuit_w(c): return (c["volts"] or 0) * (c["amps"] or 0) * DERATE * (math.sqrt(3) if (c["phase"] or 1) == 3 else 1)

def rack_path(rid):
    return q("""SELECT k.id AS rack_id, k.name AS rack, r.id AS row_id, r.name AS row, m.id AS room_id, m.name AS room, s.id AS site_id, s.name AS site
                FROM dcim_racks k LEFT JOIN dcim_rows r ON r.id=k.row_id LEFT JOIN dcim_rooms m ON m.id=r.room_id LEFT JOIN dcim_sites s ON s.id=m.site_id WHERE k.id=?""", (rid,), one=True)

def _mounts_raw(rid, skip=None):
    """All mounts on a rack (unscoped) — used only for anonymous U-collision / capacity physics."""
    from . import tenancy as ten
    return ten.q_raw("SELECT * FROM dcim_mounts WHERE rack_id=? AND id!=?", (rid, skip or 0))

def occupied(rid, face, skip=None):
    used = set()
    for m in _mounts_raw(rid, skip):
        if face == "full" or m["face"] in ("full", face): used |= set(range(m["u_start"], m["u_start"] + m["u_size"]))
    return used

def _check_fit(rid, u_start, u_size, face, skip=None):
    k = q("SELECT u_height FROM dcim_racks WHERE id=?", (rid,), one=True)
    if not k: return "rack not found"
    if u_start < 1 or u_start + u_size - 1 > k["u_height"]: return f"U{u_start}–U{u_start + u_size - 1} is outside the {k['u_height']}U rack"
    clash = occupied(rid, face, skip) & set(range(u_start, u_start + u_size))
    return f"U{min(clash)} is already occupied" if clash else None

def rack_stats(k):
    ms = q("SELECT * FROM dcim_mounts WHERE rack_id=?", (k["id"],))  # scoped: co-tenant mounts hidden
    raw = _mounts_raw(k["id"])
    used = len(occupied(k["id"], "front") | occupied(k["id"], "rear")) if raw else 0
    front_used = len(occupied(k["id"], "front"))
    alloc = sum(m["power_w"] or 0 for m in ms)
    pdus = q("SELECT p.*, c.volts, c.amps, c.phase FROM dcim_pdus p LEFT JOIN dcim_circuits c ON c.id=p.circuit_id WHERE p.rack_id=?", (k["id"],))
    feeds = {}
    for p in pdus: feeds[p["feed"]] = feeds.get(p["feed"], 0) + (circuit_w(p) if p["volts"] else 0)
    cap = min(feeds.values()) if len(feeds) > 1 else sum(feeds.values())   # A/B redundant: usable = smallest feed
    meas = sum(p["measured_w"] or 0 for p in pdus) or None
    budget = (k["power_kw"] or 0) * 1000 or cap
    return {"u_total": k["u_height"], "u_used": front_used, "u_any": used, "u_free": k["u_height"] - front_used, "alloc_w": alloc, "meas_w": meas, "cap_w": cap, "budget_w": budget,
            "pct_u": round(100 * front_used / k["u_height"]) if k["u_height"] else 0, "pct_p": round(100 * (meas or alloc) / budget) if budget else 0, "redundant": len(feeds) > 1}

# ---------- trace ----------
def _end(mid):
    m = q("SELECT d.*, a.name AS asset FROM dcim_mounts d LEFT JOIN assets a ON a.id=d.asset_id WHERE d.id=?", (mid,), one=True)
    return m
def trace(mid, port, limit=32):
    """Follow cables from (mount, port). A patch panel passes front port N ↔ rear port N (ports named 'N' / 'rN')."""
    hops, seen, cur = [], set(), (mid, str(port))
    for _ in range(limit):
        if cur in seen: break
        seen.add(cur)
        c = q("SELECT * FROM dcim_cables WHERE (a_mount=? AND a_port=?) OR (b_mount=? AND b_port=?)", (cur[0], cur[1], cur[0], cur[1]), one=True)
        if not c: break
        far = (c["b_mount"], c["b_port"]) if (c["a_mount"], c["a_port"]) == cur else (c["a_mount"], c["a_port"])
        hops.append({"cable": c, "from": (_end(cur[0]), cur[1]), "to": (_end(far[0]), far[1])})
        fm = _end(far[0])
        if not fm or fm["kind"] != "patch": break
        p = far[1]; cur = (far[0], p[1:] if p.startswith("r") else "r" + p)   # pass through the panel
    return hops

def asset_links():
    """Asset↔asset end-to-end connections (for topology)."""
    out, done = [], set()
    for c in q("SELECT d.id, d.asset_id, c.a_mount, c.a_port, c.b_mount, c.b_port FROM dcim_cables c JOIN dcim_mounts d ON d.id IN (c.a_mount, c.b_mount) WHERE d.kind='device' AND d.asset_id IS NOT NULL"):
        port = c["a_port"] if c["a_mount"] == c["id"] else c["b_port"]
        h = trace(c["id"], port)
        if not h: continue
        end, eport = h[-1]["to"]
        if end and end["kind"] == "device" and end["asset_id"] and end["asset_id"] != c["asset_id"]:
            key = tuple(sorted([(c["asset_id"], port), (end["asset_id"], eport)]))
            if key not in done: done.add(key); out.append((c["asset_id"], port, end["asset_id"], end["asset"], eport, len(h)))
    return out

# ---------- pages ----------
@router.get("/dcim", response_class=HTMLResponse)
def dcim_home(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    from . import tenancy as ten
    orgs = q("SELECT id, name FROM orgs ORDER BY name") if u.get("is_platform_admin") else (
        [{"id": i, "name": (ten.q_raw("SELECT name FROM orgs WHERE id=?", (i,)) or [{"name": str(i)}])[0]["name"]}
         for i in (u.get("tenant_orgs") or [])]
    )
    sites = q("SELECT * FROM dcim_sites ORDER BY name")
    for s in sites:
        s["rooms"] = q("SELECT * FROM dcim_rooms WHERE site_id=? ORDER BY name", (s["id"],))
        for r in s["rooms"]:
            r["rows"] = q("SELECT * FROM dcim_rows WHERE room_id=? ORDER BY name", (r["id"],))
            for w in r["rows"]:
                w["racks"] = q("SELECT * FROM dcim_racks WHERE row_id=? ORDER BY position, name", (w["id"],))
                for k in w["racks"]: k["st"] = rack_stats(k)
    racks = q("SELECT * FROM dcim_racks"); st = [rack_stats(k) for k in racks]
    kpi = {"sites": len(sites), "racks": len(racks), "u_total": sum(s["u_total"] for s in st), "u_used": sum(s["u_used"] for s in st),
           "alloc_kw": round(sum(s["alloc_w"] for s in st) / 1000, 1), "cap_kw": round(sum(s["budget_w"] for s in st) / 1000, 1),
           "devices": q("SELECT COUNT(*) n FROM dcim_mounts WHERE kind='device'", one=True)["n"], "cables": q("SELECT COUNT(*) n FROM dcim_cables", one=True)["n"],
           "unracked": q("SELECT COUNT(*) n FROM assets WHERE COALESCE(demo,0)=0 AND type IN ('Server','Switch','Router','Firewall','Storage','Load Balancer','Hypervisor','PDU','UPS') AND id NOT IN (SELECT asset_id FROM dcim_mounts WHERE asset_id IS NOT NULL)", one=True)["n"]}
    return render(request, "dcim.html", u, sites=sites, kpi=kpi, msg=msg, orgs=orgs)

@router.post("/dcim/add/{what}")
def dcim_add(what: str, u=Depends(user), name: str = Form(...), parent: str = Form(""), extra: str = Form(""), extra2: str = Form(""),
             org_id: str = Form(""), shared: str = Form("")):
    """Create site/room/row/rack. Shared facility (org_id NULL) = global-admin only. Tenants stamp explicit org_id.
    Child under a parent inherits parent org when parent is tenant-owned; under shared parent tenant must pass org_id (cage)."""
    require(u, *EDIT); name = name.strip()
    from . import tenancy as ten
    oid = None
    if what == "site":
        oid = ten.facility_create_org(u, org_id, shared=bool(shared))
        nid = ex("INSERT INTO dcim_sites(name,address,org_id) VALUES(?,?,?)", (name, extra, oid))
    elif what == "room":
        parent_row = q("SELECT * FROM dcim_sites WHERE id=?", (int(parent),), one=True)
        if not parent_row: raise HTTPException(404, "Site not found")
        if parent_row.get("org_id") is not None:
            oid = ten.require_org_access(u, parent_row["org_id"], write=True)
        else:
            oid = ten.facility_create_org(u, org_id, shared=bool(shared) and u.get("is_platform_admin"))
        nid = ex("INSERT INTO dcim_rooms(site_id,name,cooling_kw,org_id) VALUES(?,?,?,?)", (int(parent), name, float(extra or 0), oid))
    elif what == "row":
        parent_row = q("SELECT * FROM dcim_rooms WHERE id=?", (int(parent),), one=True)
        if not parent_row: raise HTTPException(404, "Room not found")
        if parent_row.get("org_id") is not None:
            oid = ten.require_org_access(u, parent_row["org_id"], write=True)
        else:
            oid = ten.facility_create_org(u, org_id, shared=bool(shared) and u.get("is_platform_admin"))
        nid = ex("INSERT INTO dcim_rows(room_id,name,org_id) VALUES(?,?,?)", (int(parent), name, oid))
    elif what == "rack":
        parent_row = q("SELECT * FROM dcim_rows WHERE id=?", (int(parent),), one=True)
        if not parent_row: raise HTTPException(404, "Row not found")
        if parent_row.get("org_id") is not None:
            oid = ten.require_org_access(u, parent_row["org_id"], write=True)
        else:
            oid = ten.facility_create_org(u, org_id, shared=bool(shared) and u.get("is_platform_admin"))
        nid = ex("INSERT INTO dcim_racks(row_id,name,u_height,power_kw,org_id) VALUES(?,?,?,?,?)",
                 (int(parent), name, int(extra or 42), float(extra2 or 0), oid))
    else: raise HTTPException(400)
    audit(u, f"DCIM: added {what} '{name}' (#{nid}) org={oid}"); return go(f"/dcim/racks/{nid}" if what == "rack" else "/dcim", f"{what.title()} '{name}' added")

@router.post("/dcim/delete/{what}/{oid}")
def dcim_del(what: str, oid: int, u=Depends(user)):
    require(u, *EDIT)
    from . import tenancy as ten
    _dcim_ops = {
        "site": ("SELECT * FROM dcim_sites WHERE id=?", "SELECT 1 FROM dcim_rooms WHERE site_id=?", "DELETE FROM dcim_sites WHERE id=?"),
        "room": ("SELECT * FROM dcim_rooms WHERE id=?", "SELECT 1 FROM dcim_rows WHERE room_id=?", "DELETE FROM dcim_rooms WHERE id=?"),
        "row": ("SELECT * FROM dcim_rows WHERE id=?", "SELECT 1 FROM dcim_racks WHERE row_id=?", "DELETE FROM dcim_rows WHERE id=?"),
        "rack": ("SELECT * FROM dcim_racks WHERE id=?", "SELECT 1 FROM dcim_mounts WHERE rack_id=?", "DELETE FROM dcim_racks WHERE id=?"),
    }
    if what not in _dcim_ops: raise HTTPException(400)
    sel_sql, chk_sql, del_sql = _dcim_ops[what]
    row = q(sel_sql, (oid,), one=True)
    if not row: raise HTTPException(404)
    if not ten.can_mutate_facility_row(u, row):
        raise HTTPException(403, "Cannot modify shared facility — ask a global administrator")
    if q(chk_sql, (oid,)): return go("/dcim", f"That {what} is not empty — remove what's in it first")
    ex(del_sql, (oid,)); audit(u, f"DCIM: deleted {what} #{oid}"); return go("/dcim", "Deleted")

@router.get("/dcim/racks/{rid}", response_class=HTMLResponse)
def rack_view(request: Request, rid: int, msg: str = "", u=Depends(user)):
    require(u, *ROLES); k = q("SELECT * FROM dcim_racks WHERE id=?", (rid,), one=True)
    if not k: raise HTTPException(404)
    ms = q("SELECT d.*, a.name AS asset, a.type, a.status FROM dcim_mounts d LEFT JOIN assets a ON a.id=d.asset_id WHERE d.rack_id=? ORDER BY u_start DESC", (rid,))
    for m in ms: m["cables"] = q("SELECT COUNT(*) n FROM dcim_cables WHERE a_mount=? OR b_mount=?", (m["id"], m["id"]), one=True)["n"]
    # Anonymous co-tenant occupancy (no names/labels) so elevation shows taken U without leaking neighbors.
    visible_ids = {m["id"] for m in ms}
    reserved = []
    for m in _mounts_raw(rid):
        if m["id"] in visible_ids: continue
        reserved.append({"id": None, "u_start": m["u_start"], "u_size": m["u_size"], "face": m["face"] or "full",
                         "kind": "reserved", "label": "Reserved", "asset": None, "power_w": 0, "ports": 0, "cables": 0, "type": "", "status": ""})
    unracked = q("""SELECT id, name, type FROM assets WHERE COALESCE(demo,0)=0 AND id NOT IN (SELECT asset_id FROM dcim_mounts WHERE asset_id IS NOT NULL) ORDER BY name LIMIT 500""")
    pdus = q("SELECT p.*, c.name AS circuit, c.panel, c.volts, c.amps, c.phase FROM dcim_pdus p LEFT JOIN dcim_circuits c ON c.id=p.circuit_id WHERE p.rack_id=?", (rid,))
    for p in pdus: p["cap_w"] = circuit_w(p) if p["volts"] else 0
    path = rack_path(rid); circuits = q("SELECT * FROM dcim_circuits WHERE room_id=? ORDER BY panel, name", (path["room_id"],)) if path and path["room_id"] else []
    return render(request, "dcim_rack.html", u, k=k, ms=ms + reserved, unracked=unracked, pdus=pdus, circuits=circuits, path=path, st=rack_stats(k), msg=msg)

@router.post("/dcim/racks/{rid}/mount")
def rack_mount(rid: int, u=Depends(user), asset_id: str = Form(""), label: str = Form(""), kind: str = Form("device"), u_start: int = Form(...), u_size: int = Form(1),
               face: str = Form("full"), power_w: float = Form(0), ports: int = Form(0), org_id: str = Form("")):
    require(u, *EDIT)
    from . import tenancy as ten
    if face not in ("full", "front", "rear") or kind not in ("device", "patch", "blank", "shelf"): raise HTTPException(400)
    rack = q("SELECT * FROM dcim_racks WHERE id=?", (rid,), one=True)
    if not rack: raise HTTPException(404)
    aid = int(asset_id) if asset_id.isdigit() else None
    m_oid = None
    if aid:
        asset = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True)
        if not asset: raise HTTPException(404, "Asset not found")
        if not u.get("is_platform_admin"):
            ten.require_org_access(u, asset["org_id"], write=True)
        m_oid = asset.get("org_id")
        if q("SELECT 1 FROM dcim_mounts WHERE asset_id=?", (aid,)): return go(f"/dcim/racks/{rid}", "That asset is already racked — move it instead")
    else:
        # Patch/blank/shelf: inherit rack org; shared rack blanks are platform-only (NULL) or explicit tenant org (cage gear).
        if kind == "device" or not label.strip(): return go(f"/dcim/racks/{rid}", "Pick a CMDB asset or give a label")
        if rack.get("org_id") is not None:
            m_oid = ten.require_org_access(u, rack["org_id"], write=True)
        elif org_id:
            m_oid = ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else int(org_id)
        elif u.get("is_platform_admin"):
            m_oid = None  # shared facility blank/patch
        else:
            raise HTTPException(400, "org_id required for non-asset mounts on a shared rack")
    err = _check_fit(rid, u_start, max(1, u_size), face)
    if err: return go(f"/dcim/racks/{rid}", f"Can't place: {err}")
    if not aid and not label.strip(): return go(f"/dcim/racks/{rid}", "Pick a CMDB asset or give a label")
    mid = ex("INSERT INTO dcim_mounts(rack_id,asset_id,label,kind,u_start,u_size,face,power_w,ports,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (rid, aid, label.strip() or None, kind, u_start, max(1, u_size), face, power_w, ports if kind == "patch" else 0, m_oid))
    if aid:
        p = rack_path(rid); ex("UPDATE assets SET site=COALESCE(NULLIF(site,''),?) WHERE id=?", (p["site"], aid))
    audit(u, f"DCIM: mounted {'asset #%d' % aid if aid else label} in rack #{rid} U{u_start} ({u_size}U {face})"); return go(f"/dcim/racks/{rid}", "Placed")

@router.post("/dcim/mounts/{mid}/move")
async def mount_move(request: Request, mid: int, u=Depends(user)):
    require(u, *EDIT); f = dict(await request.form()) if "form" in (request.headers.get("content-type") or "") else await request.json()
    m = q("SELECT * FROM dcim_mounts WHERE id=?", (mid,), one=True)
    if not m: raise HTTPException(404)  # scoped: co-tenant mount → 404
    dest = q("SELECT id FROM dcim_racks WHERE id=?", (int(f.get("rack_id") or m["rack_id"]),), one=True)
    if not dest: raise HTTPException(404, "Destination rack not found")
    rid = int(f.get("rack_id") or m["rack_id"]); us = int(f["u_start"]); face = f.get("face") or m["face"]
    err = _check_fit(rid, us, m["u_size"], face, skip=mid)
    if err: return JSONResponse({"ok": False, "error": err}, 409)
    ex("UPDATE dcim_mounts SET rack_id=?, u_start=?, face=? WHERE id=?", (rid, us, face, mid)); audit(u, f"DCIM: moved mount #{mid} to rack #{rid} U{us} {face}")
    return {"ok": True}

@router.post("/dcim/mounts/{mid}/delete")
def mount_del(mid: int, u=Depends(user)):
    require(u, *EDIT); m = q("SELECT rack_id FROM dcim_mounts WHERE id=?", (mid,), one=True)
    if not m: raise HTTPException(404)
    ex("DELETE FROM dcim_cables WHERE a_mount=? OR b_mount=?", (mid, mid)); ex("DELETE FROM dcim_mounts WHERE id=?", (mid,)); audit(u, f"DCIM: removed mount #{mid}")
    return go(f"/dcim/racks/{m['rack_id']}", "Removed (and its cables)")

@router.post("/dcim/circuits")
def add_circuit(u=Depends(user), room_id: int = Form(...), panel: str = Form(""), name: str = Form(...), volts: float = Form(208), amps: float = Form(30), phase: int = Form(1), back: str = Form("/dcim/power"), org_id: str = Form("")):
    require(u, *EDIT)
    from . import tenancy as ten
    room = q("SELECT * FROM dcim_rooms WHERE id=?", (room_id,), one=True)
    if not room: raise HTTPException(404)
    if room.get("org_id") is not None:
        oid = ten.require_org_access(u, room["org_id"], write=True)
    else:
        oid = ten.facility_create_org(u, org_id, shared=u.get("is_platform_admin") and not org_id)
    ex("INSERT INTO dcim_circuits(room_id,panel,name,volts,amps,phase,org_id) VALUES(?,?,?,?,?,?,?)", (room_id, panel, name, volts, amps, 3 if phase == 3 else 1, oid))
    audit(u, f"DCIM: circuit {panel}/{name} added"); return go(back if back.startswith("/dcim") else "/dcim/power", "Circuit added")

@router.post("/dcim/racks/{rid}/pdu")
def add_pdu(rid: int, u=Depends(user), name: str = Form(...), circuit_id: str = Form(""), feed: str = Form("A"), outlets: int = Form(24), measured_w: str = Form(""), org_id: str = Form("")):
    require(u, *EDIT)
    from . import tenancy as ten
    rack = q("SELECT * FROM dcim_racks WHERE id=?", (rid,), one=True)
    if not rack: raise HTTPException(404)
    if rack.get("org_id") is not None:
        oid = ten.require_org_access(u, rack["org_id"], write=True)
    else:
        oid = ten.facility_create_org(u, org_id, shared=u.get("is_platform_admin") and not org_id)
    ex("INSERT INTO dcim_pdus(rack_id,circuit_id,name,feed,outlets,measured_w,org_id) VALUES(?,?,?,?,?,?,?)",
       (rid, int(circuit_id) if circuit_id.isdigit() else None, name, feed[:1].upper() or "A", outlets, float(measured_w) if measured_w.strip() else None, oid))
    audit(u, f"DCIM: PDU '{name}' added to rack #{rid}"); return go(f"/dcim/racks/{rid}", "PDU added")

@router.post("/dcim/pdus/{pid}/reading")
def pdu_reading(pid: int, u=Depends(user), measured_w: float = Form(...)):
    require(u, *EDIT); p = q("SELECT rack_id FROM dcim_pdus WHERE id=?", (pid,), one=True)
    ex("UPDATE dcim_pdus SET measured_w=? WHERE id=?", (measured_w, pid)); return go(f"/dcim/racks/{p['rack_id']}", "Reading saved")

@router.get("/dcim/power", response_class=HTMLResponse)
def power_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    cs = q("SELECT c.*, m.name AS room, s.name AS site FROM dcim_circuits c LEFT JOIN dcim_rooms m ON m.id=c.room_id LEFT JOIN dcim_sites s ON s.id=m.site_id ORDER BY s.name, m.name, c.panel, c.name")
    for c in cs:
        c["cap_w"] = circuit_w(c); c["pdus"] = q("SELECT p.*, k.name AS rack FROM dcim_pdus p JOIN dcim_racks k ON k.id=p.rack_id WHERE circuit_id=?", (c["id"],))
        c["meas_w"] = sum(p["measured_w"] or 0 for p in c["pdus"]); c["pct"] = round(100 * c["meas_w"] / c["cap_w"]) if c["cap_w"] else 0
    return render(request, "dcim_power.html", u, cs=cs, rooms=q("SELECT m.id, m.name, s.name AS site FROM dcim_rooms m JOIN dcim_sites s ON s.id=m.site_id ORDER BY s.name, m.name"), msg=msg)

def _ports(m):
    if m["kind"] == "patch": return [str(i) for i in range(1, (m["ports"] or 0) + 1)] + [f"r{i}" for i in range(1, (m["ports"] or 0) + 1)]
    return []
@router.get("/dcim/cables", response_class=HTMLResponse)
def cables_page(request: Request, msg: str = "", mount: int = 0, port: str = "", u=Depends(user)):
    require(u, *ROLES)
    ends = q("""SELECT d.id, d.kind, d.ports, COALESCE(a.name, d.label) AS name, k.name AS rack FROM dcim_mounts d JOIN dcim_racks k ON k.id=d.rack_id LEFT JOIN assets a ON a.id=d.asset_id
                WHERE d.kind IN ('device','patch') ORDER BY k.name, d.u_start DESC""")
    nm = {e["id"]: f"{e['rack']} · {e['name']}" for e in ends}
    cables = q("SELECT * FROM dcim_cables ORDER BY id DESC LIMIT 500")
    for c in cables: c["a"] = nm.get(c["a_mount"], "?"); c["b"] = nm.get(c["b_mount"], "?")
    tr = trace(mount, port) if mount and port else None
    return render(request, "dcim_cables.html", u, ends=ends, cables=cables, tr=tr, mount=mount, port=port, nm=nm, msg=msg)

@router.post("/dcim/cables")
def add_cable(u=Depends(user), a_mount: int = Form(...), a_port: str = Form(...), b_mount: int = Form(...), b_port: str = Form(...), label: str = Form(""), ctype: str = Form("Cat6"),
              color: str = Form(""), length_m: str = Form("")):
    require(u, *EDIT); a_port, b_port = a_port.strip(), b_port.strip()
    if (a_mount, a_port) == (b_mount, b_port): return go("/dcim/cables", "A cable needs two different ends")
    ends_meta = []
    for m, p in ((a_mount, a_port), (b_mount, b_port)):
        if q("SELECT 1 FROM dcim_cables WHERE (a_mount=? AND a_port=?) OR (b_mount=? AND b_port=?)", (m, p, m, p)): return go("/dcim/cables", f"Port {p} on that end is already cabled")
        mm = q("SELECT * FROM dcim_mounts WHERE id=?", (m,), one=True)
        if not mm: return go("/dcim/cables", "Unknown end")  # or out-of-scope
        if mm["kind"] == "patch" and p not in _ports(mm): return go("/dcim/cables", f"Patch panel ports are 1–{mm['ports']} (front) and r1–r{mm['ports']} (rear)")
        ends_meta.append(mm)
    if not u.get("is_platform_admin"):
        # Tenant may only cable ends they can see (already enforced); device↔device must share org.
        orgs = set()
        for mm in ends_meta:
            if mm.get("asset_id"):
                a = q("SELECT org_id FROM assets WHERE id=?", (mm["asset_id"],), one=True)
                if a and a.get("org_id") is not None: orgs.add(int(a["org_id"]))
            elif mm.get("org_id") is not None:
                orgs.add(int(mm["org_id"]))
        if len(orgs) > 1:
            return go("/dcim/cables", "Cross-customer cabling requires a global administrator")
    cid = ex("INSERT INTO dcim_cables(a_mount,a_port,b_mount,b_port,label,ctype,color,length_m,created,who) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (a_mount, a_port, b_mount, b_port, label, ctype, color, float(length_m) if length_m.strip() else None, now(), u["username"]))
    _relink(); audit(u, f"DCIM: cable #{cid} {a_mount}:{a_port} ↔ {b_mount}:{b_port}"); return go("/dcim/cables", f"Cable #{cid} added")

@router.post("/dcim/cables/{cid}/delete")
def del_cable(cid: int, u=Depends(user)):
    require(u, *EDIT); ex("DELETE FROM dcim_cables WHERE id=?", (cid,)); _relink(); audit(u, f"DCIM: cable #{cid} removed"); return go("/dcim/cables", "Cable removed")

def _relink():
    try:
        from . import topo; topo.rebuild()
    except Exception: pass

@router.get("/dcim/reports", response_class=HTMLResponse)
def reports(request: Request, u=Depends(user)):
    require(u, *ROLES); rows = []
    for k in q("SELECT * FROM dcim_racks ORDER BY name"):
        p = rack_path(k["id"]); rows.append({**k, **(p or {}), "st": rack_stats(k)})
    rooms = []
    for m in q("SELECT m.*, s.name AS site FROM dcim_rooms m LEFT JOIN dcim_sites s ON s.id=m.site_id ORDER BY s.name, m.name"):
        rk = [r for r in rows if r.get("room_id") == m["id"]]
        heat_w = sum((r["st"]["meas_w"] or r["st"]["alloc_w"]) for r in rk)
        rooms.append({**m, "racks": len(rk), "u_total": sum(r["st"]["u_total"] for r in rk), "u_used": sum(r["st"]["u_used"] for r in rk), "power_w": heat_w,
                      "cap_w": sum(r["st"]["budget_w"] for r in rk), "btu": round(heat_w * 3.412), "cool_pct": round(100 * heat_w / 1000 / m["cooling_kw"]) if m["cooling_kw"] else None})
    return render(request, "dcim_reports.html", u, rows=rows, rooms=rooms)

def asset_location(aid):
    m = q("SELECT d.*, k.name AS rack FROM dcim_mounts d JOIN dcim_racks k ON k.id=d.rack_id WHERE d.asset_id=?", (aid,), one=True)
    if not m: return None
    m["path"] = rack_path(m["rack_id"])
    m["cables"] = [{"port": c["a_port"] if c["a_mount"] == m["id"] else c["b_port"]} for c in q("SELECT * FROM dcim_cables WHERE a_mount=? OR b_mount=?", (m["id"], m["id"]))]
    for c in m["cables"]:
        h = trace(m["id"], c["port"]); end = h[-1]["to"] if h else None
        c["hops"] = len(h); c["end"] = (end[0]["asset"] or end[0]["label"]) if end and end[0] else None; c["end_port"] = end[1] if end else None
    return m
JINJA = {"dcim_location": asset_location}


# ── Pillar 146: DCIM Rack Power Capacity & Dual-Feed Redundancy Hygiene ───────

def audit_dcim_rack_power_capacity(*, top_n: int = 25) -> dict:
    """Audit dcim_racks, dcim_pdus, and dcim_mounts for single-feed racks, PDU overload (>80% of rack power_kw), and unlinked rack mounts."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        racks = [dict(r) for r in q("SELECT id, name, u_height, power_kw FROM dcim_racks LIMIT 500")]
    except Exception:
        racks = []
    try:
        pdus = [dict(r) for r in q("SELECT id, rack_id, name, feed, measured_w FROM dcim_pdus LIMIT 1000")]
    except Exception:
        pdus = []
    try:
        mounts = [dict(r) for r in q("SELECT id, rack_id, asset_id, label, power_w FROM dcim_mounts LIMIT 1000")]
    except Exception:
        mounts = []
    by_rack_feeds: dict[int, set[str]] = {}
    by_rack_w: dict[int, float] = {}
    for pd in pdus:
        rid = int(pd.get("rack_id") or 0)
        by_rack_feeds.setdefault(rid, set()).add((pd.get("feed") or "A").upper())
        by_rack_w[rid] = by_rack_w.get(rid, 0.0) + float(pd.get("measured_w") or 0.0)
    single_feed = [r for r in racks if len(by_rack_feeds.get(int(r.get("id") or 0), set())) < 2]
    overloaded = [
        r for r in racks
        if float(r.get("power_kw") or 0.0) > 0 and by_rack_w.get(int(r.get("id") or 0), 0.0) > float(r.get("power_kw") or 0.0) * 800.0
    ]
    unlinked = [m for m in mounts if m.get("asset_id") is None]
    findings = []
    for r in overloaded[:top_n]:
        findings.append({
            "severity": "high",
            "category": "dcim_rack_power_overload",
            "rack_id": r.get("id"),
            "detail": f"DCIM rack '{r.get('name')}' measured draw ({by_rack_w.get(int(r.get('id') or 0), 0.0):.0f}W) exceeds 80% of {r.get('power_kw')}kW budget.",
        })
    for r in single_feed[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "dcim_rack_single_power_feed",
            "rack_id": r.get("id"),
            "detail": f"DCIM rack '{r.get('name')}' lacks dual A/B PDU power feeds.",
        })
    for m in unlinked[:top_n]:
        findings.append({
            "severity": "low",
            "category": "dcim_mount_unlinked_asset",
            "mount_id": m.get("id"),
            "detail": f"DCIM rack mount '{m.get('label')}' (#{m.get('id')}) has no linked CMDB asset_id.",
        })
    score = 100
    score -= min(45, len(overloaded) * 20)
    score -= min(35, len(single_feed) * 15)
    score -= min(20, len(unlinked) * 5)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.dcim_rack_power_capacity.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_racks": len(racks),
            "overloaded_racks": len(overloaded),
            "single_feed_racks": len(single_feed),
            "unlinked_mounts": len(unlinked),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/dcim-rack-power-capacity-audit")
def api_dcim_rack_power_capacity_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_dcim_rack_power_capacity(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# DCIM Rack Power Capacity & Dual-Feed Redundancy ({data['grade']} / {data['score']})",
            f"- Racks: {sm['total_racks']} (overloaded {sm['overloaded_racks']}, single-feed {sm['single_feed_racks']}) | Unlinked Mounts: {sm['unlinked_mounts']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
