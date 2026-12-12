"""DCIM add-ons: device-type library (manufacturer / model -> U size, depth, typical watts, ports, kind; ~40 common federal-DC models seeded,
CSV import, used to pre-fill rack placement) and PDU SNMP polling (APC rPDU2, Raritan PX2/PX3, Server Technology Sentry4, Eaton ePDU,
Vertiv/Geist, or any custom OID x multiplier). Polled watts update the PDU's measured load (rack power %), are kept as history, and raise
alerts at 90 % / 100 % of the circuit's derated capacity."""
import os, io, csv, json, asyncio, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting
from .. import alerts
from .. import security as sec
ROLES = ("Network", "Server", "ISSO", "Help Desk"); EDIT = ("Network", "Server", "ISSO")   # same as dcim
def circuit_w(c):
    from .dcim import circuit_w as f
    return f(c)
router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS dcim_models(id INTEGER PRIMARY KEY, manufacturer TEXT, model TEXT, kind TEXT DEFAULT 'device', u_size INTEGER DEFAULT 1, depth TEXT DEFAULT 'full',
  power_w REAL DEFAULT 0, ports INTEGER DEFAULT 0, weight_kg REAL, notes TEXT, UNIQUE(manufacturer, model));
CREATE TABLE IF NOT EXISTS dcim_pdu_poll(pdu_id INTEGER PRIMARY KEY, ip TEXT, vendor TEXT, community TEXT, oid TEXT, mult REAL DEFAULT 1, enabled INTEGER DEFAULT 1,
  last_poll TEXT, last_w REAL, error TEXT, alert_level INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS dcim_pdu_readings(pdu_id INTEGER, ts TEXT, w REAL);
CREATE INDEX IF NOT EXISTS dcim_pdu_r_i ON dcim_pdu_readings(pdu_id, ts);
"""
# vendor -> (OID subtree summed, multiplier to watts)
VENDORS = {
    "apc": ("1.3.6.1.4.1.318.1.1.26.6.3.1.7", 10.0, "APC rPDU2PhaseStatusPower (hundredths of kW)"),
    "raritan": ("1.3.6.1.4.1.13742.6.5.2.3.1.4.1.1.5", 1.0, "Raritan PX2/PX3 inlet activePower sensor (W)"),
    "servertech": ("1.3.6.1.4.1.1718.4.1.3.3.1.3", 1.0, "Server Technology Sentry4 st4InputCordActivePower (W)"),
    "eaton": ("1.3.6.1.4.1.534.6.6.7.3.5.1.4", 1.0, "Eaton ePDU inputWatts (W)"),
    "geist": ("1.3.6.1.4.1.21239.5.2.3.3.1.12", 1.0, "Vertiv/Geist pdu total real power (W)"),
    "custom": ("", 1.0, "Custom OID subtree x multiplier"),
}
SEED = [  # manufacturer, model, kind, U, depth, typical W, ports
    ("Dell", "PowerEdge R650", "device", 1, "full", 450, 4), ("Dell", "PowerEdge R750", "device", 2, "full", 600, 4), ("Dell", "PowerEdge R760", "device", 2, "full", 650, 4),
    ("Dell", "PowerEdge R660", "device", 1, "full", 500, 4), ("Dell", "PowerEdge R7525", "device", 2, "full", 700, 4), ("Dell", "PowerStore 1200T", "device", 2, "full", 900, 8),
    ("HPE", "ProLiant DL360 Gen10", "device", 1, "full", 400, 4), ("HPE", "ProLiant DL380 Gen10", "device", 2, "full", 550, 4), ("HPE", "ProLiant DL360 Gen11", "device", 1, "full", 450, 4),
    ("HPE", "ProLiant DL380 Gen11", "device", 2, "full", 600, 4), ("HPE", "Nimble HF40", "device", 4, "full", 1100, 8),
    ("Cisco", "Catalyst 9300-48P", "device", 1, "full", 350, 52), ("Cisco", "Catalyst 9300-48U", "device", 1, "full", 450, 52), ("Cisco", "Catalyst 9200-48P", "device", 1, "full", 250, 52),
    ("Cisco", "Catalyst 9500-48Y4C", "device", 1, "full", 400, 52), ("Cisco", "Nexus 93180YC-FX", "device", 1, "full", 425, 54), ("Cisco", "Nexus 9336C-FX2", "device", 1, "full", 500, 36),
    ("Cisco", "ISR 4451", "device", 2, "full", 250, 4), ("Cisco", "ASR 1001-X", "device", 1, "full", 250, 8), ("Cisco", "UCS C220 M6", "device", 1, "full", 450, 4),
    ("Cisco", "UCS C240 M6", "device", 2, "full", 600, 4), ("Cisco", "Firepower 2130", "device", 1, "full", 250, 12),
    ("Palo Alto Networks", "PA-3220", "device", 1, "full", 200, 20), ("Palo Alto Networks", "PA-3410", "device", 1, "full", 250, 20), ("Palo Alto Networks", "PA-5220", "device", 3, "full", 500, 20),
    ("Palo Alto Networks", "PA-5410", "device", 2, "full", 450, 20), ("Palo Alto Networks", "PA-1410", "device", 1, "half", 120, 12), ("Palo Alto Networks", "M-600 (Panorama)", "device", 2, "full", 600, 4),
    ("Fortinet", "FortiGate 100F", "device", 1, "half", 110, 22), ("Fortinet", "FortiGate 400F", "device", 1, "full", 230, 26), ("Fortinet", "FortiGate 1800F", "device", 2, "full", 500, 40),
    ("Juniper", "EX4300-48P", "device", 1, "full", 300, 52), ("Juniper", "SRX1500", "device", 1, "full", 200, 16), ("Aruba", "CX 6300M 48G", "device", 1, "full", 300, 52),
    ("NetApp", "AFF A250", "device", 2, "full", 800, 8), ("Pure Storage", "FlashArray//X20", "device", 3, "full", 1000, 8),
    ("APC", "Smart-UPS SRT 3000 RM", "device", 2, "full", 0, 0), ("APC", "AP8941 (rack PDU)", "shelf", 0, "full", 0, 0),
    ("Generic", "1U patch panel 24-port", "patch", 1, "half", 0, 24), ("Generic", "2U patch panel 48-port", "patch", 2, "half", 0, 48), ("Generic", "1U blank", "blank", 1, "half", 0, 0),
    ("Generic", "2U shelf", "shelf", 2, "full", 0, 0), ("Generic", "1U KVM console", "device", 1, "full", 40, 8),
]
def migrate():
    if not q("SELECT 1 FROM dcim_models LIMIT 1"):
        for r in SEED: ex("INSERT OR IGNORE INTO dcim_models(manufacturer,model,kind,u_size,depth,power_w,ports) VALUES(?,?,?,?,?,?,?)", r)
def models(): return [dict(r) for r in q("SELECT * FROM dcim_models ORDER BY manufacturer, model")]

# ---------- PDU polling ----------
async def _sum_walk(ip, cfg, oid, port):
    from .topo import _walk
    vals = await _walk(ip, cfg, oid, port)
    return sum(float(int(v)) for v in vals.values() if str(v).lstrip("-").isdigit() or hasattr(v, "__int__")), len(vals)
def _cfg(p):
    """SNMPv3 only. Fixture polls may still run without creds; live walks require v3."""
    from .. import snmpv3
    blob = (p or {}).get("snmp_v3") if isinstance(p, dict) else None
    if blob:
        return snmpv3.normalize(snmpv3.decrypt(blob), allow_authnopriv_unacked=True)
    raise RuntimeError("SNMPv3 is required for PDU polling; v2c communities are not used")
def poll(p):
    oid, mult = (p["oid"], p["mult"] or 1.0) if p["vendor"] == "custom" else VENDORS.get(p["vendor"], VENDORS["apc"])[:2]
    try:
        fx = os.environ.get("ITOPS_PDU_FIXTURE_DIR")
        if fx and os.path.exists(os.path.join(fx, f"{p['ip']}.json")):
            d = json.load(open(os.path.join(fx, f"{p['ip']}.json"))); vals = [float(v) for k, v in d.items() if k == oid or k.startswith(oid + ".")]
            if not vals: raise ValueError(f"no values under {oid}")
            raw = sum(vals)
        else:
            host, _, port = (p["ip"] or "").partition(":")
            raw, n = asyncio.run(_sum_walk(host, _cfg(p), oid, int(port or 161)))
            if not n: raise ValueError(f"no values under {oid} (wrong vendor/OID?)")
        w = round(raw * mult, 1)
        ex("UPDATE dcim_pdu_poll SET last_poll=?, last_w=?, error=NULL WHERE pdu_id=?", (now(), w, p["pdu_id"])); ex("UPDATE dcim_pdus SET measured_w=? WHERE id=?", (w, p["pdu_id"]))
        ex("INSERT INTO dcim_pdu_readings VALUES(?,?,?)", (p["pdu_id"], now(), w)); _check(p["pdu_id"], w); return w, None
    except Exception as e:
        ex("UPDATE dcim_pdu_poll SET last_poll=?, error=? WHERE pdu_id=?", (now(), f"{type(e).__name__}: {e}"[:300], p["pdu_id"])); return None, str(e)
def _check(pid, w):
    p = q("SELECT d.*, c.volts, c.amps, c.phase, k.name rack, l.alert_level FROM dcim_pdus d LEFT JOIN dcim_circuits c ON c.id=d.circuit_id LEFT JOIN dcim_racks k ON k.id=d.rack_id LEFT JOIN dcim_pdu_poll l ON l.pdu_id=d.id WHERE d.id=?", (pid,), one=True)
    cap = circuit_w(p) if p and p["volts"] else 0
    if not cap: return
    lvl = 2 if w > cap else 1 if w > 0.9 * cap else 0
    if lvl > (p["alert_level"] or 0):
        alerts.fire("DCIM power", "Critical" if lvl == 2 else "High", f"PDU {p['name']} (rack {p['rack']}) at {w:.0f} W = {100 * w / cap:.0f}% of its {cap:.0f} W derated circuit capacity")
    ex("UPDATE dcim_pdu_poll SET alert_level=? WHERE pdu_id=?", (lvl, pid))
def tick():
    iv = int(setting("pdu_poll_minutes", "5") or 5); cut = (dt.datetime.now() - dt.timedelta(minutes=iv)).replace(microsecond=0).isoformat(sep=" ")
    for p in q("SELECT * FROM dcim_pdu_poll WHERE enabled=1 AND ip<>'' AND (last_poll IS NULL OR last_poll < ?)", (cut,)):
        if not p.get("snmp_v3") and not os.environ.get("ITOPS_PDU_FIXTURE_DIR"):
            continue
        poll(p)
    keep = (dt.datetime.now() - dt.timedelta(days=int(setting("pdu_history_days", "90") or 90))).replace(microsecond=0).isoformat(sep=" ")
    ex("DELETE FROM dcim_pdu_readings WHERE ts < ?", (keep,))

@router.get("/dcim/library", response_class=HTMLResponse)
def lib_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES); return render(request, "dcim_library.html", u, models=models(), msg=msg, can_edit=u["is_admin"] or bool(set(EDIT) & set(u["group_list"])))
@router.post("/dcim/library")
def lib_add(u=Depends(user), manufacturer: str = Form(...), model: str = Form(...), kind: str = Form("device"), u_size: int = Form(1), depth: str = Form("full"),
            power_w: float = Form(0), ports: int = Form(0), weight_kg: str = Form("")):
    require(u, *EDIT)
    if kind not in ("device", "patch", "blank", "shelf") or depth not in ("full", "half") or not 0 <= u_size <= 60: return go("/dcim/library", "Bad kind / depth / U size")
    ex("INSERT INTO dcim_models(manufacturer,model,kind,u_size,depth,power_w,ports,weight_kg) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(manufacturer,model) DO UPDATE SET kind=excluded.kind, u_size=excluded.u_size, depth=excluded.depth, power_w=excluded.power_w, ports=excluded.ports, weight_kg=excluded.weight_kg",
       (manufacturer.strip(), model.strip(), kind, u_size, depth, power_w, ports, float(weight_kg) if weight_kg.strip() else None)); audit(u, f"DCIM library: {manufacturer} {model}")
    return go("/dcim/library", "Saved")
@router.post("/dcim/library/import")
async def lib_import(u=Depends(user), file: UploadFile = File(...)):
    require(u, *EDIT); rd = csv.DictReader(io.StringIO((await sec.read_upload_limited(file, allow_ext={".csv", ".txt"})).decode("utf-8-sig", "replace"))); n = bad = 0
    for r in rd:
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        try:
            us = int(r.get("u_size") or r.get("u") or 1); kind = r.get("kind") or "device"; depth = r.get("depth") or "full"
            assert r.get("manufacturer") and r.get("model") and kind in ("device", "patch", "blank", "shelf") and depth in ("full", "half")
            ex("INSERT INTO dcim_models(manufacturer,model,kind,u_size,depth,power_w,ports) VALUES(?,?,?,?,?,?,?) ON CONFLICT(manufacturer,model) DO UPDATE SET kind=excluded.kind, u_size=excluded.u_size, depth=excluded.depth, power_w=excluded.power_w, ports=excluded.ports",
               (r["manufacturer"], r["model"], kind, us, depth, float(r.get("power_w") or r.get("watts") or 0), int(r.get("ports") or 0))); n += 1
        except Exception: bad += 1
    audit(u, f"DCIM library: imported {n}"); return go("/dcim/library", f"Imported {n} models" + (f", skipped {bad} bad rows" if bad else ""))
@router.post("/dcim/library/{mid}/delete")
def lib_del(mid: int, u=Depends(user)):
    require(u, *EDIT); ex("DELETE FROM dcim_models WHERE id=?", (mid,)); return go("/dcim/library", "Deleted")
@router.get("/api/dcim/models")
def api_models(u=Depends(user)): require(u, *ROLES); return JSONResponse(models())

@router.get("/dcim/pdus", response_class=HTMLResponse)
def pdus_page(request: Request, msg: str = "", u=Depends(user)):
    require(u, *ROLES)
    ps = q("""SELECT d.*, k.name rack, c.name circuit, c.panel, c.volts, c.amps, c.phase, l.ip, l.vendor, l.oid, l.mult, l.enabled, l.last_poll, l.last_w, l.error, l.snmp_v3 IS NOT NULL AND l.snmp_v3<>'' has_v3, COALESCE(l.snmp_needs_v3,0) snmp_needs_v3
              FROM dcim_pdus d LEFT JOIN dcim_racks k ON k.id=d.rack_id LEFT JOIN dcim_circuits c ON c.id=d.circuit_id LEFT JOIN dcim_pdu_poll l ON l.pdu_id=d.id ORDER BY k.name, d.name""")
    for p in ps:
        p["cap_w"] = circuit_w(p) if p["volts"] else 0
        p["hist"] = [r["w"] for r in q("SELECT w FROM dcim_pdu_readings WHERE pdu_id=? ORDER BY ts DESC LIMIT 48", (p["id"],))][::-1]
    return render(request, "dcim_pdus.html", u, pdus=ps, vendors=VENDORS, msg=msg, interval=setting("pdu_poll_minutes", "5"), can_edit=u["is_admin"] or bool(set(EDIT) & set(u["group_list"])))
@router.post("/dcim/pdus/{pid}/poll")
def pdu_poll_cfg(pid: int, u=Depends(user), ip: str = Form(""), vendor: str = Form("apc"),
                 community: str = Form(""), oid: str = Form(""), mult: float = Form(1.0), enabled: str = Form(""),
                 snmp_user: str = Form(""), snmp_sec_level: str = Form("authPriv"),
                 snmp_auth_proto: str = Form("SHA256"), snmp_priv_proto: str = Form("AES"),
                 snmp_auth_pass: str = Form(""), snmp_priv_pass: str = Form(""),
                 snmp_authnopriv_ack: str = Form("")):
    require(u, *EDIT)
    from .. import snmpv3
    if vendor not in VENDORS: return go("/dcim/pdus", "Unknown vendor")
    if vendor == "custom" and not oid.strip().replace(".", "").isdigit(): return go("/dcim/pdus", "Custom vendor needs a numeric OID")
    if community:
        return go("/dcim/pdus", "SNMPv2c is not supported. Enter SNMPv3 username and passphrases.")
    old = q("SELECT * FROM dcim_pdu_poll WHERE pdu_id=?", (pid,), one=True) or {}
    blob = old.get("snmp_v3")
    if snmp_user or snmp_auth_pass or snmp_priv_pass:
        try:
            cfg = snmpv3.from_form({
                "snmp_user": snmp_user, "snmp_sec_level": snmp_sec_level,
                "snmp_auth_proto": snmp_auth_proto, "snmp_priv_proto": snmp_priv_proto,
                "snmp_auth_pass": snmp_auth_pass, "snmp_priv_pass": snmp_priv_pass,
                "snmp_authnopriv_ack": snmp_authnopriv_ack,
            }, snmpv3.decrypt(blob) if blob else {})
            blob = snmpv3.encrypt(cfg) if cfg else blob
        except ValueError as e:
            return go("/dcim/pdus", str(e))
    needs = 0 if blob else 1
    ex("INSERT OR REPLACE INTO dcim_pdu_poll(pdu_id,ip,vendor,community,oid,mult,enabled,snmp_v3,snmp_needs_v3) VALUES(?,?,?,?,?,?,?,?,?)",
       (pid, ip.strip(), vendor, None, oid.strip().lstrip("."), mult, 1 if enabled else 0, blob, needs))
    audit(u, f"DCIM: PDU #{pid} polling {vendor} {ip} (SNMPv3)")
    return go("/dcim/pdus", "Saved" if blob else "Saved — SNMP needs v3 setup before live polling")
@router.post("/dcim/pdus/{pid}/poll-now")
def pdu_poll_now(pid: int, u=Depends(user)):
    require(u, *EDIT); p = q("SELECT * FROM dcim_pdu_poll WHERE pdu_id=?", (pid,), one=True)
    if not p or not p["ip"]: return go("/dcim/pdus", "Set an IP first")
    w, err = poll(p); return go("/dcim/pdus", f"Polled: {w} W" if err is None else f"Poll failed: {err}")
@router.post("/dcim/pdus/settings")
def pdu_settings(u=Depends(user), minutes: int = Form(5)):
    require(u, *EDIT); from ..main_p2 import setset; setset("pdu_poll_minutes", str(max(1, minutes))); return go("/dcim/pdus", "Saved")
JINJA = {"dcim_models": models}
