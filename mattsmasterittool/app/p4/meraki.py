"""Cisco Meraki integration (beta, read-only, OFF by default). Settings live on the Device sources page
(Admin > Connections > Device sources, /integrations/device-sources) as a "Cisco Meraki (beta, read-only)" card; the old
/integrations/meraki page 303-redirects there. No separate menu page or tab.

One connection per customer (organization) plus one platform connection for records that belong to no customer, set up by that
customer's tenant admin or a global admin: a Dashboard API key (Fernet-encrypted at rest with MMIT's app key, never shown again),
an optional regional base URL (Canada, China, India, US federal) and an organization picker filled from the key's own
organizations. CSRF on every change, an audit line for every change (never the key or the webhook secret).

What it does, all through GET requests only (nothing is ever written to Meraki):
* Inventory: networks and devices (model, serial, firmware, product type, LAN IP, MAC) of the chosen organizations go into the
  customer's asset inventory, matched on serial, tagged "meraki", with cmdb_facts / cmdb_field_src source "meraki" so values a
  person typed by hand are kept. License overview (co-term) and Meraki's end-of-sale / end-of-support flags are stored per org/device.
* Status: org device statuses on a schedule (default every 5 minutes). A device going offline raises DEVICE_DOWN (urgent) once per
  outage (state-change only, so repeat polls never re-alert); coming back resolves it through the shared recovery path
  (DEVICE_RECOVERED). Alerting and dormant devices, and non-critical webhook alerts, go into one MERAKI_DIGEST alert per
  connection per day (non-urgent); the digest resolves itself when nothing is left to report.
* Wireless: per wireless network, the SSID list (name, enabled, auth and encryption mode; never a PSK or RADIUS secret) and the last
  24 h connection stats (assoc / auth / DHCP / DNS failures, successes).
* Firmware: each device's firmware plus the network's firmware upgrade info (current, scheduled next upgrade, latest stable).
* Webhook receiver: POST /api/meraki/webhook/<url token>. Meraki's sharedSecret (in the JSON body) is compared in constant time,
  the payload is validated, rate-limited per sender and per connection, de-duplicated (Meraki retries up to three times) and mapped:
  "went down" -> DEVICE_DOWN, "came up" -> recovery, critical -> MERAKI_ALERT (urgent, 1-hour de-dup), everything else -> digest.
ISO/IEC 20000-1 8.2.6 configuration information, 8.7.1 service availability, 8.6.1 incident management; NIST 800-53 CM-8
component inventory, SI-4 system monitoring, AU-2 / AU-12 audit records, SC-28 protection of information at rest (the key)."""
import datetime as dt, hashlib, hmac, json, logging, os, re, secrets as _sec, threading, time
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, JSONResponse
from .. import security as sec
from ..db import conn, now
from ..main import user, render, audit
from ..main_p2 import go
from . import meraki_client as mc

router = APIRouter()
log = logging.getLogger("mmit.meraki")

SCHEMA = """
CREATE TABLE IF NOT EXISTS mk_connections(id INTEGER PRIMARY KEY, scope_key TEXT UNIQUE NOT NULL, org_id INTEGER, enabled INTEGER DEFAULT 0,
  base_url TEXT, secret_enc TEXT, org_ids TEXT, status_minutes INTEGER DEFAULT 5, inventory_minutes INTEGER DEFAULT 60, webhook_on INTEGER DEFAULT 0,
  webhook_token TEXT, baseline_done INTEGER DEFAULT 0, last_test_ts TEXT, last_test_ok INTEGER, last_test_msg TEXT, last_sync_ts TEXT, last_sync_msg TEXT,
  last_status_ts TEXT, last_digest_ts TEXT, digest_alert_id INTEGER, updated TEXT, updated_by TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ix_mk_conn_token ON mk_connections(webhook_token);
CREATE TABLE IF NOT EXISTS mk_orgs(conn_id INTEGER NOT NULL, meraki_org_id TEXT NOT NULL, name TEXT, licensing_model TEXT, api_enabled INTEGER,
  license_json TEXT, license_msg TEXT, updated TEXT, PRIMARY KEY(conn_id, meraki_org_id));
CREATE TABLE IF NOT EXISTS mk_networks(conn_id INTEGER NOT NULL, network_id TEXT NOT NULL, meraki_org_id TEXT, name TEXT, product_types TEXT,
  time_zone TEXT, tags TEXT, wireless_json TEXT, wireless_msg TEXT, firmware_json TEXT, firmware_msg TEXT, updated TEXT, PRIMARY KEY(conn_id, network_id));
CREATE TABLE IF NOT EXISTS mk_devices(conn_id INTEGER NOT NULL, serial TEXT NOT NULL, meraki_org_id TEXT, network_id TEXT, name TEXT, model TEXT,
  product_type TEXT, mac TEXT, lan_ip TEXT, firmware TEXT, upgrade_info TEXT, eox_status TEXT, status TEXT, last_reported TEXT, asset_id INTEGER,
  present INTEGER DEFAULT 1, updated TEXT, PRIMARY KEY(conn_id, serial));
CREATE INDEX IF NOT EXISTS ix_mk_dev_asset ON mk_devices(asset_id);
CREATE TABLE IF NOT EXISTS mk_hooks(id INTEGER PRIMARY KEY, ts TEXT, conn_id INTEGER, org_id INTEGER, dedupe TEXT, alert_type TEXT, alert_type_id TEXT,
  level TEXT, serial TEXT, device_name TEXT, network_name TEXT, occurred TEXT, handling TEXT, mmit_alert_id INTEGER, digested INTEGER DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS ix_mk_hooks_dedupe ON mk_hooks(conn_id, dedupe);
CREATE TABLE IF NOT EXISTS mk_log(id INTEGER PRIMARY KEY, ts TEXT, conn_id INTEGER, org_id INTEGER, who TEXT, action TEXT, ok INTEGER, status INTEGER, message TEXT);
CREATE INDEX IF NOT EXISTS ix_mk_log_conn ON mk_log(conn_id, id);
"""
STATUS_MINUTES = (5, 10, 15, 30)
INVENTORY_MINUTES = (60, 240, 1440)
TYPE_MAP = {"appliance": "Firewall", "camera": "Camera", "campusGateway": "Gateway", "cellularGateway": "Gateway", "sensor": "Sensor",
            "switch": "Switch", "wireless": "Access Point", "wirelessController": "Wireless Controller"}
ASSET_STATUS = {"alerting": "warn", "dormant": "unknown", "offline": "down", "online": "up"}
EOX = ("endOfSale", "endOfSupport", "nearEndOfSupport")
EOX_LABEL = {"endOfSale": "End of sale", "endOfSupport": "End of support", "nearEndOfSupport": "Near end of support"}
DOWN_TYPES = {"stopped_reporting"}           # "APs went down" (Meraki: device stopped reporting to the cloud)
UP_TYPES = {"started_reporting"}             # "APs came up"
LEVELS = ("critical", "informational", "warning")
SERIAL_RE = re.compile(r"^[A-Z0-9]{4}(-[A-Z0-9]{4}){2}$")
ORG_RE = re.compile(r"^[0-9A-Za-z_-]{1,40}$")
NET_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,64}$")
TYPEID_RE = re.compile(r"^[A-Za-z0-9_.:-]{0,80}$")
MAX_BODY = 64 * 1024
MAX_NETS = 50                # per org per inventory sync (wireless + firmware reads); the rest are listed but not detailed
RL_IP, RL_CONN = 120, 600    # webhook requests per minute per sender address / per connection
SSID_FIELDS = ("number", "name", "enabled", "authMode", "encryptionMode", "wpaEncryptionMode", "visible", "ipAssignmentMode", "bandSelection")
# About > Supported devices (cloud-managed through the Dashboard API; read-only)
SUPPORTED_ROWS = ({"label": "Cisco Meraki (MR, MS, MX, MG, MT, MV; cloud API)", "monitoring": "DASHBOARD API, WEBHOOK", "backup": "", "rules": "", "harden": "",
                   "certs": ""},)
_RUN = threading.Lock()
_FAIL = {}                   # conn_id -> (retry_after_epoch, failures)
_RL, _RL_LOCK = {}, threading.Lock()


# ---------------------------------------------------------------- db helpers (raw: callers authorize first; background has no scope)
def _q(sql, args=()):
    with conn() as c: return [dict(r) for r in c.execute(sql, args).fetchall()]


def _one(sql, args=()):
    r = _q(sql, args); return r[0] if r else None


def _x(sql, args=()):
    with conn() as c:
        cur = c.execute(sql, args); return cur.lastrowid, cur.rowcount


def migrate():
    """Idempotent: tables come from SCHEMA (IF NOT EXISTS); later columns are added only when missing."""
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(mk_connections)")}
        for col, decl in (("baseline_done", "INTEGER DEFAULT 0"), ("last_status_ts", "TEXT"), ("digest_alert_id", "INTEGER")):
            if col not in have: c.execute(f"ALTER TABLE mk_connections ADD COLUMN {col} {decl}")


def allow_loopback(): return os.environ.get("MMIT_MERAKI_ALLOW_LOOPBACK") == "1"
def scope_key(org_id): return "platform" if org_id is None else f"org:{int(org_id)}"
def get_conn(org_id): return _one("SELECT * FROM mk_connections WHERE scope_key=?", (scope_key(org_id),))
def selected_orgs(c): return [x for x in (c.get("org_ids") or "").split(",") if ORG_RE.match(x)]
def scope_label(c): return "platform" if c.get("org_id") is None else f"org {c['org_id']}"


def mlog(c, action, ok=True, status=0, message="", who="system"):
    _x("INSERT INTO mk_log(ts,conn_id,org_id,who,action,ok,status,message) VALUES(?,?,?,?,?,?,?,?)",
       (now(), c["id"] if c else None, c.get("org_id") if c else None, who, action, 1 if ok else 0, int(status or 0), (message or "")[:500]))


def secrets_of(c):
    if not c or not c.get("secret_enc"): return {}
    from .. import cloud
    try: return cloud.dec(c["secret_enc"])
    except Exception: return {}


def client_for(c, **kw):
    return mc.Client(c.get("base_url") or mc.DEFAULT_BASE, secrets_of(c).get("api_key", ""), **kw)


def _ts(): return dt.datetime.now().replace(microsecond=0)
def _age_s(ts):
    try: return (_ts() - dt.datetime.fromisoformat(str(ts)[:19])).total_seconds()
    except Exception: return 1e12


def _clean(v, n=200):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(v if v is not None else "")).strip()[:n]


# ---------------------------------------------------------------- organizations (org picker)
def load_orgs(c, cl):
    orgs = cl.get("/organizations")
    if not isinstance(orgs, list): raise mc.MerakiError(0, "unexpected /organizations response")
    seen = []
    for o in orgs:
        oid = str(o.get("id") or "")
        if not ORG_RE.match(oid): continue
        seen.append(oid)
        _x("INSERT INTO mk_orgs(conn_id,meraki_org_id,name,licensing_model,api_enabled,updated) VALUES(?,?,?,?,?,?) ON CONFLICT(conn_id,meraki_org_id) DO UPDATE SET "
           "name=excluded.name, licensing_model=excluded.licensing_model, api_enabled=excluded.api_enabled, updated=excluded.updated",
           (c["id"], oid, _clean(o.get("name"), 120), _clean((o.get("licensing") or {}).get("model"), 40), 1 if (o.get("api") or {}).get("enabled", True) else 0, now()))
    if seen: _x("DELETE FROM mk_orgs WHERE conn_id=? AND meraki_org_id NOT IN (SELECT value FROM json_each(?))", (c["id"], json.dumps(list(seen))))
    else: _x("DELETE FROM mk_orgs WHERE conn_id=?", (c["id"],))
    return sorted(_q("SELECT meraki_org_id, name, licensing_model FROM mk_orgs WHERE conn_id=?", (c["id"],)), key=lambda r: (r["name"] or "").casefold())


# ---------------------------------------------------------------- assets
def _asset_by_id(aid):
    return _one("SELECT * FROM assets WHERE id=?", (aid,)) if aid else None


def map_asset(c, d, net_name, who="system"):
    """Upsert the MMIT asset for one Meraki device (matched on serial inside the connection's customer). -> asset id."""
    from . import cmdbsync as cs
    serial = d["serial"]; oid = c.get("org_id")
    name = _clean(d.get("name"), 80) or f"{_clean(d.get('model'), 30)} {serial}".strip()
    typ = TYPE_MAP.get(d.get("productType") or "", "Network Device")
    row = _one("SELECT asset_id FROM mk_devices WHERE conn_id=? AND serial=?", (c["id"], serial))
    a = _asset_by_id((row or {}).get("asset_id"))
    if a and a.get("org_id") != oid: a = None
    if not a:
        a = _one("SELECT * FROM assets WHERE serial=? AND org_id IS ? ORDER BY id LIMIT 1", (serial, oid))
    if not a:
        aid, _ = _x("INSERT INTO assets(name,type,vendor,model,serial,ip,site,os_version,status,org_id,tags) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (name, typ, "Cisco Meraki", _clean(d.get("model"), 60), serial, _clean(d.get("lanIp"), 45) or None, _clean(net_name, 80) or None,
                     _clean(d.get("firmware"), 80) or None, "unknown", oid, "meraki"))
        for f, v in (("model", d.get("model")), ("serial", serial), ("os_version", d.get("firmware")), ("ip", d.get("lanIp"))):
            if v: cs.record_auto(aid, f, _clean(v, 80), "meraki")
        audit(None if who == "system" else {"username": who}, f"meraki: asset #{aid} created for device {serial} ({scope_label(c)})")
    else:
        aid = a["id"]
        for f, v in (("model", d.get("model")), ("serial", serial), ("os_version", d.get("firmware")), ("ip", d.get("lanIp"))):
            if v: cs.set_field(aid, f, _clean(v, 80), "meraki")
        tags = [t for t in (a.get("tags") or "").split(",") if t.strip()]
        if "meraki" not in tags: _x("UPDATE assets SET tags=? WHERE id=?", (",".join(tags + ["meraki"]), aid))
        if not (a.get("vendor") or "").strip(): _x("UPDATE assets SET vendor='Cisco Meraki' WHERE id=?", (aid,))
        if not (a.get("site") or "").strip() and net_name: _x("UPDATE assets SET site=? WHERE id=?", (_clean(net_name, 80), aid))
    for k, v in (("meraki_org", d.get("_org_name")), ("network", net_name), ("product_type", d.get("productType")), ("mac", d.get("mac")),
                 ("firmware", d.get("firmware")), ("eox", EOX_LABEL.get(d.get("_eox") or "", ""))):
        cs.set_fact(aid, "meraki", k, _clean(v, 200))
    return aid


# ---------------------------------------------------------------- status -> alerts
def _set_status(c, dev, new, source, who="system"):
    """One device's state change. Urgent: offline -> DEVICE_DOWN once per outage; recovery through opsloop.on_recovered.
    Alerting / dormant are left for the daily digest. Returns 'down' | 'recovered' | 'baseline' | ''."""
    from .. import alerts
    prev = dev.get("status"); out = ""
    _x("UPDATE mk_devices SET status=?, updated=? WHERE conn_id=? AND serial=?", (new, now(), c["id"], dev["serial"]))
    a = _asset_by_id(dev.get("asset_id"))
    if a:
        _x("UPDATE assets SET status=?, last_seen=CASE WHEN ? IN ('online','alerting') THEN ? ELSE last_seen END WHERE id=?",
           (ASSET_STATUS.get(new, "unknown"), new, now(), a["id"]))
    if new == prev: return ""
    label = f"{dev.get('name') or dev['serial']} ({dev['serial']}{', ' + dev['model'] if dev.get('model') else ''})"
    net = (_one("SELECT name FROM mk_networks WHERE conn_id=? AND network_id=?", (c["id"], dev.get("network_id") or "")) or {}).get("name") or "?"
    if new == "offline":
        if prev is None and not c.get("baseline_done"):
            out = "baseline"
        else:
            alerts.fire("DEVICE_DOWN", "critical", f"Cisco Meraki: {label} is offline (network {net}; source: {source})",
                        org_id=c.get("org_id"), asset_id=a["id"] if a else None)
            mlog(c, "device.offline", False, 0, f"{dev['serial']} offline via {source}", who); out = "down"
    elif prev == "offline":
        if a:
            from . import opsloop
            a2 = dict(a); a2["status"] = "down"
            if not a2.get("ip"): a2["ip"] = dev["serial"]
            opsloop.on_recovered(a2, f"Cisco Meraki ({source})")
        else:
            alerts.fire("DEVICE_RECOVERED", "info", f"Cisco Meraki: {label} is {new} again (source: {source})", org_id=c.get("org_id"))
        mlog(c, "device.recovered", True, 0, f"{dev['serial']} {prev} -> {new} via {source}", who); out = "recovered"
    elif new in ("alerting", "dormant") or prev in ("alerting", "dormant"):
        mlog(c, "device.state", True, 0, f"{dev['serial']} {prev or 'new'} -> {new} (digest)", who)
    return out


def apply_statuses(c, rows, who="system"):
    """rows: /organizations/{id}/devices/statuses. -> counts by status + transitions."""
    counts, trans = {}, {"down": 0, "recovered": 0, "baseline": 0}
    baseline_off = c.setdefault("_baseline_off", [])
    for s in rows:
        serial = str(s.get("serial") or "")
        st = str(s.get("status") or "").lower()
        if not SERIAL_RE.match(serial) or st not in ASSET_STATUS: continue
        dev = _one("SELECT * FROM mk_devices WHERE conn_id=? AND serial=?", (c["id"], serial))
        if not dev: continue
        _x("UPDATE mk_devices SET last_reported=? WHERE conn_id=? AND serial=?", (_clean(s.get("lastReportedAt"), 40) or None, c["id"], serial))
        counts[st] = counts.get(st, 0) + 1
        t = _set_status(c, dev, st, "status poll", who)
        if t: trans[t] += 1
        if t == "baseline": baseline_off.append(dev.get("name") or serial)
    _x("UPDATE mk_connections SET last_status_ts=? WHERE id=?", (now(), c["id"]))
    return counts, trans


def finish_baseline(c):
    """After the first status read of every selected org: one summary for devices that were already offline (no alert storm)."""
    baseline_off = c.pop("_baseline_off", [])
    if not c.get("baseline_done"):
        if baseline_off:
            from .. import alerts
            alerts.fire("MERAKI_DIGEST", "warning", f"Cisco Meraki ({scope_label(c)}): monitoring started with {len(baseline_off)} device(s) already offline: "
                        + ", ".join(sorted(baseline_off, key=str.casefold)[:25]) + (" ..." if len(baseline_off) > 25 else ""), org_id=c.get("org_id"))
        _x("UPDATE mk_connections SET baseline_done=1 WHERE id=?", (c["id"],)); c["baseline_done"] = 1


def run_digest(c, force=False):
    """Non-urgent: one MERAKI_DIGEST per connection per day listing alerting / dormant devices and non-critical webhook alerts.
    Resolves the open digest once nothing is left. -> 'sent' | 'cleared' | 'waiting' | ''."""
    from .. import alerts
    devs = _q("SELECT serial, name, status FROM mk_devices WHERE conn_id=? AND present=1 AND status IN ('alerting','dormant') ORDER BY name COLLATE NOCASE", (c["id"],))
    hooks = _q("SELECT alert_type, COUNT(*) n FROM mk_hooks WHERE conn_id=? AND handling='digest' AND digested=0 GROUP BY alert_type ORDER BY alert_type COLLATE NOCASE", (c["id"],))
    if not devs and not hooks:
        if c.get("digest_alert_id"):
            _x("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (now(), c["digest_alert_id"]))
            _x("UPDATE mk_connections SET digest_alert_id=NULL WHERE id=?", (c["id"],)); c["digest_alert_id"] = None
            mlog(c, "digest.cleared", True, 0, "no alerting / dormant devices and no pending webhook alerts: digest resolved"); return "cleared"
        return ""
    if not force and c.get("last_digest_ts") and _age_s(c["last_digest_ts"]) < 86400: return "waiting"
    parts = []
    for st in ("alerting", "dormant"):
        xs = [d["name"] or d["serial"] for d in devs if d["status"] == st]
        if xs: parts.append(f"{len(xs)} {st}: " + ", ".join(xs[:15]) + (" ..." if len(xs) > 15 else ""))
    if hooks: parts.append("webhook alerts: " + ", ".join(f"{h['alert_type']} x{h['n']}" for h in hooks[:15]))
    msg = f"Cisco Meraki daily digest {dt.date.today().isoformat()} ({scope_label(c)}): " + "; ".join(parts)
    if c.get("digest_alert_id"): _x("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (now(), c["digest_alert_id"]))
    alerts.fire("MERAKI_DIGEST", "warning", msg[:1000], org_id=c.get("org_id"))
    aid = (_one("SELECT MAX(id) m FROM alerts WHERE kind='MERAKI_DIGEST' AND message=?", (msg[:1000],)) or {}).get("m")
    _x("UPDATE mk_hooks SET digested=1 WHERE conn_id=? AND handling='digest' AND digested=0", (c["id"],))
    _x("UPDATE mk_connections SET last_digest_ts=?, digest_alert_id=? WHERE id=?", (now(), aid, c["id"]))
    c["last_digest_ts"], c["digest_alert_id"] = now(), aid
    mlog(c, "digest.sent", True, 0, msg[:300]); return "sent"


# ---------------------------------------------------------------- wireless + firmware (per network)
def wireless_of(cl, nid):
    ssids = cl.get(f"/networks/{nid}/wireless/ssids") or []
    keep = [{k: s.get(k) for k in SSID_FIELDS if k in s} for s in ssids if isinstance(s, dict)]
    stats = cl.get(f"/networks/{nid}/wireless/connectionStats", timespan=86400) or {}
    st = {k: int(stats.get(k) or 0) for k in ("assoc", "auth", "dhcp", "dns", "success")}
    tot = sum(st.values())
    return {"ssids": sorted(keep, key=lambda s: int(s.get("number") or 0)), "stats": st, "success_pct": round(100.0 * st["success"] / tot, 1) if tot else None,
            "timespan_h": 24}


def firmware_of(cl, nid):
    fw = cl.get(f"/networks/{nid}/firmwareUpgrades") or {}
    out = {}
    for prod, info in sorted((fw.get("products") or {}).items()):
        if not isinstance(info, dict): continue
        cur = info.get("currentVersion") or {}; nxt = info.get("nextUpgrade") or {}
        stable = [v for v in (info.get("availableVersions") or []) if isinstance(v, dict) and (v.get("releaseType") or "") == "stable"]
        latest = max(stable, key=lambda v: str(v.get("releaseDate") or ""), default={})
        out[prod] = {"current": cur.get("shortName") or cur.get("firmware") or "", "next": (nxt.get("toVersion") or {}).get("shortName") or "",
                     "next_time": nxt.get("time") or "", "latest_stable": latest.get("shortName") or ""}
    return out


def upgrade_text(info):
    if not info: return ""
    if info.get("next"): return f"Scheduled: {info['next']}" + (f" at {info['next_time']}" if info.get("next_time") else "")
    if info.get("latest_stable") and info["latest_stable"] != info.get("current"): return f"Newer stable available: {info['latest_stable']}"
    return "Up to date with Meraki's latest stable" if info.get("current") else ""


# ---------------------------------------------------------------- sync
def sync_inventory(c, cl, who="system"):
    orgs = selected_orgs(c)
    if not orgs: raise mc.MerakiError(0, "No Meraki organization selected: run Test connection, then pick at least one organization")
    names = {r["meraki_org_id"]: r["name"] for r in _q("SELECT meraki_org_id, name FROM mk_orgs WHERE conn_id=?", (c["id"],))}
    tot = {"orgs": 0, "networks": 0, "devices": 0, "assets_new": 0, "wireless": 0, "firmware": 0, "eox": 0}
    for oid in orgs:
        nets = cl.get_all(f"/organizations/{oid}/networks", per_page=1000)
        devs = cl.get_all(f"/organizations/{oid}/devices", per_page=1000)
        eox = {}
        for st in EOX:
            try:
                for d in cl.get_all(f"/organizations/{oid}/inventory/devices", per_page=1000, **{"eoxStatuses[]": st}):
                    if d.get("serial"): eox[str(d["serial"])] = st
            except mc.MerakiError as e:
                if e.status in (0, 401, 429) or e.status >= 500: raise
        try:
            lic = cl.get(f"/organizations/{oid}/licenses/overview"); lic_msg = ""
        except mc.MerakiError as e:
            if e.status in (0, 401, 429) or e.status >= 500: raise
            lic, lic_msg = None, ("Not available for this organization's licensing model" if e.status in (400, 404) else e.message)
        _x("UPDATE mk_orgs SET license_json=?, license_msg=?, updated=? WHERE conn_id=? AND meraki_org_id=?",
           (json.dumps(lic)[:20000] if lic is not None else None, lic_msg, now(), c["id"], oid))
        netname = {}
        for n in nets:
            nid = str(n.get("id") or "")
            if not NET_RE.match(nid): continue
            netname[nid] = _clean(n.get("name"), 120)
            _x("INSERT INTO mk_networks(conn_id,network_id,meraki_org_id,name,product_types,time_zone,tags,updated) VALUES(?,?,?,?,?,?,?,?) "
               "ON CONFLICT(conn_id,network_id) DO UPDATE SET meraki_org_id=excluded.meraki_org_id, name=excluded.name, product_types=excluded.product_types, "
               "time_zone=excluded.time_zone, tags=excluded.tags, updated=excluded.updated",
               (c["id"], nid, oid, netname[nid], ",".join(sorted(str(p) for p in (n.get("productTypes") or []))), _clean(n.get("timeZone"), 60),
                ",".join(_clean(t, 40) for t in (n.get("tags") or [])), now()))
        if netname: _x("DELETE FROM mk_networks WHERE conn_id=? AND meraki_org_id=? AND network_id NOT IN (SELECT value FROM json_each(?))", (c["id"], oid, json.dumps(list(netname))))
        # wireless + firmware for up to MAX_NETS networks (alphabetical, stable)
        fwinfo = {}
        for nid in sorted(netname, key=lambda k: netname[k].casefold())[:MAX_NETS]:
            n = _one("SELECT product_types FROM mk_networks WHERE conn_id=? AND network_id=?", (c["id"], nid)) or {}
            if "wireless" in (n.get("product_types") or "").split(","):
                try: w, wm = wireless_of(cl, nid), ""; tot["wireless"] += 1
                except mc.MerakiError as e:
                    if e.status in (0, 401, 429) or e.status >= 500: raise
                    w, wm = None, e.message
                _x("UPDATE mk_networks SET wireless_json=?, wireless_msg=? WHERE conn_id=? AND network_id=?", (json.dumps(w) if w else None, wm, c["id"], nid))
            try: f, fm = firmware_of(cl, nid), ""; tot["firmware"] += 1
            except mc.MerakiError as e:
                if e.status in (0, 401, 429) or e.status >= 500: raise
                f, fm = None, e.message
            fwinfo[nid] = f or {}
            _x("UPDATE mk_networks SET firmware_json=?, firmware_msg=? WHERE conn_id=? AND network_id=?", (json.dumps(f) if f is not None else None, fm, c["id"], nid))
        seen = []
        for d in devs:
            serial = str(d.get("serial") or "")
            if not SERIAL_RE.match(serial): continue
            seen.append(serial); nid = str(d.get("networkId") or "")
            d["_org_name"], d["_eox"] = names.get(oid, oid), eox.get(serial)
            fwi = (fwinfo.get(nid) or {}).get(d.get("productType") or "") or {}
            known = _one("SELECT asset_id FROM mk_devices WHERE conn_id=? AND serial=?", (c["id"], serial))
            _x("INSERT INTO mk_devices(conn_id,serial,meraki_org_id,network_id,name,model,product_type,mac,lan_ip,firmware,upgrade_info,eox_status,present,updated) "
               "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?) ON CONFLICT(conn_id,serial) DO UPDATE SET meraki_org_id=excluded.meraki_org_id, network_id=excluded.network_id, "
               "name=excluded.name, model=excluded.model, product_type=excluded.product_type, mac=excluded.mac, lan_ip=excluded.lan_ip, firmware=excluded.firmware, "
               "upgrade_info=excluded.upgrade_info, eox_status=excluded.eox_status, present=1, updated=excluded.updated",
               (c["id"], serial, oid, nid or None, _clean(d.get("name"), 120), _clean(d.get("model"), 60), _clean(d.get("productType"), 40), _clean(d.get("mac"), 20),
                _clean(d.get("lanIp"), 45) or None, _clean(d.get("firmware"), 80), upgrade_text(fwi), EOX_LABEL.get(d["_eox"] or "", ""), now()))
            had = bool(known and _asset_by_id(known.get("asset_id")))
            aid = map_asset(c, d, netname.get(nid, ""), who)
            if not had: tot["assets_new"] += 1
            _x("UPDATE mk_devices SET asset_id=? WHERE conn_id=? AND serial=?", (aid, c["id"], serial))
            tot["eox"] += 1 if d["_eox"] else 0
        if seen: _x("UPDATE mk_devices SET present=0 WHERE conn_id=? AND meraki_org_id=? AND serial NOT IN (SELECT value FROM json_each(?))", (c["id"], oid, json.dumps(list(seen))))
        statuses = cl.get_all(f"/organizations/{oid}/devices/statuses", per_page=1000)
        apply_statuses(c, statuses, who)
        tot["orgs"] += 1; tot["networks"] += len(netname); tot["devices"] += len(seen)
    finish_baseline(c)
    return tot


def sync_status(c, cl, who="system"):
    agg = {}
    for oid in selected_orgs(c):
        counts, _t = apply_statuses(c, cl.get_all(f"/organizations/{oid}/devices/statuses", per_page=1000), who)
        for k, v in counts.items(): agg[k] = agg.get(k, 0) + v
    finish_baseline(c)
    return agg


def _fatal(e): return e.status in (0, 401, 403, 429) or e.status >= 500


def run_conn(c, full=False, who="system", **client_kw):
    """-> (ok, message). One connection: inventory (when due or forced) or a status poll, then the digest."""
    c = dict(c)
    due_inv = full or not c.get("last_sync_ts") or _age_s(c["last_sync_ts"]) >= int(c.get("inventory_minutes") or 60) * 60
    try:
        with client_for(c, **client_kw) as cl:
            if due_inv:
                tot = sync_inventory(c, cl, who)
                msg = (f"Synced {tot['orgs']} org(s): {tot['networks']} network(s), {tot['devices']} device(s) ({tot['assets_new']} new asset(s)), "
                       f"wireless {tot['wireless']}, firmware {tot['firmware']}, end-of-life flags {tot['eox']}; {cl.calls} API call(s)"
                       + (f", {cl.throttled} rate-limit wait(s)" if cl.throttled else ""))
                _x("UPDATE mk_connections SET last_sync_ts=?, last_sync_msg=? WHERE id=?", (now(), msg, c["id"]))
                mlog(c, "sync.inventory", True, 200, msg, who)
            else:
                agg = sync_status(c, cl, who)
                msg = "Status: " + (", ".join(f"{v} {k}" for k, v in sorted(agg.items())) or "no devices")
        _FAIL.pop(c["id"], None)
        c = _one("SELECT * FROM mk_connections WHERE id=?", (c["id"],)) or c
        run_digest(c)
        return True, msg
    except mc.MerakiError as e:
        if _fatal(e):
            n = _FAIL.get(c["id"], (0, 0))[1] + 1; _FAIL[c["id"]] = (time.time() + min(300 * n, 3600), n)
        _x("UPDATE mk_connections SET last_sync_msg=? WHERE id=?", (f"Failed: {e.message}", c["id"]))
        mlog(c, "sync.inventory" if due_inv else "sync.status", False, e.status, e.message, who)
        return False, e.message
    except Exception as e:
        log.exception("meraki sync")
        mlog(c, "sync", False, 0, f"internal error ({type(e).__name__})", who)
        return False, f"internal error ({type(e).__name__})"


def run_cycle():
    if not _RUN.acquire(blocking=False): return
    try:
        for c in _q("SELECT * FROM mk_connections WHERE enabled=1 ORDER BY id"):
            if _FAIL.get(c["id"], (0, 0))[0] > time.time() or not selected_orgs(c) or not secrets_of(c).get("api_key"): continue
            if c.get("last_status_ts") and _age_s(c["last_status_ts"]) < int(c.get("status_minutes") or 5) * 60 \
                    and c.get("last_sync_ts") and _age_s(c["last_sync_ts"]) < int(c.get("inventory_minutes") or 60) * 60:
                run_digest(dict(c)); continue
            run_conn(c)
    except Exception:
        log.exception("meraki cycle")
    finally:
        _RUN.release()


def tick():
    """Phase 4 scheduler hook: cheap no-op unless a connection is enabled; network work runs in its own thread."""
    try:
        if not _one("SELECT 1 x FROM mk_connections WHERE enabled=1 LIMIT 1"): return
    except Exception:
        return
    if not _RUN.locked(): threading.Thread(target=run_cycle, daemon=True, name="mmit-meraki").start()


# ---------------------------------------------------------------- webhook receiver
def _rate_ok(key, limit, window=60.0):
    t = time.monotonic()
    with _RL_LOCK:
        dq = [x for x in _RL.get(key, ()) if x > t - window]
        if len(dq) >= limit: _RL[key] = dq; return False
        dq.append(t); _RL[key] = dq
        if len(_RL) > 5000:
            for k in [k for k, v in _RL.items() if not v or v[-1] < t - window]: _RL.pop(k, None)
        return True


def webhook_secret(c): return secrets_of(c).get("webhook_secret", "")


def validate_payload(p):
    """-> cleaned dict, or raises ValueError with a short reason (never echoes the payload)."""
    if not isinstance(p, dict): raise ValueError("payload must be a JSON object")
    at = p.get("alertType")
    if not isinstance(at, str) or not at.strip() or len(at) > 200: raise ValueError("alertType missing or invalid")
    tid = p.get("alertTypeId") or ""
    if not isinstance(tid, str) or not TYPEID_RE.match(tid): raise ValueError("alertTypeId invalid")
    lvl = (p.get("alertLevel") or "").lower() if isinstance(p.get("alertLevel") or "", str) else None
    if lvl not in LEVELS + ("",): raise ValueError("alertLevel invalid")
    serial = p.get("deviceSerial") or ""
    if not isinstance(serial, str) or (serial and not SERIAL_RE.match(serial)): raise ValueError("deviceSerial invalid")
    oid = p.get("organizationId") or ""
    if not isinstance(oid, (str, int)) or (oid and not ORG_RE.match(str(oid))): raise ValueError("organizationId invalid")
    for k in ("alertId", "networkId", "networkName", "deviceName", "deviceModel", "occurredAt", "sentAt", "organizationName"):
        v = p.get(k)
        if v is not None and (not isinstance(v, (str, int, float)) or len(str(v)) > 300): raise ValueError(f"{k} invalid")
    if p.get("alertData") is not None and not isinstance(p.get("alertData"), dict): raise ValueError("alertData invalid")
    return {"alertType": _clean(at, 200), "alertTypeId": tid, "alertLevel": lvl, "deviceSerial": serial, "organizationId": str(oid),
            "alertId": _clean(p.get("alertId"), 64), "networkId": _clean(p.get("networkId"), 64), "networkName": _clean(p.get("networkName"), 120),
            "deviceName": _clean(p.get("deviceName"), 120), "deviceModel": _clean(p.get("deviceModel"), 40), "occurredAt": _clean(p.get("occurredAt"), 40)}


def is_test(v): return v["alertType"].lower() in ("test notification", "test") or v["alertTypeId"].endswith("_test")


def handle_webhook(c, v):
    """-> handling: 'test' | 'down' | 'recovered' | 'urgent' | 'digest' | 'duplicate'."""
    from .. import alerts
    dk = hashlib.sha256("|".join((v["alertId"], v["alertTypeId"], v["occurredAt"], v["deviceSerial"], v["networkId"], v["alertType"])).encode()).hexdigest()
    if _one("SELECT 1 x FROM mk_hooks WHERE conn_id=? AND dedupe=?", (c["id"], dk)): return "duplicate"
    dev = _one("SELECT * FROM mk_devices WHERE conn_id=? AND serial=?", (c["id"], v["deviceSerial"])) if v["deviceSerial"] else None
    who = v["deviceName"] or v["deviceSerial"] or v["networkName"] or "organization"
    aid = None
    if is_test(v): handling = "test"
    elif v["alertTypeId"] in DOWN_TYPES and dev:
        r = _set_status(c, dict(dev, status=dev.get("status") or "online"), "offline", "webhook")
        handling = "down" if r == "down" else "duplicate-state"
    elif v["alertTypeId"] in UP_TYPES and dev:
        r = _set_status(c, dev, "online", "webhook")
        handling = "recovered" if r == "recovered" else "info"
    elif v["alertLevel"] == "critical" or v["alertTypeId"] in DOWN_TYPES:
        msg = f"Cisco Meraki webhook: {v['alertType']} on {who}" + (f" (network {v['networkName']})" if v["networkName"] else "")
        alerts.fire("MERAKI_ALERT", "critical", msg, org_id=c.get("org_id"), asset_id=(dev or {}).get("asset_id"))
        aid = (_one("SELECT MAX(id) m FROM alerts WHERE kind='MERAKI_ALERT' AND message=?", (msg,)) or {}).get("m")
        handling = "urgent"
    else: handling = "digest"
    try:
        _x("INSERT INTO mk_hooks(ts,conn_id,org_id,dedupe,alert_type,alert_type_id,level,serial,device_name,network_name,occurred,handling,mmit_alert_id) "
           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (now(), c["id"], c.get("org_id"), dk, v["alertType"], v["alertTypeId"], v["alertLevel"], v["deviceSerial"],
                                                 v["deviceName"], v["networkName"], v["occurredAt"], handling, aid))
    except Exception:
        return "duplicate"           # a concurrent retry won the unique index
    return handling


@router.post("/api/meraki/webhook/{token}")
async def meraki_webhook(token: str, request: Request):
    from ..authguard import client_ip
    ip = client_ip(request) or "?"
    if not _rate_ok("ip:" + ip, RL_IP): return JSONResponse({"ok": False, "error": "rate limited"}, status_code=429, headers={"Retry-After": "60"})
    if not TOKEN_RE.match(token or ""): return JSONResponse({"ok": False}, status_code=404)
    try:
        body = await sec.read_body_limited(request, max_bytes=MAX_BODY)
    except HTTPException:
        return JSONResponse({"ok": False, "error": "payload too large"}, status_code=413)
    c = _one("SELECT * FROM mk_connections WHERE webhook_token=?", (token,))
    if not c or not c.get("enabled") or not c.get("webhook_on"): return JSONResponse({"ok": False}, status_code=404)
    if not _rate_ok(f"conn:{c['id']}", RL_CONN): return JSONResponse({"ok": False, "error": "rate limited"}, status_code=429, headers={"Retry-After": "60"})
    try: p = json.loads(body.decode("utf-8"))
    except Exception: return JSONResponse({"ok": False, "error": "invalid JSON"}, status_code=400)
    expected = webhook_secret(c)
    given = p.get("sharedSecret") if isinstance(p, dict) else None
    if not expected or not isinstance(given, str) or not hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8")):
        if _rate_ok(f"badlog:{c['id']}", 10): mlog(c, "webhook.refused", False, 401, f"shared secret missing or wrong (from {ip})", "webhook")
        return JSONResponse({"ok": False, "error": "unauthorized"}, status_code=401)
    try: v = validate_payload(p)
    except ValueError as e:
        mlog(c, "webhook.invalid", False, 400, str(e), "webhook")
        return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
    sel = selected_orgs(c)
    if v["organizationId"] and sel and v["organizationId"] not in sel:
        mlog(c, "webhook.refused", False, 403, "organization is not linked to this connection", "webhook")
        return JSONResponse({"ok": False, "error": "organization not linked"}, status_code=403)
    h = handle_webhook(c, v)
    if h not in ("duplicate",): mlog(c, "webhook." + h, True, 200, f"{v['alertType']} ({v['alertTypeId'] or '-'}, {v['alertLevel'] or '-'}) {v['deviceSerial']}", "webhook")
    return {"ok": True, "handling": h}


# ---------------------------------------------------------------- pages
def _orgs_for(u):
    from . import tenancy as ten
    out = [(0, "Platform (records with no customer)")] if u.get("is_platform_admin") else []
    ids = ten.admin_orgs(u)
    names = {o["id"]: o["name"] for o in ten.q_raw("SELECT id, name FROM orgs")}
    out += sorted(((i, names.get(i, f"org {i}")) for i in ids if i in names), key=lambda x: x[1].casefold())
    return out


def _authorize(u, org):
    """org: 0 = platform. -> org_id (None = platform). Tenant admin of that org or a global admin; everyone else 403."""
    from . import tenancy as ten
    try: org = int(org or 0)
    except (TypeError, ValueError): raise HTTPException(400, "Bad organization")
    oid = None if org == 0 else org
    if not ten._can(u, oid): raise HTTPException(403, "Cisco Meraki settings are for that customer's tenant admin or a global admin")
    if oid is not None and not _one("SELECT id FROM orgs WHERE id=?", (oid,)): raise HTTPException(404, "No such customer")
    return oid


def _view(c):
    if not c: return None
    v = {k: c.get(k) for k in c if k != "secret_enc"}
    s = secrets_of(c)
    v["has_key"], v["has_secret"] = bool(s.get("api_key")), bool(s.get("webhook_secret"))
    v["orgs_sel"] = selected_orgs(c)
    return v


def _data(c):
    if not c: return {}
    cid = c["id"]
    orgs = sorted(_q("SELECT * FROM mk_orgs WHERE conn_id=?", (cid,)), key=lambda r: (r["name"] or "").casefold())
    for o in orgs:
        try: o["license"] = json.loads(o["license_json"]) if o.get("license_json") else None
        except Exception: o["license"] = None
    nets = _q("SELECT n.*, (SELECT COUNT(*) FROM mk_devices d WHERE d.conn_id=n.conn_id AND d.network_id=n.network_id AND d.present=1) devices "
              "FROM mk_networks n WHERE n.conn_id=? ORDER BY n.name COLLATE NOCASE", (cid,))
    for n in nets:
        for k in ("wireless", "firmware"):
            try: n[k] = json.loads(n[k + "_json"]) if n.get(k + "_json") else None
            except Exception: n[k] = None
    devs = _q("SELECT d.*, n.name network FROM mk_devices d LEFT JOIN mk_networks n ON n.conn_id=d.conn_id AND n.network_id=d.network_id "
              "WHERE d.conn_id=? AND d.present=1 ORDER BY d.name COLLATE NOCASE, d.serial LIMIT 2000", (cid,))
    counts = {}
    for d in devs: counts[d.get("status") or "unknown"] = counts.get(d.get("status") or "unknown", 0) + 1
    hooks = _q("SELECT ts, alert_type, alert_type_id, level, serial, device_name, network_name, handling FROM mk_hooks WHERE conn_id=? ORDER BY id DESC LIMIT 25", (cid,))
    return {"orgs": orgs, "nets": nets, "devs": devs, "counts": dict(sorted(counts.items())), "hooks": hooks}


@router.get("/integrations/meraki")
def mk_page(request: Request, org: str = "", msg: str = "", u=Depends(user)):
    """Old standalone Meraki settings page: kept as a 303 redirect to the Meraki card on Device sources."""
    from fastapi.responses import RedirectResponse
    from urllib.parse import urlencode
    orgs = _orgs_for(u)
    if not orgs: raise HTTPException(403, "Cisco Meraki settings are for tenant admins and global admins")
    if org in ("", None): org = str(orgs[0][0])
    oid = _authorize(u, org)
    q = {"org": 0 if oid is None else oid}
    if msg: q["msg"] = msg
    return RedirectResponse(PAGE + "?" + urlencode(q) + "#source-meraki", 303)


PAGE = "/integrations/device-sources"


def _back(org, msg):
    try: o = int(org or 0)
    except (TypeError, ValueError): o = 0
    return go(f"{PAGE}?org={o}", msg)


@router.post("/integrations/meraki/save")
def mk_save(u=Depends(user), org_id: str = Form("0"), enabled: str = Form(""), base_url: str = Form(""), api_key: str = Form(""),
            org_ids: list[str] = Form([]), status_minutes: str = Form("5"), inventory_minutes: str = Form("60"), webhook_on: str = Form(""),
            webhook_secret_new: str = Form("")):
    oid = _authorize(u, org_id)
    old = get_conn(oid)
    try: base = mc.normalize_base(base_url, allow_loopback=allow_loopback())
    except ValueError as e: return _back(org_id, str(e))
    key = api_key.strip()
    if key and not mc.KEY_RE.match(key): return _back(org_id, "That does not look like a Meraki API key (letters and digits only)")
    known = {r["meraki_org_id"] for r in _q("SELECT meraki_org_id FROM mk_orgs WHERE conn_id=?", (old["id"],))} if old else set()
    region_changed = bool(old and (old.get("base_url") or mc.DEFAULT_BASE) != base)
    sel = [] if region_changed else [x for x in dict.fromkeys(o.strip() for o in org_ids) if ORG_RE.match(x) and x in known]
    try: sm = int(status_minutes)
    except ValueError: sm = 5
    try: im = int(inventory_minutes)
    except ValueError: im = 60
    sm = sm if sm in STATUS_MINUTES else 5; im = im if im in INVENTORY_MINUTES else 60
    sec = secrets_of(old)
    if region_changed: sec = {}                 # a new region never silently reuses the old key or webhook secret
    if key: sec["api_key"] = key
    gen = ""
    if webhook_secret_new == "generate" or (webhook_on and not sec.get("webhook_secret")):
        gen = _sec.token_urlsafe(24); sec["webhook_secret"] = gen
    if enabled and not sec.get("api_key"): return _back(org_id, "Add an API key before turning the connection on")
    from .. import cloud
    enc = old["secret_enc"] if (old and not key and not gen and not region_changed) else (cloud.enc(sec) if sec else None)
    token = (old or {}).get("webhook_token") or _sec.token_urlsafe(24)
    vals = (1 if enabled else 0, base, enc, ",".join(sel), sm, im, 1 if webhook_on else 0, token, now(), u["username"])
    if old:
        _x(
            "UPDATE mk_connections SET enabled=?, base_url=?, secret_enc=?, org_ids=?, status_minutes=?, "
            "inventory_minutes=?, webhook_on=?, webhook_token=?, updated=?, updated_by=? WHERE id=?",
            (*vals, old["id"]),
        )
        if region_changed: _x("DELETE FROM mk_orgs WHERE conn_id=?", (old["id"],))
    else:
        _x(
            "INSERT INTO mk_connections(scope_key,org_id,enabled,base_url,secret_enc,org_ids,status_minutes,"
            "inventory_minutes,webhook_on,webhook_token,updated,updated_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (scope_key(oid), oid, *vals),
        )
    c = get_conn(oid)
    changed = [k for k in ("enabled", "base_url", "org_ids", "status_minutes", "inventory_minutes", "webhook_on") if not old or str(old.get(k) or "") != str(c.get(k) or "")]
    if key: changed.append("API key (new value, not logged)")
    if gen: changed.append("webhook shared secret (generated, not logged)")
    audit(u, f"meraki: connection {'created' if not old else 'updated'} for {scope_label(c)}: enabled={c['enabled']}, orgs={len(sel)}, webhook={c['webhook_on']}; "
             f"changed: {', '.join(changed) or 'nothing'}")
    mlog(c, "settings.save", True, 0, ", ".join(changed)[:300] or "no change", u["username"])
    note = " Webhook shared secret (shown once, copy it into the Meraki dashboard now): " + gen if gen else ""
    return _back(org_id, "Cisco Meraki settings saved" + ("" if c["enabled"] else " (the connection is off: nothing is read)") + "." + note)


@router.post("/integrations/meraki/test")
def mk_test(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c or not secrets_of(c).get("api_key"): return _back(org_id, "Save an API key first")
    try:
        with client_for(c) as cl: orgs = load_orgs(c, cl)
        ok, status, m = True, 200, f"Test passed: the key can read {len(orgs)} organization(s). Pick the ones to sync and save."
    except mc.MerakiError as e:
        ok, status, m = False, e.status, f"Test failed: {e.message}"
    _x("UPDATE mk_connections SET last_test_ts=?, last_test_ok=?, last_test_msg=? WHERE id=?", (now(), 1 if ok else 0, m[:300], c["id"]))
    mlog(c, "test", ok, status, m, u["username"])
    audit(u, f"meraki: test connection for {scope_label(c)} -> {'ok' if ok else 'failed'} (HTTP {status})")
    return _back(org_id, m)


@router.post("/integrations/meraki/sync")
def mk_sync(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c or not c.get("enabled"): return _back(org_id, "Turn the connection on first")
    if not _RUN.acquire(timeout=120): return _back(org_id, "A sync is already running; try again in a minute")
    try: ok, m = run_conn(c, full=True, who=u["username"])
    finally: _RUN.release()
    audit(u, f"meraki: sync now for {scope_label(c)} -> {'ok' if ok else 'failed'}")
    return _back(org_id, m if ok else f"Sync failed: {m}")


@router.post("/integrations/meraki/webhook/rotate")
def mk_rotate(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c: return _back(org_id, "Nothing to rotate")
    from .. import cloud
    sec = secrets_of(c); gen = _sec.token_urlsafe(24); sec["webhook_secret"] = gen
    _x("UPDATE mk_connections SET webhook_token=?, secret_enc=?, updated=?, updated_by=? WHERE id=?", (_sec.token_urlsafe(24), cloud.enc(sec), now(), u["username"], c["id"]))
    mlog(c, "webhook.rotate", True, 0, "new receiver URL and shared secret (not logged)", u["username"])
    audit(u, f"meraki: webhook URL and shared secret rotated for {scope_label(c)}")
    return _back(org_id, "New webhook URL and shared secret. Update the HTTP server in the Meraki dashboard. Shared secret (shown once): " + gen)


@router.post("/integrations/meraki/delete")
def mk_delete(u=Depends(user), org_id: str = Form("0")):
    oid = _authorize(u, org_id); c = get_conn(oid)
    if not c: return _back(org_id, "Nothing to remove")
    _x("UPDATE mk_connections SET enabled=0, webhook_on=0, secret_enc=NULL, updated=?, updated_by=? WHERE id=?", (now(), u["username"], c["id"]))
    mlog(c, "settings.disconnect", True, 0, "API key and webhook secret erased", u["username"])
    audit(u, f"meraki: disconnected {scope_label(c)} (connection off, API key and webhook secret erased; inventory kept)")
    return _back(org_id, "Disconnected: the connection is off and the saved API key and webhook secret were erased (synced assets are kept)")



def panel(org, request=None):
    """View data for the Meraki card on the Device sources page (the page authorizes the user first)."""
    try: oid = None if int(org or 0) == 0 else int(org)
    except (TypeError, ValueError): return None
    c = get_conn(oid)
    acts = _q("SELECT ts, who, action, ok, status, message FROM mk_log WHERE conn_id=? ORDER BY id DESC LIMIT 20", (c["id"],)) if c else []
    hook_url = ""
    if request is not None and c and c.get("webhook_token") and c.get("webhook_on"):
        hook_url = str(request.base_url).rstrip("/") + "/api/meraki/webhook/" + c["webhook_token"]
    return {"c": _view(c), "d": _data(c), "acts": acts, "regions": mc.REGIONS, "status_mins": STATUS_MINUTES,
            "inv_mins": INVENTORY_MINUTES, "hook_url": hook_url, "loopback": allow_loopback()}


# ── Pillar 133: Cisco Meraki Cloud Fleet & Connector Sync Hygiene ─────────────

def audit_meraki_fleet_sync_hygiene(*, top_n: int = 25) -> dict:
    """Audit mk_connections and mk_devices for failed connectivity tests, offline/alerting fleet devices, and EoX hardware."""
    from datetime import datetime, timezone
    from ..db import q as _q
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        conns = [dict(r) for r in _q("SELECT id, scope_key, base_url, last_test_ok FROM mk_connections WHERE enabled=1 LIMIT 100")]
    except Exception:
        conns = []
    try:
        devs = [dict(r) for r in _q("SELECT serial, name, model, status, eox_status FROM mk_devices WHERE present=1 LIMIT 500")]
    except Exception:
        devs = []
    failed_test = [c for c in conns if c.get("last_test_ok") is not None and int(c.get("last_test_ok") or 0) == 0]
    offline = [d for d in devs if (d.get("status") or "").lower() in ("offline", "alerting", "dormant")]
    eox = [d for d in devs if (d.get("eox_status") or "").lower() in ("eol", "eos", "end_of_support", "end_of_life")]
    findings = []
    for c in failed_test[:top_n]:
        findings.append({
            "severity": "high",
            "category": "meraki_connector_test_failed",
            "conn_id": c.get("id"),
            "detail": f"Meraki connection #{c.get('id')} ({c.get('scope_key')}) failed its last connectivity test.",
        })
    for d in offline[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "meraki_device_offline",
            "serial": d.get("serial"),
            "detail": f"Meraki device '{d.get('name') or d.get('serial')}' ({d.get('model')}) is '{d.get('status')}'.",
        })
    for d in eox[:top_n]:
        findings.append({
            "severity": "high",
            "category": "meraki_device_eox",
            "serial": d.get("serial"),
            "detail": f"Meraki device '{d.get('name') or d.get('serial')}' ({d.get('model')}) is flagged '{d.get('eox_status')}'.",
        })
    score = 100
    score -= min(35, len(failed_test) * 20)
    score -= min(35, len(eox) * 15)
    score -= min(30, len(offline) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.meraki_fleet_sync_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_connections": len(conns),
            "failed_test_connections": len(failed_test),
            "present_devices": len(devs),
            "offline_devices": len(offline),
            "eox_devices": len(eox),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/meraki-fleet-sync-hygiene-audit")
def api_meraki_fleet_sync_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_meraki_fleet_sync_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Cisco Meraki Cloud Fleet & Connector Sync Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled: {sm['enabled_connections']} (failed {sm['failed_test_connections']}) | Devices: {sm['present_devices']} (offline {sm['offline_devices']}, EoX {sm['eox_devices']})",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
