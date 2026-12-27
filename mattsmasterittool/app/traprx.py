"""Native SNMP trap receiver (B-71): an optional UDP listener for SNMPv3 traps and informs.

Off unless ITOPS_TRAPS=1. It uses the asset's SNMPv3 trap login (assets.snmp_trap_v3 / snmp_trap_cred_id), or its polling login when no trap login is saved (via snmpv3.trap_cfg).
A trap login is never used for polling. A datagram is gated before any crypto runs:
  * not SNMP / not v3 (v1/v2c only for sites an administrator opted in) / no authentication  -> dropped and counted
  * source IP not an asset (and engine ID not bound to one)                                       -> dropped, counted, rate limited
  * user name is not the device's SNMPv3 user, or authPriv user sent without privacy             -> dropped and counted
Accepted traps are classified (traplib), written to snmp_traps and turned into de-duplicated alerts that clear on the matching clear trap.
The HTTP relay (/api/snmp/ingest) feeds the same pipeline through relay_trap().
"""
from __future__ import annotations
import ipaddress
import asyncio, hashlib, json, logging, os, socket, threading, time
from . import traplib, alerts
from .db import conn, now

log = logging.getLogger("mmit.traps")
STALE_OPEN_DAYS = 7
_LOCK = threading.RLock()

def enabled() -> bool:
    return os.environ.get("ITOPS_TRAPS", "0") == "1"

def _env_int(k: str, d: int) -> int:
    try: return int(os.environ.get(k, d))
    except ValueError: return d

# ---------------------------------------------------------------- small DB helpers (plain connections: no tenant scope, this is a background job)
def _rows(sql, args=()):
    with conn() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]

def _run(sql, args=()):
    with conn() as c:
        return c.execute(sql, args).lastrowid

def _setting(k, default=""):
    r = _rows("SELECT v FROM settings WHERE k=?", (k,))
    return (r[0]["v"] if r and r[0]["v"] is not None else default)

def _set_setting(k, v):
    _run("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

# ---------------------------------------------------------------- v1/v2c opt-in (per site)
def v2c_sites() -> list[str]:
    return sorted({s.strip() for s in _setting("snmp_traps_v2c_sites").split(",") if s.strip()}, key=str.casefold)

def v2c_community() -> str:
    blob = _setting("snmp_traps_v2c_community_enc")
    if not blob: return ""
    try:
        from .cloud import dec
        return str((dec(blob) or {}).get("c") or "")
    except Exception: return ""

def set_v2c(sites: list[str], community: str | None = None):
    _set_setting("snmp_traps_v2c_sites", ",".join(sorted({s.strip() for s in sites if s.strip()}, key=str.casefold)))
    if community:
        from .cloud import enc
        _set_setting("snmp_traps_v2c_community_enc", enc({"c": community}))
    if not v2c_sites(): _set_setting("snmp_traps_v2c_community_enc", "")
    v2c_finding()

def v2c_finding():
    """The opt-in is a security finding of its own: one alert per site per day for as long as it stays on."""
    for s in v2c_sites():
        alerts.fire("TRAP_V2C_ENABLED", "warning", f"SNMPv1/v2c trap intake is switched on for site '{s}'. These traps carry a plain-text community and can be forged; "
                    "move the devices at this site to SNMPv3 and switch the opt-in off.")

# ---------------------------------------------------------------- asset lookup (cached, refreshed on a short timer)
class AssetIndex:
    TTL = 30.0; MISS_REFRESH = 5.0
    def __init__(self):
        self.t = 0.0; self.by_ip: dict[str, list[dict]] = {}; self.by_engine: dict[str, dict] = {}; self.by_id: dict[int, dict] = {}
    def refresh(self):
        by_ip: dict[str, list[dict]] = {}; by_id = {}
        for a in _rows("SELECT id, name, ip, org_id, site, agent_token, snmp_v3, snmp_cred_id, snmp_trap_v3, snmp_trap_cred_id FROM assets WHERE ip IS NOT NULL AND TRIM(ip)!='' ORDER BY id"):
            by_ip.setdefault(a["ip"].strip(), []).append(a); by_id[a["id"]] = a
        by_engine = {}
        for e in _rows("SELECT engine_id, asset_id FROM snmp_trap_engines"):
            a = by_id.get(e["asset_id"]) or (_rows("SELECT id, name, ip, org_id, site, agent_token, snmp_v3, snmp_cred_id, snmp_trap_v3, snmp_trap_cred_id FROM assets WHERE id=?", (e["asset_id"],)) or [None])[0]
            if a: by_engine[e["engine_id"].lower()] = a
        self.by_ip, self.by_engine, self.by_id, self.t = by_ip, by_engine, by_id, time.monotonic()
    def _fresh(self, miss=False):
        age = time.monotonic() - self.t
        if age > self.TTL or (miss and age > self.MISS_REFRESH): self.refresh()
    def for_ip(self, ip: str) -> list[dict]:
        self._fresh()
        r = self.by_ip.get(ip)
        if r is None: self._fresh(miss=True); r = self.by_ip.get(ip)
        return r or []
    def for_engine(self, eid_hex: str) -> dict | None:
        self._fresh(); return self.by_engine.get(eid_hex.lower())

def asset_cfg(a: dict) -> dict | None:
    """The asset's SNMPv3 settings from the existing store (cached on the row for one refresh cycle)."""
    if "_cfg" not in a:
        from . import snmpv3
        try:
            a["_cfgs"] = []
            for c in (snmpv3.trap_cfg(a), snmpv3.asset_cfg(a)):   # trap login first, then the polling login
                if c and all(c["user"] != x["user"] for x in a["_cfgs"]): a["_cfgs"].append(c)
            a["_cfg"] = a["_cfgs"][0] if a["_cfgs"] else None
        except Exception: a["_cfg"] = None; a["_cfgs"] = []
    return a["_cfg"]

def asset_cfgs(a: dict) -> list:
    asset_cfg(a)
    return a.get("_cfgs") or []

def _fp(cfg: dict) -> str:
    return hashlib.sha256("|".join(str(cfg.get(k)) for k in ("user", "sec_level", "auth_proto", "auth_key", "priv_proto", "priv_key")).encode()).hexdigest()

# ---------------------------------------------------------------- the event pipeline (shared by the UDP listener and the HTTP relay)
def _summary(asset, c) -> str:
    who = f"{asset['name']} ({asset['ip']})" if asset else "unknown device"
    what = c["what"][:1].upper() + c["what"][1:]
    det = c["detail"] if c["detail"] and c["detail"] != "any" else ""
    return f"{what}{': ' + det if det else ''} on {who}"

def _find_alert(kind, message, asset_id):
    r = _rows("SELECT id FROM alerts WHERE kind=? AND message=? AND asset_id IS ? ORDER BY id DESC LIMIT 1", (kind, message, asset_id))
    return r[0]["id"] if r else None

def _apply(asset: dict, c: dict) -> tuple[str, int | None]:
    """De-duplicate and clear. Returns (outcome, alert_id): alerted | counted | cleared | logged."""
    kind, key, state = c["kind"], c["key"], c["state"]
    t = now(); epoch = time.time()
    row = (_rows("SELECT * FROM snmp_trap_state WHERE asset_id=? AND kind=? AND key=?", (asset["id"], kind, key)) or [None])[0]
    if state == "clear":
        if row and row["open"]:
            if row["alert_id"]: _run("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (t, row["alert_id"]))
            _run("UPDATE snmp_trap_state SET open=0, last_ts=? WHERE asset_id=? AND kind=? AND key=?", (t, asset["id"], kind, key))
            return "cleared", row["alert_id"]
        return "logged", None
    stale = bool(row and row["open"] and row["last_ts"] and row["last_ts"] < time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch - STALE_OPEN_DAYS * 86400)))
    if state == "problem":
        if row and row["open"] and not stale:
            _run("UPDATE snmp_trap_state SET n=n+1, last_ts=? WHERE asset_id=? AND kind=? AND key=?", (t, asset["id"], kind, key))
            return "counted", row["alert_id"]
    else:   # one-shot event: alert once per window, never clears itself
        win = traplib.EVENT_WINDOW.get(c["family"], 600)
        if row and row["last_alert_epoch"] and epoch - row["last_alert_epoch"] < win:
            _run("UPDATE snmp_trap_state SET n=n+1, last_ts=? WHERE asset_id=? AND kind=? AND key=?", (t, asset["id"], kind, key))
            return "counted", row["alert_id"]
    msg = f"{_summary(asset, c)} [SNMP trap {t[11:19]}]"
    alerts.fire(kind, c["severity"], msg, org_id=asset.get("org_id"), asset_id=asset["id"])
    aid = _find_alert(kind, msg, asset["id"])
    if aid: _run("UPDATE alerts SET resolved_ts=NULL WHERE id=? AND resolved_ts IS NOT NULL", (aid,))   # the same problem back inside alerts.fire's de-dup hour: reopen that alert
    _run("INSERT INTO snmp_trap_state(asset_id,kind,key,open,alert_id,first_ts,last_ts,n,last_alert_epoch) VALUES(?,?,?,?,?,?,?,1,?) "
         "ON CONFLICT(asset_id,kind,key) DO UPDATE SET open=excluded.open, alert_id=excluded.alert_id, first_ts=excluded.first_ts, last_ts=excluded.last_ts, n=1, last_alert_epoch=excluded.last_alert_epoch",
         (asset["id"], kind, key, 1 if state == "problem" else 0, aid, t, t, epoch))
    return "alerted", aid

def _unknown_summary(asset, toid, vbs) -> str:
    who = f" from {asset['name']}" if asset else ""
    d = traplib.describe(vbs)
    return f"{d}{who}" if d else f"Unrecognised notification {toid or '(no trap OID)'}{who}"

# ---------------------------------------------------------------- PAN-OS system-log IKE/IPsec events (held deletes)
PAN_PENDING_SECS = 60      # a delete with no install/succ/tunnel-up for the same tunnel within this time becomes an alert
PAN_MERGE_SECS = 10        # deletes for the same SA from one device this close together, with no SPI to pair them, are taken as one tunnel

def pan_rekey_window() -> float:
    """Make-before-break rekey: a delete within this many seconds (before or after) of an install/succ for the same tunnel is part of the rekey.
    Setting snmp_trap_pan_rekey_secs, default 30."""
    try:
        r = _rows("SELECT v FROM settings WHERE k='snmp_trap_pan_rekey_secs'")
        return max(0.0, float(r[0]["v"])) if r and str(r[0]["v"]).strip() else 30.0
    except Exception:
        return 30.0

def _pan_note_clear(asset_id, key, epoch):
    _run("""CREATE TABLE IF NOT EXISTS snmp_trap_pan_clear(asset_id INTEGER NOT NULL, key TEXT NOT NULL, epoch REAL NOT NULL, PRIMARY KEY(asset_id, key))""")
    for nm in _pan_names(asset_id, _pan_canon(asset_id, key)):
        _run("INSERT INTO snmp_trap_pan_clear(asset_id, key, epoch) VALUES(?,?,?) ON CONFLICT(asset_id, key) DO UPDATE SET epoch=excluded.epoch", (asset_id, nm, epoch))

def _pan_recent_clear(asset_id, key, epoch) -> bool:
    try:
        rows = _rows("SELECT key, epoch FROM snmp_trap_pan_clear WHERE asset_id=?", (asset_id,))
    except Exception:
        return False
    names = _pan_names(asset_id, _pan_canon(asset_id, key))
    canon = {_pan_canon(asset_id, n) for n in names}
    win = pan_rekey_window()
    return any((_pan_canon(asset_id, r["key"]) in canon or r["key"] in names) and 0 <= epoch - (r["epoch"] or 0) <= win for r in rows)

def _pan_canon(asset_id, key):
    seen = set()
    while key not in seen:
        seen.add(key)
        r = _rows("SELECT canon FROM snmp_trap_pan_alias WHERE asset_id=? AND name=?", (asset_id, key))
        if not r or r[0]["canon"] == key: break
        key = r[0]["canon"]
    return key

def _pan_names(asset_id, canon):
    """Every name (canonical or alias) that stands for this tunnel on this device."""
    names = {canon}
    frontier = [canon]
    while frontier:
        k = frontier.pop()
        for r in _rows("SELECT name FROM snmp_trap_pan_alias WHERE asset_id=? AND canon=?", (asset_id, k)):
            if r["name"] not in names: names.add(r["name"]); frontier.append(r["name"])
    return names

def _pan_alias(asset_id, name, canon):
    if name == canon: return
    for n in _pan_names(asset_id, name):   # move the whole group under canon
        _run("INSERT INTO snmp_trap_pan_alias(asset_id,name,canon) VALUES(?,?,?) ON CONFLICT(asset_id,name) DO UPDATE SET canon=excluded.canon", (asset_id, n, canon))

def _pan_merge(asset_id, key, spis, epoch) -> str:
    """Pair a delete with other pending deletes of the same SA on this device (same SPI, or within PAN_MERGE_SECS when an SPI is missing).
    PAN-OS names the tunnel in ikev2-send-p2-delete but the gateway in ipsec-key-delete and the success events, so the names are aliased."""
    key = _pan_canon(asset_id, key)
    for r in _rows("SELECT * FROM snmp_trap_pan_pending WHERE asset_id=?", (asset_id,)):
        other = _pan_canon(asset_id, r["key"])
        if other == key: continue
        ospis = set((r["spis"] or "").split(",")) - {""}
        same_spi = bool(spis and ospis and (set(spis) & ospis))
        close = (not spis or not ospis) and abs(epoch - (r["first_epoch"] or 0)) <= PAN_MERGE_SECS
        if not (same_spi or close): continue
        # keep the gateway-style name if one side is the key-delete; otherwise keep the older one
        keep, drop = (key, other) if r["event"] != "ipsec-key-delete" else (other, key)
        _pan_alias(asset_id, drop, keep)
        rows = _rows("SELECT * FROM snmp_trap_pan_pending WHERE asset_id=? AND key IN (?,?)", (asset_id, keep, drop))
        first = min(x["first_epoch"] for x in rows)
        allspis = ",".join(sorted({s for x in rows for s in (x["spis"] or "").split(",") if s} | set(spis)))
        ev = next((x["event"] for x in rows if x["event"] == "ipsec-key-delete"), rows[0]["event"])
        det = next((x["detail"] for x in rows if x["key"] == keep), rows[0]["detail"])
        _run("DELETE FROM snmp_trap_pan_pending WHERE asset_id=? AND key IN (?,?)", (asset_id, keep, drop))
        _run("INSERT INTO snmp_trap_pan_pending(asset_id,key,detail,event,spis,first_epoch,first_ts,trap_id) VALUES(?,?,?,?,?,?,?,?)",
             (asset_id, keep, det, ev, allspis, first, rows[0]["first_ts"], rows[0]["trap_id"]))
        key = keep
    return key

def _pan_drop_pending(asset_id, key) -> int:
    names = _pan_names(asset_id, _pan_canon(asset_id, key))
    n = 0
    for nm in names:
        n += len(_rows("SELECT 1 FROM snmp_trap_pan_pending WHERE asset_id=? AND key=?", (asset_id, nm)))
        _run("DELETE FROM snmp_trap_pan_pending WHERE asset_id=? AND key=?", (asset_id, nm))
    return n

def _pan_clear(asset: dict, c: dict) -> tuple[str, int | None]:
    """Success event or tunnel up: forget the pending delete (a rekey leaves no alert at all) and resolve an open alert for this tunnel."""
    aid = asset["id"]; kind = c["kind"]; t = now()
    names = _pan_names(aid, _pan_canon(aid, c["key"]))
    _pan_drop_pending(aid, c["key"])
    try: _pan_note_clear(aid, c["key"], time.time())
    except Exception: log.exception("PAN-OS rekey marker")
    for nm in sorted(names):
        row = (_rows("SELECT * FROM snmp_trap_state WHERE asset_id=? AND kind=? AND key=?", (aid, kind, nm)) or [None])[0]
        if row and row["open"]:
            if row["alert_id"]: _run("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (t, row["alert_id"]))
            _run("UPDATE snmp_trap_state SET open=0, last_ts=? WHERE asset_id=? AND kind=? AND key=?", (t, aid, kind, nm))
            return "cleared", row["alert_id"]
    return "logged", None

def _pan_event(asset: dict, c: dict) -> tuple[str, int | None]:
    aid = asset["id"]; act = c["pan_action"]; epoch = time.time()
    if act == "clear":
        return _pan_clear(asset, c)
    if act == "problem":     # negotiation failure: a real failure, raise now and drop the pending delete
        key = _pan_canon(aid, c["key"]); _pan_drop_pending(aid, key)
        return _apply(asset, dict(c, key=key, state="problem"))
    # make-before-break rekey: the new SA was installed/succeeded shortly before this delete of the old SA -> not a down
    if _pan_recent_clear(aid, c["key"], epoch):
        return "logged", None
    # pending: hold the delete; the sweep raises it only if nothing brings the tunnel back within PAN_PENDING_SECS
    key = _pan_merge(aid, c["key"], c.get("spis") or [], epoch)
    names = _pan_names(aid, key)
    for nm in names:   # already alerted for this tunnel: just count the repeat
        row = (_rows("SELECT * FROM snmp_trap_state WHERE asset_id=? AND kind=? AND key=? AND open=1", (aid, c["kind"], nm)) or [None])[0]
        if row:
            _run("UPDATE snmp_trap_state SET n=n+1, last_ts=? WHERE asset_id=? AND kind=? AND key=?", (now(), aid, c["kind"], nm))
            return "counted", row["alert_id"]
    spis = ",".join(c.get("spis") or [])
    ex = (_rows("SELECT * FROM snmp_trap_pan_pending WHERE asset_id=? AND key=?", (aid, key)) or [None])[0]
    if ex:
        merged = ",".join(sorted({s for s in ((ex["spis"] or "") + "," + spis).split(",") if s}))
        _run("UPDATE snmp_trap_pan_pending SET spis=? WHERE asset_id=? AND key=?", (merged, aid, key))
    else:
        _run("INSERT INTO snmp_trap_pan_pending(asset_id,key,detail,event,spis,first_epoch,first_ts,trap_id) VALUES(?,?,?,?,?,?,?,?)",
             (aid, key, c["detail"], c["name"], spis, epoch, now(), None))
    return "logged", None

def pan_sweep(at: float | None = None) -> int:
    """Raise the IPsec alert for every held PAN-OS delete that no install/succ/tunnel-up cancelled within PAN_PENDING_SECS.
    Called from housekeeping() (the p4 scheduler tick), so it runs even when no further trap arrives. Returns the number raised."""
    at = time.time() if at is None else at
    raised = 0
    with _LOCK:
        for p in _rows("SELECT * FROM snmp_trap_pan_pending WHERE first_epoch <= ?", (at - PAN_PENDING_SECS,)):
            _run("DELETE FROM snmp_trap_pan_pending WHERE asset_id=? AND key=?", (p["asset_id"], p["key"]))
            a = (_rows("SELECT id, name, ip, org_id, site FROM assets WHERE id=?", (p["asset_id"],)) or [None])[0]
            if not a: continue
            c = dict(family="ipsec", state="problem", kind=traplib.ALERT_KIND["ipsec"], severity="critical", what="IPsec tunnel down", detail=p["detail"] or "", key=p["key"])
            try:
                outcome, aid = _apply(a, c)
            except Exception:
                log.exception("PAN-OS pending tunnel alert"); continue
            if p["trap_id"]:
                _run("UPDATE snmp_traps SET outcome=?, alert_id=? WHERE id=?", (outcome, aid, p["trap_id"]))
            if outcome == "alerted":
                raised += 1
                if ACTIVE: ACTIVE.stats["alerts"] += 1
    return raised

def handle_event(ev: dict) -> dict:
    """ev: src_ip, via ('udp'|'relay'), version, level, user, engine_id (hex), asset (dict|None), varbinds (any shape traplib.varbinds takes).
    Writes the log row; raises alerts for known notifications of known devices. Unknown OIDs are stored as info events only."""
    vbs = traplib.varbinds(ev.get("varbinds"))
    asset = ev.get("asset")
    c = traplib.classify(vbs)
    pe = None if c else traplib.pan_event(vbs)
    toid = traplib.trap_oid(vbs) or ""
    with _LOCK:
        outcome, aid = "logged", None
        if c and asset:
            try:
                outcome, aid = _apply(asset, c)
                if c["family"] == "ipsec" and c["vendor"] == "PAN-OS":   # tunnel status down/up ends any held delete for this tunnel
                    if c["state"] == "clear": _pan_clear(asset, c)
                    else: _pan_drop_pending(asset["id"], c["key"])
            except Exception: log.exception("trap alerting"); outcome = "error"
        elif pe and asset:
            c = pe
            try: outcome, aid = _pan_event(asset, pe)
            except Exception: log.exception("PAN-OS IPsec event"); outcome = "error"
        elif pe:
            c = pe
        row = dict(family=(c or {}).get("family", "unknown"), state=(c or {}).get("state", "info"), severity=(c or {}).get("severity", "info"),
                   name=(c or {}).get("name") or toid, summary=_summary(asset, c) if c else _unknown_summary(asset, toid, vbs))
        tid = _run("INSERT INTO snmp_traps(ts,asset_id,src_ip,via,version,sec_level,snmp_user,engine_id,trap_oid,name,family,state,severity,summary,varbinds,alert_id,outcome) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (now(), asset and asset["id"], ev.get("src_ip"), ev.get("via", "udp"), ev.get("version"), ev.get("level"), ev.get("user"), ev.get("engine_id"),
                    toid, row["name"], row["family"], row["state"], row["severity"], row["summary"][:300], json.dumps([[o, v] for o, v in vbs])[:4000], aid, outcome))
    if pe and asset and pe["pan_action"] == "pending" and outcome == "logged":
        with _LOCK:
            k = _pan_canon(asset["id"], pe["key"])
            _run("UPDATE snmp_trap_pan_pending SET trap_id=? WHERE asset_id=? AND key=? AND trap_id IS NULL", (tid, asset["id"], k))
    S = ACTIVE.stats if ACTIVE else None
    if S is not None:
        S["accepted"] += 1
        if outcome == "alerted": S["alerts"] += 1
        elif outcome == "cleared": S["cleared"] += 1
    return {"id": tid, "outcome": outcome, "family": row["family"], "alert_id": aid, "recognised": bool(c)}

_relay_bucket = traplib.Bucket(_env_int("ITOPS_TRAP_RATE_PER_MIN", 300))
def relay_trap(asset: dict, body: dict) -> dict:
    """HTTP relay path: body = {"trap_oid": oid, "varbinds": [...]} (or varbinds that already include snmpTrapOID.0). The caller authenticated the asset's agent token."""
    if not isinstance(body, dict): return {"outcome": "rejected", "why": "trap must be an object"}
    if not _relay_bucket.allow(f"asset:{asset['id']}"): return {"outcome": "rate_limited"}
    vbs = traplib.varbinds(body.get("varbinds"))
    if body.get("trap_oid") and not traplib.trap_oid(vbs): vbs.insert(0, (traplib.SNMP_TRAP_OID, str(body["trap_oid"])))
    full = (_rows("SELECT id, name, ip, org_id, site FROM assets WHERE id=?", (asset["id"],)) or [asset])[0]
    return handle_event({"src_ip": full.get("ip"), "via": "relay", "version": "relay", "level": "token", "user": "", "engine_id": "", "asset": full, "varbinds": vbs})

# ---------------------------------------------------------------- drop accounting (memory first, flushed in batches)
class Drops:
    CAP = 500
    def __init__(self): self.pending: dict[tuple[str, str], int] = {}; self.lock = threading.Lock()
    def add(self, ip: str, reason: str):
        with self.lock:
            k = (ip, reason)
            if k not in self.pending and len(self.pending) >= self.CAP: k = ("*other*", reason)
            self.pending[k] = self.pending.get(k, 0) + 1
    def flush(self):
        with self.lock: items, self.pending = self.pending, {}
        if not items: return 0
        day, t = now()[:10], now()
        with conn() as c:
            for (ip, reason), n in items.items():
                c.execute("INSERT INTO snmp_trap_drops(day,src_ip,reason,n,first_ts,last_ts) VALUES(?,?,?,?,?,?) "
                          "ON CONFLICT(day,src_ip,reason) DO UPDATE SET n=n+excluded.n, last_ts=excluded.last_ts", (day, ip, reason, n, t, t))
        return sum(items.values())

def unknown_sources_24h(limit: int = 20) -> dict:
    """Traps dropped because the sender is not a device MMIT knows, over the last 24 hours: {devices, total, rows:[{src_ip, n, last}], other}.
    Reads the per-day, per-source counters (no packets stored); rows older than the retention window are gone, so the list resets with retention."""
    cut = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 86400))
    agg = _rows("SELECT src_ip, SUM(n) n, MAX(last_ts) last FROM snmp_trap_drops WHERE reason IN ('unknown_source','rate_limited_unknown') AND last_ts >= ? AND day >= ? GROUP BY src_ip ORDER BY n DESC, src_ip", (cut, cut[:10]))
    other = sum(r["n"] for r in agg if r["src_ip"] == "*other*")
    rows = [r for r in agg if r["src_ip"] != "*other*"]
    return {"devices": len(rows), "total": sum(r["n"] for r in rows) + other, "rows": rows[:limit], "other": other}

def nocreds_24h(limit: int = 20) -> dict:
    """Traps dropped because the sending device is in Assets but has no SNMPv3 login saved, over the last 24 hours.
    The sender's address is a known asset, so each row carries that asset (id, name) for a link to its edit page."""
    cut = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 86400))
    agg = _rows("SELECT src_ip, SUM(n) n, MAX(last_ts) last FROM snmp_trap_drops WHERE reason='no_credentials' AND last_ts >= ? AND day >= ? GROUP BY src_ip ORDER BY n DESC, src_ip", (cut, cut[:10]))
    by_ip: dict[str, dict] = {}
    for a in _rows("SELECT id, name, ip FROM assets WHERE ip IS NOT NULL AND ip != '' ORDER BY id"):
        by_ip.setdefault(str(a["ip"]).strip(), a)
    rows = []
    for r in agg:
        if r["src_ip"] == "*other*": continue
        a = by_ip.get(r["src_ip"])
        rows.append({"src_ip": r["src_ip"], "n": r["n"], "last": r["last"], "asset_id": a["id"] if a else None, "device": a["name"] if a else r["src_ip"]})
    return {"devices": len(rows), "total": sum(r["n"] for r in rows), "rows": rows[:limit]}

DROP_LABEL = {"malformed": "Not a valid SNMP message", "unknown_source": "Sender is not a device in MMIT", "rate_limited": "Too many traps from one device",
              "rate_limited_unknown": "Too many traps from unknown senders", "v2c_rejected": "SNMPv1/v2c trap refused (SNMPv3 only)", "no_auth": "Not authenticated",
              "unknown_user": "Wrong SNMPv3 user name for this device", "no_credentials": "Device has no SNMPv3 profile in MMIT", "downgrade": "Privacy (encryption) missing",
              "version": "Unsupported SNMP version", "error": "Internal error", "rejected_level": "Security level too low", "auth_failed": "Bad key or unknown engine"}

# ---------------------------------------------------------------- the listener
ACTIVE: "Listener | None" = None

class Listener:
    def __init__(self, bind=None, port=162, fallback_port=1162, rate_per_min=None, unknown_per_min=None):
        self.bind, self.port, self.fallback_port = (bind if bind is not None else str(ipaddress.IPv4Address(0))), port, fallback_port
        self.stats = {"running": False, "port": None, "bind": bind, "started": None, "rx": 0, "accepted": 0, "alerts": 0, "cleared": 0, "fallback": False, "error": "", "engine_id": ""}
        self.index = AssetIndex(); self.drops = Drops()
        self.ip_bucket = traplib.Bucket(rate_per_min or _env_int("ITOPS_TRAP_RATE_PER_MIN", 300))
        self.unknown_bucket = traplib.Bucket(unknown_per_min or _env_int("ITOPS_TRAP_UNKNOWN_PER_MIN", 30))
        self.unknown_all = traplib.Bucket(_env_int("ITOPS_TRAP_UNKNOWN_TOTAL_PER_MIN", 300), burst=300, max_keys=1)
        self.reg: dict[tuple[str, str], str] = {}
        self.eng = None; self.loop = None; self.thread = None; self.ready = threading.Event(); self.rcv = None; self._sock = None
        self._v2c_key = None

    # -- lifecycle
    def start(self, timeout=15.0) -> int:
        global ACTIVE
        self.thread = threading.Thread(target=self._serve, daemon=True, name="mmit-snmp-traps"); self.thread.start()
        if not self.ready.wait(timeout) or self.stats["error"]: raise RuntimeError(self.stats["error"] or "trap listener did not start")
        ACTIVE = self
        return self.stats["port"]

    def stop(self):
        global ACTIVE
        self.drops.flush()
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.eng.close_dispatcher)
        if self.thread: self.thread.join(5)
        try:
            if self._sock: self._sock.close()
        except Exception: pass
        self.stats["running"] = False
        if ACTIVE is self: ACTIVE = None

    def _bind_socket(self) -> socket.socket:
        errs = []
        for port, fb in ((self.port, False), (self.fallback_port, True)):
            if fb and (not self.fallback_port or self.fallback_port == self.port): break
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind((self.bind, port)); self.stats["fallback"] = fb; return s
            except PermissionError as e:
                s.close(); errs.append(f"port {port}: {e}")
                log.warning("SNMP traps: cannot bind UDP %s without privileges (%s). Trying %s. To keep 162 as the device-facing port, redirect it "
                            "(iptables -t nat -A PREROUTING -p udp --dport 162 -j REDIRECT --to-ports %s) or grant cap_net_bind_service to the Python binary; never run the web app as root.",
                            port, e, self.fallback_port, self.fallback_port)
            except OSError as e:
                s.close(); errs.append(f"port {port}: {e}"); break
        raise OSError("; ".join(errs))

    def _serve(self):
        try:
            from pysnmp.entity import engine, config
            from pysnmp.carrier.asyncio.dgram import udp
            from pysnmp.entity.rfc3413 import ntfrcv
            from pysnmp.proto.rfc1902 import OctetString
            self.loop = asyncio.new_event_loop(); asyncio.set_event_loop(self.loop)
            stored = _setting("snmp_trap_engine_id")
            eng = engine.SnmpEngine(snmpEngineID=OctetString(hexValue=stored)) if stored else engine.SnmpEngine()
            if not stored: _set_setting("snmp_trap_engine_id", bytes(eng.snmpEngineID.asOctets()).hex())
            self.eng = eng; self._local = bytes(eng.snmpEngineID.asOctets()); self.stats["engine_id"] = self._local.hex()
            self._sock = self._bind_socket(); self.stats["port"] = self._sock.getsockname()[1]
            lst = self
            class Gate(udp.UdpTransport):
                def datagram_received(self, data, addr):
                    try:
                        if lst.gate(data, addr[0]): super().datagram_received(data, addr)
                    except Exception:
                        log.exception("trap gate"); lst.drops.add(addr[0], "error")
            config.add_transport(eng, udp.DOMAIN_NAME, Gate().open_server_mode(sock=self._sock))
            class Rcv(ntfrcv.NotificationReceiver):
                def process_pdu(self, snmpEngine, mp, sm, sn, sl, *rest):
                    self.sec = (int(mp), int(sm), str(sn), {1: "noAuthNoPriv", 2: "authNoPriv", 3: "authPriv"}.get(int(sl), "noAuthNoPriv"))   # RFC 3411 securityLevel is 1..3
                    return super().process_pdu(snmpEngine, mp, sm, sn, sl, *rest)
            self.rcv = Rcv(eng, self._on_trap)
            eng.transport_dispatcher.job_started(1)
            self.stats.update(running=True, started=now())
            self.loop.call_soon(self.ready.set)   # open_dispatcher() runs the event loop and returns only when close_dispatcher() stops it
            eng.open_dispatcher()
        except Exception as e:
            log.exception("trap listener failed"); self.stats["error"] = str(e) or type(e).__name__; self.ready.set()
        finally:
            self.stats["running"] = False

    # -- the gate: runs on every datagram, before any crypto
    def _drop(self, ip, reason):
        self.drops.add(ip, reason); return False

    def _resolve(self, ip: str, user: str, eid: bytes):
        """-> (asset, cfg) for a v3 sender, or (None, reason)."""
        cands = self.index.for_ip(ip)
        if not cands and eid:
            a = self.index.for_engine(eid.hex()); cands = [a] if a else []
        if not cands: return None, "unknown_source"
        withcfg = [a for a in cands if asset_cfgs(a)]
        if not withcfg: return cands[0], "no_credentials"
        for a in withcfg:
            for c in asset_cfgs(a):
                if c["user"] == user: return a, c
        return withcfg[0], "unknown_user"

    def gate(self, data: bytes, ip: str) -> bool:
        self.stats["rx"] += 1
        info = traplib.peek(data)
        if info is None: return self._drop(ip, "malformed")
        known = bool(self.index.for_ip(ip))
        if known:
            if not self.ip_bucket.allow(ip): return self._drop(ip, "rate_limited")
        else:
            if not self.unknown_all.allow("all") or not self.unknown_bucket.allow(ip):
                if info["version"] == 3 and info["engine_id"] and self.index.for_engine(info["engine_id"].hex()): pass   # bound engine behind NAT: judged below
                else: return self._drop(ip, "rate_limited_unknown")
        if info["version"] in (0, 1):
            a = next((x for x in self.index.for_ip(ip) if (x.get("site") or "").strip() in set(v2c_sites())), None)
            if not a or not v2c_community(): return self._drop(ip, "v2c_rejected")
            self._ensure_v2c(); return True
        if info["version"] != 3: return self._drop(ip, "version")
        eid, user, flags = info["engine_id"], info["user"], info["flags"]
        if not eid:   # engine discovery probe from a device that wants to send informs: answer it, but only to known devices
            return True if known else self._drop(ip, "unknown_source")
        if not flags & 1: return self._drop(ip, "no_auth")   # noAuthNoPriv is never accepted
        a, cfg = self._resolve(ip, user, eid)
        if isinstance(cfg, str): return self._drop(ip, cfg)
        if cfg["sec_level"] == "authPriv" and not flags & 2: return self._drop(ip, "downgrade")
        self._ensure_user(cfg, None if eid == self._local else eid)
        return True

    def _ensure_user(self, cfg: dict, eid: bytes | None):
        from pysnmp.entity import config
        from pysnmp.proto.rfc1902 import OctetString
        from . import snmpv3
        k = (cfg["user"], eid.hex() if eid else "local"); fp = _fp(cfg)
        if self.reg.get(k) == fp: return
        u = snmpv3.snmp_auth_obj(cfg)
        config.add_v3_user(self.eng, cfg["user"], u.authentication_protocol, u.authentication_key, u.privacy_protocol, u.privacy_key,
                           securityEngineId=OctetString(eid) if eid else None)
        self.reg[k] = fp

    def _ensure_v2c(self):
        from pysnmp.entity import config
        comm = v2c_community()
        if self._v2c_key == comm: return
        config.add_v1_system(self.eng, "mmit-trap-v2c", comm); self._v2c_key = comm

    # -- an accepted, authenticated notification
    def _on_trap(self, snmpEngine, stateRef, ctxEngineId, ctxName, varBinds, cbCtx):
        try:
            _dom, addr = snmpEngine.message_dispatcher.get_transport_info(stateRef)
            ip = addr[0]
            mp, sm, sname, level = getattr(self.rcv, "sec", (3, 3, "", ""))
            v3 = sm == 3
            eid = bytes(ctxEngineId.asOctets()).hex() if v3 else ""
            vbs = [(str(o), v) for o, v in varBinds]
            asset = None
            if v3:
                if level == "noAuthNoPriv": return self._drop(ip, "rejected_level")
                a, cfg = self._resolve(ip, sname, bytes.fromhex(eid) if eid else b"")
                if isinstance(cfg, str): return self._drop(ip, cfg)
                if cfg["sec_level"] == "authPriv" and level != "authPriv": return self._drop(ip, "rejected_level")
                asset = a; self._learn_engine(a, eid)
            else:
                sites = set(v2c_sites())
                asset = next((x for x in self.index.for_ip(ip) if (x.get("site") or "").strip() in sites), None)
                if not asset: return self._drop(ip, "v2c_rejected")
            handle_event({"src_ip": ip, "via": "udp", "version": "v3" if v3 else ("v1" if mp == 0 else "v2c"), "level": level, "user": sname, "engine_id": eid, "asset": asset, "varbinds": vbs})
        except Exception:
            log.exception("trap handling"); self.drops.add("?", "error")

    def _learn_engine(self, asset, eid_hex):
        """An authenticated trap from the device at its known IP: remember its engine ID so a later address change (NAT, new interface) still maps."""
        if not eid_hex or eid_hex == self._local.hex(): return
        if self.index.by_engine.get(eid_hex): return
        _run("INSERT OR IGNORE INTO snmp_trap_engines(engine_id,asset_id,source,who,ts,last_seen) VALUES(?,?,?,?,?,?)", (eid_hex, asset["id"], "learned", "trap receiver", now(), now()))
        self.index.refresh()

# ---------------------------------------------------------------- housekeeping (called from the p4 scheduler every ~30 s)
_last_prune = {"t": 0.0}
def housekeeping():
    if ACTIVE: ACTIVE.drops.flush()
    try: pan_sweep()
    except Exception: log.exception("PAN-OS pending sweep")
    v2c_finding()
    if time.time() - _last_prune["t"] < 3600: return
    _last_prune["t"] = time.time()
    days = max(1, _env_int("ITOPS_TRAP_RETENTION_DAYS", 30))
    cut = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - days * 86400))
    with conn() as c:
        c.execute("DELETE FROM snmp_traps WHERE ts < ?", (cut,))
        c.execute("DELETE FROM snmp_traps WHERE id < (SELECT COALESCE(MAX(id),0) FROM snmp_traps) - 200000")
        c.execute("DELETE FROM snmp_trap_drops WHERE day < ?", (cut[:10],))
        c.execute("DELETE FROM snmp_trap_state WHERE open=0 AND last_ts < ?", (cut,))

def start_from_env() -> "Listener | None":
    """ITOPS_TRAPS=1 turns the listener on. ITOPS_TRAP_PORT (default 162), ITOPS_TRAP_FALLBACK_PORT (default 1162, used only when the first bind is refused for lack of privilege)."""
    if not enabled() or ACTIVE: return ACTIVE
    l = Listener(os.environ.get("ITOPS_TRAP_BIND", str(ipaddress.IPv4Address(0))), _env_int("ITOPS_TRAP_PORT", 162), _env_int("ITOPS_TRAP_FALLBACK_PORT", 1162))
    try:
        p = l.start(); log.info("SNMP trap receiver listening on UDP %s:%s", l.bind, p)
        return l
    except Exception as e:
        log.error("SNMP trap receiver did not start: %s", e); return None

def status() -> dict:
    s = dict(ACTIVE.stats) if ACTIVE else {"running": False, "port": None}
    s["enabled"] = enabled(); s["v2c_sites"] = v2c_sites()
    return s
