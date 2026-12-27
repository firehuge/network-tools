"""SSL/TLS certificate monitoring and tiered expiry alerting (0.27.0; device-API inventory in Check-all 0.28.0).

One monitored-certificates view built on the existing `certs` table, fed by the right source per device type:
* tls-probe     read-only TLS handshake to a CMDB asset's TLS ports (manual "Check now" or an opt-in schedule, OFF by default)
* device-api    certificate inventory read through the asset's saved Config-backup connection (vendored ACR adapters; manual)
* windows-agent agent 2.2.0+ reports LocalMachine\\My leaf certificates on its normal check-in (public metadata only)
* linux-agent   agent 2.1.0+ reports public X.509 cert files from watched paths on its normal check-in (never .key files)

Alerts are state-based per certificate row (asset, source, target/thumbprint): CERT_EXPIRING warning (<=30 d), high (<=14 d),
critical (<=7 d), CERT_EXPIRED critical (<=0 d). A row only alerts when its tier changes, so repeated probes/check-ins never
spam; crossing to a worse tier resolves the old alert and raises the new one; a renewed/replaced/removed cert auto-resolves it.
Nothing here runs on startup: the schedule waits one full interval after it is switched on."""
import base64, datetime as dt, glob as _glob, hashlib, json, re
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from ..db import q, ex, now, conn
from .. import alerts, certs
from ..main import user, require, render, audit
from ..main_p2 import go

router = APIRouter()
EDIT = ("Network", "Server", "ISSO")
SCHEMA = "CREATE TABLE IF NOT EXISTS asset_cert_watch(asset_id INTEGER PRIMARY KEY, ports TEXT, paths TEXT);"
SOURCES = {"device-api": "Device API", "linux-agent": "Linux Agent", "tls-probe": "TLS Probe", "windows-agent": "Windows Agent"}
AGENT_SOURCES = ("linux-agent", "windows-agent")
WIN_STORE = "LocalMachine\\My"
TIER_BADGE = {"quiet": ("grey", "Not alerting"), "expired": ("red", "Expired"), "critical": ("red", "Critical"), "high": ("yellow", "Expiring Soon"),
              "warning": ("yellow", "Expiring Soon"), "ok": ("green", "Healthy"), "superseded": ("grey", "Replaced (newer cert installed)")}
PATH_RE = re.compile(r"^/[A-Za-z0-9_./*@+-]{1,200}$")
DEFAULTS = {"certmon_warn_days": "30", "certmon_high_days": "14", "certmon_crit_days": "7", "certmon_schedule": "off", "certmon_hours": "24"}


def migrate():
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(certs)")]
        for col, typ in (("fingerprint", "TEXT"), ("target", "TEXT"), ("binding", "TEXT"), ("mon_key", "TEXT"), ("mon_tier", "TEXT"),
                         ("mon_alert_id", "INTEGER"), ("last_seen", "TEXT"), ("check_error", "TEXT"), ("cert_role", "TEXT"), ("mon_quiet", "TEXT"),
                         ("cert_use", "TEXT")):
            if col not in cols: c.execute(f"ALTER TABLE certs ADD COLUMN {col} {typ}")
        c.execute("CREATE INDEX IF NOT EXISTS ix_certs_mon_key ON certs(mon_key)")
        # one TLS row per host:port: legacy discovery/scanner rows become tls-probe (duplicates from the first 0.27.0 probe removed)
        c.execute("DELETE FROM certs WHERE source IN ('tls-discover','tls-scan') AND host IS NOT NULL AND EXISTS (SELECT 1 FROM certs p WHERE p.source='tls-probe' AND p.host=certs.host AND p.port=certs.port AND p.id!=certs.id)")
        c.execute("UPDATE certs SET source='tls-probe' WHERE source IN ('tls-discover','tls-scan')")
        for k, v in DEFAULTS.items(): c.execute("INSERT OR IGNORE INTO settings(k,v) VALUES(?,?)", (k, v))
        # 0.28.0: the hourly CERT_EXPIRY alert was replaced by tiered CERT_EXPIRING/CERT_EXPIRED in 0.27.0; close the leftovers once
        if "resolved_ts" in [r[1] for r in c.execute("PRAGMA table_info(alerts)")]:
            c.execute("UPDATE alerts SET resolved_ts=datetime('now','localtime') WHERE kind='CERT_EXPIRY' AND resolved_ts IS NULL")


def _set(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


def thresholds():
    s = alerts.get_settings()
    def gi(k):
        try: return max(1, int(s.get(k) or DEFAULTS[k]))
        except ValueError: return int(DEFAULTS[k])
    w, h, c = gi("certmon_warn_days"), gi("certmon_high_days"), gi("certmon_crit_days")
    if not (w > h > c): w, h, c = 30, 14, 7
    return w, h, c


def days_remaining(not_after):
    if not not_after: return None
    na = dt.datetime.fromisoformat(str(not_after)[:19])
    return int((na - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).total_seconds() // 86400)


def tier(days, th=None):
    if days is None: return None
    w, h, c = th or thresholds()
    return "expired" if days <= 0 else "critical" if days <= c else "high" if days <= h else "warning" if days <= w else "ok"


SEVERITY = {"expired": "critical", "critical": "critical", "high": "high", "warning": "warning"}
RANK = {None: 0, "ok": 0, "superseded": 0, "quiet": 0, "warning": 1, "high": 2, "critical": 3, "expired": 4}


def where(c, aname=None):
    src = c.get("source") or ""
    if src == "tls-probe": loc = f"port {c.get('port')}"
    elif src == "windows-agent": loc = "Windows store " + (c.get('target') or WIN_STORE) + (f", used by {c['binding']}" if c.get("binding") else "")
    elif src == "linux-agent": loc = f"file {c.get('target')}"
    elif src == "device-api":
        bnd = c.get("binding") or ""
        loc = f"device certificate store ({c.get('target') or 'shared'})" + ((", " + bnd) if bnd.startswith("not in use") else (f", used by {bnd}" if bnd else ""))
    else: loc = c.get("host") and f"{c['host']}:{c.get('port')}" or "certificate inventory"
    return loc


def renew_link(c):
    return f"/certauto?asset={c['asset_id']}#inspect" if c.get("asset_id") else f"/certs/{c['id']}"


def _resolve(aid_):
    if aid_ and aid_ > 0: ex("UPDATE alerts SET resolved_ts=? WHERE id=? AND resolved_ts IS NULL", (now(), aid_))


def _fire(kind, sev, msg, c):
    alerts.fire(kind, sev, msg, org_id=c.get("org_id"), asset_id=c.get("asset_id"))
    r = q("SELECT id, resolved_ts FROM alerts WHERE kind=? AND message=? ORDER BY id DESC LIMIT 1", (kind, msg), one=True)
    if r and r["resolved_ts"] and kind in ("CERT_EXPIRING", "CERT_EXPIRED"):
        ex("UPDATE alerts SET resolved_ts=NULL WHERE id=?", (r["id"],))   # same problem back within the de-dup hour: reopen it
    return r["id"] if r else -1


def _aname(c):
    if not c.get("asset_id"): return c.get("host") or "MMIT"
    a = q("SELECT name FROM assets WHERE id=?", (c["asset_id"],), one=True)
    return (a or {}).get("name") or f"asset {c['asset_id']}"


def evaluate(c, th=None, superseded=False):
    """Tier the cert and raise / escalate / resolve its single open alert. Returns the new tier."""
    d = days_remaining(c.get("not_after"))
    if c.get("mon_quiet"):   # device-api: vendor default / unused-and-long-expired / same cert as a TLS Probe row -> shown, never alerts
        if c.get("mon_alert_id"): _resolve(c["mon_alert_id"])
        if c.get("mon_tier") != "quiet" or c.get("mon_alert_id"): ex("UPDATE certs SET mon_tier='quiet', mon_alert_id=NULL WHERE id=?", (c["id"],))
        return "quiet"
    t = "superseded" if superseded and d is not None and d > 0 else tier(d, th)
    if t is None: return None
    prev, open_id = c.get("mon_tier"), c.get("mon_alert_id")
    if t == prev and (t in ("ok", "superseded") or open_id): return t
    name = c.get("name") or c.get("subject") or "certificate"
    head = f"{_aname(c)}: SSL certificate {name} ({where(c)}, source {SOURCES.get(c.get('source'), c.get('source') or 'inventory')})"
    exp = str(c.get("not_after") or "")[:10]
    if t in SEVERITY:
        if open_id: _resolve(open_id)
        if t == "expired": msg = f"{head} EXPIRED on {exp} ({-d} days ago)."
        else: msg = f"{head} expires {exp}: {d} days left."
        if RANK.get(prev, 0) and RANK[t] > RANK.get(prev, 0): msg += f" Escalated from {prev}."
        msg += f" Renew it: {renew_link(c)} (Certificate Automation). MMIT closes this alert by itself when it sees the renewed certificate."
        new_id = _fire("CERT_EXPIRED" if t == "expired" else "CERT_EXPIRING", SEVERITY[t], msg, c)
        ex("UPDATE certs SET mon_tier=?, mon_alert_id=? WHERE id=?", (t, new_id, c["id"]))
    else:
        if open_id:
            _resolve(open_id)
            why = "was replaced by a newer certificate on this host" if t == "superseded" else f"was renewed: it now expires {exp} ({d} days left)"
            rid = _fire("CERT_RENEWED", "info", f"{head} {why}. Expiry alert #{open_id} is resolved.", c)
            _resolve(rid)
        ex("UPDATE certs SET mon_tier=?, mon_alert_id=NULL WHERE id=?", (t, c["id"]))
    return t


def evaluate_all():
    th = thresholds()
    rows = q("SELECT * FROM certs WHERE not_after IS NOT NULL AND COALESCE(status,'') NOT LIKE '%staged%' AND COALESCE(status,'')!='CSR pending'")
    sup = superseded_ids(rows)
    for c in rows:
        try: evaluate(c, th, c["id"] in sup)
        except Exception: pass


def superseded_ids(rows):
    """Windows renewals leave the old cert in the store: an unbound cert whose subject has a newer, healthy, unexpired cert on
    the same asset is 'replaced', not an outage."""
    out, by = set(), {}
    for c in rows:
        if c.get("source") == "windows-agent": by.setdefault((c["asset_id"], c.get("subject")), []).append(c)
    w = thresholds()[0]
    for grp in by.values():
        if len(grp) < 2: continue
        best = max(grp, key=lambda c: c.get("not_after") or "")
        if (days_remaining(best.get("not_after")) or 0) <= w: continue
        for c in grp:
            if c is not best and not c.get("binding") and (c.get("not_after") or "") < (best.get("not_after") or ""): out.add(c["id"])
    return out


# ---------- storing a reported / probed cert ----------
def _row_from_cert(cobj):
    d = certs.info(cobj)
    d["fingerprint"] = hashlib.sha256(cobj.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    try: d["is_ca"] = cobj.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound: d["is_ca"] = False
    return d


def store(aid, source, target, d, binding="", org_id=None, port=None, host=None):
    """Upsert one monitored cert keyed by (asset, source, target). Returns the certs row id."""
    a = q("SELECT org_id, owner_group FROM assets WHERE id=?", (aid,), one=True) if aid else None
    key = f"{aid}|{source}|{target}"
    vals = {k: d.get(k) for k in certs.CERT_COLS}
    vals.update(name=d.get("cn"), source=source, asset_id=aid, target=target, binding=binding or None, fingerprint=d.get("fingerprint"),
                mon_key=key, last_scan=now(), last_seen=now(), check_error=None, status="Weak" if certs.weak(d) else "OK")
    if port is not None: vals.update(port=port, host=host)
    if a:
        vals["org_id"] = org_id if org_id is not None else a.get("org_id")
        if a.get("owner_group"): vals["owner_group"] = a["owner_group"]
    old = q("SELECT id FROM certs WHERE mon_key=?", (key,), one=True)
    if not old and port is not None and host:
        old = q("SELECT id FROM certs WHERE host=? AND port=? AND COALESCE(source,'') IN ('tls-probe','tls-discover','tls-scan','')", (host, port), one=True)
    vals = {k: v for k, v in vals.items() if v is not None or k in ("binding", "check_error")}
    if old:
        cur = q("SELECT * FROM certs WHERE id=?", (old["id"],), one=True) or {}
        m = dict(cur)
        m.update(vals)
        ex(
            "UPDATE certs SET subject=?, sans=?, issuer=?, serial=?, key_type=?, key_size=?, sig_alg=?, "
            "not_before=?, not_after=?, pem=?, name=?, source=?, asset_id=?, target=?, binding=?, "
            "fingerprint=?, mon_key=?, last_scan=?, last_seen=?, check_error=?, status=?, port=?, host=?, "
            "org_id=?, owner_group=? WHERE id=?",
            (
                m.get("subject"), m.get("sans"), m.get("issuer"), m.get("serial"), m.get("key_type"),
                m.get("key_size"), m.get("sig_alg"), m.get("not_before"), m.get("not_after"), m.get("pem"),
                m.get("name"), m.get("source"), m.get("asset_id"), m.get("target"), m.get("binding"),
                m.get("fingerprint"), m.get("mon_key"), m.get("last_scan"), m.get("last_seen"),
                m.get("check_error"), m.get("status"), m.get("port"), m.get("host"),
                m.get("org_id"), m.get("owner_group"), old["id"],
            ),
        )
        return old["id"]
    return ex(
        "INSERT INTO certs(subject, sans, issuer, serial, key_type, key_size, sig_alg, not_before, "
        "not_after, pem, name, source, asset_id, target, binding, fingerprint, mon_key, last_scan, "
        "last_seen, check_error, status, port, host, org_id, owner_group) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            vals.get("subject"), vals.get("sans"), vals.get("issuer"), vals.get("serial"), vals.get("key_type"),
            vals.get("key_size"), vals.get("sig_alg"), vals.get("not_before"), vals.get("not_after"), vals.get("pem"),
            vals.get("name"), vals.get("source"), vals.get("asset_id"), vals.get("target"), vals.get("binding"),
            vals.get("fingerprint"), vals.get("mon_key"), vals.get("last_scan"), vals.get("last_seen"),
            vals.get("check_error"), vals.get("status"), vals.get("port"), vals.get("host"),
            vals.get("org_id"), vals.get("owner_group"),
        ),
    )


def _gone(aid, source, keep_keys):
    """An agent stopped reporting a cert (removed or replaced): resolve its alert and drop the row."""
    for c in q("SELECT * FROM certs WHERE asset_id=? AND source=?", (aid, source)):
        if c["mon_key"] in keep_keys: continue
        if c.get("mon_alert_id"):
            _resolve(c["mon_alert_id"])
            rid = _fire("CERT_REMOVED", "info", f"{_aname(c)}: SSL certificate {c['name']} ({where(c)}) is no longer installed (removed or replaced). Expiry alert #{c['mon_alert_id']} is resolved.", c)
            _resolve(rid)
        ex("DELETE FROM certs WHERE id=?", (c["id"],))


def record_agent(aid, items, platform=""):
    """Agent check-in payload -> monitored certs. items: [{der_b64|pem, path|store+thumbprint, binding}] (public certs only)."""
    if not isinstance(items, list): return 0
    source = "windows-agent" if platform == "windows" else "linux-agent"
    configured = set(watch(aid)["paths"])
    keep, n = set(), 0
    for it in items[:100]:
        if not isinstance(it, dict): continue
        raw = it.get("der_b64") or it.get("pem") or ""
        if not isinstance(raw, str) or len(raw) > 24000 or "PRIVATE KEY" in raw: continue
        try:
            cobj = x509.load_pem_x509_certificate(raw.encode()) if "-----BEGIN" in raw else x509.load_der_x509_certificate(base64.b64decode(raw))
            d = _row_from_cert(cobj)
        except Exception: continue
        if source == "windows-agent":
            target = "LocalMachine\\My:" + str(it.get("thumbprint") or d["fingerprint"])[:64]
            if d["is_ca"]: continue
        else:
            target = str(it.get("path") or "")[:200]
            if not PATH_RE.match(target): continue
            if d["is_ca"] and target not in configured: continue
        dleft = days_remaining(d["not_after"])
        if dleft is not None and dleft < -30 and target not in configured: continue
        binding = re.sub(r"[^A-Za-z0-9 :.,()/\[\]_-]", "", str(it.get("binding") or ""))[:200]
        cid = store(aid, source, target, d, binding)
        keep.add(f"{aid}|{source}|{target}"); n += 1
    _gone(aid, source, keep)
    rows = q("SELECT * FROM certs WHERE asset_id=? AND source=?", (aid, source))
    sup = superseded_ids(rows); th = thresholds()
    for c in rows: evaluate(c, th, c["id"] in sup)
    return n


# ---------- per-asset watch settings ----------
def watch(aid):
    r = q("SELECT ports, paths FROM asset_cert_watch WHERE asset_id=?", (aid,), one=True) or {}
    ports = sorted({int(p) for p in (r.get("ports") or "").split(",") if p.strip().isdigit() and 0 < int(p) < 65536})
    paths = sorted({p for p in (r.get("paths") or "").split("\n") if p and PATH_RE.match(p)}, key=str.lower)
    return {"ports": ports, "paths": paths}


def watch_paths(aid): return watch(aid)["paths"]


# ---------- TLS probe + device API ----------
def asset_targets(a, explicit=False):
    w = watch(a["id"])["ports"]
    have = [r["port"] for r in q("SELECT DISTINCT port FROM certs WHERE asset_id=? AND source='tls-probe' AND port IS NOT NULL", (a["id"],))]
    known = [r["port"] for r in q("SELECT port FROM asset_ports WHERE asset_id=? AND proto='tcp'", (a["id"],)) if r["port"] in certs.TLS_KNOWN_PORTS]
    ports = sorted(set(w) | set(have) | set(known))
    if not ports and explicit: ports = [443]
    return ports


def probe_asset(a, explicit=True):
    ok, errs = 0, []
    if not a.get("ip"): return 0, [f"{a['name']}: no IP address"]
    for port in asset_targets(a, explicit):
        try:
            der = certs.scan(a["ip"], port)  # read-only handshake
            cobj = x509.load_pem_x509_certificate(der[0]["pem"].encode())
            cid = store(a["id"], "tls-probe", f"{port}/tcp", _row_from_cert(cobj), port=port, host=a["ip"])
            ex("UPDATE certs SET chain=? WHERE id=?", (" ⟶ ".join(c["cn"] for c in der), cid)); ok += 1
            c = q("SELECT * FROM certs WHERE id=?", (cid,), one=True); evaluate(c)
        except Exception as e:
            msg = f"{type(e).__name__} at {now()}"
            ex("UPDATE certs SET check_error=?, last_scan=? WHERE mon_key=?", (msg, now(), f"{a['id']}|tls-probe|{port}/tcp"))
            errs.append(f"{a['name']}:{port} {type(e).__name__}")
    return ok, errs


VENDOR_DEFAULT_RE = re.compile(r"^(Fortinet_|default(\.crt)?$|/Common/default|ca-bundle|f5-|crt\.|DefaultInternal|Cisco_|cisco)", re.I)


def in_use(used_by):
    """A binding counts as 'in use' unless the vendor tells us the profile itself is unreferenced."""
    return [u for u in (used_by or []) if u and not str(u).rstrip().endswith("(unreferenced)")]


def _meta_row(r):
    """Inventory row without PEM (F5 / FTD REST metadata) -> certs row dict."""
    na = str(r.get("not_after") or "")
    try:
        x = dt.datetime.fromisoformat(na.replace("Z", "+00:00"))
        if x.tzinfo: x = x.astimezone(dt.timezone.utc).replace(tzinfo=None)
        na = x.isoformat(sep=" ")
    except ValueError: return None
    key = str(r.get("key") or "")
    m = re.match(r"(RSA|EC)[ -]?([A-Za-z]*?)(\d+)", key, re.I)
    kt, ks = (m.group(1).upper(), int(m.group(3))) if m else (key.split("-")[0].upper() or None, None)
    subj = r.get("subject") or ""
    cn = next((p.split("=", 1)[1] for p in re.split(r",\s*", subj) if p.upper().startswith("CN=")), "") or r.get("name")
    return {"subject": subj, "issuer": r.get("issuer") or "", "serial": r.get("serial"), "sans": ", ".join(r.get("sans") or []),
            "key_type": kt, "key_size": ks, "sig_alg": (r.get("sig") or "").upper() or None, "not_before": r.get("not_before") or None,
            "not_after": na, "pem": None, "cn": cn, "fingerprint": (r.get("sha256") or "").replace(":", "").upper() or None, "is_ca": bool(r.get("ca"))}


def classify(r, d):
    """-> (role, quiet_reason or None, skip). CA certs are only kept when something uses them (never expired vendor roots);
    vendor defaults and long-expired unused leaf certs are shown but never alert, so operators are not spammed."""
    role = "CA" if (r.get("ca") or d.get("is_ca")) else "Leaf"
    used = in_use(r.get("used_by"))
    days = days_remaining(d.get("not_after"))
    if r.get("system") and not used: return role, None, True   # vendor-supplied trust store entries (e.g. FTD system certificates)
    if role == "CA":
        if not used or (days is not None and days <= 0): return role, None, True
        return role, None, False
    if not used and (r.get("system") or VENDOR_DEFAULT_RE.match(str(r.get("name") or "").split("/")[-1])): return role, "vendor default certificate, not in use", False
    if not used and days is not None and days < -30: return role, "expired over 30 days ago and not in use", False
    return role, None, False


def device_kind_settings(a, kind):
    if kind == "panos" and "panorama" in " ".join(str(a.get(k) or "") for k in ("name", "model", "type", "hostname")).lower():
        return {"mode": "panorama-local"}   # Panorama's own certificate store (template stores are read through the managed firewalls)
    return {}


def inventory_rows(a, rows):
    """Adapter inventory -> de-duplicated monitored-cert dicts (pure; no DB writes)."""
    out = {}
    for r in rows or []:
        if not isinstance(r, dict) or r.get("error"): continue
        d = None
        if r.get("pem"):
            try: d = _row_from_cert(x509.load_pem_x509_certificate(r["pem"].encode() if isinstance(r["pem"], str) else r["pem"]))
            except Exception: d = None
        if d is None and r.get("not_after"): d = _meta_row(r)
        if not d: continue
        role, quiet, skip = classify(r, d)
        if skip: continue
        fp = d.get("fingerprint") or f"{r.get('name')}|{d.get('serial')}"
        loc = r.get("location") or r.get("partition") or "device"
        name = str(r.get("name") or d.get("cn"))
        if fp in out:   # same certificate stored under several names/locations: one row, all bindings
            o = out[fp]; o["names"].append(name); o["used_by"] += [u for u in (r.get("used_by") or []) if u not in o["used_by"]]
            if not quiet: o["quiet"] = None
            continue
        out[fp] = {"d": d, "names": [name], "loc": loc, "used_by": list(r.get("used_by") or []), "role": role, "quiet": quiet}
    res = []
    for fp, o in out.items():
        names = sorted(set(o["names"]), key=str.lower)
        used = in_use(o["used_by"])
        if o["quiet"] is None and not used and o["role"] == "Leaf" and VENDOR_DEFAULT_RE.match(names[0].split("/")[-1]): o["quiet"] = "vendor default certificate, not in use"
        binding = ", ".join(o["used_by"]) or ("not in use" if o["role"] == "Leaf" else "")
        if len(names) > 1: binding = (binding + "; " if binding else "") + "also stored as " + ", ".join(names[1:])
        o["d"]["cn"] = o["d"].get("cn") or names[0]
        res.append({"target": f"{o['loc']}:{names[0]}"[:200], "d": o["d"], "binding": binding[:400], "role": o["role"], "quiet": o["quiet"]})
    return res


def device_api(a):
    """Certificate store read through the asset's saved API/SSH connection (read-only adapter inventory). (count, error)"""
    from . import certauto as ca
    from ..certauto.acr import adapters as _ad
    kind = ca._kind_for(a)
    if not kind or kind == "iis": return 0, None
    c = ca._conn(a, kind)   # saved read connection, tenant/host checks applied (never the write credential)
    if not c: return 0, None
    try:
        ad = _ad.get(kind)(c.get("host") or a["ip"], c.get("port"), c.get("creds") or {}, device_kind_settings(a, kind), bool(c.get("verify")),
                           log=lambda *x, **k: None)
        raw = ad.inventory()
    except Exception as e:
        ex("UPDATE certs SET check_error=?, last_scan=? WHERE asset_id=? AND source='device-api'", (f"{type(e).__name__} at {now()}", now(), a["id"]))
        return 0, f"{type(e).__name__}: {str(e)[:120]}"
    keep, n = set(), 0
    tls_fps = {r["fingerprint"] for r in q("SELECT fingerprint FROM certs WHERE asset_id=? AND source='tls-probe' AND fingerprint IS NOT NULL", (a["id"],))}
    for it in inventory_rows(a, raw):
        quiet = it["quiet"] or ("same certificate as the TLS Probe row (alerts there)" if it["d"].get("fingerprint") in tls_fps else None)
        cid = store(a["id"], "device-api", it["target"], it["d"], it["binding"])
        ex("UPDATE certs SET cert_role=?, mon_quiet=? WHERE id=?", (it["role"], quiet, cid))
        keep.add(f"{a['id']}|device-api|{it['target']}"); n += 1
    _gone(a["id"], "device-api", keep)
    th = thresholds()
    for c in q("SELECT * FROM certs WHERE asset_id=? AND source='device-api'", (a["id"],)): evaluate(c, th)
    return n, None


def device_assets():
    """Assets whose saved connection maps to a certificate adapter (read-only inventory)."""
    from . import certauto as ca
    out = []
    for a in q("SELECT a.* FROM assets a JOIN cfg_targets t ON t.asset_id=a.id WHERE a.ip IS NOT NULL AND a.ip!='' AND COALESCE(a.demo,0)=0 ORDER BY a.name"):
        try:
            if ca._kind_for(a) not in ("", None, "iis"): out.append(a)
        except Exception: pass
    return out


def probe_all(devices=True):
    """Every asset with a monitored TLS port (configured, already probed, or known in asset_ports), then the certificate
    store of every asset with a saved read-only device connection (device API). -> (assets, certs ok, errors, device certs)"""
    ok, errs, seen, dn = 0, [], set(), 0
    for a in q("SELECT * FROM assets WHERE ip IS NOT NULL AND ip!='' AND COALESCE(demo,0)=0 ORDER BY name"):
        if not asset_targets(a, explicit=False): continue
        seen.add(a["id"]); o, e = probe_asset(a, explicit=False); ok += o; errs += e
    if devices:
        for a in device_assets():
            seen.add(a["id"])
            try: k, err = device_api(a)
            except Exception as e: k, err = 0, type(e).__name__
            dn += k
            if err: errs.append(f"{a['name']} device API {err[:60]}")
    return len(seen), ok, errs, dn


def tick():
    """Opt-in schedule only (OFF by default). The first tick after switching it on just starts the clock: no run at startup."""
    try: expiry_tick()   # daily stored-certificate expiry re-check (no network), independent of the probe schedule
    except Exception: pass
    s = alerts.get_settings()
    if (s.get("certmon_schedule") or "off") != "on": return
    last = s.get("certmon_last_run")
    if not last: _set("certmon_last_run", now()); return
    try: hours = max(1, int(s.get("certmon_hours") or 24))
    except ValueError: hours = 24
    if dt.datetime.now() - dt.datetime.fromisoformat(last[:19]) < dt.timedelta(hours=hours): return
    _set("certmon_last_run", now())
    probe_all()


# ---------- view ----------
def rows(asset_id=None):
    sql = "SELECT c.*, a.name aname, a.type atype FROM certs c LEFT JOIN assets a ON a.id=c.asset_id WHERE c.not_after IS NOT NULL AND COALESCE(c.status,'') NOT LIKE '%staged%'"
    args = ()
    if asset_id: sql += " AND c.asset_id=?"; args = (asset_id,)
    out = []
    allr = q(sql, args); sup = superseded_ids(allr); th = thresholds()
    for r in allr:
        d = days_remaining(r["not_after"]); t = "superseded" if r["id"] in sup and (d or 0) > 0 else tier(d, th)
        if r.get("mon_quiet"): t = "quiet"
        color, label = TIER_BADGE.get(t, ("grey", "Unknown"))
        if t == "quiet":
            label = ("Expired" if (d or 0) <= 0 else "Healthy" if (d or 0) > th[0] else "Expiring") + " · not alerting"
        out.append({**r, "days": d, "tier": t, "color": color, "label": label, "where": where(r), "src_label": SOURCES.get(r.get("source"), (r.get("source") or "Inventory").title()) + (" · CA" if r.get("cert_role") == "CA" else ""),
                    "renew": renew_link(r)})
    return sorted(out, key=lambda r: (r["days"] if r["days"] is not None else 10**6, (r.get("aname") or "").lower(), (r.get("name") or "").lower()))


JINJA = {"certmon_rows": rows, "certmon_watch": watch}


@router.get("/certmon", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    s = alerts.get_settings(); w, h, c = thresholds()
    return render(request, "certmon.html", u, msg=msg, rows=rows(), th=(w, h, c), schedule=s.get("certmon_schedule") or "off",
                  hours=s.get("certmon_hours") or "24", last=s.get("certmon_last_run") or "", sources=sorted(SOURCES.values()))


@router.post("/certmon/check")
def check_all(u=Depends(user)):
    require(u, *EDIT)
    n, ok, errs, dn = probe_all()
    audit(u, f"certmon check-all assets={n} tls ok={ok} device-api={dn} failed={len(errs)}")
    if not n: return go("/certmon", "No assets have a monitored TLS port or a saved device connection yet. Open an asset and click 'Check certificates now' (or add ports to watch).")
    return go("/certmon", f"Checked {ok} certificate(s) by TLS handshake and {dn} from device certificate stores (read-only API) on {n} asset(s). Nothing was changed."
              + (f" Could not check: {', '.join(errs[:8])}" if errs else ""))


@router.post("/assets/{aid}/certs/check")
def check_asset(aid: int, u=Depends(user)):
    require(u, *EDIT)
    from . import tenancy as ten
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); ten.object_or_404(a)
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=False)
    ok, errs = probe_asset(a, explicit=True)
    dn, derr = device_api(a)
    audit(u, f"certmon check asset {aid}: tls ok={ok} failed={len(errs)} device-api={dn}{' err' if derr else ''}")
    m = f"{a['name']}: read {ok} certificate(s) by TLS handshake"
    if dn: m += f" and {dn} from the device's certificate store (read-only API)"
    if errs: m += f"; could not reach {', '.join(errs[:5])}"
    if derr: m += f"; device certificate store read failed ({derr})"
    return go(f"/assets/{aid}#certs", m + ". Nothing was changed.")


@router.post("/assets/{aid}/certs/watch")
def save_watch(aid: int, u=Depends(user), ports: str = Form(""), paths: str = Form("")):
    require(u, *EDIT)
    from . import tenancy as ten
    a = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True); ten.object_or_404(a)
    if not u.get("is_platform_admin"): ten.require_org_access(u, a.get("org_id"), write=True)
    pv = sorted({int(p) for p in re.split(r"[,\s]+", ports) if p.isdigit() and 0 < int(p) < 65536})[:10]
    bad = [p for p in (x.strip() for x in re.split(r"[\n,]", paths)) if p and (not PATH_RE.match(p) or ".." in p or p.lower().endswith(".key") or "key" in p.rsplit("/", 1)[-1].lower())]
    if bad: return go(f"/assets/{aid}#certs", f"Not saved: {bad[0]} is not an allowed certificate path (absolute path to a public .crt/.pem/.cer file or glob; never key files).")
    pa = sorted({p.strip() for p in re.split(r"[\n,]", paths) if p.strip()}, key=str.lower)[:20]
    ex("INSERT INTO asset_cert_watch(asset_id,ports,paths) VALUES(?,?,?) ON CONFLICT(asset_id) DO UPDATE SET ports=excluded.ports, paths=excluded.paths",
       (aid, ",".join(map(str, pv)), "\n".join(pa)))
    audit(u, f"asset {aid}: cert watch ports={pv} paths={len(pa)}")
    return go(f"/assets/{aid}#certs", "Saved. Agents pick up watched paths on their next check-in (about a minute).")


@router.post("/certmon/settings")
def save_settings(u=Depends(user), warn: int = Form(30), high: int = Form(14), crit: int = Form(7), schedule: str = Form("off"), hours: int = Form(24)):
    require(u, "Admin", "ISSO")
    if not (warn > high > crit >= 1): return go("/certmon", "Not saved: thresholds must be Warning > High > Critical >= 1 day.")
    for k, v in (("certmon_warn_days", warn), ("certmon_high_days", high), ("certmon_crit_days", crit), ("certmon_hours", max(1, min(hours, 720)))): _set(k, v)
    sch = "on" if schedule == "on" else "off"
    if sch != (alerts.get_settings().get("certmon_schedule") or "off"): ex("DELETE FROM settings WHERE k='certmon_last_run'")
    _set("certmon_schedule", sch)
    audit(u, f"certmon settings warn={warn} high={high} crit={crit} schedule={sch} every {hours}h")
    return go("/certmon", "Saved." + (" The scheduled check starts one full interval from now (never at startup)." if sch == "on" else " Scheduled checks are off; use 'Check all certificates now'."))


# ---------- Expiring soon: one list of everything that expires (certificates today; other kinds plug in) ----------
# Credential bot (or any module) adds password / API key / SSH key items with register_expiry_provider(fn): fn() returns dicts
# with the ITEM_FIELDS keys, read through the normal tenant-scoped q() so each user only sees their own customers' items.
ITEM_KINDS = {"api_key": "API key", "certificate": "Certificate", "password": "Password", "ssh_key": "SSH key"}
CERT_USES = {"management": "Management", "vpn": "VPN", "web": "Web"}
EXPIRY_STATUS = ("expired", "critical", "warning", "healthy")          # worst first
EXPIRY_LABEL = {"expired": "Expired", "critical": "Critical", "warning": "Warning", "healthy": "Healthy"}
EXPIRY_PILL = {"expired": "red", "critical": "red", "warning": "yellow", "healthy": "green"}
ITEM_FIELDS = ("kind", "name", "use", "asset_id", "aname", "org_id", "expires", "days", "status", "where", "link", "alerting")
NET_TYPES = ("Firewall", "Load Balancer", "Network", "Router", "Switch")
_VPN_RX = re.compile(r"vpn|globalprotect|anyconnect|ipsec|\bike(v2)?\b|\bportal\b|remote[ -]?access|\btunnel\b", re.I)
_MGMT_RX = re.compile(r"admin|management|\bmgmt\b|web ?ui|webgui|\bgui\b|device certificate|httpd|ssl-?admin|console|\bsystem\b", re.I)
_PROVIDERS = []


def register_expiry_provider(fn):
    if fn not in _PROVIDERS: _PROVIDERS.append(fn)


def cert_use(c, atype=None):
    """management | vpn | web. A stored cert_use wins; else the binding / name / target words; else device certificate stores and
    network-device TLS ports are management, everything else is web."""
    if c.get("cert_use") in CERT_USES: return c["cert_use"]
    text = " ".join(str(c.get(k) or "") for k in ("binding", "target", "name"))
    if _VPN_RX.search(text): return "vpn"
    if _MGMT_RX.search(text): return "management"
    if c.get("source") == "device-api": return "management"
    if c.get("source") == "tls-probe" and atype in NET_TYPES: return "management"
    return "web"


def expiry_status(days, th=None):
    """expired (0 days or less) | critical (crit days or less, default 7) | warning (warn days or less, default 30) | healthy."""
    if days is None: return None
    w, _h, c = th or thresholds()
    return "expired" if days <= 0 else "critical" if days <= c else "warning" if days <= w else "healthy"


def _cert_items():
    th = thresholds(); out = []
    for r in rows():
        if r["days"] is None: continue
        st = expiry_status(r["days"], th)
        out.append(dict(kind="certificate", name=r.get("name") or r.get("subject") or "certificate", use=cert_use(r, r.get("atype")), asset_id=r.get("asset_id"),
                        aname=r.get("aname") or "", org_id=r.get("org_id"), expires=str(r.get("not_after") or "")[:10], days=r["days"], status=st,
                        where=r["where"], link=r["renew"], alerting=r["tier"] not in ("quiet", "superseded")))
    return out


def expiring_items(org=None, asset=None, use="", status="", kind=""):
    items = _cert_items()
    for fn in _PROVIDERS:
        try: items += [dict({k: None for k in ITEM_FIELDS}, **it) for it in fn()]
        except Exception: pass
    vis = {a["id"] for a in q("SELECT id FROM assets")}   # tenant-scoped by the database scope hook
    items = [i for i in items if not i.get("asset_id") or i["asset_id"] in vis]
    if org: items = [i for i in items if i.get("org_id") == org]
    if asset: items = [i for i in items if i.get("asset_id") == asset]
    if use in CERT_USES: items = [i for i in items if i.get("use") == use]
    if status in EXPIRY_STATUS: items = [i for i in items if i.get("status") == status]
    if kind in ITEM_KINDS: items = [i for i in items if i.get("kind") == kind]
    return sorted(items, key=lambda i: (i["days"] if i.get("days") is not None else 10**6, (i.get("aname") or "").lower(), (i.get("name") or "").lower()))


def expiry_check():
    """Callable and scheduled: re-tier every stored certificate (no network), raise CERT_EXPIRING / CERT_EXPIRED once per
    certificate and tier (owned by the certificate's tenant), and resolve the alert when a renewed cert is past the warning line."""
    evaluate_all()
    th = thresholds(); n = {s: 0 for s in EXPIRY_STATUS}
    for r in q("SELECT not_after FROM certs WHERE not_after IS NOT NULL AND COALESCE(status,'') NOT LIKE '%staged%'"):
        s = expiry_status(days_remaining(r["not_after"]), th)
        if s: n[s] += 1
    return n


def expiry_tick():
    """Daily stored-certificate re-check (default on; setting certmon_expiry_check=off stops it). No network; the first tick
    only starts the clock, so nothing runs at startup."""
    s = alerts.get_settings()
    if (s.get("certmon_expiry_check") or "on") != "on": return
    last = s.get("certmon_expiry_last")
    if not last: _set("certmon_expiry_last", now()); return
    if dt.datetime.now() - dt.datetime.fromisoformat(last[:19]) < dt.timedelta(hours=24): return
    _set("certmon_expiry_last", now()); expiry_check()


def _orgs_for(u):
    from . import tenancy as ten
    allr = ten.q_raw("SELECT id, name FROM orgs ORDER BY name COLLATE NOCASE")
    if u.get("is_platform_admin"): return allr
    sc = ten.scope_for_user(u["username"])
    allowed = (sc.get("allowed") or set()) if isinstance(sc, dict) else set()
    return [o for o in allr if o["id"] in allowed]


VIEW_ROLES = ("Auditor", "Finance", "HR", "Help Desk", "ISSO", "Network", "PM", "Server")


@router.get("/certmon/expiring", response_class=HTMLResponse)
def expiring_page(request: Request, org: str = "", asset: str = "", use: str = "", status: str = "", kind: str = "", msg: str = "", u=Depends(user)):
    require(u, *VIEW_ROLES)
    orgs = _orgs_for(u); oid = int(org) if org.isdigit() and any(o["id"] == int(org) for o in orgs) else None
    aid = int(asset) if asset.isdigit() else None
    items = expiring_items(oid, aid, use, status, kind)
    every = expiring_items()
    counts = {s: sum(1 for i in every if i["status"] == s) for s in EXPIRY_STATUS}
    oname = {o["id"]: o["name"] for o in orgs}
    assets = sorted({(i["asset_id"], i["aname"]) for i in every if i.get("asset_id")}, key=lambda x: (x[1] or "").lower())
    return render(request, "certmon_expiring.html", u, items=items, counts=counts, orgs=orgs, oname=oname, assets=assets, th=thresholds(),
                  f=dict(org=oid, asset=aid, use=use, status=status, kind=kind), uses=CERT_USES, kinds=ITEM_KINDS, slabel=EXPIRY_LABEL, spill=EXPIRY_PILL,
                  sorder=EXPIRY_STATUS, can_check=bool(u.get("is_platform_admin") or u.get("is_admin") or any(g in u["group_list"] for g in EDIT)), msg=msg)


@router.post("/certmon/expiring/check")
def expiring_check(u=Depends(user)):
    require(u, *EDIT)
    n = expiry_check()   # request scope: only this user's tenants' certificates are re-checked
    audit(u, "certmon expiry check: " + ", ".join(f"{k}={v}" for k, v in n.items()))
    return go("/certmon/expiring", f"Checked. Expired {n['expired']}, critical {n['critical']}, warning {n['warning']}, healthy {n['healthy']}. Alerts are raised once per certificate and close by themselves after renewal.")


# ── Pillar 83: Server TLS Certificate Watch & Expiry Hygiene Auditor ─────────
def audit_server_cert_watch(org_id: int | None = None) -> dict:
    from datetime import datetime, timezone
    from app import db as _db
    now = datetime.now(timezone.utc)
    watches = _db.q("SELECT asset_id, ports, paths FROM asset_cert_watch")
    certs = _db.q("SELECT id, name, host, port, subject, issuer, key_type, key_size, sig_alg, not_after, status FROM certs WHERE COALESCE(status,'') NOT LIKE '%staged%'")

    expired = 0
    expiring_30d = 0
    weak_crypto = 0
    self_signed = 0
    findings = []

    for c in certs:
        ident = f"{c.get('host') or c.get('name') or c.get('id')}:{c.get('port') or 443}"
        na = (c.get("not_after") or "").strip()
        if na:
            try:
                dt = datetime.fromisoformat(na.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                days_left = (dt - now).total_seconds() / 86400.0
                if days_left <= 0:
                    expired += 1
                    findings.append({"severity": "critical", "control": "NIST SC-17 / SC-8",
                                     "item": f"cert:{ident}",
                                     "issue": f"Server TLS certificate expired ({int(abs(days_left))}d ago)"})
                elif days_left <= 30:
                    expiring_30d += 1
                    findings.append({"severity": "high", "control": "NIST SC-17",
                                     "item": f"cert:{ident}",
                                     "issue": f"Server TLS certificate expires within {int(days_left)}d"})
            except Exception:
                pass
        kt = (c.get("key_type") or "").upper()
        ks = int(c.get("key_size") or 0)
        sa = (c.get("sig_alg") or "").lower()
        if (kt == "RSA" and 0 < ks < 2048) or "sha1" in sa or "md5" in sa:
            weak_crypto += 1
            findings.append({"severity": "high", "control": "NIST SC-13 / FIPS 140-3",
                             "item": f"cert:{ident}",
                             "issue": f"Weak TLS certificate crypto ({kt} {ks}-bit / {sa or 'unknown'})"})
        subj = (c.get("subject") or "").strip()
        iss = (c.get("issuer") or "").strip()
        if subj and iss and subj == iss:
            self_signed += 1
            findings.append({"severity": "medium", "control": "NIST SC-17",
                             "item": f"cert:{ident}",
                             "issue": "Self-signed server TLS certificate detected"})

    score = max(0, 100 - expired * 25 - expiring_30d * 12 - weak_crypto * 18 - self_signed * 8)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "server_cert_watch",
        "score": score,
        "grade": grade,
        "controls": ["NIST SC-17", "NIST SC-8", "NIST SC-13", "CIS v8 3.10"],
        "summary": {
            "watched_assets": len(watches),
            "total_certs": len(certs),
            "expired_certs": expired,
            "expiring_within_30d": expiring_30d,
            "weak_crypto_certs": weak_crypto,
            "self_signed_certs": self_signed,
        },
        "findings": findings[:50],
    }


def _server_cert_watch_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Server TLS Certificate Watch & Expiry Hygiene Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Watched assets: {s['watched_assets']} | Tracked certs: {s['total_certs']}",
        f"- Expired: {s['expired_certs']} | Expiring <=30d: {s['expiring_within_30d']}",
        f"- Weak crypto: {s['weak_crypto_certs']} | Self-signed: {s['self_signed_certs']}",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/server-cert-watch-audit")
def api_v1_server_cert_watch_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_server_cert_watch(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_server_cert_watch_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
