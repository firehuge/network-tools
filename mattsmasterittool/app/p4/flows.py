import json
import ipaddress
"""NetFlow v5 / v9 / IPFIX and sFlow v5 collector with bandwidth graphs.
UDP listeners (ITOPS_NETFLOW_PORT default 2055 for NetFlow v5/v9/IPFIX, ITOPS_SFLOW_PORT default 6343; 0 disables). v9 / IPFIX
templates are cached per exporter + source id / domain. Sampling is scaled back (v5 header interval, v9/IPFIX samplingInterval field,
sFlow sampling_rate). sFlow counter samples give exact interface octet counters. Packets are aggregated in memory into one-minute buckets
(per exporter + interface + direction, and per conversation src/dst/proto/service port) and flushed every 10 s, so the database sees
one row per minute per key, not one per flow. Optional exporter allow-list (CIDRs). Retention: flow_retention_days (default 7)."""
import os, struct, socket, threading, time, ipaddress, logging, html, datetime as dt
from collections import defaultdict
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import JSONResponse, HTMLResponse
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go, setting, setset, svg_lines
router = APIRouter(); log = logging.getLogger("mmit.flows")
SCHEMA = """
CREATE TABLE IF NOT EXISTS flow_if(minute TEXT, exporter TEXT, ifindex INTEGER, dir TEXT, bytes INTEGER, pkts INTEGER, PRIMARY KEY(minute, exporter, ifindex, dir));
CREATE TABLE IF NOT EXISTS flow_conv(minute TEXT, exporter TEXT, src TEXT, dst TEXT, proto INTEGER, port INTEGER, bytes INTEGER, pkts INTEGER,
  PRIMARY KEY(minute, exporter, src, dst, proto, port));
CREATE TABLE IF NOT EXISTS flow_ctr(minute TEXT, exporter TEXT, ifindex INTEGER, in_bps REAL, out_bps REAL, speed INTEGER, PRIMARY KEY(minute, exporter, ifindex));
CREATE TABLE IF NOT EXISTS flow_exporters(ip TEXT PRIMARY KEY, kind TEXT, last_seen TEXT, packets INTEGER DEFAULT 0, asset_id INTEGER);
CREATE TABLE IF NOT EXISTS flow_ifnames(exporter TEXT, ifindex INTEGER, name TEXT, PRIMARY KEY(exporter, ifindex));
"""
def migrate(): pass
STATS = {"rx": 0, "flows": 0, "dropped": 0, "errors": 0, "no_template": 0}
TPL = {}                 # (exporter, domain, tid) -> [(type, len)]
CTR = {}                 # (exporter, ifindex) -> (t, in_octets, out_octets)
AGG_IF = defaultdict(lambda: [0, 0]); AGG_CV = defaultdict(lambda: [0, 0]); AGG_CTR = {}; SEEN = {}
ALOCK = threading.Lock()
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
SVC = {20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos", 123: "ntp", 161: "snmp", 389: "ldap", 443: "https",
       445: "smb", 514: "syslog", 636: "ldaps", 993: "imaps", 1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5985: "winrm", 5986: "winrm-tls", 8080: "http-alt"}

def _minute(t): return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
def _svc_port(sp, dp):
    if dp in SVC or (dp and dp < 1024): return dp
    if sp in SVC or (sp and sp < 1024): return sp
    return min(sp or 0, dp or 0) if sp and dp else (dp or sp or 0)
def record(exporter, t, src, dst, proto, sp, dp, inif, outif, nbytes, npkts):
    m = _minute(t)
    with ALOCK:
        if inif: a = AGG_IF[(m, exporter, inif, "in")]; a[0] += nbytes; a[1] += npkts
        if outif: a = AGG_IF[(m, exporter, outif, "out")]; a[0] += nbytes; a[1] += npkts
        c = AGG_CV[(m, exporter, src, dst, proto, _svc_port(sp, dp))]; c[0] += nbytes; c[1] += npkts
    STATS["flows"] += 1

# ---------------- NetFlow v5 / v9 / IPFIX ----------------
def _ip(b): return str(ipaddress.ip_address(b)) if len(b) in (4, 16) else ""
def _uint(b): return int.from_bytes(b, "big") if b else 0
def parse_v5(d, exp, t):
    cnt = struct.unpack("!H", d[2:4])[0]; samp = struct.unpack("!H", d[22:24])[0] & 0x3FFF or 1
    for i in range(min(cnt, (len(d) - 24) // 48)):
        r = d[24 + i * 48: 72 + i * 48]
        inif, outif, pk, by = struct.unpack("!HHII", r[12:24]); sp, dp = struct.unpack("!HH", r[32:36])
        record(exp, t, _ip(r[0:4]), _ip(r[4:8]), r[38], sp, dp, inif, outif, by * samp, pk * samp)
F_BYTES, F_PKTS = (1, 23, 85), (2, 24, 86)
def _data_record(exp, t, fields, vals, samp):
    g = lambda *ks: next((vals[k] for k in ks if k in vals), b"")
    src = _ip(g(8) or g(27)); dst = _ip(g(12) or g(28))
    s = _uint(g(34, 305)) or samp or 1
    record(exp, t, src, dst, _uint(g(4)), _uint(g(7)), _uint(g(11)), _uint(g(10)), _uint(g(14)), _uint(g(*F_BYTES)) * s, max(1, _uint(g(*F_PKTS))) * s)
def parse_v9_ipfix(d, exp, t, ipfix):
    if ipfix: dom = struct.unpack("!I", d[12:16])[0]; off = 16; end = min(len(d), struct.unpack("!H", d[2:4])[0])
    else: dom = struct.unpack("!I", d[16:20])[0]; off = 20; end = len(d)
    samp = 1
    while off + 4 <= end:
        sid, ln = struct.unpack("!HH", d[off:off + 4])
        if ln < 4: break
        body = d[off + 4: off + ln]
        if sid in ((2,) if ipfix else (0,)):
            p = 0
            while p + 4 <= len(body):
                tid, fc = struct.unpack("!HH", body[p:p + 4]); p += 4; fl = []
                for _ in range(fc):
                    ft, flen = struct.unpack("!HH", body[p:p + 4]); p += 4
                    if ipfix and ft & 0x8000: ft = 0x10000 | (ft & 0x7FFF); p += 4   # enterprise field: keep, never matched
                    fl.append((ft, flen))
                TPL[(exp, dom, tid)] = fl
                if fc == 0: TPL.pop((exp, dom, tid), None)
        elif sid >= 256:
            fl = TPL.get((exp, dom, sid))
            if not fl: STATS["no_template"] += 1
            else:
                p = 0; fixed = all(l != 65535 for _, l in fl); rl = sum(l for _, l in fl) if fixed else 0
                while p < len(body) and (not fixed or p + rl <= len(body)):
                    vals = {}
                    for ft, flen in fl:
                        if flen == 65535:
                            flen = body[p]; p += 1
                            if flen == 255: flen = struct.unpack("!H", body[p:p + 2])[0]; p += 2
                        vals[ft] = body[p:p + flen]; p += flen
                    if p > len(body): break
                    _data_record(exp, t, fl, vals, samp)
                    if fixed and len(body) - p < rl: break
        off += ln

# ---------------- sFlow v5 ----------------
def _eth(h, frame_len, rate, exp, t, inif, outif):
    if len(h) < 14: return
    et = struct.unpack("!H", h[12:14])[0]; o = 14
    while et in (0x8100, 0x88A8) and len(h) >= o + 4: et = struct.unpack("!H", h[o + 2:o + 4])[0]; o += 4
    src = dst = ""; proto = sp = dp = 0
    if et == 0x0800 and len(h) >= o + 20:
        ihl = (h[o] & 15) * 4; proto = h[o + 9]; src, dst = _ip(h[o + 12:o + 16]), _ip(h[o + 16:o + 20]); l4 = o + ihl
    elif et == 0x86DD and len(h) >= o + 40:
        proto = h[o + 6]; src, dst = _ip(h[o + 8:o + 24]), _ip(h[o + 24:o + 40]); l4 = o + 40
    else: l4 = None
    if l4 is not None and proto in (6, 17) and len(h) >= l4 + 4: sp, dp = struct.unpack("!HH", h[l4:l4 + 4])
    record(exp, t, src or "non-ip", dst or "non-ip", proto, sp, dp, inif, outif, frame_len * rate, rate)
def parse_sflow(d, exp_ip, t):
    if struct.unpack("!I", d[0:4])[0] != 5: return
    at = struct.unpack("!I", d[4:8])[0]; o = 8 + (4 if at == 1 else 16)
    agent = _ip(d[8:8 + (4 if at == 1 else 16)]) or exp_ip
    o += 12; n = struct.unpack("!I", d[o:o + 4])[0]; o += 4
    for _ in range(n):
        fmt, ln = struct.unpack("!II", d[o:o + 8]); s = d[o + 8:o + 8 + ln]; o += 8 + ln
        ent, f = fmt >> 12, fmt & 0xFFF
        if ent: continue
        if f in (1, 3):
            if f == 1: rate, inif, outif, nr = struct.unpack("!I", s[8:12])[0], struct.unpack("!I", s[20:24])[0] & 0x3FFFFFFF, struct.unpack("!I", s[24:28])[0] & 0x3FFFFFFF, struct.unpack("!I", s[28:32])[0]; p = 32
            else: rate = struct.unpack("!I", s[12:16])[0]; inif = struct.unpack("!I", s[32:36])[0]; outif = struct.unpack("!I", s[40:44])[0]; nr = struct.unpack("!I", s[44:48])[0]; p = 48
            for _ in range(nr):
                rf, rl = struct.unpack("!II", s[p:p + 8]); r = s[p + 8:p + 8 + rl]; p += 8 + rl
                if rf == 1 and struct.unpack("!I", r[0:4])[0] == 1:
                    frame, _, hl = struct.unpack("!III", r[4:16]); _eth(r[16:16 + hl], frame, rate or 1, agent, t, inif, outif)
        elif f in (2, 4):
            p = 8 if f == 2 else 12; nr = struct.unpack("!I", s[p:p + 4])[0]; p += 4
            for _ in range(nr):
                rf, rl = struct.unpack("!II", s[p:p + 8]); r = s[p + 8:p + 8 + rl]; p += 8 + rl
                if rf == 1 and len(r) >= 88:
                    ifi = struct.unpack("!I", r[0:4])[0]; speed = struct.unpack("!Q", r[8:16])[0]
                    ino = struct.unpack("!Q", r[24:32])[0]; outo = struct.unpack("!Q", r[56:64])[0]
                    prev = CTR.get((agent, ifi)); CTR[(agent, ifi)] = (t, ino, outo)
                    if prev and t > prev[0] and ino >= prev[1] and outo >= prev[2]:
                        dt_ = t - prev[0]
                        with ALOCK: AGG_CTR[(_minute(t), agent, ifi)] = ((ino - prev[1]) * 8 / dt_, (outo - prev[2]) * 8 / dt_, speed)
        if o >= len(d): break

# ---------------- listener + writer ----------------
_allow = {"t": 0, "nets": []}
def allowed(ip):
    if time.time() - _allow["t"] > 30:
        nets = []
        for c in (setting("flow_allow", "") or "").replace(",", " ").split():
            try: nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError: pass
        _allow.update(t=time.time(), nets=nets)
    if not _allow["nets"]: return True
    a = ipaddress.ip_address(ip); return any(a in n for n in _allow["nets"])
def handle(d, ip, kind):
    STATS["rx"] += 1
    if not allowed(ip): STATS["dropped"] += 1; return
    t = time.time()
    try:
        if kind == "sflow": parse_sflow(d, ip, t)
        else:
            v = struct.unpack("!H", d[0:2])[0]
            if v == 5: parse_v5(d, ip, t)
            elif v in (9, 10): parse_v9_ipfix(d, ip, t, v == 10)
            else: STATS["errors"] += 1; return
        sid = ip
        if kind == "sflow" and len(d) >= 12 and struct.unpack("!I", d[4:8])[0] == 1: sid = _ip(d[8:12])
        SEEN[sid] = (kind if kind == "sflow" else {5: "netflow5", 9: "netflow9", 10: "ipfix"}[struct.unpack("!H", d[0:2])[0]], SEEN.get(sid, ("", 0))[1] + 1)
    except Exception: STATS["errors"] += 1
def flush():
    with ALOCK:
        fi, fc, ct = dict(AGG_IF), dict(AGG_CV), dict(AGG_CTR); AGG_IF.clear(); AGG_CV.clear(); AGG_CTR.clear()
        seen = dict(SEEN); SEEN.clear()
    for (m, e, i, dr), (b, p) in fi.items():
        ex("INSERT INTO flow_if VALUES(?,?,?,?,?,?) ON CONFLICT(minute,exporter,ifindex,dir) DO UPDATE SET bytes=bytes+excluded.bytes, pkts=pkts+excluded.pkts", (m, e, i, dr, b, p))
    for (m, e, s, d, pr, po), (b, p) in fc.items():
        ex("INSERT INTO flow_conv VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(minute,exporter,src,dst,proto,port) DO UPDATE SET bytes=bytes+excluded.bytes, pkts=pkts+excluded.pkts", (m, e, s, d, pr, po, b, p))
    for (m, e, i), (ib, ob, sp) in ct.items(): ex("INSERT OR REPLACE INTO flow_ctr VALUES(?,?,?,?,?,?)", (m, e, i, ib, ob, sp))
    for ip, (k, n) in seen.items():
        # Bind an exporter to a CMDB asset only when exactly one asset has that IP. Overlapping tenant address space
        # (two orgs both using 10.0.0.1) leaves it unbound = global-admin-only, never guessed into a tenant.
        am = q("SELECT id FROM assets WHERE ip=? LIMIT 2", (ip,)); a = am[0] if len(am) == 1 else None
        ex("INSERT INTO flow_exporters(ip,kind,last_seen,packets,asset_id) VALUES(?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET kind=excluded.kind, last_seen=excluded.last_seen, packets=packets+excluded.packets, asset_id=excluded.asset_id",
           (ip, k, now(), n, a["id"] if a else None))
def _writer():
    while True:
        time.sleep(float(os.environ.get("ITOPS_FLOW_FLUSH", "10")))
        try: flush()
        except Exception: log.exception("flow flush")
def start():
    started = False
    for env, dflt, kind in (("ITOPS_NETFLOW_PORT", "2055", "netflow"), ("ITOPS_SFLOW_PORT", "6343", "sflow")):
        port = int(os.environ.get(env, dflt))
        if port <= 0: continue
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20); s.bind((os.environ.get("ITOPS_FLOW_BIND") or str(ipaddress.IPv4Address(0)), port))
        except OSError as e: log.warning("flow %s/%s: %s", kind, port, e); continue
        def loop(s=s, kind=kind):
            while True:
                d, a = s.recvfrom(65535); handle(d, a[0], kind)
        threading.Thread(target=loop, daemon=True, name=f"flow-{kind}").start(); STATS[kind + "_port"] = port; started = True
    if started: threading.Thread(target=_writer, daemon=True, name="flow-writer").start()
def tick():
    days = int(setting("flow_retention_days", "7") or 7); cut = _minute(time.time() - days * 86400)
    ex("DELETE FROM flow_if WHERE minute < ?", (cut,)); ex("DELETE FROM flow_conv WHERE minute < ?", (cut,)); ex("DELETE FROM flow_ctr WHERE minute < ?", (cut,))

# ---------------- queries + web ----------------
RANGES = {"1h": (3600, 60), "6h": (21600, 300), "24h": (86400, 900), "7d": (604800, 3600)}
def series(exporter, ifindex, rng="1h", end=None):
    span, step = RANGES.get(rng, RANGES["1h"]); end = end or time.time(); start = end - span
    buckets = [start + i * step for i in range(int(span / step))]; lab = [time.strftime("%H:%M" if span <= 86400 else "%m-%d %H", time.localtime(b)) for b in buckets]
    inb = [0.0] * len(buckets); outb = [0.0] * len(buckets); ctr_in = [None] * len(buckets); ctr_out = [None] * len(buckets)
    def idx(m):
        tt = time.mktime(time.strptime(m, "%Y-%m-%d %H:%M")); i = int((tt - start) // step); return i if 0 <= i < len(buckets) else None
    for r in q("SELECT minute, dir, bytes FROM flow_if WHERE exporter=? AND ifindex=? AND minute>=?", (exporter, ifindex, _minute(start))):
        i = idx(r["minute"])
        if i is not None: (inb if r["dir"] == "in" else outb)[i] += r["bytes"] * 8 / step
    for r in q("SELECT minute, in_bps, out_bps FROM flow_ctr WHERE exporter=? AND ifindex=? AND minute>=?", (exporter, ifindex, _minute(start))):
        i = idx(r["minute"])
        if i is not None: ctr_in[i] = max(ctr_in[i] or 0, r["in_bps"]); ctr_out[i] = max(ctr_out[i] or 0, r["out_bps"])
    return lab, inb, outb, ctr_in, ctr_out
def top(exporter, rng, by, limit=10, only=None):
    """Top-N over flow_conv. Tenant scoping is applied by SCOPE_HOOK (exporter -> asset -> org); `only` is an extra
    exporter-IP restriction for the global admin's tenant filter."""
    span, _ = RANGES.get(rng, RANGES["1h"]); since = _minute(time.time() - span)
    lim = int(limit)
    mode = "exp" if exporter else ("only" if only is not None else "all")
    args = (since, exporter, lim) if mode == "exp" else ((since, json.dumps(list(only)), lim) if mode == "only" else (since, lim))
    _SQL = {
        ("talkers", "all"): "SELECT src, dst, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? GROUP BY src, dst ORDER BY bytes DESC LIMIT ?",
        ("talkers", "exp"): "SELECT src, dst, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter=? GROUP BY src, dst ORDER BY bytes DESC LIMIT ?",
        ("talkers", "only"): "SELECT src, dst, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter IN (SELECT value FROM json_each(?)) GROUP BY src, dst ORDER BY bytes DESC LIMIT ?",
        ("src", "all"): "SELECT src, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? GROUP BY src ORDER BY bytes DESC LIMIT ?",
        ("src", "exp"): "SELECT src, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter=? GROUP BY src ORDER BY bytes DESC LIMIT ?",
        ("src", "only"): "SELECT src, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter IN (SELECT value FROM json_each(?)) GROUP BY src ORDER BY bytes DESC LIMIT ?",
        ("dst", "all"): "SELECT dst, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? GROUP BY dst ORDER BY bytes DESC LIMIT ?",
        ("dst", "exp"): "SELECT dst, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter=? GROUP BY dst ORDER BY bytes DESC LIMIT ?",
        ("dst", "only"): "SELECT dst, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter IN (SELECT value FROM json_each(?)) GROUP BY dst ORDER BY bytes DESC LIMIT ?",
        ("app", "all"): "SELECT proto, port, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? GROUP BY proto, port ORDER BY bytes DESC LIMIT ?",
        ("app", "exp"): "SELECT proto, port, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter=? GROUP BY proto, port ORDER BY bytes DESC LIMIT ?",
        ("app", "only"): "SELECT proto, port, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter IN (SELECT value FROM json_each(?)) GROUP BY proto, port ORDER BY bytes DESC LIMIT ?",
        ("proto", "all"): "SELECT proto, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? GROUP BY proto ORDER BY bytes DESC LIMIT ?",
        ("proto", "exp"): "SELECT proto, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter=? GROUP BY proto ORDER BY bytes DESC LIMIT ?",
        ("proto", "only"): "SELECT proto, SUM(bytes) bytes, SUM(pkts) pkts FROM flow_conv WHERE minute>=? AND exporter IN (SELECT value FROM json_each(?)) GROUP BY proto ORDER BY bytes DESC LIMIT ?",
    }
    rows = q(_SQL[(by, mode)], args)
    for r in rows:
        r["bps"] = r["bytes"] * 8 / span
        if "proto" in r: r["proto_name"] = PROTO.get(r["proto"], str(r["proto"]))
        if "port" in r: r["svc"] = SVC.get(r["port"], str(r["port"]))
    return rows
def fmt_bps(v):
    for u in ("bps", "Kbps", "Mbps", "Gbps", "Tbps"):
        if abs(v) < 1000: return f"{v:,.1f} {u}"
        v /= 1000
    return f"{v:,.1f} Pbps"
JINJA = {"fmt_bps": fmt_bps}
def _ten():
    from . import tenancy; return tenancy
def _exporters(u, org=0):
    """Visible exporters (SCOPE_HOOK: tenant = exporters bound to in-scope assets). Global admin may filter by org;
    returns (rows, exporter-ip list or None)."""
    view = _ten().view_orgs(u, org)
    rows = q("SELECT e.*, a.name aname, a.org_id FROM flow_exporters e LEFT JOIN assets a ON a.id=e.asset_id ORDER BY ip")
    if view is not None and u.get("is_platform_admin"): rows = [r for r in rows if r["org_id"] in view]
    elif view is not None: rows = [r for r in rows if r["org_id"] in view]
    return rows, (None if view is None else [r["ip"] for r in rows])
def _exporter_ok(exporter, exps):
    """A named exporter must be visible; never answer for a guessed exporter IP (404, no existence oracle)."""
    if exporter and exporter not in {e["ip"] for e in exps}: raise HTTPException(404, "Exporter not found")
@router.get("/flows", response_class=HTMLResponse)
def page(request: Request, u=Depends(user), exporter: str = "", ifindex: int = 0, rng: str = "1h"):
    require(u, "Network", "Server", "ISSO")
    org = int(request.query_params.get("org") or 0); exps, only = _exporters(u, org); _exporter_ok(exporter, exps)
    if not exporter and exps: exporter = exps[0]["ip"]
    ifs = q("""SELECT i.ifindex, n.name, SUM(i.bytes) b FROM flow_if i LEFT JOIN flow_ifnames n ON n.exporter=i.exporter AND n.ifindex=i.ifindex
               WHERE i.exporter=? AND i.minute>=? GROUP BY i.ifindex ORDER BY b DESC""", (exporter, _minute(time.time() - RANGES.get(rng, RANGES['1h'])[0]))) if exporter else []
    if exporter and not ifindex and ifs: ifindex = ifs[0]["ifindex"]
    chart = ctr_chart = ""; peak = {}
    if exporter and ifindex:
        lab, inb, outb, ci, co = series(exporter, ifindex, rng)
        chart = svg_lines(lab, [("in (flows)", "#2563eb", inb), ("out (flows)", "#16a34a", outb)], ylab="bits/s")
        if any(v is not None for v in ci): ctr_chart = svg_lines(lab, [("in (sFlow counters)", "#7c3aed", ci), ("out (sFlow counters)", "#ea580c", co)], ylab="bits/s")
        peak = {"in": max(inb or [0]), "out": max(outb or [0]), "avg_in": sum(inb) / max(1, len(inb)), "avg_out": sum(outb) / max(1, len(outb))}
    return render(request, "flows.html", u, msg=request.query_params.get("msg"), exps=exps, exporter=exporter, ifs=ifs, ifindex=ifindex, rng=rng, ranges=list(RANGES),
                  chart=chart, ctr_chart=ctr_chart, peak=peak, fmt_bps=fmt_bps, talkers=top(exporter, rng, "talkers", only=only), apps=top(exporter, rng, "app", only=only),
                  protos=top(exporter, rng, "proto", only=only), org=org, orgs=_ten().writable_orgs(u) if u.get("is_platform_admin") else [], stats=STATS, allow=setting("flow_allow", ""), retention=setting("flow_retention_days", "7"))
@router.get("/api/flows/series")
def api_series(u=Depends(user), exporter: str = "", ifindex: int = 0, rng: str = "1h"):
    require(u, "Network", "Server", "ISSO"); _exporter_ok(exporter or "?", _exporters(u)[0]); lab, i, o, ci, co = series(exporter, ifindex, rng)
    return {"labels": lab, "in_bps": i, "out_bps": o, "ctr_in_bps": ci, "ctr_out_bps": co}
@router.get("/api/flows/top")
def api_top(u=Depends(user), exporter: str = "", rng: str = "1h", by: str = "talkers", org: int = 0):
    require(u, "Network", "Server", "ISSO"); exps, only = _exporters(u, org); _exporter_ok(exporter, exps)
    if by not in ("talkers", "src", "dst", "app", "proto"): by = "talkers"
    return top(exporter, rng, by, 25, only=only)
@router.post("/flows/settings")
def save(u=Depends(user), allow: str = Form(""), retention: str = Form("7")):
    require(u, "Admin"); _ten().require_platform(u)  # collector-wide settings: global admin only
    for c in allow.replace(",", " ").split():
        try: ipaddress.ip_network(c, strict=False)
        except ValueError: return go("/flows", f"Bad CIDR: {c}")
    setset("flow_allow", allow.strip()); setset("flow_retention_days", str(max(1, min(400, int(retention or 7))))); _allow["t"] = 0
    audit(u, f"flows: settings saved (allow={allow.strip() or 'any'})"); return go("/flows", "Saved")
@router.post("/flows/ifname")
def ifname(u=Depends(user), exporter: str = Form(...), ifindex: int = Form(...), name: str = Form("")):
    require(u, "Network")
    e = q("SELECT e.ip, a.org_id FROM flow_exporters e LEFT JOIN assets a ON a.id=e.asset_id WHERE e.ip=?", (exporter,), one=True)
    if not e: raise HTTPException(404, "Exporter not found")
    if not u.get("is_platform_admin"): _ten().owned_write(u, e["org_id"])
    ex("INSERT OR REPLACE INTO flow_ifnames VALUES(?,?,?)", (exporter, ifindex, name.strip()[:60])); return go(f"/flows?exporter={exporter}&ifindex={ifindex}", "Interface named")


# ── Pillar 123: NetFlow / IPFIX Telemetry Exporter & Collector Hygiene ────────

def audit_flow_exporter_hygiene(*, top_n: int = 25) -> dict:
    """Audit flow_exporters for unlinked shadow exporters (asset_id IS NULL), stale exporters (>24h), and zero-packet exporters."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    stale_cutoff = (now - timedelta(hours=24)).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT ip, kind, last_seen, packets, asset_id FROM flow_exporters LIMIT 500")]
    except Exception:
        rows = []
    unlinked = [r for r in rows if r.get("asset_id") is None]
    stale = [r for r in rows if not (r.get("last_seen") or "").strip() or (r.get("last_seen") or "") < stale_cutoff]
    zero_pkts = [r for r in rows if int(r.get("packets") or 0) <= 0]
    findings = []
    for r in unlinked[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "unlinked_flow_exporter",
            "exporter_ip": r.get("ip"),
            "detail": f"Flow exporter {r.get('ip')} ({r.get('kind')}) is not linked to an inventory asset_id.",
        })
    for r in stale[:top_n]:
        findings.append({
            "severity": "high",
            "category": "stale_flow_exporter",
            "exporter_ip": r.get("ip"),
            "detail": f"Flow exporter {r.get('ip')} last_seen '{r.get('last_seen') or 'never'}' is stale (>24h).",
        })
    for r in zero_pkts[:top_n]:
        findings.append({
            "severity": "low",
            "category": "zero_packet_flow_exporter",
            "exporter_ip": r.get("ip"),
            "detail": f"Flow exporter {r.get('ip')} has recorded zero telemetry packets.",
        })
    score = 100
    score -= min(45, len(stale) * 15)
    score -= min(35, len(unlinked) * 10)
    score -= min(20, len(zero_pkts) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.flow_exporter_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_exporters": len(rows),
            "unlinked_exporters": len(unlinked),
            "stale_exporters": len(stale),
            "zero_packet_exporters": len(zero_pkts),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/flow-exporter-hygiene-audit")
def api_flow_exporter_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_flow_exporter_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# NetFlow / IPFIX Telemetry Exporter & Collector Hygiene ({data['grade']} / {data['score']})",
            f"- Exporters: {sm['total_exporters']} | Stale (>24h): {sm['stale_exporters']} | Unlinked: {sm['unlinked_exporters']} | Zero-Packet: {sm['zero_packet_exporters']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
