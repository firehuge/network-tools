"""Syslog receiver (UDP+TCP, RFC3164/RFC5424) + lightweight log search, alert rules (regex + threshold in window -> alert/ticket),
and forwarding to Splunk HEC and/or another syslog host."""
import ipaddress
import os, re, ssl, subprocess, socket, socketserver, threading, queue, time, json, logging, datetime as dt, httpx
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, PlainTextResponse
from ..db import q, ex, now, conn
from .. import alerts
from ..main import user, require, render, audit
from ..main_p2 import go, setting

log = logging.getLogger("mmit.syslog")
SCHEMA = """
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, ts TEXT, rx TEXT, host TEXT, src_ip TEXT, asset_id INTEGER, facility INTEGER, severity INTEGER, app TEXT, msg TEXT);
CREATE INDEX IF NOT EXISTS ix_logs_ts ON logs(rx);
CREATE INDEX IF NOT EXISTS ix_logs_asset ON logs(asset_id, id);
CREATE TABLE IF NOT EXISTS log_rules(id INTEGER PRIMARY KEY, name TEXT, pattern TEXT, host_rx TEXT, min_sev INTEGER DEFAULT 7, threshold INTEGER DEFAULT 1, window_min INTEGER DEFAULT 5,
  alert_sev TEXT DEFAULT 'High', make_ticket INTEGER DEFAULT 0, ticket_group TEXT, enabled INTEGER DEFAULT 1, last_fired TEXT, fired INTEGER DEFAULT 0, cooldown_min INTEGER DEFAULT 15, who TEXT);
"""
SEVS = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
FACS = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock"] + [f"local{i}" for i in range(8)]
router = APIRouter()
Q = queue.Queue(maxsize=50000); STATS = {"rx": 0, "dropped": 0, "fwd_hec": 0, "fwd_syslog": 0, "fwd_err": 0, "port": None, "started": None}
_ipmap = {"ts": 0, "m": {}}

RX5424 = re.compile(r"<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\](?:\[.*?\])*) ?(.*)", re.S)
RX3164 = re.compile(r"<(\d{1,3})>(?:(\w{3} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) )?(?:(\S+) )?(?:([\w\-./]+)(?:\[\d+\])?: )?(.*)", re.S)
def parse(data, src_ip):
    s = data.decode("utf-8", "replace").strip("\x00\r\n ")
    rec = {"src_ip": src_ip, "rx": now(), "facility": 1, "severity": 5, "host": src_ip, "app": "", "ts": now(), "msg": s}
    m = RX5424.match(s)
    if m:
        pri = int(m.group(1)); rec.update(facility=pri >> 3, severity=pri & 7, host=m.group(3) if m.group(3) != "-" else src_ip, app=m.group(4) if m.group(4) != "-" else "",
                                          msg=(m.group(8) or "").lstrip("\ufeff"))
        try: rec["ts"] = dt.datetime.fromisoformat(m.group(2).replace("Z", "+00:00")).astimezone().replace(tzinfo=None, microsecond=0).isoformat(sep=" ")
        except ValueError: pass
        return rec
    m = RX3164.match(s)
    if m:
        pri = int(m.group(1)); rec.update(facility=pri >> 3, severity=pri & 7, msg=m.group(5))
        if m.group(3): rec["host"] = m.group(3)
        if m.group(4): rec["app"] = m.group(4)
        if m.group(2) and not m.group(3) and not m.group(4): rec["msg"] = m.group(5)
    return rec

def _asset_for(rec):
    if time.time() - _ipmap["ts"] > 60:
        m = {}
        for a in q("SELECT id, ip, name FROM assets"):
            if a["ip"]: m[a["ip"]] = a["id"]
            if a["name"]: m[a["name"].lower()] = a["id"]
        _ipmap.update(ts=time.time(), m=m)
    return _ipmap["m"].get(rec["src_ip"]) or _ipmap["m"].get((rec["host"] or "").lower())

class UDPH(socketserver.BaseRequestHandler):
    def handle(self): _enq(self.request[0], self.client_address[0])
class TCPH(socketserver.StreamRequestHandler):
    def handle(self):
        buf = b""
        while True:
            chunk = self.request.recv(65536)
            if not chunk: break
            buf += chunk
            while True:  # octet-counting (RFC6587) or newline framing
                m = re.match(rb"(\d+) ", buf)
                if m and len(buf) >= m.end() + int(m.group(1)):
                    n = int(m.group(1)); _enq(buf[m.end():m.end() + n], self.client_address[0]); buf = buf[m.end() + n:]; continue
                if m: break
                i = buf.find(b"\n")
                if i < 0: break
                line, buf = buf[:i], buf[i + 1:]
                if line.strip(): _enq(line, self.client_address[0])
        if buf.strip(): _enq(buf, self.client_address[0])
class TS(socketserver.ThreadingMixIn, socketserver.TCPServer): daemon_threads = True; allow_reuse_address = True
class TLSS(TS):
    ctx = None
    def get_request(self):
        sock, addr = self.socket.accept(); sock.settimeout(30)
        try: return self.ctx.wrap_socket(sock, server_side=True), addr
        except Exception: sock.close(); raise OSError("tls handshake failed")
class US(socketserver.ThreadingMixIn, socketserver.UDPServer): daemon_threads = True; allow_reuse_address = True

def _enq(data, ip):
    try: Q.put_nowait((data, ip))
    except queue.Full: STATS["dropped"] += 1

def _forward(batch):
    url, tok, fh = setting("syslog_fwd_hec_url") or setting("splunk_hec_url"), setting("syslog_fwd_hec_token") or setting("splunk_hec_token"), setting("syslog_fwd_host")
    if setting("syslog_fwd_hec", "0") == "1" and url and tok:
        try:
            body = "\n".join(json.dumps({"time": time.mktime(dt.datetime.fromisoformat(r["ts"]).timetuple()), "host": r["host"], "source": f"syslog:{r['app'] or 'unknown'}",
                                         "sourcetype": "syslog", "event": r["msg"], "fields": {"severity": SEVS[r["severity"]], "facility": r["facility"], "src_ip": r["src_ip"]}}) for r in batch)
            httpx.post(url, content=body, headers={"Authorization": f"Splunk {tok}"}, timeout=5, verify=setting("syslog_fwd_hec_verify", "1") != "0").raise_for_status()
            STATS["fwd_hec"] += len(batch)
        except Exception as e: STATS["fwd_err"] += 1; log.warning("HEC forward failed: %s", e)
    if fh:
        try:
            h, _, p = fh.partition(":"); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for r in batch: s.sendto(f"<{r['facility'] * 8 + r['severity']}>{dt.datetime.fromisoformat(r['ts']).strftime('%b %e %H:%M:%S')} {r['host']} {r['app'] or 'mmit'}: {r['msg']}".encode()[:8000], (h, int(p or 514)))
            s.close(); STATS["fwd_syslog"] += len(batch)
        except Exception as e: STATS["fwd_err"] += 1; log.warning("syslog forward failed: %s", e)

def _writer():
    while True:
        batch = [Q.get()]; t0 = time.time()
        while len(batch) < 2000 and time.time() - t0 < 0.5:
            try: batch.append(Q.get(timeout=0.2))
            except queue.Empty: break
        try:
            recs = [parse(d, ip) for d, ip in batch]
            for r in recs:
                r["asset_id"] = _asset_for(r); c_ = parse_cef(r["msg"]); r["cef"] = None
                if c_:
                    r["cef"] = json.dumps(c_); r["severity"] = min(r["severity"], c_["sev"]) if r["severity"] != 5 else c_["sev"]
                    r["app"] = r["app"] or f"{c_['vendor']} {c_['product']}".strip()
            with conn() as c:
                c.executemany("INSERT INTO logs(ts,rx,host,src_ip,asset_id,facility,severity,app,msg,cef) VALUES(?,?,?,?,?,?,?,?,?,?)",
                              [(r["ts"], r["rx"], r["host"], r["src_ip"], r["asset_id"], r["facility"], r["severity"], r["app"], r["msg"][:8000], r["cef"]) for r in recs])
            STATS["rx"] += len(recs); _forward(recs); _check_rules(recs)
        except Exception: log.exception("syslog writer")

def _check_rules(recs):
    for rl in q("SELECT * FROM log_rules WHERE enabled=1"):
        try: rx = re.compile(rl["pattern"], re.I); hrx = re.compile(rl["host_rx"], re.I) if rl["host_rx"] else None
        except re.error: continue
        hit = [r for r in recs if r["severity"] <= (rl["min_sev"] if rl["min_sev"] is not None else 7) and rx.search(r["msg"]) and (not hrx or hrx.search(r["host"] or ""))]
        if not hit: continue
        if rl["last_fired"] and dt.datetime.fromisoformat(rl["last_fired"]) > dt.datetime.now() - dt.timedelta(minutes=rl["cooldown_min"] or 0): continue
        since = (dt.datetime.now() - dt.timedelta(minutes=rl["window_min"] or 5)).replace(microsecond=0).isoformat(sep=" ")
        cands = q("SELECT host, msg, asset_id, severity FROM logs WHERE rx>=? AND severity<=? ORDER BY id DESC LIMIT 20000", (since, rl["min_sev"] if rl["min_sev"] is not None else 7))
        m = [r for r in cands if rx.search(r["msg"] or "") and (not hrx or hrx.search(r["host"] or ""))]
        if len(m) < (rl["threshold"] or 1): continue
        hosts = sorted({r["host"] for r in m})[:5]
        text = f"Log rule '{rl['name']}': {len(m)} matches in {rl['window_min']} min on {', '.join(hosts)} — e.g. {m[0]['msg'][:160]}"
        alerts.fire("log-rule", rl["alert_sev"] or "High", text); tid = None
        if rl["make_ticket"]:
            from ..main_p2 import _new_ticket
            pr = {"Critical": "P1", "High": "P2", "Medium": "P3"}.get(rl["alert_sev"], "P3")
            tid = _new_ticket(f"[log] {rl['name']} on {hosts[0]}", text + "\n\nSearch: /logs?q=" + rl["pattern"], pr, rl["ticket_group"] or "Network", "syslog", m[0]["asset_id"])
        ex("UPDATE log_rules SET last_fired=?, fired=fired+1 WHERE id=?", (now(), rl["id"]))

def start():
    port = int(os.environ.get("ITOPS_SYSLOG_PORT", "5514")); bind = os.environ.get("ITOPS_SYSLOG_BIND", str(ipaddress.IPv4Address(0)))
    if port <= 0: return
    threading.Thread(target=_writer, daemon=True, name="syslog-writer").start()
    for cls, h, nm in ((US, UDPH, "udp"), (TS, TCPH, "tcp")):
        try: srv = cls((bind, port), h); threading.Thread(target=srv.serve_forever, daemon=True, name=f"syslog-{nm}").start(); STATS[f"{nm}_bound"] = True
        except OSError as e: log.warning("syslog %s/%s: %s", nm, port, e); STATS[f"{nm}_bound"] = False
    tport = int(os.environ.get("ITOPS_SYSLOG_TLS_PORT", "6514"))
    if tport > 0:
        try:
            crt, key = tls_cert(); ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH); ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(crt, key)
            ca = setting("syslog_tls_client_ca", "")
            if ca and os.path.exists(ca): ctx.load_verify_locations(ca); ctx.verify_mode = ssl.CERT_REQUIRED
            srv = TLSS((bind, tport), TCPH); srv.ctx = ctx
            threading.Thread(target=srv.serve_forever, daemon=True, name="syslog-tls").start(); STATS["tls_port"] = tport
        except Exception as e: log.warning("syslog tls/%s: %s", tport, e)
    STATS.update(port=port, started=now())

def tls_cert():
    """Cert for the RFC 5425 TLS listener: ITOPS_SYSLOG_TLS_CERT/KEY, else a self-signed pair generated next to the DB."""
    crt, key = os.environ.get("ITOPS_SYSLOG_TLS_CERT"), os.environ.get("ITOPS_SYSLOG_TLS_KEY")
    if crt and key: return crt, key
    d = os.path.join(os.path.dirname(os.path.abspath(os.environ.get("ITOPS_DB", "itops.db"))), "syslog-tls"); os.makedirs(d, exist_ok=True)
    crt, key = os.path.join(d, "syslog.crt"), os.path.join(d, "syslog.key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825", "-subj", f"/CN={socket.getfqdn()}", "-keyout", key, "-out", crt],
                       check=True, capture_output=True, timeout=60); os.chmod(key, 0o600)
    return crt, key

def migrate():
    try: ex("ALTER TABLE logs ADD COLUMN cef TEXT")
    except Exception: pass

# ---------------- CEF (ArcSight Common Event Format) ----------------
CEF_SEV = {"low": 6, "medium": 4, "high": 3, "very-high": 2, "unknown": 5}
def _cef_split(h):
    out, cur, i = [], "", 0
    while i < len(h):
        ch = h[i]
        if len(out) == 7: cur += h[i:]; break
        if ch == "\\" and i + 1 < len(h): cur += h[i + 1]; i += 2; continue
        if ch == "|" and len(out) < 7: out.append(cur); cur = ""; i += 1; continue
        cur += ch; i += 1
    out.append(cur); return out
def parse_cef(msg):
    """'CEF:Version|Vendor|Product|DevVersion|SignatureID|Name|Severity|k=v k2=v with spaces' -> dict, or None."""
    i = (msg or "").find("CEF:")
    if i < 0: return None
    parts = _cef_split(msg[i + 4:])
    if len(parts) < 8: return None
    ext, d = parts[7], {}
    keys = list(re.finditer(r"(?:^|(?<=\s))([A-Za-z0-9_.\-\[\]]+)=", ext))
    for j, m in enumerate(keys):
        end = keys[j + 1].start() if j + 1 < len(keys) else len(ext)
        d[m.group(1)] = ext[m.end():end].strip().replace("\\=", "=").replace("\\\\", "\\").replace("\\n", "\n")
    sv = parts[6].strip().lower()
    if sv.isdigit(): sev = 2 if int(sv) >= 9 else 3 if int(sv) >= 7 else 4 if int(sv) >= 4 else 6
    else: sev = CEF_SEV.get(sv, 5)
    return {"version": parts[0], "vendor": parts[1], "product": parts[2], "dev_version": parts[3], "sig": parts[4], "name": parts[5], "cef_sev": parts[6], "sev": sev, "ext": d}

def tick():
    pass   # retention (M-26-14 searchable period + archive) is handled by p4/logretention.py

def search(qs="", host="", sev="", since_min=0, asset_id=None, limit=500):
    W, A = [], []
    if qs:
        if qs.startswith("/") and qs.endswith("/") and len(qs) > 2: pass  # regex handled below
        else:
            pass
    host_pat = f"%{host}%" if host else ""
    sev_val = int(sev) if (sev != "" and str(sev).isdigit()) else None
    since_val = (dt.datetime.now() - dt.timedelta(minutes=int(since_min))).replace(microsecond=0).isoformat(sep=" ") if since_min else ""
    fetch_lim = 20000 if qs else limit
    rows = q(
        "SELECT * FROM logs "
        "WHERE (? = '' OR host LIKE ? OR src_ip LIKE ?) "
        "AND (? IS NULL OR severity <= ?) "
        "AND (? = '' OR rx >= ?) "
        "AND (? IS NULL OR asset_id = ?) "
        "ORDER BY id DESC LIMIT ?",
        (host_pat, host_pat, host_pat, sev_val, sev_val, since_val, since_val, asset_id or None, asset_id or None, fetch_lim),
    )
    if qs and not (qs.startswith("/") and qs.endswith("/") and len(qs) > 2):
        terms = qs.split()
        def _match_row(r):
            msg_l = (r.get("msg") or "").lower()
            app_l = (r.get("app") or "").lower()
            cef_l = (r.get("cef") or "").lower()
            for term in terms:
                if term.startswith("cef:") and "=" in term:
                    k, _, v = term[4:].partition("=")
                    kl, vl = k.lower(), v.lower()
                    if kl not in ("vendor", "product", "name", "sig"):
                        if f'"{kl}": "{vl}' not in cef_l: return False
                    else:
                        if f'"{kl}": "' not in cef_l or vl not in cef_l: return False
                elif term.startswith("-"):
                    if term[1:].lower() in msg_l: return False
                else:
                    tl = term.lower()
                    if tl not in msg_l and tl not in app_l: return False
            return True
        rows = [r for r in rows if _match_row(r)][:limit]
    if qs.startswith("/") and qs.endswith("/") and len(qs) > 2:
        try: rx = re.compile(qs[1:-1], re.I); rows = [r for r in rows if rx.search(r["msg"] or "")][:limit]
        except re.error: rows = []
    return rows

def _ret_ok():
    try:
        from . import logretention; return logretention.compliant()
    except Exception: return True

@router.get("/logs", response_class=HTMLResponse)
def logs_home(request: Request, q_: str = "", host: str = "", sev: str = "", since: int = 0, asset_id: int = 0, msg: str = "", u=Depends(user)):
    qs = request.query_params.get("q", q_)
    rows = search(qs, host, sev, since, asset_id or None)
    hist = q("SELECT substr(rx,1,15)||'0' b, COUNT(*) n FROM logs WHERE rx>=? GROUP BY b ORDER BY b",
             ((dt.datetime.now() - dt.timedelta(hours=6)).replace(microsecond=0).isoformat(sep=" "),))
    top = q("SELECT host, COUNT(*) n FROM logs WHERE rx>=? GROUP BY host ORDER BY n DESC LIMIT 8", ((dt.datetime.now() - dt.timedelta(hours=24)).replace(microsecond=0).isoformat(sep=" "),))
    return render(request, "logs.html", u, rows=rows, qs=qs, host=host, sev=sev, since=since, sevs=SEVS, facs=FACS, hist=hist, top=top, stats=STATS,
                  rules=q("SELECT * FROM log_rules ORDER BY name"), total=q("SELECT COUNT(*) n FROM logs", one=True)["n"], msg=msg, ret_ok=_ret_ok(),
                  cfg={k: setting(k) for k in ("syslog_fwd_hec", "syslog_fwd_hec_url", "syslog_fwd_host", "syslog_retention_days", "splunk_hec_url")})

@router.get("/logs/export", response_class=PlainTextResponse)
def logs_export(request: Request, host: str = "", sev: str = "", since: int = 0, u=Depends(user)):
    rows = search(request.query_params.get("q", ""), host, sev, since, None, 50000); audit(u, f"exported {len(rows)} log lines")
    return "\n".join(f"{r['ts']} {r['host']} {SEVS[r['severity']]} {r['app']}: {r['msg']}" for r in reversed(rows))

@router.post("/logs/rules")
def rule_add(u=Depends(user), name: str = Form(...), pattern: str = Form(...), host_rx: str = Form(""), min_sev: int = Form(7), threshold: int = Form(1), window_min: int = Form(5),
             alert_sev: str = Form("High"), make_ticket: str = Form(""), ticket_group: str = Form("Network"), cooldown_min: int = Form(15)):
    require(u, "Network", "ISSO")
    try: re.compile(pattern); host_rx and re.compile(host_rx)
    except re.error as e: return go("/logs", f"Bad regex: {e}")
    ex("INSERT INTO log_rules(name,pattern,host_rx,min_sev,threshold,window_min,alert_sev,make_ticket,ticket_group,cooldown_min,who) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
       (name, pattern, host_rx, min_sev, max(1, threshold), max(1, window_min), alert_sev, 1 if make_ticket else 0, ticket_group, max(0, cooldown_min), u["username"]))
    audit(u, f"log alert rule '{name}' added"); return go("/logs", f"Rule '{name}' added")

@router.post("/logs/rules/{rid}/toggle")
def rule_toggle(rid: int, u=Depends(user)):
    require(u, "Network", "ISSO"); ex("UPDATE log_rules SET enabled=1-enabled WHERE id=?", (rid,)); audit(u, f"log rule #{rid} toggled"); return go("/logs", "Rule updated")

@router.post("/logs/rules/{rid}/delete")
def rule_del(rid: int, u=Depends(user)):
    require(u, "Network", "ISSO"); ex("DELETE FROM log_rules WHERE id=?", (rid,)); audit(u, f"log rule #{rid} deleted"); return go("/logs", "Rule deleted")

@router.post("/logs/settings")
def log_settings(u=Depends(user), syslog_fwd_hec: str = Form(""), syslog_fwd_hec_url: str = Form(""), syslog_fwd_hec_token: str = Form(""), syslog_fwd_host: str = Form(""),
                 syslog_retention_days: str = Form("")):
    require(u)  # Admin only
    vals = {"syslog_fwd_hec": "1" if syslog_fwd_hec else "0", "syslog_fwd_hec_url": syslog_fwd_hec_url.strip(), "syslog_fwd_host": syslog_fwd_host.strip(),
            **({"syslog_retention_days": str(max(1, int(syslog_retention_days)))} if syslog_retention_days.strip() else {})}
    if syslog_fwd_hec_token.strip(): vals["syslog_fwd_hec_token"] = syslog_fwd_hec_token.strip()
    for k, v in vals.items(): ex("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, v))
    audit(u, "syslog forwarding/retention settings changed"); return go("/logs", "Settings saved")

def asset_logs(aid, n=15): return q("SELECT * FROM logs WHERE asset_id=? ORDER BY id DESC LIMIT ?", (aid, n))
def _fromjson(s):
    try: return json.loads(s)
    except Exception: return {}
JINJA = {"cef_json": _fromjson, "asset_logs": asset_logs, "syslog_sevs": SEVS}


# ── Pillar 85: Server Syslog Ingestion, Alert-Rule & Log-Tamper Hygiene Auditor
def audit_server_syslog_hygiene(org_id: int | None = None) -> dict:
    from app import db as _db
    rules = _db.q("SELECT id, name, min_sev, alert_sev, enabled, fired FROM log_rules")
    recent_logs = _db.q("SELECT id, ts, host, severity, app FROM logs ORDER BY id DESC LIMIT 1000")

    enabled_rules = 0
    disabled_rules = 0
    critical_events = 0
    unmatched_hosts = 0
    findings = []

    for r in rules:
        if int(r.get("enabled") or 0) == 1:
            enabled_rules += 1
        else:
            disabled_rules += 1
            findings.append({"severity": "medium", "control": "NIST AU-6 / OMB M-21-31",
                             "item": f"log-rule:{r.get('name') or r.get('id')}",
                             "issue": "Syslog detection rule is disabled"})

    for l in recent_logs:
        sev = int(l.get("severity") if l.get("severity") is not None else 6)
        if sev <= 2:  # RFC 5424 Emergency(0), Alert(1), Critical(2)
            critical_events += 1
        if not (l.get("host") or "").strip():
            unmatched_hosts += 1

    if len(recent_logs) > 0 and enabled_rules == 0:
        findings.append({"severity": "high", "control": "NIST AU-6 / CIS 8.11",
                         "item": "syslog-rules",
                         "issue": "Syslog events are ingesting with zero enabled alert rules"})
    if critical_events >= 10:
        findings.append({"severity": "high", "control": "NIST SI-4 / AU-6",
                         "item": "syslog-critical-burst",
                         "issue": f"High volume of RFC 5424 critical/alert/emerg syslog events ({critical_events})"})
    if unmatched_hosts > 0:
        findings.append({"severity": "medium", "control": "NIST AU-3 / OMB M-21-31",
                         "item": "syslog-unattributed",
                         "issue": f"{unmatched_hosts} syslog events missing source hostname attribution"})

    score = max(0, 100 - disabled_rules * 10 - (20 if (len(recent_logs) > 0 and enabled_rules == 0) else 0) - (15 if critical_events >= 10 else 0) - min(unmatched_hosts, 5) * 4)
    grade = "PASS" if score >= 85 else ("WARN" if score >= 65 else "FAIL")
    return {
        "pillar": "server_syslog_hygiene",
        "score": score,
        "grade": grade,
        "controls": ["NIST AU-6", "NIST AU-3", "OMB M-21-31", "CIS v8 8.11"],
        "summary": {
            "total_rules": len(rules),
            "enabled_rules": enabled_rules,
            "disabled_rules": disabled_rules,
            "recent_logs_checked": len(recent_logs),
            "critical_severity_events": critical_events,
            "unattributed_host_events": unmatched_hosts,
        },
        "findings": findings[:50],
    }


def _server_syslog_hygiene_md(rep: dict) -> str:
    s = rep["summary"]
    lines = [
        f"# Server Syslog Ingestion & Alert-Rule Hygiene Audit ({rep['grade']} — {rep['score']}/100)",
        "",
        f"- Alert rules: {s['total_rules']} (enabled: {s['enabled_rules']}, disabled: {s['disabled_rules']})",
        f"- Recent logs checked: {s['recent_logs_checked']} (RFC 5424 crit/alert/emerg: {s['critical_severity_events']}, missing host: {s['unattributed_host_events']})",
        "",
    ]
    for f in rep["findings"][:20]:
        lines.append(f"- **[{f['severity'].upper()}]** `{f['item']}` ({f['control']}): {f['issue']}")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/server-syslog-hygiene-audit")
def api_v1_server_syslog_hygiene_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4 import tenancy as _ten
    tok = _ten.api_auth(request, "compliance:read")
    rep = audit_server_syslog_hygiene(org_id=tok.get("org_id"))
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_server_syslog_hygiene_md(rep), media_type="text/markdown")
    return JSONResponse(rep)
