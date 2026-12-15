"""Audit forwarding to a syslog / SIEM collector and audit-storage health (NIST SP 800-53 AU-4, AU-5, AU-6, AU-9(2)).

Forwarding sends every sealed audit row (so the chain hash travels with it) to one collector as RFC 5424 syslog or CEF, over UDP, TCP or TLS
(TLS verifies the collector certificate). A cursor (settings audit_fwd_last_id) only moves after the collector accepted a batch, so an outage
delays rows but never drops them. Platform-wide: only a global administrator configures it, because it carries every customer's entries.

Health watches the things that make an audit trail untrustworthy and raises an AUDIT_STORAGE alert for each: the database refusing writes
(rows are spooled and replayed, see app/auditrec.py), low free disk, rows waiting too long to be sealed, and a forwarder that cannot deliver."""
from __future__ import annotations
import datetime as dt, ipaddress, os, re, shutil, socket, ssl, time
from ..db import q, ex, now, conn, DATA_DIR
from .. import auditrec

KEYS = ("enabled", "host", "port", "proto", "format")
PROTOS = ("tcp", "tls", "udp")
FORMATS = ("cef", "rfc5424")
MIN_FREE_MB, MIN_FREE_PCT, MAX_UNSEALED_S = 200, 5.0, 600
_HOST = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")

def _get(k, d=""):
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True)
    return (r or {}).get("v") if (r or {}).get("v") is not None else d

def _set(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

def config():
    return {"enabled": _get("audit_fwd_enabled", "0") == "1", "host": _get("audit_fwd_host"), "port": int(_get("audit_fwd_port", "514") or 514),
            "proto": _get("audit_fwd_proto", "tcp"), "format": _get("audit_fwd_format", "rfc5424"), "last_id": int(_get("audit_fwd_last_id", "0") or 0),
            "status": _get("audit_fwd_status", "")}

def save(f, u):
    """Validate and store the forwarding settings from a form dict; audited."""
    host = (f.get("host") or "").strip(); enabled = f.get("enabled") in ("1", "on", "true")
    port = str(f.get("port") or "514").strip(); proto = (f.get("proto") or "tcp").strip().lower(); fmt = (f.get("format") or "rfc5424").strip().lower()
    if proto not in PROTOS: raise ValueError("Protocol must be tcp, tls or udp")
    if fmt not in FORMATS: raise ValueError("Format must be cef or rfc5424")
    if not port.isdigit() or not 1 <= int(port) <= 65535: raise ValueError("Port must be 1-65535")
    if enabled or host:
        ok = bool(_HOST.match(host))
        if not ok:
            try: ipaddress.ip_address(host); ok = True
            except ValueError: ok = False
        if not ok: raise ValueError("Collector host must be a hostname or an IP address")
    if enabled and not host: raise ValueError("Collector host is required")
    for k, v in (("enabled", "1" if enabled else "0"), ("host", host), ("port", port), ("proto", proto), ("format", fmt)): _set("audit_fwd_" + k, v)
    from ..main import audit
    audit(u, f"audit forwarding {'enabled' if enabled else 'disabled'}: {proto} {fmt} to {host or '-'}:{port}", event_type="admin")

# ---------------- wire formats ----------------
def _sev(r): return 6 if r.get("outcome") == "failure" else 3

def _clean(s): return re.sub(r"[\r\n]+", " ", "" if s is None else str(s))

def _sd(v): return _clean(v).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")

def _iso(ts):
    try: return dt.datetime.fromisoformat(str(ts)[:19]).astimezone().isoformat(timespec="seconds")
    except Exception: return dt.datetime.now().astimezone().isoformat(timespec="seconds")

def rfc5424(r, host=None):
    pri = 13 * 8 + (4 if r.get("outcome") == "failure" else 6)   # facility 13 (log audit); warning / informational
    host = re.sub(r"[^\x21-\x7e]", "-", host or socket.gethostname() or "-")[:255] or "-"
    sd = (f'[mmit@32473 id="{r["id"]}" who="{_sd(r.get("who"))}" type="{_sd(r.get("event_type"))}" outcome="{_sd(r.get("outcome"))}" '
          f'src="{_sd(r.get("src_ip"))}" target="{_sd(r.get("target"))}" session="{_sd(r.get("session_hash"))}" hash="{_sd(r.get("hash"))}"]')
    return f"<{pri}>1 {_iso(r.get('ts'))} {host} MMIT - {r['id']} {sd} {_clean(r.get('action'))}"

def _h(s): return _clean(s).replace("\\", "\\\\").replace("|", "\\|")
def _x(s): return _clean(s).replace("\\", "\\\\").replace("=", "\\=")

def cef(r, version=None):
    from ..meta import APP_VERSION
    try: ms = int(dt.datetime.fromisoformat(str(r.get("ts"))[:19]).timestamp() * 1000)
    except Exception: ms = int(time.time() * 1000)
    ext = [f"rt={ms}", f"suser={_x(r.get('who'))}"]
    try: ipaddress.ip_address(r.get("src_ip") or ""); ext.append(f"src={r['src_ip']}")
    except ValueError: pass
    ext += [f"outcome={_x(r.get('outcome'))}", f"cn1Label=auditId cn1={r['id']}", f"cs1Label=target cs1={_x(r.get('target'))}",
            f"cs2Label=session cs2={_x(r.get('session_hash'))}", f"cs3Label=chainHash cs3={_x(r.get('hash'))}", f"msg={_x(r.get('action'))}"]
    return f"CEF:0|MMIT|MMIT|{_h(version or APP_VERSION)}|{_h(r.get('event_type'))}|{_h((r.get('action') or '')[:100])}|{_sev(r)}|" + " ".join(ext)

def render(r, fmt): return cef(r) if fmt == "cef" else rfc5424(r)

# ---------------- transport ----------------
def _send(cfg, lines):
    if not lines: return
    host, port, proto = cfg["host"], cfg["port"], cfg["proto"]
    if proto == "udp":
        s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(5)
            for l in lines: s.sendto(l.encode("utf-8")[:8000], (host, port))
        finally: s.close()
        return
    raw = socket.create_connection((host, port), timeout=5)
    try:
        s = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if proto == "tls" else raw
        s.sendall(("\n".join(lines) + "\n").encode("utf-8"))
        if s is not raw: s.close()
    finally: raw.close()

def forward_pending(max_rows=2000):
    """Send sealed rows after the cursor. -> (sent, error or '')"""
    cfg = config()
    if not cfg["enabled"] or not cfg["host"]: return 0, ""
    sent = 0
    try:
        while sent < max_rows:
            rows = [dict(r) for r in conn().execute(
                "SELECT id, ts, who, action, event_type, outcome, src_ip, session_hash, target, hash FROM audit WHERE hash IS NOT NULL AND id > ? ORDER BY id LIMIT 500",
                (cfg["last_id"],)).fetchall()]
            if not rows: break
            _send(cfg, [render(r, cfg["format"]) for r in rows])
            cfg["last_id"] = rows[-1]["id"]; sent += len(rows); _set("audit_fwd_last_id", cfg["last_id"])
        _set("audit_fwd_status", f"ok {now()}")
        return sent, ""
    except Exception as e:
        err = f"{type(e).__name__}: {str(e)[:120]}"; _set("audit_fwd_status", f"error {now()} {err}")
        return sent, err

def send_test(u):
    """One test event to the configured collector (does not move the cursor). -> (ok, message)"""
    cfg = config()
    if not cfg["host"]: return False, "no collector configured"
    row = {"id": 0, "ts": now(), "who": u["username"], "action": "audit forwarding test event", "event_type": "system", "outcome": "success",
           "src_ip": "", "session_hash": "", "target": "", "hash": ""}
    try: _send(cfg, [render(row, cfg["format"])]); ok, msg = True, ""
    except Exception as e: ok, msg = False, f"{type(e).__name__}: {str(e)[:120]}"
    from ..main import audit
    audit(u, f"audit forwarding test to {cfg['host']}:{cfg['port']}: {'delivered' if ok else 'failed'}", event_type="admin", outcome="success" if ok else "failure")
    return ok, msg

# ---------------- health ----------------
def health():
    """Facts about whether the audit trail is being kept safely, plus a list of problems (each a stable sentence, so alerts de-duplicate)."""
    free = shutil.disk_usage(DATA_DIR); mb = free.free // (1024 * 1024); pct = 100.0 * free.free / free.total if free.total else 100.0
    c = conn()
    unsealed = c.execute("SELECT COUNT(*), MIN(ts) FROM audit WHERE hash IS NULL").fetchone()
    age = 0
    if unsealed[0] and unsealed[1]:
        try: age = int((dt.datetime.now() - dt.datetime.fromisoformat(str(unsealed[1])[:19])).total_seconds())
        except Exception: age = 0
    cfg = config(); top = c.execute("SELECT COALESCE(MAX(id),0) FROM audit WHERE hash IS NOT NULL").fetchone()[0]
    h = {"free_mb": mb, "free_pct": round(pct, 1), "unsealed": unsealed[0], "oldest_unsealed_s": age, "spooled": auditrec.spool_depth(),
         "write_failures": auditrec.STATS["write_failures"], "last_failure": auditrec.STATS["last_failure"],
         "fwd_enabled": cfg["enabled"], "fwd_status": cfg["status"], "fwd_lag": max(0, top - cfg["last_id"]) if cfg["enabled"] else 0}
    p = []
    if h["spooled"]: p.append("Audit storage: the database refused audit writes; entries are held in the spool file and will be replayed")
    if mb < MIN_FREE_MB or pct < MIN_FREE_PCT: p.append("Audit storage: free disk space for the audit log is low")
    if age > MAX_UNSEALED_S: p.append("Audit storage: audit entries are not being sealed into the hash chain")
    if cfg["enabled"] and cfg["status"].startswith("error"): p.append("Audit forwarding: the log collector is not accepting audit entries")
    h["problems"] = p
    return h

def tick():
    """Alert on audit-storage problems, then replay the spool and forward new rows. Safe to call every scheduler pass."""
    try:
        from .. import alerts
        for m in health()["problems"]: alerts.fire("AUDIT_STORAGE", "High", m)   # before the replay: a failure that just ended still raises its alert
    except Exception: pass
    try:
        if auditrec.spool_depth(): auditrec.replay_spool()
    except Exception: pass
    try: forward_pending()
    except Exception: pass
