"""Monitoring list view: one scoped asset query -> derived rows -> filter/sort/page in Python.

No SQL is built from request input. Every sort and filter name is checked against a fixed whitelist.
The HTML list and the CSV export share build(), so the export always matches what the list shows (all pages).
Collection method comes only from saved evidence: an active agent, agent metrics, SNMP settings, or enabled
API/SSH device credentials. MMIT has no ping-only monitor, so "Ping" is never shown.
Credential values never leave the database: the query only returns yes/no flags.
"""
import csv, io, ipaddress, datetime as dt
from urllib.parse import urlencode
from .db import q

COLS = [("hostname", "Hostname"), ("ip", "IP address"), ("type", "Device type"), ("status", "Status"), ("collection", "Collection")]
SORTS = {k for k, _ in COLS}
STATUSES = ["Down", "Stale", "Warning", "Unknown", "Not polled", "Can't log in to this device by SNMP", "Not monitored", "Up"]          # also the status sort order (worst first)
STATUS_COLOR = {"Up": "green", "Warning": "yellow", "Down": "red", "Unknown": "grey", "Stale": "grey", "Not polled": "yellow", "Can't log in to this device by SNMP": "yellow", "Not monitored": "grey"}
METHODS = ["Agent", "API", "SSH", "SNMP"]
COLLECTIONS = METHODS + ["Multiple", "Not configured"]
STALE_MIN = 15
PER = 100
_CANON = {t.lower(): t for t in ("Server", "Firewall", "Switch", "Router", "Hypervisor", "Load Balancer", "Storage",
                                   "Wireless", "Workstation", "Appliance", "Printer", "UPS", "PDU")}

SQL = """SELECT a.id, a.name, a.ip, a.type, a.status, a.last_seen, a.demo, a.cpu, a.mem, a.disk,
  CASE WHEN (a.snmp_v3 IS NOT NULL AND a.snmp_v3!='') OR a.snmp_cred_id IS NOT NULL THEN 1 ELSE 0 END has_snmp,
  CASE WHEN COALESCE(a.snmp_needs_v3,0)=1 THEN 1 ELSE 0 END snmp_needs_v3,
  (SELECT g.hostname FROM agents g WHERE g.asset_id=a.id AND g.revoked=0 ORDER BY g.last_seen DESC LIMIT 1) agent_host,
  CASE WHEN EXISTS(SELECT 1 FROM agents g WHERE g.asset_id=a.id AND g.revoked=0)
         OR EXISTS(SELECT 1 FROM metrics m WHERE m.asset_id=a.id AND m.source='agent') THEN 1 ELSE 0 END has_agent,
  (SELECT group_concat(d.method) FROM device_creds d WHERE d.asset_id=a.id AND d.enabled=1) methods,
  CASE WHEN (a.snmp_trap_v3 IS NOT NULL AND a.snmp_trap_v3!='') OR a.snmp_trap_cred_id IS NOT NULL THEN 1 ELSE 0 END has_trap,
  COALESCE(a.snmp_login_failed, 0) snmp_login_failed
FROM assets a"""

def norm_type(t):
    t = (t or "").strip()
    return _CANON.get(t.lower(), t) if t else "Unknown"

def _demo_mode_on():
    """Hosted public demo keeps its seeded statuses; builds without the optional demo module are never in demo mode."""
    try:
        from .demo_mode import is_demo_mode
    except ImportError:
        return False
    try:
        return bool(is_demo_mode())
    except Exception:
        return False

def saved_label(raw):
    return {"up": "Up", "warn": "Warning", "down": "Down"}.get((raw or "").lower(), "Unknown")

def status_of(raw, last_seen, demo, configured, now=None):
    """Live status needs monitoring evidence. A saved 'up' with no agent/SNMP/API/SSH (e.g. set once by a discovery
    scan or an import) is inventory data, not health: shown as Not monitored, saved value kept separately.
    Demo rows keep their simulated status and the DEMO badge."""
    s = saved_label(raw)
    if not configured and not demo: return "Not monitored"
    if s in ("Up", "Warning") and configured and not demo and last_seen and not _demo_mode_on():
        try:
            age = (now or dt.datetime.now()) - dt.datetime.fromisoformat(str(last_seen))
            if age > dt.timedelta(minutes=STALE_MIN): return "Stale"
        except ValueError: pass
    return s

def methods_of(r):
    m = (["Agent"] if r.get("has_agent") else []) + [x for x in ("API", "SSH") if x.lower() in (r.get("methods") or "").split(",")]
    if r.get("has_snmp") or "snmp" in (r.get("methods") or "").split(","): m.append("SNMP")
    return m

def derive(r, now=None):
    m = methods_of(r)
    host = (r.get("agent_host") or "").strip()
    st = status_of(r.get("status"), r.get("last_seen"), r.get("demo"), bool(m), now)
    if not m and r.get("has_trap") and not r.get("demo"):
        st = "Not polled"   # sends traps only: MMIT has no polling login for it, so it is never "down"
    if r.get("snmp_login_failed") and not r.get("demo") and st != "Not polled":
        st = "Can't log in to this device by SNMP"
    return dict(id=r["id"], hostname=host or (r.get("name") or "").strip() or (r.get("ip") or "").strip() or f"asset {r['id']}",
                host_src="agent" if host else "name", name=r.get("name") or "", ip=(r.get("ip") or "").strip(),
                type=norm_type(r.get("type")), status=st, color=STATUS_COLOR[st], methods=m,
                collection="Not configured" if not m else m[0] if len(m) == 1 else "Multiple (" + " + ".join(m) + ")",
                last_seen=r.get("last_seen") or "", demo=bool(r.get("demo")), saved=saved_label(r.get("status")),
                cpu=r.get("cpu"), mem=r.get("mem"), disk=r.get("disk"))

def ip_key(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        return (0, a.version, int(a), "")
    except ValueError:
        return (1, 0, 0, ip.casefold())        # blanks / hostnames after real addresses, text order

KEYS = {"hostname": lambda r: r["hostname"].casefold(), "ip": lambda r: ip_key(r["ip"]),
        "type": lambda r: (r["type"] == "Unknown", r["type"].casefold()),
        "status": lambda r: STATUSES.index(r["status"]),
        "collection": lambda r: (r["collection"] == "Not configured", r["collection"].casefold())}

def params(qp):
    """Whitelist-clean request params. Unknown names/values are dropped, never passed to SQL."""
    g = lambda k: (qp.get(k) or "").strip()
    sort = g("sort") if g("sort") in SORTS else "status"
    d = g("dir") if g("dir") in ("asc", "desc") else "asc"
    try: page = max(1, int(g("page") or 1))
    except ValueError: page = 1
    return dict(q=g("q")[:100], type=g("type")[:60], status=g("status") if g("status") in STATUSES else "",
                coll=g("coll") if g("coll") in COLLECTIONS else "", sort=sort, dir=d, page=page)

def build(qp, now=None):
    p = params(qp)
    allr = [derive(r, now) for r in q(SQL)]
    types = sorted({r["type"] for r in allr}, key=str.casefold)
    if p["type"] not in types: p["type"] = ""
    s = p["q"].casefold()
    def keep(r):
        if s and s not in r["hostname"].casefold() and s not in r["name"].casefold() and s not in r["ip"].casefold(): return False
        if p["type"] and r["type"] != p["type"]: return False
        if p["status"] and r["status"] != p["status"]: return False
        c = p["coll"]
        if c == "Multiple" and len(r["methods"]) < 2: return False
        if c == "Not configured" and r["methods"]: return False
        if c in METHODS and c not in r["methods"]: return False
        return True
    rows = [r for r in allr if keep(r)]
    rows.sort(key=lambda r: (r["hostname"].casefold(), r["id"]))           # stable tie-break
    rows.sort(key=KEYS[p["sort"]], reverse=p["dir"] == "desc")
    total = len(rows); pages = max(1, -(-total // PER)); p["page"] = min(p["page"], pages)
    state = {k: v for k, v in p.items() if v and k != "page"}
    url = lambda **kw: "?" + urlencode({k: v for k, v in {**state, **kw}.items() if v})
    hdr = []
    for k, label in COLS:
        cur = p["dir"] if p["sort"] == k else ""
        hdr.append(dict(key=k, label=label, sorted=cur, aria={"asc": "ascending", "desc": "descending"}.get(cur, "none"),
                        url=url(sort=k, dir="desc" if cur == "asc" else "asc", page="")))
    lo = (p["page"] - 1) * PER
    kc = lambda *s: sum(1 for r in allr if r["status"] in s)
    kpi = dict(up=kc("Up"), warn=kc("Warning"), down=kc("Down"), stale=kc("Stale", "Unknown"), notmon=kc("Not monitored"), total=len(allr))
    return dict(p=p, rows=rows, page_rows=rows[lo:lo + PER], total=total, overall=len(allr), pages=pages, kpi=kpi,
                first=lo + 1 if total else 0, last=min(lo + PER, total), hdr=hdr, types=types, statuses=STATUSES,
                collections=COLLECTIONS, filtered=bool(p["q"] or p["type"] or p["status"] or p["coll"]),
                csv="/monitoring/export.csv" + url(page=""), prev=url(page=p["page"] - 1) if p["page"] > 1 else "",
                next=url(page=p["page"] + 1) if p["page"] < pages else "")

def cell(v):
    """Spreadsheet formula-injection guard. Valid IP addresses are never altered."""
    v = "" if v is None else str(v)
    if v and v[0] in "=+-@\t\r" :
        try: ipaddress.ip_address(v); return v
        except ValueError: return "'" + v
    return v

def to_csv(L):
    b = io.StringIO(); w = csv.writer(b, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    w.writerow(["Hostname", "Hostname source", "Asset name", "IP address", "Device type", "Status", "Saved inventory status", "Collection", "Last seen", "Demo"])
    for r in L["rows"]:
        w.writerow([cell(x) for x in (r["hostname"], r["host_src"], r["name"], r["ip"], r["type"], r["status"], r["saved"], r["collection"],
                                      r["last_seen"], "yes" if r["demo"] else "no")])
    return "\ufeff" + b.getvalue()
