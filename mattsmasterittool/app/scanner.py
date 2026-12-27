from .safe_xml import safe_fromstring as _safe_xml_fromstring, safe_parse as _safe_xml_parse
"""MMIT Scan engine: Discovery (nmap), Vulnerability (nmap -sV/CPE -> NVD/KEV, authenticated package inventory + distro OVAL via oscap),
Compliance (OpenSCAP + SSG over SSH, Windows PowerShell via WinRM, network config rules for PAN-OS/FortiGate/Cisco), Certificate (TLS), Full.
Background worker with a job queue, schedules, progress, live log, cancel. Unified findings with auto-close."""
import socket, ssl, os, re, json, time, shlex, shutil, ipaddress, subprocess, threading, logging, datetime as dt, xml.etree.ElementTree as ET
import httpx
from .db import q, ex, now, conn, DATA_DIR
from . import alerts, content
from .compliance import linux_evidence, linux_remediation, linux_scans
log = logging.getLogger("scanner")
SCAN_DIR = os.path.join(DATA_DIR, "scans"); SSG_DIRS = [os.path.join(DATA_DIR, "ssg"), "/usr/share/xml/scap/ssg/content"]
TYPES = {"discovery": "🔎 Discovery", "vuln": "🐞 Vulnerability", "compliance": "✅ Compliance", "cert": "🔐 Certificate", "full": "⭐ Full (all)"}
RISKY = {21: ("FTP (cleartext)", "High"), 23: ("Telnet (cleartext)", "Critical"), 69: ("TFTP", "High"), 111: ("RPCbind", "Medium"), 135: ("MS-RPC", "Medium"),
         139: ("NetBIOS", "Medium"), 445: ("SMB exposed", "Medium"), 512: ("rexec", "Critical"), 513: ("rlogin", "Critical"), 514: ("rsh", "Critical"),
         1433: ("MSSQL exposed", "Medium"), 2049: ("NFS", "Medium"), 3306: ("MySQL exposed", "Medium"), 3389: ("RDP exposed", "Medium"), 5432: ("PostgreSQL exposed", "Medium"),
         5900: ("VNC", "High"), 6379: ("Redis (often no auth)", "High"), 9200: ("Elasticsearch (often no auth)", "High"), 11211: ("memcached", "High"), 27017: ("MongoDB", "High"), 80: ("HTTP (cleartext mgmt?)", "Low")}
TLS_PORTS = {443, 8443, 636, 993, 995, 465, 4443, 9443, 5986, 10443}

SCHEMA9 = """
CREATE TABLE IF NOT EXISTS vault_creds(id INTEGER PRIMARY KEY, name TEXT UNIQUE, kind TEXT, username TEXT, secret_enc TEXT, port INTEGER, sudo INTEGER DEFAULT 1, note TEXT, created TEXT, who TEXT, last_used TEXT);
CREATE TABLE IF NOT EXISTS scan_policies(id INTEGER PRIMARY KEY, name TEXT, types TEXT, targets TEXT, cred_ids TEXT, schedule TEXT DEFAULT 'manual', at_time TEXT DEFAULT '02:00',
  dow INTEGER DEFAULT 6, cron TEXT, enabled INTEGER DEFAULT 1, options TEXT, last_run TEXT, next_run TEXT, builtin INTEGER DEFAULT 0, who TEXT);
CREATE TABLE IF NOT EXISTS scan_jobs(id INTEGER PRIMARY KEY, policy_id INTEGER, name TEXT, types TEXT, targets TEXT, cred_ids TEXT, options TEXT, status TEXT DEFAULT 'Queued',
  progress INTEGER DEFAULT 0, total INTEGER DEFAULT 0, step TEXT, log TEXT DEFAULT '', created TEXT, started TEXT, finished TEXT, who TEXT, cancel INTEGER DEFAULT 0, summary TEXT);
CREATE TABLE IF NOT EXISTS asset_ports(asset_id INTEGER, port INTEGER, proto TEXT, service TEXT, product TEXT, version TEXT, cpe TEXT, last_seen TEXT, PRIMARY KEY(asset_id, port, proto));
CREATE TABLE IF NOT EXISTS asset_packages(asset_id INTEGER, name TEXT, version TEXT, kind TEXT, last_seen TEXT, PRIMARY KEY(asset_id, name, kind));
CREATE TABLE IF NOT EXISTS cpe_cache(cpe TEXT PRIMARY KEY, fetched TEXT, cves TEXT);
CREATE TABLE IF NOT EXISTS findings_daily(day TEXT, severity TEXT, kind TEXT, n INTEGER, PRIMARY KEY(day, severity, kind));
CREATE TABLE IF NOT EXISTS asset_scan(asset_id INTEGER PRIMARY KEY, last_scan TEXT, last_job INTEGER, os TEXT, profile TEXT, report TEXT, score INTEGER, summary TEXT);
"""
FIND_COLS = {"kind": "TEXT", "fkey": "TEXT", "first_seen": "TEXT", "last_seen": "TEXT", "last_job": "INTEGER", "port": "INTEGER", "evidence": "TEXT",
             "remed": "TEXT", "fixed_ts": "TEXT", "ticket_id": "INTEGER", "change_id": "INTEGER", "case_id": "INTEGER", "status_note": "TEXT"}
def init9():
    with conn() as c:
        c.executescript(SCHEMA9); c.executescript(linux_evidence.SCHEMA); c.executescript(linux_remediation.SCHEMA); c.executescript(linux_scans.SCHEMA)
        cols = [r[1] for r in c.execute("PRAGMA table_info(findings)")]
        for k, t in FIND_COLS.items():
            if k not in cols: c.execute(f"ALTER TABLE findings ADD COLUMN {k} {t}")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ix_find_key ON findings(fkey)")
        acols = [r[1] for r in c.execute("PRAGMA table_info(assets)")]
        if "tags" not in acols: c.execute("ALTER TABLE assets ADD COLUMN tags TEXT")
        c.execute("UPDATE findings SET kind=CASE WHEN source='stig' THEN 'compliance' WHEN cve IS NOT NULL AND cve!='' THEN 'cve' ELSE 'vuln' END WHERE kind IS NULL")
        c.execute("UPDATE findings SET first_seen=COALESCE(first_seen, ts), last_seen=COALESCE(last_seen, ts) WHERE first_seen IS NULL")
    default_policies()
    migrate_nightly_vuln_opt_in()
    migrate_scheduled_scans_opt_in()

NIGHTLY_VULN_OPT_IN_FLAG = "scan_nightly_vuln_opt_in_migrated"

def default_policies():
    if q("SELECT 1 FROM scan_policies WHERE builtin=1 LIMIT 1", one=True): return
    for name, types, sch, at, dow, enabled in [
        # Every seeded schedule is OFF: MMIT never scans or sweeps the network until an operator opts in.
        ("Weekly discovery — all known subnets", "discovery", "weekly", "02:00", 6, 0),
        ("Nightly vulnerability scan — all assets", "vuln", "daily", "01:00", 0, 0),
        ("Weekly compliance (STIG/CIS/FIPS) + certificates — all assets", "compliance,cert", "weekly", "03:00", 5, 0),
    ]:
        tg = {"subnets": ["all"]} if types == "discovery" else {"assets": ["all"]}
        pid = ex("INSERT INTO scan_policies(name,types,targets,cred_ids,schedule,at_time,dow,enabled,options,builtin,who) VALUES(?,?,?,?,?,?,?,?,?,1,'system')",
                 (name, types, json.dumps(tg), "", sch, at, dow, enabled, json.dumps({})))
        ex("UPDATE scan_policies SET next_run=? WHERE id=?", (next_run(q("SELECT * FROM scan_policies WHERE id=?", (pid,), one=True)), pid))

SCHEDULED_SCANS_OPT_IN_FLAG = "scan_all_builtin_opt_in_migrated"

def migrate_scheduled_scans_opt_in():
    """One-time: turn off every system-seeded scan schedule (discovery, compliance, vuln). Scans and
    network sweeps run only when a person clicks Run or deliberately turns a schedule on. A schedule
    the operator re-enables after this runs is left alone."""
    if (q("SELECT v FROM settings WHERE k=?", (SCHEDULED_SCANS_OPT_IN_FLAG,), one=True) or {}).get("v") == "1":
        return
    ex("UPDATE scan_policies SET enabled=0, next_run=NULL WHERE builtin=1 AND who='system'")
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (SCHEDULED_SCANS_OPT_IN_FLAG, "1"))

def schedule_summary():
    """Everything that would scan or sweep the network on its own (dashboard badge). Empty list = nothing runs unless someone clicks Run."""
    out = []
    try:
        for p in q("SELECT name, schedule, at_time, next_run FROM scan_policies WHERE enabled=1 AND schedule!='manual' ORDER BY name"):
            out.append(f"{p['name']} ({p['schedule']}{' ' + p['at_time'] if p['at_time'] and p['schedule'] in ('daily', 'weekly') else ''}; next {(p['next_run'] or '—')[:16]})")
        st = {r["k"]: r["v"] for r in q("SELECT k, v FROM settings WHERE k IN ('vs_schedule_hours','topo_enabled','topo_interval_min')")}
        if float(st.get("vs_schedule_hours") or 0) > 0: out.append(f"Credentialed vulnerability scan (every {st['vs_schedule_hours']} h)")
        if st.get("topo_enabled") == "1": out.append(f"Topology collection: SNMP, device API, SSH, config backups (every {st.get('topo_interval_min') or 360} min)")
    except Exception: log.exception("schedule summary")
    return sorted(out)

def skip_missed_runs():
    """At startup, never 'catch up' a schedule whose time passed while MMIT was off: move it to its next
    future slot. Without this, turning the server back on fired every overdue discovery/compliance scan at once."""
    for p in q("SELECT * FROM scan_policies WHERE next_run IS NOT NULL AND next_run<=?", (now(),)):
        ex("UPDATE scan_policies SET next_run=? WHERE id=?", (next_run(p), p["id"]))
    ex("UPDATE scan_jobs SET status='Cancelled', log=COALESCE(log,'')||'[restart] queued before MMIT restarted; not run automatically - start it again if still needed\n' WHERE status='Queued' AND who='scheduler'")

def migrate_nightly_vuln_opt_in():
    """One-time: disable the system-seeded nightly vuln policy if it still looks unedited.

    Does not touch user-created policies, or a builtin the operator re-enabled after
    this migration has already recorded its flag.
    """
    flag = (q("SELECT v FROM settings WHERE k=?", (NIGHTLY_VULN_OPT_IN_FLAG,), one=True) or {}).get("v")
    if flag == "1":
        return
    for p in q("SELECT id FROM scan_policies WHERE builtin=1 AND who='system' AND schedule='daily' AND types='vuln'"):
        ex("UPDATE scan_policies SET enabled=0, next_run=NULL WHERE id=?", (p["id"],))
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (NIGHTLY_VULN_OPT_IN_FLAG, "1"))

# ---------------- credential vault (Fernet-encrypted, never shown again) ----------------
def _enc(d):
    from .cloud import enc; return enc(d)
def _dec(s):
    from .cloud import dec; return dec(s)
CRED_KINDS = {"ssh_password": "SSH username + password", "ssh_key": "SSH username + private key", "winrm": "Windows WinRM (HTTPS 5986)", "api": "API key / token", "snmp": "SNMP v3", "account": "Privileged account (password)"}
def cred_save(name, kind, username, secret, port=None, sudo=1, note="", who="", cid=None, org_id=None, secret_obj=None):
    cid = cid or (q("SELECT id FROM vault_creds WHERE name=?", (name,), one=True) or {}).get("id")   # same name = update (no duplicate-name 500)
    blob = _enc(secret_obj) if secret_obj is not None else (_enc({"secret": secret}) if secret else None)
    if cid:
        if blob is not None:
            old = q("SELECT secret_enc FROM vault_creds WHERE id=?", (cid,), one=True)
            if old:  # keep the previous secret (encrypted) for PAM history / rollback; also counts as a rotation
                try: ex("INSERT INTO pam_history(cred_id,ts,who,secret_enc,reason) VALUES(?,?,?,?,?)", (cid, now(), who, old["secret_enc"], "replaced via vault")); ex("UPDATE vault_creds SET last_rotated=? WHERE id=?", (now(), cid))
                except Exception: pass
            ex("UPDATE vault_creds SET name=?,kind=?,username=?,secret_enc=?,port=?,sudo=?,note=? WHERE id=?", (name, kind, username, blob, port, sudo, note, cid))
        else: ex("UPDATE vault_creds SET name=?,kind=?,username=?,port=?,sudo=?,note=? WHERE id=?", (name, kind, username, port, sudo, note, cid))
        if org_id is not None: ex("UPDATE vault_creds SET org_id=? WHERE id=? AND org_id IS NULL", (org_id, cid))
        return cid
    return ex("INSERT INTO vault_creds(name,kind,username,secret_enc,port,sudo,note,created,who,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)", (name, kind, username, blob if blob is not None else _enc({"secret": secret}), port, sudo, note, now(), who, org_id))
def cred_get(cid):
    c = q("SELECT * FROM vault_creds WHERE id=?", (cid,), one=True)
    if c: c["secret"] = _dec(c["secret_enc"]).get("secret", ""); ex("UPDATE vault_creds SET last_used=? WHERE id=?", (now(), cid))
    return c

# ---------------- schedules ----------------
def _field(field, v, lo, hi):
    for part in field.split(","):
        step = 1
        if "/" in part: part, s = part.split("/"); step = int(s)
        if part == "*": a, b = lo, hi
        elif "-" in part: a, b = map(int, part.split("-"))
        else: a = b = int(part)
        if a <= v <= b and (v - a) % step == 0: return True
    return False
def cron_match(expr, t):
    f = (expr or "").split()
    if len(f) != 5: return False
    return _field(f[0], t.minute, 0, 59) and _field(f[1], t.hour, 0, 23) and _field(f[2], t.day, 1, 31) and _field(f[3], t.month, 1, 12) and _field(f[4], (t.weekday() + 1) % 7, 0, 6)

def next_run(p, after=None):
    t = (after or dt.datetime.now()).replace(second=0, microsecond=0) + dt.timedelta(minutes=1)
    if p["schedule"] == "manual" or not p["enabled"]: return None
    if p["schedule"] == "cron":
        for i in range(60 * 24 * 32):
            c = t + dt.timedelta(minutes=i)
            if cron_match(p["cron"], c): return c.isoformat(sep=" ")
        return None
    hh, mm = map(int, (p["at_time"] or "02:00").split(":"))
    c = t.replace(hour=hh, minute=mm)
    if c < t: c += dt.timedelta(days=1)
    if p["schedule"] == "weekly":
        while c.weekday() != int(p["dow"] or 0): c += dt.timedelta(days=1)
    return c.isoformat(sep=" ")

def due_policies():
    """Enumerate due policies unscoped, then queue each inside its owning-tenant scope."""
    from .p4 import tenancy as ten
    due = ten.q_raw(
        "SELECT * FROM scan_policies WHERE enabled=1 AND schedule!='manual' AND next_run IS NOT NULL AND next_run<=?",
        (now(),),
    )
    for p in due:
        with ten.as_org_scope(p.get("org_id")):
            if not q("SELECT 1 FROM scan_jobs WHERE policy_id=? AND status IN ('Queued','Running')", (p["id"],), one=True):
                queue_policy(p["id"], "scheduler")
            ex("UPDATE scan_policies SET next_run=? WHERE id=?", (next_run(p), p["id"]))

def queue_policy(pid, who):
    from .p4 import tenancy as ten
    rows = ten.q_raw("SELECT * FROM scan_policies WHERE id=?", (pid,))
    p = rows[0] if rows else None
    if not p:
        return None
    with ten.as_org_scope(p.get("org_id")):
        tg = json.loads(p["targets"] or "{}")
        if p.get("org_id") is not None:
            sc = ten.current() or {"allowed": set()}
            allowed = sc.get("allowed") if isinstance(sc, dict) else set()
            keep_assets = []
            for a in (tg.get("assets") or tg.get("asset_ids") or []):
                try:
                    i = int(a)
                except (TypeError, ValueError):
                    continue
                row = ten.q_raw("SELECT org_id FROM assets WHERE id=?", (i,))
                if row and row[0]["org_id"] in allowed:
                    keep_assets.append(i)
            if "assets" in tg:
                tg["assets"] = keep_assets
            if "asset_ids" in tg:
                tg["asset_ids"] = keep_assets
            keep_sub = []
            for s in (tg.get("subnets") or []):
                if s == "all":
                    continue
                try:
                    i = int(s)
                except (TypeError, ValueError):
                    continue
                row = ten.q_raw("SELECT org_id FROM subnets WHERE id=?", (i,))
                if row and row[0]["org_id"] in allowed:
                    keep_sub.append(i)
            if "subnets" in tg:
                tg["subnets"] = keep_sub
            for k in ("cidr", "range", "tags", "tag", "groups", "group", "site", "ranges"):
                tg.pop(k, None)
        ex("UPDATE scan_policies SET last_run=? WHERE id=?", (now(), pid))
        return queue(
            p["name"], p["types"], tg, p["cred_ids"] or "",
            json.loads(p["options"] or "{}"), who, pid, org_id=p.get("org_id"),
        )

def queue(name, types, targets, cred_ids="", options=None, who="", policy_id=None, org_id=None):
    opts = dict(options or {})
    if org_id is None and opts.get("org_id") is not None: org_id = opts.get("org_id")
    jid = ex("INSERT INTO scan_jobs(policy_id,name,types,targets,cred_ids,options,status,created,who,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (policy_id, name, types if isinstance(types, str) else ",".join(types), json.dumps(targets), cred_ids, json.dumps(opts), "Queued", now(), who, org_id))
    return jid

# ---------------- targets ----------------
SAFE_TARGET = re.compile(r"^[0-9A-Za-z:.\-/]+$")
def resolve(targets, include_demo=False):
    """-> (ranges for discovery, [asset rows] for host scans). Demo assets are skipped unless asked."""
    nets, assets = [], {}
    inc = 1 if include_demo else 0
    for s in targets.get("subnets", []):
        rows = q("SELECT * FROM subnets WHERE (?=1 OR COALESCE(demo,0)=0)", (inc,)) if s == "all" else q("SELECT * FROM subnets WHERE id=?", (s,))
        for r in rows:
            nets.append(r["cidr"])
            try:
                net = ipaddress.ip_network(r["cidr"], strict=False)
                for a in q("SELECT * FROM assets WHERE ip IS NOT NULL AND ip!='' AND (?=1 OR COALESCE(demo,0)=0)", (inc,)):
                    try:
                        if ipaddress.ip_address(a["ip"]) in net: assets[a["id"]] = a
                    except ValueError: pass
            except ValueError: pass
    for a in targets.get("assets", []):
        for r in (q("SELECT * FROM assets WHERE ip IS NOT NULL AND ip!='' AND (?=1 OR COALESCE(demo,0)=0)", (inc,)) if a == "all" else q("SELECT * FROM assets WHERE id=?", (a,))): assets[r["id"]] = r
    for g in targets.get("groups", []):
        for r in q("SELECT * FROM assets WHERE owner_group=? AND ip IS NOT NULL AND (?=1 OR COALESCE(demo,0)=0)", (g, inc)): assets[r["id"]] = r
    for t in targets.get("tags", []):
        for r in q("SELECT * FROM assets WHERE (','||REPLACE(COALESCE(tags,''),' ','')||',') LIKE ? AND (?=1 OR COALESCE(demo,0)=0)", (f"%,{t.strip()},%", inc)): assets[r["id"]] = r
    for rg in re.split(r"[\s,]+", targets.get("ranges", "") or ""):
        if not rg or not SAFE_TARGET.match(rg) or rg.startswith("-"): continue
        nets.append(rg)
        a = q("SELECT * FROM assets WHERE ip=? OR name=?", (rg, rg), one=True)
        if a: assets[a["id"]] = a
        elif "/" not in rg and "-" not in rg: assets["new:" + rg] = {"id": None, "ip": rg, "name": rg, "type": "", "vendor": "", "model": "", "os_version": ""}
    return nets, [a for a in assets.values() if a.get("ip")]

def ensure_asset(a):
    if a.get("id"): return a
    r = q("SELECT * FROM assets WHERE ip=?", (a["ip"],), one=True)
    if r: return r
    oid = None
    try:
        from .p4 import tenancy as ten
        sc = ten.current()
        if isinstance(sc, dict):
            oid = sc.get("job_org_id")
            if oid is None and sc.get("allowed"):
                oid = sorted(sc["allowed"])[0]
    except Exception:
        pass
    aid = ex("INSERT INTO assets(name,type,ip,status,last_seen,tags,org_id) VALUES(?,?,?,?,?,?,?)",
             (a["name"], "Server", a["ip"], "unknown", now(), "scanned", oid))
    return q("SELECT * FROM assets WHERE id=?", (aid,), one=True)

# ---------------- findings ----------------
SEV_ORDER = {"Critical": 0, "CAT I": 0, "High": 1, "Medium": 2, "CAT II": 2, "Unknown": 2, "Low": 3, "CAT III": 3, "Info": 4}
def upsert_finding(asset_id, kind, source, ref, title, severity, job_id, port=None, cve=None, solution=None, evidence=None, remed=None):
    key = f"{asset_id}|{kind}|{source}|{ref}|{port or ''}"
    row = q("SELECT id, status FROM findings WHERE fkey=?", (key,), one=True)
    if row:
        st = "Open" if row["status"] in ("Fixed", "Pending Verification") else row["status"]   # re-opens if it comes back (incl. unverified fixes); keeps Accepted Risk / False Positive
        ex("""UPDATE findings SET last_seen=?, last_job=?, title=?, severity=?, solution=COALESCE(?,solution), evidence=COALESCE(?,evidence), remed=COALESCE(?,remed), status=?,
              fixed_ts=CASE WHEN ?='Open' THEN NULL ELSE fixed_ts END WHERE id=?""", (now(), job_id, title[:500], severity, solution, evidence, remed, st, st, row["id"]))
        return row["id"]
    return ex("""INSERT INTO findings(asset_id,source,ref,title,severity,status,cve,solution,scan_file,ts,kind,fkey,first_seen,last_seen,last_job,port,evidence,remed)
                 VALUES(?,?,?,?,?,'Open',?,?,?,?,?,?,?,?,?,?,?,?)""",
              (asset_id, source, ref, title[:500], severity, cve, solution, f"job #{job_id}", now(), kind, key, now(), now(), job_id, port, evidence, remed))

def auto_close(asset_id, sources, job_id):
    ts = now()
    note = f"auto-closed / verified: not found by re-scan job #{job_id}"
    for src in sources:
        ex("UPDATE findings SET status='Fixed', fixed_ts=?, status_note=? WHERE asset_id=? AND source=? AND status IN ('Open','Pending Verification') AND COALESCE(last_job,-1)!=? AND fkey IS NOT NULL",
           (ts, note, asset_id, src, job_id))

def snapshot():
    d = dt.date.today().isoformat()
    ex("DELETE FROM findings_daily WHERE day=?", (d,))
    for r in q("SELECT severity, COALESCE(kind,'vuln') kind, COUNT(*) n FROM findings WHERE status='Open' GROUP BY severity, kind"):
        ex("INSERT INTO findings_daily(day,severity,kind,n) VALUES(?,?,?,?)", (d, r["severity"], r["kind"], r["n"]))

def cvss_sev(s):
    if s is None: return "Medium"
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low"

# ---------------- job context ----------------
class Cancelled(Exception): pass
class Job:
    def __init__(self, jid):
        self.id = jid; self.row = q("SELECT * FROM scan_jobs WHERE id=?", (jid,), one=True)
        self.dir = os.path.join(SCAN_DIR, f"job{jid}"); os.makedirs(self.dir, exist_ok=True)
        self.opts = json.loads(self.row["options"] or "{}"); self.counts = {}
    def log(self, msg):
        line = f"[{dt.datetime.now().strftime('%H:%M:%S')}] {msg}\n"
        with conn() as c: c.execute("UPDATE scan_jobs SET log=substr(COALESCE(log,'')||?, -60000) WHERE id=?", (line, self.id))
    def step(self, done=None, total=None, text=None):
        if self.cancelled(): raise Cancelled()
        if done is not None or total is not None or text:
            ex("UPDATE scan_jobs SET progress=COALESCE(?, progress), total=COALESCE(?, total), step=COALESCE(?, step) WHERE id=?",
               (done, total, text or None, self.id))
    def cancelled(self): return bool(q("SELECT cancel FROM scan_jobs WHERE id=?", (self.id,), one=True)["cancel"])
    def run(self, cmd, timeout=3600, env=None):
        """subprocess (no shell) with cancel support. Secrets go via env, never argv/log."""
        self.log("$ " + " ".join(shlex.quote(c) for c in cmd))
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=dict(os.environ, **(env or {})))
        t0 = time.time()
        while True:
            try: out, err = p.communicate(timeout=2); break
            except subprocess.TimeoutExpired:
                if self.cancelled() or time.time() - t0 > timeout:
                    p.kill(); p.communicate()
                    if self.cancelled(): raise Cancelled()
                    raise TimeoutError(f"timed out after {timeout}s")
        return p.returncode, out, err
    def bump(self, k, n=1): self.counts[k] = self.counts.get(k, 0) + n

def creds_for(job, kinds):
    out = []
    for cid in [c for c in (job.row["cred_ids"] or "").split(",") if c.strip()]:
        c = cred_get(int(cid))
        if c and c["kind"] in kinds: out.append(c)
    return out

# ---------------- nmap ----------------
def nmap_bin():
    s = alerts.get_settings()
    return s.get("nmap_path") or ("/opt/mmit/bin/nmap" if os.path.exists("/opt/mmit/bin/nmap") else shutil.which("nmap"))
def nmap_privileged(b):
    try: return "cap_net_raw" in subprocess.run(["getcap", b], capture_output=True, text=True, timeout=5).stdout
    except Exception: return False

def parse_nmap(xml):
    root = _safe_xml_fromstring(xml); hosts = []
    for h in root.findall("host"):
        if h.find("status") is not None and h.find("status").get("state") != "up": continue
        ip = next((a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        mac = next((a for a in h.findall("address") if a.get("addrtype") == "mac"), None)
        hn = h.find("hostnames/hostname"); ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open": continue
            sv = p.find("service"); sv = sv if sv is not None else ET.Element("x")
            ports.append(dict(port=int(p.get("portid")), proto=p.get("protocol"), service=sv.get("name") or "", product=sv.get("product") or "", version=sv.get("version") or "",
                              extrainfo=sv.get("extrainfo") or "", cpes=[c.text for c in sv.findall("cpe")], scripts={s.get("id"): s.get("output") or "" for s in p.findall("script")}))
        hosts.append(dict(ip=ip, hostname=hn.get("name") if hn is not None else None, mac=mac.get("addr") if mac is not None else None,
                          mac_vendor=mac.get("vendor") if mac is not None else None, ports=ports))
    return hosts

def guess_type(h):
    ps = {p["port"] for p in h["ports"]}; prod = " ".join((p["product"] + " " + p["extrainfo"]).lower() for p in h["ports"])
    if any(w in prod for w in ("pan-os", "palo alto", "fortigate", "fortinet", "cisco asa", "big-ip")): return "Firewall"
    if ps & {3389, 445, 135, 5985, 5986}: return "Server"
    if 9100 in ps or 631 in ps: return "Printer"
    return "Server"

def store_host(job, h, a=None):
    a = a or q("SELECT * FROM assets WHERE ip=?", (h["ip"],), one=True); new = False
    if not a:
        name = h["hostname"].split(".")[0] if h["hostname"] else h["ip"]
        prods = [p["product"] for p in h["ports"] if p["product"]]
        aid = ex("INSERT INTO assets(name,type,vendor,ip,status,last_seen,tags) VALUES(?,?,?,?,?,?,?)", (name, guess_type(h), h.get("mac_vendor") or (prods[0] if prods else None), h["ip"], "up", now(), "discovered"))
        a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True); new = True
        job.log(f"  + new CMDB asset {name} ({h['ip']}) type={a['type']}")
        try:
            from .main_p2 import ipam_sync_cmdb; ipam_sync_cmdb()
        except Exception: pass
        content.auto_assign()
    else: ex("UPDATE assets SET last_seen=? WHERE id=?", (now(), a["id"]))
    for p in h["ports"]:
        ex("""INSERT INTO asset_ports(asset_id,port,proto,service,product,version,cpe,last_seen) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(asset_id,port,proto) DO UPDATE SET
              service=excluded.service, product=COALESCE(NULLIF(excluded.product,''),product), version=COALESCE(NULLIF(excluded.version,''),version), cpe=COALESCE(NULLIF(excluded.cpe,''),cpe), last_seen=excluded.last_seen""",
           (a["id"], p["port"], p["proto"], p["service"], p["product"], p["version"], ",".join(p["cpes"]), now()))
        if p["port"] in RISKY and p["proto"] == "tcp":
            t, sev = RISKY[p["port"]]
            upsert_finding(a["id"], "port", "port-scan", f"tcp/{p['port']}", f"Risky open port {p['port']}/tcp: {t} {p['product']}".strip(), sev, job.id, port=p["port"],
                           solution="Close the port or restrict it to management networks with an ACL/firewall rule; use an encrypted alternative.", evidence=f"{p['service']} {p['product']} {p['version']}".strip())
            job.bump("findings")
    return a, new

def discovery(job, nets, assets):
    targets = nets or [a["ip"] for a in assets]
    if not targets: job.log("Discovery: no subnets/ranges selected"); return
    b = nmap_bin()
    if not b: raise RuntimeError("nmap is not installed (sudo apt install nmap)")
    priv = nmap_privileged(b); ports = job.opts.get("ports") or "--top-ports=100"
    for t in targets:
        if not SAFE_TARGET.match(t) or t.startswith("-"): continue
        job.step(text=f"Discovery {t}")
        cmd = [b, "-n", "-T4", "--open", "-oX", "-"] + (["--privileged", "-sS"] if priv else ["-sT"]) + ([ports] if ports.startswith("--") else ["-p", ports]) + ["--", t]
        rc, out, err = job.run(cmd, timeout=3600)
        if not out: job.log(f"  nmap failed: {err[-300:]}"); continue
        hosts = parse_nmap(out); job.log(f"  {t}: {len(hosts)} hosts up")
        for h in hosts:
            a, new = store_host(job, h); job.bump("hosts"); job.bump("new_assets", int(new))
            job.log(f"  {h['ip']} {h['hostname'] or ''} open: {', '.join(str(p['port']) for p in h['ports']) or '-'}")
            auto_close(a["id"], ["port-scan"], job.id)

# ---------------- vulnerability ----------------
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_FETCH = None   # tests may inject function(cpe)->[{"id","cvss","summary"}]
def nvd_for_cpe(cpe):
    row = q("SELECT * FROM cpe_cache WHERE cpe=?", (cpe,), one=True)
    if row and row["fetched"] > (dt.datetime.now() - dt.timedelta(days=3)).isoformat(sep=" "): return json.loads(row["cves"])
    if NVD_FETCH: res = NVD_FETCH(cpe)
    else:
        key = cve.resolve_nvd_api_key(alerts.get_settings().get("nvd_api_key"))
        r = httpx.get(NVD, params={"virtualMatchString": cpe, "resultsPerPage": 200, "noRejected": ""}, headers={"apiKey": key} if key else {}, timeout=60)
        res = []
        if r.status_code != 404:
            r.raise_for_status()
            for it in r.json().get("vulnerabilities", []):
                c = it["cve"]; m = c.get("metrics", {}); score = None
                for k in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
                    if m.get(k): score = m[k][0]["cvssData"].get("baseScore"); break
                res.append({"id": c["id"], "cvss": score, "summary": next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")[:400]})
        time.sleep(0.7 if key else 6.5)   # NVD rate limits
    ex("INSERT OR REPLACE INTO cpe_cache(cpe,fetched,cves) VALUES(?,?,?)", (cpe, now(), json.dumps(res)))
    return res

def cpe23(c22):
    """nmap 'cpe:/a:openbsd:openssh:9.2p1' -> 'cpe:2.3:a:openbsd:openssh:9.2p1'"""
    p = c22.replace("cpe:/", "").split(":")
    return "cpe:2.3:" + ":".join(p[:4]) if len(p) >= 4 and re.search(r"\d", p[3]) else None

def link_cves(job, a, cves, source, port=None, evidence=None, solution=None):
    for c in cves:
        ex("INSERT INTO cves(cve_id,summary,cvss,severity,kev,source) VALUES(?,?,?,?,0,'nvd') ON CONFLICT(cve_id) DO UPDATE SET cvss=COALESCE(cvss,excluded.cvss)",
           (c["id"], c.get("summary", ""), c.get("cvss"), cvss_sev(c.get("cvss")).upper()))
        kev = q("SELECT kev FROM cves WHERE cve_id=?", (c["id"],), one=True)["kev"]
        ex("INSERT OR IGNORE INTO asset_cves(asset_id,cve_id,confidence) VALUES(?,?,'scanner')", (a["id"], c["id"]))
        ex("UPDATE asset_cves SET confidence='scanner' WHERE asset_id=? AND cve_id=?", (a["id"], c["id"]))
        upsert_finding(a["id"], "cve", source, c["id"], (("🔥 KEV: " if kev else "") + f"{c['id']} {c.get('summary', '')}")[:400], "Critical" if kev else cvss_sev(c.get("cvss")), job.id,
                       port=port, cve=c["id"], evidence=evidence, solution=solution or "Upgrade to a fixed version (see vendor advisory).", remed="patch")
        job.bump("findings")

def vuln_network(job, a):
    b = nmap_bin()
    if not b: raise RuntimeError("nmap is not installed")
    ports = job.opts.get("vuln_ports") or "--top-ports=1000"
    cmd = [b, "-n", "-T4", "-sT", "-sV", "--version-light", "--open", "-oX", "-"] + ([ports] if ports.startswith("--") else ["-p", ports]) + ["--script", "ssl-enum-ciphers,ssh2-enum-algos", "--", a["ip"]]
    rc, out, err = job.run(cmd, timeout=1800)
    hosts = parse_nmap(out) if out else []
    if not hosts: job.log(f"  {a['ip']}: host down or filtered"); return None
    h = hosts[0]; store_host(job, h, a)
    for p in h["ports"]:
        job.log(f"  {p['port']}/{p['proto']} {p['service']} {p['product']} {p['version']}".rstrip())
        for c in p["cpes"]:
            c3 = cpe23(c)
            if not c3: continue
            try: cves = nvd_for_cpe(c3)
            except Exception as e: job.log(f"    NVD lookup failed for {c3}: {type(e).__name__} {str(e)[:120]}"); continue
            job.log(f"    {c3}: {len(cves)} CVEs (NVD)")
            link_cves(job, a, cves, "nmap-sV", p["port"], f"{p['product']} {p['version']} ({c3})")
    return h

# --- SSH helpers (TOFU host keys persisted in data/known_hosts) ---
def _pkey(paramiko, pem):
    import io as _io
    from . import fips
    for K in fips.ssh_key_classes(paramiko, (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey)):
        try: return K.from_private_key(_io.StringIO(pem))
        except Exception: pass
    fips.refuse_ed25519_ssh_key(paramiko, pem)
    raise ValueError("unsupported private key format")

def ssh_exec(host, cred, cmd, timeout=300):
    import paramiko
    cl = paramiko.SSHClient(); from . import sshpin; sshpin.apply(cl, host, cred.get("port") or 22)
    kw = dict(hostname=host, port=cred.get("port") or 22, username=cred["username"], timeout=15, allow_agent=False, look_for_keys=False)
    if cred["kind"] == "ssh_key": kw["pkey"] = _pkey(paramiko, cred["secret"])
    else: kw["password"] = cred["secret"]
    cl.connect(**kw)
    try:
        from .ssh_exec import exec_validated_ssh
        _, o, e = exec_validated_ssh(cl, cmd, timeout=timeout)
        out = o.read().decode(errors="replace"); err = e.read().decode(errors="replace")
        return o.channel.recv_exit_status(), out, err
    finally: cl.close()

def _my_ips():
    try: return set(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout.split())
    except Exception: return set()
def is_local(ip): return ip in ("127.0.0.1", "localhost", "::1") or ip in _my_ips()

def host_exec(job, a, cmd, cred=None, timeout=300):
    if is_local(a["ip"]):
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout); return p.returncode, p.stdout, p.stderr
    if not cred: raise RuntimeError("no SSH credential selected for this scan")
    return ssh_exec(a["ip"], cred, cmd, timeout)

KEY_TTL_S = 6 * 3600   # a decrypted key file older than this is a leftover (crash, kill) and is swept

def _sweep_tmp_keys(kd):
    """Remove leftover decrypted key files (also the old fixed-name k<id> files written by earlier versions)."""
    try:
        for n in os.listdir(kd):
            p = os.path.join(kd, n)
            if os.path.isfile(p) and time.time() - os.path.getmtime(p) > KEY_TTL_S: os.unlink(p)
    except OSError: pass

def _oscap_ssh_env(cred):
    """-> (env, command prefix, key file to delete or None). The decrypted key exists only in a 0600 file made with mkstemp in a 0700 directory;
    the caller removes it in a finally block."""
    kh = os.path.join(DATA_DIR, "known_hosts")
    opts = f"-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile={kh}"
    if cred["kind"] == "ssh_key":
        import tempfile
        kd = os.path.join(DATA_DIR, "tmp_keys"); os.makedirs(kd, mode=0o700, exist_ok=True); os.chmod(kd, 0o700); _sweep_tmp_keys(kd)
        fd, p = tempfile.mkstemp(prefix="k", dir=kd)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh: fh.write(cred["secret"].strip() + "\n")
        except Exception:
            try: os.unlink(p)
            except OSError: pass
            raise
        return {"SSH_ADDITIONAL_OPTIONS": opts + f" -i {p}"}, [], p
    return {"SSH_ADDITIONAL_OPTIONS": opts, "SSHPASS": cred["secret"]}, ["sshpass", "-e"], None

def oscap_cmd(job, a, cred, args, timeout):
    if is_local(a["ip"]): return job.run(["oscap"] + args, timeout=timeout)
    env, pre, keyfile = _oscap_ssh_env(cred)
    try:
        return job.run(pre + ["oscap-ssh"] + (["--sudo"] if cred.get("sudo") else []) + [f"{cred['username']}@{a['ip']}", str(cred.get("port") or 22)] + args, timeout=timeout, env=env)
    finally:
        if keyfile:
            try: os.unlink(keyfile)
            except OSError: pass

OSREL = "cat /etc/os-release 2>/dev/null; echo ---; (dpkg-query -W -f='${Package}\\t${Version}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null) | head -20000; echo ---; command -v oscap || true"
def parse_osrel(t): return dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', t, re.M))

def linux_inventory(job, a, cred):
    rc, out, err = host_exec(job, a, OSREL, cred)
    osr, pk, osc = (out.split("\n---\n") + ["", "", ""])[:3]
    info = parse_osrel(osr); pkgs = [l.split("\t", 1) for l in pk.splitlines() if "\t" in l]
    with conn() as c:
        c.execute("DELETE FROM asset_packages WHERE asset_id=? AND kind='pkg'", (a["id"],))
        c.executemany("INSERT OR REPLACE INTO asset_packages(asset_id,name,version,kind,last_seen) VALUES(?,?,?,?,?)", [(a["id"], n, v, "pkg", now()) for n, v in pkgs])
    if info.get("PRETTY_NAME"): ex("UPDATE assets SET os_version=? WHERE id=? AND (os_version IS NULL OR os_version='')", (info["PRETTY_NAME"], a["id"]))
    job.log(f"  {a['name']}: {info.get('PRETTY_NAME', '?')}, {len(pkgs)} packages, oscap={'yes' if osc.strip() else 'no'}")
    return info, bool(osc.strip())

def oval_url(info):
    i, v, code = info.get("ID", ""), info.get("VERSION_ID", ""), info.get("VERSION_CODENAME", "")
    if i == "ubuntu" and code: return f"https://security-metadata.canonical.com/oval/com.ubuntu.{code}.usn.oval.xml.bz2"
    if i == "debian" and code: return f"https://www.debian.org/security/oval/oval-definitions-{code}.xml.bz2"
    if i in ("rhel", "rocky", "almalinux", "centos", "ol") and v: return f"https://security.access.redhat.com/data/oval/v2/RHEL{v.split('.')[0]}/rhel-{v.split('.')[0]}.oval.xml.bz2"
    return None

def fetch_oval(url, job):
    import bz2
    d = os.path.join(DATA_DIR, "oval"); os.makedirs(d, exist_ok=True)
    path = os.path.join(d, os.path.basename(url)[:-4])
    if not os.path.exists(path) or time.time() - os.path.getmtime(path) > 86400:
        job.log(f"  downloading OVAL {url}")
        r = httpx.get(url, timeout=300, follow_redirects=True); r.raise_for_status(); open(path, "wb").write(bz2.decompress(r.content))
    return path

def parse_oval_results(path):
    # nosemgrep  (reviewed: stdlib expat rejects external entities and caps entity amplification; see docs/security/bandit-suppressions.md)
    root = content._strip_ns(_safe_xml_parse(path).getroot())
    res = root.find("results")
    true_ids = {d.get("definition_id") for d in (res.iter("definition") if res is not None else []) if d.get("result") == "true"}
    out = []
    defs = root.find("oval_definitions")
    for d in (defs.iter("definition") if defs is not None else []):
        if d.get("id") not in true_ids or d.get("class") not in ("vulnerability", "patch"): continue
        md = d.find("metadata"); title = (md.findtext("title") if md is not None else None) or d.get("id")
        cves = sorted({r.get("ref_id") for r in d.iter("reference") if (r.get("ref_id") or "").startswith("CVE-")} | set(re.findall(r"CVE-\d{4}-\d+", " ".join((x.text or "") for x in d.iter("cve")))))
        sev = (d.findtext(".//severity") or "").title()
        out.append(dict(id=d.get("id"), title=title, cves=cves, severity=sev if sev in ("Critical", "High", "Medium", "Low") else "Medium"))
    return out

def vuln_auth(job, a, cred):
    info, has_oscap = linux_inventory(job, a, cred)
    url = oval_url(info)
    if not url: job.log(f"  no OVAL feed known for {info.get('ID')} {info.get('VERSION_ID')}"); return False
    if not has_oscap:
        upsert_finding(a["id"], "config", "mmit", "oscap-missing", "OpenSCAP not installed — authenticated vulnerability & STIG scanning unavailable", "Low", job.id,
                       solution="apt install openscap-scanner  /  dnf install openscap-scanner"); return False
    oval = fetch_oval(url, job); res = os.path.join(job.dir, f"oval-{a['id']}.xml")
    rc, out, err = oscap_cmd(job, a, cred, ["oval", "eval", "--results", res, oval], 3600)
    if not os.path.exists(res): job.log(f"  OVAL eval failed rc={rc}: {(err or out)[-400:]}"); return False
    defs = parse_oval_results(res); n = 0
    for d in defs:
        for c in d["cves"] or [d["id"]]:
            cv = q("SELECT cvss, kev FROM cves WHERE cve_id=?", (c,), one=True) or {}
            sev = "Critical" if cv.get("kev") else (cvss_sev(cv["cvss"]) if cv.get("cvss") else d["severity"])
            ex("INSERT OR IGNORE INTO cves(cve_id,summary,severity,kev,source) VALUES(?,?,?,0,'oval')", (c, d["title"][:400], sev.upper()))
            ex("INSERT OR IGNORE INTO asset_cves(asset_id,cve_id,confidence) VALUES(?,?,'scanner')", (a["id"], c))
            ex("UPDATE asset_cves SET confidence='scanner' WHERE asset_id=? AND cve_id=?", (a["id"], c))
            upsert_finding(a["id"], "cve", "oval", c, (("🔥 KEV: " if cv.get("kev") else "") + f"{c}: {d['title']}")[:400], sev, job.id, cve=c, evidence=d["id"],
                           solution="Install the vendor security update for the affected package (Schedule patch).", remed="patch"); n += 1
    job.log(f"  OVAL {os.path.basename(oval)}: {len(defs)} vulnerable definitions → {n} CVE findings"); job.bump("findings", n)
    return True

WIN_INV = r"""$ErrorActionPreference='SilentlyContinue'
$os=Get-CimInstance Win32_OperatingSystem; "OS`t$($os.Caption) $($os.Version)"
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* | ?{$_.DisplayName} | %{ "SW`t$($_.DisplayName)`t$($_.DisplayVersion)" }
Get-HotFix | %{ "KB`t$($_.HotFixID)" }"""
def winrm_run(a, cred, ps):
    import winrm
    s = winrm.Session(f"https://{a['ip']}:{cred.get('port') or 5986}/wsman", auth=(cred["username"], cred["secret"]), transport="ntlm",
                      server_cert_validation="validate" if alerts.get_settings().get("winrm_verify") == "on" else "ignore")
    r = s.run_ps(ps); return r.status_code, r.std_out.decode(errors="replace"), r.std_err.decode(errors="replace")

WIN_CPE = {"google chrome": "cpe:2.3:a:google:chrome", "mozilla firefox": "cpe:2.3:a:mozilla:firefox", "7-zip": "cpe:2.3:a:7-zip:7-zip", "adobe acrobat": "cpe:2.3:a:adobe:acrobat_reader_dc",
           "notepad++": "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+", "putty": "cpe:2.3:a:putty:putty", "winscp": "cpe:2.3:a:winscp:winscp", "vlc media player": "cpe:2.3:a:videolan:vlc_media_player",
           "microsoft edge": "cpe:2.3:a:microsoft:edge_chromium", "zoom": "cpe:2.3:a:zoom:meetings", "wireshark": "cpe:2.3:a:wireshark:wireshark", "openssl": "cpe:2.3:a:openssl:openssl"}
def vuln_windows(job, a, cred):
    rc, out, err = winrm_run(a, cred, WIN_INV)
    sw = [l.split("\t") for l in out.splitlines() if l.startswith("SW\t")]; kbs = [l.split("\t")[1] for l in out.splitlines() if l.startswith("KB\t")]
    osl = next((l.split("\t", 1)[1] for l in out.splitlines() if l.startswith("OS\t")), "")
    with conn() as c:
        c.execute("DELETE FROM asset_packages WHERE asset_id=? AND kind IN ('sw','kb')", (a["id"],))
        c.executemany("INSERT OR REPLACE INTO asset_packages(asset_id,name,version,kind,last_seen) VALUES(?,?,?,?,?)",
                      [(a["id"], s[1], s[2] if len(s) > 2 else "", "sw", now()) for s in sw] + [(a["id"], k, "", "kb", now()) for k in kbs])
    if osl: ex("UPDATE assets SET os_version=? WHERE id=?", (osl, a["id"]))
    job.log(f"  {a['name']}: {osl}; {len(sw)} programs, {len(kbs)} hotfixes")
    for s in sw:
        name = s[1].lower(); ver = s[2] if len(s) > 2 else ""
        base = next((v for k, v in WIN_CPE.items() if name.startswith(k)), None)
        if base and ver:
            try: link_cves(job, a, nvd_for_cpe(f"{base}:{ver}"), "winrm-inventory", evidence=f"{s[1]} {ver}")
            except Exception as e: job.log(f"  NVD lookup {s[1]}: {type(e).__name__}")
    return True

# ---------------- compliance: OpenSCAP + SCAP Security Guide ----------------
def _maj(v): return (v or "").split(".")[0]
SSG_NAMES = {"ubuntu": lambda v: [f"ubuntu{v.replace('.', '')}"], "debian": lambda v: [f"debian{_maj(v)}"], "rhel": lambda v: [f"rhel{_maj(v)}"],
             "rocky": lambda v: [f"rl{_maj(v)}", f"rhel{_maj(v)}"], "almalinux": lambda v: [f"almalinux{_maj(v)}", f"rhel{_maj(v)}"],
             "ol": lambda v: [f"ol{_maj(v)}", f"rhel{_maj(v)}"], "centos": lambda v: [f"cs{_maj(v)}", f"centos{_maj(v)}", f"rhel{_maj(v)}"],
             "sles": lambda v: [f"sle{_maj(v)}"], "fedora": lambda v: ["fedora"], "amzn": lambda v: ["al2023"]}
CLONE_CPE = {"rocky": "cpe:/o:rocky:rocky:", "almalinux": "cpe:/o:almalinux:almalinux:", "ol": "cpe:/o:oracle:linux:", "centos": "cpe:/o:centos:centos:"}   # + major version
def _ssg_find(fn):
    for d in SSG_DIRS:
        if os.path.exists(os.path.join(d, fn)): return os.path.join(d, fn)
        if os.path.isdir(d):
            for sub in sorted(os.listdir(d), reverse=True):
                if os.path.exists(os.path.join(d, sub, fn)): return os.path.join(d, sub, fn)
    return None

def ssg_candidates(info):
    """Datastream basenames to try, best first: the distro's own SSG content, then the RHEL content of the same major for RHEL clones."""
    i = (info.get("ID") or "").lower(); like = (info.get("ID_LIKE") or "").lower().split(); v = info.get("VERSION_ID", "")
    f = SSG_NAMES.get(i)
    if f: return [f"ssg-{n}-ds.xml" for n in f(v)]
    if "rhel" in like or "centos" in like:
        return [f"ssg-rhel{_maj(v)}-ds.xml"] if _maj(v).isdigit() else []
    return []

def ssg_datastream(info):
    for fn in ssg_candidates(info):
        p = _ssg_find(fn)
        if p: return p
    return None

def _ds_platforms(ds):
    """CPE platform names the benchmark declares (e.g. cpe:/o:redhat:enterprise_linux:9)."""
    try:
        with open(ds, "rb") as f: head = f.read(4_000_000).decode("utf-8", "replace")
    except OSError: return set()
    return set(re.findall(r'<(?:[\w.-]+:)?platform\s+idref="(cpe:/[^"]+)"', head))

def clone_needs_relax(ds, info):
    """True when a RHEL clone is scanned with content whose benchmark platform does not list that clone (upstream RHEL datastreams
    only list RHEL, so every rule comes back notapplicable on Rocky). The Rocky-built rl9/rl10 content lists the Rocky CPE and needs nothing."""
    i = (info.get("ID") or "").lower(); v = _maj(info.get("VERSION_ID", ""))
    if i not in CLONE_CPE or not v.isdigit() or not os.path.basename(ds).startswith("ssg-rhel"): return False
    plats = _ds_platforms(ds)
    return bool(plats) and (CLONE_CPE[i] + v) not in plats and any(p.startswith("cpe:/o:redhat:enterprise_linux:") for p in plats)

def relax_clone_platform(ds, info):
    """Copy of a RHEL datastream with the benchmark-level RHEL platform restriction removed, cached under DATA_DIR/ssg/clone.
    Rule-level applicability (packages, kernel, mounts ...) is untouched. Returns the copy path, or ds unchanged if nothing to relax."""
    if not clone_needs_relax(ds, info): return ds
    d = os.path.join(DATA_DIR, "ssg", "clone"); os.makedirs(d, exist_ok=True)
    out = os.path.join(d, os.path.basename(ds)[:-7] + f"-{(info.get('ID') or '').lower()}{_maj(info.get('VERSION_ID', ''))}-ds.xml")
    if os.path.exists(out) and os.path.getmtime(out) >= os.path.getmtime(ds): return out
    with open(ds, encoding="utf-8") as f: txt = f.read()
    new, n = re.subn(r'<(?:[\w.-]+:)?platform\s+idref="cpe:/o:redhat:enterprise_linux:[\d.]+"\s*/>', "", txt, count=1)
    if not n: return ds
    tmp = out + ".tmp"; open(tmp, "w", encoding="utf-8").write(new); os.replace(tmp, out); return out

def mostly_not_applicable(results, threshold=0.9):
    """(flag, notapplicable, selected). Flag when >= threshold of the selected rules are notapplicable: wrong content/platform, not a real result."""
    sel = [r for _, r, _ in results if r != "notselected"]
    na = sum(1 for r in sel if r == "notapplicable")
    return (len(sel) > 0 and na / len(sel) >= threshold), na, len(sel)

def ssg_profiles(ds):
    out = subprocess.run(["oscap", "info", "--profiles", ds], capture_output=True, text=True, timeout=180).stdout
    return [tuple(l.split(":", 1)) for l in out.splitlines() if ":" in l]

def pick_profile(ds, want=None):
    profs = ssg_profiles(ds)
    if want:
        for pid, t in profs:
            if pid.endswith(want) or want in pid: return pid, t
    for pref in ("_stig", "cis_level1_server", "cis_server_l1", "_cis", "standard"):
        for pid, t in profs:
            if pid.endswith(pref) and "gui" not in pid: return pid, t
    return profs[0] if profs else (None, None)

_BENCH = {}
def ssg_rules(ds):
    """rule id -> title, severity, DISA STIG ids, CCIs, NIST refs, fix text (cached per datastream)."""
    if ds in _BENCH: return _BENCH[ds]
    # nosemgrep  (reviewed: stdlib expat rejects external entities and caps entity amplification; see docs/security/bandit-suppressions.md)
    root = content._strip_ns(_safe_xml_parse(ds).getroot()); rules = {}
    for r in root.iter("Rule"):
        refs = r.findall("reference")
        stig = sorted({x.text.strip() for x in refs if x.text and re.match(r"^[A-Z]{2,8}-\d{2}-\d{6}$", x.text.strip())})
        stig_v = sorted({x.text.strip() for x in refs if x.text and re.match(r"^V-\d+$", x.text.strip())})   # DISA vuln IDs: current SSG content carries these instead of RHEL-09-... STIG ids
        nist = sorted({n.strip() for x in refs if x.text and "800-53" in (x.get("href") or "") for n in x.text.split(",")})
        ccis = sorted({c.strip() for x in refs if x.text and "cci" in (x.get("href") or "").lower() for c in x.text.split(",")} | {i.text for i in r.findall("ident") if (i.text or "").startswith("CCI-")})
        rules[r.get("id")] = dict(title=(r.findtext("title") or "").strip(), stig=stig, stig_v=stig_v, ccis=[c for c in ccis if c.startswith("CCI-")], nist=",".join(nist)[:300],
                                  fix=re.sub(r"<[^>]+>", "", r.findtext("description") or "")[:1500])
    _BENCH[ds] = rules; return rules

def parse_xccdf_results(path):
    # nosemgrep  (reviewed: stdlib expat rejects external entities and caps entity amplification; see docs/security/bandit-suppressions.md)
    root = content._strip_ns(_safe_xml_parse(path).getroot())
    tr = next(root.iter("TestResult"), None)
    if tr is None: return []
    return [(r.get("idref"), r.findtext("result"), r.get("severity")) for r in tr.findall("rule-result")]

def parse_xccdf_score(path):
    """OpenSCAP's own benchmark score (XCCDF default scoring model: rule weights, notchecked/notselected excluded) from the TestResult, or None."""
    # nosemgrep  (reviewed: stdlib expat rejects external entities and caps entity amplification; see docs/security/bandit-suppressions.md)
    tr = next(content._strip_ns(_safe_xml_parse(path).getroot()).iter("TestResult"), None)
    if tr is None: return None
    scores = tr.findall("score"); sc = next((x for x in scores if "default" in (x.get("system") or "")), scores[0] if scores else None)
    try: return round(float(sc.text), 2) if sc is not None and sc.text else None
    except ValueError: return None

XCCDF_SEV = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
def xccdf_sev(sev):
    """XCCDF severity -> MMIT label. A rule with no/unknown severity keeps its own 'Unknown' label (it used to be forced to Medium, which hid that nobody rated it)."""
    return XCCDF_SEV.get((sev or "").lower(), "Unknown")

def compliance_linux(job, a, cred):
    """OpenSCAP compliance for a Linux host. One job may scan several profiles (job.opts 'profiles': STIG + CIS L1 ...); each profile keeps its own
    result row (linux_scans), the checklists/findings are filled per profile, and the evidence plans / FIPS check run once for the union."""
    rc, out, err = host_exec(job, a, "cat /etc/os-release; echo ---; command -v oscap || true", cred)
    osr, osc = (out.split("\n---\n") + [""])[:2]; info = parse_osrel(osr)
    if not osc.strip():
        upsert_finding(a["id"], "config", "mmit", "oscap-missing", "OpenSCAP not installed on target — install openscap-scanner for STIG/CIS scans", "Low", job.id); return False
    ds = ssg_datastream(info)
    if not ds: job.log(f"  no SCAP Security Guide content for {info.get('PRETTY_NAME')} — Compliance → Content library → Update SSG"); return False
    ds_eval = relax_clone_platform(ds, info)
    if ds_eval != ds: job.log(f"  {info.get('PRETTY_NAME')}: {os.path.basename(ds)} only lists the RHEL platform — using a copy without the benchmark platform restriction so the clone is evaluated")
    sce = linux_evidence.sce_state(lambda c: host_exec(job, a, c, cred, 60))
    picked = []
    for want in linux_scans.wanted_profiles(job.opts):
        pid, ptitle = pick_profile(ds, want)
        if not pid: job.log(f"  no SSG profile matches '{want}' in {os.path.basename(ds)}"); continue
        if pid not in [p for p, _ in picked]: picked.append((pid, ptitle))
    if not picked: return False
    rules = ssg_rules(ds); runs = []
    for pid, ptitle in picked:
        r = _linux_profile_scan(job, a, cred, info, ds, ds_eval, rules, pid, ptitle)
        if r: runs.append(r)
    if not runs: return False
    nc = {}
    for r in runs:
        for k, v in r["nc"].items(): nc.setdefault(k, v)
    if sce == "missing":   # SCE script checks (crypto policy, SSH key passphrases, ...) silently come back notchecked without the engine plugin
        w = f"openscap-engine-sce is not installed on the target: {len(nc)} rule(s) came back notchecked (SCE script checks cannot run)"; job.log("  WARNING " + w)
        upsert_finding(a["id"], "config", "oscap", "oscap-sce-missing", w, "Low", job.id, solution="Install the engine on the target (dnf install openscap-engine-sce) and scan again; MMIT's Linux evidence plans cover those rules in the meantime.")
    runner = lambda c: host_exec(job, a, c, cred, 120); ev = {}; done = set()
    for r in runs:   # a rule notchecked in several profiles is collected once; the verdict is mirrored into the other profiles' checklist
        todo = {k: v for k, v in r["nc"].items() if k not in done}
        if todo:
            for k, n in linux_evidence.run_scan(job, a, cred, todo, runner, r["fid"]).items(): ev[k] = ev.get(k, 0) + n
        for k in r["nc"]:
            if k in done: linux_evidence.mirror_result(a["id"], job.id, k, r["fid"])
        done |= set(todo)
    fips_v, fips_why = linux_evidence.run_fips(job, a, cred, runner, runs[0]["fid"], rules)   # LS-04: every Linux compliance scan, whatever the profile
    p0 = runs[0]; summary = p0["summary"] + (f"; {len(nc)} notchecked → evidence: " + ", ".join(f"{n} {k}" for k, n in sorted(ev.items())) if ev else "")
    if len(runs) > 1: summary += "; other profiles: " + ", ".join(f"{r['ptitle']} {r['passed']} pass / {r['failed']} fail" for r in runs[1:])
    summary += ("; openscap-engine-sce missing" if sce == "missing" else "") + f"; FIPS {'ON' if fips_v == 'pass' else 'OFF' if fips_v == 'fail' else 'unknown'}"
    ex("INSERT OR REPLACE INTO asset_scan(asset_id,last_scan,last_job,os,profile,report,score,summary) VALUES(?,?,?,?,?,?,?,?)",
       (a["id"], now(), job.id, info.get("PRETTY_NAME"), ", ".join(r["ptitle"] for r in runs), p0["rep"], p0["sc"], summary))
    job.bump("findings", sum(r["nf"] for r in runs)); return True

def _linux_profile_scan(job, a, cred, info, ds, ds_eval, rules, pid, ptitle):
    """Evaluate one SSG profile on the host and file its results (checklist rows, findings, DISA STIG rows, per-profile result row). Returns a summary dict or None."""
    short = pid.split("_profile_")[-1]
    job.log(f"  {a['name']}: {info.get('PRETTY_NAME')} → {os.path.basename(ds)} profile '{ptitle}'")
    res = os.path.join(job.dir, f"xccdf-{a['id']}-{short}.xml"); rep = os.path.join(job.dir, f"report-{a['id']}-{short}.html")
    rc, out, err = oscap_cmd(job, a, cred, ["xccdf", "eval", "--profile", pid, "--results", res, "--report", rep, ds_eval], 7200)
    if not os.path.exists(res): job.log(f"  oscap failed rc={rc}: {(err or out)[-500:]}"); return None
    results = parse_xccdf_results(res)
    fix = os.path.join(job.dir, f"fix-{a['id']}-{short}.yml")   # Ansible remediation for the FAILED rules only
    subprocess.run(["oscap", "xccdf", "generate", "fix", "--fix-type", "ansible", "--output", fix, "--result-id", "", res], capture_output=True, timeout=900)
    if not (os.path.exists(fix) and os.path.getsize(fix) > 50):
        # nosemgrep  (reviewed: stdlib expat rejects external entities and caps entity amplification; see docs/security/bandit-suppressions.md)
        tr = next(content._strip_ns(_safe_xml_parse(res).getroot()).iter("TestResult"), None)
        if tr is not None: subprocess.run(["oscap", "xccdf", "generate", "fix", "--fix-type", "ansible", "--output", fix, "--result-id", tr.get("id"), res], capture_output=True, timeout=900)
    has_fix = os.path.exists(fix) and os.path.getsize(fix) > 50
    sh = os.path.join(job.dir, f"fix-{a['id']}-{short}.sh")   # bash flavour; both are split per rule below (LS-03) - the whole-scan files are kept only as scan artifacts
    subprocess.run(["oscap", "xccdf", "generate", "fix", "--fix-type", "bash", "--output", sh, "--result-id", "", res], capture_output=True, timeout=900)
    rd = lambda p: open(p, errors="replace").read() if os.path.exists(p) else ""
    perfix = linux_remediation.store_scan(a["id"], job.id, [rid.split("_rule_")[-1] for rid, r, _ in results if r == "fail"], rd(fix) if has_fix else "", rd(sh))
    fixes = {k: linux_remediation.fix_text(linux_remediation.fix_for(a["id"], k), ptitle) for k in perfix}   # LS-09: real fix text for the failed rules
    is_cis = "cis" in pid.lower()
    frows = [dict(ctrl_id=rid.split("_rule_")[-1], vuln_id=",".join(rules.get(rid, {}).get("stig", [])), rule_id=rid, title=rules.get(rid, {}).get("title", rid), severity=xccdf_sev(sev),
                  check_text="Automated by OpenSCAP", fix_text=rules.get(rid, {}).get("fix", ""), discussion="", ccis=",".join(rules.get(rid, {}).get("ccis", [])),
                  nist=rules.get(rid, {}).get("nist", ""), automated="oscap") for rid, r, sev in results if r != "notselected"]
    fid, _ = content.save_framework(f"{'cis' if is_cis else 'ssg'}:{os.path.basename(ds)[4:-7]}:{short}", f"SSG: {ptitle}", os.path.basename(ds), "cis" if is_cis else "ssg", frows,
                                    "SCAP Security Guide (ComplianceAsCode)", license_note="Open-source SCAP Security Guide CIS-aligned profile — not CIS-licensed Benchmark content." if is_cis else None)
    ex("INSERT OR IGNORE INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (a["id"], fid))
    stmap = {"pass": "NotAFinding", "fail": "Open", "notapplicable": "Not_Applicable", "fixed": "NotAFinding"}
    pks = {r["ctrl_id"]: r["id"] for r in q("SELECT id, ctrl_id FROM fw_controls WHERE framework_id=?", (fid,))}
    stig_res, nf = [], 0
    for rid, r, sev in results:
        st = stmap.get(r)
        if not st: continue
        k = rid.split("_rule_")[-1]; inf = rules.get(rid, {})
        if k in pks: content.set_status(a["id"], pks[k], st, "oscap", "auto", details=f"oscap: {r} ({ptitle}) job #{job.id}")
        ids = inf.get("stig") or inf.get("stig_v") or []
        for s in ids: stig_res.append(dict(ctrl_id=s, **({} if inf.get("stig") else {"vuln_id": s}), status=st, details=f"SSG rule {k}: {r}", fw_kind="stig"))
        if r == "fail":
            refs = ",".join(ids)
            upsert_finding(a["id"], "compliance", "oscap", k, inf.get("title", rid) + (f" [{refs}]" if refs else ""), xccdf_sev(sev), job.id,
                           solution=(fixes.get(k) or (linux_remediation.NO_FIX + "\n\n" + inf.get("fix", "")))[:4000], evidence=f"{ptitle}; NIST {inf.get('nist', '')}", remed=perfix.get(k)); nf += 1
    n_stig = content.auto_fill(a["id"], stig_res, "oscap")
    nc = {rid.split("_rule_")[-1]: (rules.get(rid, {}).get("title", rid), xccdf_sev(sev), rules.get(rid, {}).get("stig") or rules.get(rid, {}).get("stig_v") or [])
          for rid, r, sev in results if r == "notchecked"}
    passed = sum(1 for _, r, _ in results if r == "pass"); failed = sum(1 for _, r, _ in results if r == "fail")
    sc = round(100 * passed / (passed + failed)) if passed + failed else None
    bad, na, nsel = mostly_not_applicable(results); summary = f"{passed} pass / {failed} fail; {n_stig} DISA STIG checklist rows auto-filled"
    if bad:   # wrong content / platform: never present this as a clean 0 pass / 0 fail result
        sc = None; warn = f"SCAN NOT VALID: {na} of {nsel} selected rules are not applicable ({os.path.basename(ds)} on {info.get('PRETTY_NAME') or 'this host'}) — wrong SCAP content or platform, results cannot be trusted"
        summary = warn + "; " + summary; job.log("  WARNING " + warn)
        upsert_finding(a["id"], "compliance", "oscap", "scap-not-applicable", warn, "High", job.id,
                       solution="Install the SCAP Security Guide content built for this distribution (e.g. the Rocky Linux scap-security-guide package provides ssg-rl9/ssg-rl10) or upload it under Compliance → Content library, then scan again.")
    bench = parse_xccdf_score(res)   # LS-08: OpenSCAP weighted benchmark score, shown next to the MMIT score
    linux_scans.store_artifacts(a["id"], job.id, pid, ds, {"xccdf": res, "html": rep})   # LS-07: results XML + HTML report kept per scan with SHA-256
    linux_scans.record(a["id"], job.id, pid, ptitle, os.path.basename(ds), passed, failed, len(nc), sc, [rid.split("_rule_")[-1] for rid, r, _ in results if r == "fail"], summary, linux_scans.ssg_meta(ds), bench)
    job.log(f"  oscap {ptitle}: {passed} pass, {failed} fail (score {sc}%), {n_stig} DISA STIG rows auto-filled, Ansible remediation {'generated' if has_fix else 'n/a'}")
    return dict(pid=pid, ptitle=ptitle, fid=fid, rep=rep, sc=sc, passed=passed, failed=failed, nc=nc, nf=nf, summary=summary)

# ---------------- compliance: Windows via WinRM ----------------
WIN_CHECKS = [  # id, title, PowerShell -> $true when compliant, DISA STIG rule-title regex, severity
 ("WN-SMB1", "SMBv1 disabled", "(Get-SmbServerConfiguration).EnableSMB1Protocol -eq $false", r"SMBv1|SMB v1", "High"),
 ("WN-FIPS", "FIPS algorithm policy enabled", "(Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy).Enabled -eq 1", r"FIPS-compliant algorithms", "Medium"),
 ("WN-FW", "Windows Firewall on for all profiles", "-not (Get-NetFirewallProfile | ?{-not $_.Enabled})", r"firewall.*(enabled|on)\b", "Medium"),
 ("WN-RDPNLA", "RDP requires Network Level Authentication", "(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp').UserAuthentication -eq 1", r"Remote Desktop.*(Network Level|secure RPC)", "Medium"),
 ("WN-GUEST", "Guest account disabled", "-not (Get-LocalUser Guest).Enabled", r"built-in guest account must be disabled", "Medium"),
 ("WN-LMHASH", "LAN Manager hash not stored", "(Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa).NoLMHash -eq 1", r"LAN Manager hash", "High"),
 ("WN-LMAUTH", "NTLMv2 only (LmCompatibilityLevel 5)", "(Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa).LmCompatibilityLevel -eq 5", r"LanMan authentication level", "High"),
 ("WN-PWLEN", "Minimum password length >= 14", "[int]((net accounts | sls 'Minimum password length').ToString().Split(':')[1].Trim()) -ge 14", r"minimum password length", "Medium"),
 ("WN-AUTORUN", "AutoRun disabled for all drives", "(Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer).NoDriveTypeAutoRun -eq 255", r"AutoRun|Autoplay", "High"),
 ("WN-WDIGEST", "WDigest does not store cleartext passwords", "(Get-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest -EA 0).UseLogonCredential -ne 1", r"WDigest", "Medium"),
 ("WN-DEFENDER", "Defender real-time protection on", "(Get-MpComputerStatus).RealTimeProtectionEnabled", r"antivirus|anti-virus|malicious code", "High"),
]
def compliance_windows(job, a, cred):
    ps = "$ErrorActionPreference='SilentlyContinue'\n" + "\n".join(f"try {{ $r = [bool]({c}) }} catch {{ $r = 'ERR' }}; \"{i}`t$r\"" for i, _, c, _, _ in WIN_CHECKS)
    rc, out, err = winrm_run(a, cred, ps)
    got = dict(l.split("\t", 1) for l in out.splitlines() if "\t" in l); res = []
    for i, t, _, rx, sev in WIN_CHECKS:
        v = got.get(i)
        if v not in ("True", "False"): continue
        st = "NotAFinding" if v == "True" else "Open"; res.append(dict(title_rx=rx, not_kind="cis", status=st, details=f"MMIT WinRM check {i}: {t} = {v}"))
        if i in CIS_RX: res.append(dict(title_rx=CIS_RX[i], fw_kind="cis", status=st, details=f"MMIT WinRM check {i}: {t} = {v}"))
        if st == "Open": upsert_finding(a["id"], "compliance", "winrm-check", i, t, sev, job.id, solution="Set via GPO (see the matching DISA STIG rule on the checklist).")
    if got.get("WN-FIPS") in ("True", "False"): res.append(dict(ctrl_id="FIPS-01", status="NotAFinding" if got["WN-FIPS"] == "True" else "Open", details="FipsAlgorithmPolicy"))
    n = content.auto_fill(a["id"], res, "winrm"); job.log(f"  {a['name']}: {len(res)} Windows checks, {n} checklist rows filled")
    return True

# ---------------- compliance: network devices (running config -> rules mapped to DISA STIG rule titles) ----------------
def _F5B(name):
    """Regex prefix: inside top-level tmsh block `name {` ... `}` at any depth, up to the setting. tmsh prints top-level
    blocks at column 0 and every inner line indented, so the block is the run of indented lines after the header."""
    return r"^" + re.escape(name) + r" \{\n(?:[ \t][^\n]*\n)*?[ \t]+"

def _XB(tag):
    """Regex prefix: inside XML element <tag>...</tag> (pfSense config.xml), not crossing its end tag."""
    return r"<" + tag + r">(?:(?!</" + tag + r">).)*?"

NET_RULES = {  # vendor: (id, title, CAT, must_regex, must_not_regex, STIG rule-title regex, FIPS control)
 "paloalto": [
  ("PAN-01", "Telnet disabled on management interface", "CAT I", None, r"<disable-telnet>no</disable-telnet>", r"nonsecure|unencrypted|telnet", None),
  ("PAN-02", "HTTP (cleartext) disabled on management interface", "CAT I", None, r"<disable-http>no</disable-http>", r"\bHTTP\b|nonsecure", None),
  ("PAN-03", "Login banner configured", "CAT II", r"<login-banner>\s*\S", None, r"Standard Mandatory Do[DW] Notice", None),
  ("PAN-04", "Idle timeout <= 10 minutes", "CAT II", r"<idle-timeout>([1-9]|10)</idle-timeout>", None, r"inactivity|idle", None),
  ("PAN-05", "Syslog server configured", "CAT II", r"<syslog>.*?<server>", None, r"syslog|central audit", None),
  ("PAN-06", "Primary and secondary NTP servers configured", "CAT II", r"<primary-ntp-server>\s*<ntp-server-address>\s*[^<\s][^<]*</ntp-server-address>[\s\S]*?<secondary-ntp-server>\s*<ntp-server-address>\s*[^<\s][^<]*</ntp-server-address>", None, r"\bNTP\b|authoritative time|synchroniz", None),
  ("PAN-07", "SNMP v2c communities not used", "CAT I", None, r"<v2c>", r"\bSNMP\b", "FIPS-05"),
  ("PAN-08", "Password complexity enabled", "CAT II", r"<password-complexity>\s*<enabled>yes", None, r"password.*(complex|uppercase|lowercase|numeric|special)", None),
  ("PAN-09", "FIPS-CC mode", "CAT I", r"fips-mode|<fips>|cc-mode|<operational-mode>\s*(?:fips-cc|fips|cc)\s*</operational-mode>|(?m:^\s*operational-mode:\s*(?:fips-cc|fips|cc)\b)", None, r"\bFIPS\b", "FIPS-01"),
  ("PAN-10", "Permitted IPs restrict management access", "CAT II", r"<permitted-ip>", None, r"(restrict|limit).*(management|administrative).*(address|IP)", None)],
 "fortinet": [
  ("FGT-01", "Telnet/HTTP not allowed on interfaces", "CAT I", None, r"set allowaccess[^\n]*\b(telnet|http)\b(?!s)", r"nonsecure|unencrypted|telnet", None),
  ("FGT-02", "Pre-login banner enabled", "CAT II", r"set pre-login-banner enable", None, r"Standard Mandatory Do[DW] Notice", None),
  ("FGT-03", "Admin idle timeout <= 10", "CAT II", r"set admintimeout ([1-9]|10)\b", None, r"inactivity|idle", None),
  ("FGT-04", "Remote syslog enabled", "CAT II", r"config log syslogd setting\s+set status enable", None, r"syslog|central", None),
  ("FGT-05", "NTP sync enabled", "CAT II", r"set ntpsync enable", None, r"\bNTP\b|authoritative time", None),
  ("FGT-06", "Strong crypto enabled", "CAT I", r"set strong-crypto enable", None, r"\bFIPS\b|cryptographic", "FIPS-03"),
  ("FGT-07", "FIPS-CC mode enabled", "CAT I", r"set fips-cc enable|set fips-ciphers enable|config system fips-cc\s*\n\s*set status enable", None, r"\bFIPS\b", "FIPS-01"),
  ("FGT-08", "Admin lockout threshold <= 3 and duration >= 900 seconds", "CAT II", r"(?=[\s\S]*set admin-lockout-threshold [1-3]\b)(?=[\s\S]*set admin-lockout-duration (?:9\d\d|[1-9]\d{3,})\b)", None, r"consecutive invalid logon", None),
  ("FGT-09", "SNMP v1/v2c communities not configured", "CAT I", None, r"config system snmp community\s+edit", r"\bSNMP\b", "FIPS-05")],
 "cisco": [
  ("IOS-01", "Telnet not allowed on VTY lines", "CAT I", None, r"transport input (telnet|all)", r"nonsecure|telnet", None),
  ("IOS-02", "SSH version 2", "CAT II", r"ip ssh version 2", None, r"\bSSH\b", "FIPS-02"),
  ("IOS-03", "Login banner configured", "CAT II", r"banner (login|motd)", None, r"Standard Mandatory Do[DW] Notice", None),
  ("IOS-04", "Exec timeout <= 5 minutes", "CAT II", r"(?m)^[ \t]*exec-timeout (?:[1-5](?:[ \t]+\d+)?[ \t]*$|0[ \t]+[1-9]\d*)", None, r"inactivity|idle", None),
  ("IOS-05", "Logging to syslog host", "CAT II", r"logging (host )?\d+\.\d+\.\d+\.\d+", None, r"syslog|central", None),
  ("IOS-06", "NTP servers configured", "CAT II", r"ntp server", None, r"\bNTP\b|authoritative time", None),
  ("IOS-07", "HTTP server disabled", "CAT I", None, r"^ip http server", r"\bHTTP\b", None),
  ("IOS-08", "No cleartext enable/user passwords", "CAT I", None, r"^enable password|username \S+ password 0", r"password.*(encrypt|cryptographically)", None),
  ("IOS-09", "SNMP community strings not configured (use v3)", "CAT I", None, r"^snmp-server community", r"\bSNMP\b", "FIPS-05"),
  ("IOS-10", "AAA new-model enabled", "CAT II", r"^aaa new-model", None, r"authentication server", None),
  ("IOS-11", "Small servers / finger disabled", "CAT III", None, r"service (tcp|udp)-small-servers|^ip finger", r"unnecessary|nonessential", None)],
 # F5 BIG-IP (TMOS). Evaluated against `show running-config recursive` plus `list <component> all-properties` for the
 # components below (MMIT appends those so defaults that running-config omits are visible). _F5B(x) = inside block x.
 "ftd": [   # flattened FDM REST export (app/p4/ftd.py): "section[i].path = value"
  ("FTD-01", "NTP time synchronization enabled", "CAT II", r"^ntp\[\d+\]\.enabled = true$", None, r"\bNTP\b|authoritative time", None),
  ("FTD-02", "Remote syslog server configured", "CAT II", r"^logsettings\[\d+\]\.syslogServerLogFilter\.dataLogging\.syslogServers\[0\]\.", None, r"syslog|central", None),
  ("FTD-03", "HTTPS management access restricted (not any)", "CAT II", r"^httpaccess\[\d+\]\.networkObjects\[0\]\.name = ", r"^httpaccess\[\d+\]\.networkObjects\[\d+\]\.name = any(-ipv[46])?$", r"permitted|restrict.*(management|access)", None),
  ("FTD-04", "SSH management access restricted (not any)", "CAT II", r"^sshaccess\[\d+\]\.networkObjects\[0\]\.name = ", r"^sshaccess\[\d+\]\.networkObjects\[\d+\]\.name = any(-ipv[46])?$", r"permitted|restrict.*(management|access)", None),
  ("FTD-05", "SNMP v1/v2c community not configured", "CAT I", None, r"^snmp\[\d+\]\.community = (?!null$)\S", r"SNMP.*(v3|community)", None),
  ("FTD-06", "Time zone configured", "CAT III", r"^timezone\[\d+\]\.timeZoneObject\.", None, r"time ?zone", None),
  ("FTD-07", "Hostname changed from the default", "CAT III", r"^hostname\[0\]\.hostname = \S", r"^hostname\[0\]\.hostname = firepower$", None, None),
  ("FTD-08", "Access policy default action blocks", "CAT I", r"^accesspolicy\[0\]\.defaultAction\.action = (DENY|BLOCK)$", None, r"deny.*by default|default.*deny", None),
  ("FTD-09", "Access rules log connections", "CAT II", None, r"^accesspolicy\[\d+\]\.rule\[\d+\]\.eventLogAction = LOG_NONE$", r"log", None),
 ],
 # VyOS: `show configuration commands` (set lines). Defaults are not printed, so checks look for explicit settings.
 "vyos": [
  ("VYOS-01", "Telnet service not enabled", "CAT I", None, r"^set service telnet\b", r"nonsecure|unencrypted|telnet", None),
  ("VYOS-02", "Login banner configured", "CAT II", r"^set system login banner (pre|post)-login \S", None, r"Standard Mandatory Do[DW] Notice", None),
  ("VYOS-03", "Remote syslog server configured", "CAT II", r"^set system syslog (host|remote) \S", None, r"syslog|central", None),
  ("VYOS-04", "NTP servers configured", "CAT II", r"^set service ntp server \S", None, r"\bNTP\b|authoritative time", None),
  ("VYOS-05", "SNMP v1/v2c communities not configured", "CAT I", None, r"^set service snmp community \S", r"\bSNMP\b", "FIPS-05"),
  ("VYOS-06", "SSH bound to a management address (listen-address)", "CAT II", r"^set service ssh listen-address \S", None, r"(restrict|limit).*(management|administrative)", None),
  ("VYOS-07", "SSH password authentication disabled (keys only)", "CAT II", r"^set service ssh disable-password-authentication", None, r"PKI-based|public key|multifactor", None),
  ("VYOS-08", "Default 'vyos' account removed", "CAT I", None, r"^set system login user '?vyos'? ", r"default (account|password)", None),
  ("VYOS-09", "Firewall input filter default action drop", "CAT I", r"^set firewall ipv4 input filter default-action '?(drop|reject)", None, r"deny.*by default|default.*deny", None),
  ("VYOS-10", "Host name changed from the default", "CAT III", r"^set system host-name \S", r"^set system host-name '?vyos'?$", None, None)],
 # MikroTik RouterOS: `/export terse` + `<menu> export verbose terse` for service/ssh/user/ntp/snmp/mac-server/... (defaults visible).
 "mikrotik": [
  ("ROS-01", "Telnet service disabled", "CAT I", None, r"^/ip service set telnet [^\n]*disabled=no", r"nonsecure|unencrypted|telnet", None),
  ("ROS-02", "FTP service disabled", "CAT I", None, r"^/ip service set ftp [^\n]*disabled=no", r"nonsecure|unencrypted|\bFTP\b", None),
  ("ROS-03", "HTTP (www, cleartext) service disabled", "CAT I", None, r"^/ip service set www [^\n]*disabled=no", r"\bHTTP\b|nonsecure", None),
  ("ROS-04", "Cleartext API (8728) disabled", "CAT II", None, r"^/ip service set api [^\n]*disabled=no", r"nonsecure|unencrypted", None),
  ("ROS-05", "Enabled management services restricted (available-from)", "CAT II", None, r'^/ip service set (ssh|winbox|www-ssl|api-ssl|reverse-proxy) available-from=""[^\n]*disabled=no', r"(restrict|limit).*(management|administrative).*(address|IP)", None),
  ("ROS-06", "MAC server / MAC-Winbox not on all interfaces", "CAT II", None, r"^/tool mac-server (mac-winbox )?set allowed-interface-list=all\b", r"unnecessary|nonessential", None),
  ("ROS-07", "Neighbor discovery not on all interfaces", "CAT III", None, r"^/ip neighbor discovery-settings set [^\n]*discover-interface-list=all\b", r"unnecessary|nonessential", None),
  ("ROS-08", "Bandwidth-test server disabled", "CAT III", None, r"^/tool bandwidth-server set [^\n]*enabled=yes", r"unnecessary|nonessential", None),
  ("ROS-09", "NTP client enabled with servers", "CAT II", r'^/system ntp client set [^\n]*enabled=yes[^\n]*servers=(?!"")\S', None, r"\bNTP\b|authoritative time", None),
  ("ROS-10", "Remote syslog action configured", "CAT II", r"^/system logging action set [^\n]*remote=(?!0\.0\.0\.0\b)\d[^\n]*target=remote", None, r"syslog|central", None),
  ("ROS-11", "SNMP service disabled", "CAT I", None, r"^/snmp set [^\n]*enabled=yes", r"\bSNMP\b", "FIPS-05"),
  ("ROS-12", "Default 'admin' user removed or renamed", "CAT II", None, r"^/user add [^\n]*name=admin\b", r"default (account|password)", None),
  ("ROS-13", "Login banner (system note at login)", "CAT II", r'^/system note set note=("[^"]+"|[^"\s]+) [^\n]*show-at-login=yes', None, r"Standard Mandatory Do[DW] Notice", None),
  ("ROS-14", "SSH strong crypto enabled", "CAT II", r"^/ip ssh set [^\n]*strong-crypto=yes", None, r"\bSSH\b|cryptographic", "FIPS-02"),
  ("ROS-15", "Minimum password length >= 15", "CAT II", r"^/user settings set [^\n]*minimum-password-length=(1[5-9]|[2-9]\d)\b", None, r"minimum.*length|15.character", None),
  ("ROS-16", "Input chain has a drop rule", "CAT I", r"^/ip firewall filter add (?![^\n]*disabled=yes)[^\n]*action=drop[^\n]*chain=input", None, r"deny.*by default|default.*deny", None)],
 # pfSense: /conf/config.xml. Checkbox options are stored as present/absent elements.
 "pfsense": [
  ("PFS-01", "WebGUI uses HTTPS", "CAT I", _XB("webgui") + r"<protocol>https</protocol>", None, r"\bHTTP\b|nonsecure|unencrypted", None),
  ("PFS-02", "SSH key-only authentication", "CAT II", _XB("ssh") + r"<sshdkeyonly>(enabled|both)</sshdkeyonly>", None, r"PKI-based|public key|multifactor", None),
  ("PFS-03", "Remote syslog server configured", "CAT II", _XB("syslog") + r"<remoteserver>[^<\s]", None, r"syslog|central", None),
  ("PFS-04", "NTP time servers configured", "CAT II", r"<timeservers>[^<\s]", None, r"\bNTP\b|authoritative time", None),
  ("PFS-05", "SNMP daemon (v1/v2c) disabled", "CAT I", None, _XB("snmpd") + r"<enable\b", r"\bSNMP\b", "FIPS-05"),
  ("PFS-06", "WebGUI session timeout <= 10 minutes", "CAT II", r"<session_timeout>([1-9]|10)</session_timeout>", None, r"inactivity|idle", None),
  ("PFS-07", "DNS rebinding check enabled", "CAT II", None, r"<nodnsrebindcheck\b", r"rebind|web.*(attack|protect)", None),
  ("PFS-08", "HTTP_REFERER enforcement enabled", "CAT II", None, r"<nohttpreferercheck\b", r"cross-site|referer", None),
  ("PFS-09", "WebGUI login autocomplete disabled", "CAT III", None, r"<loginautocomplete\b", r"cache|autocomplete", None),
  ("PFS-10", "Built-in 'admin' account disabled", "CAT II", r"<user>\s*<name>admin</name>(?:(?!</user>).)*?<disabled\b", None, r"default (account|password)", None)],
 "f5": [
  ("F5-01", "GUI login banner configured", "CAT II", _F5B("sys global-settings") + r"gui-security-banner-text \"?\S", _F5B("sys global-settings") + r"gui-security-banner disabled", r"Standard Mandatory Do[DW] Notice", None),
  ("F5-02", "SSH login banner configured", "CAT II", _F5B("sys sshd") + r"banner enabled", None, r"Standard Mandatory Do[DW] Notice", None),
  ("F5-03", "GUI/REST idle timeout <= 10 minutes", "CAT II", _F5B("sys httpd") + r"auth-pam-idle-timeout ([1-9]\d?|[1-5]\d\d|600)\b", None, r"inactivity|idle", None),
  ("F5-04", "SSH idle timeout <= 10 minutes", "CAT II", _F5B("sys sshd") + r"inactivity-timeout ([1-9]\d?|[1-5]\d\d|600)\b", None, r"inactivity|idle", None),
  ("F5-05", "Remote syslog server configured", "CAT II", _F5B("sys syslog") + r"remote-servers \{\s*\S+ \{", None, r"syslog|central", None),
  ("F5-06", "NTP servers configured", "CAT II", _F5B("sys ntp") + r"servers \{\s*[^}\s]", None, r"\bNTP\b|authoritative time", None),
  ("F5-07", "SNMP v1/v2c communities not configured", "CAT I", None, _F5B("sys snmp") + r"community-name \S+", r"\bSNMP\b", "FIPS-05"),
  ("F5-08", "Password policy enforcement enabled", "CAT II", _F5B("auth password-policy") + r"policy-enforcement enabled", None, r"password.*(complex|uppercase|lowercase|numeric|special)", None),
  ("F5-09", "Minimum password length >= 15", "CAT II", _F5B("auth password-policy") + r"minimum-length (1[5-9]|[2-9]\d)\b", None, r"minimum.*length|15.character", None),
  ("F5-10", "Account lockout after <= 3 failures", "CAT II", _F5B("auth password-policy") + r"max-login-failures [1-3]\b", None, r"consecutive invalid logon", None),
  ("F5-11", "GUI/REST access restricted to permitted IPs", "CAT II", None, _F5B("sys httpd") + r"allow \{ (All|ALL) \}", r"(restrict|limit).*(management|administrative).*(address|IP)", None),
  ("F5-12", "SSH access restricted to permitted IPs", "CAT II", None, _F5B("sys sshd") + r"allow \{ (All|ALL) \}", r"(restrict|limit).*(management|administrative).*(address|IP)", None),
  ("F5-13", "GUI TLS 1.0/1.1 disabled", "CAT II", _F5B("sys httpd") + r"ssl-protocol [^\n]*-TLSv1(?![.\d])[^\n]*-TLSv1\.1|" + _F5B("sys httpd") + r"ssl-protocol [^\n]*-TLSv1\.1[^\n]*-TLSv1(?![.\d])", None, r"\bTLS\b|cryptographic", "FIPS-03")],
}
def device_vendor(a):
    v = ((a.get("vendor") or "") + " " + (a.get("model") or "") + " " + (a.get("os_version") or "")).lower()
    if "palo" in v or "pan-os" in v: return "paloalto"
    if "forti" in v: return "fortinet"
    if re.search(r"\bf5\b|big-?ip", v): return "f5"
    if re.search(r"firepower|\bftdv?\b", v): return "ftd"
    if "pfsense" in v or "netgate" in v: return "pfsense"
    if "vyos" in v or "vyatta" in v: return "vyos"
    if "mikrotik" in v or "routeros" in v: return "mikrotik"
    return "cisco" if "cisco" in v else None

def _ssh_shell(host, port, user, pw, cmds, done=None):
    """Interactive read-only session. Stops 4 s after output goes quiet; with `done` (regex for the end of the expected
    output, e.g. Cisco show run's final `end`), quiet periods up to 20 s are tolerated until it appears (devices pause
    before large configs: 'Building configuration...' with many crypto certs took >4 s on a live C8000V)."""
    import paramiko
    cl = paramiko.SSHClient(); from . import sshpin; sshpin.apply(cl, host, port)
    sshpin.connect(cl, host, port, username=user, password=pw, timeout=15, allow_agent=False, look_for_keys=False)
    try:
        ch = cl.invoke_shell(width=250); ch.settimeout(60); out = b""; ch.send(cmds); t0 = last = time.time()
        while time.time() - t0 < 90:
            time.sleep(0.5)
            while ch.recv_ready(): out += ch.recv(65535); last = time.time()
            idle = time.time() - last
            if done and out and re.search(done, out.decode(errors="replace")):
                if idle > 1: break
            elif out and idle > (20 if done else 4): break
        return out.decode(errors="replace")
    finally: cl.close()

SHOW_RUN = {"cisco": "terminal length 0\nshow running-config\n", "paloalto": "set cli pager off\nshow config running\nshow system info\n", "fortinet": "show full-configuration\n"}
SHOW_RUN_DONE = {"cisco": r"(?m)^end\s*$"}
CONFIG_FETCH = None  # tests may inject function(asset)->text
def _backup_conn_config(job, a, vendor):
    """Complete running config through the device's saved Config-backup connection (same read-only fetch the backup
    schedule uses), marked full so every rule can score. None when there is no usable connection or the output is not a
    whole config."""
    from .p4 import netcfg
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True)
    if not t or t["method"] == "manual" or t["vendor"] != vendor or netcfg.auth_problem(dict(t)): return None
    try: text = netcfg.fetch(dict(t), a)
    except Exception as e:
        job.log(f"  {a.get('name')}: config-backup connection ({t['method']}) failed: {type(e).__name__}"); return None
    if not text or netcfg.incomplete(vendor, text): return None
    body = netcfg.normalize(text)
    if vendor == "cisco" and not re.search(r"(?m)^end\s*$", body): return None          # truncated show run
    if vendor == "fortinet" and body.rstrip().splitlines()[-1:] != ["end"]: return None
    job.log(f"  {a.get('name')}: config from the saved config-backup connection ({t['method']})")
    if vendor == "fortinet": body += _forti_hidden_globals(a)
    if vendor == "ftd": return body if body.startswith("# MMIT_SOURCE mode=full_api") else None
    if vendor == "pfsense" and "</pfsense>" not in body: return None                  # truncated config.xml
    return f"# MMIT_SOURCE mode={'full_xml' if vendor == 'paloalto' else 'full_cli'}\n" + body

FGT_HIDDEN_GLOBALS = ("strong-crypto",)   # FortiOS 7.4 `show full-configuration` omits these although CMDB has them (live 61E, 7.4.9)
def _forti_hidden_globals(a):
    """Read-only CMDB GET of system/global fields the CLI full-configuration hides, appended as a labelled block so rules
    such as FGT-06 score the real value instead of a false MISSING. Empty when there is no API credential."""
    dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method='api'", (a["id"],), one=True)
    if not dc: return ""
    try:
        key = (_dec(dc["creds_enc"]) or {}).get("api_key") or ""
        r = httpx.get(f"https://{dc['host']}:{dc['port'] or 443}/api/v2/cmdb/system/global", params={"format": "|".join(FGT_HIDDEN_GLOBALS)},
                      headers={"Authorization": f"Bearer {key}"}, verify=bool(dc["verify_tls"]), timeout=20)
        res = (r.json().get("results") or {}) if r.status_code == 200 else {}
    except Exception: return ""
    vals = [(k, res.get(k)) for k in FGT_HIDDEN_GLOBALS if isinstance(res.get(k), str) and re.fullmatch(r"[\w-]+", res.get(k))]
    out = ""
    if vals:
        out = "\n# MMIT_SUPPLEMENT cmdb /api/v2/cmdb/system/global (fields hidden from show full-configuration)\nconfig system global\n" + \
              "".join(f"    set {k} {v}\n" for k, v in vals) + "end\n"
    try:   # FIPS-CC: 7.4 shows an empty `config system fips-cc` block even when the mode is on (live 61E: get system status says enable)
        r = httpx.get(f"https://{dc['host']}:{dc['port'] or 443}/api/v2/cmdb/system/fips-cc", headers={"Authorization": f"Bearer {key}"}, verify=bool(dc["verify_tls"]), timeout=20)
        st = ((r.json().get("results") or {}).get("status") if r.status_code == 200 else None)
        if st in ("enable", "disable"):
            out += f"\n# MMIT_SUPPLEMENT cmdb /api/v2/cmdb/system/fips-cc\nconfig system fips-cc\n    set status {st}\nend\n"
    except Exception: pass
    try:   # license list for license-aware CIS checks (unlicensed feature -> N/A, not Open); read-only monitor GET
        r = httpx.get(f"https://{dc['host']}:{dc['port'] or 443}/api/v2/monitor/license/status", headers={"Authorization": f"Bearer {key}"}, verify=bool(dc["verify_tls"]), timeout=20)
        res = (r.json().get("results") or {}) if r.status_code == 200 else {}
        lic = [f"{k}={v.get('status')}" for k, v in res.items() if isinstance(v, dict) and re.fullmatch(r"[\w-]+", str(v.get("status") or ""))]
        if lic: out += "\n# MMIT_LICENSES " + " ".join(lic) + "\n"
    except Exception: pass
    return out

SSH_EXEC_VENDORS = ("vyos", "mikrotik", "pfsense")
def fetch_config(job, a, vendor):
    if CONFIG_FETCH: return CONFIG_FETCH(a)
    if vendor in ("cisco", "f5", "ftd") + SSH_EXEC_VENDORS:
        body = _backup_conn_config(job, a, vendor)
        if body: return body
    if vendor in SSH_EXEC_VENDORS:   # no backup connection: the Monitoring SSH credential, same read-only exec collectors
        from .p4 import netcfg
        dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method='ssh'", (a["id"],), one=True)
        if not dc: return None
        cr = _dec(dc["creds_enc"]) or {}
        body = netcfg.normalize(netcfg.ssh_exec_many(dc["host"], dc["port"] or 22, cr.get("username"), cr.get("password"), netcfg.EXEC_CMDS[vendor]))
        if netcfg.incomplete(vendor, body) or (vendor == "pfsense" and "</pfsense>" not in body): return body
        return "# MMIT_SOURCE mode=full_cli\n" + body
    if vendor == "ftd":   # no backup connection: the Monitoring API credential (FDM user/password), same read-only export
        dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method='api'", (a["id"],), one=True)
        if not dc: return None
        from .p4 import ftd
        cr = _dec(dc["creds_enc"]) or {}
        with ftd.session(dc["host"], dc["port"], cr.get("username"), cr.get("password"), bool(dc["verify_tls"])) as get: return ftd.export(get)
    dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method IN ('api','ssh') ORDER BY method='api' DESC", (a["id"],), one=True)   # never the write key
    if dc:
        cr = _dec(dc["creds_enc"]); base = f"https://{dc['host']}:{dc['port'] or 443}"
        if dc["method"] == "api" and vendor == "paloalto":
            from .p4 import panos
            def get(cmd):
                return httpx.get(f"{base}/api/", params={"type": "op", "cmd": cmd}, headers={"X-PAN-KEY": cr.get("api_key") or cr.get("key") or ""}, verify=bool(dc["verify_tls"]), timeout=60).text
            body, mode, src = panos.running_config(get)
            if body and "<config" in body and 'status="error"' not in body[:400]:
                job.log(f"  {a.get('name')}: PAN-OS {mode}; config source: {src}")
                try: body += panos.fips_supplement(get(panos.OPS["info"]))   # PAN-09: FIPS-CC lives in show system info, not the config
                except Exception: pass
                if mode == "panorama": body = panos.panorama_own(body)   # Panorama's own settings, not its templates/device groups
                if mode == "managed" and src.startswith("local running only"): return body   # pushed settings missing -> not a full source
                try:   # license list for license-aware CIS checks; read-only op, skipped when the role refuses it
                    lic = get(panos.OPS["licenses"])
                    if 'status="success"' in lic[:200]: body += "\n# MMIT_SUPPLEMENT pan-licenses\n" + lic
                except Exception: pass
                return "# MMIT_SOURCE mode=full_xml\n" + body
            return body
        if dc["method"] == "api" and vendor == "fortinet":
            key = cr.get("api_key") or cr.get("token") or ""
            r = httpx.get(f"{base}/api/v2/monitor/system/config/backup", params={"scope": "global"},
                          headers={"Authorization": f"Bearer {key}"}, verify=bool(dc["verify_tls"]), timeout=60)
            body = r.text
            # If backup denied/unusable, assemble allowlisted CMDB GETs into CLI-like text
            try:
                from .compliance.normalize import classify_payload, assemble_forti_cmdb
                kind, _ = classify_payload("fortinet", body)
                if kind in ("usable_cli",) and r.status_code < 400 and "config system" in body:
                    return "# MMIT_SOURCE mode=full_cli\n" + body
                if kind in ("error_json", "html", "empty", "unknown") or r.status_code >= 400:
                    full = _backup_conn_config(job, a, vendor)   # e.g. SSH backup connection: whole config beats a partial CMDB assemble
                    if full:
                        job.log(f"  {a.get('name')}: API backup denied ({kind}/{r.status_code}); used the full config-backup connection instead")
                        return full
                    synth, meta = assemble_forti_cmdb(base, key, vdom=cr.get("vdom"), verify_tls=bool(dc["verify_tls"]))
                    if meta.get("usable") and synth.strip():
                        job.log(f"  {a.get('name')}: config backup {kind}/{r.status_code}; using CMDB assemble ({len(meta.get('paths_ok') or [])} paths)")
                        return synth
                    job.log(f"  {a.get('name')}: config backup unusable ({kind}/{r.status_code}); CMDB assemble failed")
                    return body  # leave error body — evaluate will mark INSUFFICIENT
            except Exception as e:
                job.log(f"  {a.get('name')}: CMDB assemble skipped: {type(e).__name__}")
            return body
        if dc["method"] == "ssh" and vendor in SHOW_RUN:
            body = _ssh_shell(dc["host"], dc["port"] or 22, cr.get("username"), cr.get("password"), SHOW_RUN[vendor], **({"done": SHOW_RUN_DONE[vendor]} if vendor in SHOW_RUN_DONE else {}))
            if vendor == "cisco" and body:
                return netcfg_normalize(body)
            if vendor == "fortinet" and body and "config system" in body:
                return "# MMIT_SOURCE mode=full_cli\n" + body
            if vendor == "paloalto" and body and "<config" in body:
                from .p4 import panos as _panos
                info = _ssh_shell(dc["host"], dc["port"] or 22, cr.get("username"), cr.get("password"), "show system info\n")
                return "# MMIT_SOURCE mode=full_xml\n" + body + _panos.fips_supplement(info or "")
            return body
    if vendor not in SHOW_RUN: return None
    for c in creds_for(job, ("ssh_password",)):
        return _ssh_shell(a["ip"], c.get("port") or 22, c["username"], c["secret"], SHOW_RUN[vendor], **({"done": SHOW_RUN_DONE[vendor]} if vendor in SHOW_RUN_DONE else {}))
    return None

def netcfg_normalize(text):
    from .p4 import netcfg
    return netcfg.normalize(text)

CIS_RX = {  # MMIT check id -> regex on CIS Benchmark recommendation titles (PAN-OS 11, FortiGate 7.4, Windows Server CIS). Only applied to kind='cis' frameworks.
 "PAN-01": r"HTTP and Telnet options are disabled for the management interface", "PAN-02": r"HTTP and Telnet options are disabled for the management interface",
 "PAN-03": r"'Login Banner' is set", "PAN-04": r"'Idle timeout' is less than or equal to 10", "PAN-05": r"^Syslog logging should be configured",
 "PAN-06": r"redundant NTP servers", "PAN-07": r"'V3' is selected for SNMP polling", "PAN-08": r"'Minimum Password Complexity' is enabled",
 "PAN-10": r"'Permitted IP Addresses' is set to those necessary",
 "FGT-01": r"management related services on WAN port", "FGT-02": r"'Pre-Login Banner' is set", "FGT-03": r"Admin idle timeout", "FGT-05": r"system time is configured through NTP",
 "FGT-06": r"Enable Global Strong Encryption", "FGT-08": r"password retries and lockout", "FGT-09": r"only SNMPv3 is enabled", "FGT-10": r"^Ensure DNS server is configured", "FGT-11": r"'Post-Login-Banner' is set",
 "WN-SMB1": r"Configure SMB v1 server", "WN-FW": r"Windows Firewall: (Domain|Private|Public): Firewall state", "WN-RDPNLA": r"user authentication for remote connections by using Network Level",
 "WN-GUEST": r"Accounts: Guest account status", "WN-LMHASH": r"Do not store LAN Manager hash", "WN-LMAUTH": r"LAN Manager authentication level",
 "WN-PWLEN": r"^Ensure 'Minimum password length'", "WN-AUTORUN": r"Turn off Autoplay'", "WN-WDIGEST": r"WDigest Authentication", "WN-DEFENDER": r"Turn off real-time protection"}
CIS_ONLY = {
  "fortinet": [
    ("FGT-10", "DNS server configured", "CAT III", r"config system dns\s+set primary\s+\S", None),
    ("FGT-11", "Post-login banner enabled", "CAT III", r"set post-login-banner enable", None),
    ("FGT-12", "Password policy enabled", "CAT II", r"config system password-policy\s+[\s\S]*?set status enable", None),
    ("FGT-13", "USB auto-install disabled", "CAT II", r"config system auto-install[\s\S]*?set auto-install-config disable[\s\S]*?set auto-install-image disable|config system auto-install[\s\S]*?set auto-install-image disable[\s\S]*?set auto-install-config disable", None),
    ("FGT-14", "TLS static key ciphers disabled", "CAT II", r"set ssl-static-key-ciphers disable", None),
    ("FGT-15", "Hostname set", "CAT III", r"set hostname\s+\S+", None),
    ("FGT-16", "Timezone configured", "CAT III", r"set timezone\s+\S+", None),
    ("FGT-17", "Syslog encrypted (enc-algorithm high)", "CAT II", r"config log syslogd setting\s+[\s\S]*?set enc-algorithm high", None),
    ("FGT-18", "Admin HTTPS TLS 1.2+", "CAT II", r"set admin-https-ssl-versions[^\n]*(tlsv1-2|tlsv1-3)", None),
  ],
  "paloalto": [
    ("PAN-11", "Min password length >= 15 (STIG value; CIS PAN-OS allows 12)", "CAT II", r"<minimum-length>(1[5-9]|[2-9]\d+)</minimum-length>", None),
    ("PAN-12", "Min uppercase letters >= 1", "CAT II", r"<minimum-uppercase-letters>[1-9]\d*</minimum-uppercase-letters>", None),
    ("PAN-13", "Min lowercase letters >= 1", "CAT II", r"<minimum-lowercase-letters>[1-9]\d*</minimum-lowercase-letters>", None),
    ("PAN-14", "Min numeric letters >= 1", "CAT II", r"<minimum-numeric-letters>[1-9]\d*</minimum-numeric-letters>", None),
    ("PAN-15", "Min special characters >= 1", "CAT II", r"<minimum-special-characters>[1-9]\d*</minimum-special-characters>", None),
    ("PAN-16", "Password reuse limit >= 24", "CAT II", r"<password-history-count>(2[4-9]|[3-9]\d+)</password-history-count>", None),
    ("PAN-17", "HTTP/Telnet disabled in management profiles", "CAT I", None, r"<disable-telnet>no</disable-telnet>|<disable-http>no</disable-http>"),
  ],
}

def evaluate_config(vendor, cfg):
    out = []
    for rid, title, sev, must, mustnot, rx, fips in NET_RULES.get(vendor, []):
        ok = not (must and not re.search(must, cfg, re.S | re.M | re.I)) and not (mustnot and re.search(mustnot, cfg, re.S | re.M | re.I))
        out.append(dict(id=rid, title=title, severity=sev, ok=ok, stig_rx=rx, fips=fips))
    for rid, title, sev, must, mustnot in CIS_ONLY.get(vendor, []):
        ok = not (must and not re.search(must, cfg, re.S | re.M | re.I)) and not (mustnot and re.search(mustnot, cfg, re.S | re.M | re.I))
        out.append(dict(id=rid, title=title, severity=sev, ok=ok, stig_rx=None, fips=None, cis_only=True))
    return out

def compliance_network(job, a):
    vendor = device_vendor(a)
    if not vendor or a.get("type") not in ("Firewall", "Switch", "Router", "Network", "Load Balancer", None, ""): return None
    cfg = fetch_config(job, a, vendor)
    if not cfg: job.log(f"  {a['name']}: no API/SSH credential to pull the running config (Monitoring → Add Device, or pick an SSH credential)"); return False
    open(os.path.join(job.dir, f"config-{a['id']}.txt"), "w").write(cfg)
    try:   # B-10: network STIG proofs from the freshly fetched config (read-only, evidence artifacts)
        from .compliance import net_proofs; net_proofs.run_asset(a["id"], cfg, None, job.id, f"scan job #{job.id}")
    except Exception as e: job.log(f"  network proofs skipped: {type(e).__name__}")
    from .compliance.evaluate import evaluate_vendor_config
    eres = evaluate_vendor_config(vendor, cfg, asset_id=a["id"])
    fills = []
    try:
        from .p4 import stigview; stigview.rule_artifacts(a["id"], cfg, f"scan job #{job.id}")
    except Exception as e:
        job.log(f"  per-control artifacts skipped: {e}")
    # Unusable payload: do not auto-mark Compliant / NotAFinding
    if any(r.id == "CONFIG" and r.result in ("INSUFFICIENT", "ERROR") for r in eres):
        job.log(f"  {a['name']}: config payload insufficient — checklist not auto-filled as pass")
        return False
    try:
        from .compliance.mappings import resolve_targets, unique_title_fallback, b64_owned
        assigned = [dict(x) for x in q(
            "SELECT f.id, f.key, f.version, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id WHERE x.asset_id=?",
            (a["id"],))]
        ctl_rows = [dict(x) for x in q(
            "SELECT c.ctrl_id, c.title, f.kind FROM asset_frameworks x JOIN frameworks f ON f.id=x.framework_id JOIN fw_controls c ON c.framework_id=f.id WHERE x.asset_id=?",
            (a["id"],))]
    except Exception:
        resolve_targets = unique_title_fallback = None
        assigned, ctl_rows = [], []
    for r in eres:
        if r.id == "CONFIG":
            continue
        # MATCH → NotAFinding; MISMATCH/MISSING → Open; never treat insufficient as pass
        if r.result in ("REVIEW", "NA"): continue   # needs review / not applicable: never auto-filled as Open or NotAFinding
        st = "NotAFinding" if r.result == "MATCH" else "Open"
        det = f"MMIT config rule {r.id}: {r.title} → {r.result}"
        bound = False
        if resolve_targets:
            for tgt in resolve_targets(r.id, assigned):
                if tgt["kind"] == "stig" and b64_owned(r.id, tgt["ctrl_id"]): bound = True; continue   # B-64 owns this STIG row's verdict
                fills.append(dict(
                    ctrl_id=tgt["ctrl_id"],
                    fw_kind=tgt["kind"] if tgt["kind"] in ("cis", "stig", "fips") else None,
                    status=st,
                    details=det + f" [bound {tgt['framework_key']}@{tgt.get('version')}]"))
                bound = True
        if not bound and unique_title_fallback:
            # CIS and STIG unique title fallbacks are independent (CIS must not suppress STIG).
            hit = False
            if r.id in CIS_RX:
                for h in unique_title_fallback(r.id, CIS_RX[r.id], ctl_rows, "cis"):
                    fills.append(dict(ctrl_id=h["ctrl_id"], fw_kind="cis", status=st,
                                      details=det + " [unique title_rx fallback]"))
                    hit = True
            if r.stig_rx:
                for h in unique_title_fallback(r.id, r.stig_rx, ctl_rows, "stig"):
                    if b64_owned(r.id, h["ctrl_id"]): hit = True; continue   # B-64 owns this STIG row's verdict
                    fills.append(dict(ctrl_id=h["ctrl_id"], fw_kind="stig", status=st,
                                      details=det + " [unique stig title_rx fallback]"))
                    hit = True
            if hit:
                bound = True
        if r.fips and not bound:
            fills.append(dict(ctrl_id=r.fips, status=st, details=det))
    # CIS check registry: exact benchmark-version checks own their controls (NET_RULES title/binding fills for those are dropped)
    reg, nreg = [], 0
    try:
        from .p4 import stigview as _sv
        from .compliance import cischecks
        reg = _sv.registry_results(a["id"], vendor, cfg)
        owned = {row["ctrl_id"] for row, _c, _r in reg}
        fills = [f for f in fills if not (f.get("fw_kind") == "cis" and f.get("ctrl_id") in owned)]
        for row, chk, res in reg:
            st = cischecks.status_for(chk, res)
            if st:
                content.set_status(a["id"], row["id"], st, "config-audit", "auto",
                                   details=f"MMIT CIS check {row['ctrl_id']} [{chk.mode}] → {res.result}: {res.expected}\n" + "\n".join(res.lines))
                nreg += 1
    except Exception as e:
        job.log(f"  CIS check registry skipped: {type(e).__name__}: {e}")
    if reg:
        try:
            from .p4 import stigview as _sv2, cisattest
            _sv2.write_registry_artifacts(a["id"], reg, f"scan job #{job.id}")
            nre = cisattest.recheck(a["id"], source=f"scan job #{job.id}")
            if nre: job.log(f"  {a['name']}: {nre} signed CIS attestation(s) need re-review (device facts changed)")
        except Exception as e:
            job.log(f"  CIS attestation recheck skipped: {type(e).__name__}")
    n = content.auto_fill(a["id"], fills, "config-audit") + nreg
    try:   # B-64 owns some STIG rows: an unsigned proposal there means needs review
        from .compliance import linux_evidence as _le; _le.reset_scanner_status(a["id"])
    except Exception as e: job.log(f"  deterministic-rule ownership check skipped: {type(e).__name__}")
    if reg:
        from collections import Counter as _C
        job.log(f"  {a['name']}: CIS registry {len(reg)} checks: " + ", ".join(f"{k} {v}" for k, v in sorted(_C(r.result for _x, _c, r in reg).items())))
    n_match = sum(1 for r in eres if r.result == "MATCH")
    job.log(f"  {a['name']}: {n_match}/{len(eres)} config rules MATCH; {n} checklist rows updated")
    if not assigned and not reg:
        job.log(f"  {a['name']}: no checklist (CIS benchmark or STIG) is assigned to this device, so nothing was saved. "
                "Import one under Security & Compliance → Control libraries, assign it on the device page, then scan again.")
    return True

def fips_from_scripts(job, a, host):
    """FIPS-02/03 from nmap ssh2-enum-algos / ssl-enum-ciphers."""
    if not host: return
    fills = []
    for p in host["ports"]:
        s = p["scripts"]
        if "ssh2-enum-algos" in s:
            bad = sorted(set(re.findall(r"\b(arcfour\S*|3des-cbc|blowfish-cbc|hmac-md5\S*|hmac-sha1-96|diffie-hellman-group1-sha1|ssh-dss)\b", s["ssh2-enum-algos"])))
            fills.append(dict(ctrl_id="FIPS-02", status="Open" if bad else "NotAFinding", details=f"port {p['port']}: " + (f"weak {bad}" if bad else "no weak SSH algorithms offered")))
            if bad: upsert_finding(a["id"], "compliance", "fips", f"FIPS-02:{p['port']}", f"SSH offers non-FIPS algorithms: {', '.join(bad)[:200]}", "Medium", job.id, port=p["port"])
        if "ssl-enum-ciphers" in s:
            bad = sorted(set(re.findall(r"(SSLv3|TLSv1\.0|TLSv1\.1|_RC4_|_3DES_|_NULL_|EXPORT)", s["ssl-enum-ciphers"])))
            fills.append(dict(ctrl_id="FIPS-03", status="Open" if bad else "NotAFinding", details=f"port {p['port']}: {bad or 'TLS1.2+ approved suites only'}"))
            if bad: upsert_finding(a["id"], "compliance", "fips", f"FIPS-03:{p['port']}", f"TLS on port {p['port']} allows weak protocols/ciphers: {', '.join(bad)}", "Medium", job.id, port=p["port"])
    if fills: content.auto_fill(a["id"], fills, "nmap")

def cert_scan(job, a):
    from . import certs
    ports = sorted({r["port"] for r in q("SELECT port FROM asset_ports WHERE asset_id=? AND proto='tcp'", (a["id"],)) if r["port"] in TLS_PORTS}) or [443]
    for p in ports:
        try: ch = certs.scan(a["ip"], p, timeout=5)
        except Exception as e: job.log(f"  {a['ip']}:{p} no TLS ({type(e).__name__})"); continue
        cid = certs.upsert(ch[0], ch, host=a["ip"], port=p, source="tls-probe", last_scan=now(), asset_id=a["id"], owner_group=a.get("owner_group"))
        c = q("SELECT * FROM certs WHERE id=?", (cid,), one=True); d = certs.days_left(c["not_after"]); w = certs.weak(c)
        job.log(f"  {a['ip']}:{p} {ch[0].get('cn')} expires in {d} days{' — WEAK' if w else ''}")
        if d is not None and d < 30:
            upsert_finding(a["id"], "cert", "cert-scan", f"expiry:{p}", f"Certificate on port {p} ({ch[0].get('cn')}) " + ("EXPIRED" if d < 0 else f"expires in {d} days"), "High" if d < 7 else "Medium", job.id, port=p, solution="Renew from Certificates (internal CA or ACME).")
        try:   # chain trust against MMIT's trust store (the probe itself does not verify)
            _v = ssl.create_default_context()
            with socket.create_connection((a["ip"], p), timeout=5) as _s, _v.wrap_socket(_s, server_hostname=a["ip"]): pass
            _untrusted = None
        except ssl.SSLCertVerificationError as e: _untrusted = e.verify_message or str(e)[:120]
        except Exception: _untrusted = None
        if _untrusted:
            upsert_finding(a["id"], "cert", "cert-scan", f"untrusted:{p}", f"Certificate on port {p} ({ch[0].get('cn')}) is not trusted: {_untrusted}", "Medium", job.id, port=p, solution="Install the full chain from a CA that clients trust, or add the issuing CA to the trust store.")
        if w: upsert_finding(a["id"], "cert", "cert-scan", f"weak:{p}", f"Weak certificate on port {p}: {w}", "Medium", job.id, port=p, solution="Re-issue with RSA ≥ 2048 / ECDSA P-256+ and SHA-256+.")
        content.auto_fill(a["id"], [dict(ctrl_id="FIPS-04", status="Open" if w else "NotAFinding", details=f"port {p}: {c['key_type']} {c['key_size']} {c['sig_alg']}")], "cert-scan")
        job.bump("certs")

# ---------------- job runner ----------------
NET_TYPES = ("Firewall", "Switch", "Router", "Network", "Load Balancer")
def _safe(job, label, fn, *a):
    try: return fn(*a)
    except Cancelled: raise
    except Exception as e: job.log(f"  {label} failed: {type(e).__name__}: {str(e)[:300]}"); return None

def run_job(jid):
    job = Job(jid); r = job.row
    if r["status"] != "Queued": return
    from .p4 import tenancy as ten
    with ten.as_org_scope(r.get("org_id")):
        return _run_job_body(job, jid, r)

def _run_job_body(job, jid, r):
    ex("UPDATE scan_jobs SET status='Running', started=? WHERE id=?", (now(), jid))
    types = set(r["types"].split(","))
    if "full" in types: types = {"discovery", "vuln", "compliance", "cert"}
    targets = json.loads(r["targets"] or "{}"); status = "Done"
    try:
        nets, assets = resolve(targets, include_demo=job.opts.get("include_demo", False))
        host_types = types - {"discovery"}
        job.log(f"Scan '{r['name']}' types={','.join(sorted(types))} → {len(nets)} ranges, {len(assets)} assets")
        done = 0; job.step(0, max((1 if "discovery" in types else 0) + len(assets) * len(host_types), 1), "starting")
        if "discovery" in types:
            discovery(job, nets, assets); done += 1
            nets, assets = resolve(targets, include_demo=job.opts.get("include_demo", False))
            job.step(done, done + len(assets) * len(host_types))
        ssh = creds_for(job, ("ssh_password", "ssh_key")); win = creds_for(job, ("winrm",))
        for a in assets if host_types else []:
            a = ensure_asset(a); is_win = "windows" in (a.get("os_version") or "").lower(); is_net = a.get("type") in NET_TYPES
            if "vuln" in host_types:
                job.step(text=f"Vulnerability scan {a['name']}"); srcs = []
                h = _safe(job, "network vuln scan", vuln_network, job, a)
                if h is not None: srcs.append("nmap-sV"); _safe(job, "FIPS crypto check", fips_from_scripts, job, a, h)
                if is_win and win and _safe(job, "WinRM inventory", vuln_windows, job, a, win[0]): srcs.append("winrm-inventory")
                elif not is_win and not is_net and (ssh or is_local(a["ip"])) and _safe(job, "authenticated scan", vuln_auth, job, a, ssh[0] if ssh else None): srcs.append("oval")
                for s in srcs: auto_close(a["id"], [s], jid)
                done += 1; job.step(done)
            if "compliance" in host_types:
                job.step(text=f"Compliance scan {a['name']}")
                ok = _safe(job, "network config audit", compliance_network, job, a)
                if ok: auto_close(a["id"], ["config-audit"], jid)
                elif ok is None:
                    if is_win and win:
                        if _safe(job, "Windows checks", compliance_windows, job, a, win[0]): auto_close(a["id"], ["winrm-check"], jid)
                    elif not is_win and (ssh or is_local(a["ip"])):
                        if _safe(job, "OpenSCAP", compliance_linux, job, a, ssh[0] if ssh else None): (auto_close(a["id"], ["linux-evidence"], jid), linux_scans.close_stale(a["id"], jid))
                    else: job.log(f"  {a['name']}: no credential for compliance — pick one from the Credential Vault")
                done += 1; job.step(done)
            if "cert" in host_types:
                job.step(text=f"Certificate scan {a['name']}")
                if _safe(job, "cert scan", cert_scan, job, a) is not None or True: auto_close(a["id"], ["cert-scan"], jid)
                done += 1; job.step(done)
            ex("INSERT INTO asset_scan(asset_id,last_scan,last_job) VALUES(?,?,?) ON CONFLICT(asset_id) DO UPDATE SET last_scan=excluded.last_scan, last_job=excluded.last_job", (a["id"], now(), jid))
    except Cancelled: status = "Cancelled"; job.log("⛔ Cancelled by user")
    except Exception as e: status = "Failed"; job.log(f"❌ {type(e).__name__}: {str(e)[:500]}"); log.exception("scan job %s", jid)
    summ = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in job.counts.items()) or "no new results"
    ex("UPDATE scan_jobs SET status=?, finished=?, summary=?, step=?, progress=CASE WHEN ?='Done' THEN total ELSE progress END WHERE id=?", (status, now(), summ, status, status, jid))
    job.log(f"Finished: {status} — {summ}"); snapshot()
    try:
        from . import remed; remed.after_scan(jid)
    except Exception: log.exception("verification hook for scan %s", jid)
    crit = q("SELECT COUNT(*) n FROM findings WHERE status='Open' AND severity IN ('Critical','CAT I') AND last_job=?", (jid,), one=True)["n"]
    alerts.fire("SCAN", "critical" if crit else "info", f"Scan #{jid} '{r['name']}' {status}: {summ}" + (f"; {crit} critical findings" if crit else ""))
    return status


_lock = threading.Lock()
def sweep():
    if not _lock.acquire(blocking=False): return
    try:
        due_policies()
        for j in q("SELECT id FROM scan_jobs WHERE status='Queued' ORDER BY id"): run_job(j["id"])
    finally: _lock.release()

def start_background(interval=10):
    ex("UPDATE scan_jobs SET status='Failed', log=COALESCE(log,'')||'[restart] MMIT restarted while this job was running\n' WHERE status='Running'")
    skip_missed_runs()
    def loop():
        while True:
            try: sweep()
            except Exception as e: log.exception("scanner: %s", e)
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True, name="mmit-scanner").start()
