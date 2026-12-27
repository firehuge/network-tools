import sqlite3, os, sys, secrets, datetime as dt, json
DB_PATH = os.environ.get("ITOPS_DB", os.path.join(os.path.dirname(__file__), "..", "data", "itops.db"))
DATA_DIR = os.path.dirname(os.path.abspath(DB_PATH))
from .isolation import guard_app_data_dir
guard_app_data_dir(DATA_DIR)
GROUPS = ["Admin", "Auditor", "BD", "Contracts", "Customer", "Executive", "Finance", "FSO", "Help Desk", "HR", "ISSO", "Network", "PM", "Pricing", "Proposal", "Server", "TimeApprover"]
# E-00 business access groups (provider-side staff; they grant no permissions of their own yet, later E pages gate on them).
BUSINESS_GROUPS = ("BD", "Contracts", "Executive", "FSO", "Pricing", "Proposal", "TimeApprover")
# Older / alternate spellings seen in routes, SSO claims and imports -> official role. Applied by migrate_groups() and at login.
GROUP_ALIASES = {"helpdesk": "Help Desk", "help desk": "Help Desk", "service desk": "Help Desk", "servicedesk": "Help Desk",
                 "security": "ISSO", "systems": "Server", "sysadmin": "Server", "servers": "Server", "networks": "Network",
                 "finance": "Finance", "pm": "PM", "isso": "ISSO", "auditor": "Auditor", "customer": "Customer", "admin": "Admin",
                 "network": "Network", "server": "Server", "hr": "HR", "human resources": "HR",
                 "bd": "BD", "business development": "BD", "contracts": "Contracts", "executive": "Executive", "fso": "FSO",
                 "pricing": "Pricing", "proposal": "Proposal", "proposals": "Proposal", "timeapprover": "TimeApprover",
                 "time approver": "TimeApprover", "time_approver": "TimeApprover"}

def canon_groups(groups):
    """'Helpdesk, Security' -> ['Help Desk', 'ISSO']: official names, original order, no duplicates. Unknown names are kept."""
    out = []
    for g in (groups if isinstance(groups, (list, tuple)) else (groups or "").split(",")):
        g = (g or "").strip()
        if not g: continue
        g = GROUP_ALIASES.get(g.lower(), g)
        if g not in out: out.append(g)
    return out

def migrate_groups():
    """One-time-safe rewrite of users.groups to official role names (keeps every user and every role they had)."""
    for r in q("SELECT id, groups FROM users"):
        new = ",".join(canon_groups(r["groups"]))
        if new != (r["groups"] or ""): ex("UPDATE users SET groups=? WHERE id=?", (new, r["id"]))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw_hash TEXT, name TEXT, email TEXT, groups TEXT, source TEXT DEFAULT 'local');
CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY, name TEXT, type TEXT, vendor TEXT, model TEXT, os_version TEXT, serial TEXT, ip TEXT, site TEXT, owner_group TEXT, eol_date TEXT, cost REAL, snmp_community TEXT, agent_token TEXT, status TEXT DEFAULT 'unknown', last_seen TEXT, cpu REAL, mem REAL, disk REAL, uptime TEXT, iface_up INTEGER, iface_down INTEGER, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS metrics(id INTEGER PRIMARY KEY, asset_id INTEGER, ts TEXT, source TEXT, cpu REAL, mem REAL, disk REAL, raw TEXT);
CREATE TABLE IF NOT EXISTS cves(cve_id TEXT PRIMARY KEY, summary TEXT, cvss REAL, severity TEXT, kev INTEGER DEFAULT 0, kev_due TEXT, published TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS asset_cves(asset_id INTEGER, cve_id TEXT, status TEXT DEFAULT 'Open', patch_date TEXT, PRIMARY KEY(asset_id, cve_id));
CREATE TABLE IF NOT EXISTS catalog(id INTEGER PRIMARY KEY, name TEXT, icon TEXT, description TEXT, group_name TEXT, priority TEXT, fields TEXT, needs_change INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, title TEXT, description TEXT, requester TEXT, group_name TEXT, assignee TEXT, priority TEXT, status TEXT, created TEXT, due TEXT, closed TEXT, catalog_id INTEGER, change_id INTEGER, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ticket_notes(id INTEGER PRIMARY KEY, ticket_id INTEGER, ts TEXT, author TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, title TEXT, description TEXT, change_type TEXT, risk TEXT, requester TEXT, start TEXT, end TEXT, status TEXT, backout TEXT, ticket_id INTEGER, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS change_approvals(id INTEGER PRIMARY KEY, change_id INTEGER, step INTEGER, group_name TEXT, decision TEXT DEFAULT 'Pending', approver TEXT, ts TEXT, comment TEXT);
CREATE TABLE IF NOT EXISTS controls(id INTEGER PRIMARY KEY, framework TEXT, control_id TEXT, title TEXT, device_type TEXT, severity TEXT, check_text TEXT, ansible_hook TEXT);
CREATE TABLE IF NOT EXISTS compliance(asset_id INTEGER, control_pk INTEGER, status TEXT, ts TEXT, who TEXT, PRIMARY KEY(asset_id, control_pk));
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts TEXT, kind TEXT, severity TEXT, message TEXT, delivered TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, who TEXT, action TEXT);
"""

class _Conn(sqlite3.Connection):
    """'with conn() as c:' commits or rolls back AND closes. A plain sqlite3 connection only commits/rolls back on exit and is
    left to the garbage collector, which under concurrent requests let memory grow by gigabytes within a minute (a crawler or
    attacker with one session could exhaust RAM). Use one connection per 'with' block; do not touch c after the block."""
    def __exit__(self, *a):
        try: return super().__exit__(*a)
        finally: self.close()

_anchor = {"path": None, "c": None}

# ------------------------------------------------------------------ B-87: opt-in database backends (SQLCipher / PostgreSQL prep)
# Default path (MMIT_DB_ENGINE unset, empty or sqlite): identical to before, plain sqlite3 connections.
class _ClosingConn:
    """Proxy for a driver connection (e.g. SQLCipher) that is not a sqlite3.Connection subclass: 'with c as x:' commits or rolls back AND closes."""
    __slots__ = ("_c",)
    def __init__(self, c): object.__setattr__(self, "_c", c)
    def __getattr__(self, name): return getattr(object.__getattribute__(self, "_c"), name)
    def __setattr__(self, name, value): setattr(object.__getattribute__(self, "_c"), name, value)
    def __enter__(self): return self
    def __exit__(self, et, ev, tb):
        c = object.__getattribute__(self, "_c")
        try:
            if et is None: c.commit()
            else: c.rollback()
        finally:
            c.close()
        return False

def _backend_engine():
    raw = (os.environ.get("MMIT_DB_ENGINE") or "").strip().lower()
    if raw in ("", "sqlite", "sqlite3"): return "sqlite"
    from . import db_backend
    return db_backend.engine_name()

def _connect_anchor():
    eng = _backend_engine()
    if eng == "sqlite":
        return sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
    from . import db_backend
    if eng == "sqlcipher":
        return db_backend.open_sqlcipher(DB_PATH)
    raise _pg_not_runtime()

def _connect_main():
    eng = _backend_engine()
    if eng == "sqlite":
        return sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10, factory=_Conn)
    from . import db_backend
    if eng == "sqlcipher":
        c = db_backend.open_sqlcipher(DB_PATH, factory=_Conn)
        return c if isinstance(c, sqlite3.Connection) else _ClosingConn(c)
    raise _pg_not_runtime()

def _pg_not_runtime():
    from . import db_backend
    try:
        db_backend.validate_pg_dsn(os.environ.get("MMIT_DB_DSN") or "")
    except db_backend.BackendError as e:
        return e
    return db_backend.BackendError("MMIT_DB_ENGINE=postgresql is prepared (TLS DSN validation, adapter and schema migration validator) "
                                   "but MMIT's query layer still uses the SQLite dialect; refusing to serve application data from PostgreSQL. "
                                   "Run: python -m app.db_backend --validate-pg. Unset MMIT_DB_ENGINE to use SQLite.")

def backend_status():
    """B-87: read-only database backend summary (no DSNs, passwords, keys or file paths)."""
    from . import db_backend
    return db_backend.backend_status()

def _keep_open():
    """One idle connection stays open for the life of the process. SQLite checkpoints and deletes the WAL when the LAST connection to a
    database closes; with every request closing its own connection that happened on almost every query and made each one several times slower."""
    if _anchor["path"] != DB_PATH:
        try:
            old = _anchor["c"]; _anchor["c"] = _connect_anchor(); _anchor["path"] = DB_PATH
            _anchor["c"].execute("PRAGMA journal_mode=WAL")
            _anchor["c"].execute("SELECT count(*) FROM sqlite_master").fetchall()   # attaches the shared WAL index so this connection counts as open
            if old is not None: old.close()
        except sqlite3.Error:
            pass

# ------------------------------------------------------------------ B-68: one connection per HTTP request (per thread of that request)
# Opening a connection costs ~3 ms on this schema (every new connection re-reads the ~100 KB schema on its first statement, and
# PRAGMA journal_mode takes a lock), and one request used to open dozens: ~60 on a sign-in, where the password-policy lookup alone
# opened ~20, and ~190 on the home page. During a request, conn() hands out a connection kept for that request instead of opening a new one.
# Each thread that works on the request (the endpoint's threadpool thread, a worker thread it starts) gets its own kept connection, so two
# threads never share a transaction.
# Each 'with conn() as c:' block is still its own transaction with the same commit/rollback rules as before:
#   - the outermost block commits (or rolls back) when it exits, exactly like closing its own connection did;
#   - a block opened while another block on the same thread is still open (a helper called inside a 'with conn()' block) runs in a
#     SAVEPOINT, so its writes become durable only when the outermost block commits, and a failure rolls back only that block.
# Code that runs outside a request (startup, background jobs) keeps opening and closing its own connection.
import contextvars as _cv, threading as _th
_REQ = _cv.ContextVar("mmit_request_db", default=None)

class _ReqState:
    """Connections kept for one request, one per thread."""
    __slots__ = ("by_thread", "lock", "closed")
    def __init__(self):
        self.by_thread = {}; self.lock = _th.Lock(); self.closed = False

class _ThreadState:
    __slots__ = ("c", "stack", "n")
    def __init__(self):
        self.c = None; self.stack = []; self.n = 0

def request_begin():
    """Start per-request connection reuse for this context (called by RequestConnMiddleware). Returns a token for request_end."""
    return _REQ.set(_ReqState())

def _close_quiet(c):
    try:
        if c.in_transaction: c.rollback()
    except sqlite3.Error:
        pass
    try: c.close()
    except sqlite3.Error: pass

def request_end(token):
    req = _REQ.get()
    _REQ.reset(token)
    if req is None: return
    with req.lock:
        req.closed = True
        states = list(req.by_thread.values()); req.by_thread.clear()
    for st in states:
        if st.c is not None: _close_quiet(st.c); st.c = None

def _thread_state():
    """The kept-connection slot of the current thread for the current request, or None outside a request."""
    req = _REQ.get()
    if req is None or req.closed: return None
    tid = _th.get_ident()
    st = req.by_thread.get(tid)
    if st is None:
        with req.lock:
            st = req.by_thread.get(tid)
            if st is None:
                st = req.by_thread[tid] = _ThreadState()
    return st

def _open():
    _keep_open()
    c = _connect_main()
    if isinstance(c, sqlite3.Connection):
        c.row_factory = sqlite3.Row
    else:
        # B-90: SQLCipher connections (or their closing proxy) keep the driver's own Row set by db_backend.open_sqlcipher().
        inner = getattr(c, "_c", c)
        if not isinstance(inner, sqlite3.Connection) and getattr(inner, "row_factory", None) is None:
            rf = getattr(sys.modules.get(type(inner).__module__), "Row", None)
            if rf is not None: inner.row_factory = rf
    c.execute("PRAGMA journal_mode=WAL")
    return c

class _SharedConn:
    """One 'with conn() as c:' block on the connection kept for this request thread. Attribute access goes to the real connection."""
    __slots__ = ("_st", "_c", "_sp", "_depth")
    def __init__(self, st):
        self._st = st; self._c = None; self._sp = None; self._depth = None
    def __getattr__(self, name):
        c = object.__getattribute__(self, "_c")
        if c is None:
            if object.__getattribute__(self, "_depth") is not None:
                raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
            st = object.__getattribute__(self, "_st")
            if st.c is None: st.c = _open()
            c = self._c = st.c   # used without 'with' (auditfwd): the kept connection, closed when the request ends
        return getattr(c, name)
    def __enter__(self):
        st = self._st
        if st.c is None: st.c = _open()
        self._c = c = st.c
        d = len(st.stack)
        self._depth = d
        if d:
            st.n += 1; self._sp = f"mmit_sp_{st.n}"
            c.execute("SAVEPOINT " + self._sp)
        st.stack.append(self)
        return self
    def _release(self, exc):
        if self._sp is not None:
            if exc: self._c.execute("ROLLBACK TO " + self._sp)
            self._c.execute("RELEASE " + self._sp)
        elif exc: self._c.rollback()
        else: self._c.commit()
    def __exit__(self, et, ev, tb):
        st = self._st
        try:
            if self._c is None: return False
            if st.stack and st.stack[-1] is self:
                st.stack.pop()
                self._release(et is not None)
            else:
                # ended out of order (kept past its block): undo it and anything opened inside it
                while st.stack and st.stack[-1] is not self:
                    top = st.stack.pop(); top._release(True); top._c = None
                if st.stack:
                    st.stack.pop(); self._release(True)
        finally:
            self._c = None
        return False
    def close(self):
        # an explicit close must not close the connection the rest of the request still uses; it is closed when the request ends
        self._c = None

def conn():
    st = _thread_state()
    if st is not None: return _SharedConn(st)
    return _open()

class RequestConnMiddleware:
    """Pure ASGI: per-request connection reuse (B-68). Outermost, so every middleware and route inside shares the connection."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        token = request_begin()
        try:
            await self.app(scope, receive, send)
        finally:
            request_end(token)

def data_version():
    """B-68: a value that changes whenever any OTHER connection (another request, thread, process or CLI tool) commits a change to this
    database. Read on the idle anchor connection, so it costs microseconds. None when it cannot be read (callers then skip caching)."""
    _keep_open()
    c = _anchor["c"]
    if c is None or _anchor["path"] != DB_PATH: return None
    try: return c.execute("PRAGMA data_version").fetchone()[0]
    except sqlite3.Error: return None


def now(): return dt.datetime.now().replace(microsecond=0).isoformat(sep=" ")

SCOPE_HOOK = None   # set by app.p4.tenancy: fn(sql) -> None (unscoped) or (rewritten_sql, in_scope_fn)
def q(sql, args=(), one=False):
    s = SCOPE_HOOK(sql) if SCOPE_HOOK else None
    with conn() as c:
        if s: sql = s[0]; c.create_function("in_scope", 1, s[1], deterministic=True)
        cur = c.execute(sql, args)
        rows = [dict(r) for r in cur.fetchall()]
    return (rows[0] if rows else None) if one else rows

def ex(sql, args=()):
    s = SCOPE_HOOK(sql, write=True) if SCOPE_HOOK else None
    with conn() as c:
        if s: sql = s[0]; c.create_function("in_scope", 1, s[1], deterministic=True)
        cur = c.execute(sql, args)
        if s and s[2] and cur.lastrowid and str(s[2]).replace("_", "").isalnum(): c.execute(" ".join(("UPDATE", str(s[2]), "SET org_id=? WHERE id=? AND org_id IS NULL")), (s[3], cur.lastrowid))
        return cur.lastrowid

from . import pwhash   # bcrypt (legacy) and PBKDF2-HMAC-SHA256 (FIPS) password hashes; see app/pwhash.py
def hashpw(p): return pwhash.hashpw(p)
def checkpw(p, h): return bool(h) and pwhash.checkpw(p, h)

def init():
    os.makedirs(DATA_DIR, exist_ok=True)
    with conn() as c: c.executescript(SCHEMA)
    if not q("SELECT 1 FROM users LIMIT 1"):
        # Production: no shipped default password — first-run wizard at /setup/first-admin.
        # Demo/e2e: MMIT_SEED_DEMO=1 or MMIT_E2E=1 still seeds labeled DEMO users + initial_admin_password.txt.
        if os.environ.get("MMIT_SEED_DEMO", "").lower() in ("1", "true", "yes") or os.environ.get("MMIT_E2E") == "1":
            from . import seed
            seed.run()
    init2(); init3(); init4()
    from .agents import init5; init5()
    from .reportview import init6; init6()
    from .agentless import init7; init7()
    from .content import init8; init8()
    from .scanner import init9; init9()
    from .p3db import init10; init10()
    from .p3db import ensure_ticket_cols; ensure_ticket_cols()
    # ipamx adds subnets.vrf; seed2's ipam_sync_cmdb needs it before init13 runs.
    with conn() as c:
        cols = [r[1] for r in c.execute("PRAGMA table_info(subnets)")]
        if cols and "vrf" not in cols: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
    if not q("SELECT v FROM settings WHERE k='seed2_done'", one=True) and q("SELECT 1 FROM assets WHERE demo=1 LIMIT 1"):
        from . import seed2; seed2.run(); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
    from .forms import init11; init11()
    from .remed import init12; init12()
    from .compliance import cstatus as _cst; _cst.migrate()   # B-74: findings.owner + finding_controls
    from .p4 import init13; init13()
    from . import authguard as _ag; _ag.migrate()
    from .p4 import mfa as _mfa; _mfa.migrate()
    from . import snmpv3 as _snmpv3; _snmpv3.migrate()
    migrate_groups()

SCHEMA2 = """
CREATE TABLE IF NOT EXISTS cve_cpes(id INTEGER PRIMARY KEY, cve_id TEXT, vendor TEXT, product TEXT, version TEXT, vsi TEXT, vse TEXT, vei TEXT, vee TEXT);
CREATE TABLE IF NOT EXISTS subnets(id INTEGER PRIMARY KEY, site TEXT, vlan_id INTEGER, vlan_name TEXT, cidr TEXT, gateway TEXT, description TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ip_addrs(id INTEGER PRIMARY KEY, subnet_id INTEGER, ip TEXT, hostname TEXT, asset_id INTEGER, status TEXT DEFAULT 'Allocated', note TEXT);
CREATE TABLE IF NOT EXISTS certs(id INTEGER PRIMARY KEY, name TEXT, host TEXT, port INTEGER, subject TEXT, sans TEXT, issuer TEXT, serial TEXT, key_type TEXT, key_size INTEGER, sig_alg TEXT,
  not_before TEXT, not_after TEXT, chain TEXT, pem TEXT, key_pem TEXT, csr_pem TEXT, source TEXT, asset_id INTEGER, owner_group TEXT, auto_renew INTEGER DEFAULT 0, renew_days INTEGER DEFAULT 30,
  deploy_hook TEXT, status TEXT, last_scan TEXT, note TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS contracts(id INTEGER PRIMARY KEY, name TEXT, vendor TEXT, kind TEXT, category TEXT, cost REAL, start TEXT, renewal_date TEXT, owner TEXT, asset_id INTEGER, notes TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS budgets(fy INTEGER NOT NULL, category TEXT NOT NULL, amount REAL, org_id INTEGER);
CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT, owner TEXT, start TEXT, finish TEXT, status TEXT, description TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, project_id INTEGER, wbs TEXT, name TEXT, owner TEXT, start TEXT, finish TEXT, pct INTEGER DEFAULT 0, est_hours REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS time_entries(id INTEGER PRIMARY KEY, task_id INTEGER, who TEXT, day TEXT, hours REAL, note TEXT);
CREATE TABLE IF NOT EXISTS raci(project_id INTEGER, task_id INTEGER, grp TEXT, val TEXT, PRIMARY KEY(project_id, task_id, grp));
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, asset_id INTEGER, source TEXT, ref TEXT, title TEXT, severity TEXT, status TEXT, cve TEXT, solution TEXT, scan_file TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS switch_ports(id INTEGER PRIMARY KEY, asset_id INTEGER, ifname TEXT, status TEXT, vlan INTEGER, description TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ansible_jobs(id INTEGER PRIMARY KEY, change_id INTEGER, job_path TEXT, playbook TEXT, status TEXT DEFAULT 'Queued', check_mode INTEGER, output TEXT, ts TEXT, finished TEXT);
"""

def init2():
    with conn() as c:
        c.executescript(SCHEMA2)
        cols = [r[1] for r in c.execute("PRAGMA table_info(asset_cves)")]
        if "confidence" not in cols: c.execute("ALTER TABLE asset_cves ADD COLUMN confidence TEXT DEFAULT 'possible'")
        # org_id may be absent on legacy DBs until tenancy.migrate; IFNULL(org_id,0) still works after ADD COLUMN.
        try:
            bcols = [r[1] for r in c.execute("PRAGMA table_info(budgets)")]
            if "org_id" not in bcols: c.execute("ALTER TABLE budgets ADD COLUMN org_id INTEGER")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_budgets_org_fy_cat ON budgets(IFNULL(org_id,0), fy, category)")
        except Exception: pass  # legacy PRIMARY KEY(fy,category): tenancy.migrate rebuilds, then index

SCHEMA3 = """
CREATE TABLE IF NOT EXISTS cloud_accounts(id INTEGER PRIMARY KEY, provider TEXT, partition TEXT, name TEXT, account_ref TEXT, owner_group TEXT, project TEXT, creds_enc TEXT, last_sync TEXT, status TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS cloud_resources(id INTEGER PRIMARY KEY, account_id INTEGER, rid TEXT, kind TEXT, name TEXT, region TEXT, sku TEXT, state TEXT, owner TEXT, project TEXT,
  hours REAL, cpu_avg REAL, unit_price REAL, price_source TEXT, est_monthly REAL, attached INTEGER DEFAULT 1, asset_id INTEGER, demo INTEGER DEFAULT 0, UNIQUE(account_id, rid));
CREATE TABLE IF NOT EXISTS cloud_costs(id INTEGER PRIMARY KEY, account_id INTEGER, day TEXT, service TEXT, team TEXT, project TEXT, cost REAL, source TEXT, demo INTEGER DEFAULT 0);
"""
def init3():
    with conn() as c: c.executescript(SCHEMA3)

SCHEMA4 = """
CREATE TABLE IF NOT EXISTS vendors(id INTEGER PRIMARY KEY, name TEXT, portal_url TEXT, phone TEXT, email TEXT, account_id TEXT, notes TEXT, api_hook TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS entitlements(id INTEGER PRIMARY KEY, vendor_id INTEGER, asset_id INTEGER, serial TEXT, contract_id TEXT, level TEXT, expires TEXT);
CREATE TABLE IF NOT EXISTS circuits(id INTEGER PRIMARY KEY, carrier TEXT, circuit_id TEXT, ctype TEXT, bandwidth TEXT, a_site TEXT, z_site TEXT, asset_id INTEGER, ifname TEXT,
  monthly_cost REAL, contract_id INTEGER, renewal_date TEXT, support_phone TEXT, support_email TEXT, status TEXT DEFAULT 'unknown', notes TEXT, demo INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS vendor_cases(id INTEGER PRIMARY KEY, vendor_id INTEGER, ticket_id INTEGER, asset_id INTEGER, circuit_id INTEGER, alert_id INTEGER, case_no TEXT, rma_no TEXT,
  contact TEXT, severity TEXT, status TEXT DEFAULT 'Draft', summary TEXT, created TEXT, updated TEXT);
"""
def init4():
    with conn() as c:
        c.executescript(SCHEMA4)
        try: c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_vendors_org_name ON vendors(IFNULL(org_id,0), name)")
        except Exception: pass  # legacy schema: tenancy.migrate() rebuilds vendors, then adds the index
        cols = [r[1] for r in c.execute("PRAGMA table_info(tickets)")]
        if "asset_id" not in cols: c.execute("ALTER TABLE tickets ADD COLUMN asset_id INTEGER"); c.execute("ALTER TABLE tickets ADD COLUMN circuit_id INTEGER")
    if not q("SELECT 1 FROM vendors LIMIT 1"):
        for v in [("Palo Alto Networks", "https://support.paloaltonetworks.com", "+1-866-898-9087", "", "Severity 1 = call; portal for 2-4"),
                  ("Cisco", "https://mycase.cloudapps.cisco.com/case", "+1-800-553-2447", "tac@cisco.com", "TAC; S1/S2 by phone"),
                  ("Gigamon", "https://community.gigamon.com/gigamoncp/s/my-gigamon", "+1-844-444-4626", "support@gigamon.com", ""),
                  ("Splunk", "https://splunk.my.site.com/customer/s/", "+1-855-775-8657", "", ""), ("ServiceNow", "https://support.servicenow.com", "", "", ""),
                  ("Juniper", "https://supportportal.juniper.net", "+1-888-314-5822", "", ""), ("Fortinet", "https://support.fortinet.com", "+1-866-648-4638", "", ""),
                  ("F5", "https://my.f5.com", "+1-888-882-7535", "", ""), ("VMware (Broadcom)", "https://support.broadcom.com", "+1-877-486-9273", "", ""),
                  ("Microsoft", "https://admin.microsoft.com/#/support", "", "", ""), ("Lumen", "https://www.lumen.com/help/en-us/repair.html", "+1-877-453-8353", "", "Carrier"),
                  ("AT&T Business", "https://www.business.att.com/support/", "+1-888-613-6330", "", "Carrier")]:
            ex("INSERT INTO vendors(name,portal_url,phone,email,notes) VALUES(?,?,?,?,?)", v)
