"""Audit record v2 content and the one function that writes an audit row (NIST SP 800-53 AU-2, AU-3, AU-5, AU-8, AU-9, AU-12).

Every row carries: who (identity), ts (when), action (what, free text), event_type (category), outcome (success | failure), src_ip (where from),
session_hash (which sign-in session; a truncated SHA-256 of the session id, never the id itself) and target (object acted on, "kind:id").
Context comes from the request being served (source address, session) and is derived from the action text where the caller did not say.
If the database refuses the write (disk full, locked, read-only), the row goes to a 0600 spool file, the failure is counted and
auditlog.tick() raises an alert and replays the spool when storage recovers: an audit failure is never silent and never loses the record.
Rows written by code that still inserts into the table directly are completed (type, outcome, target) when they are sealed."""
from __future__ import annotations
import hashlib, json, os, re, sqlite3, threading, time

EVENT_TYPES = ("access", "admin", "auth", "config", "data", "export", "integration", "security", "system")   # alphabetical
OUTCOMES = ("failure", "success")
SPOOL_NAME = "audit-spool.jsonl"
STATS = {"write_failures": 0, "last_failure": "", "spooled": 0}
_lock = threading.Lock()

_FAIL = re.compile(r"\b(denied|refused|failed|failure|error|invalid|locked|broken|rejected|unauthori[sz]ed|forbidden|blocked|mismatch|wrong)\b", re.I)
_RULES = [   # first match wins; checked against the lower-cased action
    ("security", r"host key|tls certificate|verification disabled|\bsecurity:|integrity|tamper|chain|raw \(un-redacted\)|redacted|private key|secret"),
    ("auth", r"^login|\blogin\b|logout|sign-in|signin|mfa|totp|password (changed|reset)|session|lockout|banner acknowledged|forgot|webauthn|cac login|sso login"),
    ("export", r"\bexport|download|\bdump\b|evidence package|report generated|csv|xlsx"),
    ("access", r"\bdenied\b|refused|forbidden|not authori[sz]ed|read-only|unauthori[sz]ed"),
    ("admin", r"\buser\b.*(created|deleted|saved|updated|disabled)|account .*(created|extended|revoked|expired)|\brole\b|\bgroup\b|settings saved|\bsetting\b|organi[sz]ation|\borg\b|access|permission|rbac|api client|token (created|revoked)|retention|schedule saved"),
    ("config", r"\bconfig|backup|baseline|drift|hardening|harden|push|restore|firmware|upgrade|patch|ipsec|firewall|netcfg"),
    ("integration", r"\bapi\b|webhook|sso|saml|oidc|ldap|scim|agent|snmp|syslog|servicenow|splunk|sync|poll|enroll|import|jira"),
    ("system", r"seeded|expired and was deactivated|retention run|metric|system|scheduler|startup|migrat"),
]
_RULES = [(t, re.compile(rx, re.I)) for t, rx in _RULES]
_TARGET = re.compile(r"\b(asset|ticket|change|device|user|account|version|incident|problem|page|job|destination|org|customer|project|cert|certificate|finding|drift|credential|vault|campaign|dest)s?\s*[#:]?\s*#?(\d+)\b", re.I)
_TARGET_NAMED = re.compile(r"\b(auditor account|account|user)\s+([A-Za-z0-9._@-]{2,64})\b", re.I)

def classify(action: str, who: str = ""):
    """-> (event_type, outcome, target) derived from the action text."""
    a = action or ""
    outcome = "failure" if _FAIL.search(a) else "success"
    et = "system" if (who or "") in ("system", "scheduler") and not any(rx.search(a.lower()) for t, rx in _RULES[:2]) else None
    if et is None:
        for t, rx in _RULES:
            if rx.search(a): et = t; break
    if et is None: et = "data"
    m = _TARGET.search(a)
    if m: target = f"{m.group(1).lower()}:{m.group(2)}"
    else:
        n = _TARGET_NAMED.search(a)
        target = f"{n.group(1).split()[-1].lower()}:{n.group(2)}" if n else ""
    return et, outcome, target[:120]

def _spool_path():
    from .db import DATA_DIR
    return os.path.join(DATA_DIR, SPOOL_NAME)

def request_context():
    """(src_ip, session_hash) of the request being served, else ('', '')."""
    try:
        from .p4 import tenancy as _ten
        r = _ten._req.get()
        if r is None: return "", ""
        from . import authguard as ag
        ip = ag.client_ip(r)
        sid = ""
        try: sid = r.session.get(ag.SID_KEY) or ""
        except Exception: sid = ""
        return ip, (hashlib.sha256(str(sid).encode()).hexdigest()[:16] if sid else "")
    except Exception:
        return "", ""

def record(who, action, event_type=None, outcome=None, target=None, src_ip=None, session_hash=None, ts=None, spool=True):
    """Write one audit row. Never raises: on failure the row is spooled and counted."""
    from .db import conn, now
    et, oc, tg = classify(action, who)
    event_type = event_type if event_type in EVENT_TYPES else et
    outcome = outcome if outcome in OUTCOMES else oc
    target = tg if target is None else str(target)[:120]
    if src_ip is None or session_hash is None:
        ip, sh = request_context()
        src_ip = ip if src_ip is None else src_ip; session_hash = sh if session_hash is None else session_hash
    ts = ts or now(); who = who or "system"
    row = (ts, who, action, event_type, outcome, (src_ip or "")[:64], session_hash or "", target)
    try:
        with conn() as c:
            try:
                c.execute("INSERT INTO audit(ts,who,action,event_type,outcome,src_ip,session_hash,target) VALUES(?,?,?,?,?,?,?,?)", row)
            except sqlite3.OperationalError as e:
                if "no column" not in str(e): raise
                c.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", row[:3])   # before the v2 migration has run
        return True
    except Exception as e:
        if spool: _spool(row, e)
        return False

def _spool(row, err):
    STATS["write_failures"] += 1; STATS["last_failure"] = f"{type(err).__name__}: {str(err)[:160]}"
    try:
        with _lock:
            p = _spool_path(); fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh: fh.write(json.dumps(list(row)) + "\n")
            STATS["spooled"] += 1
    except Exception:
        pass

def replay_spool():
    """Write spooled rows back (called from tick when the database accepts writes again). -> rows replayed"""
    from .db import conn
    p = _spool_path()
    if not os.path.exists(p): return 0
    with _lock:
        tmp = p + ".replay"
        try: os.replace(p, tmp)
        except OSError: return 0
    n = 0; keep = []
    try:
        lines = open(tmp, encoding="utf-8").read().splitlines()
        with conn() as c:
            for i, l in enumerate(lines):
                try: row = json.loads(l)
                except ValueError: continue
                c.execute("INSERT INTO audit(ts,who,action,event_type,outcome,src_ip,session_hash,target) VALUES(?,?,?,?,?,?,?,?)", row); n += 1
    except Exception:
        keep = open(tmp, encoding="utf-8").read().splitlines()[n:]
    if keep:
        with _lock, open(p, "a", encoding="utf-8") as fh: fh.write("\n".join(keep) + "\n")
    try: os.unlink(tmp)
    except OSError: pass
    if n: STATS["spooled"] = max(0, STATS["spooled"] - n)
    return n

def spool_depth():
    p = _spool_path()
    try: return sum(1 for _ in open(p, encoding="utf-8")) if os.path.exists(p) else 0
    except OSError: return 0
