from ..certauto.acr.adapters._ssh_chan import exec_validated_ssh
"""Network config backup + drift detection: scheduled pulls (API/SSH) for PAN-OS, FortiGate, Cisco IOS/NX-OS, Arista EOS, Juniper Junos, F5 BIG-IP;
versioned store, diff viewer, approved baselines, drift alerts tied to changes."""
import os, re, hashlib, difflib, datetime as dt, httpx
from fastapi import APIRouter, Request, Form, UploadFile, File, HTTPException, Depends
from fastapi.responses import HTMLResponse, PlainTextResponse
from ..db import q, ex, now
from .. import alerts, scanner
from .. import security as sec
from ..main import user, require, render, audit
from ..main_p2 import go

VENDORS = {"paloalto": "Palo Alto PAN-OS", "fortinet": "Fortinet FortiGate", "cisco": "Cisco IOS / IOS-XE / NX-OS", "arista": "Arista EOS", "juniper": "Juniper Junos", "f5": "F5 BIG-IP", "ftd": "Cisco Firepower FTD (FDM)",
           "vyos": "VyOS", "mikrotik": "MikroTik RouterOS", "pfsense": "pfSense CE / Plus"}
METHODS = {"paloalto": ["api", "ssh"], "fortinet": ["api", "ssh"], "cisco": ["ssh"], "arista": ["api", "ssh"], "juniper": ["ssh"], "f5": ["api", "ssh"], "ftd": ["api"], "vyos": ["ssh"], "mikrotik": ["ssh"], "pfsense": ["ssh"]}
SSH_CMD = {"cisco": "terminal length 0\nshow running-config\n", "arista": "terminal length 0\nshow running-config\n", "juniper": "show configuration | display set | no-more\n",
           "paloalto": "set cli pager off\nset cli config-output-format set\nshow config running\n", "fortinet": "show full-configuration\n",
           "f5": "tmsh -q -c 'show running-config recursive'\n" + "".join(f"tmsh -q -c 'list {c} all-properties'\n" for c in ("sys global-settings", "sys httpd", "sys sshd", "auth password-policy", "sys ntp", "sys snmp"))}
SSH_DONE = {"cisco": r"(?m)^end\s*$", "arista": r"(?m)^end\s*$"}   # end-of-output markers for interactive pulls
# F5: running-config omits defaults (e.g. `sys httpd { }`), so the hardening-relevant components are also listed with
# all-properties; compliance needs the effective values (idle timeouts, allow lists, password policy).
F5_LIST = ("sys global-settings", "sys httpd", "sys sshd", "auth password-policy", "sys ntp", "sys snmp")
F5_BASH = "tmsh -q show running-config recursive; " + "; ".join(f"echo '# MMIT_F5_LIST {c}'; tmsh -q list {c} all-properties" for c in F5_LIST)
VOLATILE = [r"^# \d{4}-\d\d-\d\d \d\d:\d\d:\d\d by RouterOS .*", r"^! Last configuration change.*", r"^! NVRAM config last updated.*", r"^## Last (commit|changed).*", r"^#config-version=.*", r"^#conf_file_ver=.*",
            r"^#buildno=.*", r"^Building configuration.*", r"^Current configuration : \d+ bytes", r"^ntp clock-period .*", r"^!Time: .*", r"^[^<\s]\S*[#>] ?$", r"^[^<\s]\S*@\S+[#>%] ?.*$",
            r"^set cli .*", r"^terminal length 0$", r"^show (running-config|configuration|config running|full-configuration).*$", r".*\bpassword\b \S+.*encrypted-timestamp.*"]
SCHEMA = """
CREATE TABLE IF NOT EXISTS cfg_targets(asset_id INTEGER PRIMARY KEY, vendor TEXT, method TEXT, cred_id INTEGER, host TEXT, port INTEGER, verify_tls INTEGER DEFAULT 0,
  interval_hours INTEGER DEFAULT 24, enabled INTEGER DEFAULT 1, last_pull TEXT, last_status TEXT, next_pull TEXT, who TEXT);
CREATE TABLE IF NOT EXISTS cfg_versions(id INTEGER PRIMARY KEY, asset_id INTEGER, ts TEXT, sha TEXT, size INTEGER, body TEXT, source TEXT, who TEXT, note TEXT,
  baseline INTEGER DEFAULT 0, baseline_by TEXT, baseline_ts TEXT, change_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_cfgv_asset ON cfg_versions(asset_id, id);
CREATE TABLE IF NOT EXISTS cfg_drift(id INTEGER PRIMARY KEY, asset_id INTEGER, version_id INTEGER, baseline_id INTEGER, ts TEXT, added INTEGER, removed INTEGER,
  status TEXT DEFAULT 'Open', change_id INTEGER, expected INTEGER DEFAULT 0, who TEXT, resolved_ts TEXT, note TEXT);
"""
router = APIRouter()
NET_ROLES = ("Network", "ISSO")

def migrate():
    from ..db import conn
    with conn() as c:
        if "legacy_sha1_kex" not in [r[1] for r in c.execute("PRAGMA table_info(cfg_targets)")]:
            c.execute("ALTER TABLE cfg_targets ADD COLUMN legacy_sha1_kex INTEGER DEFAULT 0")   # opt-in, off by default
        if "accept_banner" not in [r[1] for r in c.execute("PRAGMA table_info(cfg_targets)")]:
            c.execute("ALTER TABLE cfg_targets ADD COLUMN accept_banner INTEGER DEFAULT 0")   # opt-in, off by default
        tc = [r[1] for r in c.execute("PRAGMA table_info(cfg_targets)")]
        # Retention: NULL = keep every version. Existing targets stay NULL on upgrade (nothing is deleted); new targets get NEW_KEEP.
        if "keep_last" not in tc: c.execute("ALTER TABLE cfg_targets ADD COLUMN keep_last INTEGER")
        if "last_prune" not in tc: c.execute("ALTER TABLE cfg_targets ADD COLUMN last_prune TEXT")
        if "pinned" not in [r[1] for r in c.execute("PRAGMA table_info(cfg_versions)")]: c.execute("ALTER TABLE cfg_versions ADD COLUMN pinned INTEGER DEFAULT 0")
        tc = [r[1] for r in c.execute("PRAGMA table_info(cfg_targets)")]
        # Default ON: versions referenced by any drift row (open or closed) are protected from keep-N prune.
        if "protect_closed_drift" not in tc:
            c.execute("ALTER TABLE cfg_targets ADD COLUMN protect_closed_drift INTEGER DEFAULT 1")

def normalize(text):
    out = []
    for l in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        l = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", l).rstrip()
        if any(re.match(rx, l) for rx in VOLATILE): continue
        out.append(l)
    while out and not out[0].strip(): out.pop(0)
    while out and not out[-1].strip(): out.pop()
    return "\n".join(out) + "\n"

def latest(aid): return q("SELECT * FROM cfg_versions WHERE asset_id=? ORDER BY id DESC LIMIT 1", (aid,), one=True)
def baseline(aid): return q("SELECT * FROM cfg_versions WHERE asset_id=? AND baseline=1 ORDER BY id DESC LIMIT 1", (aid,), one=True)

def diff_counts(a, b):
    add = rem = 0
    for l in difflib.unified_diff((a or "").splitlines(), (b or "").splitlines(), lineterm="", n=0):
        if l.startswith("+") and not l.startswith("+++"): add += 1
        elif l.startswith("-") and not l.startswith("---"): rem += 1
    return add, rem

def open_change_for(aid):
    """an authorized change that lists this asset and whose window is open (in progress, or started up to 1 h early / ended within a day)
    -> drift is expected. Anything else is an unauthorized change (alert + Change metrics)."""
    return q("""SELECT c.id, c.title, c.status FROM changes c JOIN change_items i ON i.change_id=c.id AND i.kind='asset' AND i.ref_id=?
                WHERE c.status IN ('Approved','Scheduled','In Progress','Implementing','Completed') AND (c.status IN ('In Progress','Implementing')
                       OR (c.status='Completed' AND COALESCE(NULLIF(c.actual_end,''), NULLIF(c.closed_ts,''), c.end) >= datetime('now','localtime','-30 minutes'))
                       OR (c.status!='Completed' AND (c.end IS NULL OR c.end='' OR c.end >= datetime('now','localtime','-30 minutes'))))
                  AND (c.status='In Progress' OR c.start IS NULL OR c.start='' OR c.start <= datetime('now','localtime','+1 hour'))
                ORDER BY c.id DESC LIMIT 1""", (aid,), one=True)

# Read-only SSH exec collectors (one exec channel per command; no interactive shell, no config mode).
# RouterOS `/export` omits defaults, so the hardening-relevant menus are also exported `verbose` (defaults visible).
ROS_VERBOSE = ("/ip service", "/ip ssh", "/user settings", "/system ntp client", "/snmp", "/snmp community", "/ip neighbor discovery-settings",
               "/tool mac-server", "/tool mac-server mac-winbox", "/tool bandwidth-server", "/system logging action", "/system note", "/ip dns", "/ip proxy", "/ip socks")
EXEC_CMDS = {"juniper": ("show configuration | display set | no-more",),   # set-form: one line per statement, easy to diff and to check (Junos hardening checks read it)
             "vyos": ("/opt/vyatta/bin/vyatta-op-cmd-wrapper show configuration commands",),
             "mikrotik": ("/export terse",) + tuple(f"{m} export verbose terse" for m in ROS_VERBOSE),
             "pfsense": ("cat /conf/config.xml",)}

def ssh_exec_many(host, port, user, pw, cmds, timeout=90):
    """Run read-only commands over separate SSH exec channels; output joined under `# MMIT_CMD <cmd>` headers."""
    import paramiko
    from ..db import DATA_DIR
    cl = paramiko.SSHClient(); from .. import sshpin; sshpin.apply(cl, host, port or 22)
    from .. import sshpin as _sp; _sp.connect(cl, host, port, username=user, password=pw, timeout=15, allow_agent=False, look_for_keys=False)
    try:
        out = []
        for c in cmds:
            _, o, e = exec_validated_ssh(cl, c, timeout=timeout)
            out.append(f"# MMIT_CMD {c}\n" + (o.read() + e.read()).decode(errors="replace").replace("\r\n", "\n"))
        return "\n".join(out)
    finally: cl.close()

MARKERS = {"ftd": ("# MMIT_FTD_FDM",), "fortinet": ("config firewall policy", "config system global"), "paloalto": ("<config", "set deviceconfig", "rulebase"),
           "cisco": ("hostname ", "interface "), "arista": ("hostname ", "interface "), "juniper": ("system {", "set system"), "f5": ("ltm ", "sys "),
           "vyos": ("set system host-name", "set interfaces "), "mikrotik": ("/interface ", "/ip address"), "pfsense": ("</pfsense>",)}
def incomplete(vendor, body):
    """Reason the text is not a device configuration (login banner / prompt / no config markers), else None."""
    b = body or ""
    if re.search(r"\(Press 'a' to accept\):", b): return "login banner prompt only — not a configuration"
    mk = MARKERS.get(vendor)
    if mk and not any(m in b for m in mk): return "no configuration content found"
    return None

NEW_KEEP = 14      # default for backup connections created after this release only

def protected_ids(aid):
    """Versions retention may never delete: newest (last good), any baseline (current or historic), pinned, tied to a change,
    referenced by an Open drift record, and (default) versions referenced by closed/superseded/reverted drift so history diffs stay available.
    Per-target `protect_closed_drift` (NULL/1 = protect, 0 = allow prune of closed-drift-only versions)."""
    t = q("SELECT protect_closed_drift FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    protect_closed = True if not t or t["protect_closed_drift"] is None or int(t["protect_closed_drift"] or 0) == 1 else False
    if protect_closed:
        rows = q("""SELECT id FROM cfg_versions WHERE asset_id=? AND (baseline=1 OR COALESCE(pinned,0)=1 OR change_id IS NOT NULL
                  OR id IN (SELECT version_id FROM cfg_drift WHERE asset_id=? AND status IS NOT NULL AND version_id IS NOT NULL)
                  OR id IN (SELECT baseline_id FROM cfg_drift WHERE asset_id=? AND status IS NOT NULL AND baseline_id IS NOT NULL))""", (aid, aid, aid))
    else:
        rows = q("""SELECT id FROM cfg_versions WHERE asset_id=? AND (baseline=1 OR COALESCE(pinned,0)=1 OR change_id IS NOT NULL
                  OR id IN (SELECT version_id FROM cfg_drift WHERE asset_id=? AND status='Open' AND version_id IS NOT NULL)
                  OR id IN (SELECT baseline_id FROM cfg_drift WHERE asset_id=? AND status='Open' AND baseline_id IS NOT NULL))""", (aid, aid, aid))
    last = latest(aid)
    out = {r["id"] for r in rows} | ({last["id"]} if last else set())
    try:
        from . import cfgcopy
        out |= cfgcopy.pending_version_ids(aid)   # pending/failed offsite copies must stay local
    except Exception: pass
    return out

def prune_plan(aid, keep):
    """-> list of version ids retention would delete: changed versions beyond the newest `keep`, minus protected ones.
    keep None/<1 = keep everything (returns [])."""
    if not keep or keep < 1: return []
    ids = [r["id"] for r in q("SELECT id FROM cfg_versions WHERE asset_id=? ORDER BY id DESC", (aid,))]
    prot = protected_ids(aid)
    return [i for i in ids[keep:] if i not in prot]

def prune(aid):
    """Apply the target's keep_last (only if the owner set one). Bounded: one asset, ids only. -> number deleted."""
    t = q("SELECT keep_last FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    ids = prune_plan(aid, t and t["keep_last"])
    for i in ids: ex("DELETE FROM cfg_versions WHERE id=? AND asset_id=?", (i, aid))
    if ids: ex("UPDATE cfg_targets SET last_prune=? WHERE asset_id=?", (f"{now()} removed {len(ids)} old version(s) (keep last {t['keep_last']})", aid))
    return len(ids)

def store(aid, text, source, who, note=""):
    r = _store(aid, text, source, who, note)
    if r[1]:
        try:   # one alert per unapproved change: the backup-to-backup check (CONFIG_UNAPPROVED_CHANGE) replaces the old config-drift alert
            from . import cfgchanges; cfgchanges.check_asset(aid, who)
        except Exception: pass
        try:
            from . import cfgcopy
            ver = q("SELECT sha FROM cfg_versions WHERE id=?", (r[0],), one=True)
            if ver: cfgcopy.on_new_version(aid, r[0], ver["sha"])
        except Exception: pass
        prune(aid)
    return r

def _store(aid, text, source, who, note=""):
    """save a new version if the normalized config changed; evaluate drift. -> (version_id|None, changed, drift_id|None)"""
    body = normalize(text); sha = hashlib.sha256(body.encode()).hexdigest(); last = latest(aid)
    if last and last["sha"] == sha:
        ex("UPDATE cfg_targets SET last_pull=?, last_status=? WHERE asset_id=?", (now(), f"checked — unchanged since version #{last['id']} (no new copy stored)", aid)); return last["id"], False, None
    vid = ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who,note) VALUES(?,?,?,?,?,?,?,?)", (aid, now(), sha, len(body), body, source, who, note))
    ex("UPDATE cfg_targets SET last_pull=?, last_status=? WHERE asset_id=?", (now(), f"new version #{vid}", aid))
    try:   # signed CIS attestations whose device facts changed go back to Not Reviewed
        from . import cisattest; cisattest.after_config_change(aid, body, f"config version #{vid}")
    except Exception: pass
    try:   # network STIG proofs (B-10): evaluate the new version, store evidence artifacts
        from ..compliance import net_proofs; net_proofs.on_config(aid, body, vid, "config version")
    except Exception: pass
    b = baseline(aid)
    if not b:  # first config becomes the baseline until someone approves another
        if not last: ex("UPDATE cfg_versions SET baseline=1, baseline_by='auto (first backup)', baseline_ts=? WHERE id=?", (now(), vid))
        return vid, True, None
    if b["sha"] == sha:
        ex("UPDATE cfg_drift SET status='Reverted', resolved_ts=? WHERE asset_id=? AND status='Open'", (now(), aid)); return vid, True, None
    add, rem = diff_counts(b["body"], body); ch = open_change_for(aid)
    ex("UPDATE cfg_drift SET status='Superseded', resolved_ts=? WHERE asset_id=? AND status='Open'", (now(), aid))
    did = ex("INSERT INTO cfg_drift(asset_id,version_id,baseline_id,ts,added,removed,change_id,expected) VALUES(?,?,?,?,?,?,?,?)",
             (aid, vid, b["id"], now(), add, rem, ch["id"] if ch else None, 1 if ch else 0))
    if ch: ex("UPDATE cfg_versions SET change_id=? WHERE id=?", (ch["id"], vid))
    return vid, True, did

# ---------- fetchers ----------
def _creds(t):
    """Credential for exactly this connection's method: its selected vault credential, else this device's saved device
    credential FOR THE SAME METHOD. Never falls back to a credential of another method (an API token is not an SSH login)."""
    if t.get("cred_id"):
        c = scanner.cred_get(int(t["cred_id"]))
        if c: return {"username": c.get("username"), "password": c.get("secret"), "api_key": c.get("secret"), "port": c.get("port")}
        return {}
    dc = q("SELECT * FROM device_creds WHERE asset_id=? AND enabled=1 AND method=?", (t["asset_id"], t.get("method") or "api"), one=True)
    if dc: d = scanner._dec(dc["creds_enc"]) or {}; d.setdefault("api_key", d.get("key") or d.get("token")); return d
    return {}

API_BASIC = ("f5", "arista", "ftd")   # REST APIs that authenticate with username + password, not a key/token

def auth_problem(t):
    """Actionable reason the connection cannot authenticate, checked BEFORE connecting (None = has what it needs)."""
    m = t.get("method")
    if m == "manual": return None
    cr = _creds(t)
    if m == "ssh" and not (cr.get("username") and cr.get("password")):
        return "no SSH login is attached to this connection — Edit connection and pick a saved SSH credential (username + password), or switch the method to API"
    if m == "api" and t.get("vendor") in API_BASIC:
        if not (cr.get("username") and cr.get("password")):
            return f"{VENDORS.get(t.get('vendor'))} API uses a username + password (Basic auth) — Edit connection and pick a saved credential with both, or add an API device credential under Monitoring"
        return None
    if m == "api" and not cr.get("api_key"):
        return "no API key/token is attached to this connection — Edit connection and pick a saved API credential, add an API device credential under Monitoring, or switch the method to SSH"
    return None

def cred_label(t):
    """Safe display: credential reference name/kind + SSH username. Never secret values."""
    if t.get("cred_id"):
        c = q("SELECT name, kind, username FROM vault_creds WHERE id=?", (t["cred_id"],), one=True)
        return f"vault: {c['name']} ({c['kind']}{', user ' + c['username'] if c['username'] else ''})" if c else "vault credential (not visible / removed)"
    dc = q("SELECT id FROM device_creds WHERE asset_id=? AND enabled=1 AND method=?", (t["asset_id"], t.get("method")), one=True)
    return f"device credential ({(t.get('method') or '').upper()}, Monitoring)" if dc else "none"

def _connector():
    """The optional IOS XE (C8kv) connector, app/p4/iosxe.py, or None when it is not installed (public build without it).
    This is the only place netcfg reaches the connector, so removing that one module leaves config backup and B-64 working."""
    try:
        from . import iosxe
        return iosxe
    except ImportError:
        return None

def fetch(t, a):
    fx = os.environ.get("ITOPS_CFG_FIXTURE_DIR")  # lab/test hook: read {dir}/{asset_id}.cfg instead of touching a device
    if fx:
        p = os.path.join(fx, f"{a['id']}.cfg")
        if os.path.exists(p): return open(p).read()
    v, m, host = t["vendor"], t["method"], t.get("host") or a["ip"]; cr = _creds(t)
    if not cr: raise RuntimeError("no credential (pick a vault credential, or add an API/SSH device credential under Monitoring)")
    vt = bool(t.get("verify_tls")); port = t.get("port")
    if m == "api":
        base = f"https://{host}:{port or 443}"
        if v == "paloalto":   # Panorama-managed firewalls: effective-running (local + pushed); see panos.py
            from . import panos
            def get(cmd):
                r = httpx.get(f"{base}/api/", params={"type": "op", "cmd": cmd}, headers={"X-PAN-KEY": cr.get("api_key") or ""}, verify=vt, timeout=60)
                r.raise_for_status(); return r.text
            return panos.running_config(get)[0]
        if v == "fortinet":
            r = httpx.get(f"{base}/api/v2/monitor/system/config/backup", params={"scope": "global"}, headers={"Authorization": f"Bearer {cr.get('api_key')}"}, verify=vt, timeout=60)
            r.raise_for_status(); return r.text
        if v == "arista":
            r = httpx.post(f"{base}/command-api", json={"jsonrpc": "2.0", "method": "runCmds", "id": 1, "params": {"version": 1, "cmds": ["enable", "show running-config"], "format": "text"}},
                           auth=(cr.get("username"), cr.get("password")), verify=vt, timeout=60)
            r.raise_for_status(); return r.json()["result"][1]["output"]
        if v == "f5":
            r = httpx.post(f"{base}/mgmt/tm/util/bash", json={"command": "run", "utilCmdArgs": f"-c \"{F5_BASH}\""},
                           auth=(cr.get("username"), cr.get("password")), verify=vt, timeout=90)
            r.raise_for_status(); return r.json().get("commandResult", "")
        if v == "ftd":   # FDM REST, read-only GETs; token revoked after the export
            from . import ftd
            with ftd.session(host, port, cr.get("username"), cr.get("password"), vt) as get: return ftd.export(get)
        raise RuntimeError(f"{v} has no API method — use SSH")
    if v in EXEC_CMDS:
        return ssh_exec_many(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), EXEC_CMDS[v])
    if v == "fortinet":   # bounded interactive session: recognised login banner (opt-in) -> prompt -> show -> pager
        from . import fwssh
        try: return fwssh.open_and_run(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), SSH_CMD[v], bool(t.get("accept_banner")))
        except fwssh.SessionError as e: raise RuntimeError(str(e))
    txt = scanner._ssh_shell(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), SSH_CMD[v], **({"done": SSH_DONE[v]} if v in SSH_DONE else {}))
    c8 = _connector()
    if v == "cisco" and c8:   # connector present: redacted before it is stored; empty, denied or short: say plainly that the config is not readable
        return c8.backup_text(host, port or cr.get("port") or 22, cr.get("username"), cr.get("password"), txt)
    return txt

def _pull_why(e):
    """Plain reason for a failed pull; the raw error stays at the end for support."""
    if type(e).__name__ == "ConfigNotReadable": return str(e)
    code = getattr(getattr(e, "response", None), "status_code", None); raw = f"{type(e).__name__}: {str(e)[:160]}"
    if code in (401, 403):
        return (f"the device refused to hand over its config (HTTP {code}). The account can sign in but isn't allowed to download the "
                f"configuration: give its admin profile read access to configuration backup, or switch this connection to SSH. [{raw}]")
    if isinstance(e, (httpx.ConnectError, httpx.ConnectTimeout, TimeoutError, ConnectionError, OSError)) and not code:
        return f"couldn't reach the device: check the IP/port and that MMIT's server can reach it. [{raw}]"
    return raw

def pull(aid, who="scheduler"):
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (aid,), one=True); a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not t or not a: raise HTTPException(404)
    nxt = (dt.datetime.now() + dt.timedelta(hours=t["interval_hours"] or 24)).strftime("%Y-%m-%d %H:%M:%S")
    fx = os.environ.get("ITOPS_CFG_FIXTURE_DIR")
    if not (fx and os.path.exists(os.path.join(fx, f"{aid}.cfg"))):  # test hook files stand in for a device
        why = auth_problem(dict(t))
        if why:  # configuration gap, not a device/credential failure: no connection attempted, no alert
            ex("UPDATE cfg_targets SET last_pull=?, last_status=?, next_pull=? WHERE asset_id=?", (now(), f"NOT CONFIGURED: {why}", nxt, aid)); return None
    try: text = fetch(dict(t), a)
    except Exception as e:
        ex("UPDATE cfg_targets SET last_pull=?, last_status=?, next_pull=? WHERE asset_id=?", (now(), f"FAILED: {_pull_why(e)}", nxt, aid))
        alerts.fire("config-backup", "Medium", f"Config backup failed for {a['name']}: {type(e).__name__} {str(e)[:120]}")
        if t["vendor"] == "cisco" and _connector(): _connector().on_pull(aid, e)
        return None
    if len(normalize(text).strip()) < 20:
        ex("UPDATE cfg_targets SET last_pull=?, last_status=?, next_pull=? WHERE asset_id=?", (now(), "FAILED: empty config returned", nxt, aid)); return None
    why = incomplete(t["vendor"], text)
    if why:   # never store a banner/prompt fragment as a config version
        ex("UPDATE cfg_targets SET last_pull=?, last_status=?, next_pull=? WHERE asset_id=?", (now(), f"FAILED: {why} (nothing saved)", nxt, aid)); return None
    r = store(aid, text, f"{t['method']} pull", who); ex("UPDATE cfg_targets SET next_pull=? WHERE asset_id=?", (nxt, aid))
    if t["vendor"] == "cisco" and t["method"] == "ssh" and _connector(): _connector().on_pull(aid)
    return r

def tick():
    for t in q("SELECT asset_id FROM cfg_targets WHERE enabled=1 AND (next_pull IS NULL OR next_pull <= ?)", (now(),)): pull(t["asset_id"])

def guess_vendor(a):
    v = " ".join(str(a.get(k) or "") for k in ("vendor", "model", "os_version", "name")).lower()
    for k, keys in (("paloalto", ("palo", "pan-os")), ("fortinet", ("forti",)), ("arista", ("arista", "eos")), ("juniper", ("juniper", "junos", "srx", "mx")),
                    ("f5", ("f5", "big-ip", "bigip")), ("ftd", ("firepower", "ftd")),
                    ("pfsense", ("pfsense", "netgate")), ("vyos", ("vyos", "vyatta")), ("mikrotik", ("mikrotik", "routeros")), ("cisco", ("cisco", "ios", "nx-os", "catalyst", "nexus"))):
        if any(x in v for x in keys): return k
    return ""

# ---------- routes ----------
@router.get("/netcfg", response_class=HTMLResponse)
def netcfg_home(request: Request, msg: str = "", u=Depends(user)):
    tg = q("""SELECT t.*, a.name, a.ip, a.type, (SELECT COUNT(*) FROM cfg_versions v WHERE v.asset_id=t.asset_id) nv,
              (SELECT id FROM cfg_versions v WHERE v.asset_id=t.asset_id AND baseline=1 ORDER BY id DESC LIMIT 1) bid,
              (SELECT COUNT(*) FROM cfg_drift d WHERE d.asset_id=t.asset_id AND d.status='Open') ndrift FROM cfg_targets t JOIN assets a ON a.id=t.asset_id ORDER BY a.name""")
    drift = q("""SELECT d.*, a.name FROM cfg_drift d JOIN assets a ON a.id=d.asset_id WHERE d.status='Open' ORDER BY d.id DESC""")
    have = {t["asset_id"] for t in tg}
    cand = [dict(a, gv=guess_vendor(a)) for a in q("SELECT * FROM assets WHERE type IN ('Firewall','Switch','Router','Load Balancer','Network') ORDER BY name") if a["id"] not in have]
    return render(request, "netcfg.html", u, tg=tg, drift=drift, cand=cand, vendors=VENDORS, methods=METHODS, msg=msg,
                  creds=q("SELECT id, name, kind FROM vault_creds ORDER BY name"), ndest=q("SELECT COUNT(*) n FROM cfg_destinations", one=True)["n"])

@router.post("/netcfg/targets")
def netcfg_add(u=Depends(user), asset_id: int = Form(...), vendor: str = Form(...), method: str = Form("ssh"), cred_id: str = Form(""), host: str = Form(""),
               port: str = Form(""), interval_hours: int = Form(24), verify_tls: str = Form("")):
    require(u, *NET_ROLES)
    from . import tenancy as ten
    av = q("SELECT id, ip, org_id FROM assets WHERE id=?", (asset_id,), one=True)  # SCOPE_HOOK: visible device only
    if not av: raise HTTPException(404, "Device not found")
    if not u.get("is_platform_admin"):
        ten.owned_write(u, av["org_id"])
        if host.strip() and host.strip() != (av["ip"] or ""): raise HTTPException(403, "Tenants cannot point a device connection at another host")
    if cred_id.isdigit():
        cv = ten.q_raw("SELECT org_id FROM vault_creds WHERE id=?", (int(cred_id),))
        if not cv or (not u.get("is_platform_admin") and cv[0]["org_id"] != av["org_id"]) or not q("SELECT id FROM vault_creds WHERE id=?", (int(cred_id),), one=True):
            raise HTTPException(404, "Credential not found")
    if vendor not in VENDORS or method not in METHODS[vendor] + ["manual"]: return go("/netcfg", f"{VENDORS.get(vendor, vendor)} supports {', '.join(METHODS.get(vendor, []))}")
    ex("""INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,host,port,interval_hours,verify_tls,who,next_pull,keep_last) VALUES(?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(asset_id) DO UPDATE SET vendor=excluded.vendor, method=excluded.method, cred_id=excluded.cred_id, host=excluded.host, port=excluded.port,
          interval_hours=excluded.interval_hours, verify_tls=excluded.verify_tls""",
       (asset_id, vendor, method, int(cred_id) if cred_id.isdigit() else None, host.strip() or None, int(port) if port.isdigit() else None, max(1, interval_hours),
        1 if verify_tls else 0, u["username"], now() if method != "manual" else "9999", NEW_KEEP))
    audit(u, f"config backup target asset #{asset_id} {vendor}/{method} every {interval_hours}h")
    if method == "api" and not verify_tls: audit(u, f"SECURITY: TLS certificate verification DISABLED for config backup of asset #{asset_id} (per-device opt-out)")
    return go(f"/netcfg/{asset_id}", "Backup target saved")

def _target_guard(request, u, aid):
    """Edit/delete guard: role, visible device (404), write on its org (403), same-origin."""
    require(u, *NET_ROLES)
    from . import tenancy as ten, fwretrieve
    fwretrieve._same_origin(request)
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)  # SCOPE_HOOK
    if not a: raise HTTPException(404, "Device not found")
    if not u.get("is_platform_admin"): ten.owned_write(u, a["org_id"])
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    if not t: raise HTTPException(404, "No backup connection for this device")
    return a, dict(t)

def _asset_guard(u, aid, write=True):
    """Network/ISSO + visible asset (404) + org role. Writes: owned_write (other tenant/unassigned → 404, readonly → 403).
    Reads: require_org_access. Global admin always allowed. Used by upload/pull and shared with version/target guards."""
    require(u, *NET_ROLES)
    from . import tenancy as ten
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)  # SCOPE_HOOK
    if not a: raise HTTPException(404, "Device not found")
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, a["org_id"])
        else: ten.require_org_access(u, a.get("org_id"), write=False)
    return a

def can_edit(u, a):
    from . import tenancy as ten
    if u.get("is_platform_admin"): return True
    if not any(g in (u.get("groups") or "") for g in NET_ROLES): return False
    try: ten.owned_write(u, a["org_id"]); return True   # same rule the edit/delete routes enforce (readonly members -> False)
    except HTTPException: return False

@router.post("/netcfg/{aid:int}/target")
def netcfg_edit(request: Request, aid: int, u=Depends(user), method: str = Form(...), cred_id: str = Form(""), port: str = Form(""),
                interval_hours: str = Form(""), enabled: str = Form(""), clear_cred: str = Form(""), accept_banner: str = Form("")):
    """Change method / credential / port / schedule on an existing connection. Blank credential = keep; clearing is explicit.
    Versions, baseline and schedule are preserved."""
    a, t = _target_guard(request, u, aid)
    from . import tenancy as ten
    if method not in METHODS.get(t["vendor"], []) + ["manual"]: return go(f"/netcfg/{aid}", f"{VENDORS.get(t['vendor'], t['vendor'])} supports {', '.join(METHODS.get(t['vendor'], []))}")
    new = dict(t, method=method)
    if clear_cred == "yes": new["cred_id"] = None
    elif cred_id.isdigit():
        cv = ten.q_raw("SELECT org_id FROM vault_creds WHERE id=?", (int(cred_id),))
        if not cv or cv[0]["org_id"] != a["org_id"] or not q("SELECT id FROM vault_creds WHERE id=?", (int(cred_id),), one=True):
            raise HTTPException(404, "Credential not found")
        new["cred_id"] = int(cred_id)
    if port.strip(): 
        if not port.strip().isdigit() or not 0 < int(port) < 65536: return go(f"/netcfg/{aid}", "Port must be 1-65535")
        new["port"] = int(port)
    elif method != t["method"]: new["port"] = None   # default port for the new transport
    if interval_hours.strip().isdigit(): new["interval_hours"] = max(1, int(interval_hours))
    new["enabled"] = 1 if enabled == "1" else 0 if enabled == "0" else t["enabled"]
    new["accept_banner"] = 1 if (accept_banner == "1" and t["vendor"] == "fortinet" and method == "ssh") else 0
    why = auth_problem(new)
    if why: return go(f"/netcfg/{aid}", f"Not saved — {why}")
    ex("UPDATE cfg_targets SET method=?, cred_id=?, port=?, interval_hours=?, enabled=?, accept_banner=? WHERE asset_id=?",
       (new["method"], new["cred_id"], new["port"], new["interval_hours"], new["enabled"], new["accept_banner"], aid))
    audit(u, f"config backup connection asset #{aid} edited: method {t['method']}->{new['method']}, credential {'changed' if new['cred_id'] != t['cred_id'] else 'unchanged'}, accept login banner {'on' if new['accept_banner'] else 'off'}")
    return go(f"/netcfg/{aid}", f"Connection updated ({new['method'].upper()}). Use Pull now to retry.")

@router.post("/netcfg/{aid:int}/target/delete")
def netcfg_delete(request: Request, aid: int, u=Depends(user), confirm: str = Form("")):
    """Remove the scheduled backup connection only. CMDB asset, credentials (vault/device), versions, baseline and drift history are kept."""
    a, t = _target_guard(request, u, aid)
    if confirm != "yes": return go(f"/netcfg/{aid}", "Not deleted — tick the confirmation box to remove the scheduled backup connection")
    ex("DELETE FROM cfg_targets WHERE asset_id=?", (aid,))
    audit(u, f"config backup connection removed for asset #{aid} ({t['vendor']}/{t['method']}); version history kept")
    return go(f"/netcfg/{aid}", "Backup connection removed. Scheduled pulls stopped; saved versions, baseline and credentials were kept.")

@router.get("/netcfg/{aid:int}", response_class=HTMLResponse)
def netcfg_asset(request: Request, aid: int, msg: str = "", u=Depends(user)):
    a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    vs = q("SELECT id, ts, sha, size, source, who, note, baseline, baseline_by, baseline_ts, change_id, COALESCE(pinned,0) pinned FROM cfg_versions WHERE asset_id=? ORDER BY id DESC", (aid,))
    t = q("SELECT * FROM cfg_targets WHERE asset_id=?", (aid,), one=True); ce = can_edit(u, a)
    for v in vs: v["incomplete"] = incomplete(t["vendor"] if t else None, (q("SELECT body FROM cfg_versions WHERE id=?", (v["id"],), one=True) or {}).get("body"))
    tv = dict(t, cred=cred_label(dict(t)) if ce else None, problem=auth_problem(dict(t)), port_eff=t["port"] or (443 if t["method"] == "api" else 22 if t["method"] == "ssh" else None),
              host_eff=t["host"] or a["ip"]) if t else None
    from . import cfgcopy
    copies = q("SELECT c.id, c.version_id, c.status, c.last_error, c.attempts, c.updated, d.label dest_label FROM cfg_copies c LEFT JOIN cfg_destinations d ON d.id=c.dest_id WHERE c.asset_id=? ORDER BY c.id DESC LIMIT 40", (aid,))
    dests = cfgcopy._visible_dests(a.get("org_id")) if ce else []
    cur_dest = (t or {}).get("dest_id") if t else None
    return render(request, "netcfg_asset.html", u, a=a, t=tv, can_edit=ce, c8kv=bool(_connector()), ecreds=q("SELECT id, name, kind, username FROM vault_creds WHERE org_id IS ? ORDER BY name", (a["org_id"],)) if ce else [], vs=vs, b=baseline(aid),
                  drift=q("SELECT * FROM cfg_drift WHERE asset_id=? ORDER BY id DESC LIMIT 30", (aid,)), och=open_change_for(aid), vendors=VENDORS, methods=METHODS, msg=msg,
                  creds=q("SELECT id, name, kind FROM vault_creds ORDER BY name"), dests=dests, cur_dest=cur_dest, copies=copies, raw_ok=raw_allowed(u, a.get("org_id")),
                  hk=(__import__("app.sshpin", fromlist=["x"]).get(t["host"] or a["ip"], t["port"] or 22) if t and t["method"] == "ssh" else None))

def _hostkey_target(u, aid):
    """Administrator guard for host-key actions: platform admin or tenant admin of the device's org (same role as raw config), device in scope, same-origin."""
    from . import fwretrieve
    a = _asset_guard(u, aid, write=True)
    if not raw_allowed(u, a.get("org_id")): raise HTTPException(403, "Accepting an SSH host key is for administrators")
    t = q("SELECT host, port, method FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    return a, ((t or {}).get("host") or a.get("ip")), int((t or {}).get("port") or 22)

@router.post("/netcfg/{aid:int}/hostkey/accept")
def netcfg_hostkey_accept(request: Request, aid: int, u=Depends(user)):
    from .. import sshpin, security
    a, host, port = _hostkey_target(u, aid)
    ok_, msg = sshpin.accept_pending(host, port, u["username"])
    return go(f"/netcfg/{aid}", msg)

@router.post("/netcfg/{aid:int}/hostkey/forget")
def netcfg_hostkey_forget(request: Request, aid: int, u=Depends(user)):
    from .. import sshpin
    a, host, port = _hostkey_target(u, aid)
    done = sshpin.forget(host, port, u["username"])
    return go(f"/netcfg/{aid}", "SSH host key pin removed: the next connection pins the key the device presents" if done else "No pinned SSH host key for this device")

@router.post("/netcfg/{aid:int}/pull")
def netcfg_pull(aid: int, u=Depends(user)):
    _asset_guard(u, aid, write=True); r = pull(aid, u["username"]); audit(u, f"config pull asset #{aid}")
    t = q("SELECT last_status FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    if not r: return go(f"/netcfg/{aid}", f"Backup failed — {t['last_status']}")
    return go(f"/netcfg/{aid}", ("New version #%d saved" % r[0] if r[1] else "Config unchanged since version #%d" % r[0]) + (f" — DRIFT #{r[2]} vs approved baseline" if r[2] else ""))

@router.post("/netcfg/{aid:int}/upload")
async def netcfg_upload(aid: int, u=Depends(user), file: UploadFile = File(None), text: str = Form(""), note: str = Form("")):
    """Manual config upload. Same tenant write rules as download/pin: Network/ISSO + non-readonly in the device's org (404 other tenant)."""
    a = _asset_guard(u, aid, write=True)
    body = (await sec.read_upload_limited(file, allow_ext={".cfg", ".txt", ".conf", ".xml", ".config"})).decode("utf-8", "replace") if file and file.filename else text
    if len(body.strip()) < 5: return go(f"/netcfg/{aid}", "Paste or upload a config")
    if not q("SELECT 1 FROM cfg_targets WHERE asset_id=?", (aid,), one=True):
        ex("INSERT INTO cfg_targets(asset_id,vendor,method,interval_hours,who,next_pull,keep_last) VALUES(?,?,?,?,?,?,?)", (aid, guess_vendor(a) or "cisco", "manual", 24, u["username"], "9999", NEW_KEEP))
    vid, ch, did = store(aid, body, "upload", u["username"], note); audit(u, f"uploaded config for asset #{aid} -> version #{vid}")
    return go(f"/netcfg/{aid}", (f"Version #{vid} saved" if ch else f"Identical to version #{vid}") + (f" — DRIFT #{did}" if did else ""))

def raw_allowed(u, org_id):
    """Un-redacted config text (password hashes, SNMP communities, keys) is for administrators only: global admins and the tenant administrators of the device's own organization."""
    from . import tenancy as ten
    if u.get("is_platform_admin"): return True
    return org_id is not None and int(org_id) in ten.admin_orgs(u)

def shown_body(vid, a, u, raw, what):
    """-> (text, label). Redacted unless an administrator asked for raw; every raw read is audited, a refused attempt too."""
    from .cfgredact import redact
    body = (q("SELECT body FROM cfg_versions WHERE id=?", (vid,), one=True) or {}).get("body") or ""
    if raw:
        if not raw_allowed(u, a.get("org_id")):
            audit(u, f"DENIED raw config {what} version #{vid} asset #{a['id']}: administrator role required"); raise HTTPException(403, "Un-redacted configuration is for administrators only")
        audit(u, f"RAW (un-redacted) config {what} version #{vid} asset #{a['id']}"); return body, "raw"
    t = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (a["id"],), one=True)
    audit(u, f"{what} config version #{vid} (secrets redacted)"); return redact(body, (t or {}).get("vendor")), "redacted"

@router.get("/netcfg/version/{vid}", response_class=PlainTextResponse)
def netcfg_raw(vid: int, raw: int = 0, u=Depends(user)):
    v, a = _version_guard(u, vid, write=False)
    body, lab = shown_body(vid, a, u, raw, "viewed")
    return PlainTextResponse(body, headers={"Content-Disposition": f'inline; filename="asset{a["id"]}-v{vid}{"-redacted" if lab == "redacted" else ""}.cfg"', "Cache-Control": "no-store"})

def _version_guard(u, vid, write):
    """Version in caller's scope (404 otherwise; SCOPE_HOOK filters cfg_versions through assets) + org role.
    write=True uses owned_write (other tenant/unassigned → 404, readonly → 403). write=False allows readonly members."""
    from . import tenancy as ten
    require(u, *NET_ROLES)
    v = q("SELECT id, asset_id, sha, size, ts FROM cfg_versions WHERE id=?", (vid,), one=True)
    a = v and q("SELECT id, name, org_id FROM assets WHERE id=?", (v["asset_id"],), one=True)
    if not v or not a: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        if write: ten.owned_write(u, a.get("org_id"))
        else: ten.require_org_access(u, a.get("org_id"), write=False)
    return v, a

@router.get("/netcfg/version/{vid}/download")
def netcfg_download(vid: int, raw: int = 0, u=Depends(user)):
    """Download the stored (normalized) config text, secrets redacted. Network/ISSO role and a non-read-only role in the device's org; ?raw=1 additionally needs an administrator role."""
    from fastapi.responses import Response
    v, a = _version_guard(u, vid, write=True)
    body, lab = shown_body(vid, a, u, raw, "downloaded")
    return Response(body.encode("utf-8"), media_type="text/plain; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="asset{a["id"]}-v{vid}-{v["sha"][:8]}{"-redacted" if lab == "redacted" else ""}.cfg"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

@router.post("/netcfg/version/{vid}/pin")
def netcfg_pin(request: Request, vid: int, u=Depends(user), on: str = Form("1")):
    from . import fwretrieve
    fwretrieve._same_origin(request); v, a = _version_guard(u, vid, write=True)
    ex("UPDATE cfg_versions SET pinned=? WHERE id=?", (1 if on == "1" else 0, vid)); audit(u, f"config version #{vid} {'pinned' if on == '1' else 'unpinned'}")
    return go(f"/netcfg/{a['id']}", f"Version #{vid} {'pinned — retention will never delete it' if on == '1' else 'unpinned'}")

@router.post("/netcfg/{aid:int}/retention")
def netcfg_retention(request: Request, aid: int, u=Depends(user), keep_last: str = Form(""), protect_closed_drift: str = Form("0")):
    a, t = _target_guard(request, u, aid)
    k = keep_last.strip()
    if k and not (k.isdigit() and 1 <= int(k) <= 1000): return go(f"/netcfg/{aid}", "Keep last must be a number from 1 to 1000, or blank to keep every version")
    pcd = 1 if protect_closed_drift in ("1", "on", "true", "yes") else 0
    ex("UPDATE cfg_targets SET keep_last=?, protect_closed_drift=? WHERE asset_id=?", (int(k) if k else None, pcd, aid))
    n = len(prune_plan(aid, int(k) if k else None))
    audit(u, f"config retention asset #{aid} keep_last={k or 'all'} protect_closed_drift={pcd}")
    tip = " Closed-drift versions protected." if pcd else " Closed-drift versions may be pruned."
    return go(f"/netcfg/{aid}", (f"Retention saved: keep last {k} changed versions. {n} older unprotected version(s) will be removed after the next new version is saved.{tip}" if k else f"Retention saved: every version is kept.{tip}"))

@router.post("/netcfg/version/{vid}/restore")
def netcfg_restore_authorize(vid: int, u=Depends(user)):
    """Authorize a device-config restore against an in-scope asset — does NOT push config or write the device.

    Readonly tenant roles are denied. Use change control to perform the actual restore.
    """
    from . import tenancy as ten
    require(u, *NET_ROLES)
    v = q("SELECT * FROM cfg_versions WHERE id=?", (vid,), one=True)
    if not v: raise HTTPException(404)
    a = q("SELECT id, name, org_id FROM assets WHERE id=?", (v["asset_id"],), one=True)
    if not a: raise HTTPException(404)
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, a.get("org_id"), write=True)
    audit(u, f"Config backup: restore AUTHORIZED (not executed) version #{vid} asset #{a['id']}")
    return go(f"/netcfg/{a['id']}", f"Restore of version #{vid} authorized but not executed (no device write)")


@router.get("/netcfg/{aid:int}/diff", response_class=HTMLResponse)
def netcfg_diff(request: Request, aid: int, a: int = 0, b: int = 0, mode: str = "side", u=Depends(user)):
    _asset_guard(u, aid, write=False)
    va = q("SELECT * FROM cfg_versions WHERE id=? AND asset_id=?", (a, aid), one=True) if a else baseline(aid)
    vb = q("SELECT * FROM cfg_versions WHERE id=? AND asset_id=?", (b, aid), one=True) if b else latest(aid)
    if not va or not vb: return go(f"/netcfg/{aid}", "Need two versions to compare")
    from .cfgredact import redact   # diffs always use redacted text (a changed secret still shows as a changed marker)
    _t = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (aid,), one=True); _vn = (_t or {}).get("vendor")
    va, vb = dict(va, body=redact(va["body"], _vn)), dict(vb, body=redact(vb["body"], _vn))
    la, lb = va["body"].splitlines(), vb["body"].splitlines(); add, rem = diff_counts(va["body"], vb["body"])
    uni = list(difflib.unified_diff(la, lb, f"version #{va['id']} ({va['ts']})", f"version #{vb['id']} ({vb['ts']})", lineterm="", n=3))
    side = difflib.HtmlDiff(wrapcolumn=90).make_table(la, lb, f"#{va['id']} {va['ts']}", f"#{vb['id']} {vb['ts']}", context=True, numlines=3) if mode == "side" else ""
    from .netcfg_secdiff import analyze_config_drift
    secdiff = analyze_config_drift(va["body"], vb["body"], _vn)
    return render(request, "netcfg_diff.html", u, asset=q("SELECT * FROM assets WHERE id=?", (aid,), one=True), va=va, vb=vb, uni=uni, side=side, add=add, rem=rem, mode=mode,
                  secdiff=secdiff, vs=q("SELECT id, ts, baseline FROM cfg_versions WHERE asset_id=? ORDER BY id DESC", (aid,)))

@router.get("/api/v1/netcfg/{aid}/security-diff")
def api_netcfg_security_diff(request: Request, aid: int, a: int = 0, b: int = 0):
    from . import apiq
    from .apiq import ApiError
    tok = apiq.authenticate(request, "assets:read")
    allowed = apiq.allowed_orgs(tok)
    asset = q("SELECT id, org_id FROM assets WHERE id=?", (aid,), one=True)
    if not asset or (int(asset["org_id"] or 0) not in allowed and 0 not in allowed):
        raise ApiError(404, "not_found", "Asset not found")
    va = q("SELECT * FROM cfg_versions WHERE id=? AND asset_id=?", (a, aid), one=True) if a else baseline(aid)
    vb = q("SELECT * FROM cfg_versions WHERE id=? AND asset_id=?", (b, aid), one=True) if b else latest(aid)
    if not va or not vb:
        raise ApiError(404, "not_found", "Need two config versions to compare")
    from .cfgredact import redact
    from .netcfg_secdiff import analyze_config_drift
    _t = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (aid,), one=True)
    _vn = (_t or {}).get("vendor")
    res = analyze_config_drift(redact(va["body"], _vn), redact(vb["body"], _vn), _vn)
    return {"asset_id": aid, "version_a": va["id"], "version_b": vb["id"], **res}

@router.post("/netcfg/version/{vid}/baseline")
def netcfg_baseline(vid: int, u=Depends(user), change_id: str = Form(""), note: str = Form("")):
    v, a = _version_guard(u, vid, write=True)
    v = q("SELECT * FROM cfg_versions WHERE id=?", (vid,), one=True)  # body for incomplete()
    tv = q("SELECT vendor FROM cfg_targets WHERE asset_id=?", (v["asset_id"],), one=True)
    if incomplete(tv["vendor"] if tv else None, v["body"]): return go(f"/netcfg/{v['asset_id']}", f"Version #{vid} is not a complete configuration and cannot be a baseline")
    cid = int(change_id) if change_id.isdigit() else v["change_id"]
    if cid and not q("SELECT 1 FROM changes WHERE id=?", (cid,), one=True): return go(f"/netcfg/{v['asset_id']}", f"Change #{cid} not found")
    ex("UPDATE cfg_versions SET baseline=0 WHERE asset_id=?", (v["asset_id"],))
    ex("UPDATE cfg_versions SET baseline=1, baseline_by=?, baseline_ts=?, change_id=COALESCE(?, change_id), note=COALESCE(NULLIF(?,''), note) WHERE id=?", (u["username"], now(), cid, note, vid))
    ex("UPDATE cfg_drift SET status='Approved', who=?, resolved_ts=?, change_id=COALESCE(change_id, ?), note=? WHERE asset_id=? AND status='Open'",
       (u["username"], now(), cid, f"accepted as baseline #{vid}", v["asset_id"]))
    if cid:
        try:
            from ..main_p3 import _sysnote
            t = q("SELECT ticket_id FROM changes WHERE id=?", (cid,), one=True)
            if t and t["ticket_id"]: _sysnote(t["ticket_id"], u["username"], f"Config version #{vid} on asset #{v['asset_id']} approved as the new baseline (change #{cid})")
        except Exception: pass
    audit(u, f"approved config version #{vid} as baseline for asset #{v['asset_id']}" + (f" (change #{cid})" if cid else ""))
    return go(f"/netcfg/{v['asset_id']}", f"Version #{vid} is now the approved baseline")

@router.post("/netcfg/drift/{did}/change")
def drift_change(did: int, u=Depends(user)):
    """open an (emergency/retroactive) change record for unapproved drift, so it can be reviewed and either approved as baseline or rolled back"""
    d = q("SELECT d.*, a.name FROM cfg_drift d JOIN assets a ON a.id=d.asset_id WHERE d.id=?", (did,), one=True)
    if not d: raise HTTPException(404)
    _asset_guard(u, d["asset_id"], write=True)
    from ..main import _add_approvals
    cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout) VALUES(?,?,?,?,?,?,?)",
             (f"Review config drift on {d['name']} (+{d['added']}/-{d['removed']})", f"Unapproved configuration drift detected {d['ts']}: version #{d['version_id']} vs approved baseline #{d['baseline_id']}.\n"
              f"Diff: /netcfg/{d['asset_id']}/diff?a={d['baseline_id']}&b={d['version_id']}\nApprove to accept as the new baseline, or roll back to the baseline.",
              "Emergency", "Medium", u["username"], "Pending Approval", f"Restore baseline config version #{d['baseline_id']} (/netcfg/version/{d['baseline_id']})"))
    ex("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", d["asset_id"], d["name"]))
    ex("UPDATE cfg_drift SET change_id=? WHERE id=?", (cid, did)); _add_approvals(cid, "Network")
    audit(u, f"drift #{did} -> change #{cid}"); return go(f"/changes/{cid}", f"Change #{cid} opened for drift #{did}")

@router.post("/netcfg/drift/{did}/ack")
def drift_ack(did: int, u=Depends(user), note: str = Form("")):
    d = q("SELECT * FROM cfg_drift WHERE id=?", (did,), one=True)
    if not d: raise HTTPException(404)
    _asset_guard(u, d["asset_id"], write=True)
    ex("UPDATE cfg_drift SET status='Acknowledged', who=?, resolved_ts=?, note=? WHERE id=?", (u["username"], now(), note or "acknowledged", did)); audit(u, f"acknowledged drift #{did}")
    return go(f"/netcfg/{d['asset_id']}", f"Drift #{did} acknowledged (baseline unchanged)")

def change_configs(cid):
    """config versions captured while a change was open (shown on the change page)"""
    return q("SELECT v.id, v.asset_id, v.ts, v.baseline, a.name FROM cfg_versions v JOIN assets a ON a.id=v.asset_id WHERE v.change_id=? ORDER BY v.id", (cid,))
JINJA = {"netcfg_for_change": change_configs}


# ── Pillar 110: Infrastructure Config Target & Unacknowledged Drift Hygiene ───

def audit_infra_config_drift(*, top_n: int = 25) -> dict:
    """Audit cfg_targets and cfg_drift for disabled TLS verification, failed pulls, and open unexpected configuration drift."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        targets = [dict(r) for r in q("SELECT asset_id, vendor, method, host, verify_tls, enabled, last_status FROM cfg_targets WHERE enabled=1 LIMIT 500")]
    except Exception:
        targets = []
    try:
        open_drift = [dict(r) for r in q("SELECT id, asset_id, added, removed, status, expected, change_id FROM cfg_drift WHERE lower(COALESCE(status,''))='open' AND COALESCE(expected,0)=0 ORDER BY id DESC LIMIT 500")]
    except Exception:
        open_drift = []
    no_tls = [t for t in targets if int(t.get("verify_tls") or 0) == 0 and (t.get("method") or "").lower() in ("https", "rest", "api", "netconf_tls")]
    failed_pull = [t for t in targets if (t.get("last_status") or "").lower() in ("error", "failed")]
    unchanged_drift = [d for d in open_drift if d.get("change_id") is None]
    findings = []
    for d in unchanged_drift[:top_n]:
        findings.append({
            "severity": "high",
            "category": "unapproved_open_config_drift",
            "drift_id": d.get("id"),
            "detail": f"Asset #{d.get('asset_id')} has open unexpected config drift #{d.get('id')} (+{d.get('added')}/-{d.get('removed')} lines) with no linked change ticket.",
        })
    for t in no_tls[:top_n]:
        findings.append({
            "severity": "high",
            "category": "config_target_tls_verify_disabled",
            "asset_id": t.get("asset_id"),
            "detail": f"Config backup target asset #{t.get('asset_id')} ({t.get('host')}) has TLS verification disabled.",
        })
    for t in failed_pull[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "config_target_pull_failed",
            "asset_id": t.get("asset_id"),
            "detail": f"Config backup target asset #{t.get('asset_id')} ({t.get('host')}) last pull status is '{t.get('last_status')}'.",
        })
    score = 100
    score -= min(45, len(unchanged_drift) * 15)
    score -= min(30, len(no_tls) * 15)
    score -= min(25, len(failed_pull) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.infra_config_drift.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "enabled_targets": len(targets),
            "tls_verify_disabled_targets": len(no_tls),
            "failed_pull_targets": len(failed_pull),
            "open_unapproved_drifts": len(unchanged_drift),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/infra-config-drift-audit")
def api_infra_config_drift_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_infra_config_drift(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Infrastructure Config Target & Unacknowledged Drift Hygiene ({data['grade']} / {data['score']})",
            f"- Enabled Targets: {sm['enabled_targets']} | TLS Unverified: {sm['tls_verify_disabled_targets']} | Failed Pulls: {sm['failed_pull_targets']} | Open Unapproved Drift: {sm['open_unapproved_drifts']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
