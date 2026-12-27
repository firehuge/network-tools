"""Compliance profiles (B-05): named, versioned bundles of setting values and assessment parameters, each value with its sources. Applying a profile is a
previewed, e-signed, audited change that writes through the existing settings code; MMIT never picks a side between frameworks silently. Two uses, one data
format: app profiles (platform or org scope, written to MMIT's own settings) and assessment profiles (system or asset scope, thresholds that device checks read
through param()). Baseline equals today's behaviour and applies implicitly. Profile files: app/p4/data/profiles/. Values that need a later backlog item are
listed as pending and change nothing. assert_only values (FIPS, TLS profile) are reported, never set."""
from __future__ import annotations
import csv, io, json, logging, os, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit
from . import tenancy as ten

log = logging.getLogger("mmit.profiles")
router = APIRouter()
DIR = os.path.join(os.path.dirname(__file__), "data", "profiles")
READ_GROUPS = ("Auditor", "ISSO", "Network", "Server")
ASSESS_GROUPS = ("ISSO", "Network", "Server")
SCOPES = ("asset", "org", "platform", "system")

SCHEMA = """
CREATE TABLE IF NOT EXISTS profile_assignment(id INTEGER PRIMARY KEY, scope_kind TEXT NOT NULL CHECK(scope_kind IN ('platform','org','system','asset')), scope_id INTEGER,
  profile_id TEXT NOT NULL, profile_version TEXT NOT NULL, mode TEXT NOT NULL DEFAULT 'apply' CHECK(mode IN ('apply','assess_only')), prev_values TEXT, applied_values TEXT,
  pending_keys TEXT, esign_id INTEGER, applied_by TEXT, applied_ts TEXT, active INTEGER NOT NULL DEFAULT 1, reverted_ts TEXT, org_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_pa_scope ON profile_assignment(scope_kind, scope_id, active);
CREATE TABLE IF NOT EXISTS profile_deviation(id INTEGER PRIMARY KEY, scope_kind TEXT, scope_id INTEGER, setting_key TEXT NOT NULL, profile_id TEXT, profile_value TEXT, actual_value TEXT,
  justification TEXT NOT NULL, risk_note TEXT, expires TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'proposed' CHECK(state IN ('proposed','approved','rejected','expired','revoked')),
  created_by TEXT, created_ts TEXT, decided_by TEXT, decided_ts TEXT, esign_id INTEGER, org_id INTEGER);
CREATE TABLE IF NOT EXISTS profile_drift_run(id INTEGER PRIMARY KEY, scope_kind TEXT, scope_id INTEGER, ts TEXT, who TEXT, profile_id TEXT, summary TEXT, org_id INTEGER);
CREATE TABLE IF NOT EXISTS profile_drift(id INTEGER PRIMARY KEY, run_id INTEGER, setting_key TEXT, expected TEXT, actual TEXT,
  status TEXT CHECK(status IN ('match','drift','deviation','pending','unsupported','verify')));
"""

def migrate():
    with conn() as c:
        for t, col in (("profile_assignment", "applied_values"), ("profile_drift_run", "org_id")):
            have = {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            if have and col not in have: c.execute(f"ALTER TABLE {t} ADD COLUMN {col} " + ("INTEGER" if col == "org_id" else "TEXT"))

# ---------------- data files ----------------
_CACHE = {}
def _rf(name):
    with open(os.path.join(DIR, name), encoding="utf-8") as fh: return json.load(fh)

def registry(): return _CACHE.setdefault("settings", _rf("_settings.json")["settings"])
def params_registry(): return _CACHE.setdefault("params", _rf("_params.json")["params"])
def conflicts(): return _CACHE.setdefault("conflicts", _rf("conflicts.json"))

def check_value(meta, v):
    """None when v is a legal value for a setting or parameter described by meta, else the reason."""
    t = meta["type"]
    if t == "bool": return None if isinstance(v, bool) else "must be true or false"
    if t == "int":
        if isinstance(v, bool) or not isinstance(v, int): return "must be a whole number"
        lo, hi = meta.get("min"), meta.get("max")
        return None if (lo is None or lo <= v) and (hi is None or v <= hi) else f"must be between {lo} and {hi}"
    if t == "enum": return None if v in meta.get("values", []) else "must be one of " + ", ".join(map(str, meta["values"]))
    return None if isinstance(v, str) else "must be text"

def _entry_ok(e):
    return isinstance(e, dict) and "value" in e and isinstance(e.get("sources"), list) and e["sources"] and all(isinstance(s, dict) and s.get("framework") and "verified" in s for s in e["sources"])

def load():
    """-> ({id: raw file}, [problems]). A bad file disables that profile and is logged; it never stops the app."""
    raw, problems = {}, []
    reg, preg = registry(), params_registry()
    for fn in sorted(os.listdir(DIR)):
        if fn.startswith("_") or fn == "conflicts.json" or not fn.endswith(".json"): continue
        try: p = _rf(fn)
        except Exception as e: problems.append((fn, f"unreadable: {e}")); continue
        pid = p.get("id")
        if not pid or pid + ".json" != fn: problems.append((fn, "id must match the file name")); continue
        raw[pid] = p
    out = {}
    for pid, p in raw.items():
        bad = []
        for key, e in (p.get("values") or {}).items():
            if key not in reg: bad.append(f"unknown setting {key}")
            elif not _entry_ok(e): bad.append(f"{key}: needs a value and at least one source with a verified field")
            else:
                why = check_value(reg[key], e["value"])
                if why: bad.append(f"{key}: {why}")
        for key, e in (p.get("params") or {}).items():
            if key not in preg: bad.append(f"unknown parameter {key}")
            elif not _entry_ok(e): bad.append(f"{key}: needs a value and at least one source with a verified field")
            else:
                why = check_value(preg[key], e["value"])
                if why: bad.append(f"{key}: {why}")
        seen, cur = [], pid
        while cur:
            if cur in seen: bad.append("extends cycle"); break
            seen.append(cur); cur = (raw.get(cur) or {}).get("extends")
            if cur and cur not in raw: bad.append(f"extends unknown profile {cur}"); break
        if bad: problems.extend((pid, b) for b in bad)
        else: out[pid] = p
    return out, problems

def profiles():
    if "p" not in _CACHE:
        raw, problems = load(); _CACHE["p"] = raw; _CACHE["problems"] = problems
        for pid, why in problems: log.error("profile %s disabled: %s", pid, why)
    return _CACHE["p"]

def resolve(pid):
    """The profile with its parent chain merged: {id, name, version, values, params, notes, stub} where each entry has value, sources, own (bool)."""
    raw = profiles()
    if pid not in raw: return None
    chain, cur = [], pid
    while cur: chain.append(raw[cur]); cur = raw[cur].get("extends")
    vals, pars = {}, {}
    for p in reversed(chain):
        for k, e in (p.get("values") or {}).items(): vals[k] = dict(e, own=p["id"] == pid, from_profile=p["id"])
        for k, e in (p.get("params") or {}).items(): pars[k] = dict(e, own=p["id"] == pid, from_profile=p["id"])
    r = raw[pid]
    return dict(id=pid, name=r["name"], version=r["version"], extends=r.get("extends"), description=r.get("description", ""), intended_for=r.get("intended_for", ""),
                values=vals, params=pars, notes=r.get("notes", []), stub=bool(r.get("stub")))

def verified(e): return all(s.get("verified") for s in e["sources"])
def unverified_keys(p): return sorted(k for d in (p["values"], p["params"]) for k, e in d.items() if not verified(e))
def reviewed(p): return not p["stub"] and bool(p["values"] or p["params"]) and not unverified_keys(p)

def catalog():
    out = []
    for pid in sorted(profiles()):
        p = resolve(pid)
        out.append(dict(p, reviewed=reviewed(p), unverified=len(unverified_keys(p)), n_conflicts=len([c for c in conflicts() if pid in c["profiles"]]),
                        n_values=len(p["values"]), n_params=len(p["params"])))
    return out

def conflicts_for(key):
    return [c for c in conflicts() if key in c["setting_keys"] or key in c["param_keys"]]

# ---------------- live values (one adapter per setting; all writes go through the owner's own storage) ----------------
def _raw(k):
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True); return r["v"] if r else None

def _setraw(k, v):
    if v is None: ex("DELETE FROM settings WHERE k=?", (k,))
    else:
        from ..main_p2 import setset; setset(k, v)

def _lr():
    from . import logretention as lr; return lr

def live(key, org_id=None):
    """Current value of a setting, typed like the profile value. None when MMIT cannot read it."""
    from .. import authguard as ag
    m = registry().get(key)
    if not m or not m.get("available") or m.get("assert_only"): return None
    if key == "sec_require_mfa_admins": return ag.setting(key) == "on"
    if key.startswith("sec_"):
        try: return int(float(ag.setting(key)))
        except ValueError: return None
    if key.startswith("evidence_max_age_days_"):
        from . import evidence as _ev
        try: return max(1, int(_raw(key) or _ev.SEV_DEFAULT[key.rsplit("_", 1)[1]]))
        except (ValueError, KeyError): return None
    if key.startswith("pw_"):
        from . import pwpolicy; return pwpolicy.live(key)
    if key.startswith("session_"):
        from . import sessions; return sessions.live(key)
    if key == "syslog_retention_days": return int(_raw(key) or _lr().M2614_SEARCH)
    if key == "log_archive_days": return int(_raw(key) or _lr().M2614_ARCHIVE)
    if key == "login_banner_enabled":
        from . import banner; return bool(banner.config()["enabled"])
    if key == "org.require_mfa":
        r = ten.q_raw("SELECT require_mfa FROM orgs WHERE id=?", (org_id,)) if org_id else []
        return bool(r and r[0].get("require_mfa"))
    return None

def snap(key, org_id=None):
    """What to store so the setting can be put back exactly."""
    if key == "login_banner_enabled": return {"signin_banner_mode": _raw("signin_banner_mode"), "signin_banner_custom": _raw("signin_banner_custom")}
    if key == "org.require_mfa": return int(bool(live(key, org_id)))
    return _raw(key)

def write(key, value, org_id=None):
    from .. import authguard as ag
    if key == "sec_require_mfa_admins": _setraw(key, "on" if value else "off")
    elif key.startswith("pw_"):
        from . import pwpolicy; pwpolicy.write(key, value)
    elif key.startswith("session_"):
        from . import sessions; sessions.write(key, value)
    elif key.startswith("sec_") or key.startswith("evidence_max_age_days_") or key in ("syslog_retention_days", "log_archive_days"): _setraw(key, str(int(value)))
    elif key == "login_banner_enabled":
        from . import banner; banner.set_enabled(bool(value))
    elif key == "org.require_mfa":
        try:
            from . import mfa; mfa.migrate()
        except Exception: pass
        ex("UPDATE orgs SET require_mfa=? WHERE id=?", (1 if value else 0, org_id))
    ag.flush_cache()

def restore(key, prev, org_id=None):
    from .. import authguard as ag
    if key == "login_banner_enabled":
        for k, v in (prev or {}).items(): _setraw(k, v)
    elif key == "org.require_mfa": ex("UPDATE orgs SET require_mfa=? WHERE id=?", (int(prev or 0), org_id))
    else: _setraw(key, prev)
    ag.flush_cache()

# ---------------- scopes, permissions ----------------
def _fail(code, msg): raise HTTPException(code, msg)

def _allowed(u):
    sc = ten.scope_for_user(u["username"]); return None if sc is None else set((sc or {}).get("allowed") or ())

def can_read(u): return bool(u.get("is_platform_admin") or any(g in (u.get("group_list") or []) for g in READ_GROUPS) or ten.admin_orgs(u))

def scope_org(u, kind, sid, write=False):
    """Validate a scope and return its owning org id (None = platform). 404 for a record outside the caller's tenancy, 403 for a role that may not write."""
    plat = bool(u.get("is_platform_admin")); groups = u.get("group_list") or []
    if kind not in SCOPES: _fail(400, "unknown scope")
    if kind == "platform":
        if write and not plat: _fail(403, "Platform admin only")
        return None
    if kind == "org":
        if not sid or not ten.q_raw("SELECT 1 FROM orgs WHERE id=?", (sid,)): _fail(404, "Not found")
        if write:
            if sid not in ten.admin_orgs(u): _fail(403, "Only a tenant administrator of this organization can do this")
        elif not plat and sid not in (_allowed(u) or set()): _fail(404, "Not found")
        return sid
    row = (q("SELECT id, org_id FROM grc_systems WHERE id=?", (sid,), one=True) if kind == "system" else q("SELECT id, org_id FROM assets WHERE id=?", (sid,), one=True)) if sid else None
    if not row: _fail(404, "Not found")
    org = row.get("org_id")
    if write:
        if not (plat or any(g in groups for g in ASSESS_GROUPS)): _fail(403, "ISSO, Network or Server role required")
        ten.owned_write(u, org)
    elif not plat and org is not None and org not in (_allowed(u) or set()): _fail(404, "Not found")
    return org

def can_decide(u, kind, org):
    if kind == "platform": return bool(u.get("is_platform_admin"))
    if kind == "org": return org in ten.admin_orgs(u)
    return bool(u.get("is_platform_admin") or org in ten.admin_orgs(u) or ("ISSO" in (u.get("group_list") or []) and (org is None or org in (_allowed(u) or set()))))

# ---------------- assignments and parameter lookup ----------------
def active(kind, sid):
    r = ten.q_raw("SELECT * FROM profile_assignment WHERE scope_kind=? AND scope_id IS ? AND active=1 ORDER BY id DESC LIMIT 1", (kind, sid)); return r[0] if r else None

def _chain(asset):
    """Resolution order for an asset: asset, its systems, its org and parents, platform."""
    a = asset if isinstance(asset, dict) else (ten.q_raw("SELECT id, org_id FROM assets WHERE id=?", (asset,)) or [None])[0]
    out = []
    if a:
        out.append(("asset", a["id"]))
        out += [("system", r["system_id"]) for r in ten.q_raw("SELECT system_id FROM grc_sys_assets WHERE asset_id=? ORDER BY system_id", (a["id"],))]
        oid, seen = a.get("org_id"), set()
        while oid and oid not in seen:
            seen.add(oid); out.append(("org", oid)); r = ten.q_raw("SELECT parent_id FROM orgs WHERE id=?", (oid,)); oid = r[0]["parent_id"] if r else None
    out.append(("platform", None)); return out

def param(asset, key, default=None):
    """Assessment parameter for a device: asset -> system -> org -> platform -> baseline. Returns (value, profile_id). With no assignment the value is the baseline's, so
    results do not change until an administrator assigns a profile."""
    for kind, sid in _chain(asset):
        a = active(kind, sid)
        if not a: continue
        p = resolve(a["profile_id"])
        if p and key in p["params"]: return p["params"][key]["value"], p["id"]
    b = resolve("baseline")
    if b and key in b["params"]: return b["params"][key]["value"], "baseline"
    pr = params_registry().get(key)
    return (pr["default"] if pr else default), "baseline"

def governed(key):
    """Id of the active platform profile that sets this key, else None (used for the banner on the settings pages)."""
    a = active("platform", None); p = resolve(a["profile_id"]) if a else None
    return p["id"] if p and key in p["values"] and a["mode"] == "apply" else None

# ---------------- plan, apply, revert ----------------
def plan(pid, kind, sid, mode="apply"):
    """What applying pid at this scope would do: rows of dict(key, status, current, new, meta, warn). Pure read."""
    p = resolve(pid)
    if not p: _fail(404, "Unknown profile")
    org = sid if kind == "org" else None; rows = []
    cur = {k: live(k, org) for k in p["values"] if registry()[k].get("available") and not registry()[k].get("assert_only") and kind in registry()[k]["scope"]}
    eff = dict(cur)
    for k, e in p["values"].items():
        m = registry()[k]; new = e["value"]
        row = dict(key=k, new=new, current=cur.get(k), meta=m, entry=e, warn="")
        if kind not in ("platform", "org") or mode == "assess_only": row["status"] = "skipped"; row["warn"] = "assessment only: nothing is written"
        elif kind not in m["scope"]: row["status"] = "other_scope"
        elif m.get("assert_only"): row["status"] = "pending"; row["warn"] = "asserted only; MMIT never sets this"
        elif not m.get("available"): row["status"] = "pending"; row["warn"] = "needs " + m.get("requires", "a later release")
        else:
            row["status"] = "same" if cur.get(k) == new else "change"; eff[k] = new
        rows.append(row)
    s, a = eff.get("syslog_retention_days"), eff.get("log_archive_days")
    if s is not None and a is not None and a and a <= s:
        for r in rows:
            if r["key"] in ("log_archive_days", "syslog_retention_days") and r["status"] == "change": r["status"] = "blocked"; r["warn"] = "archive period must be longer than the searchable period (or 0)"
    for r in rows:
        if r["status"] != "change": continue
        k, c, n = r["key"], r["current"], r["new"]
        if k.startswith("sec_lock_threshold") and n < c: r["warn"] = "lower than now: people are locked out sooner"
        if k == "sec_lock_max_minutes" and n < c: r["warn"] = "shorter lockout than now"
        if k in ("sec_require_mfa_admins", "org.require_mfa") and n and not c: r["warn"] = "administrators (or members) without MFA are sent to enrollment at their next request, including you"
        if k.startswith("pw_"):
            from . import pwpolicy; r["warn"] = pwpolicy.row_warn(k, c, n) or r["warn"]
        if k.startswith("session_"):
            from . import sessions; r["warn"] = sessions.row_warn(k, c, n) or r["warn"]
        if k in ("sec_session_idle_minutes", "sec_session_absolute_hours") and n < c: r["warn"] = "shorter than now: signed-in users are signed out at their next request after the limit (no session is ended by the change itself)"
    if mode == "apply" and kind in ("platform", "org"):
        from . import pwpolicy; impact = pwpolicy.impact(p, kind, sid)
    else: impact = []
    return dict(profile=p, rows=rows, impact=impact, pending=[r["key"] for r in rows if r["status"] == "pending"], unverified=unverified_keys(p),
                changes=sum(1 for r in rows if r["status"] == "change"))

def _devs_remaining(kind, sid, rows):
    return [d for d in ten.q_raw("SELECT * FROM profile_deviation WHERE scope_kind=? AND scope_id IS ? AND state='approved'", (kind, sid)) if any(r["key"] == d["setting_key"] for r in rows)]

def apply(u, pid, kind, sid, mode, password, comment, confirm_unverified):
    """Preview already shown. E-signs, writes, stores prev_values. Returns the assignment id."""
    from . import approvals
    org = scope_org(u, kind, sid, write=True)
    if kind in ("system", "asset"): mode = "assess_only"
    pl = plan(pid, kind, sid, mode); p = pl["profile"]
    if pl["unverified"] and not confirm_unverified: _fail(400, "This profile contains unverified values; tick the confirmation box to apply it")
    aid = ex("INSERT INTO profile_assignment(scope_kind,scope_id,profile_id,profile_version,mode,applied_by,applied_ts,active,org_id) VALUES(?,?,?,?,?,?,?,0,?)",
             (kind, sid, pid, p["version"], mode, u["username"], now(), org))
    rec, err = approvals.sign(u, password, "profile", aid, "apply", comment or "", force=True)
    if err or not rec:
        ex("DELETE FROM profile_assignment WHERE id=?", (aid,)); audit(u, f"profile: apply refused {pid} scope={kind}:{sid or '-'}"); _fail(403, err or "E-signature failed")
    prev, applied = {}, {}
    for r in pl["rows"]:
        if r["status"] != "change": continue
        prev[r["key"]] = snap(r["key"], sid if kind == "org" else None); write(r["key"], r["new"], sid if kind == "org" else None); applied[r["key"]] = r["new"]
    ex("UPDATE profile_assignment SET active=0, reverted_ts=? WHERE scope_kind=? AND scope_id IS ? AND active=1", (now(), kind, sid))
    ex("UPDATE profile_assignment SET active=1, esign_id=?, prev_values=?, applied_values=?, pending_keys=? WHERE id=?", (rec["id"], json.dumps(prev), json.dumps(applied), json.dumps(pl["pending"]), aid))
    audit(u, f"profile: applied {pid}@{p['version']} scope={kind}:{sid or '-'} esign={rec['id']} changed={len(applied)}")
    run_drift(kind, sid, u["username"])
    return aid

def revert(u, aid, password):
    from . import approvals
    a = ten.q_raw("SELECT * FROM profile_assignment WHERE id=?", (aid,))
    if not a: _fail(404, "Not found")
    a = a[0]; kind, sid = a["scope_kind"], a["scope_id"]; scope_org(u, kind, sid, write=True)
    if not a["active"]: _fail(409, "That assignment is no longer active")
    prev, applied = json.loads(a["prev_values"] or "{}"), json.loads(a["applied_values"] or "{}"); org = sid if kind == "org" else None
    changed = [k for k, v in applied.items() if live(k, org) != v]
    if changed: return dict(ok=False, conflicts=sorted(changed))
    err = approvals.reauth(u, password)
    if err: _fail(403, err)
    for k, v in prev.items(): restore(k, v, org)
    ex("UPDATE profile_assignment SET active=0, reverted_ts=? WHERE id=?", (now(), aid))
    audit(u, f"profile: reverted assignment={aid} restored={len(prev)} skipped=0")
    run_drift(kind, sid, u["username"])
    return dict(ok=True, restored=len(prev), conflicts=[])

# ---------------- deviations ----------------
def propose(u, kind, sid, key, justification, risk, expires):
    org = scope_org(u, kind, sid, write=True)
    if key not in registry() and key not in params_registry(): _fail(400, "unknown setting or parameter")
    if not justification.strip() or not risk.strip(): _fail(400, "a justification and a risk note are required")
    today = dt.date.today()
    expires = (expires or "").strip() if isinstance(expires, str) else expires
    if not expires: _fail(400, "an expiry date is required (YYYY-MM-DD); new exceptions default to one year from today")
    try: ed = dt.date.fromisoformat(expires)
    except (ValueError, TypeError): _fail(400, "expiry must be a date (YYYY-MM-DD)")
    if ed <= today or ed > today + dt.timedelta(days=365): _fail(400, "expiry must be in the future and at most 365 days ahead")
    a = active(kind, sid); p = resolve(a["profile_id"]) if a else resolve("baseline")
    e = (p["values"].get(key) or p["params"].get(key)) if p else None
    org_id = sid if kind == "org" else None
    did = ex("INSERT INTO profile_deviation(scope_kind,scope_id,setting_key,profile_id,profile_value,actual_value,justification,risk_note,expires,state,created_by,created_ts,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (kind, sid, key, p["id"] if p else None, json.dumps(e["value"]) if e else None, json.dumps(live(key, org_id)) if key in registry() else None, justification.strip()[:1000], risk.strip()[:1000], expires, "proposed", u["username"], now(), org))
    audit(u, f"profile: deviation proposed {key} scope={kind}:{sid or '-'} expires={expires}"); return did

def decide(u, did, decision, password, comment):
    from . import approvals
    d = ten.q_raw("SELECT * FROM profile_deviation WHERE id=?", (did,))
    if not d: _fail(404, "Not found")
    d = d[0]; org = d["org_id"]
    if d["scope_kind"] in ("system", "asset"): scope_org(u, d["scope_kind"], d["scope_id"], write=False)
    elif d["scope_kind"] == "org" and not u.get("is_platform_admin") and org not in (_allowed(u) or set()): _fail(404, "Not found")
    if not can_decide(u, d["scope_kind"], org): _fail(403, "You may not decide deviations for this scope")
    if d["state"] != "proposed": _fail(409, "Already decided")
    if decision not in ("approved", "rejected"): _fail(400, "decision must be approved or rejected")
    rec, err = approvals.sign(u, password, "profiledev", did, decision, comment or "", force=True)
    if err or not rec: _fail(403, err or "E-signature failed")
    ex("UPDATE profile_deviation SET state=?, decided_by=?, decided_ts=?, esign_id=? WHERE id=?", (decision, u["username"], now(), rec["id"], did))
    audit(u, f"profile: deviation {decision} id={did}")
    run_drift(d["scope_kind"], d["scope_id"], u["username"])

def revoke(u, did):
    d = ten.q_raw("SELECT * FROM profile_deviation WHERE id=?", (did,))
    if not d: _fail(404, "Not found")
    d = d[0]
    if d["scope_kind"] in ("system", "asset"): scope_org(u, d["scope_kind"], d["scope_id"], write=False)
    if not can_decide(u, d["scope_kind"], d["org_id"]): _fail(403, "You may not revoke deviations for this scope")
    if d["state"] not in ("proposed", "approved"): _fail(409, "Not open")
    ex("UPDATE profile_deviation SET state='revoked', decided_by=?, decided_ts=? WHERE id=?", (u["username"], now(), did))
    audit(u, f"profile: deviation revoked id={did}"); run_drift(d["scope_kind"], d["scope_id"], u["username"])

def expire_deviations(today=None):
    today = today or dt.date.today().isoformat(); n = 0
    for d in ten.q_raw("SELECT * FROM profile_deviation WHERE state='approved' AND expires<?", (today,)):
        ex("UPDATE profile_deviation SET state='expired' WHERE id=?", (d["id"],)); n += 1
        audit(None, f"profile: deviation expired id={d['id']}")
        try:
            from .. import alerts
            alerts.fire("PROFILE_DEVIATION_EXPIRED", "warning", f"Profile deviation expired: {d['setting_key']} (scope {d['scope_kind']}:{d['scope_id'] or '-'}, id {d['id']}). The setting is reported as drift again.", org_id=d["org_id"])
        except Exception: log.exception("profile deviation alert")
        run_drift(d["scope_kind"], d["scope_id"], "system")
    return n

# ---------------- drift ----------------
def _s(v): return "" if v is None else json.dumps(v)

def run_drift(kind, sid, who="system", today=None):
    """Compare the live values to the active assignment at this scope. Stores a run and its rows; returns the run id (None when nothing is assigned)."""
    a = active(kind, sid)
    if not a: return None
    p = resolve(a["profile_id"]); org = a["org_id"]
    if not p: return None
    today = today or dt.date.today().isoformat(); rows = []
    devs = {d["setting_key"] for d in ten.q_raw("SELECT setting_key FROM profile_deviation WHERE scope_kind=? AND scope_id IS ? AND state='approved' AND expires>=?", (kind, sid, today))}
    if kind in ("platform", "org") and a["mode"] == "apply":
        for k, e in sorted(p["values"].items()):
            m = registry()[k]
            if kind not in m["scope"]: continue
            if m.get("assert_only") or not m.get("available"): rows.append((k, _s(e["value"]), "", "pending")); continue
            act = live(k, sid if kind == "org" else None)
            st = ("verify" if not verified(e) else "match") if act == e["value"] else ("deviation" if k in devs else "drift")
            rows.append((k, _s(e["value"]), _s(act), st))
    else:
        rows = [(k, _s(e["value"]), "", "unsupported") for k, e in sorted(p["params"].items())]
    cnt = {s: sum(1 for r in rows if r[3] == s) for s in ("match", "drift", "deviation", "pending", "unsupported", "verify")}
    summ = " ".join(f"{k}={v}" for k, v in cnt.items() if v)
    rid = ex("INSERT INTO profile_drift_run(scope_kind,scope_id,ts,who,profile_id,summary,org_id) VALUES(?,?,?,?,?,?,?)", (kind, sid, now(), who, p["id"], summ, org))
    with conn() as c:
        c.executemany("INSERT INTO profile_drift(run_id,setting_key,expected,actual,status) VALUES(?,?,?,?,?)", [(rid,) + r for r in rows])
    audit(None if who == "system" else {"username": who}, f"profile: drift run scope={kind}:{sid or '-'} match={cnt['match']} drift={cnt['drift']} deviation={cnt['deviation']}")
    return rid

def run_all(who="system"):
    expire_deviations(); n = 0
    for a in ten.q_raw("SELECT DISTINCT scope_kind, scope_id FROM profile_assignment WHERE active=1"):
        if run_drift(a["scope_kind"], a["scope_id"], who): n += 1
    return n

def note_change(key):
    """Called after a covered setting changes through its normal page: refresh the platform drift run when a profile governs it."""
    try:
        if governed(key) or active("platform", None): run_drift("platform", None, "system")
    except Exception: log.exception("profiles.note_change")

def tick():
    try:
        today = dt.date.today().isoformat()
        if dt.datetime.now().hour >= 3 and _raw("profile_drift_last") != today:
            _setraw("profile_drift_last", today); run_all("system")
    except Exception: log.exception("profiles.tick")

def latest_runs(u):
    plat = bool(u.get("is_platform_admin")); allowed = _allowed(u) or set(); out = []
    for r in ten.q_raw("SELECT * FROM profile_drift_run WHERE id IN (SELECT MAX(id) FROM profile_drift_run GROUP BY scope_kind, scope_id) ORDER BY scope_kind, scope_id"):
        if not plat and (r["org_id"] is None or r["org_id"] not in allowed): continue
        r = dict(r); r["rows"] = ten.q_raw("SELECT * FROM profile_drift WHERE run_id=? ORDER BY setting_key", (r["id"],)); out.append(r)
    return out

# ---------------- e-sign snapshots and the evidence package ----------------
def snapshot(kind, ref):
    r = ((ten.q_raw("SELECT * FROM profile_assignment WHERE id=?", (ref,)) if kind == "profile" else ten.q_raw("SELECT * FROM profile_deviation WHERE id=?", (ref,))) or [{}])[0]
    r = {k: v for k, v in r.items() if k not in ("prev_values", "esign_id")}
    if kind == "profile" and r.get("profile_id"):
        raw = profiles().get(r["profile_id"]); r["profile_sha256"] = __import__("hashlib").sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest() if raw else ""
    return r

def evidence_files(org_id):
    """Files for the evidence package: assignments (this customer and the platform one), deviations, drift, and the profile files they cite. Returns (files, esign refs)."""
    files, refs = {}, set()
    ass = [dict(a) for a in ten.q_raw("SELECT * FROM profile_assignment WHERE org_id IS ? OR scope_kind='platform' ORDER BY id", (org_id,))]
    for a in ass:
        a.pop("prev_values", None)
        if a.get("esign_id"): refs.add(("profile", str(a["id"])))
    files["profiles/assignments.json"] = json.dumps(ass, indent=1, default=str).encode()
    devs = [dict(d) for d in ten.q_raw("SELECT * FROM profile_deviation WHERE org_id IS ? ORDER BY id", (org_id,))]
    for d in devs: refs.add(("profiledev", str(d["id"])))
    b = io.StringIO(); w = csv.writer(b); cols = ["id", "scope_kind", "scope_id", "setting_key", "profile_id", "profile_value", "actual_value", "justification", "risk_note", "expires", "state", "created_by", "created_ts", "decided_by", "decided_ts", "esign_id"]
    w.writerow(cols); [w.writerow([d.get(c, "") for c in cols]) for d in devs]; files["profiles/deviations.csv"] = b.getvalue().encode()
    b = io.StringIO(); w = csv.writer(b); w.writerow(["Scope", "Scope id", "Profile", "Run", "Setting", "Expected", "Actual", "Status"])
    for r in ten.q_raw("SELECT * FROM profile_drift_run WHERE id IN (SELECT MAX(id) FROM profile_drift_run GROUP BY scope_kind, scope_id) AND (org_id IS ? OR scope_kind='platform')", (org_id,)):
        for x in ten.q_raw("SELECT * FROM profile_drift WHERE run_id=? ORDER BY setting_key", (r["id"],)): w.writerow([r["scope_kind"], r["scope_id"] or "", r["profile_id"], r["ts"], x["setting_key"], _fmt(x["expected"]), _fmt(x["actual"]), x["status"]])
    files["profiles/drift.csv"] = b.getvalue().encode()
    used = set()
    for a in ass:
        cur = a["profile_id"]
        while cur and cur in profiles() and cur not in used: used.add(cur); cur = profiles()[cur].get("extends")
    for pid in sorted(used): files[f"profiles/files/{pid}.json"] = (json.dumps(profiles()[pid], indent=1) + chr(10)).encode()
    return files, refs

# ---------------- visibility helpers for the pages ----------------
def visible(u, table):
    plat = bool(u.get("is_platform_admin")); allowed = _allowed(u) or set()
    _vis_sql = {
        "profile_assignment": "SELECT * FROM profile_assignment ORDER BY id DESC LIMIT 500",
        "profile_deviation": "SELECT * FROM profile_deviation ORDER BY id DESC LIMIT 500",
    }
    rows = ten.q_raw(_vis_sql[table])
    return [dict(r) for r in rows if plat or (r["org_id"] is not None and r["org_id"] in allowed)]

def _scopes_for(u):
    plat = bool(u.get("is_platform_admin")); out = []
    if plat: out.append(("platform", "", "Platform"))
    for oid in sorted(ten.admin_orgs(u)):
        n = ten.q_raw("SELECT name FROM orgs WHERE id=?", (oid,)); out.append(("org", str(oid), "Organization: " + (n[0]["name"] if n else str(oid))))
    if plat or any(g in (u.get("group_list") or []) for g in ASSESS_GROUPS):
        for s in q("SELECT id, name FROM grc_systems ORDER BY name COLLATE NOCASE LIMIT 300"): out.append(("system", str(s["id"]), "System: " + s["name"]))
        for a in q("SELECT id, name FROM assets ORDER BY name COLLATE NOCASE LIMIT 300"): out.append(("asset", str(a["id"]), "Device: " + a["name"]))
    return out

def _fmt(v):
    try: x = json.loads(v) if isinstance(v, str) else v
    except Exception: return v or ""
    return "on" if x is True else "off" if x is False else "" if x is None else str(x)

def _ctx(u, tab, msg=""):
    cat = catalog()
    return dict(tab=tab, msg=msg, cat=cat, assign=visible(u, "profile_assignment"), devs=visible(u, "profile_deviation"), runs=latest_runs(u), scopes=_scopes_for(u), fmt=_fmt,
                plat=bool(u.get("is_platform_admin")), problems=_CACHE.get("problems", []), conflicts=conflicts(), today=dt.date.today().isoformat(), default_expiry=(dt.date.today() + dt.timedelta(days=365)).isoformat(), reg=registry())

# ---------------- routes ----------------
def _read(u):
    if not can_read(u): _fail(403, "Not allowed")

def _go(url, msg): return RedirectResponse(f"{url}?msg={msg}", status_code=303)

def _sid(v): return int(v) if str(v or "").strip().isdigit() else None

def _pick(scope, kind, sid):
    """A form may send one 'kind|id' choice or separate kind and id fields."""
    if scope and "|" in scope: kind, sid = scope.split("|", 1)
    return kind, _sid(sid)

@router.get("/settings/profiles", response_class=HTMLResponse)
def page(request: Request, msg: str = "", u=Depends(user)):
    _read(u); return render(request, "profiles.html", u, **_ctx(u, "profiles", msg))

@router.get("/settings/profiles/deviations", response_class=HTMLResponse)
def page_dev(request: Request, msg: str = "", u=Depends(user)):
    _read(u); return render(request, "profiles.html", u, **_ctx(u, "deviations", msg))

@router.get("/settings/profiles/drift", response_class=HTMLResponse)
def page_drift(request: Request, msg: str = "", u=Depends(user)):
    _read(u); return render(request, "profiles.html", u, **_ctx(u, "drift", msg))

@router.get("/settings/profiles/drift.json")
def drift_json(u=Depends(user)):
    _read(u); return JSONResponse([{k: v for k, v in r.items()} for r in latest_runs(u)])

@router.get("/settings/profiles/drift.csv")
def drift_csv(u=Depends(user)):
    _read(u); buf = io.StringIO(); w = csv.writer(buf); w.writerow(["Scope", "Scope id", "Profile", "Run", "Setting", "Expected", "Actual", "Status"])
    for r in latest_runs(u):
        for x in r["rows"]: w.writerow([r["scope_kind"], r["scope_id"] or "", r["profile_id"], r["ts"], x["setting_key"], _fmt(x["expected"]), _fmt(x["actual"]), x["status"]])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="profile-drift.csv"'})

@router.post("/settings/profiles/drift/run")
def drift_run(u=Depends(user)):
    if not u.get("is_platform_admin") and not (ten.admin_orgs(u) or any(g in (u.get("group_list") or []) for g in ASSESS_GROUPS)): _fail(403, "Not allowed")
    n = 0
    for a in ten.q_raw("SELECT DISTINCT scope_kind, scope_id FROM profile_assignment WHERE active=1"):
        try: scope_org(u, a["scope_kind"], a["scope_id"], write=False)
        except HTTPException: continue
        if run_drift(a["scope_kind"], a["scope_id"], u["username"]): n += 1
    return _go("/settings/profiles/drift", f"Drift checked for {n} scope(s)")

@router.get("/settings/profiles/compare", response_class=HTMLResponse)
def compare(request: Request, a: str = "", b: str = "", u=Depends(user)):
    _read(u); pa, pb = resolve(a), resolve(b)
    if not pa or not pb: _fail(404, "Choose two profiles")
    keys = sorted(set(pa["values"]) | set(pb["values"]) | set(pa["params"]) | set(pb["params"]))
    rows = []
    for k in keys:
        ea, eb = (pa["values"].get(k) or pa["params"].get(k)), (pb["values"].get(k) or pb["params"].get(k))
        rows.append(dict(key=k, a=ea["value"] if ea else None, b=eb["value"] if eb else None, differs=(ea and ea["value"]) != (eb and eb["value"]) or bool(ea) != bool(eb), conflicts=conflicts_for(k)))
    rows.sort(key=lambda r: (not r["differs"], r["key"]))
    return render(request, "profile_compare.html", u, pa=pa, pb=pb, rows=rows, fmt=_fmt, cat=catalog())

@router.get("/settings/profiles/{pid}", response_class=HTMLResponse)
def detail(pid: str, request: Request, u=Depends(user)):
    _read(u); p = resolve(pid)
    if not p: _fail(404, "Not found")
    reg, preg = registry(), params_registry()
    vals = [dict(k=k, e=e, meta=reg[k], conflicts=conflicts_for(k), ok=reg[k].get("available") and not reg[k].get("assert_only")) for k, e in sorted(p["values"].items())]
    pars = [dict(k=k, e=e, meta=preg[k], conflicts=conflicts_for(k)) for k, e in sorted(p["params"].items())]
    return render(request, "profile_detail.html", u, p=p, vals=vals, pars=pars, reviewed=reviewed(p), unverified=unverified_keys(p), scopes=_scopes_for(u), fmt=_fmt, cat=catalog())

@router.post("/settings/profiles/preview", response_class=HTMLResponse)
def preview(request: Request, profile_id: str = Form(...), scope: str = Form(""), scope_kind: str = Form(""), scope_id: str = Form(""), mode: str = Form("apply"), u=Depends(user)):
    scope_kind, sid = _pick(scope, scope_kind, scope_id); scope_org(u, scope_kind, sid, write=True)
    if mode not in ("apply", "assess_only"): mode = "apply"
    if scope_kind in ("system", "asset"): mode = "assess_only"
    pl = plan(profile_id, scope_kind, sid, mode); rem = _devs_remaining(scope_kind, sid, pl["rows"])
    audit(u, f"profile: preview {profile_id} scope={scope_kind}:{sid or '-'} changes={pl['changes']} pending={len(pl['pending'])}")
    return render(request, "profile_preview.html", u, pl=pl, kind=scope_kind, sid=sid, mode=mode, devs=rem, fmt=_fmt, active=active(scope_kind, sid), params=pl["profile"]["params"])

@router.post("/settings/profiles/apply")
def r_apply(profile_id: str = Form(...), scope_kind: str = Form(...), scope_id: str = Form(""), mode: str = Form("apply"), password: str = Form(""), comment: str = Form(""),
            confirm_unverified: str = Form(""), u=Depends(user)):
    apply(u, profile_id, scope_kind, _sid(scope_id), mode if mode in ("apply", "assess_only") else "apply", password, comment, bool(confirm_unverified))
    return _go("/settings/profiles", f"Applied {profile_id}")

@router.post("/settings/profiles/{aid:int}/revert")
def r_revert(aid: int, password: str = Form(""), u=Depends(user)):
    r = revert(u, aid, password)
    return _go("/settings/profiles", "Reverted" if r["ok"] else "Not reverted: changed since it was applied: " + ", ".join(r["conflicts"]))

@router.post("/settings/profiles/deviations/new")
def r_dev_new(scope: str = Form(""), scope_kind: str = Form(""), scope_id: str = Form(""), setting_key: str = Form(...), justification: str = Form(""), risk_note: str = Form(""), expires: str = Form(""), u=Depends(user)):
    scope_kind, sid = _pick(scope, scope_kind, scope_id); propose(u, scope_kind, sid, setting_key, justification, risk_note, expires); return _go("/settings/profiles/deviations", "Deviation proposed")

@router.post("/settings/profiles/deviations/{did:int}/decide")
def r_dev_decide(did: int, decision: str = Form(...), password: str = Form(""), comment: str = Form(""), u=Depends(user)):
    decide(u, did, decision, password, comment); return _go("/settings/profiles/deviations", f"Deviation {decision}")

@router.post("/settings/profiles/deviations/{did:int}/revoke")
def r_dev_revoke(did: int, u=Depends(user)):
    revoke(u, did); return _go("/settings/profiles/deviations", "Deviation revoked")


# ── Pillar 101: Server Hardening Profile Drift & Deviation Governance Auditor ─

def audit_hardening_profile_drift(*, top_n: int = 25) -> dict:
    """Audit profile_drift, profile_deviation, and profile_drift_run for open drift, expired/self-approved deviations, and stale >14d drift runs."""
    from datetime import datetime, timezone, timedelta
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    stale_cut = (now_dt - timedelta(days=14)).isoformat()
    try:
        drifts = [dict(r) for r in q("SELECT id, run_id, setting_key, expected, actual, status FROM profile_drift WHERE status='drift' ORDER BY id DESC LIMIT 500")]
    except Exception:
        drifts = []
    try:
        devs = [dict(r) for r in q("SELECT id, setting_key, expires, state, created_by, decided_by FROM profile_deviation ORDER BY id DESC LIMIT 500")]
    except Exception:
        devs = []
    try:
        runs = [dict(r) for r in q("SELECT id, profile_id, ts FROM profile_drift_run ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    expired_devs = [d for d in devs if (d.get("state") or "") == "approved" and (d.get("expires") or "") < now_iso]
    sod_devs = [d for d in devs if (d.get("state") or "") == "approved" and (d.get("created_by") or "") and d.get("created_by") == d.get("decided_by")]
    latest_ts = (runs[0].get("ts") or "") if runs else ""
    stale_run = bool(runs and latest_ts and latest_ts < stale_cut)
    findings = []
    for d in drifts[:top_n]:
        findings.append({
            "severity": "high",
            "category": "hardening_profile_drift",
            "drift_id": d.get("id"),
            "detail": f"Hardening profile setting '{d.get('setting_key')}' drifted (expected={d.get('expected')}, actual={d.get('actual')}).",
        })
    for d in expired_devs[:top_n]:
        findings.append({
            "severity": "high",
            "category": "expired_profile_deviation",
            "deviation_id": d.get("id"),
            "detail": f"Approved profile deviation #{d.get('id')} ({d.get('setting_key')}) expired at {d.get('expires')}.",
        })
    for d in sod_devs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "self_approved_profile_deviation",
            "deviation_id": d.get("id"),
            "detail": f"Profile deviation #{d.get('id')} ({d.get('setting_key')}) was self-approved by {d.get('created_by')}.",
        })
    if stale_run:
        findings.append({
            "severity": "medium",
            "category": "stale_profile_drift_run",
            "detail": f"Latest hardening profile drift run ({latest_ts}) is older than 14 days.",
        })
    score = 100
    score -= min(40, len(drifts) * 10)
    score -= min(25, len(expired_devs) * 15)
    score -= min(20, len(sod_devs) * 10)
    score -= 15 if stale_run else 0
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.hardening_profile_drift.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "open_drifts": len(drifts),
            "expired_deviations": len(expired_devs),
            "sod_violations": len(sod_devs),
            "stale_drift_run": stale_run,
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/hardening-profile-drift-audit")
def api_hardening_profile_drift_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_hardening_profile_drift(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Server Hardening Profile Drift & Deviation Governance ({data['grade']} / {data['score']})",
            f"- Open Drifts: {sm['open_drifts']} | Expired Deviations: {sm['expired_deviations']} | SoD Violations: {sm['sod_violations']} | Stale Run (>14d): {sm['stale_drift_run']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)
