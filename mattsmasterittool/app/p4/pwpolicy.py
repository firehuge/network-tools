"""Password and MFA alignment (B-06): one policy for minimum length, composition, history, maximum age, blocklist and MFA, enforced when a password is set,
changed or reset and again at sign-in.

Lookup order per rule (the same as net_param, B-10): 1) the explicit setting (pw_* in the settings table, which a compliance profile also writes when applied),
2) the profile parameter (acct_* via profiles.param: org and parents, then platform, then baseline), 3) the built-in default. The built-in defaults equal the
rules before B-06 (12 characters, a letter and a digit), so an upgrade never weakens or tightens anything until someone chooses. An organization can only tighten:
for a user in several organizations the strictest value wins.

Enforcement never blocks a sign-in. At sign-in a password that no longer meets a rule somebody set explicitly (or is past its maximum age) sets must_change_pw, and a
profile that requires MFA sends the user to enrollment (mfa.user_needs_mfa_enroll). Break-glass accounts and the last active platform administrator are exempt from
both, with an audit warning, so a policy change cannot lock out recovery access. Lockout counts follow the same order (authguard.setting falls back to the profile)."""
from __future__ import annotations
import os, re, time, math, hashlib, datetime as dt
from fastapi import APIRouter, Request, Depends, Form, UploadFile, File, HTTPException
from fastapi.responses import RedirectResponse
from ..db import ex, q, conn, now, hashpw, checkpw, DATA_DIR

router = APIRouter()
HERE = os.path.dirname(os.path.abspath(__file__))
SHIPPED = os.path.join(HERE, "data", "pw_blocklist.txt")
UPLOADED = os.path.join(DATA_DIR, "pw_blocklist_user.txt")
MAX_UPLOAD = 5 * 1024 * 1024
MFA_RANK = {"none": 0, "admins": 1, "all": 2}
COMP_RANK = {"none": 0, "letter_digit": 1, "four_classes": 2}

# rule -> (setting key, profile parameter, built-in default)
RULES = {
    "length": ("pw_min_length", "acct_pw_min_length", 12),
    "length_mfa": ("pw_min_length_mfa", "acct_pw_min_length_mfa", 0),   # 0 = same as length
    "composition": ("pw_composition", "acct_pw_composition", "letter_digit"),
    "history": ("pw_history", "acct_pw_history", 0),
    "max_age": ("pw_max_age_days", "acct_pw_max_age_days", 0),
    "blocklist": ("pw_blocklist", "acct_pw_blocklist", True),
    "nist_63b4": ("pw_nist_63b4", "acct_pw_nist_63b4", False),
    "mfa": (None, "acct_mfa_required", "none"),
}
SETTING_KEYS = {v[0]: k for k, v in RULES.items() if v[0]}

SCHEMA = """
CREATE TABLE IF NOT EXISTS pw_history(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, pw_hash TEXT NOT NULL, ts TEXT);
CREATE INDEX IF NOT EXISTS ix_pw_history_user ON pw_history(user_id, id);
CREATE TABLE IF NOT EXISTS pw_blocklist_custom(entry TEXT PRIMARY KEY, added_at TEXT, added_by TEXT);
"""

def migrate():
    with conn() as c:
        cols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        for col, decl in (("pw_changed_ts", "TEXT"), ("break_glass", "INTEGER DEFAULT 0")):
            if col not in cols: c.execute(f"ALTER TABLE users ADD COLUMN {col} {decl}")

# ------------------------------------------------------------------ typed raw settings
def _raw(k):
    r = q("SELECT v FROM settings WHERE k=?", (k,), one=True)
    return r["v"] if r and r["v"] not in (None, "") else None

def _typed(rule, raw):
    d = RULES[rule][2]
    if raw is None: return None
    try:
        if isinstance(d, bool): return raw == "on"
        if isinstance(d, int): return int(float(raw))
        return raw if raw in (COMP_RANK if rule == "composition" else MFA_RANK) else None
    except ValueError:
        return None

def _clamp(rule, v):
    if rule == "length": return max(8, v)
    if rule == "length_mfa": return 0 if v <= 0 else max(8, v)
    return v

def _one(rule, org_id, osets, oparams):
    """(value, source) for one rule in one organization context, following the lookup order."""
    skey, pkey, d = RULES[rule]
    if skey:
        v = _typed(rule, osets[skey] if skey in osets else _raw(skey))
        if v is not None: return _clamp(rule, v), "setting"
    from . import profiles as P
    if pkey in oparams: return _clamp(rule, oparams[pkey]), "overlay"
    asset = {"id": 0, "org_id": org_id} if org_id else None
    v, src = P.param(asset, pkey, d)
    if src != "baseline": return _clamp(rule, v), "profile:" + str(src)
    return d, "default"

def _stricter(rule, a, b):
    (va, sa), (vb, sb) = a, b
    if rule in ("length", "length_mfa", "history"): pick = a if va >= vb else b
    elif rule == "composition": pick = a if COMP_RANK[va] >= COMP_RANK[vb] else b
    elif rule == "mfa": pick = a if MFA_RANK[va] >= MFA_RANK[vb] else b
    elif rule in ("blocklist", "nist_63b4"): pick = a if va else b
    else: pick = a if (va and (not vb or va <= vb)) else (b if vb else a)   # max_age: the shorter non-zero period
    return pick

# B-68: cache of computed policies, keyed by (database, organizations). An entry is reused only while db.data_version() is unchanged, i.e. while
# no other connection has committed anything, so a saved setting, an applied or reverted profile, or an organization change is seen by the very
# next lookup. Writes made on this thread that are not committed yet are not visible to other connections either; the entry is stored under the
# version read before computing, so a commit that lands meanwhile makes the next lookup recompute.
_POL = {"key": None, "v": {}}
_POL_MAX = 512

def _uncommitted_writes():
    """True when this thread is inside a 'with conn()' block that has written but not committed: that block sees its own new values,
    which no committed-state cache knows about, so the policy is computed fresh."""
    try:
        from ..db import _thread_state
        st = _thread_state()
        return bool(st is not None and st.c is not None and st.stack and st.c.in_transaction)
    except Exception:
        return True

def _policy_compute(org_ids, osets, oparams):
    osets, oparams = osets or {}, oparams or {}
    out = {}
    for rule in RULES:
        best = _one(rule, None, osets, oparams)
        for oid in org_ids: best = _stricter(rule, best, _one(rule, oid, osets, oparams))
        out[rule] = best
    return out

def policy(org_ids=(), osets=None, oparams=None):
    """{rule: (value, source)} for a user in these organizations (strictest wins); () = platform only."""
    if not osets and not oparams:
        from ..db import DB_PATH, data_version
        ver = None if _uncommitted_writes() else data_version()
        if ver is not None:
            from . import profiles as _P
            # the lookup functions are part of the key, so replacing them in-process (tests do) is never served a cached result either
            key = (DB_PATH, tuple(sorted(set(org_ids or ()))), _P.active, _P.param, _P.resolve)
            if _POL["key"] != (DB_PATH, ver):
                _POL["key"] = (DB_PATH, ver); _POL["v"] = {}
            hit = _POL["v"].get(key)
            if hit is not None: return {r: tuple(v) for r, v in hit.items()}
            out = _policy_compute(org_ids, osets, oparams)
            if _POL["key"] == (DB_PATH, ver):
                if len(_POL["v"]) >= _POL_MAX: _POL["v"].clear()
                _POL["v"][key] = {r: tuple(v) for r, v in out.items()}
            return out
    return _policy_compute(org_ids, osets, oparams)

def orgs_of(u): return [r["org_id"] for r in q("SELECT org_id FROM org_members WHERE username=?", (u.get("username"),))]
def policy_for(u): return policy(orgs_of(u)) if u else policy()

def min_length(pol, has_mfa):
    if pol.get("nist_63b4", (False, "default"))[0]:
        n, n_src = pol["length"]
        m, _ = pol["length_mfa"]
        single_min = max(15, n) if n_src != "default" else 15
        mfa_min = max(8, m) if m else 8
        return mfa_min if has_mfa else single_min
    n, m = pol["length"][0], pol["length_mfa"][0]
    return min(n, m) if (has_mfa and m) else n

def _audit_pw_event(u, action: str, event_type: str, outcome: str = "failure") -> None:
    try:
        from ..main import audit as _audit
        from . import auditlog as _auditlog
        _audit(u, action, event_type=event_type, outcome=outcome)
        _auditlog.seal()
    except Exception:
        pass

# ------------------------------------------------------------------ blocklist (shipped list plus uploaded file and SQLite custom entries)
_BL = {"sig": None, "set": frozenset()}

def _lines(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f: return {ln.strip().lower() for ln in f if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()

def _db_blocklist():
    try:
        return {r["entry"] for r in q("SELECT entry FROM pw_blocklist_custom") if r.get("entry")}
    except Exception:
        return set()

def blocklist():
    from ..db import DB_PATH, data_version
    sig = (DB_PATH, data_version(), tuple((os.path.getmtime(p) if os.path.exists(p) else 0) for p in (SHIPPED, UPLOADED)))
    if _BL["sig"] != sig: _BL.update(sig=sig, set=frozenset(_lines(SHIPPED) | _lines(UPLOADED) | _db_blocklist()))
    return _BL["set"]

def blocklist_counts():
    custom = _lines(UPLOADED) | _db_blocklist()
    return len(_lines(SHIPPED)), len(custom)

def _context_tokens(username: str, email: str) -> list[str]:
    out = []
    for raw in (username or "", email or ""):
        s = raw.strip().lower()
        if not s:
            continue
        if len(s) >= 4:
            out.append(s)
        if "@" in s:
            local = s.split("@", 1)[0].strip()
            if len(local) >= 4 and local not in out:
                out.append(local)
    return out

def static_check(pw, pol, username="", has_mfa=False, explicit_only=False, email="", audit_user=None):
    """Why this password fails the rules, or None. explicit_only skips rules still at their built-in default (used at sign-in)."""
    def rule(r):
        v, src = pol[r]
        return None if explicit_only and src == "default" else v
    if not pw: return "Password required"
    from .. import pwhash
    is_63b4 = bool(pol.get("nist_63b4", (False, "default"))[0])
    max_b = pwhash.MAX_PW_BYTES if is_63b4 else pwhash.max_password_bytes()
    if len(pw.encode()) > max_b: return f"Password too long ({max_b} byte limit)"
    n = min_length(pol, has_mfa)
    len_explicit = is_63b4 or pol["length"][1] != "default" or (has_mfa and pol["length_mfa"][1] != "default")
    if (not explicit_only or len_explicit) and len(pw) < n:
        return f"Password must be at least {n} characters"
    if not is_63b4:
        comp = rule("composition")
        if comp == "letter_digit" and (not re.search(r"[A-Za-z]", pw) or not re.search(r"[0-9]", pw)): return "Password must include at least one letter and one digit"
        if comp == "four_classes" and not all(re.search(p, pw) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]")):
            return "Password must include a lowercase letter, an uppercase letter, a digit and a symbol"
    if rule("blocklist"):
        low = pw.strip().lower()
        bl = blocklist()
        base = re.sub(r"[0-9!@#$%^&*._-]+$", "", low)
        hit = (low in bl) or (len(base) >= 6 and base in bl)
        if hit:
            _audit_pw_event(audit_user, "password rejected: matched breached-password blocklist", "auth.password.rejected_breached")
            return "That password is on the list of commonly used passwords; choose another"
        for tok in _context_tokens(username, email):
            if tok in low and len(low) < len(tok) + 4:
                _audit_pw_event(audit_user, "password rejected: derived from account username or email", "auth.password.rejected_context")
                return "The password must not be based on the username or email"
    return None

def validate(pw, username="", user=None):
    """Policy check for a new password (set, change, reset, create). user = the account row when it exists (its MFA state picks the minimum length)."""
    try:
        from . import mfa
        has_mfa = bool(user and mfa.user_has_second_factor(user))
        pol = policy_for(user) if user else policy()
    except Exception:
        pol, has_mfa = policy(), False
    return static_check(
        pw,
        pol,
        username or (user or {}).get("username") or "",
        has_mfa,
        email=(user or {}).get("email") or "",
        audit_user=user,
    )

# ------------------------------------------------------------------ history, set, expiry
def check_history(uid, pw):
    urow = q("SELECT * FROM users WHERE id=?", (uid,), one=True) or {}
    n = policy_for(urow)["history"][0]
    cur = q("SELECT pw_hash FROM users WHERE id=?", (uid,), one=True)
    hashes = ([cur["pw_hash"]] if cur and cur["pw_hash"] else []) + [r["pw_hash"] for r in q("SELECT pw_hash FROM pw_history WHERE user_id=? ORDER BY id DESC LIMIT ?", (uid, n))]
    for h in hashes:
        if checkpw(pw, h):
            _audit_pw_event(urow or None, "password rejected: matched recent password history", "auth.password.rejected_history")
            return f"Choose a password you have not used recently (the last {n} are remembered)" if n else "Choose a password different from the current one"
    return None

def set_password(uid, pw, must_change=0, bump_epoch=False):
    """The one place a local password is written after B-06: keeps the previous hash for history and stamps the change time."""
    new = hashpw(pw)
    with conn() as c:
        old = c.execute("SELECT pw_hash FROM users WHERE id=?", (uid,)).fetchone()
        if old and old[0]: c.execute("INSERT INTO pw_history(user_id,pw_hash,ts) VALUES(?,?,?)", (uid, old[0], now()))
        c.execute("DELETE FROM pw_history WHERE user_id=? AND id NOT IN (SELECT id FROM pw_history WHERE user_id=? ORDER BY id DESC LIMIT 24)", (uid, uid))
        c.execute("UPDATE users SET pw_hash=?, must_change_pw=?, pw_changed_ts=?, sess_epoch=COALESCE(sess_epoch,0)+? WHERE id=?",
                  (new, 1 if must_change else 0, now(), 1 if bump_epoch else 0, uid))

def is_last_admin(u):
    ids = [r["id"] for r in q("SELECT id FROM users WHERE COALESCE(active,1)=1 AND COALESCE(platform_admin,0)=1 AND COALESCE(source,'local')='local'")]
    return bool(u) and u.get("id") in ids and len(ids) <= 1

def exempt(u): return bool(u) and (bool(u.get("break_glass")) or is_last_admin(u))

def _age_days(ts):
    try: return (dt.datetime.now() - dt.datetime.fromisoformat(str(ts)[:19])).total_seconds() / 86400
    except ValueError: return 0

def on_login(u, password):
    """After the password verified: force a change when it no longer meets an explicitly set rule or is past its maximum age. Returns the reason or None."""
    if not u or (u.get("source") or "local") != "local" or u.get("must_change_pw"): return None
    from ..main import audit
    from . import mfa
    pol = policy_for(u); why = static_check(password, pol, u["username"], mfa.user_has_second_factor(u), explicit_only=True, email=u.get("email") or "", audit_user=u)
    age = 0 if pol.get("nist_63b4", (False, "default"))[0] else pol["max_age"][0]
    if not why and age:
        if not u.get("pw_changed_ts"): ex("UPDATE users SET pw_changed_ts=? WHERE id=?", (now(), u["id"]))   # the clock starts at the first sign-in after the rule appears
        elif _age_days(u["pw_changed_ts"]) > age: why = f"Password is older than {age} days"
    if not why: return None
    if exempt(u):
        audit(u, f"password policy: {u['username']} is exempt ({'break-glass' if u.get('break_glass') else 'last administrator'}) and does not meet the policy ({why}); change it soon")
        return None
    ex("UPDATE users SET must_change_pw=1 WHERE id=?", (u["id"],)); u["must_change_pw"] = 1
    audit(u, f"password policy: change forced at sign-in ({why})")
    return why

def profile_requires_mfa(u):
    """True when a profile or organization parameter (not the sec_require_mfa_admins setting, which mfa.py reads) requires MFA for this local account."""
    if not u or (u.get("source") or "local") != "local" or exempt(u): return False
    from .. import authguard as ag
    mode = policy_for(u)["mfa"][0]
    return mode == "all" or (mode == "admins" and ag.is_admin_row(u))

# ------------------------------------------------------------------ lockout parameters (used by authguard.setting only when no setting is saved)
_LK = {"t": 0.0, "v": {}, "ver": None}
def lockout_param(key):
    from ..db import data_version
    ver = data_version()   # B-68: a committed change (profile applied/reverted) refreshes at once instead of after up to 10 s
    if time.time() - _LK["t"] > 10 or ver != _LK["ver"]:
        from . import profiles as P
        v = {}
        for pk, sk in (("lockout_attempts", "sec_lock_threshold_account"), ("lockout_seconds", "sec_lock_max_minutes")):
            val, src = P.param(None, pk, None)
            if src != "baseline" and isinstance(val, int) and val > 0: v[sk] = val if pk == "lockout_attempts" else max(1, math.ceil(val / 60))
        _LK.update(t=time.time(), v=v, ver=ver)
    return _LK["v"].get(key)

# ------------------------------------------------------------------ profile adapters (profiles.live/write call these for the pw_* settings)
def live(key):
    rule = SETTING_KEYS[key]; d = RULES[rule][2]; v = _typed(rule, _raw(key))
    return d if v is None else v

def write(key, value):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, ("on" if value else "off") if isinstance(value, bool) else str(value)))

def row_warn(key, cur, new):
    if cur is None: return ""
    if key in ("pw_min_length", "pw_min_length_mfa") and new > cur: return "longer than now: people whose password is shorter are asked to change it at their next sign-in"
    if key == "pw_composition" and COMP_RANK.get(new, 0) > COMP_RANK.get(cur, 0): return "stricter than now: passwords that fail it are replaced at next sign-in"
    if key == "pw_history" and new > cur: return "more previous passwords are remembered; only new changes are checked"
    if key == "pw_max_age_days" and new and (not cur or new < cur): return "passwords older than this are replaced at next sign-in (break-glass and the last administrator excepted)"
    if key == "pw_blocklist" and new and not cur: return "passwords on the blocklist are replaced at next sign-in"
    return ""

def impact(p, kind, sid):
    """Plain-language effect on existing accounts of applying profile p (read-only; used by the B-05 preview)."""
    keys = {k: e["value"] for k, e in p["values"].items() if k in SETTING_KEYS}
    prm = {k: e["value"] for k, e in p["params"].items() if k.startswith("acct_")}
    if not keys and not prm: return []
    org = [sid] if kind == "org" and sid else []
    if kind == "org": users = q("SELECT u.* FROM users u JOIN org_members m ON m.username=u.username WHERE m.org_id=? AND COALESCE(u.source,'local')='local' AND COALESCE(u.active,1)=1", (sid,))
    else: users = q("SELECT * FROM users WHERE COALESCE(source,'local')='local' AND COALESCE(active,1)=1")
    new, cur = policy(org, keys, prm), policy(org)
    out = []
    from . import mfa
    from .. import authguard as ag
    ex_names = [x["username"] for x in users if exempt(x)]
    age = new["max_age"][0]
    if age and new["max_age"] != cur["max_age"]:
        old = [x for x in users if x.get("pw_changed_ts") and _age_days(x["pw_changed_ts"]) > age and not exempt(x)]
        out.append(f"{len(old)} account(s) have a password older than {age} days and are asked to change it at next sign-in (accounts with no recorded change date start their clock at next sign-in)")
    need = [x for x in users if not mfa.user_has_second_factor(x) and not exempt(x) and (new["mfa"][0] == "all" or (new["mfa"][0] == "admins" and ag.is_admin_row(x)))
            and not (cur["mfa"][0] == "all" or (cur["mfa"][0] == "admins" and ag.is_admin_row(x)))]
    if need: out.append(f"{len(need)} account(s) without MFA are sent to MFA enrollment at their next request, including you if you are one of them")
    for r in ("length", "length_mfa", "composition", "blocklist"):
        if new[r][0] != cur[r][0] and (COMP_RANK.get(new[r][0], 0) > COMP_RANK.get(cur[r][0], 0) if r == "composition" else (new[r][0] or 0) > (cur[r][0] or 0)):
            out.append("existing passwords are checked at next sign-in; anyone whose password fails the new rule is asked to change it (nobody is signed out or blocked)"); break
    if ex_names: out.append("exempt from forced changes and profile-required MFA (break-glass or last administrator): " + ", ".join(sorted(ex_names)))
    return out

# ------------------------------------------------------------------ admin page
from ..main import user, render, audit
from . import tenancy as _ten

def _go(msg=""):
    from urllib.parse import quote
    return RedirectResponse("/settings/password-policy" + (f"?msg={quote(msg)}" if msg else ""), 303)

FIELDS = [("pw_nist_63b4", "NIST SP 800-63B-4 password profile (15-char single-factor, 8-char MFA, no composition or periodic rotation)", "bool", None, None),
          ("pw_min_length", "Minimum length (single factor)", "int", 8, 128), ("pw_min_length_mfa", "Minimum length with MFA (0 = same)", "int", 0, 128),
          ("pw_composition", "Composition rule", "enum", None, None), ("pw_history", "Previous passwords remembered", "int", 0, 24),
          ("pw_max_age_days", "Maximum password age in days (0 = never)", "int", 0, 730), ("pw_blocklist", "Reject commonly used passwords", "bool", None, None)]

def status_summary() -> dict:
    """Allow-listed password policy summary for read-only status API (zero secrets)."""
    pol = policy()
    shipped, custom = blocklist_counts()
    return {
        "nist_63b4_enabled": bool(pol.get("nist_63b4", (False, "default"))[0]),
        "min_len_single_factor": int(min_length(pol, False)),
        "min_len_mfa": int(min_length(pol, True)),
        "blocklist_count": int(shipped + custom),
        "history_count": int(pol["history"][0]),
    }

@router.get("/settings/password-policy")
def page(request: Request, msg: str = "", u=Depends(user)):
    _ten.require_platform(u)
    from . import profiles as P
    pol = policy()
    rows = [dict(key=k, label=lab, kind=t, lo=lo, hi=hi, value=live(k), rule=SETTING_KEYS[k], src=pol[SETTING_KEYS[k]][1], gov=P.governed(k)) for k, lab, t, lo, hi in FIELDS]
    bg = q("SELECT username FROM users WHERE COALESCE(break_glass,0)=1 ORDER BY username")
    admins = q("SELECT username FROM users WHERE COALESCE(platform_admin,0)=1 AND COALESCE(active,1)=1 AND COALESCE(source,'local')='local' ORDER BY username")
    return render(request, "pw_policy.html", u, rows=rows, msg=msg, comp=list(COMP_RANK), mfa=pol["mfa"], bl=blocklist_counts(), bg=[b["username"] for b in bg],
                  admins=[a["username"] for a in admins], last=(admins[0]["username"] if len(admins) == 1 else ""))

@router.post("/settings/password-policy")
def save(request: Request, u=Depends(user), pw_nist_63b4: str = Form(""), pw_min_length: str = Form(""), pw_min_length_mfa: str = Form(""), pw_composition: str = Form(""), pw_history: str = Form(""),
         pw_max_age_days: str = Form(""), pw_blocklist: str = Form("")):
    _ten.require_platform(u)
    from . import profiles as P
    from .. import authguard as ag
    reg = P.registry(); form = dict(pw_nist_63b4=pw_nist_63b4, pw_min_length=pw_min_length, pw_min_length_mfa=pw_min_length_mfa, pw_composition=pw_composition, pw_history=pw_history,
                                    pw_max_age_days=pw_max_age_days, pw_blocklist=pw_blocklist)
    new = {}
    for k, lab, t, lo, hi in FIELDS:
        raw = form[k].strip()
        if t == "bool": val = raw == "on"
        elif t == "int":
            try: val = int(raw)
            except ValueError: return _go(f"{lab}: must be a whole number")
        else: val = raw
        why = P.check_value(reg[k], val)
        if why: return _go(f"{lab}: {why}")
        if k == "pw_min_length_mfa" and 0 < val < 8: return _go(f"{lab}: must be 0 or at least 8")
        new[k] = val
    changed = [k for k, v in new.items() if v != live(k)]
    for k in changed: write(k, new[k]); P.note_change(k)
    ag.flush_cache()
    _audit_pw_event(u, "password policy saved: " + (", ".join(f"{k}={new[k]}" for k in changed) or "no change"), "auth.pwpolicy.updated", outcome="success")
    return _go("Saved. Existing passwords are checked at each person's next sign-in.")

@router.post("/settings/password-policy/blocklist")
async def upload(request: Request, u=Depends(user), file: UploadFile = File(...), action: str = Form("upload")):
    _ten.require_platform(u)
    if action == "remove":
        if os.path.exists(UPLOADED): os.remove(UPLOADED)
        ex("DELETE FROM pw_blocklist_custom")
        _audit_pw_event(u, "password policy: uploaded blocklist removed", "auth.pwpolicy.blocklist_removed", outcome="success")
        return _go("Uploaded blocklist removed")
    from .. import security as sec
    safe_name = sec.safe_filename(file.filename or "blocklist.txt")
    data = await sec.read_upload_limited(file, max_bytes=MAX_UPLOAD, allow_ext={".txt", ".lst", ".csv"})
    lines = sorted({ln.strip().lower() for ln in data.decode("utf-8", "ignore").splitlines() if ln.strip() and not ln.startswith("#") and len(ln.strip()) <= 128})
    if not lines: return _go("No passwords found in that file (one per line)")
    ts = now()
    with conn() as c:
        c.execute("DELETE FROM pw_blocklist_custom")
        c.executemany("INSERT OR IGNORE INTO pw_blocklist_custom(entry, added_at, added_by) VALUES(?,?,?)", [(ln, ts, u["username"]) for ln in lines])
    tmp = UPLOADED + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: f.write("\n".join(lines) + "\n")
    os.replace(tmp, UPLOADED)
    _audit_pw_event(u, f"password policy: blocklist uploaded entries={len(lines)} sha256={hashlib.sha256(data).hexdigest()[:12]} file={safe_name}", "auth.pwpolicy.blocklist_updated", outcome="success")
    return _go(f"Blocklist uploaded ({len(lines)} entries)")

@router.post("/settings/password-policy/break-glass")
def break_glass(request: Request, u=Depends(user), username: str = Form(...), on: str = Form("")):
    _ten.require_platform(u)
    t = q("SELECT id, username, COALESCE(source,'local') source FROM users WHERE username=?", (username.strip(),), one=True)
    if not t or t["source"] != "local": return _go("Pick a local account")
    ex("UPDATE users SET break_glass=? WHERE id=?", (1 if on == "1" else 0, t["id"]))
    audit(u, f"password policy: break-glass {'set' if on == '1' else 'cleared'} for {t['username']}")
    return _go(f"Break-glass {'set' if on == '1' else 'cleared'} for {t['username']}")


def audit_password_policy_hygiene(
    min_length_target: int = 12,
    max_break_glass: int = 2,
    max_pw_age_days: int = 365,
) -> dict:
    """NIST SP 800-63B-4, NIST SP 800-53 IA-5(1)/AC-2 & CIS Benchmark Password Policy, Blocklist & Break-Glass Account Hygiene Auditor."""
    now_dt = dt.datetime.now(dt.timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    min_length_target = max(8, min(int(min_length_target or 12), 64))
    max_break_glass = max(1, min(int(max_break_glass or 2), 20))
    max_pw_age_days = max(30, min(int(max_pw_age_days or 365), 1825))

    def _safe_rows(sql: str) -> list:
        try:
            return q(sql) or []
        except Exception:
            return []

    def _parse_iso(ts: str):
        if not ts:
            return None
        s = str(ts).strip().replace("Z", "+00:00")
        for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                d = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s[:19], fmt)
                return d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)
            except Exception:
                continue
        return None

    settings_rows = _safe_rows("SELECT k, v FROM settings WHERE k LIKE 'pw_%'")
    cfg = {str(r["k"]): str(r["v"]) for r in settings_rows if r.get("k")}

    # Inspect users safely even if optional columns aren't migrated yet
    try:
        with conn() as c:
            ucols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
    except Exception:
        ucols = set()
    raw_users = _safe_rows("SELECT * FROM users ORDER BY id")
    users = [
        {
            "id": r.get("id"),
            "username": r.get("username"),
            "pw_changed_ts": (r.get("pw_changed_ts") or "") if "pw_changed_ts" in ucols else "",
            "break_glass": (r.get("break_glass") or 0) if "break_glass" in ucols else 0,
            "must_change_pw": (r.get("must_change_pw") or 0) if "must_change_pw" in ucols else 0,
        }
        for r in raw_users
    ]

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    # 1. Password Length & Blocklist Policy Checks (NIST 800-63B-4 / IA-5(1))
    eff_len = int(cfg.get("pw_min_length") or 12)
    if eff_len < min_length_target:
        sev = "critical" if eff_len < 8 else "high"
        _add(
            sev,
            "NIST 800-63B-4 / IA-5(1)",
            "PW_MIN_LENGTH_WEAK",
            "settings:pw_min_length",
            f"Minimum password length is configured to {eff_len} characters (target >= {min_length_target}).",
            f"Raise pw_min_length to at least {min_length_target} characters (15+ for password-only accounts).",
        )

    bl_raw = str(cfg.get("pw_blocklist", "1")).strip().lower()
    if bl_raw in ("0", "false", "no", "off"):
        _add(
            "high",
            "NIST 800-63B Sec Sec-5.1.1-2",
            "PW_BLOCKLIST_DISABLED",
            "settings:pw_blocklist",
            "Breached/common password blocklist enforcement is disabled (pw_blocklist=0).",
            "Re-enable pw_blocklist to reject compromised and dictionary passwords at creation and rotation.",
        )

    # 2. Break-Glass Account Sprawl (NIST AC-2 / AC-6)
    bg_users = [u for u in users if int(u.get("break_glass") or 0) == 1]
    if len(bg_users) > max_break_glass:
        _add(
            "high",
            "NIST AC-2 / AC-6",
            "PW_EXCESSIVE_BREAK_GLASS_ACCOUNTS",
            f"break_glass:{len(bg_users)}",
            f"{len(bg_users)} accounts are marked break_glass (exempt from MFA/password policy; max {max_break_glass}).",
            "Restrict break_glass exemptions to documented emergency recovery accounts vaulted offline.",
        )

    # 3. Pending Password Rotations & Stale Passwords (IA-5(1) / CIS)
    pending_rotations = 0
    stale_passwords = 0
    for u in users:
        uname = str(u.get("username") or f"uid-{u['id']}")
        if int(u.get("must_change_pw") or 0) == 1:
            pending_rotations += 1
            _add(
                "medium",
                "NIST IA-5(1)",
                "PW_USER_ROTATION_PENDING",
                f"user:{uname}",
                f"User '{uname}' has a pending mandatory password rotation (must_change_pw=1).",
                "Ensure the user completes password rotation or suspend unused account.",
            )
        dt_ch = _parse_iso(u.get("pw_changed_ts") or "")
        if dt_ch and (now_dt - dt_ch).days > max_pw_age_days:
            stale_passwords += 1
            _add(
                "medium",
                "NIST IA-5(1) / CIS",
                "PW_USER_PASSWORD_STALE",
                f"user:{uname}",
                f"User '{uname}' password was last changed {(now_dt - dt_ch).days}d ago (threshold {max_pw_age_days}d).",
                "Trigger credential rotation or migrate user to phishing-resistant SSO/FIDO2 passkey.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-63B-4 (Memorized Secret Verifiers)",
            "NIST SP 800-53 IA-5(1) / AC-2 / AC-6",
            "CIS Controls v8 (Account & Credential Hygiene)",
        ],
        "thresholds": {
            "min_length_target": min_length_target,
            "max_break_glass": max_break_glass,
            "max_pw_age_days": max_pw_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "effective_min_length": eff_len,
            "blocklist_enabled": bl_raw not in ("0", "false", "no", "off"),
            "users_total": len(users),
            "break_glass_accounts": len(bg_users),
            "pending_rotations": pending_rotations,
            "stale_passwords": stale_passwords,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _password_policy_hygiene_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Password Policy, Blocklist & Break-Glass Account Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Policy Controls:** min_length={s['effective_min_length']}, blocklist_enabled={s['blocklist_enabled']}",
        f"- **Account Hygiene:** {s['users_total']} users ({s['break_glass_accounts']} break_glass, {s['pending_rotations']} pending rotation, {s['stale_passwords']} stale passwords)",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | IA-5(1) / 800-63B | CLEAN | pwpolicy | Zero password policy, blocklist, break-glass, or credential hygiene findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/password-policy-hygiene-audit")
def api_password_policy_hygiene_audit(
    request: Request,
    min_length_target: int = 12,
    max_break_glass: int = 2,
    max_pw_age_days: int = 365,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import user, require
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_password_policy_hygiene(
        min_length_target=min_length_target,
        max_break_glass=max_break_glass,
        max_pw_age_days=max_pw_age_days,
    )
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_password_policy_hygiene_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
