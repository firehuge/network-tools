"""Sysadmin -> AD accounts: manage Active Directory users and groups inside admin-chosen OUs, written back over LDAPS.

Security model (docs/AD-ACCOUNT-MANAGEMENT.md):
  * Permission: the RBAC permission "ad.manage" granted per customer on this page by a global administrator (rbac_perms). Global
    administrators hold it everywhere. No grant = the page answers 403.
  * Tenancy: a directory belongs to one customer (or to the provider when org_id is NULL, global administrators only). A user sees
    only directories of customers they hold ad.manage for.
  * OU scope: every read is limited to the configured OUs; every write checks the target DN (and each group DN) is inside one of them.
  * Transport: writes need ldaps:// with certificate validation (optional CA bundle). The service account is a delegated, least-privilege
    account (never Domain Admin); its password is stored encrypted.
  * Step-up: every write re-checks the actor's password (or a current authenticator code) and is refused otherwise.
  * Audit: ad_audit keeps who, what, target, before and after (never passwords), plus the main audit log.
"""
import json, ssl, secrets, datetime as dt
from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse
from .. import db
from ..db import q, ex, now
from ..main import user, render, audit
from ..main_p2 import go
from .. import cloud

router = APIRouter()
PERM = "ad.manage"
SCHEMA = """
CREATE TABLE IF NOT EXISTS ad_dirs(id INTEGER PRIMARY KEY, org_id INTEGER, name TEXT NOT NULL, url TEXT NOT NULL, bind_dn TEXT NOT NULL,
  bind_pw_enc TEXT, ous TEXT NOT NULL, ca_file TEXT, upn_suffix TEXT, created TEXT, by_user TEXT);
CREATE TABLE IF NOT EXISTS ad_audit(id INTEGER PRIMARY KEY, ts TEXT, actor TEXT, org_id INTEGER, dir_id INTEGER, action TEXT, target TEXT,
  before TEXT, after TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS rbac_perms(username TEXT NOT NULL, perm TEXT NOT NULL, org_id INTEGER NOT NULL DEFAULT 0, ts TEXT, by_user TEXT,
  PRIMARY KEY(username, perm, org_id));
CREATE TABLE IF NOT EXISTS ad_stepup_fail(username TEXT, ts TEXT);
"""
USER_ATTRS = ["sAMAccountName", "givenName", "sn", "displayName", "mail", "title", "department", "userAccountControl", "memberOf", "userPrincipalName"]
EDITABLE = ["department", "displayName", "givenName", "mail", "sn", "title"]   # alphabetical
UAC_DISABLED = 0x2

def migrate():
    with db.conn() as c:
        c.executescript(SCHEMA)
        cols = {r[1] for r in c.execute("PRAGMA table_info(ad_dirs)").fetchall()}
        for col in ("ca_file TEXT", "upn_suffix TEXT"):
            if col.split()[0] not in cols: c.execute(f"ALTER TABLE ad_dirs ADD COLUMN {col}")

# ---------------- permission + tenancy ----------------
def perm_orgs(u):
    """None = every directory (global admin); else the customer ids this user may manage AD for (grant AND customer membership)."""
    if u.get("is_platform_admin"): return None
    grants = {r["org_id"] for r in q("SELECT org_id FROM rbac_perms WHERE username=? AND perm=?", (u["username"], PERM))}
    member = {r["org_id"] for r in q("SELECT org_id FROM org_members WHERE username=?", (u["username"],))}
    return grants & member

def need_perm(u):
    o = perm_orgs(u)
    if o is not None and not o: raise HTTPException(403, "AD account management needs the ad.manage permission. Ask a global administrator.")
    return o

def dirs_for(u):
    o = need_perm(u)
    rows = q("SELECT d.*, g.name oname FROM ad_dirs d LEFT JOIN orgs g ON g.id=d.org_id ORDER BY d.name")
    return rows if o is None else [r for r in rows if r["org_id"] in o]

def get_dir(u, did):
    d = next((r for r in dirs_for(u) if r["id"] == did), None)
    if not d: raise HTTPException(404, "Directory not found")
    return d

# ---------------- OU scope ----------------
def _norm(dn): return ",".join(p.strip().lower() for p in (dn or "").split(","))
def ous(d): return [o.strip() for o in (d["ous"] or "").splitlines() if o.strip()]
def in_scope(d, dn):
    """True only when dn sits strictly inside one of the directory's OUs (component boundary, case-insensitive)."""
    n = _norm(dn)
    return any(n.endswith("," + _norm(o)) for o in ous(d)) if n else False
def need_scope(d, *dns):
    for dn in dns:
        if not in_scope(d, dn): raise HTTPException(403, "Outside the OUs configured for this directory")

# ---------------- connection ----------------
CONNECT = None   # tests replace with a factory returning an ldap3 Connection (e.g. MOCK_SYNC)

def connect(d, write=False):
    if CONNECT: return CONNECT(d, write)
    from ldap3 import Server, Connection, Tls
    url = d["url"]
    if not url.lower().startswith("ldaps://"):
        raise HTTPException(400, "AD account management needs ldaps:// (certificate-validated TLS); plaintext LDAP is refused")
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=d.get("ca_file") or None)
    pw = cloud.dec(d["bind_pw_enc"]).get("v", "") if d.get("bind_pw_enc") else ""
    c = Connection(Server(url, use_ssl=True, tls=tls, connect_timeout=8), user=d["bind_dn"], password=pw, raise_exceptions=False)
    if not c.bind(): raise HTTPException(502, "Directory bind failed (check the service account and certificate)")
    return c

def _v(e, k):
    try:
        x = e[k].value
        return x if x is not None else ""
    except Exception: return ""

def list_users(d, conn=None):
    c = conn or connect(d); out = []
    for o in ous(d):
        c.search(o, "(&(objectClass=user)(!(objectClass=computer)))", attributes=USER_ATTRS)
        for e in c.entries:
            if not in_scope(d, e.entry_dn): continue
            uac = int(_v(e, "userAccountControl") or 0)
            mo = _v(e, "memberOf"); mo = mo if isinstance(mo, list) else ([mo] if mo else [])
            out.append({"dn": e.entry_dn, "sam": _v(e, "sAMAccountName"), "name": _v(e, "displayName"), "mail": _v(e, "mail"),
                        "title": _v(e, "title"), "department": _v(e, "department"), "givenName": _v(e, "givenName"), "sn": _v(e, "sn"),
                        "disabled": bool(uac & UAC_DISABLED), "uac": uac, "groups": sorted(mo, key=str.lower)})
    return sorted({u["dn"]: u for u in out}.values(), key=lambda u: (str(u["sam"]).lower(), u["dn"].lower()))

def list_groups(d, conn=None):
    c = conn or connect(d); out = {}
    for o in ous(d):
        c.search(o, "(objectClass=group)", attributes=["cn", "member"])
        for e in c.entries:
            if in_scope(d, e.entry_dn):
                m = _v(e, "member"); out[e.entry_dn] = {"dn": e.entry_dn, "cn": _v(e, "cn"), "members": m if isinstance(m, list) else ([m] if m else [])}
    return sorted(out.values(), key=lambda g: str(g["cn"]).lower())

def get_user(c, dn):
    c.search(dn, "(objectClass=user)", search_scope="BASE", attributes=USER_ATTRS)
    if not c.entries: raise HTTPException(404, "AD user not found")
    e = c.entries[0]
    return {k: _v(e, k) for k in USER_ATTRS}

def _pw(p): return ('"%s"' % p).encode("utf-16-le")

def _ok(c, what):
    if c.result.get("result", 1) != 0: raise HTTPException(502, f"Directory refused {what}: {c.result.get('description', '')}")

# ---------------- step-up ----------------
def stepup(u, password="", code=""):
    """Every write re-authenticates: local password (or directory password via reauth) or a current authenticator code."""
    since = (dt.datetime.now() - dt.timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    if q("SELECT COUNT(*) n FROM ad_stepup_fail WHERE username=? AND ts>=?", (u["username"], since), one=True)["n"] >= 5:
        raise HTTPException(429, "Re-authentication locked for 15 minutes after 5 failures")
    ok = False
    if code:
        row = q("SELECT totp_secret FROM users WHERE username=?", (u["username"],), one=True) or {}
        try:
            from .mfa import verify_totp; ok = bool(row.get("totp_secret")) and verify_totp(row["totp_secret"], code)
        except Exception: ok = False
    if not ok and password:
        row = q("SELECT pw_hash, COALESCE(source,'local') source FROM users WHERE username=?", (u["username"],), one=True) or {}
        ok = bool(row.get("pw_hash")) and row.get("source") == "local" and db.checkpw(password, row["pw_hash"])
        if not ok and row.get("source") == "ldap":
            try:
                from ..ldap_auth import ldap_login; ok = bool(ldap_login(u["username"], password))
            except Exception: ok = False
    if not ok:
        ex("INSERT INTO ad_stepup_fail(username, ts) VALUES(?,?)", (u["username"], now())); audit(u, "AD accounts: step-up re-authentication failed")
        raise HTTPException(401, "Re-authentication failed: enter your password (or authenticator code) to make this change")

def log(u, d, action, target, before=None, after=None, result="ok"):
    for x in (before, after):
        if isinstance(x, dict):
            for k in list(x):
                if "pw" in k.lower() or "password" in k.lower(): x.pop(k)
    ex("INSERT INTO ad_audit(ts, actor, org_id, dir_id, action, target, before, after, result) VALUES(?,?,?,?,?,?,?,?,?)",
       (now(), u["username"], d["org_id"], d["id"], action, target, json.dumps(before, default=str) if before is not None else None,
        json.dumps(after, default=str) if after is not None else None, result))
    audit(u, f"AD accounts [{d['name']}]: {action} {target} ({result})")

# ---------------- write operations (all: perm -> scope -> step-up -> write -> audit) ----------------
def create_user(u, d, ou, sam, given, sn, mail, password, must_change, groups):
    need_scope(d, "CN=x," + ou, *groups)
    if ou not in ous(d) and not in_scope(d, ou): raise HTTPException(403, "Outside the OUs configured for this directory")
    if not sam or any(ch in sam for ch in '"/\\[]:;|=,+*?<>@ ') or len(sam) > 20: raise HTTPException(400, "Bad account name")
    c = connect(d, True)
    cn = (f"{given} {sn}".strip() or sam).replace(",", "\\,")
    dn = f"CN={cn},{ou}"
    upn = f"{sam}@{d['upn_suffix']}" if d.get("upn_suffix") else None
    attrs = {"sAMAccountName": sam, "givenName": given or None, "sn": sn or None, "displayName": f"{given} {sn}".strip() or sam, "mail": mail or None,
             "userAccountControl": 514}
    if upn: attrs["userPrincipalName"] = upn
    c.add(dn, ["top", "person", "organizationalPerson", "user"], {k: v for k, v in attrs.items() if v is not None}); _ok(c, "create")
    c.modify(dn, {"unicodePwd": [("MODIFY_REPLACE", [_pw(password)])]}); _ok(c, "set password")
    c.modify(dn, {"userAccountControl": [("MODIFY_REPLACE", [512])], "pwdLastSet": [("MODIFY_REPLACE", [0 if must_change else -1])]}); _ok(c, "enable")
    for g in groups:
        c.modify(g, {"member": [("MODIFY_ADD", [dn])]}); _ok(c, "group add")
    log(u, d, "create user", dn, None, {**attrs, "userAccountControl": 512, "groups": groups, "must_change": bool(must_change)})
    return dn

def edit_user(u, d, dn, changes):
    need_scope(d, dn); c = connect(d, True); before = get_user(c, dn)
    mods = {}
    for k in EDITABLE:
        if k in changes:
            v = (changes[k] or "").strip()
            if v != (before.get(k) or ""): mods[k] = [("MODIFY_REPLACE", [v] if v else [])]
    if mods: c.modify(dn, mods); _ok(c, "edit")
    log(u, d, "edit user", dn, {k: before.get(k) for k in mods}, {k: (changes[k] or "").strip() for k in mods})

def set_enabled(u, d, dn, enable):
    need_scope(d, dn); c = connect(d, True); before = get_user(c, dn)
    uac = int(before.get("userAccountControl") or 512); new = (uac & ~UAC_DISABLED) if enable else (uac | UAC_DISABLED)
    c.modify(dn, {"userAccountControl": [("MODIFY_REPLACE", [new])]}); _ok(c, "enable/disable")
    log(u, d, "enable user" if enable else "disable user", dn, {"userAccountControl": uac}, {"userAccountControl": new})

def set_groups(u, d, dn, wanted):
    need_scope(d, dn, *wanted); c = connect(d, True)
    scoped = {g["dn"].lower(): g for g in list_groups(d, c)}
    current = [g for g in scoped.values() if any(m.lower() == dn.lower() for m in g["members"])]
    cur = {g["dn"].lower() for g in current}; want = {w.lower() for w in wanted}
    for g in sorted(want - cur):
        c.modify(scoped[g]["dn"] if g in scoped else g, {"member": [("MODIFY_ADD", [dn])]}); _ok(c, "group add")
    for g in sorted(cur - want):
        c.modify(scoped[g]["dn"], {"member": [("MODIFY_DELETE", [dn])]}); _ok(c, "group remove")
    log(u, d, "set groups", dn, {"groups": sorted(g["dn"] for g in current)}, {"groups": sorted(wanted)})

def reset_password(u, d, dn, password, must_change=True):
    need_scope(d, dn); c = connect(d, True)
    if len(password or "") < 12: raise HTTPException(400, "Password must be at least 12 characters")
    c.modify(dn, {"unicodePwd": [("MODIFY_REPLACE", [_pw(password)])]}); _ok(c, "password reset")
    c.modify(dn, {"pwdLastSet": [("MODIFY_REPLACE", [0 if must_change else -1])]}); _ok(c, "must-change flag")
    log(u, d, "reset password", dn, None, {"must_change": bool(must_change)})

# ---------------- routes ----------------
def _sec(u, d, password, code): stepup(u, password, code)

@router.get("/sysadmin/ad", response_class=HTMLResponse)
def ad_home(request: Request, did: int = 0, msg: str = "", u=Depends(user)):
    ds = dirs_for(u); d = next((x for x in ds if x["id"] == did), ds[0] if ds else None)
    users_, groups_, err = [], [], ""
    if d:
        try: c = connect(d); users_ = list_users(d, c); groups_ = list_groups(d, c)
        except HTTPException as e: err = e.detail
        except Exception as e:   # unreachable host, TLS failure, timeout: show the problem instead of a 500
            err = f"Directory unreachable: could not connect to {d.get('url') or 'the directory'} ({type(e).__name__}). Check the host, port, and certificate settings."
    grants = q("SELECT p.*, o.name oname FROM rbac_perms p LEFT JOIN orgs o ON o.id=p.org_id WHERE perm=? ORDER BY p.username, o.name", (PERM,)) if u.get("is_platform_admin") else []
    aud = q("SELECT * FROM ad_audit WHERE dir_id=? ORDER BY id DESC LIMIT 50", (d["id"],)) if d else []
    orgs = q("SELECT id, name FROM orgs ORDER BY name") if u.get("is_platform_admin") else []
    return render(request, "ad_mgmt.html", u, dirs=ds, d=d, users=users_, ad_groups=groups_, err=err, grants=grants, audit_rows=aud, orgs=orgs,
                  ous=ous(d) if d else [], editable=EDITABLE, msg=msg)

@router.post("/sysadmin/ad/dirs")
def ad_dir_save(u=Depends(user), name: str = Form(...), url: str = Form(...), bind_dn: str = Form(...), bind_pw: str = Form(""), ous_: str = Form("", alias="ous"),
                ca_file: str = Form(""), upn_suffix: str = Form(""), org_id: str = Form(""), did: int = Form(0), password: str = Form(""), code: str = Form("")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    stepup(u, password, code)
    if not url.lower().startswith("ldaps://"): raise HTTPException(400, "Use ldaps:// (plaintext LDAP is refused for account management)")
    oid = int(org_id) if org_id.isdigit() else None
    ou_list = "\n".join(sorted({o.strip() for o in ous_.splitlines() if o.strip()}, key=str.lower))
    if not ou_list: raise HTTPException(400, "Choose at least one OU")
    enc = cloud.enc({"v": bind_pw}) if bind_pw else None
    if did:
        old = q("SELECT * FROM ad_dirs WHERE id=?", (did,), one=True)
        if not old: raise HTTPException(404)
        ex("UPDATE ad_dirs SET org_id=?, name=?, url=?, bind_dn=?, bind_pw_enc=COALESCE(?, bind_pw_enc), ous=?, ca_file=?, upn_suffix=? WHERE id=?",
           (oid, name.strip(), url.strip(), bind_dn.strip(), enc, ou_list, ca_file.strip() or None, upn_suffix.strip() or None, did))
    else:
        did = ex("INSERT INTO ad_dirs(org_id, name, url, bind_dn, bind_pw_enc, ous, ca_file, upn_suffix, created, by_user) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (oid, name.strip(), url.strip(), bind_dn.strip(), enc, ou_list, ca_file.strip() or None, upn_suffix.strip() or None, now(), u["username"]))
    audit(u, f"AD accounts: directory {name} saved (customer {oid}, OUs {ou_list.count(chr(10)) + 1})")
    return go(f"/sysadmin/ad?did={did}", "Directory saved")

@router.post("/sysadmin/ad/grant")
def ad_grant(u=Depends(user), username: str = Form(...), org_id: str = Form(...), remove: str = Form("")):
    if not u.get("is_platform_admin"): raise HTTPException(403, "Global administrator only")
    if not org_id.isdigit() or not q("SELECT 1 FROM orgs WHERE id=?", (int(org_id),)): raise HTTPException(400, "Pick a customer")
    if not q("SELECT 1 FROM users WHERE username=?", (username.strip(),)): raise HTTPException(400, "Unknown user")
    if remove: ex("DELETE FROM rbac_perms WHERE username=? AND perm=? AND org_id=?", (username.strip(), PERM, int(org_id)))
    else: ex("INSERT OR REPLACE INTO rbac_perms(username, perm, org_id, ts, by_user) VALUES(?,?,?,?,?)", (username.strip(), PERM, int(org_id), now(), u["username"]))
    audit(u, f"AD accounts: {'revoked' if remove else 'granted'} ad.manage for {username} on customer {org_id}")
    return go("/sysadmin/ad", "Saved")

@router.post("/sysadmin/ad/{did:int}/user/new")
def ad_user_new(did: int, u=Depends(user), ou: str = Form(...), sam: str = Form(...), given: str = Form(""), sn: str = Form(""), mail: str = Form(""),
                new_password: str = Form(...), must_change: str = Form("on"), groups: list[str] = Form([]), password: str = Form(""), code: str = Form("")):
    d = get_dir(u, did); _sec(u, d, password, code)
    if len(new_password) < 12: raise HTTPException(400, "Password must be at least 12 characters")
    dn = create_user(u, d, ou.strip(), sam.strip(), given.strip(), sn.strip(), mail.strip(), new_password, must_change == "on", groups)
    return go(f"/sysadmin/ad?did={did}", f"Created {dn}")

@router.post("/sysadmin/ad/{did:int}/user/edit")
async def ad_user_edit(did: int, request: Request, u=Depends(user)):
    f = await request.form(); d = get_dir(u, did); _sec(u, d, f.get("password", ""), f.get("code", ""))
    edit_user(u, d, f.get("dn", ""), {k: f.get(k) for k in EDITABLE if k in f})
    return go(f"/sysadmin/ad?did={did}", "Saved")

@router.post("/sysadmin/ad/{did:int}/user/status")
def ad_user_status(did: int, u=Depends(user), dn: str = Form(...), enable: str = Form(""), password: str = Form(""), code: str = Form("")):
    d = get_dir(u, did); _sec(u, d, password, code); set_enabled(u, d, dn, enable == "1")
    return go(f"/sysadmin/ad?did={did}", "Enabled" if enable == "1" else "Disabled")

@router.post("/sysadmin/ad/{did:int}/user/groups")
def ad_user_groups(did: int, u=Depends(user), dn: str = Form(...), groups: list[str] = Form([]), password: str = Form(""), code: str = Form("")):
    d = get_dir(u, did); _sec(u, d, password, code); set_groups(u, d, dn, groups)
    return go(f"/sysadmin/ad?did={did}", "Group membership saved")

@router.post("/sysadmin/ad/{did:int}/user/reset")
def ad_user_reset(did: int, u=Depends(user), dn: str = Form(...), new_password: str = Form(...), must_change: str = Form("on"), password: str = Form(""), code: str = Form("")):
    d = get_dir(u, did); _sec(u, d, password, code); reset_password(u, d, dn, new_password, must_change == "on")
    return go(f"/sysadmin/ad?did={did}", "Password reset (the user must change it at next logon)" if must_change == "on" else "Password reset")


def audit_ad_directory_hygiene(
    max_stepup_fails: int = 5,
) -> dict:
    """NIST SP 800-53 AC-2 / AC-6 / SC-8 / AU-12, CIS AD Benchmark & DISA AD STIG Active Directory LDAPS, Bind Least-Privilege & Step-Up Hygiene Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_stepup_fails = max(1, min(int(max_stepup_fails or 5), 1000))

    try:
        dirs = q("SELECT id, org_id, name, url, bind_dn, ous, ca_file FROM ad_dirs")
    except Exception:
        dirs = []

    try:
        r_sf = q("SELECT COUNT(*) AS c FROM ad_stepup_fail", one=True)
        stepup_fails = int((r_sf or {}).get("c") or 0)
    except Exception:
        stepup_fails = 0

    try:
        failed_audits = q(
            "SELECT id, actor, action, target, result FROM ad_audit WHERE LOWER(COALESCE(result, '')) LIKE '%fail%' OR LOWER(COALESCE(result, '')) LIKE '%err%' OR LOWER(COALESCE(result, '')) LIKE '%denied%' ORDER BY id DESC LIMIT 20"
        )
    except Exception:
        failed_audits = []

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

    priv_tokens = ("cn=administrator", "domain admins", "enterprise admins", "schema admins", "cn=admin,")

    for d in dirs:
        did = d.get("id")
        name = str(d.get("name") or f"ad-{did}")
        url = str(d.get("url") or "").strip()
        url_l = url.lower()
        bind_dn = str(d.get("bind_dn") or "").strip()
        bind_l = bind_dn.lower()
        ous = str(d.get("ous") or "").strip()
        ca_file = str(d.get("ca_file") or "").strip()

        if not url_l.startswith("ldaps://"):
            _add(
                "critical",
                "NIST SC-8 / DISA AD STIG",
                "AD_DIR_PLAINTEXT_LDAP",
                f"ad_dir:{did}:{name}",
                f"Active Directory connection '{name}' uses non-LDAPS URI '{url}'.",
                "Switch directory URI to ldaps:// (port 636) with certificate validation enabled.",
            )

        if any(tok in bind_l for tok in priv_tokens):
            _add(
                "critical",
                "NIST AC-6 / CIS AD",
                "AD_DIR_PRIVILEGED_BIND_DN",
                f"ad_dir:{did}:{name}",
                f"Active Directory connection '{name}' binds with an over-privileged DN ('{bind_dn}').",
                "Replace with a dedicated, OU-delegated least-privilege service account (never Domain Admin or Administrator).",
            )

        if not ous or "ou=" not in ous.lower():
            _add(
                "high",
                "NIST AC-6(1) / AC-2",
                "AD_DIR_UNSCOPED_OU",
                f"ad_dir:{did}:{name}",
                f"Active Directory connection '{name}' lacks an explicit OU= delegation boundary.",
                "Restrict managed OUs to explicit non-privileged user/group organizational units.",
            )

        if url_l.startswith("ldaps://") and not ca_file:
            _add(
                "low",
                "NIST SC-8(1) / SC-17",
                "AD_DIR_NO_CA_PINNING",
                f"ad_dir:{did}:{name}",
                f"LDAPS directory '{name}' has no pinned enterprise CA bundle (ca_file).",
                "Pin the internal AD CS root/issuing CA bundle for strict LDAPS certificate validation.",
            )

    if stepup_fails >= max_stepup_fails:
        _add(
            "medium",
            "NIST IA-2 / AU-12",
            "AD_STEPUP_AUTH_FAILURES",
            "ad_stepup_fail",
            f"{stepup_fails} failed Active Directory write step-up authentication attempts recorded (threshold {max_stepup_fails}).",
            "Review actor identities in ad_stepup_fail for credential stuffing or unauthorized write attempts.",
        )

    if failed_audits:
        _add(
            "medium",
            "NIST AU-6 / AC-2",
            "AD_AUDIT_FAILED_WRITES",
            "ad_audit",
            f"{len(failed_audits)} failed/denied Active Directory write operations recorded in ad_audit.",
            "Review failed AD write entries to verify delegation permissions and detect unauthorized change attempts.",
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
            "NIST SP 800-53 AC-2 / AC-6 / SC-8 / AU-12",
            "CIS Active Directory Benchmark & DISA AD STIG",
            "CISA Active Directory Hardening Guidance",
        ],
        "thresholds": {
            "max_stepup_fails": max_stepup_fails,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "directories_audited": len(dirs),
            "stepup_failures": stepup_fails,
            "failed_write_audits": len(failed_audits),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _ad_directory_hygiene_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Active Directory LDAPS, Bind Least-Privilege & Step-Up Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Directories:** audited={s['directories_audited']}, stepup_failures={s['stepup_failures']}, failed_writes={s['failed_write_audits']}",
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
        lines.append("| clean | AC-6 / SC-8 | CLEAN | ad_dirs | Zero Active Directory LDAPS, bind privilege, OU-scope, or step-up findings |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/ad-directory-hygiene-audit")
def api_ad_directory_hygiene_audit(
    request: Request,
    max_stepup_fails: int = 5,
    format: str = "json",
):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_ad_directory_hygiene(max_stepup_fails=max_stepup_fails)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_ad_directory_hygiene_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)
