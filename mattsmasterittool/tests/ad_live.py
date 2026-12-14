"""Live AD test driver (lab): MMIT login against a real Active Directory over LDAPS with certificate validation.
Phases (run in order; membership changes in AD are done between phases by the operator):
  main      settings, mappings, all sign-in checks, TLS negative checks; leaves an open session for the test user
  promoted  after the test user was moved from MMIT-CustA-Users to MMIT-CustA-Admins
  removed   after the test user was removed from every mapped group (open session must be revoked)
  restored  after the test user was put back into MMIT-CustA-Users
Passwords are read on the lab host only; nothing secret is printed."""
import sys, os, re, json, sqlite3, httpx
sys.path.insert(0, "tests"); import mmit_sitecustomize
PHASE = sys.argv[1] if len(sys.argv) > 1 else "main"
MM = "http://127.0.0.1:8090"; DB = os.path.expanduser("~/mmit-idp/data/itops.db")
FQDN = os.environ["AD_FQDN"]  # live-lab driver: set AD_FQDN to the domain controller FQDN (never committed)
DOMAIN = FQDN.split(".", 1)[1]
BASE = ",".join("DC=" + p for p in DOMAIN.split(".")); CA = os.path.expanduser("~/mmit-idp/ca/adlab-root.pem")
STATE = os.path.expanduser("~/mmit-idp/data/ad_live_state.json")
users = dict(l.split() for l in open(os.path.expanduser("~/mmit-idp/secrets/ad-users.txt")).read().replace("\r", "").splitlines() if l.strip())
admin_pw = re.search(r"password: (\S+)", open(os.path.expanduser("~/mmit-idp/data/initial_admin_password.txt")).read()).group(1)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
def Q(s, a=()): return [dict(r) for r in db.execute(s, a).fetchall()]
def setting(k, v): db.execute("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, v)); db.commit()
results = []
def check(name, cond, extra=""):
    results.append((name, bool(cond))); print(("PASS " if cond else "FAIL ") + name + (" :: " + str(extra)[:300] if extra and not cond else ""))
def ack(c, r):
    if "/legal" in str(r.url): r = c.post("/legal/ack", data={"confirm": "I ACKNOWLEDGE"})
    return r
A = httpx.Client(base_url=MM, follow_redirects=True, timeout=60)
r = ack(A, A.post("/login", data={"username": "admin", "password": admin_pw})); assert "Sign out" in r.text
for n in ("Lab Customer A", "Lab Customer B"): db.execute("INSERT OR IGNORE INTO orgs(name, ts) VALUES(?, datetime('now'))", (n,))
db.commit(); oa = Q("SELECT id FROM orgs WHERE name='Lab Customer A'")[0]["id"]; ob = Q("SELECT id FROM orgs WHERE name='Lab Customer B'")[0]["id"]
def login(u, pw=None):
    c = httpx.Client(base_url=MM, follow_redirects=True, timeout=60)
    r = c.post("/login", data={"username": u, "password": users[u] if pw is None else pw}, follow_redirects=False)
    ok = r.status_code in (302, 303) and "/login" not in r.headers.get("location", "")
    if ok:
        r2 = c.get("/", follow_redirects=True); r2 = ack(c, r2); ok = "Sign out" in r2.text
    return c, ok, r
def state(u):
    row = Q("SELECT groups, source, platform_admin FROM users WHERE username=?", (u,))
    return {"row": row[0] if row else None, "orgs": [(x["org_id"], x["role"]) for x in Q("SELECT * FROM org_members WHERE username=?", (u,))],
            "tpl": (Q("SELECT template_key, scope_mode, source FROM rbac_assign WHERE username=?", (u,)) or [None])[0]}
def blocked(c): s = c.get("/settings/access", follow_redirects=False).status_code; return s in (302, 303, 403)
def revoked(c): r = c.get("/", follow_redirects=False); return r.status_code in (302, 303) and "login" in r.headers.get("location", "")
TU = "mmit.custa-user"

if PHASE == "main":
    for k, v in (("ldap_enabled", "on"), ("ldap_url", f"ldaps://{FQDN}:636"), ("ldap_base_dn", BASE), ("ldap_user_dn_format", "{username}@" + DOMAIN),
                 ("ldap_group_map", "{}"), ("ldap_nested", "on"), ("ldap_ca_file", CA), ("idp_default_access", "deny")): setting(k, v)
    MAPS = [("MMIT-CustA-Admins", "customer_admin", oa, ""), ("MMIT-CustA-Auditors", "customer_auditor", oa, ""), ("MMIT-CustA-Users", "customer_user", oa, ""),
            ("MMIT-CustB-Users", "customer_user", ob, ""), ("MMIT-Finance", "msp_business", "", "assigned"), ("MMIT-MSP-Engineers", "msp_noc", "", "assigned")]
    for g, t, o, sc in MAPS:
        r = A.post("/settings/access/idp-map", data={"idp_group": g, "template_key": t, "org_id": str(o), "scope": sc})
        check(f"mapping saved: {g} -> {t}", r.status_code == 200 and "now maps" in r.text, r.text[:200])
    r = A.post("/settings/access/idp-map", data={"idp_group": "MMIT-SuperAdmins", "template_key": "msp_super_admin"}); check("UI refuses a Super Admin mapping from a directory group", r.status_code == 400)
    print("===== AD sign-in over LDAPS with certificate validation (CA file configured, validation on)")
    c, ok, r = login("mmit.engineer"); st = state("mmit.engineer")
    check("LDAPS+validation: engineer (MMIT-MSP-Engineers) signs in", ok, r.status_code)
    check("engineer -> NOC template, provider side, source ldap, not platform admin", st["tpl"] and st["tpl"]["template_key"] == "msp_noc" and st["orgs"] == [] and st["row"]["source"] == "ldap" and not st["row"]["platform_admin"], st)
    check("engineer cannot open Access & roles or Proposals", blocked(c) and c.get("/proposals", follow_redirects=False).status_code in (302, 303, 403))
    c, ok, r = login("mmit.finance"); check("finance -> Business template, Proposals allowed", ok and state("mmit.finance")["tpl"]["template_key"] == "msp_business" and c.get("/proposals", follow_redirects=False).status_code == 200, state("mmit.finance"))
    c, ok, r = login("mmit.custa-admin"); st = state("mmit.custa-admin"); check("CustA-Admins -> customer admin of Lab Customer A only", ok and st["orgs"] == [(oa, "tenant_admin")], st)
    check("customer admin denied Proposals and Access & roles", c.get("/proposals", follow_redirects=False).status_code in (302, 303, 403) and blocked(c))
    c, ok, r = login(TU); st = state(TU); check("CustA-Users -> customer user, Lab Customer A", ok and [o for o, _ in st["orgs"]] == [oa], st)
    json.dump({"cookies": dict(c.cookies)}, open(STATE, "w"))
    c, ok, r = login("mmit.custa-auditor"); st = state("mmit.custa-auditor"); check("CustA-Auditors -> auditor, Lab Customer A", ok and st["orgs"] and st["orgs"][0][0] == oa and st["tpl"]["template_key"] == "customer_auditor", st)
    c, ok, r = login("mmit.custb-user"); st = state("mmit.custb-user"); check("CustB-Users -> Lab Customer B only", ok and [o for o, _ in st["orgs"]] == [ob], st)
    c, ok, r = login("mmit.nested"); st = state("mmit.nested"); check("nested group: mmit.nested (only in MMIT-Nested-CustA, nested in MMIT-CustA-Users) -> Lab Customer A", ok and [o for o, _ in st["orgs"]] == [oa], st)
    setting("ldap_nested", "off"); c, ok, r = login("mmit.nested"); check("nested off: same user refused (direct membership only)", not ok); setting("ldap_nested", "on")
    c, ok, r = login("mmit.multi"); check("conflicting groups (provider + customer) refused", not ok)
    c, ok, r = login("mmit.superadmin"); st = state("mmit.superadmin"); check("SuperAdmins group never grants Super Admin (refused)", not ok and not (st["row"] and st["row"]["platform_admin"]), st)
    c, ok, r = login("mmit.nogroup"); check("user with no group is denied by default", not ok)
    c, ok, r = login("mmit.engineer", "wrong-password-xyz"); check("wrong password refused", not ok)
    setting("idp_default_access", "portal"); A.post("/settings/access/idp-default", data={"mode": "portal"})
    c, ok, r = login("mmit.nogroup"); st = state("mmit.nogroup"); check("portal default on: no-group user gets portal account with no customer data", ok and st["orgs"] == [], st)
    A.post("/settings/access/idp-default", data={"mode": "deny"})
    c, ok, r = login("mmit.nogroup"); check("default back to deny: refused again", not ok)
    print("===== TLS negative checks (validation must not be bypassable)")
    setting("ldap_ca_file", os.path.expanduser("~/mmit-idp/ca/wrong-ca.pem"))
    c, ok, r = login("mmit.engineer"); check("wrong CA file: LDAPS sign-in refused (certificate validation enforced)", not ok)
    setting("ldap_ca_file", ""); c, ok, r = login("mmit.engineer"); check("no CA configured: refused unless the OS trusts the lab CA (validation still on)", not ok)
    setting("ldap_ca_file", CA)
    setting("ldap_url", f"ldaps://{FQDN.split('.')[0]}:636"); c, ok, r = login("mmit.engineer"); check("name not in the certificate (short host name): refused by hostname check", not ok)
    setting("ldap_url", f"ldap://{FQDN}:389"); c, ok, r = login("mmit.engineer"); check("plain ldap:// simple bind: refused by the DC (signing required, not relaxed)", not ok)
    setting("ldap_url", f"ldaps://{FQDN}:636"); c, ok, r = login("mmit.engineer"); check("settings restored: LDAPS sign-in works again", ok)
elif PHASE == "promoted":
    c, ok, r = login(TU); st = state(TU); check("promotion: moved to CustA-Admins in AD -> customer admin at next sign-in", ok and st["orgs"] == [(oa, "tenant_admin")], st)
    json.dump({"cookies": dict(c.cookies)}, open(STATE, "w"))
elif PHASE == "removed":
    saved = json.load(open(STATE)); old = httpx.Client(base_url=MM, follow_redirects=False, timeout=60, cookies=saved["cookies"])
    check("before the sign-in attempt the old session is still alive", not revoked(old))
    c, ok, r = login(TU); check("removal: removed from every mapped group in AD -> refused at next sign-in", not ok, state(TU))
    check("removal: the already-open session is revoked", revoked(old))
    check("removal: customer membership and role assignment removed", state(TU)["orgs"] == [] and state(TU)["tpl"] is None, state(TU))
elif PHASE == "restored":
    c, ok, r = login(TU); st = state(TU); check("re-added to CustA-Users in AD -> access restored", ok and [o for o, _ in st["orgs"]] == [oa], st)
bad = [n for n, p in results if not p]; print("SUMMARY", PHASE, len(results) - len(bad), "pass", len(bad), "fail", bad)
