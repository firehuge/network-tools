"""Live test: Active Directory users sign in to MMIT through Keycloak OIDC, with Keycloak federating AD over LDAPS (read-only, OU-scoped, group mapper).
Run on the lab host. Passwords and the client secret are read there only; nothing secret is printed."""
import sys, os, re, html, sqlite3, subprocess, httpx
sys.path.insert(0, "tests"); import mmit_sitecustomize
MM = "http://127.0.0.1:8090"; KC = os.environ.get("KC_URL", "http://127.0.0.1:8480"); REALM = "mmit-lab"; DB = os.path.expanduser("~/mmit-idp/data/itops.db")
def sh(c): return subprocess.run(c, shell=True, capture_output=True, text=True).stdout
users = dict(l.split() for l in open(os.path.expanduser("~/mmit-idp/secrets/ad-users.txt")).read().replace("\r", "").splitlines() if l.strip())
secret = sh("sudo cat /etc/keycloak/mmit-client-secrets.txt").split()[1]
admin_pw = re.search(r"password: (\S+)", open(os.path.expanduser("~/mmit-idp/data/initial_admin_password.txt")).read()).group(1)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
def Q(s, a=()): return [dict(r) for r in db.execute(s, a).fetchall()]
def kc(*a): return subprocess.run(["sudo", "-u", "keycloak", "env", "HOME=/opt/keycloak", "/opt/keycloak/current/bin/kcadm.sh", *a], capture_output=True, text=True)
results = []
def check(name, cond, extra=""):
    results.append((name, bool(cond))); print(("PASS " if cond else "FAIL ") + name + (" :: " + str(extra)[:300] if extra and not cond else ""))
A = httpx.Client(base_url=MM, follow_redirects=True, timeout=60)
r = A.post("/login", data={"username": "admin", "password": admin_pw})
if "/legal" in str(r.url): r = A.post("/legal/ack", data={"confirm": "I ACKNOWLEDGE"})
assert "Sign out" in r.text
form = {"oidc_enabled": "1", "oidc_label": "Keycloak (OIDC)", "oidc_issuer": f"{KC}/realms/{REALM}", "oidc_client_id": "mmit-oidc", "oidc_client_secret": secret, "oidc_scopes": "openid profile email",
        "oidc_username_claim": "preferred_username", "oidc_groups_claim": "groups", "oidc_group_map": "", "auto_create": "1", "base_url": MM}
check("OIDC settings saved", "Saved" in A.post("/settings/sso", data=form).text)
oa = Q("SELECT id FROM orgs WHERE name='Lab Customer A'")[0]["id"]; ob = Q("SELECT id FROM orgs WHERE name='Lab Customer B'")[0]["id"]
db.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('idp_default_access','deny')"); db.commit()
# fresh MMIT accounts for the AD users (test instance only): the previous direct-LDAP run created them with source ldap
for u in users: 
    db.execute("DELETE FROM org_members WHERE username=?", (u,)); db.execute("DELETE FROM rbac_assign WHERE username=?", (u,)); db.execute("DELETE FROM users WHERE username=?", (u,))
db.commit()
def login(user, pw=None):
    c = httpx.Client(base_url=MM, follow_redirects=True, timeout=60)
    r = c.get("/sso/oidc/login")
    m = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', r.text) or re.search(r'action="([^"]+login-actions/authenticate[^"]+)"', r.text)
    if not m: return c, False, r
    r = c.post(html.unescape(m.group(1)), data={"username": user, "password": users[user] if pw is None else pw, "credentialId": ""})
    ok = r.status_code < 400 and ("Sign out" in r.text or "/legal" in str(r.url))
    if "/legal" in str(r.url): r = c.post("/legal/ack", data={"confirm": "I ACKNOWLEDGE"}); ok = ok and "Sign out" in r.text
    return c, ok, r
def state(u):
    row = Q("SELECT groups, source, platform_admin FROM users WHERE username=?", (u,))
    return {"row": row[0] if row else None, "orgs": [(x["org_id"], x["role"]) for x in Q("SELECT * FROM org_members WHERE username=?", (u,))],
            "tpl": (Q("SELECT template_key, scope_mode, source FROM rbac_assign WHERE username=?", (u,)) or [None])[0]}
def blocked(c, p): return c.get(p, follow_redirects=False).status_code in (302, 303, 403)

prov = kc("get", "components", "-r", REALM, "-q", "name=adlab-ldap").stdout
check("federation provider: LDAPS URL with validation through the Keycloak truststore, READ_ONLY, scoped to OU=MMIT-Test", '"ldaps://' in prov and '"READ_ONLY"' in prov and "OU=MMIT-Test" in prov and '"ldapsOnly"' in prov)
names = sorted(l.strip() for l in kc("get", "users", "-r", REALM, "-q", "search=mmit.", "--fields", "username", "--format", "csv", "--noquotes").stdout.split() if l.strip())
check("only the 10 test users in OU=MMIT-Test were imported from AD", len(names) == 10, names)
for outside in ("administrator", "svc-acr", "acr-breakglass", "krbtgt"):
    check(f"outside the OU scope: {outside} is not visible to Keycloak", kc("get", "users", "-r", REALM, "-q", f"username={outside}", "--fields", "username", "--format", "csv", "--noquotes").stdout.strip() == "")
c, ok, r = login("mmit.engineer"); st = state("mmit.engineer"); check("OIDC via Keycloak->AD: engineer signs in with the AD password", ok, r.text[:200])
check("engineer -> NOC template, provider side, not platform admin", st["tpl"] and st["tpl"]["template_key"] == "msp_noc" and st["orgs"] == [] and not st["row"]["platform_admin"], st)
check("engineer cannot open Access & roles or Proposals", blocked(c, "/settings/access") and blocked(c, "/proposals"))
c, ok, r = login("mmit.finance"); check("finance -> Business template, Proposals allowed", ok and state("mmit.finance")["tpl"]["template_key"] == "msp_business" and c.get("/proposals", follow_redirects=False).status_code == 200, state("mmit.finance"))
c, ok, r = login("mmit.custa-admin"); st = state("mmit.custa-admin"); check("CustA-Admins -> customer admin of Lab Customer A only", ok and st["orgs"] == [(oa, "tenant_admin")], st)
c, ok, r = login("mmit.custa-user"); st = state("mmit.custa-user"); check("CustA-Users -> customer user, Lab Customer A", ok and [o for o, _ in st["orgs"]] == [oa], st)
c, ok, r = login("mmit.custa-auditor"); st = state("mmit.custa-auditor"); check("CustA-Auditors -> auditor, Lab Customer A", ok and st["tpl"] and st["tpl"]["template_key"] == "customer_auditor", st)
c, ok, r = login("mmit.custb-user"); st = state("mmit.custb-user"); check("CustB-Users -> Lab Customer B only", ok and [o for o, _ in st["orgs"]] == [ob], st)
c, ok, r = login("mmit.nested"); st = state("mmit.nested"); check("nested group (MMIT-Nested-CustA inside MMIT-CustA-Users) -> Lab Customer A", ok and [o for o, _ in st["orgs"]] == [oa], st)
c, ok, r = login("mmit.multi"); check("conflicting groups (provider + customer) refused", not ok and state("mmit.multi")["orgs"] == [])
c, ok, r = login("mmit.superadmin"); st = state("mmit.superadmin"); check("SuperAdmins group never grants Super Admin (refused)", not ok and not (st["row"] and st["row"]["platform_admin"]), st)
c, ok, r = login("mmit.nogroup"); check("user with no group is denied by default", not ok)
c, ok, r = login("mmit.engineer", "wrong-password-xyz"); check("wrong AD password refused by Keycloak", not ok)
# read-only federation: Keycloak must not write to AD
uid = kc("get", "users", "-r", REALM, "-q", "username=mmit.nogroup", "--fields", "id", "--format", "csv", "--noquotes").stdout.strip()
p = kc("update", f"users/{uid}", "-r", REALM, "-s", "firstName=Changed"); check("read-only: editing the federated user in Keycloak is refused", p.returncode != 0 or "read" in (p.stderr + p.stdout).lower(), p.stderr[:200])
p = kc("update", f"users/{uid}/reset-password", "-r", REALM, "-s", "type=password", "-s", "value=Zz9-not-used-0", "-s", "temporary=false"); check("read-only: resetting the AD password through Keycloak is refused", p.returncode != 0, p.stderr[:200])
c, ok, r = login("mmit.custa-user"); check("AD password unchanged after the attempted reset (sign-in with the AD password still works)", ok)
bad = [n for n, p in results if not p]; print("SUMMARY", len(results) - len(bad), "pass", len(bad), "fail", bad)
