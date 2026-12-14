"""LDAP login never takes over an account that is not an LDAP account (local / SSO accounts keep their own sign-in and rights);
a directory user with a new name is still created as an LDAP account and an existing LDAP account still syncs its groups."""
import os, sys, types, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-ldap-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
def ok(m): print("PASS", m)
class _V:
    def __init__(s, v): s.values = v
class _E(dict):
    displayName = "Dir User"; mail = "d@example.invalid"; entry_dn = "CN=Dir User,DC=example,DC=invalid"
    def __init__(s): super().__init__(memberOf=1); s.memberOf = _V(["CN=NetEng,DC=example,DC=invalid"])
class Connection:
    def __init__(s, *a, **k): s.entries = []
    def bind(s): return True
    def search(s, *a, **k): s.entries = [_E()]
fake = types.ModuleType("ldap3"); fake.Server = fake.Tls = lambda *a, **k: None; fake.Connection = Connection; fake.ALL = fake.SUBTREE = 0
sys.modules["ldap3"] = fake
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('ldap_url','ldaps://dc.example.invalid')")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('ldap_group_map',?)", ('{"CN=NetEng,DC=example,DC=invalid": "Network"}',))
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("localadmin", hashpw("Local-Pass-12345"), "Local Admin", "l@example.invalid", "Admin"))
ex("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,'sso')", ("ssouser", hashpw("x" * 20), "SSO", "s@example.invalid", "Help Desk"))
from app.ldap_auth import ldap_login
before = q("SELECT * FROM users WHERE username='localadmin'", one=True)
assert ldap_login("localadmin", "whatever") is None; ok("directory user with a local account's name is refused")
after = q("SELECT * FROM users WHERE username='localadmin'", one=True)
assert dict(after) == dict(before) and after["platform_admin"] == 1 and after["groups"] == "Admin" and (after.get("source") or "local") == "local"; ok("local account unchanged (rights, groups, source, password hash)")
assert ldap_login("ssouser", "whatever") is None and q("SELECT groups, source FROM users WHERE username='ssouser'", one=True)["source"] == "sso"; ok("SSO account is not taken over either")
u = ldap_login("newdir", "pw"); assert u and u["source"] == "ldap" and u["groups"] == "Network" and not u.get("platform_admin"); ok("new directory user is created as an LDAP account")
ex("UPDATE users SET groups='Customer' WHERE username='newdir'")
u = ldap_login("newdir", "pw"); assert u["groups"] == "Network"; ok("existing LDAP account still syncs its groups")
print("ALL LDAP NO TAKEOVER PASS")
