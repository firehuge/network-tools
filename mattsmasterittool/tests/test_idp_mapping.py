"""Directory / SSO group -> role + customer mapping: default deny, portal default, nested AD groups (in-chain rule), customer scope from a group,
removal at next sign-in, contradictory mappings, Super Admin never from an IdP, LDAP refuses to take over a local account. ldap3 is faked (no network)."""
import os, sys, tempfile, pathlib, types
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q


def _setup():
    from app.p4 import rbac
    ex("INSERT OR IGNORE INTO orgs(name, parent_id, ts) VALUES('Cust A', NULL, 't')"); ex("INSERT OR IGNORE INTO orgs(name, parent_id, ts) VALUES('Cust B', NULL, 't')")
    a = q("SELECT id FROM orgs WHERE name='Cust A'", one=True)["id"]
    for g, t, o, sc in (("MMIT-MSP-Engineers", "msp_noc", None, "assigned"), ("MMIT-CustA-Admins", "customer_admin", a, None), ("MMIT-CustA-Users", "customer_user", a, None),
                        ("MMIT-CustB-Users", "customer_user", q("SELECT id FROM orgs WHERE name='Cust B'", one=True)["id"], None), ("MMIT-SuperAdmins", "msp_super_admin", None, None)):
        ex("INSERT OR REPLACE INTO rbac_idp_map(idp_group,template_key,ts,by_user,org_id,scope) VALUES(?,?,?,?,?,?)", (g, t, "t", "t", o, sc))
    return rbac, a


def test_idp_plan_and_provision():
  with TestClient(app):
    from app.p4 import sso
    rbac, a = _setup()
    with pytest.raises(HTTPException) as e: rbac.idp_plan(["Random"])
    assert e.value.status_code == 403
    p = rbac.idp_plan(["CN=MMIT-CustA-Users,OU=G,DC=x"] and ["MMIT-CustA-Users"]); assert p["side"] == "customer" and p["orgs"] == {a}
    with pytest.raises(HTTPException): rbac.idp_plan(["MMIT-CustA-Users", "MMIT-CustB-Users"])           # two customers: refuse
    with pytest.raises(HTTPException): rbac.idp_plan(["MMIT-CustA-Users", "MMIT-MSP-Engineers"])         # provider + customer: refuse
    with pytest.raises(HTTPException): rbac.idp_plan(["MMIT-SuperAdmins"])                                 # never Super Admin from an IdP
    # provision: org membership follows the group at each sign-in
    u = sso.provision("alice", "Alice", "a@x.example", "", "oidc", "id1", raw_groups=["MMIT-CustA-Admins"])
    assert q("SELECT org_id, role FROM org_members WHERE username='alice'") == [{"org_id": a, "role": "tenant_admin"}] or [(r["org_id"], r["role"]) for r in q("SELECT * FROM org_members WHERE username='alice'")] == [(a, "tenant_admin")]
    assert q("SELECT template_key FROM rbac_assign WHERE username='alice'", one=True)["template_key"] == "customer_admin" and not u.get("is_platform_admin")
    sso.provision("alice", "Alice", "a@x.example", "", "oidc", "id1", raw_groups=["MMIT-CustA-Users"])
    assert [r["role"] for r in q("SELECT * FROM org_members WHERE username='alice'")] == ["operator"] or [r["role"] for r in q("SELECT * FROM org_members WHERE username='alice'")] == ["readonly"]
    ep = q("SELECT COALESCE(sess_epoch,0) e FROM users WHERE username='alice'", one=True)["e"]
    with pytest.raises(HTTPException): sso.provision("alice", "Alice", "a@x.example", "", "oidc", "id1", raw_groups=["Unmapped"])   # removed from every mapped group
    assert q("SELECT COALESCE(sess_epoch,0) e FROM users WHERE username='alice'", one=True)["e"] == ep + 1
    # provider default scope
    sso.provision("bob", "Bob", "b@x.example", "", "saml", "id2", raw_groups=["MMIT-MSP-Engineers"])
    assert not q("SELECT * FROM org_members WHERE username='bob'") and q("SELECT scope_mode FROM rbac_assign WHERE username='bob'", one=True)["scope_mode"] == "assigned"
    # admin setting: portal default
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('idp_default_access','portal')")
    pl = rbac.idp_plan(["Whatever"]); assert pl["groups"] == {"Customer"} and not pl["orgs"]
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('idp_default_access','deny')")


class _Ent:
    def __init__(self, dn, **kw): self.entry_dn = dn; self.__dict__.update(kw)
    def __contains__(self, k): return k in self.__dict__
class _Attr:
    def __init__(self, v): self.values = v; self.value = v; self._v = v
    def __str__(self): return str(self._v)
def _fake_ldap3(chain_groups, direct):
    m = types.ModuleType("ldap3"); m.SUBTREE = "SUBTREE"; m.ALL = "ALL"
    class Tls:
        def __init__(self, **k): m.tls = k
    class Server:
        def __init__(self, url, **k): m.url = url
    class Connection:
        def __init__(self, srv, user=None, password=None, **k): self.entries = []; self.pw = password
        def bind(self): return self.pw == "good"
        def search(self, base, flt, scope, attributes=None):
            if "1.2.840.113556.1.4.1941" in flt:
                m.chain_filter = flt; self.entries = [_Ent("x", distinguishedName=d) for d in chain_groups]; return bool(chain_groups)
            self.entries = [_Ent("CN=Carol,OU=U,DC=x", displayName=_Attr("Carol"), mail=_Attr("c@x.example"), memberOf=_Attr(direct))]; return True
    m.Tls, m.Server, m.Connection = Tls, Server, Connection
    return m


def test_ldap_login_nested_and_deny():
  with TestClient(app):
    rbac, a = _setup()
    from app import ldap_auth
    for k, v in (("ldap_url", "ldaps://dc.example.test:636"), ("ldap_base_dn", "DC=x"), ("ldap_user_dn_format", "{username}@x.example"), ("ldap_nested", "on")):
        ex("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, v))
    # nested: user is only in CN=Inner, which is a member of MMIT-CustA-Users (the in-chain rule returns it)
    sys.modules["ldap3"] = _fake_ldap3(["CN=MMIT-CustA-Users,OU=G,DC=x"], ["CN=Inner,OU=G,DC=x"])
    u = ldap_auth.ldap_login("carol", "good"); assert u and u["source"] == "ldap"
    assert [(r["org_id"]) for r in q("SELECT * FROM org_members WHERE username='carol'")] == [a]
    assert "1.2.840.113556.1.4.1941" in sys.modules["ldap3"].chain_filter and sys.modules["ldap3"].tls["validate"]
    ex("UPDATE settings SET v='off' WHERE k='ldap_nested'")   # nested off: direct memberOf only -> no mapped group -> denied
    ep = q("SELECT COALESCE(sess_epoch,0) e FROM users WHERE username='carol'", one=True)["e"]
    assert ldap_auth.ldap_login("carol", "good") is None and q("SELECT COALESCE(sess_epoch,0) e FROM users WHERE username='carol'", one=True)["e"] == ep + 1
    # a denied sign-in also removes the access the directory had granted (no stale customer admin/role rows)
    assert q("SELECT * FROM org_members WHERE username='carol'") == [] and q("SELECT * FROM rbac_assign WHERE username='carol'") == []
    assert q("SELECT groups FROM users WHERE username='carol'", one=True)["groups"] == ""
    ex("UPDATE settings SET v='on' WHERE k='ldap_nested'")
    sys.modules["ldap3"] = _fake_ldap3([], ["CN=Random,OU=G,DC=x"]); assert ldap_auth.ldap_login("carol", "good") is None   # removed from the group
    sys.modules["ldap3"] = _fake_ldap3([], []); assert ldap_auth.ldap_login("carol", "bad") is None
    ex("INSERT INTO users(username,pw_hash,name,groups,source) VALUES('localadm',?,'L','Admin','local')", (hashpw("x"),))
    sys.modules["ldap3"] = _fake_ldap3(["CN=MMIT-CustA-Users,OU=G,DC=x"], []); assert ldap_auth.ldap_login("localadm", "good") is None   # no takeover
    assert q("SELECT groups, source FROM users WHERE username='localadm'", one=True) == {"groups": "Admin", "source": "local"}
    sys.modules.pop("ldap3", None)
