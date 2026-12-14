"""AD account management against an in-memory ldap3 MOCK_SYNC directory: permission gate, step-up, audit (no secrets),
tenancy, OU scoping, refusing writes outside scope, plaintext LDAP refused, CSRF on mutations."""
import os, sys, tempfile, pathlib, json, re
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from ldap3 import Server, Connection, MOCK_SYNC, OFFLINE_AD_2012_R2
from app.main import app
from app.db import ex, q, hashpw
PW = "Step-Up-Pass-123!"
BASE = "DC=corp,DC=example"
OU_A = "OU=Staff,OU=CustA," + BASE; OU_A2 = "OU=Admins,OU=CustA," + BASE; OU_B = "OU=CustB," + BASE

def directory():
    srv = Server("mock", get_info=OFFLINE_AD_2012_R2)
    c = Connection(srv, user="CN=svc,OU=Svc," + BASE, password="x", client_strategy=MOCK_SYNC)
    c.strategy.add_entry("CN=svc,OU=Svc," + BASE, {"userPassword": "x", "sAMAccountName": "svc", "objectClass": ["user"]})
    for dn, sam, uac in (("CN=Ann A," + OU_A, "ann", 512), ("CN=Bob A," + OU_A, "bob", 514), ("CN=Zed B," + OU_B, "zed", 512)):
        c.strategy.add_entry(dn, {"objectClass": ["top", "person", "organizationalPerson", "user"], "sAMAccountName": sam, "displayName": sam.title(),
                                  "userAccountControl": uac, "mail": sam + "@corp.example", "title": "Engineer"})
    for dn, members in (("CN=App-Users," + OU_A, ["CN=Ann A," + OU_A]), ("CN=App-Admins," + OU_A2, []), ("CN=B-Users," + OU_B, ["CN=Zed B," + OU_B])):
        c.strategy.add_entry(dn, {"objectClass": ["top", "group"], "cn": dn.split(",")[0][3:], "member": members})
    c.bind(); return c

@pytest.fixture(scope="module")
def env():
    with TestClient(app) as tc:
        from app.p4 import admgmt as A
        conn = directory(); A.CONNECT = lambda d, write=False: conn
        for n in ("Cust A", "Cust B"): ex("INSERT OR IGNORE INTO orgs(name, ts) VALUES(?, datetime('now'))", (n,))
        oa = q("SELECT id FROM orgs WHERE name='Cust A'", one=True)["id"]; ob = q("SELECT id FROM orgs WHERE name='Cust B'", one=True)["id"]
        da = ex("INSERT INTO ad_dirs(org_id, name, url, bind_dn, ous, created) VALUES(?,?,?,?,?,datetime('now'))", (oa, "A dir", "ldaps://dc.example:636", "svc", OU_A + "\n" + OU_A2))
        db_ = ex("INSERT INTO ad_dirs(org_id, name, url, bind_dn, ous, created) VALUES(?,?,?,?,?,datetime('now'))", (ob, "B dir", "ldaps://dc.example:636", "svc", OU_B))
        for un, groups in (("adm_a", "Server"), ("noperm_a", "Server"), ("adm_b", "Server")):
            ex("INSERT INTO users(username, pw_hash, name, groups, source) VALUES(?,?,?,?,'local')", (un, hashpw(PW), un, groups))
        ex("INSERT INTO org_members(username, org_id, role) VALUES('adm_a', ?, 'tenant_admin')", (oa,)); ex("INSERT INTO org_members(username, org_id, role) VALUES('noperm_a', ?, 'tenant_admin')", (oa,))
        ex("INSERT INTO org_members(username, org_id, role) VALUES('adm_b', ?, 'tenant_admin')", (ob,))
        ex("INSERT INTO rbac_perms(username, perm, org_id) VALUES('adm_a','ad.manage',?)", (oa,)); ex("INSERT INTO rbac_perms(username, perm, org_id) VALUES('adm_b','ad.manage',?)", (ob,))
        # adm_b also holds a stale grant for A but is not a member of A: must not count
        ex("INSERT INTO rbac_perms(username, perm, org_id) VALUES('adm_b','ad.manage',?)", (oa,))
        yield {"A": A, "conn": conn, "oa": oa, "ob": ob, "da": da, "db": db_}
        A.CONNECT = None

def U(n): return {**q("SELECT * FROM users WHERE username=?", (n,), one=True), "is_platform_admin": False}

def test_permission_and_tenancy(env):
    A = env["A"]
    with pytest.raises(HTTPException) as e: A.dirs_for(U("noperm_a"))
    assert e.value.status_code == 403
    assert [d["id"] for d in A.dirs_for(U("adm_a"))] == [env["da"]]
    assert [d["id"] for d in A.dirs_for(U("adm_b"))] == [env["db"]]            # grant without membership ignored
    with pytest.raises(HTTPException) as e: A.get_dir(U("adm_b"), env["da"])
    assert e.value.status_code == 404
    assert len(A.dirs_for({"username": "root", "is_platform_admin": True})) == 2

def test_ou_scope_reads(env):
    A = env["A"]; d = A.get_dir(U("adm_a"), env["da"])
    sams = [x["sam"] for x in A.list_users(d)]; assert sams == ["ann", "bob"]
    assert [g["cn"] for g in A.list_groups(d)] == ["App-Admins", "App-Users"]
    assert A.in_scope(d, "CN=x," + OU_A) and not A.in_scope(d, OU_A) and not A.in_scope(d, "CN=x,OU=Staffy,OU=CustA," + BASE) and not A.in_scope(d, "CN=Zed B," + OU_B)

def test_stepup_required(env):
    A = env["A"]
    with pytest.raises(HTTPException) as e: A.stepup(U("adm_a"), "wrong")
    assert e.value.status_code == 401
    A.stepup(U("adm_a"), PW)
    assert q("SELECT COUNT(*) n FROM ad_stepup_fail WHERE username='adm_a'", one=True)["n"] == 1

def test_writes_and_audit(env):
    A = env["A"]; u = U("adm_a"); d = A.get_dir(u, env["da"]); c = env["conn"]
    dn = A.create_user(u, d, OU_A, "carol", "Carol", "Ng", "carol@corp.example", "Initial-Pass-12345", True, ["CN=App-Users," + OU_A])
    assert dn == "CN=Carol Ng," + OU_A
    c.search(dn, "(objectClass=*)", search_scope="BASE", attributes=["userAccountControl", "pwdLastSet", "sAMAccountName"])
    e = c.entries[0]; assert int(e.userAccountControl.value) == 512 and e.pwdLastSet.raw_values[0] in (b"0", "0")
    A.edit_user(u, d, dn, {"title": "Analyst", "department": "Ops"})
    A.set_enabled(u, d, dn, False); A.set_enabled(u, d, dn, True)
    A.set_groups(u, d, dn, ["CN=App-Admins," + OU_A2])
    g = {x["cn"]: x for x in A.list_groups(d)}; assert dn in g["App-Admins"]["members"] and dn not in g["App-Users"]["members"]
    A.reset_password(u, d, dn, "Reset-Pass-123456", True)
    rows = q("SELECT action, target, before, after, actor, org_id FROM ad_audit WHERE target=? ORDER BY id", (dn,))
    assert [r["action"] for r in rows] == ["create user", "edit user", "disable user", "enable user", "set groups", "reset password"]
    blob = json.dumps(rows)
    assert "Initial-Pass" not in blob and "Reset-Pass" not in blob and all(r["actor"] == "adm_a" and r["org_id"] == env["oa"] for r in rows)
    assert json.loads(rows[1]["after"]) == {"department": "Ops", "title": "Analyst"}

def test_refuse_outside_scope(env):
    A = env["A"]; u = U("adm_a"); d = A.get_dir(u, env["da"])
    for fn in (lambda: A.set_enabled(u, d, "CN=Zed B," + OU_B, False), lambda: A.reset_password(u, d, "CN=Zed B," + OU_B, "Whatever-123456"),
               lambda: A.edit_user(u, d, "CN=Zed B," + OU_B, {"title": "x"}), lambda: A.set_groups(u, d, "CN=Ann A," + OU_A, ["CN=B-Users," + OU_B]),
               lambda: A.create_user(u, d, OU_B, "evil", "E", "V", "", "Initial-Pass-12345", True, []),
               lambda: A.create_user(u, d, OU_A, "evil2", "E", "V", "", "Initial-Pass-12345", True, ["CN=B-Users," + OU_B])):
        with pytest.raises(HTTPException) as e: fn()
        assert e.value.status_code == 403
    c = env["conn"]; c.search("CN=Zed B," + OU_B, "(objectClass=*)", search_scope="BASE", attributes=["userAccountControl"]); assert int(c.entries[0].userAccountControl.value) == 512
    c.search(BASE, "(sAMAccountName=evil*)", attributes=["cn"]); assert not c.entries

def test_plaintext_ldap_refused(env):
    A = env["A"]; saved = A.CONNECT; A.CONNECT = None
    try:
        with pytest.raises(HTTPException) as e: A.connect({"url": "ldap://dc.example:389", "bind_dn": "x", "bind_pw_enc": None, "ca_file": None}, True)
        assert e.value.status_code == 400
    finally: A.CONNECT = saved

def _login(tc, un):
    tc.get("/login"); tok = tc.cookies.get("csrf_token")
    r = tc.post("/login", data={"username": un, "password": PW, "csrf_token": tok}, headers={"X-CSRF-Token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303), r.text[:200]
    tok = tc.cookies.get("csrf_token") or tok
    if "/legal" in str(tc.get("/", follow_redirects=True).url):
        tc.post("/legal/ack", data={"confirm": "I ACKNOWLEDGE", "csrf_token": tok}, headers={"X-CSRF-Token": tok})
    return tok

def test_routes_gate_stepup_csrf(env):
    from fastapi.testclient import TestClient as TC
    with TC(app) as t1:
        _login(t1, "noperm_a"); r = t1.get("/sysadmin/ad", follow_redirects=False)
        assert r.status_code in (403, 303), r.status_code
    with TC(app) as t2:
        tok = _login(t2, "adm_a")
        page = t2.get("/sysadmin/ad", follow_redirects=True); assert page.status_code == 200 and "ann" in page.text and "zed" not in page.text
        H = {"X-CSRF-Token": tok}
        dn = "CN=Bob A," + OU_A
        assert t2.post(f"/sysadmin/ad/{env['da']}/user/status", data={"dn": dn, "enable": "1"}, follow_redirects=False).status_code in (400, 403)   # no CSRF
        r = t2.post(f"/sysadmin/ad/{env['da']}/user/status", data={"dn": dn, "enable": "1", "csrf_token": tok}, headers=H, follow_redirects=False); assert r.status_code == 401   # no step-up
        r = t2.post(f"/sysadmin/ad/{env['da']}/user/status", data={"dn": dn, "enable": "1", "password": PW, "csrf_token": tok}, headers=H, follow_redirects=False); assert r.status_code in (302, 303)
        r = t2.post(f"/sysadmin/ad/{env['db']}/user/status", data={"dn": "CN=Zed B," + OU_B, "enable": "0", "password": PW, "csrf_token": tok}, headers=H, follow_redirects=False); assert r.status_code == 404   # other customer's directory
        r = t2.post("/sysadmin/ad/grant", data={"username": "adm_a", "org_id": str(env["ob"]), "csrf_token": tok}, headers=H, follow_redirects=False); assert r.status_code == 403
