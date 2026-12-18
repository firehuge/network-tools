"""API keys and read scopes (0.42). Script style (own temp DB), offline, 192.0.2.x / 198.51.100.x fixtures only, no real secrets.
Drives the real routes: per-area scope refusal on every documented read, tenancy refusal (customer boundary and narrowed keys), field-level hiding
(secrets never, personal details and config text by extra scope), expiry, revoke, one-click rotation with its overlap (keys and client secrets),
the address allow-list, and the API keys page (sections hidden by permission, CSRF, RBAC, audit)."""
import os, sys, tempfile, re, time, hashlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import apiq, apispec as S, tenancy as ten
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def csrf(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)
def post(cl, url, data=None): return cl.post(url, data={**(data or {}), "csrf_token": csrf(cl)}, follow_redirects=False)
def audit_has(s): return any(s in (r["action"] or "") for r in q("SELECT action FROM audit ORDER BY id DESC LIMIT 800"))
def H(t): return {"Authorization": "Bearer " + t}
def err(r): return r.json()["error"]["code"]
def secret_on_page(cl): return re.search(r'<code id="secret">([^<]+)</code>', cl.get("/apitokens").text).group(1)
ALL_READ = sorted(s for s in ten.SCOPES if s.endswith(":read") and s not in apiq.EXTRA_SCOPES)

with TestClient(app) as web, TestClient(app) as ta, TestClient(app) as plain, TestClient(app) as api, \
     TestClient(app, client=("192.0.2.50", 40000)) as near, TestClient(app, client=("198.51.100.7", 40000)) as far:
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("plain", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@example.org", g, pa))
    A = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); C = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A child", A, now()))
    B = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org B", None, now()))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", A, "tenant_admin"))
    for cl, un in ((web, "padm"), (ta, "ta"), (plain, "plain")): login(cl, un)
    # one row per data area in A, the child and B
    AS = {}
    for o, tag in ((A, "a"), (C, "c"), (B, "b")):
        aid = AS[tag] = ex("INSERT INTO assets(name,type,vendor,ip,status,org_id,agent_token,snmp_community,serial,asset_tag,assigned_to) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (f"{tag}-fw1", "firewall", "cisco", "192.0.2.10", "up", o, "agenttok-" + tag, "commun-" + tag, "SN-TEST-" + tag, "AT-" + tag, "person-" + tag))
        ex("INSERT INTO alerts(ts,kind,severity,message,org_id,asset_id,acked_by) VALUES(?,?,?,?,?,?,?)", (now(), "down", "critical", f"{tag} alert", o, aid, "acker-" + tag))
        ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", (f"{tag} ticket", "d", "req-" + tag, "Network", "P3", "New", now(), o))
        ex("INSERT INTO certs(name,host,port,subject,issuer,not_after,key_pem,pem,org_id,demo) VALUES(?,?,?,?,?,?,?,?,?,0)", (f"{tag}-cert", "192.0.2.20", 443, "CN=" + tag, "CN=Test CA", "2027-12-31", "KEYPEM-" + tag, "PEM-" + tag, o))
        ex("INSERT INTO ipsec_tunnels(org_id,asset_id,name,status,vendor,peer_ip,psk_enc,partner_contact_email,created) VALUES(?,?,?,?,?,?,?,?,?)", (o, aid, f"{tag}-tun", "up", "cisco", "198.51.100.1", "ENC-" + tag, f"p-{tag}@example.org", now()))
        ex("INSERT INTO subnets(site,vlan_id,cidr,org_id,demo) VALUES(?,?,?,?,0)", ("HQ", 10, "192.0.2.0/24", o))
        ex("INSERT INTO kb_articles(title,kind,body,status,org_id,audience) VALUES(?,?,?,?,?,?)", (f"{tag} howto", "Article", "x", "Published", o, "Self-Service"))
        ex("INSERT INTO kb_articles(title,kind,body,status,org_id,audience) VALUES(?,?,?,?,?,?)", (f"{tag} runbook", "Runbook", "x", "Published", o, "Internal"))
        ex("INSERT INTO problems(problem_key,title,status,owner,org_id) VALUES(?,?,?,?,?)", ("PRB-" + tag, f"{tag} problem", "New", "own-" + tag, o))
        ex("INSERT INTO cmp_qbr_snapshots(org_id,title,html,sha256,created,who) VALUES(?,?,?,?,?,?)", (o, f"{tag} report", "<p>r</p>", "00", now(), "rep-" + tag))
        ex("INSERT INTO cfg_versions(asset_id,ts,sha,size,body,source,who) VALUES(?,?,?,?,?,?,?)", (aid, now(), "ab", 40, "hostname x\nsnmp-server community s3cr3tRW RW\nusername admin password 0 hunter2\n", "test", "cfg-" + tag))
    kid = ex("INSERT INTO controls(framework,control_id,title,severity) VALUES(?,?,?,?)", ("test:fw", "1.1", "t", "high"))
    for tag in ("a", "c", "b"): ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)", (AS[tag], kid, "pass", now(), "chk-" + tag))
    RID = {r["title"][0]: r["id"] for r in q("SELECT id, title FROM cmp_qbr_snapshots")}; VID = {r["asset_id"]: r["id"] for r in q("SELECT id, asset_id FROM cfg_versions")}

    def mkclient(org, scopes, name):
        cid, sec = "mmit_" + name, "sec-" + name
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (org, name, cid, hashpw(sec), scopes, "padm", now())); return cid, sec
    def mktoken(cid, org, scopes, *, exp=3600, ips=None, orgs=None):
        tok = apiq.PAT_PREFIX + hashlib.sha256((cid + scopes + str(time.time())).encode()).hexdigest()[:40]
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,allow_ips,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,?,0)",
           (apiq._hash(tok), cid, org, scopes, time.time() + exp, "t", now(), ips, orgs)); return tok
    cA, sA = mkclient(A, " ".join(sorted(ten.SCOPES)), "a-all"); cB, _ = mkclient(B, " ".join(sorted(ten.SCOPES)), "b-all")
    def rows(r): assert r.status_code == 200, (r.status_code, r.text[:300]); return r.json()["items"] if "items" in r.json() else r.json()

    # ---- every documented read requires its own scope ----
    reads = sorted((p, e["scope"]) for (m, p), e in S.PUBLIC.items() if m == "GET" and e.get("scope"))
    for p, sc in reads:
        others = " ".join(s for s in ALL_READ if s != sc) + " pii:read config_text:read"
        r = api.get(p.replace("{aid}", str(AS["a"])).replace("{tid}", "1").replace("{sid}", "1").replace("{vid}", str(VID[AS["a"]])).replace("{rid}", str(RID["a"])).replace("{cid}", "1").replace("{fid}", "1"), headers=H(mktoken(cA, A, others)))
        assert r.status_code == 403 and err(r) == "insufficient_scope" and sc in r.json()["error"]["message"], (p, r.status_code, r.text[:200])
    ok(f"each of the {len(reads)} documented reads refuses a key that has every scope but its own (insufficient_scope)")
    assert len(ALL_READ) >= 20 and {"alerts:read", "assets:read", "audit:read", "certs:read", "compliance:read", "inventory:read", "reports:read", "tickets:read", "vpn:read", "vulns:read"} <= set(ALL_READ)
    ok("read scopes exist for devices, alerts, vulnerabilities, compliance, tickets, certificates, VPN tunnels, inventory, reports and the audit log")

    # ---- tenancy: customer boundary, child customers, narrowed keys ----
    full = mktoken(cA, A, " ".join(ALL_READ)); onlyC = mktoken(cA, A, " ".join(ALL_READ), orgs=str(C)); bkey = mktoken(cB, B, " ".join(ALL_READ))
    lists = ["/api/v1/alerts", "/api/v1/certs", "/api/v1/inventory", "/api/v1/ipam/subnets", "/api/v1/kb", "/api/v1/problems", "/api/v1/reports", "/api/v1/vpn-tunnels", "/api/v1/configs", "/api/v1/tickets", "/api/v1/assets"]
    for p in lists:
        a = {x["org_id"] for x in rows(api.get(p, headers=H(full)))}; c = {x["org_id"] for x in rows(api.get(p, headers=H(onlyC)))}; b = {x["org_id"] for x in rows(api.get(p, headers=H(bkey)))}
        assert a == {A, C} and c == {C} and b == {B}, (p, a, c, b)
    comp = rows(api.get("/api/v1/compliance", headers=H(full))); assert {x["org_id"] for x in comp} == {A, C} and comp[0]["framework"] == "test:fw" and comp[0]["control_id"] == "1.1"
    ok("every new list stays inside the key's customer and the customers below it; a key narrowed to one customer sees only that one")
    assert api.get(f"/api/v1/reports/{RID['b']}", headers=H(full)).status_code == 404 and api.get(f"/api/v1/configs/{VID[AS['b']]}", headers=H(full)).status_code == 404
    assert api.get(f"/api/v1/reports/{RID['a']}", headers=H(onlyC)).status_code == 404 and api.get(f"/api/v1/reports/{RID['c']}", headers=H(onlyC)).status_code == 200
    ok("single-record reads answer 404 for another customer's record and for records outside a narrowed key")
    titles = {x["title"] for x in rows(api.get("/api/v1/kb", headers=H(full)))}; assert "a howto" in titles and not any("runbook" in t for t in titles); ok("internal runbooks never reach a key")
    gone = mktoken(cA, A, "assets:read", orgs=str(B)); r = api.get("/api/v1/assets", headers=H(gone)); assert r.status_code == 403 and err(r) == "org_not_allowed"; ok("a key whose chosen customers are outside its client's customer is refused")
    r = api.post("/api/v1/tickets", headers={**H(mktoken(cA, A, "tickets:write", orgs=str(C))), "Idempotency-Key": "narrow-key-0001"}, json={"title": "t", "org_id": A})
    assert r.status_code == 403 and err(r) == "org_not_allowed"; ok("the narrow write API honours a narrowed key too")

    # ---- field-level hiding ----
    nopii = mktoken(cA, A, " ".join(ALL_READ)); pii = mktoken(cA, A, " ".join(ALL_READ) + " pii:read"); cfgk = mktoken(cA, A, "configs:read config_text:read")
    r = api.get("/api/v1/tickets", headers=H(nopii)); t0 = r.json()["items"][0]
    assert "requester" not in t0 and "assignee" not in t0 and "title" in t0 and "pii" in r.headers["x-mmit-hidden-fields"]
    assert rows(api.get("/api/v1/tickets", headers=H(pii)))[0]["requester"].startswith("req-"); ok("personal details are left out without pii:read (X-MMIT-Hidden-Fields says so) and present with it")
    for p, field in (("/api/v1/alerts", "acked_by"), ("/api/v1/inventory", "assigned_to"), ("/api/v1/problems", "owner"), ("/api/v1/reports", "who"), ("/api/v1/vpn-tunnels", "partner_contact_email"), ("/api/v1/configs", "who")):
        assert field not in rows(api.get(p, headers=H(nopii)))[0] and field in rows(api.get(p, headers=H(pii)))[0], (p, field)
    ok("the same holds on alerts, inventory, problems, reports, VPN tunnels and config backups")
    blob = "".join(api.get(p, headers=H(pii)).text for p in lists + ["/api/v1/compliance", f"/api/v1/configs/{VID[AS['a']]}", f"/api/v1/assets/{AS['a']}"])
    blob += api.get(f"/api/v1/configs/{VID[AS['a']]}", headers=H(cfgk)).text
    for s_ in ("ENC-a", "KEYPEM-a", "agenttok-a", "commun-a", "hunter2", "s3cr3tRW", "psk_enc", "key_pem", "agent_token", "secret_hash", "token_hash"): assert s_ not in blob, s_
    ok("no secret appears in any answer, whatever the scopes: pre-shared keys, private keys, agent tokens, SNMP communities, passwords in configs")
    r = api.get(f"/api/v1/configs/{VID[AS['a']]}", headers=H(mktoken(cA, A, "configs:read pii:read"))); assert r.status_code == 200 and "config_text" not in r.json() and r.json()["sha"] == "ab"
    j = api.get(f"/api/v1/configs/{VID[AS['a']]}", headers=H(cfgk)).json(); assert "hostname x" in j["config_text"] and "<redacted:" in j["config_text"]
    ok("config text needs config_text:read and is always redacted of secrets")
    red, why = apiq.redact({"a": 1, "password": "x", "nested": [{"psk_enc": "y", "who": "z", "config_text": "c", "ok": 2}]}, "")
    assert red == {"a": 1, "nested": [{"ok": 2}]} and why == {"secret", "pii", "config_text"}; red2, _ = apiq.redact({"password": "x", "who": "z"}, "pii:read config_text:read"); assert red2 == {"who": "z"}
    ok("redact() drops secrets always and personal details / config text by scope, at any depth")

    # ---- expiry and revoke ----
    old = mktoken(cA, A, "assets:read", exp=-5); r = api.get("/api/v1/assets", headers=H(old)); assert r.status_code == 401 and err(r) == "invalid_token"; ok("an expired key is refused (invalid_token)")
    r = post(ta, "/apitokens/new", {"client": q("SELECT id FROM api_clients WHERE client_id=?", (cA,), one=True)["id"], "name": "page-key", "days": "30", "scopes": ["assets:read", "alerts:read"], "orgs": [str(C)], "allow_ips": "192.0.2.0/24"})
    assert r.status_code in (302, 303); pk = secret_on_page(ta); row = q("SELECT * FROM api_tokens WHERE token_hash=?", (apiq._hash(pk),), one=True)
    assert row["org_ids"] == str(C) and row["scopes"] == "alerts:read assets:read" and row["allow_ips"] == "192.0.2.0/24" and 29 * 86400 < row["exp"] - time.time() <= 30 * 86400
    assert re.search(r'<code id="secret">', ta.get("/apitokens").text) is None; ok("the API keys page creates a key with scopes, customers, addresses and expiry, and shows the secret once only")
    assert audit_has(f"API token {row['token_hash'][:12]} created") and audit_has(f"customers {C}"); ok("key creation is audited with its scopes and customers")
    assert {x["org_id"] for x in rows(near.get("/api/v1/assets", headers=H(pk)))} == {C}
    r = post(ta, "/apitokens/new", {"client": q("SELECT id FROM api_clients WHERE client_id=?", (cA,), one=True)["id"], "name": "bad", "days": "30", "orgs": [str(B)]})
    assert "cover" in r.headers["location"] and not q("SELECT 1 FROM api_tokens WHERE name='bad'"); ok("a key cannot be given a customer outside its client's customer")
    tid = row["token_hash"][:12]
    # ---- address allow-list ----
    r = far.get("/api/v1/assets", headers=H(pk)); assert r.status_code == 403 and err(r) == "ip_not_allowed"
    r = far.get("/api/v1/certs", headers=H(pk)); assert r.status_code == 403 and err(r) == "ip_not_allowed"; ok("the address allow-list refuses other addresses, before the scope is even checked")
    assert near.get("/api/v1/assets", headers=H(pk)).status_code == 200; ok("an allowed address gets in")
    # ---- rotation with overlap ----
    r = post(ta, f"/apitokens/{tid}/rotate"); assert r.status_code in (302, 303); new = secret_on_page(ta); assert new != pk and new.startswith(apiq.PAT_PREFIX)
    o2 = q("SELECT * FROM api_tokens WHERE token_hash=?", (row["token_hash"],), one=True); n2 = q("SELECT * FROM api_tokens WHERE token_hash=?", (apiq._hash(new),), one=True)
    assert 23.9 * 3600 < o2["exp"] - time.time() <= 24 * 3600 and o2["rotated_to"] == n2["token_hash"][:12] and n2["rotated_from"] == tid
    assert (n2["scopes"], n2["org_ids"], n2["allow_ips"], n2["exp"]) == (row["scopes"], row["org_ids"], row["allow_ips"], row["exp"])
    assert near.get("/api/v1/assets", headers=H(pk)).status_code == 200 and near.get("/api/v1/assets", headers=H(new)).status_code == 200
    ok("one-click rotate: a new key with the same scopes, customers, addresses and expiry; old and new both work during the 24-hour overlap")
    assert audit_has(f"API token {tid} rotated to {n2['token_hash'][:12]}"); ok("rotation is audited")
    ex("UPDATE api_tokens SET exp=? WHERE token_hash=?", (time.time() - 1, row["token_hash"])); assert near.get("/api/v1/assets", headers=H(pk)).status_code == 401; ok("after the overlap the old key stops")
    r = post(ta, f"/apitokens/{tid}/rotate"); assert "Only+an+active" in r.headers["location"] or "Only%20an%20active" in r.headers["location"]; ok("a rotated-out key cannot be rotated again")
    r = post(web, "/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90", "overlap_hours": "0"}); assert apiq.rotate_overlap_hours() == 0
    ntid = n2["token_hash"][:12]; post(ta, f"/apitokens/{ntid}/rotate"); third = secret_on_page(ta)
    assert near.get("/api/v1/assets", headers=H(new)).status_code == 401 and near.get("/api/v1/assets", headers=H(third)).status_code == 200; ok("with the overlap set to 0 the old key stops at once")
    assert post(ta, "/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90", "overlap_hours": "5"}).status_code == 403; ok("only a global administrator changes the overlap setting")
    post(web, "/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90", "overlap_hours": "24"}); assert audit_has("rotation overlap 24 hours")
    # revoke
    post(ta, f"/apitokens/{apiq._hash(third)[:12]}/revoke"); assert near.get("/api/v1/assets", headers=H(third)).status_code == 401 and audit_has(f"API token {apiq._hash(third)[:12]} revoked"); ok("revoke stops a key at once and is audited")

    # ---- API clients: create, rotate secret with overlap, disable ----
    r = post(ta, "/apitokens/clients/new", {"name": "siem-reader", "org_id": str(A), "scopes": ["alerts:read", "certs:read"]}); csec = secret_on_page(ta)
    cl = q("SELECT * FROM api_clients WHERE name='siem-reader'", one=True); assert cl["org_id"] == A and cl["scopes"] == "alerts:read certs:read" and audit_has(f"API client {cl['client_id']} created")
    def oauth(cid, sec): return api.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert oauth(cl["client_id"], csec).status_code == 200; ok("the page creates an API client and shows its secret once")
    post(ta, f"/apitokens/clients/{cl['id']}/rotate"); csec2 = secret_on_page(ta)
    assert oauth(cl["client_id"], csec).status_code == 200 and oauth(cl["client_id"], csec2).status_code == 200; ok("client secret rotation: old and new secrets both get tokens during the overlap")
    ex("UPDATE api_clients SET prev_until=? WHERE id=?", (time.time() - 1, cl["id"])); apiq.reset_limits()
    assert oauth(cl["client_id"], csec).status_code == 401 and oauth(cl["client_id"], csec2).status_code == 200 and audit_has(f"API client {cl['client_id']} secret rotated"); ok("after the overlap only the new secret works; audited")
    assert post(ta, f"/apitokens/clients/{q('SELECT id FROM api_clients WHERE client_id=?', (cB,), one=True)['id']}/rotate").status_code == 404; ok("a customer administrator cannot touch another customer's client")
    assert post(ta, "/apitokens/clients/new", {"name": "x", "org_id": str(B), "scopes": ["alerts:read"]}).status_code == 403; ok("nor create a client for another customer")
    tk = oauth(cl["client_id"], csec2).json()["access_token"]; post(ta, f"/apitokens/clients/{cl['id']}/disable")
    assert api.get("/api/v1/alerts", headers=H(tk)).status_code == 401 and oauth(cl["client_id"], csec2).status_code == 401 and audit_has(f"API client {cl['client_id']} disabled"); ok("disabling a client stops its secret and every token; audited")

    # ---- page: menu, sections by permission, CSRF, RBAC ----
    from app import nav_registry as NR
    assert any(p.href == "/apitokens" and p.label == "API keys" and p.section == "admin" and p.kind == "page" for p in NR.PAGES); ok("the API keys page has a menu entry (Admin > Users & access)")
    pg = ta.get("/apitokens").text; assert "Create a key" in pg and "API clients" in pg and "Rotate" in pg and "Limits (global administrator)" not in pg
    pp = plain.get("/apitokens").text; assert "Create a key" not in pp and "/apitokens/clients/new" not in pp and "not an administrator" in pp
    assert "Limits (global administrator)" in web.get("/apitokens").text; ok("sections are hidden, not greyed out: no create or rotate for non-administrators, limits only for global administrators")
    assert plain.post("/apitokens/clients/new", data={"name": "x", "org_id": str(A), "scopes": "alerts:read", "csrf_token": csrf(plain)}, follow_redirects=False).status_code == 403
    r = ta.post("/apitokens/clients/new", data={"name": "nocsrf", "org_id": str(A), "scopes": "alerts:read"}, follow_redirects=False)
    assert r.status_code in (400, 403) and not q("SELECT 1 FROM api_clients WHERE name='nocsrf'"); ok("changes need CSRF and the right role")
    names = re.findall(r'<label title="[^"]*"><input type="checkbox" name="scopes" value="([^"]+)"', pg); assert names[:len(set(names))] == sorted(set(names)); ok("scope pickers are alphabetical")
    # ---- upgrade: existing keys do NOT get pii:read (ruling A3); an unreleased dev build's one-time grant is taken back once ----
    from app.main_p2 import setset, setting
    oldc, _ = mkclient(A, "tickets:read", "pre-042"); oldt = mktoken(oldc, A, "tickets:read")
    for _ in range(2): apiq.migrate()
    assert q("SELECT scopes FROM api_clients WHERE client_id=?", (oldc,), one=True)["scopes"] == "tickets:read"
    assert q("SELECT scopes FROM api_tokens WHERE token_hash=?", (apiq._hash(oldt),), one=True)["scopes"] == "tickets:read"
    assert "requester" not in rows(api.get("/api/v1/tickets", headers=H(oldt)))[0]
    ok("existing keys are not given pii:read at upgrade (migration run twice: no change)")
    ex("UPDATE api_clients SET scopes='pii:read tickets:read' WHERE client_id=?", (oldc,)); ex("UPDATE api_tokens SET scopes='pii:read tickets:read' WHERE token_hash=?", (apiq._hash(oldt),))
    setset("api_pii_grant_v1", "done"); apiq.migrate(); apiq.migrate()
    assert q("SELECT scopes FROM api_clients WHERE client_id=?", (oldc,), one=True)["scopes"] == "tickets:read" and setting("api_pii_grant_v1") == "reverted"
    assert q("SELECT scopes FROM api_tokens WHERE token_hash=?", (apiq._hash(oldt),), one=True)["scopes"] == "tickets:read"
    ok("a database that ran the dev build's grant loses that grant exactly once (flag done -> reverted; idempotent)")
    # ---- the API keys page lists keys without pii:read and grants it in one click (CSRF, administrators only, audited) ----
    pg = ta.get("/apitokens").text; tid = apiq._hash(oldt)[:12]; cpk = q("SELECT id FROM api_clients WHERE client_id=?", (oldc,), one=True)["id"]
    assert "Keys without personal details" in pg and f"/apitokens/{tid}/grant-pii" in pg and f"/apitokens/clients/{cpk}/grant-pii" in pg
    assert "Keys without personal details" not in plain.get("/apitokens").text
    assert ta.post(f"/apitokens/{tid}/grant-pii", follow_redirects=False).status_code in (400, 403); assert "pii:read" not in q("SELECT scopes FROM api_tokens WHERE token_hash=?", (apiq._hash(oldt),), one=True)["scopes"]
    assert post(plain, f"/apitokens/{tid}/grant-pii").status_code == 404 and post(plain, f"/apitokens/clients/{cpk}/grant-pii").status_code == 404
    assert "pii:read" not in q("SELECT scopes FROM api_tokens WHERE token_hash=?", (apiq._hash(oldt),), one=True)["scopes"]
    ok("granting pii:read needs CSRF and a customer administrator")
    r = post(ta, f"/apitokens/{tid}/grant-pii"); assert r.status_code in (302, 303)
    assert q("SELECT scopes FROM api_tokens WHERE token_hash=?", (apiq._hash(oldt),), one=True)["scopes"] == "pii:read tickets:read"
    assert q("SELECT scopes FROM api_clients WHERE client_id=?", (oldc,), one=True)["scopes"] == "pii:read tickets:read"
    assert audit_has(f"API token {tid} granted pii:read") and "requester" in rows(api.get("/api/v1/tickets", headers=H(oldt)))[0]
    assert f"/apitokens/{tid}/grant-pii" not in ta.get("/apitokens").text
    ok("one click grants pii:read to the key (and its client), is audited, and the key leaves the list")
print("API KEYS ALL OK")
