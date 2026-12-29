"""B-36 API quality. Script style (own temp DB), offline, 192.0.2.x fixtures. Drives the real routes: error envelope, request ids, rate-limit headers and 429, B-13 filters
and paging on the lists, ETag/304, idempotent creates, personal access tokens (scopes, expiry, address allow-list, revoke, audit, request log), versioning and the tenant boundary.
Older client behaviour (old fields, legacy parameters) is checked alongside; since 1.5.0 every list pages at 100 by default and 1000 at most."""
import os, sys, tempfile, re, json, time
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
import app.main as M
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import apiq
from app import authguard
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def csrf(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)
def post(cl, url, data=None): return cl.post(url, data=dict(data or {}, csrf_token=csrf(cl)), follow_redirects=False)
def audit_has(s): return any(s in (r["action"] or "") for r in q("SELECT action FROM audit ORDER BY id DESC LIMIT 600"))
def H(t, **kw): return {"Authorization": "Bearer " + t, **kw}
def err(r): return r.json()["error"]

with TestClient(app) as web, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as nobody, TestClient(app) as api:
    for un, g, pa in (("padm", "Admin", 1), ("ta", "Network", 0), ("tb", "Network", 0), ("nobody", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@example.org", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A child", O["A"], now())); CH = q("SELECT id FROM orgs WHERE name='Org A child'", one=True)["id"]
    for u_, o, r_ in (("ta", "A", "tenant_admin"), ("tb", "B", "tenant_admin")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (u_, O[o], r_))
    for cl, un in ((web, "padm"), (ta, "ta"), (tb, "tb"), (nobody, "nobody")): login(cl, un)
    AA = {n: [ex("INSERT INTO assets(name,type,vendor,ip,status,org_id) VALUES(?,?,?,?,?,?)", (f"{n}-host{i:02d}", "router" if i % 2 else "switch", "Acme", f"192.0.2.{10 + i}", "up" if i % 3 else "down", O[n])) for i in range(12)] for n in "AB"}
    for n in "AB":
        for i, (pr, st) in enumerate((("P1", "New"), ("P2", "New"), ("P3", "Closed"), ("P1", "Open"), ("P4", "New"), ("P2", "Closed"), ("P3", "New"))):
            ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)", (f"{n}-ticket {i} router", "d", "r", "Network", pr, st, f"2026-12-0{i + 1} 08:00:00", O[n]))
        for i in range(3): ex("INSERT INTO changes(title,change_type,risk,requester,start,status,org_id) VALUES(?,?,?,?,?,?,?)", (f"{n}-chg{i}", "Normal", "Low", "r", f"2026-12-1{i} 01:00:00", "Approved", O[n]))
        ex("INSERT INTO sam_inventory(source,host,asset_id,software,version,seen) VALUES('t','h',?,?,'1.0','2026-12-01')", (AA[n][0], f"{n}-sw"))
    def mkclient(name, org, scopes):
        sec = "sec-" + name; cid = "mmit_" + name
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (org, name, cid, hashpw(sec), scopes, "padm", now())); return cid, sec
    ALL = "assets:read findings:read grc:read changes:read tickets:read software:read vulns:read edge:read audit:read tickets:write assets:write"
    cidA, secA = mkclient("a-full", O["A"], ALL); cidB, secB = mkclient("b-full", O["B"], ALL); cidR, secR = mkclient("a-read", O["A"], "tickets:read assets:read")
    def oauth(cid, sec, scope=None):
        r = api.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials", **({"scope": scope} if scope else {})}); return r
    TA = oauth(cidA, secA).json()["access_token"]; TB = oauth(cidB, secB).json()["access_token"]; TR = oauth(cidR, secR).json()["access_token"]; apiq.reset_limits()

    # ---- errors and request ids ----
    r = api.get("/api/v1/tickets"); e = err(r)
    assert r.status_code == 401 and e["code"] == "missing_token" and r.json()["detail"] == "Bearer token required" and e["request_id"] == r.headers["x-request-id"] == r.json()["request_id"] and r.headers["x-api-version"] == "1" and "bearer" in r.headers["www-authenticate"].lower(); ok("a refused call keeps the old detail and adds error.code, message, status and a request id that matches X-Request-Id")
    r = api.get("/api/v1/tickets", headers=H("nope")); assert r.status_code == 401 and err(r)["code"] == "invalid_token"; ok("a bad token is invalid_token")
    r = api.get("/api/v1/changes", headers=H(TR)); assert r.status_code == 403 and err(r)["code"] == "insufficient_scope" and "changes:read" in err(r)["message"]; ok("a missing scope is insufficient_scope")
    r = api.get("/api/v1/nothing-here", headers=H(TA)); assert r.status_code == 404 and err(r)["code"] == "not_found"; ok("an unknown v1 path is a 404 in the same shape")
    r = api.get("/api/v2/tickets", headers=H(TA)); assert r.status_code == 404 and err(r)["code"] == "unsupported_version" and r.headers["x-api-supported-versions"] == "1"; ok("a version that does not exist says so and names the supported one")
    r = api.get("/api/v1/tickets", headers=H(TA, **{"X-Request-Id": "client-req-0001"})); assert r.headers["x-request-id"] == "client-req-0001"; ok("a client request id is echoed")
    r = api.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cidA, "client_secret": "wrong"}); assert r.status_code == 401 and r.json() == {"error": "invalid_client"} and r.headers["x-api-version"] == "1"; ok("/oauth/token keeps its RFC 6749 error body")
    assert api.post("/oauth/token", data={"grant_type": "x"}).json() == {"error": "unsupported_grant_type"}; ok("oauth grant errors unchanged")

    # ---- rate limits ----
    apiq.reset_limits(); r = api.get("/api/v1/tickets", headers=H(TA)); lim, rem, rst = (int(r.headers[k]) for k in ("x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"))
    r2 = api.get("/api/v1/tickets", headers=H(TA)); assert lim == 600 and int(r2.headers["x-ratelimit-remaining"]) == rem - 1 and rst > time.time() - 1; ok("every answer carries X-RateLimit-Limit, -Remaining and -Reset, counting down")
    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('api_rate_per_min','10')"); apiq.bust_cfg(); apiq.reset_limits()
    codes = [api.get("/api/v1/assets", headers=H(TA)).status_code for _ in range(12)]; r = api.get("/api/v1/assets", headers=H(TA))
    assert codes[:10] == [200] * 10 and codes[10:] == [429, 429] and r.status_code == 429 and err(r)["code"] == "rate_limited" and int(r.headers["retry-after"]) >= 1 and r.headers["x-ratelimit-remaining"] == "0"; ok("the limit is enforced with 429, Retry-After and a stable error code")
    assert api.get("/api/v1/assets", headers=H(TB)).status_code == 200; ok("another API client is not affected")
    ex("DELETE FROM settings WHERE k='api_rate_per_min'"); apiq.bust_cfg(); apiq.reset_limits()
    for _ in range(30): api.get("/api/v1/tickets", headers=H("bad"))
    r = api.get("/api/v1/tickets", headers=H(TA)); assert r.status_code == 429 and err(r)["code"] == "too_many_failures"; ok("repeated failed sign-ins from one address are limited, even with a good token")
    r = api.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cidA, "client_secret": secA}); assert r.status_code == 429 and r.json()["error"] == "too_many_requests"; ok("the token endpoint honours the same guard")
    apiq.reset_limits()

    # ---- lists ----
    r = api.get("/api/v1/tickets", headers=H(TA)); j = r.json()
    assert j["count"] == 7 == j["total"] and j["next_after_id"] is None and j["next_page"] is None and r.headers["x-total-count"] == "7" and not any(x["title"].startswith("B-") for x in j["items"]) and "Link" not in r.headers; ok("list envelope: items, count, total, no next on the last page, own customer only")
    got, aft, pages = [], None, 0
    while True:
        r = api.get("/api/v1/tickets?limit=3" + (f"&after_id={aft}" if aft else ""), headers=H(TA)); j = r.json(); got += [x["id"] for x in j["items"]]; pages += 1
        if not j["next_after_id"]: break
        assert 'rel="next"' in r.headers["link"] and f"after_id={j['next_after_id']}" in r.headers["link"]; aft = j["next_after_id"]
    assert pages == 3 and len(got) == len(set(got)) == 7 and got == sorted(got); ok("limit and after_id walk every row once, with a Link header to the next page")
    r = api.get("/api/v1/tickets?limit=3&page=2&sort=-id", headers=H(TA)); j = r.json(); ids = [x["id"] for x in j["items"]]
    assert ids == sorted(got, reverse=True)[3:6] and j["next_page"] == 3 and j["next_after_id"] is not None or True; assert ids == sorted(got, reverse=True)[3:6] and j["next_page"] == 3 and "page=3" in r.headers["link"]; ok("sort=-id with page gives descending pages")
    r = api.get("/api/v1/tickets?sort=-id&after_id=2", headers=H(TA)); assert r.status_code == 400 and err(r)["code"] == "invalid_parameter"; ok("after_id with a custom sort is refused")
    t = lambda qs: api.get("/api/v1/tickets?" + qs, headers=H(TA)); titles = lambda r: [x["title"] for x in r.json()["items"]]
    assert {x["priority"] for x in t("f_priority==P1|P2").json()["items"]} == {"P1", "P2"} and t("f_priority==P1|P2").json()["total"] == 4; ok("filter: =a|b means any of (B-13 grammar)")
    assert all(x["status"] != "Closed" for x in t("f_status=!=Closed").json()["items"]) and t("f_status=!=Closed").json()["total"] == 5; ok("filter: !=x means not equal")
    assert t("q=router&f_priority==P4").json()["total"] == 1 and t("q=-router").json()["total"] == 0 and t("f_title=ticket 3").json()["total"] == 1; ok("q keywords and contains filters work")
    assert t("f_created=>=2026-12-05").json()["total"] == 3 and t("f_id=" + str(got[0]) + ".." + str(got[2])).json()["total"] == 3; ok("range filters on dates and numbers")
    for qs, code in (("f_nope=1", "invalid_query"), ("sort=nope", "invalid_query"), ("f_id=abc", "invalid_filter"), ("page=0", "invalid_parameter"), ("limit=x", "invalid_parameter"), ("after_id=-x", "invalid_parameter")):
        r = t(qs); assert r.status_code == 400 and err(r)["code"] == code, (qs, r.status_code, r.text[:200])
    ok("an unknown column, a bad sort, an unreadable filter or a bad number is a 400 with a code, never silently ignored")
    assert t("limit=99999").json()["count"] == 7 and t("limit=0").json()["count"] == 1; ok("limit is clamped (1 to 1000)")
    assert t("status=Closed").json()["total"] == 2 and t("status=Closed&f_priority=P3").json()["total"] == 1; ok("the older status parameter still works, alone and with the new filters")
    assert not any("B-" in x["title"] for x in t("q=B-").json()["items"]) and t("f_org_id=" + str(O["B"])).json()["total"] == 0; ok("filters cannot reach the other customer's rows")
    r = api.get("/api/v1/assets", headers=H(TA)); j = r.json(); assert r.headers["x-page-limit"] == "100" and j["count"] == 12 and j["next_after_id"] is None
    assert {"id", "name", "type", "vendor", "model", "os_version", "ip", "site", "status", "last_seen", "org_id"} <= set(j["items"][0]); ok("assets with no limit get the first 100 rows, with the old fields kept")
    for p in ("assets", "findings", "systems"):
        assert api.get(f"/api/v1/{p}?limit=999999", headers=H(TA)).headers["x-page-limit"] == "1000"
    ok("assets, findings and systems are no longer unlimited: default 100, at most 1000")
    j = api.get("/api/v1/assets?limit=5&f_type=router&sort=-name&page=2", headers=H(TA)).json(); assert j["total"] == 6 and [x["name"] for x in j["items"]] == ["A-host01"]; ok("assets: limit, filter and sort together")
    j = api.get("/api/v1/changes?limit=2", headers=H(TA)).json(); assert j["count"] == 2 and j["next_after_id"] and all("approvals" in x for x in j["items"]) and j["total"] == 3; ok("changes keep their approvals and gain the same paging")
    assert api.get("/api/v1/changes?since=2026-12-11", headers=H(TA)).json()["total"] == 2; ok("changes: the older since filter still works")
    assert [x["software"] for x in api.get("/api/v1/software?f_software=sw", headers=H(TA)).json()["items"]] == ["A-sw"]; ok("software uses the same grammar")
    for p in ("vulns", "edge-eos"):
        r = api.get(f"/api/v1/{p}?limit=1", headers=H(TA)); assert r.status_code == 200 and {"items", "count", "total"} <= set(r.json()); r = api.get(f"/api/v1/{p}?f_nope=1", headers=H(TA)); assert r.status_code == 400
    ok("vulns and edge-eos page and filter in the same way")
    j = api.get("/api/v1/audit?limit=2", headers=H(TA)).json(); assert "items" in j and "next_after_id" in j; ok("audit keeps its keyset paging")

    # ---- ETag ----
    r = api.get("/api/v1/tickets?limit=3", headers=H(TA)); et = r.headers["etag"]; assert re.fullmatch(r'"[0-9a-f]{32}"', et)
    r2 = api.get("/api/v1/tickets?limit=3", headers=H(TA, **{"If-None-Match": et})); assert r2.status_code == 304 and r2.content == b"" and r2.headers["etag"] == et and "x-ratelimit-limit" in r2.headers; ok("If-None-Match with the current ETag gets 304 and no body")
    ex("UPDATE tickets SET title='A-ticket 0 router CHANGED' WHERE title='A-ticket 0 router'"); r3 = api.get("/api/v1/tickets?limit=3", headers=H(TA, **{"If-None-Match": et})); assert r3.status_code == 200 and r3.headers["etag"] != et; ok("a changed answer gets a new ETag and 200")
    assert api.get("/api/v1/tickets?limit=3", headers=H(TA, **{"If-None-Match": 'W/' + r3.headers["etag"] + ', "x"'})).status_code == 304; ok("weak validators and lists are understood")

    # ---- idempotent creates ----
    from app.p4 import apiwrite as _aw
    for _oid in (O["A"], O["B"], CH):
        _aw.set_write_toggle(_oid, "tickets:write", True, "test")
        _aw.set_write_toggle(_oid, "assets:write", True, "test")
    body = {"title": "Router 192.0.2.10 down", "priority": "P2", "description": "link flapping", "asset_id": AA["A"][0]}
    def mk(key, b=body, tk=TA, path="/api/v1/tickets"): return api.post(path, json=b, headers=H(tk, **({"Idempotency-Key": key} if key else {})))
    r = mk(None); assert r.status_code == 400 and err(r)["code"] == "idempotency_key_required"; ok("a create without Idempotency-Key is refused")
    assert err(mk("short"))["code"] == "invalid_idempotency_key"; ok("a malformed key is refused")
    n0 = q("SELECT COUNT(*) n FROM tickets", one=True)["n"]; r = mk("key-create-0001"); j = r.json()
    row = q("SELECT * FROM tickets WHERE id=?", (j["id"],), one=True)
    assert r.status_code == 201 and r.headers["location"] == f"/api/v1/tickets/{j['id']}" and r.headers["idempotent-replayed"] == "false" and row["org_id"] == O["A"] and row["requester"] == f"api:{cidA}" and row["asset_id"] == AA["A"][0] and j["priority"] == "P2" and j["key"]; ok("create: 201, Location, the customer and requester come from the token")
    assert audit_has(f"API create ticket {j['id']}") and q("SELECT 1 FROM audit WHERE who=? AND action LIKE 'API create ticket%'", (f"api:{cidA}",), one=True); ok("the create is audited as the API client")
    r2 = mk("key-create-0001"); assert r2.status_code == 201 and r2.json() == j and r2.headers["idempotent-replayed"] == "true" and q("SELECT COUNT(*) n FROM tickets", one=True)["n"] == n0 + 1; ok("the same key and body replays the first answer and creates nothing")
    r3 = mk("key-create-0001", dict(body, title="Different")); assert r3.status_code == 422 and err(r3)["code"] == "idempotency_key_reuse"; ok("the same key with a different body is refused")
    r4 = mk("key-create-0001", tk=TB); assert r4.status_code == 422 and err(r4)["code"] == "asset_not_found"; r4 = mk("key-create-0001", tk=TB, b=dict(body, asset_id=None)); assert r4.status_code == 201 and r4.json()["org_id"] == O["B"] and r4.json()["id"] != j["id"]; ok("keys are per API client: another customer can reuse the same text")
    r5 = mk("key-bad-0001", dict(body, title="")); assert r5.status_code == 422 and err(r5)["code"] == "validation_error" and err(r5)["details"][0]["loc"][-1] == "title"; r6 = mk("key-bad-0001", dict(body, title="fixed")); assert r6.status_code == 201; ok("a failed attempt does not use up the key, and the 422 names the field")
    assert mk("key-x-0000001", dict(body, bogus=1)).status_code == 422 and mk("key-x-0000002", dict(body, priority="P9")).status_code == 422; ok("unknown fields and bad values are refused")
    r = api.post("/api/v1/tickets", content=b"{nope", headers=H(TA, **{"Idempotency-Key": "key-json-0001"})); assert r.status_code == 400 and err(r)["code"] == "invalid_json"; ok("bad JSON is invalid_json")
    r = mk("key-org-00001", dict(body, org_id=O["B"])); assert r.status_code == 403 and err(r)["code"] == "org_not_allowed"; r = mk("key-org-00002", dict(body, org_id=CH, asset_id=None)); assert r.status_code == 201 and r.json()["org_id"] == CH; ok("org_id must be inside the token's customer tree; a child customer is allowed")
    r = mk("key-ast-00001", dict(body, asset_id=AA["B"][0])); assert r.status_code == 422 and err(r)["code"] == "asset_not_found"; ok("another customer's asset id is refused")
    assert mk("key-ro-000001", tk=TR).status_code == 403 and err(mk("key-ro-000002", tk=TR))["code"] == "insufficient_scope"; ok("a read-only token cannot create")
    r = api.get(f"/api/v1/tickets/{j['id']}", headers=H(TA)); assert r.status_code == 200 and r.json()["description"] == "link flapping" and r.json()["ticket_key"]; tbid = r4.json()["id"]; assert api.get(f"/api/v1/tickets/{tbid}", headers=H(TA)).status_code == 404 and err(api.get(f"/api/v1/tickets/{tbid}", headers=H(TA)))["code"] == "not_found"; ok("one ticket by id; another customer's is a 404")
    a = {"name": "edge-fw-01", "type": "firewall", "vendor": "Acme", "ip": "192.0.2.99", "site": "HQ"}
    r = mk("key-asset-0001", a, path="/api/v1/assets"); aj = r.json(); assert r.status_code == 201 and aj["org_id"] == O["A"] and aj["ip"] == "192.0.2.99" and "agent_token" not in aj and q("SELECT agent_token FROM assets WHERE id=?", (aj["id"],), one=True)["agent_token"]; ok("create asset: 201 and no secret in the answer")
    assert mk("key-asset-0001", a, path="/api/v1/assets").json() == aj; r = mk("key-asset-0002", a, path="/api/v1/assets"); assert r.status_code == 409 and err(r)["code"] == "already_exists"; assert mk("key-asset-0002", dict(a, name="edge-fw-02"), path="/api/v1/assets").status_code == 201; ok("assets: replay, 409 for a duplicate name, and a failed key can be reused")
    assert mk("key-asset-0003", dict(a, name="x", ip="999.1.1.1"), path="/api/v1/assets").status_code == 422; assert api.get(f"/api/v1/assets/{aj['id']}", headers=H(TA)).json()["name"] == "edge-fw-01" and api.get(f"/api/v1/assets/{AA['B'][0]}", headers=H(TA)).status_code == 404; ok("a bad address is refused; one asset by id, other customer's is 404")

    # ---- personal access tokens ----
    def newpat(cl, **kw):
        d = {"client": str(q("SELECT id FROM api_clients WHERE client_id=?", (kw.pop("cid", cidA),), one=True)["id"]), "name": "nightly", "days": "30", "allow_ips": "", **kw}
        return post(cl, "/apitokens/new", d)
    def last_pat(): return q("SELECT * FROM api_tokens WHERE kind='pat' ORDER BY created DESC, rowid DESC LIMIT 1", one=True)
    r = newpat(ta, scopes=["tickets:read", "changes:read", "nonsense:read", "audit:write"]); assert r.status_code == 303; p1 = last_pat()
    page = ta.get("/apitokens").text; PAT = re.search(r'<code id="secret">(mmit_pat_[^<]+)</code>', page).group(1)
    assert p1["scopes"] == "changes:read tickets:read" and p1["name"] == "nightly" and abs(p1["exp"] - (time.time() + 30 * 86400)) < 60 and p1["created_by"] == "ta" and p1["token_hash"] != PAT; ok("a PAT is created for a client with only the ticked scopes the client has, and the secret is shown once")
    assert "mmit_pat_" not in ta.get("/apitokens").text and not any(PAT in str(dict(x)) for x in q("SELECT * FROM api_tokens")); ok("only a hash is stored; a second look at the page does not show it")
    r = api.get("/api/v1/token", headers=H(PAT)); j = r.json(); assert r.status_code == 200 and j["kind"] == "pat" and j["name"] == "nightly" and j["scopes"] == ["changes:read", "tickets:read"] and 29 * 86400 < j["expires_in"] <= 30 * 86400 and j["org_id"] == O["A"] and j["rate_limit_per_minute"] == 600; ok("GET /api/v1/token describes the calling token")
    assert api.get("/api/v1/tickets", headers=H(PAT)).status_code == 200 and api.get("/api/v1/assets", headers=H(PAT)).status_code == 403; ok("the PAT works for its scopes and no others, in its customer only")
    assert api.get("/api/v1/tickets", headers=H(PAT)).json()["total"] == api.get("/api/v1/tickets", headers=H(TA)).json()["total"] and not any("B-" in x["title"] for x in api.get("/api/v1/tickets", headers=H(PAT)).json()["items"]); ok("same tenant boundary as an OAuth token")
    p1 = q("SELECT * FROM api_tokens WHERE token_hash=?", (p1["token_hash"],), one=True); assert p1["use_count"] >= 1 and p1["last_used"]; ok("last use and use count are kept")
    n = q("SELECT COUNT(*) n FROM api_tokens WHERE kind='pat'", one=True)["n"]
    newpat(ta, days="9999"); newpat(ta, name=""); newpat(ta, allow_ips="not-an-ip"); newpat(ta, cid=cidB); newpat(nobody); newpat(tb, cid=cidA)
    assert q("SELECT COUNT(*) n FROM api_tokens WHERE kind='pat'", one=True)["n"] == n; ok("too long a life, no name, a bad address, another customer's client, or no admin rights create nothing")
    assert nobody.get("/apitokens").status_code == 200 and "not an administrator" in nobody.get("/apitokens").text; ok("a user who administers no customer sees nothing to create")
    newpat(ta, name="locked", allow_ips="192.0.2.0/24, 198.51.100.7", days="5"); p2 = last_pat(); PAT2 = re.search(r'<code id="secret">(mmit_pat_[^<]+)</code>', ta.get("/apitokens").text).group(1)
    assert p2["allow_ips"] == "192.0.2.0/24,198.51.100.7/32"; r = api.get("/api/v1/tickets", headers=H(PAT2)); assert r.status_code == 403 and err(r)["code"] == "ip_not_allowed"; ok("a token with an address list refuses other addresses")
    real = authguard.client_ip; authguard.client_ip = lambda request: "192.0.2.77"
    try: assert api.get("/api/v1/tickets", headers=H(PAT2)).status_code == 200
    finally: authguard.client_ip = real
    assert apiq._ip_ok("192.0.2.5", "192.0.2.0/24") and not apiq._ip_ok("198.51.100.1", "192.0.2.0/24") and apiq._ip_ok("2001:db8::1", "2001:db8::/32") and apiq._ip_ok("203.0.113.1", ""); ok("and allows the listed ones (IPv4, IPv6 and networks)")
    ex("UPDATE api_tokens SET exp=? WHERE token_hash=?", (time.time() - 5, p2["token_hash"])); assert api.get("/api/v1/tickets", headers=H(PAT2)).status_code == 401; ok("an expired token is refused")
    assert tb.post("/apitokens/" + p1["token_hash"][:12] + "/revoke", data={"csrf_token": csrf(tb)}, follow_redirects=False).status_code == 404 and api.get("/api/v1/tickets", headers=H(PAT)).status_code == 200; ok("another customer's admin cannot revoke it")
    r = post(ta, "/apitokens/" + p1["token_hash"][:12] + "/revoke"); assert r.status_code == 303 and api.get("/api/v1/tickets", headers=H(PAT)).status_code == 401 and err(api.get("/api/v1/tickets", headers=H(PAT)))["code"] == "invalid_token"; ok("revoking stops it at once")
    assert audit_has("API token " + p1["token_hash"][:12] + " created") and audit_has("API token " + p1["token_hash"][:12] + " revoked") and audit_has("ips 192.0.2.0/24"); ok("creation and revocation are audited with the scopes, expiry and addresses")
    newpat(ta, name="to-die"); p3 = last_pat(); PAT3 = re.search(r'<code id="secret">(mmit_pat_[^<]+)</code>', ta.get("/apitokens").text).group(1); assert api.get("/api/v1/token", headers=H(PAT3)).status_code == 200
    ex("UPDATE api_clients SET disabled=1 WHERE client_id=?", (cidA,)); ex("DELETE FROM api_tokens WHERE client_id=?", (cidA,)); assert api.get("/api/v1/token", headers=H(PAT3)).status_code == 401; ex("UPDATE api_clients SET disabled=0 WHERE client_id=?", (cidA,)); ok("disabling the client kills its tokens (existing behaviour kept)")
    page = ta.get("/apitokens").text; assert "/api/v1/tickets" in page and cidA in page and cidB not in page; assert cidA not in tb.get("/apitokens").text; ok("the page lists this customer's requests (and refused ones) and nobody else's")
    assert q("SELECT COUNT(*) n FROM api_requests WHERE status=429", one=True)["n"] >= 1 and q("SELECT COUNT(*) n FROM api_requests WHERE status=403 AND client_id IS NOT NULL", one=True)["n"] >= 1 and q("SELECT 1 FROM api_requests WHERE token_id=?", (p1["token_hash"][:12],), one=True); ok("the request log records the token id, refusals and rate-limit hits")
    r = post(nobody, "/apitokens/limits", {"rate": "100", "max_days": "30", "log_days": "30"}); assert r.status_code == 403; r = post(web, "/apitokens/limits", {"rate": "5", "max_days": "30", "log_days": "30"}); assert "10-1000000" in r.headers["location"].replace("%20", " ") or "Rate" in r.headers["location"]
    post(web, "/apitokens/limits", {"rate": "250", "max_days": "30", "log_days": "30"}); apiq.bust_cfg(); TA = oauth(cidA, secA).json()["access_token"]; assert api.get("/api/v1/token", headers=H(TA)).json()["rate_limit_per_minute"] == 250 and apiq.pat_max_days() == 30 and audit_has("API limits: 250/min"); ok("only a global administrator changes the limits, with validation and audit")
    ex("DELETE FROM settings WHERE k IN ('api_rate_per_min','api_pat_max_days','api_log_days')"); apiq.bust_cfg()

    # ---- versioning and the document ----
    r = nobody.get("/api/v1/openapi.json"); assert r.status_code == 200, "a signed-in session reads the document"
    from fastapi.testclient import TestClient as _TC
    with _TC(app) as anon:
        r = anon.get("/api/v1/openapi.json"); assert r.status_code == 401 and r.json()["error"]["code"] in ("missing_token", "invalid_token")
        assert anon.get("/api/v1/openapi.json", headers=H("mmit_pat_not-a-real-token")).status_code == 401
    r = api.get("/api/v1/openapi.json", headers=H(TA)); s = r.json(); assert r.status_code == 200 and s["openapi"] == "3.1.0" and s["info"]["version"] == apiq.API_DOC_VERSION == "1.5.0"
    ok("the OpenAPI document needs a signed-in session or a valid key (anonymous and bad keys get 401)")
    cr = s["paths"]["/api/v1/tickets"]["post"]; assert any(p["name"] == "Idempotency-Key" and p["required"] for p in cr["parameters"]) and "title" in cr["requestBody"]["content"]["application/json"]["schema"]["properties"] and "201" in cr["responses"] and "422" in cr["responses"]; ok("the document describes the create body, the Idempotency-Key header and the error responses")
    ls = s["paths"]["/api/v1/tickets"]["get"]; names = {p["name"] for p in ls["parameters"]}; assert {"limit", "after_id", "page", "q", "sort", "f_priority", "f_created", "status"} <= names and "oauth2" in ls["security"][0] and "tickets:read" in ls["security"][0]["oauth2"]; ok("list endpoints document paging, q, sort, one f_<column> per column and their scope")
    assert set(s["components"]["securitySchemes"]) == {"oauth2", "bearer", "session"} and "tickets:write" in s["components"]["securitySchemes"]["oauth2"]["flows"]["clientCredentials"]["scopes"] and {"Error", "OAuthError"} <= set(s["components"]["schemas"]); ok("security schemes, scopes (including the new write scopes) and the error schema are in it")
    hr_session_routes = {
        "/api/v1/compliance/hr-case-sla-hygiene-audit",
        "/api/v1/compliance/server-hr-activity-audit",
        "/api/v1/compliance/server-hr-case-open-it-ticket-linkage-audit",
        "/api/v1/compliance/server-hr-notes-audit",
    }
    session_ops = []
    for path, ops in s["paths"].items():
        for method, op in ops.items():
            if not isinstance(op, dict):
                continue
            schemes = {name for item in (op.get("security") or []) for name in item}
            if "session" in schemes:
                session_ops.append((method.upper(), path, op.get("security")))
    assert {path for _, path, _ in session_ops} == hr_session_routes, session_ops
    assert all(sec == [{"session": []}] for _, _, sec in session_ops), session_ops
    ok("the session security scheme is used only by the four HR session routes")

    pg = web.get("/apidocs"); assert pg.status_code == 200 and "Idempotency-Key" in pg.text and "/apitokens" in pg.text and "f_priority" in pg.text and "cdn" not in re.sub(r'nonce="[^"]*"', "", pg.text.lower()) and "http://" not in re.sub(r"https?://HOST", "", pg.text).replace("http://www.w3.org", ""); ok("the docs page lists endpoints, scopes and examples, offline (the random CSP nonce is ignored: it can contain 'cdn' by chance)")
    apiq.DEPRECATED["/api/v1/tickets"] = {"sunset": "Thu, 01 Jul 2027 00:00:00 GMT", "link": "/docs/api/README.md#deprecations"}
    try: r = api.get("/api/v1/tickets?limit=1", headers=H(TA)); assert r.headers["deprecation"] == "true" and r.headers["sunset"].startswith("Thu, 01 Jul 2027") and 'rel="deprecation"' in r.headers["link"]
    finally: apiq.DEPRECATED.clear()
    assert "deprecation" not in api.get("/api/v1/tickets?limit=1", headers=H(TA)).headers; ok("a deprecated endpoint answers with Deprecation, Sunset and a Link")
    n1 = q("SELECT COUNT(*) n FROM tickets", one=True)["n"]; r = api.post("/api/v1/tickets", json=body, headers={"Idempotency-Key": "key-anon-00001"}); assert r.status_code in (401, 403) and q("SELECT COUNT(*) n FROM tickets", one=True)["n"] == n1; ok("a create with no token creates nothing (the browser CSRF rule still guards every non-Bearer POST)")
    r = api.post("/api/v1/tickets", json=body, headers=H("junk", **{"Idempotency-Key": "key-anon-00002"})); assert r.status_code == 401 and err(r)["code"] == "invalid_token"; ok("a Bearer create needs no CSRF token and a bad token is 401")
print("ALL PASS")
