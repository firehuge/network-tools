"""API follow-ups (1.5.0). Script style (own temp DB), offline, 192.0.2.x / 198.51.100.x and example.org fixtures only, no real secrets.
Drives the real routes:
* A1 field allow-lists: a column added to a table and to a SELECT later stays hidden; an undocumented answer returns nothing (fail closed);
* A2 GET /api/v1/reports/{id}: reports:read plus the report's customer, secrets masked exactly like the screen, personal-detail sections only with pii:read;
* A4 rotation overlap 0 to 7 days (default 24 hours), validated;
* B CMDB asset sync: hostname, serial, MAC, owner team, criticality, last_changed, changed_since, retired devices kept, paging, customers kept apart;
* C1 an idempotency replay goes only to the same key (another key of the client gets 409);
* C2 audit rows carry the customer and the key; narrowed keys read only their customers' rows; idempotent migration and backfill;
* the e-signature check through the API shows only this customer's view."""
import os, sys, tempfile, re, time
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import apiq, apiread, apispec as S, tenancy as ten
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def csrf(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about", follow_redirects=True).text).group(1)
def post(cl, url, data=None): return cl.post(url, data={**(data or {}), "csrf_token": csrf(cl)}, follow_redirects=False)
def H(t, **kw): return {"Authorization": "Bearer " + t, **kw}
def err(r): return r.json()["error"]["code"]

with TestClient(app) as web, TestClient(app) as api:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", ("padm", hashpw(PW), "padm", "padm@example.org", "Admin", 1))
    login(web, "padm")
    A = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); C = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A child", A, now()))
    B = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org B", None, now()))
    ALL = " ".join(sorted(ten.SCOPES))
    def mkclient(org, name, scopes=ALL):
        cid = "mmit_" + name
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (org, name, cid, hashpw("sec-" + name), scopes, "padm", now())); return cid
    N = [0]
    def mktoken(cid, org, scopes, orgs=None):
        N[0] += 1; tok = apiq.PAT_PREFIX + f"followup-test-{N[0]:04d}-not-a-secret"
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
           (apiq._hash(tok), cid, org, scopes, time.time() + 3600, "t", now(), orgs)); return tok
    cA, cB = mkclient(A, "fa"), mkclient(B, "fb")
    NOPII = " ".join(s for s in sorted(ten.SCOPES) if s != "pii:read")

    # ---------------- A1: allow-lists ----------------
    ex("INSERT INTO certs(name,host,port,subject,issuer,not_after,org_id,demo) VALUES(?,?,?,?,?,?,?,0)", ("a-cert", "192.0.2.20", 443, "CN=a", "CN=Test CA", "2027-12-31", A))
    ex("ALTER TABLE certs ADD COLUMN fake_new_col TEXT"); ex("UPDATE certs SET fake_new_col='leak-me'")
    old_cols = apiread.COLS_CERTS
    apiread.COLS_CERTS = old_cols + [("fake_new_col", "A column added after the allow-list")]   # the SELECT now returns it; the documented list does not have it
    tk = mktoken(cA, A, ALL)
    r = api.get("/api/v1/certs", headers=H(tk)); assert r.status_code == 200, r.text
    assert r.json()["items"] and "fake_new_col" not in r.json()["items"][0] and "leak-me" not in r.text and "unlisted" in r.headers.get("x-mmit-hidden-fields", "")
    assert {c[0] for c in old_cols} >= set(r.json()["items"][0]) - {"fake_new_col"}
    apiread.COLS_CERTS = old_cols
    ok("a column added to the table and the SELECT later is not returned (not on the allow-list), even with every scope")
    from fastapi.routing import APIRoute
    def undocumented(request: apiq.Request):
        apiq.authenticate(request, "certs:read"); return {"surprise": "data"}
    app.router.routes.insert(0, APIRoute("/api/v1/zz-undocumented", undocumented, methods=["GET"]))
    r = api.get("/api/v1/zz-undocumented", headers=H(tk)); assert r.status_code == 500 and err(r) == "field_policy_missing" and "surprise" not in r.text
    app.router.routes.pop(0); ok("an answer with no allow-list returns nothing to a key (fail closed)")
    assert all(S.ALLOW.get(k) is not None or m["kind"] in ("doc", "oauth") for k, m in S.PUBLIC.items()); ok("every documented answer has an allow tree")
    sf = S.scope_fields(); assert "certs:read" in sf and "subject" in sf["certs:read"] and "key_pem" not in sf["certs:read"]; ok("the per-scope field list is generated for the README")

    # ---------------- A2: report snapshots ----------------
    body = '<!doctype html><html><body><p>snmp-server community s3cr3tcomm RO</p><section data-pii="1"><p>Contact jane.roe@example.org</p></section></body></html>'
    RA = ex("INSERT INTO cmp_qbr_snapshots(org_id,title,period_from,period_to,html,sha256,created,who) VALUES(?,?,?,?,?,?,?,?)", (A, "A report", "2026-11-01", "2026-11-30", body, "x", now(), "padm"))
    RB = ex("INSERT INTO cmp_qbr_snapshots(org_id,title,period_from,period_to,html,sha256,created,who) VALUES(?,?,?,?,?,?,?,?)", (B, "B report", "2026-11-01", "2026-11-30", body, "x", now(), "padm"))
    RN = ex("INSERT INTO cmp_qbr_snapshots(org_id,title,period_from,period_to,html,sha256,created,who) VALUES(?,?,?,?,?,?,?,?)", (None, "MSP report", "2026-11-01", "2026-11-30", body, "x", now(), "padm"))
    tp, tn = mktoken(cA, A, "pii:read reports:read"), mktoken(cA, A, "reports:read")
    r = api.get(f"/api/v1/reports/{RA}", headers=H(tn)); j = r.json(); assert r.status_code == 200, r.text
    assert "s3cr3tcomm" not in j["html"] and "<redacted:" in j["html"] and "jane.roe" not in j["html"] and "Prepared by" not in j["html"] and "who" not in j
    r = api.get(f"/api/v1/reports/{RA}", headers=H(tp)); jp = r.json()
    assert "s3cr3tcomm" not in jp["html"] and "jane.roe@example.org" in jp["html"] and "Prepared by" in jp["html"] and jp["who"] == "padm"
    screen = web.get(f"/reports/qbr/snapshots/{RA}").text; assert screen == jp["html"]
    ok("GET /api/v1/reports/{id}: secrets masked exactly like the screen; personal-detail sections only with pii:read")
    assert api.get(f"/api/v1/reports/{RB}", headers=H(tp)).status_code == 404 and api.get(f"/api/v1/reports/{RN}", headers=H(tp)).status_code == 404
    assert api.get(f"/api/v1/reports/{RA}", headers=H(mktoken(cA, A, "reports:read pii:read", orgs=str(C)))).status_code == 404
    assert api.get(f"/api/v1/reports/{RA}", headers=H(mktoken(cA, A, "tickets:read"))).status_code == 403
    ok("it needs reports:read and the report's customer (other customer, MSP-internal and a key narrowed away: 404)")

    # ---------------- A4: rotation overlap ----------------
    assert apiq.rotate_overlap_hours() == 24
    for bad in ("-1", "169", "999"):
        r = post(web, "/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90", "overlap_hours": bad})
        assert "0-168" in r.headers["location"].replace("%20", " ") and apiq.rotate_overlap_hours() == 24, (bad, r.headers["location"])
    post(web, "/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90", "overlap_hours": "168"}); apiq.bust_cfg(); assert apiq.rotate_overlap_hours() == 168
    post(web, "/apitokens/limits", {"rate": "600", "max_days": "365", "log_days": "90", "overlap_hours": "0"}); apiq.bust_cfg(); assert apiq.rotate_overlap_hours() == 0
    ex("DELETE FROM settings WHERE k IN ('api_rotate_overlap_hours','api_rate_per_min','api_pat_max_days','api_log_days')"); apiq.bust_cfg(); assert apiq.rotate_overlap_hours() == 24
    os.environ["MMIT_API_ROTATE_OVERLAP_HOURS"] = "500"; apiq.bust_cfg(); assert apiq.rotate_overlap_hours() <= 168; del os.environ["MMIT_API_ROTATE_OVERLAP_HOURS"]; apiq.bust_cfg()
    ok("rotation overlap: default 24 hours, 0 to 168 (7 days) accepted, -1 / 169 / 999 refused")

    # ---------------- B: CMDB asset sync ----------------
    def asset(name, org, **kw):
        cols = {"name": name, "type": "server", "vendor": "Acme", "ip": kw.pop("ip", None), "status": "up", "org_id": org, **kw}
        return ex(f"INSERT INTO assets({','.join(cols)}) VALUES({','.join('?' * len(cols))})", tuple(cols.values()))
    a1 = asset("cmdb-a1", A, ip="192.0.2.31", serial="SN-TEST-1", owner_group="Network", criticality="High")
    ex("INSERT INTO ip_addrs(ip,hostname,asset_id,mac) VALUES(?,?,?,?)", ("192.0.2.31", "a1.example.org", a1, "00:00:5e:00:53:01"))
    a2 = asset("cmdb-a2", A, lifecycle_state="Retired"); a3 = asset("cmdb-a3", C); a4 = asset("cmdb-a4", A, lifecycle_state="In use")
    bx = asset("cmdb-b1", B, serial="SN-TEST-B")
    ex("DELETE FROM assets WHERE id=?", (a3,)); ex("DELETE FROM assets WHERE id=?", (bx,))
    ta = mktoken(cA, A, "assets:read")
    items = api.get("/api/v1/assets", headers=H(ta)).json()["items"]; by = {x["name"]: x for x in items}
    x1 = by["cmdb-a1"]
    assert x1["hostname"] == "a1.example.org" and x1["serial"] == "SN-TEST-1" and x1["mac"] == "00:00:5e:00:53:01" and x1["owner_group"] == "Network" and x1["criticality"] == "High" and x1["last_changed"]
    ok("assets carry hostname, serial, MAC, owner team, criticality and last_changed")
    assert by["cmdb-a2"]["status"] == "retired" and by["cmdb-a3"]["status"] == "retired" and by["cmdb-a4"]["status"] == "up" and "cmdb-b1" not in by
    assert api.get(f"/api/v1/assets/{a3}", headers=H(ta)).json()["status"] == "retired" and api.get(f"/api/v1/assets/{bx}", headers=H(ta)).status_code == 404
    assert "cmdb-a3" not in {x["name"] for x in api.get("/api/v1/assets", headers=H(mktoken(cB, B, "assets:read"))).json()["items"]}
    assert "cmdb-b1" in {x["name"] for x in api.get("/api/v1/assets", headers=H(mktoken(cB, B, "assets:read"))).json()["items"]}
    ok("retired and deleted devices stay with status retired, only for their own customer")
    ex("UPDATE assets SET updated_ts='2020-01-01 00:00:00' WHERE id=?", (a1,))
    def since(v): return {x["name"] for x in api.get("/api/v1/assets", params={"changed_since": v}, headers=H(ta)).json()["items"]}
    assert "cmdb-a1" not in since("2025-01-01") and "cmdb-a1" in since("2019-12-31") and "cmdb-a4" in since("2025-01-01T00:00:00")
    ex("UPDATE assets SET status='down', last_seen=? WHERE id=?", (now(), a1)); assert "cmdb-a1" not in since("2025-01-01")
    ex("UPDATE assets SET criticality='Low' WHERE id=?", (a1,)); assert "cmdb-a1" in since("2025-01-01")
    assert api.get("/api/v1/assets", params={"changed_since": "yesterday"}, headers=H(ta)).status_code == 400
    ok("changed_since: CMDB edits move last_changed, polling (status, last seen) does not; a bad value is a 400")
    r = api.get("/api/v1/assets", params={"limit": "2"}, headers=H(ta)); j = r.json()
    assert j["count"] == 2 and j["total"] == 4 and j["next_after_id"] and 'rel="next"' in r.headers["link"] and r.headers["x-page-limit"] == "2"
    j2 = api.get("/api/v1/assets", params={"limit": "2", "after_id": str(j["next_after_id"])}, headers=H(ta)).json()
    assert {x["id"] for x in j["items"]}.isdisjoint({x["id"] for x in j2["items"]}) and len(j["items"]) + len(j2["items"]) == 4
    ok("the asset list pages (limit, after_id, Link)")
    for _ in range(2): apiq.migrate()
    assert q("SELECT COUNT(*) n FROM asset_tombstones WHERE id=?", (a3,), one=True)["n"] == 1; ok("the CMDB migration is idempotent")
    spec = S.spec(); assert spec["info"]["version"] == "1.5.0" and any(p["name"] == "changed_since" for p in spec["paths"]["/api/v1/assets"]["get"]["parameters"])
    rd = open(os.path.join(ROOT, "docs", "api", "README.md")).read(); assert "ServiceNow" in rd and "changed_since" in rd and "install_status" in rd
    ok("OpenAPI 1.5.0 documents changed_since; the README has the ServiceNow example")

    # ---------------- C1: idempotency per key ----------------
    from app.p4 import apiwrite as _aw
    _aw.set_write_toggle(A, "tickets:write", True, "test")
    k1, k2 = mktoken(cA, A, "tickets:write"), mktoken(cA, A, "tickets:write")
    b = {"title": "idem ticket", "description": "d", "priority": "P3"}
    r1 = api.post("/api/v1/tickets", json=b, headers=H(k1, **{"Idempotency-Key": "followup-idem-0001"})); assert r1.status_code == 201, r1.text
    r2 = api.post("/api/v1/tickets", json=b, headers=H(k2, **{"Idempotency-Key": "followup-idem-0001"})); assert r2.status_code == 409 and err(r2) == "idempotency_key_conflict" and "idem ticket" not in r2.text
    r3 = api.post("/api/v1/tickets", json=b, headers=H(k1, **{"Idempotency-Key": "followup-idem-0001"})); assert r3.status_code == 201 and r3.headers["idempotent-replayed"] == "true" and r3.json()["id"] == r1.json()["id"]
    assert q("SELECT COUNT(*) n FROM tickets WHERE title='idem ticket'", one=True)["n"] == 1
    ok("an idempotency replay goes only to the key that made it; another key of the same client gets 409")

    # ---------------- C2: audit rows carry customer and key ----------------
    ka = mktoken(cA, A, "audit:read tickets:read pii:read"); api.get("/api/v1/tickets", headers=H(ka))
    row = q("SELECT org_id, token_id FROM audit WHERE who=? AND action LIKE 'API read tickets%' ORDER BY id DESC LIMIT 1", (f"api:{cA}",), one=True)
    assert row["org_id"] == A and row["token_id"] == apiq._hash(ka)[:12]
    kc = mktoken(cA, A, "audit:read tickets:read pii:read", orgs=str(C)); api.get("/api/v1/tickets", headers=H(kc))
    row = q("SELECT org_id, token_id FROM audit WHERE who=? AND action LIKE 'API read tickets%' ORDER BY id DESC LIMIT 1", (f"api:{cA}",), one=True)
    assert row["org_id"] == C and row["token_id"] == apiq._hash(kc)[:12]
    w = q("SELECT org_id, token_id FROM audit WHERE action LIKE 'API create ticket%' ORDER BY id DESC LIMIT 1", one=True); assert w["org_id"] == A and w["token_id"] == apiq._hash(k1)[:12]
    ok("API audit rows store the customer (org_id) and the key (token_id)")
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), f"api:{cA}", "followup no-customer entry"))
    ex("INSERT INTO audit(ts,who,action,org_id) VALUES(?,?,?,?)", (now(), "someone", "followup child entry", C))
    ex("INSERT INTO audit(ts,who,action,org_id) VALUES(?,?,?,?)", (now(), "someone", "followup parent entry", A))
    ex("INSERT INTO audit(ts,who,action,org_id) VALUES(?,?,?,?)", (now(), "someone", "followup other entry", B))
    def acts(t): r = api.get("/api/v1/audit", headers=H(t)); assert r.status_code == 200, r.text; return [x for x in r.json()["items"]]
    nar = acts(kc); na = {x["action"] for x in nar}
    assert "followup child entry" in na and "followup parent entry" not in na and "followup no-customer entry" not in na and "followup other entry" not in na
    assert all(x["org_id"] == C for x in nar)
    wa = {x["action"] for x in acts(ka)}
    assert {"followup child entry", "followup parent entry", "followup no-customer entry"} <= wa and "followup other entry" not in wa
    assert not any(x["org_id"] == B for x in acts(mktoken(cA, A, "audit:read")))
    ok("a narrowed key reads only its customers' audit rows (no-customer rows hidden); the whole-client key also never sees another customer")
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), f"api:{cA}", "API create ticket 9 X (token 0123456789ab)"))
    lid = q("SELECT MAX(id) n FROM audit", one=True)["n"]
    for _ in range(2): apiq.migrate()
    b2 = q("SELECT org_id, token_id FROM audit WHERE id=?", (lid,), one=True); assert b2["org_id"] == A and b2["token_id"] == "0123456789ab"
    try: ex("UPDATE audit SET org_id=? WHERE id=?", (B, lid)); raise AssertionError("org_id changed")
    except AssertionError: raise
    except Exception: pass
    assert q("SELECT org_id FROM audit WHERE id=?", (lid,), one=True)["org_id"] == A
    ok("the audit migration backfills older API rows once (customer from the client, key from the text) and the two columns are then write-once")

    # ---------------- e-signature check: this customer's view ----------------
    r = api.get("/api/v1/esign/verify", headers=H(mktoken(cA, A, "esign:read"))); assert r.status_code == 200 and r.json()["head"] == ""; ok("the e-signature check through the API is the customer's view (no chain head)")
print("API FOLLOWUP ALL OK")
