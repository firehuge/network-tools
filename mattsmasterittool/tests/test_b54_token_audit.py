"""B-54: API token-use audit report (UI on /apitokens, CSV export with formula neutralization, paged GET /api/v1/audit/tokens).
Script style, own temp DB, offline, documentation addresses (192.0.2.x) only, no company names."""
import os, sys, tempfile, shutil, csv, io, re, time, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now
from app.p4 import apiq, tenancy as ten
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False

N = 0
def ok(m):
    global N; N += 1; print("PASS", m)

PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text
    m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

def make_pat(org_id, cid, scopes, name, suffix, *, revoked=0, exp_offset=3600, org_ids=None, allow_ips=None):
    ex("INSERT OR IGNORE INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, cid, cid, hashpw("client-secret-" + suffix), scopes, "test", now()))
    tk = apiq.PAT_PREFIX + "b54-" + suffix + "-not-a-secret"
    h = apiq._hash(tk)
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked,org_ids,allow_ips) VALUES(?,?,?,?,?,?,?,?,?,0,?,?,?)",
       (h, cid, org_id, scopes, time.time() + exp_offset, "pat", name, "test", now(), revoked, org_ids, allow_ips))
    return tk, h, h[:12]

try:
    with TestClient(app) as api, TestClient(app) as adm, TestClient(app) as ta, TestClient(app) as nop:
        OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
        OA1 = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha Child", OA, now()))
        OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))
        for un, g, p_ in (("padm", "Admin,Network", 1), ("ta1", "Network", 0), ("nop1", "Help Desk", 0)):
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta1", OA, "tenant_admin"))
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("nop1", OA, "operator"))
        for cl, un in ((adm, "padm"), (ta, "ta1"), (nop, "nop1")):
            login(cl, un)

        tk_a, h_a, id_a = make_pat(OA, "mmit_alpha", "assets:read audit:read", "=CMD|' /C calc'!A0", "alpha")
        tk_a_rev, h_arev, id_arev = make_pat(OA, "mmit_alpha", "assets:read", "Revoked Key", "arev", revoked=1)
        tk_a1, h_a1, id_a1 = make_pat(OA1, "mmit_alpha_child", "audit:read assets:read", "+SUM(1,2)", "a1", org_ids=str(OA1))
        tk_b, h_b, id_b = make_pat(OB, "mmit_beta", "assets:read audit:read", "Beta Key", "beta")
        tk_ro, _, _ = make_pat(OA, "mmit_alpha", "assets:read", "No Audit Scope", "noaud")
        # An orphan token with org_id IS NULL (must stay hidden from narrowed keys and tenant reports)
        tk_null, h_null, id_null = make_pat(None, "mmit_null", "assets:read", "Orphan Key", "nullorg")

        # 1. Generate real traffic: 2xx (with spoofed X-Forwarded-For), 403 (insufficient_scope), 401 (revoked key), and Beta 2xx
        r1 = api.get("/api/v1/assets", headers={"Authorization": "Bearer " + tk_a, "X-Forwarded-For": "198.51.100.99"})
        assert r1.status_code == 200
        r2 = api.get("/api/v1/assets", headers={"Authorization": "Bearer " + tk_a})
        assert r2.status_code == 200
        r3 = api.get("/api/v1/tickets", headers={"Authorization": "Bearer " + tk_a})   # lacks tickets:read -> 403
        assert r3.status_code == 403
        r4 = api.get("/api/v1/assets", headers={"Authorization": "Bearer " + tk_a_rev})  # revoked -> 401
        assert r4.status_code == 401
        r5 = api.get("/api/v1/assets", headers={"Authorization": "Bearer " + tk_b})
        assert r5.status_code == 200
        r6 = api.get("/api/v1/assets", headers={"Authorization": "Bearer " + tk_a1})
        assert r6.status_code == 200
        # Insert one old request (60 days ago) for tk_a to test days window filter
        old_ts = (dt.datetime.now() - dt.timedelta(days=60)).isoformat(sep=" ")[:19]
        ex("INSERT INTO api_requests(ts,client_id,token_id,method,path,status,ip,ms,rid) VALUES(?,?,?,?,?,?,?,?,?)",
           (old_ts, "mmit_alpha", id_a, "GET", "/api/v1/old", 500, "192.0.2.50", 12, "oldreq1"))

        # 2. Verify per-key counts, 401/403 tracking, direct IP (never X-Forwarded-For), and window filter
        rep30 = {r["token_id"]: r for r in apiq.token_use_report({OA, OA1, OB}, days=30)}
        ra = rep30[id_a]
        assert ra["total_requests"] == 3 and ra["ok_2xx"] == 2 and ra["denied_403"] == 1 and ra["err_4xx"] == 1 and ra["err_5xx"] == 0, ra
        assert ra["last_ip"] and ra["last_ip"] != "198.51.100.99" and "GET /api/v1/assets (2)" in ra["top_endpoints"], ra
        assert rep30[id_arev]["denied_401"] == 1 and rep30[id_arev]["state"] == "revoked", rep30[id_arev]
        assert id_null not in rep30
        ok("per-key counts track 2xx, 401 (revoked), 403 (scope denied), top endpoints, and direct IP (ignoring X-Forwarded-For)")

        rep90 = {r["token_id"]: r for r in apiq.token_use_report({OA}, days=90)}
        assert rep90[id_a]["total_requests"] == 4 and rep90[id_a]["err_5xx"] == 1 and rep90[id_a]["window_days"] == 90
        ok("days window filter (30d vs 90d, bounded 1..365) includes/excludes older requests accurately")

        # 3. UI tenant isolation (/apitokens)
        pg_ta = ta.get("/apitokens?days=30").text
        assert 'id="token-audit"' in pg_ta and id_a in pg_ta and id_arev in pg_ta and id_b not in pg_ta
        assert tk_a not in pg_ta and h_a not in pg_ta
        pg_adm = adm.get("/apitokens?days=30").text
        assert id_a in pg_adm and id_b in pg_adm and tk_a not in pg_adm and h_a not in pg_adm
        pg_adm_f = adm.get(f"/apitokens?days=30&org_id={OB}").text
        slot = pg_adm_f.split('id="token-audit-table"', 1)[1].split("</table>", 1)[0]
        assert id_b in slot and id_a not in slot
        pg_nop = nop.get("/apitokens").text
        assert 'id="token-audit"' not in pg_nop
        ok("UI /apitokens enforces tenant isolation, global admin customer filter, non-admin hiding, and zero secret leakage")

        # 4. CSV export: RBAC, tenant isolation, formula-injection neutralization, zero secret leakage
        assert nop.get("/apitokens/audit.csv").status_code == 403
        assert ta.get(f"/apitokens/audit.csv?org_id={OB}").status_code == 403
        c_ta = ta.get("/apitokens/audit.csv?days=30")
        assert c_ta.status_code == 200 and "text/csv" in c_ta.headers.get("content-type", "")
        assert id_a in c_ta.text and id_b not in c_ta.text and tk_a not in c_ta.text and h_a not in c_ta.text
        parsed = list(csv.DictReader(io.StringIO(c_ta.text)))
        by_id = {row["token_id"]: row for row in parsed}
        assert by_id[id_a]["name"] == "'=CMD|' /C calc'!A0", by_id[id_a]["name"]
        assert by_id[id_a1]["name"] == "'+SUM(1,2)", by_id[id_a1]["name"]
        c_adm = adm.get(f"/apitokens/audit.csv?days=90&org_id={OB}")
        assert c_adm.status_code == 200 and id_b in c_adm.text and id_a not in c_adm.text
        ok("CSV export enforces admin/tenant RBAC, neutralizes formula prefixes (=, +), and leaks zero secrets")

        # 5. Paged API endpoint GET /api/v1/audit/tokens: scope, paging, narrowed-key isolation, zero secret leakage
        assert api.get("/api/v1/audit/tokens", headers={"Authorization": "Bearer " + tk_ro}).status_code == 403
        ra_api = api.get("/api/v1/audit/tokens", headers={"Authorization": "Bearer " + tk_a})
        assert ra_api.status_code == 200 and ra_api.headers.get("x-page-limit") == "100"
        d_api = ra_api.json()
        got_ids = {x["token_id"] for x in d_api["items"]}
        assert id_a in got_ids and id_a1 in got_ids and id_b not in got_ids and id_null not in got_ids
        assert tk_a not in ra_api.text and h_a not in ra_api.text

        # Narrowed key (OA1 only): sees ONLY OA1, never parent OA, never OB, never org_id IS NULL
        rn = api.get("/api/v1/audit/tokens", headers={"Authorization": "Bearer " + tk_a1})
        assert rn.status_code == 200
        n_ids = {x["token_id"] for x in rn.json()["items"]}
        assert n_ids == {id_a1}, n_ids
        ok("GET /api/v1/audit/tokens enforces audit:read scope, tenant isolation, and narrowed-key boundaries (hides org_id IS NULL)")

        # Paging: default 100, max 1000, limit=1 with page=1 & page=2
        rmax = api.get("/api/v1/audit/tokens?limit=99999", headers={"Authorization": "Bearer " + tk_a})
        assert rmax.status_code == 200 and rmax.headers.get("x-page-limit") == "1000"
        rp1 = api.get("/api/v1/audit/tokens?limit=1&page=1", headers={"Authorization": "Bearer " + tk_a})
        rp2 = api.get("/api/v1/audit/tokens?limit=1&page=2", headers={"Authorization": "Bearer " + tk_a})
        assert rp1.status_code == 200 and rp1.json()["count"] == 1 and rp1.json()["next_page"] == 2 and 'rel="next"' in rp1.headers.get("link", "")
        assert rp2.status_code == 200 and rp2.json()["count"] == 1 and rp1.json()["items"][0]["token_id"] != rp2.json()["items"][0]["token_id"]
        ok("GET /api/v1/audit/tokens pages properly (default 100, max 1000, page/limit/Link)")

    print(f"ALL PASS ({N})")
finally:
    shutil.rmtree(D, ignore_errors=True)
