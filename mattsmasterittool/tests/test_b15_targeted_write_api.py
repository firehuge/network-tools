"""Unit tests for B-15 targeted write API and outbound webhook events."""
import hashlib, hmac, json, os, re, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="mmit-b15w-")
os.environ["ITOPS_DB"] = os.path.join(TMP, "t.db")
os.environ["DATA_DIR"] = TMP
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"
os.environ["MMIT_WEBHOOK_ALLOW_TEST_HTTP"] = "1"

from fastapi.testclient import TestClient
from app.main import app
from app.db import q, ex, hashpw, now
from app import cloud
from app.p4 import tenancy as ten, apiq, apiwrite, apispec as S, evidence, mfa as _mfa
_mfa.user_needs_mfa_enroll = lambda u: False

def ok(m):
    print("PASS", m)

def H(tok, **extra):
    return {"Authorization": "Bearer " + tok, **extra}

def err_code(r):
    try:
        return r.json()["error"]["code"]
    except Exception:
        return None

def mktoken(client_id, org_id, scopes, orgs=None, suffix="1"):
    raw = apiq.PAT_PREFIX + f"b15w-{client_id}-{suffix}-{os.urandom(6).hex()}"
    ex(
        "INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked,org_ids) "
        "VALUES(?,?,?,?,?,?,?,?,?,0,0,?)",
        (apiq._hash(raw), client_id, org_id, scopes, time.time() + 3600, "pat", f"t-{suffix}", "test", now(), orgs),
    )
    return raw

# Local loopback webhook receiver to verify HMAC signatures and tenant isolation
RECEIVED = []

class _HookHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/redir-target")
            self.end_headers()
            return
        RECEIVED.append({
            "path": self.path,
            "event": self.headers.get("X-MMIT-Event"),
            "sig": self.headers.get("X-MMIT-Signature"),
            "delivery": self.headers.get("X-MMIT-Delivery"),
            "body": body,
            "json": json.loads(body.decode()),
        })
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass

srv = HTTPServer(("127.0.0.1", 0), _HookHandler)
hook_port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

def verify_sig(secret, sig_hdr, raw_body):
    parts = dict(seg.split("=", 1) for seg in sig_hdr.split(",") if "=" in seg)
    t = parts["t"]
    want = hmac.new(secret.encode(), f"{t}.".encode() + raw_body, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(parts["v1"], want), f"HMAC mismatch for {sig_hdr}"

def wait_events(path, want_events, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        got = {r["event"] for r in RECEIVED if r["path"] == path}
        if set(want_events) <= got:
            return
        time.sleep(0.05)
    got = {r["event"] for r in RECEIVED if r["path"] == path}
    raise AssertionError(f"Missing webhook events on {path}: wanted {want_events}, got {got}")

try:
    with TestClient(app) as api:
        # Create two orgs A and B
        A = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Alpha Corp", None, now()))
        B = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Beta Corp", None, now()))
        allsc = " ".join(sorted(ten.SCOPES))
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (A, "alpha-cli", "mmit_alpha", hashpw("sec-a"), allsc, "test", now()))
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (B, "beta-cli", "mmit_beta", hashpw("sec-b"), allsc, "test", now()))

        # Register webhooks for Org A and Org B
        secA = "whsec_alpha_test_secret_0001"
        secB = "whsec_beta_test_secret_0002"
        ex("INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(?,?,?,?,1,?,?)",
           (A, f"http://127.0.0.1:{hook_port}/a", cloud.enc({"s": secA}), "*", "test", now()))
        ex("INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(?,?,?,?,1,?,?)",
           (B, f"http://127.0.0.1:{hook_port}/b", cloud.enc({"s": secB}), "*", "test", now()))

        tA1 = mktoken("mmit_alpha", A, allsc, suffix="a1")
        tA2 = mktoken("mmit_alpha", A, allsc, suffix="a2")
        tA_read = mktoken("mmit_alpha", A, "tickets:read changes:read assets:read findings:read audit:read", suffix="ar")
        tB1 = mktoken("mmit_beta", B, allsc, suffix="b1")

        # Seed one asset and one ticket in A, and one asset/ticket in B
        aA = ex("INSERT INTO assets(name,type,vendor,model,serial,external_id,ip,site,owner_group,status,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ("edge-a-01", "Firewall", "Palo Alto", "PA-440", "SN-ALPHA-001", "EXT-A-001", "198.51.100.10", "DC1", "Network", "up", A))
        aB = ex("INSERT INTO assets(name,type,vendor,model,serial,external_id,ip,site,owner_group,status,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                ("edge-b-01", "Firewall", "Palo Alto", "PA-440", "SN-BETA-001", "EXT-B-001", "198.51.100.20", "DC2", "Network", "up", B))
        tkA = ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)",
                 ("Alpha ticket", "desc", "ops", "Network", "P3", "Open", now(), A))
        tkB = ex("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,?,?)",
                 ("Beta ticket", "desc", "ops", "Network", "P3", "Open", now(), B))
        chgA_seed = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,org_id) VALUES(?,?,?,?,?,?,?,?)",
                       ("Seed change A", "desc", "Normal", "Medium", "ops", "Draft", "rollback", A))
        findA_seed = ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,ts,first_seen,last_seen,fkey) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (aA, "tenable", "10001", "Old TLS", "High", "Open", now(), now(), now(), f"seed:{aA}:10001"))

        # 1. Per-tenant toggles are OFF by default -> 403 write_api_disabled on all 4 scopes
        et_tk = api.get(f"/api/v1/tickets/{tkA}", headers=H(tA1)).headers["etag"]
        et_as = api.get(f"/api/v1/assets/{aA}", headers=H(tA1)).headers["etag"]
        et_ch = api.get(f"/api/v1/changes/{chgA_seed}", headers=H(tA1)).headers["etag"]
        et_fn = api.get(f"/api/v1/findings/{findA_seed}", headers=H(tA1)).headers["etag"]
        for et in (et_tk, et_as, et_ch, et_fn):
            assert re.fullmatch(r'"[0-9a-f]{32}"', et), et

        r_tk_off = api.post("/api/v1/tickets", json={"title": "Blocked create"}, headers=H(tA1, **{"Idempotency-Key": "tk-post-off-0001"}))
        assert r_tk_off.status_code == 403 and err_code(r_tk_off) == "write_api_disabled", r_tk_off.text
        r_as_off = api.post("/api/v1/assets", json={"name": "blocked-asset-01"}, headers=H(tA1, **{"Idempotency-Key": "as-post-off-0001"}))
        assert r_as_off.status_code == 403 and err_code(r_as_off) == "write_api_disabled", r_as_off.text
        assert not ten.q_raw("SELECT 1 FROM tickets WHERE title='Blocked create'")
        assert not ten.q_raw("SELECT 1 FROM assets WHERE name='blocked-asset-01'")
        assert api.patch(f"/api/v1/tickets/{tkA}", json={"priority": "P2"}, headers=H(tA1, **{"If-Match": et_tk})).status_code == 403
        assert err_code(api.patch(f"/api/v1/tickets/{tkA}", json={"priority": "P2"}, headers=H(tA1, **{"If-Match": et_tk}))) == "write_api_disabled"
        assert err_code(api.post(f"/api/v1/tickets/{tkA}/notes", json={"note": "hi"}, headers=H(tA1, **{"Idempotency-Key": "tk-off-0001"}))) == "write_api_disabled"
        assert err_code(api.post("/api/v1/changes", json={"title": "c1"}, headers=H(tA1, **{"Idempotency-Key": "ch-off-0001"}))) == "write_api_disabled"
        assert err_code(api.patch(f"/api/v1/changes/{chgA_seed}", json={"status": "Cancelled"}, headers=H(tA1, **{"If-Match": et_ch}))) == "write_api_disabled"
        assert err_code(api.post(f"/api/v1/changes/{chgA_seed}/evidence", json={"summary": "s", "details": "d"}, headers=H(tA1, **{"Idempotency-Key": "ev-off-0001"}))) == "write_api_disabled"
        assert err_code(api.patch(f"/api/v1/assets/{aA}", json={"site": "DC9"}, headers=H(tA1, **{"If-Match": et_as}))) == "write_api_disabled"
        assert err_code(api.post("/api/v1/findings", json={"source": "tenable", "items": [{"asset_id": aA, "ref": "1", "title": "t", "severity": "Low"}]}, headers=H(tA1, **{"Idempotency-Key": "fn-off-0001"}))) == "write_api_disabled"
        assert err_code(api.patch(f"/api/v1/findings/{findA_seed}", json={"status": "Fixed"}, headers=H(tA1, **{"If-Match": et_fn}))) == "write_api_disabled"
        ok("all 4 targeted write scopes default OFF per tenant (403 write_api_disabled)")

        # 2. UI toggle management (CSRF + RBAC + audit)
        ex("INSERT INTO users(username,pw_hash,groups,name,platform_admin) VALUES(?,?,?,?,1)", ("platadmin", hashpw("Passw0rd!12345"), "Admin,Network,ISSO", "Plat Admin"))
        ex("INSERT INTO users(username,pw_hash,groups,name) VALUES(?,?,?,?)", ("badmin", hashpw("Passw0rd!12345"), "Network", "Beta Admin"))
        ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (B, "badmin", "tenant_admin"))

        def login(u, pw):
            c = TestClient(app)
            r0 = c.get("/login")
            m = re.search(r'name="csrf_token" value="([^"]+)"', r0.text)
            c.post("/login", data={"username": u, "password": pw, "csrf_token": m.group(1) if m else ""})
            return c

        cb = login("badmin", "Passw0rd!12345")
        pg_b = cb.get("/apitokens")
        assert pg_b.status_code == 200 and "Let outside tools update tickets" in pg_b.text
        csrf_b = re.search(r'name="csrf_token" value="([^"]+)"', pg_b.text).group(1)
        # Beta admin cannot change Alpha's toggles -> 403
        assert cb.post(f"/apitokens/write-toggles/{A}", data={"csrf_token": csrf_b, "scopes": ["tickets:write"]}).status_code == 403
        # Platform admin enables all 4 toggles for Org A (Org B stays OFF!)
        cp = login("platadmin", "Passw0rd!12345")
        pg_p = cp.get("/apitokens")
        csrf_p = re.search(r'name="csrf_token" value="([^"]+)"', pg_p.text).group(1)
        r_save = cp.post(f"/apitokens/write-toggles/{A}", data={"csrf_token": csrf_p, "scopes": ["assets:write", "changes:write", "findings:write", "tickets:write"]}, follow_redirects=False)
        assert r_save.status_code == 303, (r_save.status_code, r_save.text[:300])
        assert all(apiwrite.write_enabled(A, sc) for sc, _ in apiwrite.WRITE_TOGGLE_SCOPES)
        assert not any(apiwrite.write_enabled(B, sc) for sc, _ in apiwrite.WRITE_TOGGLE_SCOPES)
        assert ten.q_raw("SELECT 1 FROM audit WHERE action LIKE '%write API toggles org=%'")
        ok("UI per-tenant write toggles enforce CSRF + RBAC, stay isolated per org, and audit changes")

        # 3. tickets:write (missing scope, wrong org, If-Match 428/412, close/reopen, notes + Idempotency + cross-key 409, DELETE rejected)
        assert api.patch(f"/api/v1/tickets/{tkA}", json={"priority": "P2"}, headers=H(tA_read, **{"If-Match": et_tk})).status_code == 403
        assert api.patch(f"/api/v1/tickets/{tkB}", json={"priority": "P2"}, headers=H(tA1, **{"If-Match": et_tk})).status_code == 404
        assert api.patch(f"/api/v1/tickets/{tkA}", json={"priority": "P2"}, headers=H(tA1)).status_code == 428
        assert api.patch(f"/api/v1/tickets/{tkA}", json={"priority": "P2"}, headers=H(tA1, **{"If-Match": '"00000000000000000000000000000000"'})).status_code == 412

        r_p1 = api.patch(f"/api/v1/tickets/{tkA}", json={"status": "Closed", "priority": "P2", "assignee": "alice"}, headers=H(tA1, **{"If-Match": et_tk}))
        assert r_p1.status_code == 200 and r_p1.json()["status"] == "Closed" and r_p1.json()["priority"] == "P2" and r_p1.json()["closed"]
        et_tk2 = r_p1.headers["etag"]; assert et_tk2 != et_tk
        # Reopen with new ETag
        r_p2 = api.patch(f"/api/v1/tickets/{tkA}", json={"status": "Open"}, headers=H(tA1, **{"If-Match": et_tk2}))
        assert r_p2.status_code == 200 and r_p2.json()["status"] == "Open" and r_p2.json()["closed"] is None

        # Ticket notes: Idempotency-Key required, same-key replay 201, cross-key 409
        assert api.post(f"/api/v1/tickets/{tkA}/notes", json={"note": "checked logs"}, headers=H(tA1)).status_code == 400
        rn1 = api.post(f"/api/v1/tickets/{tkA}/notes", json={"note": "checked logs", "visibility": "internal"}, headers=H(tA1, **{"Idempotency-Key": "tk-note-0001"}))
        assert rn1.status_code == 201 and rn1.headers["idempotent-replayed"] == "false"
        rn2 = api.post(f"/api/v1/tickets/{tkA}/notes", json={"note": "checked logs", "visibility": "internal"}, headers=H(tA1, **{"Idempotency-Key": "tk-note-0001"}))
        assert rn2.status_code == 201 and rn2.headers["idempotent-replayed"] == "true" and rn2.json()["id"] == rn1.json()["id"]
        rn3 = api.post(f"/api/v1/tickets/{tkA}/notes", json={"note": "checked logs", "visibility": "internal"}, headers=H(tA2, **{"Idempotency-Key": "tk-note-0001"}))
        assert rn3.status_code == 409 and err_code(rn3) == "idempotency_key_conflict"
        assert api.delete(f"/api/v1/tickets/{tkA}", headers=H(tA1)).status_code in (404, 405)
        ok("tickets:write PATCH (ETag/If-Match/close/reopen), POST notes (Idempotency + 409), no DELETE")

        # 4. changes:write (POST + Idempotency + 409, PATCH no Approved/Rejected, Standard & Approved transitions, evidence + secret masking)
        assert api.post("/api/v1/changes", json={"title": "x"}, headers=H(tA_read, **{"Idempotency-Key": "ch-noscope-1"})).status_code == 403
        assert api.post("/api/v1/changes", json={"title": "x", "org_id": B}, headers=H(tA1, **{"Idempotency-Key": "ch-wrongorg-1"})).status_code == 403
        rc1 = api.post("/api/v1/changes", json={"title": "Ansible firewall rule", "change_type": "Standard", "risk": "Low", "backout": "revert"}, headers=H(tA1, **{"Idempotency-Key": "ch-create-0001"}))
        assert rc1.status_code == 201 and rc1.json()["status"] == "Draft" and "etag" in rc1.headers
        cid = rc1.json()["id"]; et_c1 = rc1.headers["etag"]
        rc2 = api.post("/api/v1/changes", json={"title": "Ansible firewall rule", "change_type": "Standard", "risk": "Low", "backout": "revert"}, headers=H(tA1, **{"Idempotency-Key": "ch-create-0001"}))
        assert rc2.status_code == 201 and rc2.headers["idempotent-replayed"] == "true" and rc2.json()["id"] == cid
        rc3 = api.post("/api/v1/changes", json={"title": "Ansible firewall rule", "change_type": "Standard", "risk": "Low", "backout": "revert"}, headers=H(tA2, **{"Idempotency-Key": "ch-create-0001"}))
        assert rc3.status_code == 409 and err_code(rc3) == "idempotency_key_conflict"

        # Approvals are human-only: Approved / Rejected must be 422, and Normal Draft cannot jump to Completed
        assert api.patch(f"/api/v1/changes/{cid}", json={"status": "Approved"}, headers=H(tA1, **{"If-Match": et_c1})).status_code == 422
        assert api.patch(f"/api/v1/changes/{cid}", json={"status": "Rejected"}, headers=H(tA1, **{"If-Match": et_c1})).status_code == 422
        assert api.patch(f"/api/v1/changes/{chgA_seed}", json={"status": "Completed"}, headers=H(tA1, **{"If-Match": et_ch})).status_code == 422
        assert api.patch(f"/api/v1/changes/{cid}", json={"status": "Completed"}, headers=H(tA1)).status_code == 428
        assert api.patch(f"/api/v1/changes/{cid}", json={"status": "Completed"}, headers=H(tA1, **{"If-Match": '"bad00000000000000000000000000000"'})).status_code == 412

        rcp = api.patch(f"/api/v1/changes/{cid}", json={"status": "Completed", "impl_result": "Applied cleanly", "close_code": "Successful"}, headers=H(tA1, **{"If-Match": et_c1}))
        assert rcp.status_code == 200 and rcp.json()["status"] == "Completed" and rcp.headers["etag"] != et_c1

        rev1 = api.post(f"/api/v1/changes/{cid}/evidence", json={"summary": "Ansible run", "details": "enable secret MyTopSecret99\nok=4 changed=1", "source": "ansible", "result": "pass"}, headers=H(tA1, **{"Idempotency-Key": "ch-evid-0001"}))
        assert rev1.status_code == 201 and rev1.json()["kind"] == "evidence"
        saved_ev = ten.q_raw("SELECT note FROM change_notes WHERE id=?", (rev1.json()["id"],))[0]["note"]
        assert "MyTopSecret99" not in saved_ev, f"Secret not masked: {saved_ev}"
        assert api.post(f"/api/v1/changes/{cid}/evidence", json={"summary": "Ansible run", "details": "enable secret MyTopSecret99\nok=4 changed=1", "source": "ansible", "result": "pass"}, headers=H(tA2, **{"Idempotency-Key": "ch-evid-0001"})).status_code == 409
        assert api.delete(f"/api/v1/changes/{cid}", headers=H(tA1)).status_code in (404, 405)
        ok("changes:write POST/PATCH/evidence, human-only approvals enforced, secret masking, no DELETE")

        # 5. assets:write (allow-list, mass assignment blocked, match by ID / serial / hostname / external_id, If-Match)
        assert api.patch(f"/api/v1/assets/{aA}", json={"site": "DC2"}, headers=H(tA_read, **{"If-Match": et_as})).status_code == 403
        assert api.patch(f"/api/v1/assets/{aB}", json={"site": "DC2"}, headers=H(tA1, **{"If-Match": et_as})).status_code == 404
        assert api.patch(f"/api/v1/assets/{aA}", json={"site": "DC2"}, headers=H(tA1)).status_code == 428
        assert api.patch(f"/api/v1/assets/{aA}", json={"site": "DC2"}, headers=H(tA1, **{"If-Match": '"11111111111111111111111111111111"'})).status_code == 412
        # Mass assignment rejected
        assert api.patch(f"/api/v1/assets/{aA}", json={"org_id": B}, headers=H(tA1, **{"If-Match": et_as})).status_code == 422
        assert api.patch(f"/api/v1/assets/{aA}", json={"snmp_community": "public"}, headers=H(tA1, **{"If-Match": et_as})).status_code == 422
        # Match by serial
        ra1 = api.patch("/api/v1/assets/serial:SN-ALPHA-001", json={"site": "DC-West", "criticality": "High"}, headers=H(tA1, **{"If-Match": et_as}))
        assert ra1.status_code == 200 and ra1.json()["site"] == "DC-West" and ra1.json()["criticality"] == "High"
        et_as2 = ra1.headers["etag"]; assert et_as2 != et_as
        # Match by external_id (bare)
        ra2 = api.patch("/api/v1/assets/EXT-A-001", json={"os_version": "11.1.4"}, headers=H(tA1, **{"If-Match": et_as2}))
        assert ra2.status_code == 200 and ra2.json()["os_version"] == "11.1.4"
        et_as3 = ra2.headers["etag"]
        # Match by hostname:
        ra3 = api.patch("/api/v1/assets/hostname:edge-a-01", json={"model": "PA-450"}, headers=H(tA1, **{"If-Match": et_as3}))
        assert ra3.status_code == 200 and ra3.json()["model"] == "PA-450"
        assert api.delete(f"/api/v1/assets/{aA}", headers=H(tA1)).status_code in (404, 405)
        # Finding 3 regression: shared private IP across orgs must never leak Org B's MAC/hostname in PATCH response
        aA_shared = ex("INSERT INTO assets(name,type,ip,site,owner_group,status,org_id) VALUES(?,?,?,?,?,?,?)",
                       ("shared-ip-a", "Server", "10.77.77.77", "DC1", "Network", "up", A))
        subB = ex("INSERT INTO subnets(site,cidr,org_id) VALUES(?,?,?)", ("DC2", "10.77.77.0/24", B))
        ex("INSERT INTO ip_addrs(subnet_id,ip,mac,hostname,asset_id,status) VALUES(?,?,?,?,?,?)",
           (subB, "10.77.77.77", "aa:bb:cc:dd:ee:ff", "beta-secret.internal", aB, "Allocated"))
        et_sh = api.get(f"/api/v1/assets/{aA_shared}", headers=H(tA1)).headers["etag"]
        r_sh = api.patch(f"/api/v1/assets/{aA_shared}", json={"site": "DC-Clean"}, headers=H(tA1, **{"If-Match": et_sh}))
        assert r_sh.status_code == 200, r_sh.text
        assert r_sh.json().get("mac") is None and r_sh.json().get("hostname") == "shared-ip-a", r_sh.json()
        ok("assets:write PATCH (ID/serial/hostname/external_id, allow-list, ETag/If-Match, no DELETE, no cross-tenant MAC leak)")

        # 6. findings:write (bulk push, scanner tag, cross-org 403, PATCH Fixed/Reopened only, no disposition/verdicts)
        bulk_body = {
            "source": "tenable",
            "items": [
                {"asset_id": aA, "ref": "PLUGIN-9001", "title": "OpenSSL vuln", "severity": "Critical", "cve": "CVE-2026-0001", "port": "443", "evidence": "enable secret LeakSecret123"},
                {"asset_id": aA, "ref": "PLUGIN-9002", "title": "Weak SSH MAC", "severity": "Medium", "port": "22"},
            ],
        }
        assert api.post("/api/v1/findings", json=bulk_body, headers=H(tA_read, **{"Idempotency-Key": "fn-noscope-1"})).status_code == 403
        r_fn_other = api.post("/api/v1/findings", json={"source": "tenable", "items": [{"asset_id": aB, "ref": "1", "title": "x", "severity": "Low"}]}, headers=H(tA1, **{"Idempotency-Key": "fn-wrongorg-1"}))
        r_fn_missing = api.post("/api/v1/findings", json={"source": "tenable", "items": [{"asset_id": 999999999, "ref": "1", "title": "x", "severity": "Low"}]}, headers=H(tA1, **{"Idempotency-Key": "fn-missing-1"}))
        assert r_fn_other.status_code == 422 and err_code(r_fn_other) == "asset_not_found", r_fn_other.text
        assert r_fn_missing.status_code == 422 and err_code(r_fn_missing) == "asset_not_found", r_fn_missing.text
        rf1 = api.post("/api/v1/findings", json=bulk_body, headers=H(tA1, **{"Idempotency-Key": "fn-bulk-0001"}))
        assert rf1.status_code == 201 and rf1.json()["created"] == 2 and len(rf1.json()["ids"]) == 2
        fid1 = rf1.json()["ids"][0]
        # Secret masked in evidence
        ev_f = ten.q_raw("SELECT evidence FROM findings WHERE id=?", (fid1,))[0]["evidence"]
        assert "LeakSecret123" not in (ev_f or "")
        # Idempotent replay + cross-key 409
        rf2 = api.post("/api/v1/findings", json=bulk_body, headers=H(tA1, **{"Idempotency-Key": "fn-bulk-0001"}))
        assert rf2.status_code == 201 and rf2.headers["idempotent-replayed"] == "true"
        rf3 = api.post("/api/v1/findings", json=bulk_body, headers=H(tA2, **{"Idempotency-Key": "fn-bulk-0001"}))
        assert rf3.status_code == 409 and err_code(rf3) == "idempotency_key_conflict"

        et_f1 = api.get(f"/api/v1/findings/{fid1}", headers=H(tA1)).headers["etag"]
        assert api.patch(f"/api/v1/findings/{fid1}", json={"status": "Fixed"}, headers=H(tA1)).status_code == 428
        assert api.patch(f"/api/v1/findings/{fid1}", json={"status": "Fixed"}, headers=H(tA1, **{"If-Match": '"22222222222222222222222222222222"'})).status_code == 412
        # Compliance verdict/disposition cannot be written
        assert api.patch(f"/api/v1/findings/{fid1}", json={"status": "Fixed", "disposition": "Accepted"}, headers=H(tA1, **{"If-Match": et_f1})).status_code == 422
        assert api.patch(f"/api/v1/findings/{fid1}", json={"status": "Accepted"}, headers=H(tA1, **{"If-Match": et_f1})).status_code == 422

        rfp1 = api.patch(f"/api/v1/findings/{fid1}", json={"status": "Fixed", "note": "patched openssl"}, headers=H(tA1, **{"If-Match": et_f1}))
        assert rfp1.status_code == 200 and rfp1.json()["status"] == "Fixed"
        et_f2 = rfp1.headers["etag"]; assert et_f2 != et_f1
        rfp2 = api.patch(f"/api/v1/findings/{fid1}", json={"status": "Reopened"}, headers=H(tA1, **{"If-Match": et_f2}))
        assert rfp2.status_code == 200 and rfp2.json()["status"] == "Open"
        assert api.delete(f"/api/v1/findings/{fid1}", headers=H(tA1)).status_code in (404, 405)
        ok("findings:write bulk POST + PATCH (Fixed/Reopened only, no verdicts, ETag/If-Match, no DELETE)")

        # 7. Trigger approval.* and evidence.expired outbound webhooks
        # Create a change with 2 approval steps and approve/reject via UI
        cid_ap = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout,start,end,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    ("Approval hook test", "desc", "Normal", "Low", "ops", "Pending Approval", "rollback", "2099-01-01 01:00", "2099-01-01 02:00", A))
        ex("INSERT INTO change_approvals(change_id,step,group_name,decision) VALUES(?,?,?,?)", (cid_ap, 1, "Network", "Pending"))
        ex("INSERT INTO change_approvals(change_id,step,group_name,decision) VALUES(?,?,?,?)", (cid_ap, 2, "ISSO", "Pending"))
        csrf_c = csrf_p
        cp.post(f"/changes/{cid_ap}/decide", data={"csrf_token": csrf_c, "decision": "Approved", "comment": "ok", "password": "Passw0rd!12345"}, follow_redirects=False)
        ex("INSERT INTO users(username,pw_hash,groups,name) VALUES(?,?,?,?)", ("isso2", hashpw("Passw0rd!12345"), "ISSO", "ISSO Two"))
        ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (A, "isso2", "isso"))
        ci = login("isso2", "Passw0rd!12345")
        pg_i = ci.get(f"/changes/{cid_ap}").text
        m_i = re.search(r'name="csrf-token" content="([^"]+)"', pg_i) or re.search(r'name="csrf_token" value="([^"]+)"', pg_i)
        csrf_i = m_i.group(1)
        ci.post(f"/changes/{cid_ap}/decide", data={"csrf_token": csrf_i, "decision": "Rejected", "comment": "nope", "password": "Passw0rd!12345"}, follow_redirects=False)

        # Trigger evidence.expired via expire_signoffs()
        ex("INSERT INTO linux_evid_results(asset_id,plan_id,rule,title,severity,ts,signoff_by,signoff_verdict,signoff_ts,signoff_expires,signoff_state) "
           "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           (aA, "stig-test", "V-999999", "Test ctrl", "high", now(), "platadmin", "Pass", "2020-01-01", "2020-02-01", "signed"))
        assert evidence.expire_signoffs() >= 1

        # Wait for all expected outbound webhook events on Org A's receiver
        expected_events = [
            "ticket.closed", "ticket.reopened", "ticket.note_added",
            "change.created", "change.completed", "change.evidence_added",
            "finding.created", "finding.fixed", "finding.reopened",
            "approval.approved", "approval.requested", "approval.rejected",
            "evidence.expired",
        ]
        wait_events("/a", expected_events, timeout=6.0)
        a_recs = [r for r in RECEIVED if r["path"] == "/a"]
        for r in a_recs:
            verify_sig(secA, r["sig"], r["body"])
            assert r["json"]["org_id"] == A
        b_recs = [r for r in RECEIVED if r["path"] == "/b"]
        assert not b_recs, f"Tenant leak! Org B received events: {[r['event'] for r in b_recs]}"
        ok(f"outbound webhooks delivered with valid HMAC-SHA256 signatures and strict tenant isolation ({len(expected_events)} event types)")

        # 8. Audit rows store org_id + token_id, and forbidden surfaces have zero write routes
        tok_id = apiq._hash(tA1)[:12]
        aud_rows = ten.q_raw("SELECT org_id, token_id, action FROM audit WHERE token_id=?", (tok_id,))
        assert len(aud_rows) >= 6 and all(r["org_id"] == A and r["token_id"] == tok_id for r in aud_rows)
        ALLOWED_COMPLIANCE_WRITES = {
            ("PATCH", "/api/v1/compliance/crosswalks/{key}"),
            ("POST", "/api/v1/compliance/audit-windows/{wid}/pbc"),
        }
        for (m, p) in S.PUBLIC:
            if m in ("POST", "PATCH", "PUT", "DELETE"):
                assert m != "DELETE", f"DELETE route found: {p}"
                if (m, p) in ALLOWED_COMPLIANCE_WRITES:
                    continue
                for forbidden in ("/finance", "/users", "/settings", "/approvals", "/esign", "/compliance", "/roles"):
                    assert not p.startswith("/api/v1" + forbidden), f"Forbidden write route: {m} {p}"
        ok("audit rows record org_id + token_id; zero DELETE routes and zero writes on verdicts/approvals/settings/finance/users")

        # 9. Per-token write rate limit
        apiq.reset_limits()
        os.environ["MMIT_API_WRITE_RATE_PER_MIN"] = "5"
        apiq.bust_cfg()
        try:
            et_cur = api.get(f"/api/v1/tickets/{tkA}", headers=H(tA1)).headers["etag"]
            codes = []
            for i in range(6):
                r = api.patch(f"/api/v1/tickets/{tkA}", json={"priority": "P2" if i % 2 == 0 else "P3"}, headers=H(tA1, **{"If-Match": et_cur}))
                codes.append(r.status_code)
                if r.status_code == 200:
                    et_cur = r.headers["etag"]
            assert codes[:5] == [200] * 5 and codes[5] == 429, codes
        finally:
            os.environ.pop("MMIT_API_WRITE_RATE_PER_MIN", None)
            apiq.bust_cfg()
            apiq.reset_limits()
        ok("per-token write rate limit returns 429 when exceeded")

        # 10. Rate limit also enforced on POST /api/v1/tickets and POST /api/v1/assets (Finding 1)
        apiq.reset_limits()
        os.environ["MMIT_API_WRITE_RATE_PER_MIN"] = "5"
        apiq.bust_cfg()
        try:
            tk_codes = []
            for i in range(6):
                r = api.post("/api/v1/tickets", json={"title": f"RL ticket {i}"}, headers=H(tA2, **{"Idempotency-Key": f"rl-tk-000{i}"}))
                tk_codes.append(r.status_code)
            assert tk_codes[:5] == [201] * 5 and tk_codes[5] == 429, tk_codes
            apiq.reset_limits()
            as_codes = []
            for i in range(6):
                r = api.post("/api/v1/assets", json={"name": f"rl-asset-{i}"}, headers=H(tA2, **{"Idempotency-Key": f"rl-as-000{i}"}))
                as_codes.append(r.status_code)
            assert as_codes[:5] == [201] * 5 and as_codes[5] == 429, as_codes
        finally:
            os.environ.pop("MMIT_API_WRITE_RATE_PER_MIN", None)
            apiq.bust_cfg()
            apiq.reset_limits()
        ok("POST /api/v1/tickets and POST /api/v1/assets enforce write rate limit (429)")

        # 11. Outbound webhook SSRF protection, HTTPS-only, and follow_redirects=False (Finding 2)
        # 11a. Redirects are never followed (even in test loopback mode)
        redir_hid = ex("INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(?,?,?,?,1,?,?)",
                       (A, f"http://127.0.0.1:{hook_port}/redir", cloud.enc({"s": secA}), "*", "test", now()))
        redir_hook = ten.q_raw("SELECT * FROM webhooks WHERE id=?", (redir_hid,))[0]
        before_redir = len([r for r in RECEIVED if r["path"] == "/redir-target"])
        # Patch time.sleep briefly so the 302 retry loop completes fast
        _orig_sleep = ten.time.sleep
        ten.time.sleep = lambda _s: None
        try:
            ten._deliver(redir_hook, "test.redir", b'{"event":"test.redir"}')
        finally:
            ten.time.sleep = _orig_sleep
        after_redir = len([r for r in RECEIVED if r["path"] == "/redir-target"])
        assert after_redir == before_redir, "Webhook followed 302 redirect!"
        redir_deliv = ten.q_raw("SELECT status, code FROM webhook_deliveries WHERE hook_id=? ORDER BY id DESC LIMIT 1", (redir_hid,))[0]
        assert redir_deliv["status"] == "failed" and redir_deliv["code"] == 302, redir_deliv

        # 11b. Default production mode (MMIT_WEBHOOK_ALLOW_TEST_HTTP unset) blocks http:// and loopback/link-local/RFC1918
        os.environ.pop("MMIT_WEBHOOK_ALLOW_TEST_HTTP", None)
        try:
            pg_orgs = cp.get("/orgs")
            csrf_o = re.search(r'name="csrf_token" value="([^"]+)"', pg_orgs.text).group(1)
            wh_before = ten.q_raw("SELECT COUNT(*) n FROM webhooks")[0]["n"]
            bad_urls = [
                "http://127.0.0.1:9999/steal",
                "http://169.254.169.254/latest/meta-data/",
                "https://10.0.0.1/hook",
                "https://169.254.169.254/latest/meta-data/",
                "https://127.0.0.1/hook",
                "http://example.com/hook",
            ]
            for bu in bad_urls:
                r_bad = cp.post("/orgs/webhooks/new", data={"csrf_token": csrf_o, "org_id": str(A), "url": bu, "events": "*"}, follow_redirects=False)
                assert r_bad.status_code == 303, (bu, r_bad.status_code)
            assert ten.q_raw("SELECT COUNT(*) n FROM webhooks")[0]["n"] == wh_before, "SSRF webhook URL was saved!"

            # Delivery-time SSRF guard blocks even pre-existing DB rows
            rec_before = len(RECEIVED)
            for bu in (f"http://127.0.0.1:{hook_port}/a", "http://169.254.169.254/latest/meta-data/", "https://10.0.0.1/hook"):
                bhid = ex("INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(?,?,?,?,1,?,?)",
                          (A, bu, cloud.enc({"s": secA}), "*", "test", now()))
                bhook = ten.q_raw("SELECT * FROM webhooks WHERE id=?", (bhid,))[0]
                ten._deliver(bhook, "test.ssrf", b'{"event":"test.ssrf"}')
                drow = ten.q_raw("SELECT status, code, attempts FROM webhook_deliveries WHERE hook_id=? ORDER BY id DESC LIMIT 1", (bhid,))[0]
                assert drow["status"] == "blocked" and drow["attempts"] == 0, (bu, drow)
            assert len(RECEIVED) == rec_before, "Blocked loopback webhook still delivered!"
        finally:
            os.environ["MMIT_WEBHOOK_ALLOW_TEST_HTTP"] = "1"
        ok("outbound webhooks enforce https://, block SSRF on registration + delivery, and disable redirects")

        # 11c. DNS-rebinding protection: delivery connects to the IP validated by the SSRF check
        # (pinned IP URL + original Host header + TLS sni_hostname), never re-resolving the hostname.
        import socket, traceback, httpx
        import httpcore._backends.sync as _hcb
        RB_HOST = "rebind.example.test"
        rb_dns, rb_conn, rb_sni = [], [], []
        _real_gai = socket.getaddrinfo
        def _rb_gai(host, port, *a, **k):
            h = host.decode() if isinstance(host, bytes) else host
            if h == RB_HOST:
                frames = "".join(traceback.format_stack())
                from_client = ("httpcore" in frames) or ("httpx" in frames)
                rb_dns.append("client" if from_client else "validate")
                # Simulated rebind: validation sees a public IP, any later client-side lookup sees loopback
                ip = "127.0.0.1" if from_client else "8.8.8.8"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]
            return _real_gai(host, port, *a, **k)
        _real_send = httpx.Client.send
        def _rb_send(self, request, *a, **k):
            rb_sni.append((str(request.url), {kk.lower(): vv for kk, vv in request.headers.items()}, dict(request.extensions or {}), k.get("follow_redirects", self.follow_redirects)))
            return _real_send(self, request, *a, **k)
        _real_ctcp = _hcb.SyncBackend.connect_tcp
        def _rb_ctcp(self, host, port, *a, **k):
            rb_conn.append((host, port))
            if host in ("127.0.0.1", "::1"):
                return _real_ctcp(self, host, port, *a, **k)
            raise httpx.ConnectError("test: pinned connect recorded")
        rb_hid = ex("INSERT INTO webhooks(org_id,url,secret_enc,events,active,created_by,ts) VALUES(?,?,?,?,1,?,?)",
                    (A, f"https://{RB_HOST}:8443/hook?x=1", cloud.enc({"s": secA}), "*", "test", now()))
        rb_hook = ten.q_raw("SELECT * FROM webhooks WHERE id=?", (rb_hid,))[0]
        os.environ.pop("MMIT_WEBHOOK_ALLOW_TEST_HTTP", None)
        _orig_sleep = ten.time.sleep
        ten.time.sleep = lambda _s: None
        socket.getaddrinfo = _rb_gai
        httpx.Client.send = _rb_send
        _hcb.SyncBackend.connect_tcp = _rb_ctcp
        rec_before = len(RECEIVED)
        try:
            ten._deliver(rb_hook, "test.rebind", b'{"event":"test.rebind"}')
        finally:
            socket.getaddrinfo = _real_gai
            httpx.Client.send = _real_send
            _hcb.SyncBackend.connect_tcp = _real_ctcp
            ten.time.sleep = _orig_sleep
            os.environ["MMIT_WEBHOOK_ALLOW_TEST_HTTP"] = "1"
        assert rb_sni, "no outbound webhook request was attempted"
        for purl, phdr, pext, predir in rb_sni:
            assert purl == "https://8.8.8.8:8443/hook?x=1", ("webhook not pinned to validated IP", purl)
            assert phdr.get("host") == f"{RB_HOST}:8443", ("original Host header not preserved", phdr)
            assert pext.get("sni_hostname") == RB_HOST and isinstance(pext.get("sni_hostname"), str), ("SNI hostname missing", pext)
            assert predir is False, "follow_redirects must stay False"
        assert "client" not in rb_dns, ("hostname was resolved again by the HTTP client", rb_dns)
        assert rb_conn and all(h == "8.8.8.8" for h, _ in rb_conn), ("connection not pinned to validated IP", rb_conn)
        assert len(RECEIVED) == rec_before, "rebound webhook reached the loopback receiver!"
        rb_deliv = ten.q_raw("SELECT status FROM webhook_deliveries WHERE hook_id=? ORDER BY id DESC LIMIT 1", (rb_hid,))[0]
        assert rb_deliv["status"] == "failed", rb_deliv
        # IPv6 pinning brackets the address; default ports are omitted from Host; http has no SNI
        assert ten._pinned_webhook_request("https://hooks.example.test/p?q=2", "2001:db8::1") == ("https://[2001:db8::1]/p?q=2", {"Host": "hooks.example.test"}, {"sni_hostname": "hooks.example.test"})
        assert ten._pinned_webhook_request(f"http://127.0.0.1:{hook_port}/a", "127.0.0.1")[1] == {"Host": f"127.0.0.1:{hook_port}"}
        ok("outbound webhooks pin delivery to the validated IP (DNS-rebinding safe) with original Host + SNI")

        # 11d. Real TLS: pinned HTTPS to an IP verifies the certificate against the original hostname (SNI)
        import ssl, subprocess
        tls_dir = tempfile.mkdtemp(prefix="mmit-b15tls-", dir=os.environ.get("TMPDIR") or None)
        try:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                            "-keyout", os.path.join(tls_dir, "k.pem"), "-out", os.path.join(tls_dir, "c.pem"),
                            "-subj", "/CN=hooks.example.test", "-addext", "subjectAltName=DNS:hooks.example.test"],
                           check=True, capture_output=True)
            tls_seen = []
            def _tls_post(u, h, e, ca):
                with httpx.Client(timeout=5, verify=ca, follow_redirects=False) as c:
                    return c.send(c.build_request("POST", u, content=b"{}", headers=h, extensions=e))
            class _TLSHook(BaseHTTPRequestHandler):
                def do_POST(self):
                    n = int(self.headers.get("Content-Length", "0"))
                    tls_seen.append({"host": self.headers.get("Host"), "sni": getattr(self.connection, "_sni", None), "body": self.rfile.read(n)})
                    self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
                def log_message(self, *a):
                    pass
            tsrv = HTTPServer(("127.0.0.1", 0), _TLSHook)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.load_cert_chain(os.path.join(tls_dir, "c.pem"), os.path.join(tls_dir, "k.pem"))
            sctx.sni_callback = lambda sock, name, ctx: setattr(sock, "_sni", name)
            tsrv.socket = sctx.wrap_socket(tsrv.socket, server_side=True)
            tport = tsrv.server_address[1]
            threading.Thread(target=tsrv.serve_forever, daemon=True).start()
            try:
                ca = os.path.join(tls_dir, "c.pem")
                # correct hostname in SNI -> cert verifies, Host header is the original hostname
                ip_url, hh, ext = ten._pinned_webhook_request(f"https://hooks.example.test:{tport}/tls", "127.0.0.1")
                rr = _tls_post(ip_url, hh, ext, ca)
                assert rr.status_code == 200 and tls_seen[-1]["host"] == f"hooks.example.test:{tport}" and tls_seen[-1]["sni"] == "hooks.example.test", tls_seen
                # without sni_hostname the cert is checked against the IP and must fail (proves SNI drives verification)
                try:
                    _tls_post(ip_url, hh, None, ca)
                    raise AssertionError("TLS accepted IP without hostname verification")
                except httpx.ConnectError:
                    pass
                # wrong hostname in SNI must fail verification
                try:
                    _tls_post(ip_url, hh, {"sni_hostname": "other.example.test"}, ca)
                    raise AssertionError("TLS accepted mismatched hostname")
                except httpx.ConnectError:
                    pass
            finally:
                tsrv.shutdown()
        finally:
            import shutil as _sh
            _sh.rmtree(tls_dir, ignore_errors=True)
        ok("pinned HTTPS delivery verifies the TLS certificate against the original hostname via sni_hostname")

    print("ALL B-15 TARGETED WRITE API TESTS PASS")
finally:
    srv.shutdown()
    import shutil
    shutil.rmtree(TMP, ignore_errors=True)
