"""B-68: one SQLite connection per HTTP request, and a password-policy cache that never serves a stale policy.
Checks: connects per request drop to a handful, 'with conn()' blocks keep their own commit/rollback (nested blocks use savepoints),
code outside a request still opens its own connection, a saved policy / profile / direct database change is seen by the next lookup,
security behaviour on sign-in is unchanged (wrong password 401, CSRF, lockout, audit). Script style, own temp DB, synthetic data only
(TEST-NET addresses 192.0.2.x)."""
import os, sys, tempfile, re, sqlite3, threading, collections
D = tempfile.mkdtemp(prefix="mmit-b68-unit-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D; os.environ["MMIT_SEED_DEMO"] = "1"; os.environ["MMIT_TEST_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app import db
from app.db import ex, q
from app.p4 import pwpolicy as pp
def ok(m): print("PASS", m)

_orig = sqlite3.connect
import traceback
N = {"n": 0, "bg": 0}; ON = [False]
_orig_open = db._open
def counted_open():
    if ON[0]:
        s = " ".join(f.name for f in traceback.extract_stack())
        if any(x in s for x in ("loop", "tick", "sweep", "evaluate_all", "_deliver")): N["bg"] += 1
        else: N["n"] += 1
    return _orig_open()
db._open = counted_open

def connects(fn):
    N["n"] = 0; ON[0] = True
    try: r = fn()
    finally: ON[0] = False
    return r, N["n"]

def csrf(c, path="/login"):
    m = re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).text)
    return m.group(1) if m else ""

with TestClient(app) as c:
    pw = re.search(r"password: (\S+)", open(D + "/initial_admin_password.txt").read()).group(1)
    # --- connects per request
    for _ in range(2): c.get("/login")
    r, n = connects(lambda: c.get("/login")); assert r.status_code == 200
    assert n <= 2, n; ok(f"GET /login opens {n} connection(s) (was ~13 on one request thread)")
    def post(p, user="admin"):
        c.cookies.clear(); t = csrf(c)
        return c.post("/login", data={"username": user, "password": p, "csrf_token": t}, follow_redirects=False)
    r, n = connects(lambda: post(pw)); assert r.status_code == 303, r.status_code
    assert n <= 3, n; ok(f"POST /login (correct password) opens {n} connection(s) (was ~59)")
    r, n = connects(lambda: c.get("/", follow_redirects=True))
    assert n <= 2, n; ok(f"GET / signed in opens {n} connection(s) (was ~12)")

    # --- outside a request: each conn() is its own connection, closed after its block (unchanged behaviour)
    def outside():
        with db.conn() as a: a.execute("SELECT 1")
        with db.conn() as b: b.execute("SELECT 1")
    _, n = connects(outside); assert n == 2, n; ok("outside a request, every conn() still opens and closes its own connection")

    # --- transaction semantics on the shared connection
    ex("CREATE TABLE IF NOT EXISTS b68_t(v TEXT)"); ex("DELETE FROM b68_t")
    tok = db.request_begin()
    try:
        try:
            with db.conn() as a:
                a.execute("INSERT INTO b68_t VALUES('rolled-back')"); raise ValueError("boom")
        except ValueError: pass
        assert q("SELECT COUNT(*) n FROM b68_t", one=True)["n"] == 0; ok("an exception inside a block rolls that block back")
        with db.conn() as a:
            a.execute("INSERT INTO b68_t VALUES('outer')")
            try:
                with db.conn() as b:
                    b.execute("INSERT INTO b68_t VALUES('inner-failed')"); raise KeyError("inner")
            except KeyError: pass
            with db.conn() as b:
                b.execute("INSERT INTO b68_t VALUES('inner-ok')")
                assert b.execute("SELECT COUNT(*) FROM b68_t").fetchone()[0] == 2   # sees the outer block's uncommitted row, like a nested call would
        vals = sorted(r["v"] for r in q("SELECT v FROM b68_t"))
        assert vals == ["inner-ok", "outer"], vals; ok("nested blocks: a failed inner block rolls back only itself; a successful one commits with the outer block")
        try:
            with db.conn() as a:
                a.execute("INSERT INTO b68_t VALUES('outer-failed')")
                with db.conn() as b: b.execute("INSERT INTO b68_t VALUES('inner-of-failed')")
                raise RuntimeError("outer")
        except RuntimeError: pass
        assert q("SELECT COUNT(*) n FROM b68_t", one=True)["n"] == 2; ok("a failed outer block rolls back its nested block too")
        # another thread working on the same request keeps its own connection (never shares a transaction with this thread)
        import contextvars
        ids = []; plain = []
        def other():
            with db.conn() as x: ids.append(x._c)
        def plain_thread():
            x = db.conn(); plain.append(type(x).__name__); x.close()
        t = threading.Thread(target=contextvars.copy_context().run, args=(other,)); t.start(); t.join()
        t = threading.Thread(target=plain_thread); t.start(); t.join()   # a thread without the request context
        mine = db._thread_state().c
        assert ids and ids[0] is not mine, ids; ok("another thread of the same request keeps its own connection")
        assert plain == ["_Conn"], plain; ok("a thread without the request context opens and closes its own connection")
        req = db._REQ.get()
        # the request's own writes are committed and visible to other connections
        with db.conn() as a: a.execute("INSERT INTO b68_t VALUES('committed')")
        raw = _orig(db.DB_PATH)
        assert raw.execute("SELECT COUNT(*) FROM b68_t WHERE v='committed'").fetchone()[0] == 1; raw.close()
        ok("a block's writes are committed when the block ends (visible to other connections)")
    finally:
        db.request_end(tok)
    assert all(True for _ in [0])
    kept = [st.c for st in req.by_thread.values()]
    assert req.closed and not kept; ok("every kept connection is closed when the request ends")

    # --- password policy cache invalidation
    def setlen(v, direct=False):
        if direct:
            x = _orig(db.DB_PATH); x.execute("INSERT INTO settings(k,v) VALUES('pw_min_length',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(v),)); x.commit(); x.close()
        else:
            ex("INSERT INTO settings(k,v) VALUES('pw_min_length',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(v),))
    setlen(12); assert pp.policy()["length"][0] == 12
    pp.policy(); pp.policy()
    setlen(15); assert pp.policy()["length"][0] == 15; ok("a policy saved through the app is used by the next lookup")
    setlen(17, direct=True); assert pp.policy()["length"][0] == 17; ok("a policy changed by another connection (CLI / other worker) is used by the next lookup")
    tok = db.request_begin()
    try:
        assert pp.policy()["length"][0] == 17
        setlen(19); assert pp.policy()["length"][0] == 19; ok("inside a request, a saved policy is used by the next lookup in that request")
        with db.conn() as a:
            a.execute("UPDATE settings SET v='21' WHERE k='pw_min_length'")
            assert pp.policy()["length"][0] == 21, pp.policy()["length"]
        ok("a lookup inside a block that has written but not committed sees that block's own value")
    finally:
        db.request_end(tok)
    assert pp.policy()["length"][0] == 21
    # admin page save takes effect at once
    c.cookies.clear(); post(pw)
    g = c.get("/settings/password-policy"); assert g.status_code == 200, g.status_code
    t = csrf(c, "/settings/password-policy")
    r = c.post("/settings/password-policy", data={"pw_min_length": "16", "pw_min_length_mfa": "0", "pw_composition": "letter_digit", "pw_history": "0", "pw_max_age_days": "0", "pw_blocklist": "on", "csrf_token": t}, follow_redirects=False)
    assert pp.policy()["length"][0] == 16, pp.policy()["length"]; ok("saving Settings > Password policy takes effect immediately")
    # cached result equals the uncomputed result
    cached = pp.policy(); fresh = pp._policy_compute((), None, None)
    assert cached == fresh; ok("cached policy equals a freshly computed policy")
    osets = {"pw_min_length": "30"}
    assert pp.policy((), osets=osets)["length"][0] == 30; ok("explicit overlays (preview) are never served from the cache")

    # --- sign-in security unchanged
    r = post("wrong-password-1"); assert r.status_code == 401, r.status_code; ok("wrong password still answers 401")
    c.cookies.clear()
    r = c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403, r.status_code; ok("cross-site POST /login without a CSRF token is still refused (403)")
    assert q("SELECT 1 FROM audit WHERE action='login'", one=True); ok("successful sign-in is still audited")
    for i in range(6):
        r = post(f"wrong-{i}", user="b68_lockme")
    assert r.status_code == 429, r.status_code; ok("repeated failures still lock the address+account pair (429)")
print("ALL B-68 CHECKS PASSED")
