"""Audit records v2 (backlog B-04): who/what/when/where/outcome/object on every row, hash chain v2 with old rows still verifying,
filtered RBAC/tenancy-respecting export (CSV and XLSX, formula-guarded), forwarding (CEF / RFC 5424 over UDP and TCP), and audit-storage
failure handling (spool, replay, alert). Script style (own temp DB), no network beyond loopback."""
import os, sys, tempfile, re, io, csv, json, socket, threading, sqlite3
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now, conn
from app import auditrec
from app.p4 import auditlog, auditfwd
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

# ---- classification (pure)
c = auditrec.classify
assert c("login")[0] == "auth" and c("login")[1] == "success"
assert c("sign-in failed reason=bad_credentials")[:2] == ("auth", "failure")
assert c("config backup connection asset #12 edited")[0] == "config" and c("config backup connection asset #12 edited")[2] == "asset:12"
assert c("Audit log exported as CSV (4 rows)")[0] == "export"
assert c("Auditor account bob created (read-only)")[2] == "account:bob" or c("Auditor account bob created (read-only)")[2].endswith(":bob")
assert c("something odd happened")[0] == "data" and c("PAM: checkout #3 expired", "system")[0] in auditrec.EVENT_TYPES
assert list(auditrec.EVENT_TYPES) == sorted(auditrec.EVENT_TYPES) and list(auditrec.OUTCOMES) == sorted(auditrec.OUTCOMES)
ok("classification: type, outcome, target; lists alphabetical")

def csrf(cl):
    return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/audit").text).group(1)
def login(cl, un, pw=PW):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    return cl.post("/login", data={"username": un, "password": pw, **({"csrf_token": m.group(1)} if m else {})})

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as anon:
    for un, g, pa in (("padm", "Admin", 1), ("ta", "ISSO", 0), ("tb", "ISSO", 0), ("net", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("ta", O["A"], "tenant_admin"))
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("tb", O["B"], "tenant_admin"))

    # ---- migration: legacy v1 rows keep verifying next to v2 rows
    cols = {r[1] for r in sqlite3.connect(D + "/t.db").execute("PRAGMA table_info(audit)")}
    assert {"event_type", "outcome", "src_ip", "session_hash", "target", "chain_v"} <= cols; ok("migration added the v2 columns")
    with conn() as cx:
        for i in range(3): cx.execute("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "legacy", f"old action {i}"))
        prev = auditlog.GENESIS
        for r in cx.execute("SELECT id, ts, who, action FROM audit WHERE hash IS NULL ORDER BY id").fetchall():
            h = auditlog.row_hash(prev, dict(r), 1); cx.execute("UPDATE audit SET prev_hash=?, hash=? WHERE id=?", (prev, h, r["id"])); prev = h
    nlegacy = q("SELECT COUNT(*) n FROM audit WHERE hash IS NOT NULL", one=True)["n"]
    auditlog.migrate(); auditlog.migrate(); ok("migration is idempotent")
    v = auditlog.verify(); assert v["ok"] and v["rows_v1"] == nlegacy and v["rows_v2"] == 0, v; ok("legacy rows verify as v1 before any v2 row exists")

    # ---- context captured from the request
    assert login(plat, "padm").status_code in (200, 303)
    login(anon, "padm", "wrong-password-1"); login(anon, "nosuch", "x")
    plat.get("/logout", follow_redirects=False)
    login(plat, "padm"); login(ta, "ta"); login(tb, "tb"); login(anon, "net")
    auditlog.seal()
    rows = q("SELECT * FROM audit ORDER BY id")
    lg = [r for r in rows if r["who"] == "padm" and r["action"] == "login"][0]
    assert lg["event_type"] == "auth" and lg["outcome"] == "success" and lg["src_ip"] == "testclient" and re.fullmatch(r"[0-9a-f]{16}", lg["session_hash"] or ""), lg
    bad = [r for r in rows if r["action"].startswith("sign-in failed")]
    assert len(bad) == 2 and all(r["outcome"] == "failure" and r["event_type"] == "auth" and r["src_ip"] == "testclient" for r in bad), bad; ok("sign-in success and failures audited with type, outcome, source and session")
    assert any(r["action"].startswith("logout") and r["who"] == "padm" for r in rows); ok("logout audited")
    assert "sid" not in json.dumps([lg]) and lg["session_hash"] != plat.cookies.get("session"); ok("session id itself is never stored")
    v = auditlog.verify(); assert v["ok"] and v["rows_v1"] == nlegacy and v["rows_v2"] > 5 and v["pending"] == 0, v; ok("v1 and v2 rows verify together")
    assert q("SELECT v FROM settings WHERE k='audit_chain_v2_from'", one=True)["v"].isdigit(); ok("v2 marker stored")

    # ---- tamper detection on every v2 field, and downgrade
    victim = q("SELECT id FROM audit WHERE chain_v=2 ORDER BY id LIMIT 1 OFFSET 2", one=True)["id"]
    raw = sqlite3.connect(D + "/t.db", timeout=20)
    for trg in ("trg_audit_no_edit", "trg_audit_seal_once"): raw.execute(f"DROP TRIGGER IF EXISTS {trg}")
    for col, val in (("outcome", "failure"), ("src_ip", "203.0.113.9"), ("target", "asset:999"), ("event_type", "admin"), ("session_hash", "0" * 16), ("who", "mallory")):
        old = raw.execute(f"SELECT {col} FROM audit WHERE id=?", (victim,)).fetchone()[0]
        raw.execute(f"UPDATE audit SET {col}=? WHERE id=?", (val if val != old else "zzz", victim)); raw.commit()
        v = auditlog.verify(); assert not v["ok"] and v["first_bad_row"] == victim, (col, v)
        raw.execute(f"UPDATE audit SET {col}=? WHERE id=?", (old, victim)); raw.commit()
        assert auditlog.verify()["ok"], col
    ok("editing outcome, source, target, type, session or who of a v2 row is detected")
    raw.execute("UPDATE audit SET chain_v=NULL WHERE id=?", (victim,)); raw.commit()
    v = auditlog.verify(); assert not v["ok"] and v["first_bad_row"] == victim; ok("passing a v2 row off as v1 is detected")
    raw.execute("UPDATE audit SET chain_v=2 WHERE id=?", (victim,)); raw.commit(); raw.close()
    auditlog.migrate(); assert auditlog.verify()["ok"]
    for sql in ("UPDATE audit SET outcome='success' WHERE id=%d" % victim, "UPDATE audit SET target='x' WHERE id=%d" % victim, "UPDATE audit SET chain_v=1 WHERE id=%d" % victim):
        cx = conn()
        try: cx.execute(sql); raise SystemExit("FAIL trigger let through " + sql)
        except sqlite3.DatabaseError as e: assert "sealed" in str(e) or "append-only" in str(e), e
        finally: cx.rollback(); cx.close()
    ok("triggers protect the new columns once a row is sealed (and migrate restores them)")

    # ---- filtered export: RBAC + tenancy + formula guard
    auditrec.record("ta", "ticket #7 updated by ta", target="ticket:7"); auditrec.record("tb", "=cmd|' /C calc'!A0 B-only action", event_type="data")
    auditrec.record("ta", "config push failed on asset #4", outcome="failure")
    auditlog.seal()
    def rws(cl, url):
        r = cl.get(url); assert r.status_code == 200, (url, r.status_code); return list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))
    allr = rws(plat, "/audit.csv"); assert {"event_type", "outcome", "src_ip", "target", "session_hash"} <= set(allr[0]); ok("CSV has the v2 columns (session only for a global admin)")
    a = rws(ta, "/audit.csv"); assert a and {r["who"] for r in a} <= {"ta"} and "session_hash" not in a[0], {r["who"] for r in a}; ok("tenant A export holds only entries by its own people, no session column")
    assert not any("B-only" in r["action"] for r in a) and any("B-only" in r["action"] for r in rws(tb, "/audit.csv")); ok("tenant B entries never reach tenant A")
    f = rws(plat, "/audit.csv?outcome=failure&event_type=config"); assert f and all(r["outcome"] == "failure" and r["event_type"] == "config" for r in f); ok("export honours outcome and type filters")
    f = rws(plat, "/audit.csv?target=ticket:7"); assert [r["target"] for r in f] == ["ticket:7"]; ok("export honours the object filter")
    f = rws(plat, "/audit.csv?src=testclient&event_type=auth"); assert f and all(r["src_ip"] == "testclient" for r in f); ok("export honours the source-address filter")
    f = rws(ta, "/audit.csv?who=tb"); assert f == []; ok("filter cannot widen a tenant's view")
    assert not any(r["action"].startswith("=") for r in rws(plat, "/audit.csv")) and any(r["action"].startswith("'=cmd") for r in rws(plat, "/audit.csv")); ok("CSV formula guard")
    from openpyxl import load_workbook
    r = tb.get("/audit.xlsx"); assert r.status_code == 200
    ws = load_workbook(io.BytesIO(r.content)).active
    cells = [x for row in ws.iter_rows() for x in row if isinstance(x.value, str) and "cmd|" in x.value]
    assert cells and all(x.data_type == "s" and x.value.startswith("'=") for x in cells); ok("XLSX formula guard, and tenant B can export its own entries")
    assert "ta" not in {row[2].value for row in ws.iter_rows(min_row=2)}; ok("XLSX is tenant-scoped")
    assert login(anon, "net") and anon.get("/audit.csv").status_code == 403 and anon.get("/audit.xlsx").status_code == 403; ok("non-ISSO/Auditor staff are refused")
    assert TestClient(app).get("/audit.csv", follow_redirects=False).status_code in (401, 303, 307); ok("signed-out request is refused")
    page = ta.get("/audit?event_type=config").text; assert "ticket #7" not in page and "tb" not in re.sub(r"<[^>]+>", " ", page).split(); ok("audit page applies the same filters and scope")
    assert ta.get("/api/audit").status_code == 403 and plat.get("/api/audit").status_code == 200; ok("/api/audit stays global-admin only")
    j = plat.get("/api/audit").json(); assert {"event_type", "outcome", "src_ip", "target"} <= set(j[0]); ok("/api/audit carries the new columns")

    # ---- forwarding settings: RBAC, CSRF, validation, audit
    tok = csrf(plat); form = dict(enabled="1", host="127.0.0.1", port="1", proto="udp", format="cef")
    assert plat.post("/audit/forwarding", data=form).status_code == 403; ok("forwarding change without CSRF token refused")
    assert ta.post("/audit/forwarding", data={**form, "csrf_token": csrf(ta)}).status_code == 403; ok("tenant admin cannot configure forwarding")
    assert "Audit storage and forwarding" not in ta.get("/audit").text and "Audit storage and forwarding" in plat.get("/audit").text; ok("forwarding card is global-admin only")
    assert plat.post("/audit/forwarding", data={**form, "host": "bad host!", "csrf_token": tok}).status_code == 400
    assert plat.post("/audit/forwarding", data={**form, "port": "99999", "csrf_token": tok}).status_code == 400
    assert plat.post("/audit/forwarding", data={**form, "proto": "ftp", "csrf_token": tok}).status_code == 400; ok("forwarding input validated")

    # ---- forwarding delivery
    def collector(kind):
        got, ready = [], threading.Event()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if kind == "tcp": s.listen(5)
        s.settimeout(3)
        def run():
            ready.set()
            try:
                if kind == "udp":
                    while True: got.append(s.recvfrom(9000)[0].decode())
                while True:
                    cn, _ = s.accept(); cn.settimeout(2); buf = b""
                    try:
                        while True:
                            d = cn.recv(9000)
                            if not d: break
                            buf += d
                    except Exception: pass
                    got.extend(buf.decode().splitlines()); cn.close()
            except Exception: pass
        threading.Thread(target=run, daemon=True).start(); ready.wait(); return s, port, got
    def save(**kw):
        d = {**form, **kw, "csrf_token": csrf(plat)}; r = plat.post("/audit/forwarding", data=d, follow_redirects=False); assert r.status_code in (200, 303), r.status_code
    auditlog.seal(); top = q("SELECT MAX(id) m FROM audit", one=True)["m"]
    ex("INSERT INTO settings(k,v) VALUES('audit_fwd_last_id',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(top - 3),))
    s, port, got = collector("tcp"); save(host="127.0.0.1", port=str(port), proto="tcp", format="rfc5424")
    n, err = auditfwd.forward_pending(); assert err == "" and n >= 3, (n, err)
    import time; time.sleep(0.5)
    assert len(got) >= 3 and all(re.match(r"^<\d+>1 \d{4}-\d\d-\d\dT[\d:+-]+ \S+ MMIT - \d+ \[mmit@32473 id=\"\d+\" who=", l) for l in got), got[:2]; ok("RFC 5424 over TCP: header, structured data, one line per row")
    assert auditfwd.config()["last_id"] == q("SELECT MAX(id) m FROM audit WHERE hash IS NOT NULL", one=True)["m"] and auditfwd.forward_pending()[0] == 0; ok("cursor advances; nothing is sent twice")
    s.close()
    ex("INSERT INTO settings(k,v) VALUES('audit_fwd_last_id',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(top - 2),))
    s, port, got = collector("udp"); save(host="127.0.0.1", port=str(port), proto="udp", format="cef")
    n, err = auditfwd.forward_pending(); time.sleep(0.5); assert err == "" and len(got) >= 2 and all(l.startswith("CEF:0|MMIT|MMIT|") for l in got), got
    assert any("suser=" in l and "cs3Label=chainHash" in l for l in got); ok("CEF over UDP")
    s.close()
    r = {"id": 5, "ts": now(), "who": "a|b=c", "action": "x=1 | y\\\n=2", "event_type": "data", "outcome": "failure", "src_ip": "203.0.113.5", "target": "t:1", "session_hash": "", "hash": "ab"}
    l = auditfwd.cef(r); assert "\n" not in l and "suser=a|b\\=c" in l and "src=203.0.113.5" in l and "|6|" in l and "x\\=1" in l, l
    l = auditfwd.rfc5424({**r, "who": 'a"]b'}); assert 'who="a\\"\\]b"' in l and l.startswith("<108>1 "), l; ok("CEF and RFC 5424 escaping, severity from outcome")
    # outage: cursor stays, status error, health problem, alert; recovery resends
    cur = auditfwd.config()["last_id"]; ex("INSERT INTO settings(k,v) VALUES('audit_fwd_last_id',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(cur - 2),))
    save(host="127.0.0.1", port="9", proto="tcp", format="cef")
    n, err = auditfwd.forward_pending(); assert n == 0 and err and auditfwd.config()["last_id"] == cur - 2, (n, err)
    h = auditfwd.health(); assert any("collector is not accepting" in p for p in h["problems"]) and h["fwd_lag"] >= 2; ok("collector outage: cursor held, error shown, health problem")
    auditfwd.tick(); assert q("SELECT COUNT(*) n FROM alerts WHERE kind='AUDIT_STORAGE'", one=True)["n"] >= 1; ok("AUDIT_STORAGE alert raised for a failing forwarder")
    s, port, got = collector("tcp"); save(host="127.0.0.1", port=str(port), proto="tcp", format="cef"); n, err = auditfwd.forward_pending(); time.sleep(0.5)
    assert err == "" and n >= 2 and not auditfwd.health()["problems"], (err, auditfwd.health()); ok("collector back: backlog delivered, health clears")
    s.close(); save(enabled="", host="")
    assert auditfwd.forward_pending() == (0, ""); ok("disabled forwarding sends nothing")
    assert "audit forwarding disabled" in " ".join(r["action"] for r in q("SELECT action FROM audit")); ok("forwarding changes are audited")

    # ---- storage failure: spool, alert, replay
    import app.db as dbm
    real = dbm.conn
    def boom(): raise sqlite3.OperationalError("database or disk is full")
    dbm.conn = boom
    try: res = auditrec.record("padm", "spooled while storage failed ticket #99"); 
    finally: dbm.conn = real
    assert res is False and auditrec.spool_depth() == 1 and auditrec.STATS["write_failures"] == 1; ok("failed audit write is spooled, counted, and does not raise")
    assert os.stat(D + "/" + auditrec.SPOOL_NAME).st_mode & 0o077 == 0; ok("spool file is private (0600)")
    assert any("refused audit writes" in p for p in auditfwd.health()["problems"]); auditfwd.tick()
    assert q("SELECT COUNT(*) n FROM alerts WHERE kind='AUDIT_STORAGE' AND message LIKE '%refused audit writes%'", one=True)["n"] == 1; ok("storage failure raises an AUDIT_STORAGE alert")
    assert auditrec.spool_depth() == 0 and q("SELECT target, outcome FROM audit WHERE action LIKE 'spooled while storage failed%'"), "tick replays the spool"; ok("spool replayed when storage recovers; row keeps its fields")
    assert not any("refused audit writes" in p for p in auditfwd.health()["problems"]); assert auditlog.verify()["ok"]; ok("health clears and chain still verifies after replay")
    low = type("U", (), {"free": 10 * 1024 * 1024, "total": 10**11, "used": 0})
    import shutil; real_du = shutil.disk_usage; shutil.disk_usage = lambda p: low
    try: assert any("free disk space" in p for p in auditfwd.health()["problems"])
    finally: shutil.disk_usage = real_du
    ok("low free disk reported")
print("ALL PASS")
