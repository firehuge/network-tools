"""On-call e2e: schedule + override, escalation policy, API trigger, email (SMTP stub) + SMS hook + webhook (mock HTTP), escalation, token ack, dedup,
P1 ticket auto-page and auto-resolve. Usage: tests/e2e_oncall.py BASE (MMIT_PWFILE, E2E_DB). Server's P4 tick must be short (ITOPS_P4_SECONDS=3)."""
import os, re, sys, time, json, sqlite3, socket, threading, datetime as dt, httpx
from http.server import BaseHTTPRequestHandler, HTTPServer
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row; tag = f"oc{int(time.time())}"
HTTP = []
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        HTTP.append((self.path, self.headers.get("Authorization"), self.rfile.read(int(self.headers["Content-Length"])).decode())); self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass
hs = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=hs.serve_forever, daemon=True).start(); HP = hs.server_port
MAIL = []
def smtp_srv(sock):
    while True:
        cn, _ = sock.accept(); threading.Thread(target=smtp_conn, args=(cn,), daemon=True).start()
def smtp_conn(cn):
        rf = cn.makefile("rb"); f = cn.makefile("wb"); f.readline = rf.readline; w = lambda s: (f.write(s.encode() + b"\r\n"), f.flush()); w("220 stub"); data = None; rcpt = []
        while True:
            raw = f.readline()
            if not raw: break
            l = raw.decode(errors="replace").rstrip("\r\n")
            cmd = l[:4].upper()
            if data is not None:
                if l == ".": MAIL.append((rcpt, "\n".join(data))); data = None; w("250 ok")
                else: data.append(l)
            elif cmd in ("EHLO", "HELO"): w("250 stub")
            elif cmd == "RCPT": rcpt.append(l); w("250 ok")
            elif cmd == "DATA": data = []; w("354 go")
            elif cmd == "QUIT": w("221 bye"); break
            else: w("250 ok")
        cn.close()
ss = socket.socket(); ss.bind(("127.0.0.1", 0)); ss.listen(5); threading.Thread(target=smtp_srv, args=(ss,), daemon=True).start()
saved = {r["k"]: r["v"] for r in db.execute("SELECT k,v FROM settings WHERE k IN ('smtp_host','smtp_port','smtp_tls','smtp_user','base_url')")}
for k, v in (("smtp_host", "127.0.0.1"), ("smtp_port", str(ss.getsockname()[1])), ("smtp_tls", ""), ("smtp_user", ""), ("base_url", B)):
    db.execute("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, v))
U = [f"{n}{tag}" for n in ("alice", "bob", "carol")]
for n in U: db.execute("INSERT INTO users(username,name,email,groups,source) VALUES(?,?,?,?,'local')", (n, n, f"{n}@example.test", f"Net{tag}"))
db.commit()
try:
    c.post("/oncall/settings", data={"sms_hook_url": f"http://127.0.0.1:{HP}/sms", "sms_hook_format": "json", "sms_hook_from": "+15550000000", "sms_hook_auth": "Bearer smskey-" + tag,
                                     "oncall_webhook_url": f"http://127.0.0.1:{HP}/hook", "oncall_page_p1": "1", "new_token": "1"})
    tok = db.execute("SELECT v FROM settings WHERE k='oncall_api_token'").fetchone()[0]; enc = db.execute("SELECT v FROM settings WHERE k='sms_hook_auth_enc'").fetchone()[0]
    assert "smskey" not in enc; ok("SMS hook auth stored encrypted")
    for n in U: db.execute("INSERT OR REPLACE INTO oncall_contacts(username,email,phone,channels) VALUES(?,?,?,?)", (n, f"{n}@example.test", "+1555" + str(U.index(n)) * 7, "email,sms"))
    db.commit()
    start = (dt.date.today() - dt.timedelta(days=14)).isoformat()  # 2 full weeks ago -> index 2 % 2 = alice (before handoff possibly bob) -> just check it's one of them
    c.post("/oncall/schedules", data={"name": f"Net {tag}", "group_name": f"Net{tag}", "rotation": "weekly", "handoff": "00:00", "start_date": start, "members": f"{U[0]},{U[1]}"})
    sid = db.execute("SELECT id FROM oncall_schedules WHERE name=?", (f"Net {tag}",)).fetchone()[0]
    r = c.get("/oncall"); assert f"now on call: <span class=\"pill green\">{U[0]}</span>" in r.text; ok("weekly rotation: alice on call (2 weeks after start)")
    s0 = (dt.datetime.now() - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M"); e0 = (dt.datetime.now() + dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M")
    c.post(f"/oncall/schedules/{sid}/override", data={"username": U[1], "start": s0, "end": e0, "note": "swap"})
    assert f"now on call: <span class=\"pill green\">{U[1]}</span>" in c.get("/oncall").text; ok("override: bob on call now")
    c.post("/oncall/policies", data={"name": f"Net policy {tag}", "group_name": f"Net{tag}", "repeat": "1", "t1": f"schedule:{sid}", "c1": ["email", "sms"], "d1": "0.05",
                                     "t2": f"user:{U[2]}", "c2": ["email"], "d2": "0.05"})
    assert c.post("/api/oncall/trigger", json={"title": "x"}, headers={"X-Page-Token": "nope"}).status_code == 401; ok("trigger API rejects bad token")
    r = c.post("/api/oncall/trigger", json={"title": f"Core switch down {tag}", "detail": "ping loss 100%", "severity": "Critical", "group": f"Net{tag}", "dedup": f"core-{tag}"}, headers={"X-Page-Token": tok})
    pid = r.json()["page_id"]; ok(f"API trigger -> page #{pid}")
    assert c.post("/api/oncall/trigger", json={"title": "again", "group": f"Net{tag}", "dedup": f"core-{tag}"}, headers={"X-Page-Token": tok}).json()["page_id"] == pid; ok("dedup returns same page")
    for _ in range(30):
        time.sleep(0.5)
        if any(f"bob{tag}" in "".join(m[0]) for m in MAIL) and any(p == "/sms" for p, _, _ in HTTP): break
    assert any(f"bob{tag}@" in "".join(m[0]) and f"Core switch down {tag}" in m[1] for m in MAIL); ok("step 1: email to on-call (bob via override)")
    sms = [json.loads(b) for p, a, b in HTTP if p == "/sms" and tag in b]; assert sms and sms[0]["to"] == "+15551111111" and f"/page/" in sms[0]["message"]; ok("step 1: SMS hook with ack link")
    assert any(a == f"Bearer smskey-{tag}" for p, a, b in HTTP if p == "/sms"); ok("SMS hook sends decrypted Authorization header")
    assert any(p == "/hook" and tag in b for p, _, b in HTTP); ok("global webhook notified")
    for _ in range(40):
        time.sleep(0.5)
        if any(f"carol{tag}" in "".join(m[0]) for m in MAIL): break
    else: raise AssertionError("no escalation to step 2")
    ok("unacked -> escalated to step 2 (carol by email)")
    ptok = db.execute("SELECT token FROM pages WHERE id=?", (pid,)).fetchone()[0]; h = httpx.get(f"{B}/page/{ptok}"); assert "Acknowledge" in h.text and "Sign out" not in h.text; ok("token ack page works without login")
    assert httpx.get(f"{B}/page/bogus").status_code == 404
    httpx.post(f"{B}/page/{ptok}", data={"a": "ack"}, follow_redirects=True); p = db.execute("SELECT * FROM pages WHERE id=?", (pid,)).fetchone(); assert p["status"] == "Acknowledged" and p["next_esc"] is None; ok("acknowledged via link; escalation stopped")
    n = len(MAIL); time.sleep(5); assert len(MAIL) == n; ok("no further notifications after ack")
    c.post("/api/oncall/trigger", json={"action": "resolve", "dedup": f"core-{tag}"}, headers={"X-Page-Token": tok}); assert db.execute("SELECT status FROM pages WHERE id=?", (pid,)).fetchone()[0] == "Resolved"; ok("resolved via API")
    t = c.post("/tickets/quick", data={"title": f"P1 outage {tag}", "priority": "P1"}); tid = int(re.search(r"/tickets/(\d+)", str(t.url)).group(1))
    db.execute("UPDATE tickets SET group_name=? WHERE id=?", (f"Net{tag}", tid)); db.commit()
    for _ in range(20):
        time.sleep(1); pg = db.execute("SELECT * FROM pages WHERE ticket_id=?", (tid,)).fetchone()
        if pg: break
    assert pg and pg["severity"] == "Critical" and pg["policy_id"]; ok(f"P1 ticket #{tid} auto-paged its group (page #{pg['id']})")
    c.post(f"/oncall/pages/{pg['id']}/ack"); assert "acknowledged by admin" in c.get(f"/tickets/{tid}").text.lower() or "Page #" in c.get(f"/tickets/{tid}").text; ok("ack noted on ticket")
    db.execute("UPDATE tickets SET status='Resolved' WHERE id=?", (tid,)); db.commit()
    for _ in range(20):
        time.sleep(1)
        if db.execute("SELECT status FROM pages WHERE id=?", (pg["id"],)).fetchone()[0] == "Resolved": break
    else: raise AssertionError("page not auto-resolved")
    ok("ticket resolved -> page auto-resolved")
    assert "Notification log" in c.get(f"/oncall/pages/{pid}").text; ok("page detail with log")
finally:
    for k in ("smtp_host", "smtp_port", "smtp_tls", "smtp_user", "base_url"):
        if k in saved: db.execute("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)", (k, saved[k]))
        else: db.execute("DELETE FROM settings WHERE k=?", (k,))
    db.execute("UPDATE settings SET v='' WHERE k IN ('sms_hook_url','oncall_webhook_url')"); db.execute("UPDATE pages SET status='Resolved', next_esc=NULL WHERE title LIKE ?", (f"%{tag}%",)); db.commit()
print("ALL ONCALL PASS")
