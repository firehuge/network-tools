"""MIR e2e: NOC/SOC command-center settings, DLs, create from ticket (prefill), SOC fields, timeline, durations, Initial/Interim N/Final immutable versions,
no-SMTP fallback (.eml/.html), list view, no corporate branding, no section 10b. Usage: BASE."""
import os, re, sys, sqlite3, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
for t in ("mirs", "mir_versions", "mir_dls"): db.execute(f"DELETE FROM {t}")
db.execute("DELETE FROM settings WHERE k LIKE 'mir_%' OR k='smtp_host'"); db.execute("DELETE FROM users WHERE username='mir_cust'")
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES('mir_cust',?,'Customer','local')", (hashpw("Cu-pass-1234!x"),))
db.execute("INSERT INTO tickets(title,priority,group_name,status,created,description) VALUES('Forms site unreachable','P2','Network Ops','New','2026-11-01 13:00','Users cannot reach forms')"); db.commit()
tid = db.execute("SELECT MAX(id) FROM tickets").fetchone()[0]
def C(u, p): c = httpx.Client(base_url=B, follow_redirects=False, timeout=60); c.post("/login", data={"username": u, "password": p}); return c
def msg(r): return httpx.URL(r.headers.get("location", "")).params.get("msg", "")
a = C("admin", pw); assert C("mir_cust", "Cu-pass-1234!x").get("/mir").status_code == 403; ok("customer 403")
cc = {f"{s}_{k}": f"{s} {k} val" for s in ("NOC", "SOC") for k in ("name", "phone", "email", "dl", "address")}; cc["NOC_name"] = "Acme NOC"; cc["SOC_name"] = "Acme SOC"; cc["NOC_email"] = "noc@acme.test"
a.post("/mir/settings", data=cc); a.post("/mir/settings", data={"dl_account": "", "dl_source": "NOC", "dl_name": "NOC DL", "dl_emails": "x@acme.test"}); ok("command center + DL settings")
r = a.post("/mir/new", data={"source": "NOC", "ticket": str(tid)}); mid = int(r.headers["location"].split("/mir/")[1].split("?")[0])
h = a.get(f"/mir/{mid}").text; assert "Forms site unreachable" in h and "Network Ops" in h and f"TKT{tid:07d}" in h and "Acme NOC" in h; ok("create from ticket prefill + NOC block")
a.post(f"/mir/{mid}", data={"account": "New York Health", "account_short": "NYH", "short": "Forms down", "outage_start": "2026-11-01T13:00", "outage_end": "2026-11-02T15:30",
       "bridge_start": "2026-11-01T13:10", "bridge_end": "2026-11-01T14:00", "tl_ts": "2026-11-01T13:15", "tl_text": "Bridge opened, vendor engaged"})
h = a.get(f"/mir/{mid}").text; assert "01:02:30" in h and "00:00:50" in h and "Bridge opened, vendor engaged" in h; ok("durations DD:HH:MM + timeline")
dl = db.execute("SELECT id FROM mir_dls").fetchone()[0]
m = msg(a.post(f"/mir/{mid}/issue", data={"kind": "Initial", "dl": str(dl)})); assert "Initial issued" in m and "SMTP not configured" in m, m
assert "already issued" in msg(a.post(f"/mir/{mid}/issue", data={"kind": "Initial"}))
assert "Interim 1 issued" in msg(a.post(f"/mir/{mid}/issue", data={"kind": "Interim"})); a.post(f"/mir/{mid}", data={"exec_summary": "changed later"})
assert "Interim 2 issued" in msg(a.post(f"/mir/{mid}/issue", data={"kind": "Interim"}))
v = db.execute("SELECT * FROM mir_versions WHERE mir_id=? ORDER BY id", (mid,)).fetchall(); assert [x["subject"] for x in v] == ["MIR - NYH - Forms down - Initial", "MIR - NYH - Forms down - Interim 1", "MIR - NYH - Forms down - Interim 2"]
assert "changed later" not in v[1]["html"] and "changed later" in v[2]["html"]; ok("versions + auto subject + immutable issued HTML")
e = a.get(f"/mir/version/{v[0]['id']}.eml"); assert e.status_code == 200 and b"Subject: MIR - NYH - Forms down - Initial" in e.content and b"x@acme.test" in e.content; assert "Section 11" in a.get(f"/mir/version/{v[0]['id']}.html").text; ok(".eml/.html download fallback")
a.post(f"/mir/{mid}/issue", data={"kind": "Final"}); assert db.execute("SELECT status FROM mirs WHERE id=?", (mid,)).fetchone()[0] == "Closed"; ok("Final closes MIR")
r = a.post("/mir/new", data={"source": "SOC", "account": "Beta", "short": "Phish"}); sid = int(r.headers["location"].split("/mir/")[1].split("?")[0])
a.post(f"/mir/{sid}", data={"inc_category": "CAT 3 Malicious Logic", "cisa_reported": "Yes", "cisa_time": "2026-11-02T09:00"}); h = a.get(f"/mir/{sid}").text
assert "Acme SOC" in h and "CAT 3 Malicious Logic" in h and "CISA" in h; ok("SOC source: SOC block + category + CISA")
L = a.get("/mir").text; assert "MIR%06d" % mid in L and "MIR%06d" % sid in L and "Closed" in L; ok("list view")
allhtml = L + a.get(f"/mir/{mid}").text + a.get(f"/mir/{sid}").text + "".join(x["html"] for x in v) + a.get("/mir/settings").text
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__))); from public_scrub import find_terms; assert not [h for h in find_terms(allhtml) if "forbidden" in h]; ok("no corporate branding")
assert "10b" not in allhtml and "ACICS" not in allhtml and "10c" in allhtml; ok("no section 10b")
print("ALL MIR PASS")
