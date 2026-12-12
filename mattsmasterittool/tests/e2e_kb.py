"""KB / runbook e2e. Usage: tests/e2e_kb.py BASE (MMIT_PWFILE, E2E_DB)"""
import os, re, sys, time, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
db = sqlite3.connect(DB); db.row_factory = sqlite3.Row; tag = f"zq{int(time.time())}"
r = c.post("/tickets/quick", data={"title": f"GlobalProtect VPN gateway {tag} users cannot connect", "priority": "P3"})
tid = int(re.search(r"/tickets/(\d+)", str(r.url)).group(1)); assert "Knowledge base" in r.text; ok(f"ticket #{tid} shows KB panel")
body = f"## Steps\n- [ ] check portal cert expiry\n- [ ] restart gateway {tag}\n- [ ] confirm users connect\n\nSee #ticket-{tid}\n<script>alert('x')</script>\n[bad](javascript:alert(1))"
r = c.post("/kb/save", data={"title": f"GlobalProtect VPN gateway {tag} recovery", "kind": "Runbook", "body": body, "tags": f"vpn, globalprotect, {tag}", "status": "Published"})
aid = int(re.search(r"/kb/a/(\d+)", str(r.url)).group(1)); ok(f"runbook #{aid} created")
assert "<script>alert" not in r.text and "&lt;script&gt;" in r.text and 'href="javascript' not in r.text; ok("markdown is sanitized (no script, no javascript: links)")
assert f'href="/tickets/{tid}"' in r.text and r.text.count('name="step"') == 3; ok("ticket mention linked, 3 runbook steps rendered")
t = c.get(f"/tickets/{tid}").text; assert f"/kb/a/{aid}" in t and "Suggested" in t; ok("article suggested on ticket by keywords")
r = c.post("/kb/link", data={"article_id": aid, "kind": "ticket", "oid": tid, "back": f"/tickets/{tid}"}); assert str(r.url).split("?")[0].endswith(f"/tickets/{tid}") and "linked KB article" in r.text; ok("linked from ticket, system note added")
a1 = db.execute("SELECT id FROM assets ORDER BY id LIMIT 1").fetchone()[0]; f1 = db.execute("SELECT id FROM findings ORDER BY id LIMIT 1").fetchone()
c.post("/kb/link", data={"article_id": aid, "kind": "asset", "oid": a1}); assert f"/kb/a/{aid}" in c.get(f"/assets/{a1}").text; ok("linked to asset, shown on asset page")
if f1: c.post("/kb/link", data={"article_id": aid, "kind": "finding", "oid": f1[0]}); assert f"/kb/a/{aid}" in c.get(f"/findings/{f1[0]}").text; ok("linked to finding, shown on finding page")
assert "No such" in c.post("/kb/link", data={"article_id": aid, "kind": "asset", "oid": 999999}).text; ok("link to missing object rejected")
r = c.post(f"/kb/a/{aid}/run", data={"ticket_id": tid, "step": ["1", "3"], "notes": "cert fine"}); assert "Runbook logged" in r.text and "2/3 steps" in r.text and "[x] 1. check portal cert" in r.text and "[ ] 2." in r.text; ok("runbook run logged to ticket with checked steps")
c.post("/kb/save", data={"id": aid, "title": f"GlobalProtect VPN gateway {tag} recovery", "kind": "Runbook", "body": body + "\n- [ ] notify users", "tags": f"vpn,globalprotect,{tag}", "status": "Published", "note": "add step"})
vs = db.execute("SELECT id FROM kb_versions WHERE article_id=? ORDER BY id", (aid,)).fetchall(); assert len(vs) == 2; ok("edit -> version 2")
h = c.get(f"/kb/a/{aid}/history", params={"v": vs[1][0]}).text; assert "+- [ ] notify users" in h; ok("version diff")
c.post(f"/kb/a/{aid}/restore/{vs[0][0]}"); assert "notify users" not in db.execute("SELECT body FROM kb_articles WHERE id=?", (aid,)).fetchone()[0]; ok("restore old version (audited, new version row)")
assert f"/kb/a/{aid}" in c.get("/kb", params={"s": f"gateway {tag}"}).text and f"/kb/a/{aid}" in c.get("/kb", params={"tag": tag}).text; ok("search + tag filter")
r = c.post(f"/kb/from-ticket/{tid}"); d = int(re.search(r"/kb/a/(\d+)", str(r.url)).group(1)); row = db.execute("SELECT * FROM kb_articles WHERE id=?", (d,)).fetchone()
assert row["status"] == "Draft" and row["source_ticket"] == tid and f"#ticket-{tid}" in row["body"]; ok("draft article captured from ticket")
print("ALL KB PASS")
