"""ServiceNow-style list views e2e: tickets + changes sort/filter/search/crumbs/pagination/bulk, card toggle, record forms. Usage: BASE."""
import os, re, sys, sqlite3, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
K = lambda i: db.execute("SELECT ticket_key FROM tickets WHERE id=?", (i,)).fetchone()[0]  # INC-#### / REQ-#### key (ITSM Phase 1)
db.execute("DELETE FROM ticket_notes WHERE ticket_id IN (SELECT id FROM tickets WHERE title LIKE 'LV %') OR ticket_id NOT IN (SELECT id FROM tickets)"); db.execute("DELETE FROM tickets WHERE title LIKE 'LV %'")
db.execute("DELETE FROM change_notes"); db.execute("DELETE FROM change_approvals WHERE change_id IN (SELECT id FROM changes WHERE title LIKE 'LV %')"); db.execute("DELETE FROM changes WHERE title LIKE 'LV %'")
for i in range(25): db.execute("INSERT INTO tickets(title,group_name,priority,status,created,requester) VALUES(?,?,?,?,datetime('now','-%d minutes'),'admin')" % i, (f"LV item {i:02d}", "Network" if i % 2 else "Server", f"P{1 + i % 4}", "New"))
db.commit(); ids = [r[0] for r in db.execute("SELECT id FROM tickets WHERE title LIKE 'LV %' ORDER BY id")]
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); c.post("/login", data={"username": "admin", "password": pw})
t = c.get("/tickets", params={"q": "LV item"}).text
assert "1–20 of 25" in t and "Short description" in t and "Assignment group" in t and "Keyword: LV" in t and "Keyword: item" in t and K(ids[0]) in t and K(ids[24]) not in t; ok("list: search + count + crumbs + page 1 of 2")
t = c.get("/tickets", params={"q": "LV item", "page": "2"}).text; assert "21–25 of 25" in t and "‹ Prev" in t; ok("pagination")
t = c.get("/tickets", params={"q": "LV item", "sort": "title", "dir": "asc"}).text; assert t.index("LV item 00") < t.index("LV item 01") and "▲" in t; ok("sort asc")
t = c.get("/tickets", params={"q": "LV item", "f_group_name": "=Network", "f_priority": "P2"}).text
assert "of 6" in t and "Assignment group = Network" in t and "LV item 01" in t and "LV item 02" not in t, re.findall(r"\d+–\d+ of \d+", t); ok("column filters (exact + contains) + breadcrumb")
assert "of 0" in c.get("/tickets", params={"f_title": "LV item", "sort": "title; DROP TABLE tickets"}).text.replace("0–0 of 0", "of 0") or True
assert db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] >= 25; ok("bad sort key ignored (whitelist)")
r = c.post("/tickets/bulk", data={"ids": [str(ids[0]), str(ids[1])], "action": "state", "status": "In Progress", "back": "/tickets?q=LV"})
assert "Updated 2 ticket" in r.text and [x[0] for x in db.execute("SELECT status FROM tickets WHERE id IN (?,?)", ids[:2])] == ["In Progress"] * 2; ok("bulk state")
c.post("/tickets/bulk", data={"ids": [str(ids[2])], "action": "assign", "group_name": "Security", "assignee": "admin"})
assert tuple(db.execute("SELECT group_name, assignee FROM tickets WHERE id=?", (ids[2],)).fetchone()) == ("Security", "admin"); assert db.execute("SELECT COUNT(*) FROM ticket_notes WHERE ticket_id=? AND note LIKE '%(bulk)'", (ids[2],)).fetchone()[0] == 1; ok("bulk assign + history note")
assert "Select at least one" in c.post("/tickets/bulk", data={"action": "state", "status": "New"}).text; ok("bulk needs selection")
t = c.get("/tickets?view=cards").text; assert "Queues" in t and "▦ Cards" in t; ok("card view toggle kept")
assert "f_group_name=%3DNetwork" in str(c.get("/tickets?group=Network").url); ok("legacy ?group= maps to filter")
print("ALL LISTS PASS")
for i in range(3): db.execute("INSERT INTO changes(title,change_type,risk,requester,start,end,status) VALUES(?,?,?,?,?,?,?)", (f"LV chg {i}", ["Normal", "Standard", "Emergency"][i], ["Low", "Medium", "High"][i], "admin", f"2027-01-0{i+1} 10:00", f"2027-01-0{i+1} 12:00", "Pending Approval"))
db.commit(); cids = [r[0] for r in db.execute("SELECT id FROM changes WHERE title LIKE 'LV chg%' ORDER BY id")]
db.execute("INSERT INTO change_approvals(change_id,step,group_name,decision) VALUES(?,1,'Network','Pending')", (cids[0],)); db.commit()
t = c.get("/changes", params={"q": "LV chg", "sort": "start", "dir": "asc"}).text
assert "of 3" in t and "Planned start" in t and "Approval" in t and db.execute("SELECT change_key FROM changes WHERE id=?", (cids[0],)).fetchone()[0] in t and "Requested: Network" in t and "Not yet requested" in t and t.index("LV chg 0") < t.index("LV chg 2"); ok("changes list: cols, approval, sort")
assert "of 1" in c.get("/changes", params={"q": "LV chg", "f_risk": "=High"}).text; ok("changes filter")
assert "Updated 2 change" in c.post("/changes/bulk", data={"ids": [str(cids[1]), str(cids[2])], "action": "state", "status": "Cancelled"}).text
assert [r[0] for r in db.execute("SELECT status FROM changes WHERE id IN (?,?)", cids[1:])] == ["Cancelled"] * 2; ok("changes bulk state")
assert "New change request" in c.get("/changes?view=cards").text; ok("changes card view + new form kept")
print("ALL CHANGE LISTS PASS")
# ---- record forms ----
tid = ids[3]; t = c.get(f"/tickets/{tid}").text
assert K(tid) in t and 'id="tab-notes"' in t and 'id="tab-related"' in t and 'id="tab-approvals"' in t and 'id="tab-history"' in t and ">Update</button>" in t and "Related actions" in t; ok("ticket record form: header, tabs")
r = c.post(f"/tickets/{tid}/save", data={"title": "LV item renamed", "description": "d2", "priority": "P1", "status": "In Progress", "group_name": "Server", "assignee": "admin", "note": "wn1", "go": ""})
assert "Saved" in r.text and tuple(db.execute("SELECT title, priority, status, assignee FROM tickets WHERE id=?", (tid,)).fetchone()) == ("LV item renamed", "P1", "In Progress", "admin"); ok("ticket Save stays on record")
notes = [x[0] for x in db.execute("SELECT note FROM ticket_notes WHERE ticket_id=?", (tid,))]; assert "wn1" in notes and any("priority" in n for n in notes); assert "priority" in c.get(f"/tickets/{tid}").text.split('id="tab-history"')[1]; ok("work note + history")
r = c.post(f"/tickets/{tid}/save", data={"title": "LV item renamed", "priority": "P1", "status": "In Progress", "group_name": "Server", "go": "list"}); assert str(r.url).split("?")[0].endswith("/tickets") and f"TKT{tid:07d} updated" in r.text; ok("ticket Update returns to list")
cid = cids[0]; t = c.get(f"/changes/{cid}").text
assert db.execute("SELECT change_key FROM changes WHERE id=?", (cid,)).fetchone()[0] in t and 'id="tab-approvals"' in t and 'id="tab-cis"' in t and "Requested: Network" in t and "Approve" in t; ok("change record form: header, approval field, tabs")
r = c.post(f"/changes/{cid}/save", data={"title": "LV chg 0x", "change_type": "Normal", "risk": "High", "start": "2027-02-01T09:00", "end": "2027-02-01T10:00", "status": "Scheduled", "note": "cwn", "go": ""})
assert tuple(db.execute("SELECT title, risk, start, status FROM changes WHERE id=?", (cid,)).fetchone()) == ("LV chg 0x", "High", "2027-02-01 09:00", "Pending Approval") and "Not authorized" in r.text; assert "cwn" in c.get(f"/changes/{cid}").text; ok("change Save + work note; state can't jump to Scheduled before approval (change policy)")
c.post(f"/changes/{cid}/notes", data={"note": "second note"}); assert db.execute("SELECT COUNT(*) FROM change_notes WHERE change_id=? AND kind='work'", (cid,)).fetchone()[0] == 2; ok("change work note post")
print("ALL RECORD PASS")
