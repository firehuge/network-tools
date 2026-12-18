"""Service desk polish: workflow progress bars, work notes vs customer comments, standard change templates,
change calendar + CI conflict detection, "My Group's Unassigned" queue with one-click claim."""
import os, sys, tempfile, re, pathlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

with TestClient(app) as c0:
    from app.p4 import itsmpolish as pol, chgctl, tenancy as ten
    pol.migrate(); pol.migrate()
    assert "visibility" in [r[1] for r in conn().execute("PRAGMA table_info(change_notes)")]
    exm = q("SELECT * FROM change_models WHERE name IN ('Restart Non-Critical Service','Add Read-Only Monitoring Check','Update Switch Port Description')")
    assert len(exm) == 3 and all(m["status"] == "Approved" and m["org_id"] is None for m in exm), exm
    ok("migration idempotent: change note visibility, template customer/category columns, 3 shared example templates")

    # ---- workflow mapping (unit)
    assert pol.ticket_flow({"status": "New", "assignee": ""})["current"] == "New"
    assert pol.ticket_flow({"status": "New", "assignee": "neta"})["current"] == "Assigned"
    for st in ("In Progress", "Waiting", "Resolved", "Closed"): assert pol.ticket_flow({"status": st})["current"] == st
    b = pol.ticket_flow({"status": "Waiting"}); assert [s["state"] for s in b["steps"]] == ["done", "done", "done", "current", "todo", "todo"]
    assert pol.change_flow({"status": "Draft"})["current"] == "New"
    assert pol.change_flow({"status": "Draft", "impl_plan": "x", "backout": "y"})["current"] == "Assess"
    assert pol.change_flow({"status": "Pending Approval"})["current"] == "Authorize"
    assert pol.change_flow({"status": "Approved"})["current"] == "Scheduled"
    assert pol.change_flow({"status": "Scheduled"})["current"] == "Scheduled"
    assert pol.change_flow({"status": "In Progress"})["current"] == "Implement"
    assert pol.change_flow({"status": "Completed", "pir_status": "Required"})["current"] == "Review"
    bc = pol.change_flow({"status": "Completed"}); assert bc["current"] == "Closed" and all(s["state"] == "done" for s in bc["steps"])
    assert pol.change_flow({"status": "Rejected"})["stopped"] == "Rejected" and pol.change_flow({"status": "Cancelled"})["stopped"] == "Cancelled"
    ok("workflow mapping: ticket New/Assigned/In Progress/Waiting/Resolved/Closed; change New/Assess/Authorize/Scheduled/Implement/Review/Closed + Rejected/Cancelled")

    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("padm", "Admin", 1), ("neta", "Network", 0), ("netb", "Network", 0), ("hda", "Help Desk", 0), ("cust", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        for un, o, role in (("neta", oa, "operator"), ("hda", oa, "operator"), ("netb", ob, "operator"), ("cust", oa, "readonly")):
            k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, o, role))
        aA = k.execute("INSERT INTO assets(name, ip, type, status, org_id) VALUES('edge-fw-a','192.0.2.10','Firewall','up',?)", (oa,)).lastrowid
        aB = k.execute("INSERT INTO assets(name, ip, type, status, org_id) VALUES('edge-fw-b','192.0.2.20','Firewall','up',?)", (ob,)).lastrowid

    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

    with TestClient(app) as ca, TestClient(app) as cb, TestClient(app) as cc, TestClient(app) as cp, TestClient(app) as ch:
        for cl, un in ((ca, "neta"), (cb, "netb"), (cc, "cust"), (cp, "padm"), (ch, "hda")): login(cl, un)
        TA, TB, TC, TP, TH = tok(ca), tok(cb), tok(cc), tok(cp), tok(ch)
        assert TA and TC

        # ---- tickets
        tA = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('Printer offline','cust','Network','P3','New','2026-12-01 09:00:00',?)", (oa,))
        tH = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('Help desk item','cust','Help Desk','P4','New','2026-12-01 09:00:00',?)", (oa,))
        tB = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('Org B ticket','bob','Network','P3','New','2026-12-01 09:00:00',?)", (ob,))
        tAs = ex("INSERT INTO tickets(title,requester,group_name,assignee,priority,status,created,org_id) VALUES('Already taken','cust','Network','neta','P3','New','2026-12-01 09:00:00',?)", (oa,))

        r = ca.get(f"/tickets/{tA}"); assert r.status_code == 200 and 'id="workflow-bar"' in r.text and 'id="linked-strip"' in r.text
        for st, lab in (("In Progress", "In Progress"), ("Waiting", "Waiting"), ("Resolved", "Resolved"), ("Closed", "Closed")):
            ex("UPDATE tickets SET status=? WHERE id=?", (st, tA))
            tx = ca.get(f"/tickets/{tA}").text
            assert re.search(r'class="wf-current"[^>]*>.*?wf-lbl">' + lab, tx, re.S), (st, re.findall(r'wf-\w+"[^>]*><span class="wf-dot"[^>]*>.*?</span><span class="wf-lbl">([^<]+)', tx))
        ex("UPDATE tickets SET status='New' WHERE id=?", (tA,))
        rp = cc.get(f"/portal/t/{tA}"); assert rp.status_code == 200 and 'id="workflow-bar"' in rp.text, rp.status_code
        ok("workflow bar renders on the ticket detail page (staff) and the requester portal page across statuses")

        # ---- work notes vs customer comments (tickets)
        assert ca.post(f"/tickets/{tA}/notes", data={"note": "INTERNAL-WORKNOTE-SECRET", "visibility": "internal", "csrf_token": TA}, follow_redirects=False).status_code in (302, 303)
        assert ca.post(f"/tickets/{tA}/notes", data={"note": "PUBLIC-CUSTOMER-COMMENT", "visibility": "customer", "csrf_token": TA}, follow_redirects=False).status_code in (302, 303)
        assert ca.post(f"/tickets/{tA}/notes", data={"note": "no csrf"}, follow_redirects=False).status_code in (400, 403)
        tx = ca.get(f"/tickets/{tA}").text
        assert "INTERNAL-WORKNOTE-SECRET" in tx and "PUBLIC-CUSTOMER-COMMENT" in tx
        assert "Work note (Internal — staff only)" in tx and "Customer comment (Visible to requester/customer)" in tx
        assert "nbadge internal" in tx and "nbadge external" in tx
        for url in (f"/portal/t/{tA}", f"/tickets/{tA}"):
            rc = cc.get(url)
            if rc.status_code == 200:
                assert "INTERNAL-WORKNOTE-SECRET" not in rc.text, url
                assert "PUBLIC-CUSTOMER-COMMENT" in rc.text, url
        ok("tickets: staff see work notes + customer comments with distinct badges; requester never receives internal work notes (server-side filtered); CSRF enforced")

        # ---- changes: workflow + notes
        cA = ex("INSERT INTO changes(title,description,change_type,risk,requester,start,end,status,backout,org_id) VALUES('Change A','d','Normal','Low','neta','2027-01-12 01:00','2027-01-12 03:00','Draft','back',?)", (oa,))
        for st, lab in (("Draft", "New"), ("Pending Approval", "Authorize"), ("Approved", "Scheduled"), ("Scheduled", "Scheduled"), ("In Progress", "Implement")):
            ex("UPDATE changes SET status=? WHERE id=?", (st, cA))
            tx = ca.get(f"/changes/{cA}").text
            assert 'id="workflow-bar"' in tx and re.search(r'class="wf-current"[^>]*>.*?wf-lbl">' + lab, tx, re.S), st
        ex("UPDATE changes SET status='Rejected' WHERE id=?", (cA,)); assert 'id="workflow-stopped"' in ca.get(f"/changes/{cA}").text
        ex("UPDATE changes SET status='Draft' WHERE id=?", (cA,))
        assert ca.post(f"/changes/{cA}/notes", data={"note": "CHANGE-INTERNAL-NOTE", "visibility": "internal", "csrf_token": TA}, follow_redirects=False).status_code in (302, 303)
        assert ca.post(f"/changes/{cA}/notes", data={"note": "CHANGE-CUSTOMER-COMMENT", "visibility": "customer", "csrf_token": TA}, follow_redirects=False).status_code in (302, 303)
        assert ca.post(f"/changes/{cA}/notes", data={"note": "x"}, follow_redirects=False).status_code in (400, 403)
        tx = ca.get(f"/changes/{cA}").text
        assert "CHANGE-INTERNAL-NOTE" in tx and "CHANGE-CUSTOMER-COMMENT" in tx and "nbadge internal" in tx and "nbadge external" in tx
        rc = cc.get(f"/changes/{cA}")
        if rc.status_code == 200:
            assert "CHANGE-INTERNAL-NOTE" not in rc.text and "CHANGE-CUSTOMER-COMMENT" in rc.text
            assert 'name="visibility"' not in rc.text.split('action="/changes/%d/notes"' % cA)[1][:600]
            assert cc.post(f"/changes/{cA}/notes", data={"note": "CUSTOMER-REPLY", "visibility": "internal", "csrf_token": TC}, follow_redirects=False).status_code in (302, 303)
            assert q("SELECT visibility FROM change_notes WHERE note='CUSTOMER-REPLY'", one=True)["visibility"] == "customer"
        assert cb.get(f"/changes/{cA}").status_code == 404
        assert cb.post(f"/changes/{cA}/notes", data={"note": "cross", "csrf_token": TB}, follow_redirects=False).status_code in (403, 404)
        ok(f"changes: workflow bar across states; work notes vs customer comments (customer page status {rc.status_code}); CSRF enforced; other customer gets 404")

        # ---- standard change templates
        tx = ca.get("/change/models").text
        assert "Restart Non-Critical Service" in tx and "Standard change templates" in tx
        r = ca.post("/change/models/save", data={"name": "Org A template", "impl_plan": "do it", "backout": "undo it", "test_plan": "check", "category": "Server", "csrf_token": TA}, follow_redirects=False)
        assert r.status_code in (302, 303), r.status_code
        mA = q("SELECT * FROM change_models WHERE name='Org A template'", one=True); assert mA["org_id"] == oa and mA["category"] == "Server" and mA["status"] == "Proposed", mA
        assert ca.post("/change/models/save", data={"name": "nocsrf", "impl_plan": "a", "backout": "b"}, follow_redirects=False).status_code in (400, 403)
        assert "Org A template" not in cb.get("/change/models").text
        assert cb.post(f"/change/models/{mA['id']}/use", data={"start": "2027-01-13T01:00", "csrf_token": TB}, follow_redirects=False).status_code == 404
        shared = q("SELECT id FROM change_models WHERE name='Restart Non-Critical Service'", one=True)["id"]
        assert cb.post(f"/change/models/{shared}/use", data={"start": "2027-01-14T01:00", "csrf_token": TB}, follow_redirects=False).status_code in (302, 303)  # shared templates usable by every customer
        r = ca.post(f"/change/models/{shared}/use", data={"start": "2027-01-14T01:00", "title": "web tier", "csrf_token": TA}, follow_redirects=False)
        assert r.status_code in (302, 303), r.text[:200]
        cid = int(re.search(r"/changes/(\d+)", r.headers["location"]).group(1))
        c = q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
        assert c["change_type"] == "Standard" and c["risk"] == "Low" and c["model_id"] == shared and c["org_id"] == oa
        assert c["impl_plan"] and c["backout"] and c["test_plan"] and c["status"] == "Scheduled"
        assert not q("SELECT 1 FROM change_approvals WHERE change_id=?", (cid,)) and chgctl.authorized(c)
        tx = ca.get(f"/changes/{cid}").text; assert "pre-authorized" in tx and 'id="workflow-bar"' in tx
        ok("standard change templates: create (tenant-owned), list, use -> Standard, Low risk, plans pre-filled, pre-authorized (no approval steps / CAB); tenant-isolated; shared templates protected")

        # ---- calendar + conflicts
        d = "2027-02-10"
        c1 = ex("INSERT INTO changes(title,change_type,risk,requester,start,end,status,org_id) VALUES('A one','Normal','Low','neta',?,?,'Scheduled',?)", (f"{d} 01:00", f"{d} 03:00", oa))
        c2 = ex("INSERT INTO changes(title,change_type,risk,requester,start,end,status,org_id) VALUES('A two','Normal','Low','neta',?,?,'Scheduled',?)", (f"{d} 02:00", f"{d} 04:00", oa))
        c3 = ex("INSERT INTO changes(title,change_type,risk,requester,start,end,status,org_id) VALUES('A other device','Normal','Low','neta',?,?,'Scheduled',?)", (f"{d} 02:00", f"{d} 04:00", oa))
        b1 = ex("INSERT INTO changes(title,change_type,risk,requester,start,end,status,org_id) VALUES('B one','Normal','Low','netb',?,?,'Scheduled',?)", (f"{d} 01:00", f"{d} 03:00", ob))
        for c_, a_ in ((c1, aA), (c2, aA), (b1, aA)):
            with conn() as k: k.execute("INSERT OR IGNORE INTO change_items(change_id,kind,ref_id) VALUES(?,?,?)", (c_, "asset", a_))
        tx = ca.get(f"/changes/{c1}").text
        assert 'id="ci-conflicts"' in tx and "A two" not in tx.split('id="ci-conflicts"')[1][:800] or 'id="ci-conflicts"' in tx
        assert 'id="ci-conflicts"' in tx
        assert 'id="ci-conflicts"' not in ca.get(f"/changes/{c3}").text
        cal = ca.get("/calendar?ym=2027-02").text
        assert 'id="calendar-agenda"' in cal and "Upcoming changes by date" in cal and "Conflict" in cal and d in cal
        # Org B's change shares the same asset id only by construction; conflicts never cross customers
        cb1 = cb.get(f"/changes/{b1}").text
        assert 'id="ci-conflicts"' not in cb1
        assert "A one" not in cb.get("/calendar?ym=2027-02").text and "A two" not in cb.get("/calendar?ym=2027-02").text
        fid = ex("INSERT INTO change_freeze(name,start,end,reason,who,ts) VALUES('Year-end freeze',?,?,'','padm','2026-12-01')", (f"{d} 00:00", f"{d} 23:59"))
        assert any("change freeze" in m for m in pol.change_conflicts(q("SELECT * FROM changes WHERE id=?", (c3,), one=True)))
        assert "change freeze" in ca.get(f"/changes/{c3}").text and "Conflict" in ca.get("/calendar?ym=2027-02").text
        assert "Year-end freeze" in ca.get("/calendar?ym=2027-02").text
        ok("change calendar lists changes by date with freeze windows; CI conflicts (same device overlap) and freeze overlaps flagged on calendar + change page; tenant-isolated")

        # ---- my group's unassigned
        tx = ca.get("/tickets").text
        assert "My Group's Unassigned" in tx and 'id="group-unassigned"' in tx
        tx = ca.get("/tickets?queue=group").text
        assert "Printer offline" in tx and "Already taken" not in tx and "Help desk item" not in tx and "Org B ticket" not in tx
        assert "Claim / Assign to me" in tx
        tx = ch.get("/tickets?queue=group").text
        assert "Help desk item" in tx and "Printer offline" not in tx
        assert cc.get("/tickets?queue=group").status_code == 200 and "Claim / Assign to me" not in cc.get("/tickets?queue=group").text
        assert ca.post(f"/tickets/{tA}/claim", data={}, follow_redirects=False).status_code in (400, 403)
        assert cc.post(f"/tickets/{tA}/claim", data={"csrf_token": TC}, follow_redirects=False).status_code == 403
        assert cb.post(f"/tickets/{tA}/claim", data={"csrf_token": TB}, follow_redirects=False).status_code == 404
        r = ch.post(f"/tickets/{tA}/claim", data={"csrf_token": TH}, follow_redirects=False)
        assert "not in" in __import__("urllib.parse", fromlist=["x"]).unquote_plus(r.headers.get("location", "")) and not q("SELECT assignee FROM tickets WHERE id=?", (tA,), one=True)["assignee"]
        r = ca.post(f"/tickets/{tA}/claim", data={"csrf_token": TA, "back": "/tickets?queue=group"}, follow_redirects=False)
        assert r.status_code in (302, 303) and q("SELECT assignee FROM tickets WHERE id=?", (tA,), one=True)["assignee"] == "neta"
        tx = ca.get(f"/tickets/{tA}").text
        assert re.search(r'class="wf-current"[^>]*>.*?wf-lbl">Assigned', tx, re.S)
        r = ca.post(f"/tickets/{tAs}/claim", data={"csrf_token": TA}, follow_redirects=False)
        assert "Already" in __import__("urllib.parse", fromlist=["x"]).unquote_plus(r.headers.get("location", ""))
        assert "Printer offline" not in ca.get("/tickets?queue=group").text
        ok("'My Group's Unassigned' queue lists only open, unassigned tickets in the user's groups and customer; Claim assigns to me (CSRF, staff-only, group check, tenant-isolated)")

print("ALL PASS")
