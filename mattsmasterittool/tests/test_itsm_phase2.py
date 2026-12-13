"""ITSM Phase 2 (ISO/IEC 20000-1:2018 clauses 7.5, 8.6.2, 8.6.3; ITIL Version 5): problem management (PRB keys, workflow, 1-click spawn
from incidents / failed changes, multi-incident linking, 5-Whys, corrective actions, known error -> KB, permanent-fix change, RCA report),
knowledge management (Internal vs Self-Service isolation, Draft -> In Review -> Published -> Archived with separation of duties and an
append-only review log, stale review filter, ticket suggestions + attach/share, create KB from resolved ticket), self-service portal
(RBAC, tenant isolation, no internal notes), CSRF, migration idempotence. Run: python tests/test_itsm_phase2.py (or pytest)."""
import os, sys, tempfile, re, pathlib, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
from app import nav
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def test_itsm_phase2():
  with TestClient(app, raise_server_exceptions=True):
    from app.p4 import problems, kb, portal, tenancy as ten, itsm
    itsm.migrate(); kb.migrate(); problems.migrate(); problems.migrate(); kb.migrate()
    cols = {r[1] for r in conn().execute("PRAGMA table_info(kb_articles)")}
    assert {"audience", "next_review", "approved_by"} <= cols and "problems" in ten.ORG_TABLES
    p0 = ex("INSERT INTO problems(title, status, who) VALUES('seed','New','x')"); p1 = ex("INSERT INTO problems(title, status, who) VALUES('seed2','New','x')")
    k0, k1 = (q("SELECT problem_key FROM problems WHERE id=?", (i,), one=True)["problem_key"] for i in (p0, p1))
    assert re.fullmatch(r"PRB-\d{4}", k0) and int(k1[4:]) == int(k0[4:]) + 1
    ok("migrations idempotent (run twice); PRB-#### keys by trigger; problems tenant-scoped")
    ex("UPDATE problems SET status='Investigating', updated_by='x' WHERE id=?", (p0,))
    assert q("SELECT COUNT(*) n FROM itsm_events WHERE kind='problem' AND ref_id=? AND field='status'", (p0,), one=True)["n"] == 1
    try: ex("DELETE FROM itsm_events WHERE kind='problem'"); raise SystemExit("delete allowed")
    except Exception as e: assert "append-only" in str(e)
    ok("problem status transitions land in the append-only itsm_events log")

    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("padm", "Admin", 1), ("neta", "Network", 0), ("netr", "Network", 0), ("netb", "Network", 0), ("cust", "Customer", 0), ("custb", "Customer", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        for un, o, role in (("neta", oa, "operator"), ("netr", oa, "operator"), ("netb", ob, "operator"), ("cust", oa, "readonly"), ("custb", ob, "readonly")):
            k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, o, role))
        aA = k.execute("INSERT INTO assets(name, ip, type, status, org_id) VALUES('mail-01','10.9.0.1','Server','up',?)", (oa,)).lastrowid
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    with TestClient(app) as cn, TestClient(app) as cr, TestClient(app) as cb, TestClient(app) as cc, TestClient(app) as ccb, TestClient(app) as cp:
        for cl, un in ((cn, "neta"), (cr, "netr"), (cb, "netb"), (cc, "cust"), (ccb, "custb"), (cp, "padm")): login(cl, un)
        T, TR, TB, TC, TCB, TP = (tok(x) for x in (cn, cr, cb, cc, ccb, cp))
        sd = [l for h, l, g in dict((k, it) for _, k, it in nav.NAV)["itsm"]]
        assert {"Problems", "Self-service portal"} <= set(sd) and "/portal" in nav.CUSTOMER_MENU
        ok("nav: Problems + Self-service portal under Service Desk; portal in the customer menu")
        # incident in org A (P1, with asset + service)
        r = cn.post("/services/save", data=dict(name="Email", owner_group="Server", tier=itsm.TIERS[0], sla_policy="Standard", status="Operational", org_id=str(oa), csrf_token=T), follow_redirects=False)
        sid = q("SELECT id FROM services WHERE name='Email'", one=True)["id"]
        r = cn.post("/tickets/new", data={"title": "Mail outage", "description": "Users cannot send mail", "impact": "High", "urgency": "High", "asset_id": str(aA), "service_id": str(sid), "org_id": str(oa), "csrf_token": T}, follow_redirects=False)
        tid = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1))
        tx = cn.get(f"/tickets/{tid}").text
        assert "Create Problem / RCA" in tx and 'action="/problems/from/ticket/' in tx
        ok("P1 incident shows the 1-click Create Problem / RCA button")
        # CSRF + RBAC on spawn
        _n = q("SELECT COUNT(*) n FROM problems", one=True)["n"]; _r = cn.post(f"/problems/from/ticket/{tid}", data={"csrf_token": "forged"}, headers={"X-CSRF-Token": "forged"}, follow_redirects=False)
        assert q("SELECT COUNT(*) n FROM problems", one=True)["n"] == _n, _r.status_code
        assert cc.post(f"/problems/from/ticket/{tid}", data={"csrf_token": TC}, follow_redirects=False).status_code == 403
        assert cb.post(f"/problems/from/ticket/{tid}", data={"csrf_token": TB}, follow_redirects=False).status_code in (403, 404)
        r = cn.post(f"/problems/from/ticket/{tid}", data={"csrf_token": T}, follow_redirects=False); assert r.status_code == 303, r.text[:300]
        pid = int(re.search(r"/problems/(\d+)", r.headers["location"]).group(1))
        p = q("SELECT * FROM problems WHERE id=?", (pid,), one=True)
        assert p["org_id"] == oa and p["service_id"] == sid and p["origin_kind"] == "ticket" and p["priority"] == "P1"
        links = {(l["kind"], l["ref_id"]) for l in q("SELECT kind, ref_id FROM problem_links WHERE problem_id=?", (pid,))}
        assert ("ticket", tid) in links and ("asset", aA) in links
        r = cn.post(f"/problems/from/ticket/{tid}", data={"csrf_token": T}, follow_redirects=False); assert f"/problems/{pid}" in r.headers["location"]
        ok("spawn: CSRF required, customer 403, other tenant denied; links origin incident, service, CMDB asset; idempotent re-click")
        # link second incident
        r = cn.post("/tickets/new", data={"title": "Mail slow again", "org_id": str(oa), "csrf_token": T}, follow_redirects=False)
        tid2 = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1)); k2 = q("SELECT ticket_key FROM tickets WHERE id=?", (tid2,), one=True)["ticket_key"]
        cn.post(f"/problems/{pid}/link", data={"kind": "ticket", "ref": k2, "csrf_token": T})
        assert q("SELECT COUNT(*) n FROM problem_links WHERE problem_id=? AND kind='ticket'", (pid,), one=True)["n"] == 2
        ok("multiple incidents linked to one problem (by INC key)")
        # RCA
        for w, a in (("Why 1?", "Queue filled"), ("Why 2?", "Relay certificate expired")): cn.post(f"/problems/{pid}/whys", data={"why": w, "answer": a, "csrf_token": T})
        cn.post(f"/problems/{pid}/actions", data={"title": "Monitor relay cert expiry", "owner": "neta", "due": "2027-01-15", "csrf_token": T})
        assert cn.post(f"/problems/{pid}/actions", data={"title": "x", "due": "bad", "csrf_token": T}).status_code == 400
        aid_ = q("SELECT id FROM problem_actions WHERE problem_id=?", (pid,), one=True)["id"]
        cn.post(f"/problems/{pid}/actions", data={"toggle_id": str(aid_), "csrf_token": T})
        assert q("SELECT done FROM problem_actions WHERE id=?", (aid_,), one=True)["done"] == 1 and len(q("SELECT * FROM problem_whys WHERE problem_id=?", (pid,))) == 2
        base = dict(title="Mail outage", description="d", priority="P1", owner="neta", timeline="09:00 queue alarms", workaround="Route via backup relay", csrf_token=T)
        r = cn.post(f"/problems/{pid}/save", data={**base, "status": "Resolved", "root_cause": ""}, follow_redirects=False)
        assert q("SELECT status FROM problems WHERE id=?", (pid,), one=True)["status"] != "Resolved"
        cn.post(f"/problems/{pid}/save", data={**base, "status": "Investigating", "root_cause": "Expired relay certificate"})
        assert cb.post(f"/problems/{pid}/save", data={**base, "status": "Closed", "root_cause": "x", "csrf_token": TB}).status_code in (403, 404)
        assert cb.get(f"/problems/{pid}").status_code == 404 and cc.get("/problems").status_code == 403 and cc.get(f"/problems/{pid}").status_code == 403
        ok("RCA: 5-Whys, corrective actions (owner, due, done), root cause required before Resolved; tenant + customer isolation")
        # known error -> KB
        r = cn.post(f"/problems/{pid}/publish-kb", data={"csrf_token": T}, follow_redirects=False); assert r.status_code == 303
        p = q("SELECT * FROM problems WHERE id=?", (pid,), one=True); a = q("SELECT * FROM kb_articles WHERE id=?", (p["kb_article_id"],), one=True)
        assert p["status"] == "Known Error" and a["audience"] == "Internal" and a["status"] == "Published" and a["org_id"] == oa and "Route via backup relay" in a["body"]
        assert q("SELECT COUNT(*) n FROM kb_links WHERE article_id=? AND kind='ticket'", (a["id"],), one=True)["n"] == 2
        cn.post(f"/problems/{pid}/publish-kb", data={"csrf_token": T}); assert q("SELECT COUNT(*) n FROM kb_articles WHERE tags='known-error'", one=True)["n"] == 1
        ok("1-click Publish Known Error to KB: Internal article, linked to all incidents, re-publish updates (no duplicate)")
        # permanent fix change
        r = cn.post(f"/problems/{pid}/fix-change", data={"csrf_token": T}, follow_redirects=False); assert r.status_code == 303
        p = q("SELECT * FROM problems WHERE id=?", (pid,), one=True); c = q("SELECT * FROM changes WHERE id=?", (p["fix_change_id"],), one=True)
        assert p["status"] == "Fix Scheduled" and c["org_id"] == oa and c["status"] == "Draft" and "Expired relay certificate" in c["description"] and re.fullmatch(r"CHG-\d{4}", c["change_key"])
        ok("Raise Permanent-Fix Change: Draft CHG pre-filled from root cause, same customer, problem -> Fix Scheduled")
        # failed change spawn
        assert "PRB-" in cn.get(f"/changes/{c['id']}").text
        fc = ex("INSERT INTO changes(title,change_type,risk,requester,status,org_id,close_code) VALUES('Core switch upgrade','Normal','High','neta','Failed - Backed Out',?,'Unsuccessful')", (oa,))
        assert "Create Problem / RCA" in cn.get(f"/changes/{fc}").text
        r = cn.post(f"/problems/from/change/{fc}", data={"csrf_token": T}, follow_redirects=False); assert r.status_code == 303
        assert q("SELECT COUNT(*) n FROM problems WHERE origin_kind='change' AND origin_id=? AND org_id=?", (fc, oa), one=True)["n"] == 1
        ok("failed change shows + spawns Create Problem / RCA")
        # report
        r = cn.get(f"/problems/{pid}/report"); assert r.status_code == 200 and "Root Cause Analysis" in r.text and "Relay certificate expired" in r.text and "Monitor relay cert expiry" in r.text
        assert cc.get(f"/problems/{pid}/report").status_code == 403
        ok("RCA report: printable HTML with 5-Whys, actions, links, audit trail; staff only")
        # ---- KB isolation + workflow
        def kbsave(cl, tk, **kw): return cl.post("/kb/save", data={"title": kw.pop("title"), "body": kw.pop("body", "## Steps\nreset"), "org_id": str(oa), "csrf_token": tk, **kw}, follow_redirects=False)
        kbsave(cn, T, title="Reset your VPN password", audience="Self-Service", status="Draft", tags="vpn")
        kbsave(cn, T, title="VPN concentrator internal runbook", audience="Internal", status="Published", tags="vpn")
        ss = q("SELECT * FROM kb_articles WHERE title='Reset your VPN password'", one=True); intl = q("SELECT * FROM kb_articles WHERE title='VPN concentrator internal runbook'", one=True)
        assert ss["status"] == "Draft" and ss["next_review"]
        assert cc.post("/kb/save", data={"title": "cust article", "org_id": str(oa), "csrf_token": TC}, follow_redirects=False).status_code == 403
        assert cc.get("/kb/new").status_code == 403 and cc.get(f"/kb/a/{intl['id']}").status_code == 404 and cc.get(f"/kb/a/{ss['id']}").status_code == 404
        cn.post(f"/kb/a/{ss['id']}/workflow", data={"action": "submit", "csrf_token": T})
        assert q("SELECT status FROM kb_articles WHERE id=?", (ss["id"],), one=True)["status"] == "In Review"
        cn.post(f"/kb/a/{ss['id']}/workflow", data={"action": "approve", "csrf_token": T})
        assert q("SELECT status FROM kb_articles WHERE id=?", (ss["id"],), one=True)["status"] == "In Review"
        cr.post(f"/kb/a/{ss['id']}/workflow", data={"action": "approve", "next_review": "2027-06-30", "csrf_token": TR})
        a = q("SELECT * FROM kb_articles WHERE id=?", (ss["id"],), one=True); assert a["status"] == "Published" and a["approved_by"] == "netr" and a["next_review"] == "2027-06-30"
        acts = [r["action"] for r in q("SELECT action FROM kb_reviews WHERE article_id=? ORDER BY id", (ss["id"],))]; assert acts[-2:] == ["submit", "approve"]
        try: ex("UPDATE kb_reviews SET who='x'"); raise SystemExit("kb_reviews update allowed")
        except Exception as e: assert "append-only" in str(e)
        assert cb.post(f"/kb/a/{ss['id']}/workflow", data={"action": "archive", "csrf_token": TB}).status_code in (403, 404)
        ok("KB workflow Draft -> In Review -> Published; author cannot self-approve; second reviewer approves with next review date; append-only review trail")
        tx = cc.get("/kb").text; assert "Reset your VPN password" in tx and "internal runbook" not in tx
        assert cc.get(f"/kb/a/{ss['id']}").status_code == 200 and cc.get(f"/kb/a/{intl['id']}").status_code == 404 and cc.get(f"/kb/a/{intl['id']}/export").status_code == 404
        tx = cc.get("/kb?s=vpn").text; assert "internal runbook" not in tx
        assert "Reset your VPN password" not in ccb.get("/kb").text
        ok("customers see only Published Self-Service articles in their tenant (list, search, view, export); Internal runbooks 404")
        ex("UPDATE kb_articles SET next_review='2020-01-01' WHERE id=?", (intl["id"],))
        tx = cn.get("/kb?stale=1").text; assert "internal runbook" in tx and "Reset your VPN password" not in tx and "Review overdue" in tx
        assert kb.is_stale(q("SELECT * FROM kb_articles WHERE id=?", (intl["id"],), one=True))
        ok("stale filter: past Next Review Date articles flagged + filtered")
        # suggestions + share
        r = cn.post("/tickets/new", data={"title": "VPN password expired", "org_id": str(oa), "csrf_token": T}, follow_redirects=False)
        t3 = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1))
        pn = kb.panel("ticket", t3, "VPN password expired"); assert ss["id"] in [x["id"] for x in pn["suggested"]]
        assert intl["id"] not in [x["id"] for x in kb.panel("ticket", t3, "vpn concentrator runbook", True)["suggested"]]
        assert f"/kb/a/{ss['id']}/share/{t3}" in cn.get(f"/tickets/{t3}").text
        cn.post(f"/kb/a/{ss['id']}/share/{t3}", data={"csrf_token": T})
        assert q("SELECT COUNT(*) n FROM ticket_notes WHERE ticket_id=? AND visibility='customer' AND note LIKE '%/portal/kb/%'", (t3,), one=True)["n"] == 1
        cn.post(f"/kb/a/{intl['id']}/share/{t3}", data={"csrf_token": T})
        assert q("SELECT COUNT(*) n FROM ticket_notes WHERE ticket_id=? AND visibility='customer'", (t3,), one=True)["n"] == 1
        ok("ticket KB suggestions (title/service/tags; customers Self-Service only) + Attach & share (Internal never shared)")
        # create KB from resolved ticket
        cn.post(f"/tickets/{t3}/notes", data={"note": "Reset password in the directory and re-enrolled MFA", "visibility": "internal", "csrf_token": T})
        ex("UPDATE tickets SET status='Resolved' WHERE id=?", (t3,))
        assert "Create KB from resolved ticket" in cn.get(f"/tickets/{t3}").text
        assert cc.post(f"/kb/from-ticket/{t3}", data={"csrf_token": TC}).status_code == 403
        r = cn.post(f"/kb/from-ticket/{t3}", data={"csrf_token": T}, follow_redirects=False); assert r.status_code == 303
        d = q("SELECT * FROM kb_articles WHERE source_ticket=?", (t3,), one=True)
        assert d["status"] == "Draft" and d["audience"] == "Internal" and d["org_id"] == oa and "re-enrolled MFA" in d["body"]
        ok("Create KB from resolved ticket: Draft Internal article pre-filled from resolution notes, same customer")
        # ---- portal
        tx = cc.get("/portal").text
        assert 'class="portal-top' in tx and 'aside class="side' not in tx and "Reset your VPN password" in tx
        assert "internal runbook" not in cc.get("/portal?s=vpn").text and "Reset your VPN password" in cc.get("/portal?s=vpn").text
        assert cc.get(f"/portal/kb/{intl['id']}").status_code == 404 and cc.get(f"/portal/kb/{ss['id']}").status_code == 200
        _n = q("SELECT COUNT(*) n FROM tickets", one=True)["n"]; cc.post("/portal/submit", data={"kind": "Issue", "title": "x", "csrf_token": "forged"}, headers={"X-CSRF-Token": "forged"}, follow_redirects=False); assert q("SELECT COUNT(*) n FROM tickets", one=True)["n"] == _n
        r = cc.post("/portal/submit", data={"kind": "Request", "title": "Need a monitor", "description": "second screen", "urgency": "It can wait", "csrf_token": TC}, follow_redirects=False)
        assert r.status_code == 303, (r.status_code, r.text[:300]); pt = int(re.search(r"/portal/t/(\d+)", r.headers["location"]).group(1)); t = q("SELECT * FROM tickets WHERE id=?", (pt,), one=True)
        assert t["ticket_type"] == "Service Request" and t["ticket_key"].startswith("REQ-") and t["org_id"] == oa and t["requester"] == "cust" and t["priority"] == "P4"
        r = cc.post("/portal/submit", data={"kind": "Issue", "title": "Laptop will not boot", "urgency": "It is stopping my work", "csrf_token": TC}, follow_redirects=False)
        pi = int(re.search(r"/portal/t/(\d+)", r.headers["location"]).group(1)); assert q("SELECT ticket_key, priority FROM tickets WHERE id=?", (pi,), one=True)["ticket_key"].startswith("INC-")
        cn.post(f"/tickets/{pi}/notes", data={"note": "SECRET-INTERNAL disk failing", "visibility": "internal", "csrf_token": T})
        cn.post(f"/tickets/{pi}/notes", data={"note": "Replacement laptop is on its way", "visibility": "customer", "csrf_token": T})
        tx = cc.get(f"/portal/t/{pi}").text; assert "Replacement laptop" in tx and "SECRET-INTERNAL" not in tx
        assert ccb.get(f"/portal/t/{pi}").status_code == 404 and cc.get(f"/portal/t/{tid}").status_code == 404
        cc.post(f"/portal/t/{pi}/reply", data={"note": "Thanks!", "csrf_token": TC})
        assert q("SELECT visibility FROM ticket_notes WHERE ticket_id=? AND note='Thanks!'", (pi,), one=True)["visibility"] == "customer"
        assert "Laptop will not boot" in cc.get("/portal").text and "Laptop will not boot" not in ccb.get("/portal").text
        ok("portal: no staff sidebar, Self-Service KB only, plain-English INC/REQ submit (tenant + priority set), own tickets only, no internal notes, replies")
        ex("INSERT INTO sp_incidents(title,kind,impact,status,start,created,who,org_id,public) VALUES('Email degraded','incident','Major','Investigating',?,?,?,?,1)", (itsm.now(), itsm.now(), "neta", oa))
        assert "Email degraded" in cc.get("/portal").text and "Email degraded" not in ccb.get("/portal").text
        ok("portal shows active status page notices for the requester's tenant only")
        assert cc.get("/services").status_code == 403 and cc.get("/tickets/%d/war-room" % tid).status_code == 403
        assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'problem %'", one=True)["n"] >= 3 and q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'KB #% approve%'", one=True)["n"] == 1
        ok("audit log entries for problem + KB transitions; staff endpoints stay 403 for customers")

if __name__ == "__main__":
    test_itsm_phase2(); print("ALL ITSM PHASE 2 PASS")
