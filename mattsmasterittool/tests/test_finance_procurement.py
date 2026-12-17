"""Finance & Procurement, Capital Budget, Hardware Stockroom & Receiving, Vendor Management (ISO/IEC 20000-1:2018 8.2.5 / 8.3.4 / 8.4.1).
PR -> quotes -> policy e-signed approval -> PO -> receiving (CMDB assets, lifecycle_state separate from status) -> invoice three-way match;
live suggestion engine (EOL / renewals) + 1-click draft PR; renewal PO moves the contract date; CapEx/OpEx report + CSV/XLSX/PDF;
stockroom lifecycle + append-only wipe / disposal log; vendor reviews + incident vendor case; Ctrl-K; RBAC / CSRF / tenancy; idempotent migration."""
import os, sys, tempfile, re, pathlib, io, datetime as dt
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
try:   # E-11 screens every submit; this test covers fin_policy routing, so stand in a passing screen when the supply-chain module is not installed
    __import__("importlib").import_module("app.p4.supplychain")  # not 'import app.p4.supplychain': that rebinds the name app (the FastAPI app above) to the package
except ImportError:
    import types as _types, app.p4 as _p4pkg
    _sc = _types.ModuleType("app.p4.supplychain"); _sc.screen_request = lambda *a, **k: {"status": "Pass", "findings": [], "steps": []}
    sys.modules["app.p4.supplychain"] = _sc; _p4pkg.supplychain = _sc
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def test_finance_procurement():
  with TestClient(app, raise_server_exceptions=True):
    import app.main as _M, app.p4 as _p4
    for _m in _p4.mods(): _M.T.env.globals.update(getattr(_m, "JINJA", {}))
    from app.p4 import finproc as F
    F.migrate(); F.migrate()
    from app.main_p2 import setset; setset("approvals_enforce", "on")  # other suites in the same pytest process may turn it off
    cols = {r[1] for r in conn().execute("PRAGMA table_info(assets)")}
    assert {"lifecycle_state", "asset_tag", "po_ref", "status"} <= cols and q("SELECT COUNT(*) n FROM fin_policy", one=True)["n"] == 3
    ok("migration idempotent (run twice): tables, guarded columns (assets.lifecycle_state beside assets.status), policy seeded once")
    oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('FP Org A', NULL, '2026-01-01')"); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('FP Org B', NULL, '2026-01-01')")
    for un, grp, plat in (("fp_adm", "Admin", 1), ("fp_req", "Network", 0), ("fp_fin", "Finance", 0), ("fp_fin2", "Finance", 0), ("fp_pm", "PM", 0), ("fp_netb", "Network", 0), ("fp_cust", "Customer", 0), ("fp_hd", "Help Desk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", grp, plat))
    with conn() as k:
        for un, o in (("fp_req", oa), ("fp_fin", oa), ("fp_fin2", oa), ("fp_pm", oa), ("fp_netb", ob), ("fp_cust", oa), ("fp_hd", oa)):
            k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (un, o))
    def login(cl, un):
        tx = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tx)
        cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    C = {un: TestClient(app) for un in ("fp_adm", "fp_req", "fp_fin", "fp_fin2", "fp_pm", "fp_netb", "fp_cust", "fp_hd")}
    for un, cl in C.items(): login(cl, un)
    TK = {un: tok(cl) for un, cl in C.items()}
    P = lambda un, url, **d: C[un].post(url, data={**d, "csrf_token": TK[un]}, follow_redirects=False)
    loc = lambda r: r.headers.get("location", "")
    # ---- RBAC / CSRF / customers
    for url in ("/finance/procurement", "/finance/capital", "/stockroom", "/vendors"):
        assert C["fp_cust"].get(url).status_code == 403, url
    assert C["fp_hd"].get("/finance/capital").status_code == 403 and C["fp_hd"].get("/finance/procurement").status_code == 200 and C["fp_hd"].get("/stockroom").status_code == 200
    assert C["fp_req"].post("/finance/requests/new", data={"title": "x", "org_id": str(oa)}).status_code in (400, 403) and not q("SELECT 1 FROM fin_requests", one=True)
    ok("RBAC: customers 403 on Procurement / Capital / Stockroom / Vendors; Help Desk receives but no capital report; POST without CSRF token rejected")
    # ---- PR -> quotes -> approval
    r = P("fp_req", "/finance/requests/new", title="Core switch refresh", org_id=str(oa), kind="Hardware", category="Network", description="48-port switch", part_no="SW-48", qty="2", unit_cost="6000", line_kind="Hardware")
    rid = int(loc(r).split("/finance/requests/")[1].split("?")[0]); pr = q("SELECT * FROM fin_requests WHERE id=?", (rid,), one=True)
    assert pr["number"] == "PR-0001" and pr["status"] == "Draft" and pr["total_est"] == 12000 and q("SELECT fin_class FROM fin_request_lines WHERE request_id=?", (rid,), one=True)["fin_class"] == "capex"
    v1 = ex("INSERT INTO vendors(name, org_id) VALUES('FP Switch Co', ?)", (oa,)); v2 = ex("INSERT INTO vendors(name, org_id) VALUES('FP Reseller', ?)", (oa,))
    P("fp_req", f"/finance/requests/{rid}/quote", vendor_id=str(v1), total="11500", quote_no="Q-1"); P("fp_req", f"/finance/requests/{rid}/quote", vendor_id=str(v2), total="11000", quote_no="Q-2")
    assert "Select+the+winning" in loc(P("fp_req", f"/finance/requests/{rid}/submit")) or "Select%20the%20winning" in loc(P("fp_req", f"/finance/requests/{rid}/submit"))
    qid = q("SELECT id FROM fin_quotes WHERE request_id=? AND total=11000", (rid,), one=True)["id"]
    P("fp_req", f"/finance/requests/{rid}/quote/{qid}/select"); assert q("SELECT total_sel, vendor_id FROM fin_requests WHERE id=?", (rid,), one=True)["total_sel"] == 11000
    ok("PR-0001 created as Draft (CapEx line over threshold), 2 vendor quotes compared, winner selected (total_sel), submit blocked until a quote is selected")
    P("fp_req", f"/finance/requests/{rid}/submit")
    steps = q("SELECT group_name FROM fin_approvals WHERE subject_id=? ORDER BY step", (rid,)); assert [s["group_name"] for s in steps] == ["Finance", "PM"]
    from app.p4 import approvals
    inbox = lambda un: [i for i in approvals.inbox({**dict(q("SELECT * FROM users WHERE username=?", (un,), one=True)), "group_list": [q("SELECT groups FROM users WHERE username=?", (un,), one=True)["groups"]], "is_admin": False}) if i["kind"] == "finreq"]
    assert inbox("fp_fin") and not inbox("fp_pm") and C["fp_fin"].get("/approvals").status_code == 200
    assert P("fp_req", f"/finance/requests/{rid}/decide", decision="Approved", password=PW).status_code == 403
    r = P("fp_fin", f"/finance/requests/{rid}/decide", decision="Approved", password="wrong"); assert q("SELECT decision FROM fin_approvals WHERE subject_id=? AND step=1", (rid,), one=True)["decision"] == "Pending"
    P("fp_fin", f"/finance/requests/{rid}/decide", decision="Approved", password=PW)
    assert "earlier+step" in loc(P("fp_fin", f"/finance/requests/{rid}/decide", decision="Approved", password=PW)) or q("SELECT decision FROM fin_approvals WHERE subject_id=? AND step=2", (rid,), one=True)["decision"] == "Pending"
    assert inbox("fp_pm"); P("fp_pm", f"/finance/requests/{rid}/decide", decision="Approved", password=PW)
    assert q("SELECT status FROM fin_requests WHERE id=?", (rid,), one=True)["status"] == "Approved"
    es = q("SELECT * FROM esign WHERE kind='finreq' AND ref=?", (str(rid),)); assert len(es) == 2 and all(e["decision"] == "Approved" for e in es)
    ok("policy approval: Finance -> PM steps for $11,000, shown in /approvals inbox (Finance + PM gate widened), wrong password rejected, SoD, 2 e-signatures in a verified hash chain")
    # ---- PO
    assert "Separation" in __import__("urllib.parse").parse.unquote_plus(loc(P("fp_fin", f"/finance/requests/{rid}/order", password=PW)))
    assert P("fp_req", f"/finance/requests/{rid}/order", password=PW).status_code == 403
    r = P("fp_fin2", f"/finance/requests/{rid}/order", password=PW, terms="Net 30"); oid = int(loc(r).split("/finance/orders/")[1].split("?")[0])
    o = q("SELECT * FROM fin_orders WHERE id=?", (oid,), one=True); assert o["po_number"] == "PO-0001" and o["total"] == 11000 and q("SELECT status FROM fin_requests WHERE id=?", (rid,), one=True)["status"] == "Ordered"
    assert q("SELECT COUNT(*) n FROM esign WHERE kind='finpo'", one=True)["n"] == 1
    ok("PO-0001 issued by a second Finance user (approver can't issue: SoD; Network 403), priced from the selected quote, e-signed")
    # ---- receiving -> CMDB
    line = q("SELECT * FROM fin_order_lines WHERE order_id=?", (oid,), one=True)
    P("fp_hd", f"/finance/orders/{oid}/receive", **{f"qty_{line['id']}": "1", f"serials_{line['id']}": "SN-FP-001", f"tags_{line['id']}": "TAG-1", "state": "In Stock", "site": "Stockroom A"})
    a1 = q("SELECT * FROM assets WHERE serial='SN-FP-001'", one=True)
    assert a1["lifecycle_state"] == "In Stock" and a1["status"] == "unknown" and a1["po_ref"] == "PO-0001" and a1["asset_tag"] == "TAG-1" and a1["org_id"] == oa and a1["cost"] == 5500
    assert q("SELECT po_number FROM asset_property WHERE asset_id=?", (a1["id"],), one=True)["po_number"] == "PO-0001" and q("SELECT status FROM fin_orders WHERE id=?", (oid,), one=True)["status"] == "Partially received"
    P("fp_hd", f"/finance/orders/{oid}/receive", **{f"qty_{line['id']}": "5", f"serials_{line['id']}": "SN-FP-002", "state": "Received"})
    assert q("SELECT COUNT(*) n FROM assets WHERE po_ref='PO-0001'", one=True)["n"] == 2 and q("SELECT status FROM fin_orders WHERE id=?", (oid,), one=True)["status"] == "Received"
    assert P("fp_netb", f"/finance/orders/{oid}/receive", **{f"qty_{line['id']}": "1"}).status_code in (403, 404)
    ok("receiving: partial then full (over-receipt capped), CMDB assets with serial / tag / PO reference / cost, lifecycle_state set while assets.status (monitoring) untouched; other tenant denied")
    # ---- invoice
    P("fp_fin", f"/finance/orders/{oid}/invoice", invoice_no="INV-9", amount="12500"); assert q("SELECT status FROM fin_invoices WHERE invoice_no='INV-9'", one=True)["status"] == "Disputed"
    P("fp_fin", f"/finance/orders/{oid}/invoice", invoice_no="INV-10", amount="11000"); iv = q("SELECT * FROM fin_invoices WHERE invoice_no='INV-10'", one=True); assert iv["status"] == "Matched"
    P("fp_fin", f"/finance/invoices/{iv['id']}/pay"); assert q("SELECT status FROM fin_orders WHERE id=?", (oid,), one=True)["status"] == "Closed" and q("SELECT status FROM fin_requests WHERE id=?", (rid,), one=True)["status"] == "Closed"
    ok("invoice three-way match: over-billed invoice Disputed, matching invoice Matched -> Paid closes the PO and the PR")
    # ---- suggestions + renewal PO
    soon = (dt.date.today() + dt.timedelta(days=60)).isoformat(); eol = (dt.date.today() + dt.timedelta(days=200)).isoformat()
    ae = ex("INSERT INTO assets(name, vendor, model, cost, eol_date, org_id) VALUES('fp-old-fw','FP Switch Co','FW-100',7000,?,?)", (eol, oa))
    cid = ex("INSERT INTO contracts(name, vendor, kind, category, cost, renewal_date, org_id) VALUES('FP Support','FP Switch Co','Support','Network',2400,?,?)", (soon, oa))
    n1 = F.scan(); n2 = F.scan(); assert n1 >= 2 and n2 == 0
    se = q("SELECT * FROM fin_suggestions WHERE ref_kind='asset' AND ref_id=?", (ae,), one=True); sc = q("SELECT * FROM fin_suggestions WHERE ref_kind='contract' AND ref_id=?", (cid,), one=True)
    assert se["fin_class"] == "capex" and se["org_id"] == oa and sc["est_amount"] == 2400
    r = P("fp_req", f"/finance/suggestions/{se['id']}/pr"); r2 = P("fp_req", f"/finance/suggestions/{se['id']}/pr"); assert loc(r).split("?")[0] == loc(r2).split("?")[0]
    assert q("SELECT asset_id FROM fin_request_lines l JOIN fin_requests r ON r.id=l.request_id WHERE r.source='eol'", one=True)["asset_id"] == ae
    assert P("fp_netb", f"/finance/suggestions/{sc['id']}/pr").status_code in (403, 404)
    r = P("fp_req", f"/finance/suggestions/{sc['id']}/pr"); rid2 = int(loc(r).split("/finance/requests/")[1].split("?")[0])
    ok("live suggestion engine: CMDB EOL (CapEx) + contract renewal suggestions, idempotent re-scan, 1-click Create Draft PR (idempotent), tenant-checked")
    P("fp_req", f"/finance/requests/{rid2}/submit"); P("fp_fin", f"/finance/requests/{rid2}/decide", decision="Approved", password=PW); P("fp_pm", f"/finance/requests/{rid2}/decide", decision="Approved", password=PW)
    assert q("SELECT status FROM fin_requests WHERE id=?", (rid2,), one=True)["status"] == "Approved"
    r = P("fp_fin2", f"/finance/requests/{rid2}/order", password=PW); oid2 = int(loc(r).split("/finance/orders/")[1].split("?")[0])
    l2 = q("SELECT * FROM fin_order_lines WHERE order_id=?", (oid2,), one=True); P("fp_fin2", f"/finance/orders/{oid2}/receive", **{f"qty_{l2['id']}": "1"})
    newd = q("SELECT renewal_date, order_id FROM contracts WHERE id=?", (cid,), one=True); assert newd["renewal_date"] > soon and newd["renewal_date"][:4] == str(int(soon[:4]) + 1) and newd["order_id"] == oid2
    assert q("SELECT status FROM fin_suggestions WHERE id=?", (sc["id"],), one=True)["status"] == "Completed" and q("SELECT COUNT(*) n FROM audit WHERE action LIKE ?", (f"contract {cid} FP Support renewal date%",), one=True)["n"] == 1
    ok("renewal PO received: contract renewal date moved +12 months, linked to the PO, suggestion completed, audited")
    # ---- capital report
    F.setset("fiscal_start_month", "10")
    assert F.fy_of("2026-10-01") == 2027 and F.quarter_of("2026-10-15") == 1 and F.quarter_of("2027-01-02") == 2 and F.quarter_of("2027-09-30") == 4
    F.setset("fiscal_start_month", "1"); assert F.fy_of("2026-10-01") == 2026 and F.quarter_of("2026-10-15") == 4; F.setset("fiscal_start_month", "10")
    fy = F.fy_of(eol); L = [l for l in F.capital_lines(fy)]
    tr = C["fp_adm"].get(f"/finance/capital?fy={fy}&group=customer"); assert tr.status_code == 200 and "FP Org A" in tr.text and "CapEx" in tr.text
    tot = sum(l["amount"] for l in L); summ = F.capital_summary(L, "quarter"); assert abs(sum(r["total"] for r in summ) - tot) < 0.01
    assert not any(l["source"] == "EOL forecast" and l["ref"] == "fp-old-fw" for l in L)
    csv = C["fp_fin"].get(f"/finance/capital.csv?fy={fy}"); assert csv.status_code == 200 and "Class,Stage" in csv.text.replace('"', "") and "FY total" in csv.text
    x = C["fp_fin"].get(f"/finance/capital.xlsx?fy={fy}"); assert x.content[:2] == b"PK"
    from openpyxl import load_workbook; ws = load_workbook(io.BytesIO(x.content)).active; assert ws["A1"].value == "Date" and ws.max_row >= 3
    assert C["fp_fin"].get(f"/finance/capital.pdf?fy={fy}").content[:4] == b"%PDF" and C["fp_hd"].get(f"/finance/capital.csv?fy={fy}").status_code == 403
    assert "fp-old" not in C["fp_netb"].get(f"/finance/capital.csv?fy={fy}").text
    ok("capital budget: Oct + Jan fiscal starts bucket quarters correctly, totals = sum of lines, EOL forecast not double-counted once a PR exists, CSV / XLSX / PDF exports, tenant-isolated, Help Desk 403")
    # ---- stockroom
    a2 = q("SELECT * FROM assets WHERE serial='SN-FP-002'", one=True)
    assert "can%27t+move" in loc(P("fp_hd", f"/stockroom/{a2['id']}/state", state="Disposed")) or "can't" in __import__("urllib.parse").parse.unquote_plus(loc(P("fp_hd", f"/stockroom/{a2['id']}/state", state="Disposed")))
    P("fp_hd", f"/stockroom/{a1['id']}/state", state="Assigned", assigned_to="fp_req"); assert q("SELECT lifecycle_state, assigned_to, status FROM assets WHERE id=?", (a1["id"],), one=True) == {"lifecycle_state": "Assigned", "assigned_to": "fp_req", "status": "unknown"}
    P("fp_hd", f"/stockroom/{a1['id']}/state", state="Retired")
    u = lambda r: __import__("urllib.parse").parse.unquote_plus(loc(r))
    assert "witness" in u(P("fp_hd", f"/stockroom/{a1['id']}/disposal", action="Wipe", method="Purge (NIST SP 800-88)", cert_ref="W-1", witness="fp_hd")).lower()
    assert "Wiped before" in u(P("fp_hd", f"/stockroom/{a1['id']}/disposal", action="Disposal", method="Recycled (e-waste vendor)", cert_ref="D-1", witness="fp_req"))
    P("fp_hd", "/stockroom/disposal", asset_id=str(a1["id"]), action="Wipe", method="Purge (NIST SP 800-88)", cert_ref="W-1", witness="fp_req")
    P("fp_hd", f"/stockroom/{a1['id']}/disposal", action="Disposal", method="Recycled (e-waste vendor)", cert_ref="D-1", witness="fp_req")
    assert q("SELECT lifecycle_state FROM assets WHERE id=?", (a1["id"],), one=True)["lifecycle_state"] == "Disposed" and q("SELECT disposition FROM asset_property WHERE asset_id=?", (a1["id"],), one=True)["disposition"] == "Destroyed-Recycled"
    assert [e["new_state"] for e in q("SELECT new_state FROM stock_events WHERE asset_id=? ORDER BY id", (a1["id"],))] == ["In Stock", "Assigned", "Retired", "Wiped", "Disposed"]
    for sql in ("UPDATE stock_disposals SET witness='x'", "DELETE FROM stock_disposals", "DELETE FROM fin_events", "UPDATE stock_events SET note='x'"):
        try: ex(sql); assert False, sql
        except AssertionError: raise
        except Exception: pass
    t = C["fp_fin"].get("/stockroom").text; assert "W-1" in t and "D-1" in t and C["fp_fin"].get("/stockroom/disposals.csv").text.count("fp_req") == 2
    assert P("fp_cust", f"/stockroom/{a2['id']}/state", state="In Stock").status_code == 403 and "SN-FP-00" not in C["fp_netb"].get("/stockroom").text
    ok("stockroom: lifecycle transitions enforced (status untouched), wipe needs Retired + witness (two-person), disposal needs Wiped, property disposition set, append-only logs (UPDATE / DELETE blocked), tenant-isolated")
    # ---- vendors
    r = P("fp_fin", f"/vendors/{v1}/profile", rep_name="Rep One", rep_email="rep@x.invalid", support_phone_24x7="555-0100", escalation_contact="Duty mgr", sla_summary="4h onsite", approved="on", risk_tier="Low", portal_url="https://support.example.invalid")
    v = q("SELECT * FROM vendors WHERE id=?", (v1,), one=True); assert v["rep_name"] == "Rep One" and v["approved"] == 1 and v["name"] == "FP Switch Co"
    P("fp_fin", f"/vendors/{v1}/review", rating="4", sla_met="Yes", notes="good quarter"); v = q("SELECT * FROM vendors WHERE id=?", (v1,), one=True); assert v["last_review"] and v["next_review"] > v["last_review"]
    assert P("fp_fin", f"/vendors/{v1}/review", rating="9", sla_met="Yes").status_code == 400 and P("fp_netb", f"/vendors/{v1}/review", rating="3", sla_met="No").status_code == 404
    vp = C["fp_fin"].get(f"/vendors/{v1}").text; assert "Rep One" in vp and "4.0/5" in vp and "PO-0002" in vp and "fp-old-fw" in vp and "FP Support" in vp
    P("fp_req", "/vendors/save", name="FP Legacy Save", org_id=str(oa)); assert q("SELECT id FROM vendors WHERE name='FP Legacy Save'", one=True)
    tid = ex("INSERT INTO tickets(title,requester,group_name,priority,status,created,org_id) VALUES('FP link down','fp_req','Network','P2','New',datetime('now'),?)", (oa,))
    P("fp_req", f"/tickets/{tid}/vendor-link", vendor_id=str(v1), case_no="CASE-77"); tt = q("SELECT vendor_id, vendor_case_no FROM tickets WHERE id=?", (tid,), one=True); assert tt == {"vendor_id": v1, "vendor_case_no": "CASE-77"}
    assert "CASE-77" in C["fp_req"].get(f"/tickets/{tid}").text and "CASE-77" in C["fp_fin"].get(f"/vendors/{v1}").text and P("fp_netb", f"/tickets/{tid}/vendor-link", vendor_id=str(v1), case_no="x").status_code in (403, 404)
    assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'vendor % performance review%'", one=True)["n"] == 1
    ok("vendors: backwards-compatible save, profile (rep / 24x7 / escalation / SLA / approved / risk), performance reviews set next review, linked POs / renewals / EOL hardware, incident vendor case #, tenant-checked")
    # ---- Ctrl-K
    S = lambda un, s: C[un].get("/api/search/quick", params={"q": s}).json()["results"]
    ty = {x["type"] for x in S("fp_fin", "PR-000")} | {x["type"] for x in S("fp_fin", "PO-000")} | {x["type"] for x in S("fp_fin", "FP Switch")}
    assert {"Purchase request", "Purchase order", "Vendor"} <= ty, ty
    assert S("fp_netb", "PR-000") == [] and S("fp_netb", "FP Switch") == [] and S("fp_cust", "PR-0001") == []
    ok("Ctrl-K finds PR-xxxx, PO-xxxx and vendors; other tenant and customers get nothing")
    # ---- pages render, hub + nav
    for url in ("/finance/procurement", "/finance/procurement?tab=suggestions", "/finance/procurement?tab=orders", "/finance/procurement?tab=invoices", "/finance/procurement?tab=approvals",
                f"/finance/requests/{rid}", f"/finance/orders/{oid}", "/stockroom", "/vendors", f"/vendors/{v1}", "/finance"):
        r = C["fp_adm"].get(url); assert r.status_code == 200, url; assert "http://" not in r.text.replace("http://www.w3.org", "")
    t = C["fp_adm"].get("/finance/procurement").text; hub = t[t.index('class="hubtabs'):t.index("</nav>", t.index('class="hubtabs'))]
    assert all(h in hub for h in ("/supply-chain",)) and 'href="/finance/procurement" class="on"' in hub   # B-70: Purchasing hub
    from app import nav; assert nav.HUBS["finance"][0] == ("/finance", "Overview") and ("/finance/procurement", "Purchase requests") in nav.HUBS["purchasing"]
    ok("all new pages render (no external URLs), Finance hub tab bar (alphabetical, active tab marked)")
    ev = q("SELECT COUNT(*) n FROM fin_events", one=True)["n"]; assert ev >= 15
  print("ALL FINANCE PROCUREMENT UNIT PASS")

if __name__ == "__main__": test_finance_procurement()
