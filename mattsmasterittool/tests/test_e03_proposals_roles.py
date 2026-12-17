"""E-03 RBAC for /proposals: the Proposal role has full access; BD reads only (no create, edit or delete);
Finance, PM and global admins keep their access; customers, Network, Pricing and other business roles stay refused; CSRF stays enforced.
Run: python tests/test_e03_proposals_roles.py (or pytest)."""
import os, sys, re, tempfile, pathlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, conn
def ok(m): print("PASS", m)
PW = "Pw-12345678!x"

def login(cl, un):
    m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get("/login").text)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})

def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

def snapshot():
    return (q("SELECT COUNT(*) n FROM bd_opps", one=True)["n"], q("SELECT * FROM bd_opps ORDER BY id"), q("SELECT * FROM bd_requirements ORDER BY id"),
            q("SELECT * FROM bd_pricing ORDER BY id"), q("SELECT COUNT(*) n FROM bd_activity", one=True)["n"])

def test_e03_proposals_roles():
    with TestClient(app):
        users = {"e3_adm": ("Admin", 1), "e3_prop": ("Proposal", 0), "e3_bd": ("BD", 0), "e3_bdfin": ("BD,Finance", 0), "e3_bdprop": ("BD,Proposal", 0),
                 "e3_fin": ("Finance", 0), "e3_pm": ("PM", 0), "e3_net": ("Network", 0), "e3_cust": ("Customer", 0), "e3_pric": ("Pricing", 0),
                 "e3_ctr": ("Contracts", 0)}
        org = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('E03 Org', NULL, '2026-01-01')")
        cust = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('E03 Customer Org', NULL, '2026-01-01')")
        for un, (g, p) in users.items():
            ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, un + "@x.invalid", g, p))
            with conn() as k: k.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (un, org))
        C = {un: TestClient(app) for un in users}
        for un in users: login(C[un], un)
        TK = {un: tok(cl) for un, cl in C.items()}
        P = lambda un, url, csrf=True, **d: C[un].post(url, data={**d, **({"csrf_token": TK[un]} if csrf else {})}, follow_redirects=False)
        loc = lambda r: r.headers.get("location", "")

        # ---- Proposal: full access
        r = P("e3_prop", "/proposals/new", name="Proposal role opportunity", opp_type="RFP"); assert r.status_code == 303, r.status_code
        oid = int(re.search(r"/proposals/(\d+)", loc(r)).group(1)); ok("Proposal: creates an opportunity")
        for p in ("/proposals", f"/proposals/{oid}", f"/proposals/{oid}?tab=compliance", f"/proposals/{oid}?tab=pricing", f"/proposals/{oid}?tab=scorecard"):
            t = C["e3_prop"].get(p); assert t.status_code == 200, (p, t.status_code)
        assert 'id="opp-new"' in C["e3_prop"].get("/proposals").text and 'id="stage-form"' in C["e3_prop"].get(f"/proposals/{oid}").text
        assert P("e3_prop", f"/proposals/{oid}/edit", name="Proposal role opportunity (edited)").status_code == 303
        assert q("SELECT name FROM bd_opps WHERE id=?", (oid,), one=True)["name"] == "Proposal role opportunity (edited)"
        assert P("e3_prop", f"/proposals/{oid}/stage", stage="Bid / No-Bid").status_code == 303
        assert P("e3_prop", f"/proposals/{oid}/requirements", lines="R1 | Provide a plan", req_type="Must").status_code == 303
        rid = q("SELECT id FROM bd_requirements WHERE opp_id=?", (oid,), one=True)["id"]
        assert P("e3_prop", f"/proposals/{oid}/requirements/{rid}", response_status="Compliant", owner="e3_prop").status_code == 303
        assert P("e3_prop", f"/proposals/{oid}/pricing", category="Labor", description="Proposal labor", qty="10").status_code == 303
        lid = q("SELECT id FROM bd_pricing WHERE opp_id=?", (oid,), one=True)["id"]
        assert P("e3_prop", f"/proposals/{oid}/pricing/{lid}/delete").status_code == 303 and not q("SELECT 1 FROM bd_pricing WHERE id=?", (lid,), one=True)
        ok("Proposal: reads every tab, edits, moves stage, adds and updates requirements, adds and removes pricing lines")
        assert C["e3_prop"].get(f"/proposals/{oid}/won").status_code == 403 and P("e3_prop", f"/proposals/{oid}/won/launch").status_code == 403
        ok("Proposal: the Won transition launch stays global-administrator only (same as Finance / PM)")
        assert P("e3_prop", "/proposals/new", csrf=False, name="proposal nocsrf").status_code in (400, 403) and not q("SELECT 1 FROM bd_opps WHERE name='proposal nocsrf'", one=True)
        ok("Proposal: POST without a CSRF token is refused")

        # ---- BD: read only
        for p in ("/proposals", f"/proposals/{oid}", f"/proposals/{oid}?tab=compliance", f"/proposals/{oid}?tab=pricing", f"/proposals/{oid}?tab=scorecard", f"/proposals/{oid}?tab=activity"):
            t = C["e3_bd"].get(p); assert t.status_code == 200, (p, t.status_code)
        t = C["e3_bd"].get("/proposals").text; assert 'id="opp-new"' not in t and 'id="ro-note"' in t
        for tab in ("overview", "compliance", "pricing", "scorecard"):
            t = C["e3_bd"].get(f"/proposals/{oid}?tab={tab}").text
            assert 'method="post" action="/proposals/' not in t and 'id="ro-note"' in t, tab
        ok("BD: reads the pipeline and every opportunity tab; no create, edit or delete forms shown")
        before = snapshot()
        writes = [("/proposals/new", {"name": "bd created"}), (f"/proposals/{oid}/edit", {"name": "bd edited"}), (f"/proposals/{oid}/stage", {"stage": "Won"}),
                  (f"/proposals/{oid}/score", {}), (f"/proposals/{oid}/decision", {"decision": "Bid", "password": PW}),
                  (f"/proposals/{oid}/requirements", {"lines": "bd line", "req_type": "Must"}), (f"/proposals/{oid}/requirements/{rid}", {"response_status": "Exception", "owner": "e3_bd"}),
                  (f"/proposals/{oid}/pricing", {"category": "Labor", "description": "bd labor", "qty": "1"}), (f"/proposals/{oid}/pricing/1/delete", {})]
        for url, d in writes:
            r = P("e3_bd", url, **d); assert r.status_code == 403, (url, r.status_code)
        assert snapshot() == before; ok(f"BD: all {len(writes)} write actions answer 403 and nothing changes")
        assert C["e3_bd"].get(f"/proposals/{oid}/won").status_code == 403 and P("e3_bd", f"/proposals/{oid}/won/launch").status_code == 403
        r = P("e3_bd", "/proposals/new", csrf=False, name="bd nocsrf"); assert r.status_code in (400, 403) and snapshot() == before; ok("BD: Won transition refused; POST without CSRF refused")

        # ---- unchanged for everyone else
        for un in ("e3_adm", "e3_fin", "e3_pm", "e3_bdfin", "e3_bdprop"):
            assert C[un].get("/proposals").status_code == 200 and 'id="opp-new"' in C[un].get("/proposals").text, un
            assert P(un, "/proposals/new", name=f"{un} opportunity").status_code == 303, un
        ok("global admin, Finance, PM, BD+Finance and BD+Proposal keep full access (BD read-only only applies without a write role)")
        for un in ("e3_net", "e3_cust", "e3_pric", "e3_ctr"):
            assert C[un].get("/proposals").status_code == 403 and C[un].get(f"/proposals/{oid}").status_code == 403, un
            assert P(un, "/proposals/new", name=f"{un} opportunity").status_code == 403, un
        assert not q("SELECT 1 FROM bd_opps WHERE name LIKE 'e3_%opportunity' AND name NOT IN ('e3_adm opportunity','e3_fin opportunity','e3_pm opportunity','e3_bdfin opportunity','e3_bdprop opportunity')", one=True)
        ok("Network, Customer, Pricing and Contracts stay refused (GET and POST)")
        from app.p4 import proposals as BD
        assert BD._provider({"username": "nobody", "group_list": ["Customer"]}) is False   # customer-only accounts are never provider-side

if __name__ == "__main__":
    test_e03_proposals_roles(); print("ALL E03 PROPOSALS ROLES PASS")
