"""Single-team installs get one organization: org-less records move into it, staff become members, plain-English scope errors; multi-org installs untouched."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
os.environ.pop("MMIT_E2E", None)
from app.db import q, ex, hashpw
from app.p4 import tenancy as ten
from fastapi import HTTPException
aid = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('LAB-SRV-01','Server','192.0.2.50','up',0)")
tid = ex("INSERT INTO tickets(title,status,priority,group_name) VALUES('t','New','P3','Server')")
for un, g, pa in (("eng1", "Server", 0), ("cust1", "Customer", 0), ("boss", "Admin", 1), ("nogroup", "", 0)):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw("x"), un, un + "@lab.invalid", g, pa))
assert ten.scope_for_user("eng1")["deny"]
did = ten.ensure_default_org()
assert did and q("SELECT name FROM orgs WHERE id=?", (did,), one=True)["name"] == "My Organization"
assert q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True)["org_id"] == did
assert q("SELECT org_id FROM tickets WHERE id=?", (tid,), one=True)["org_id"] == did
# a host enrolled through an agent token joins the default org straight away
from app import agents
_eid, _tok = agents.new_enrollment("t", "windows", "boss", owner_group="Server")
res, err = agents.enroll(_tok, {"hostname": "WIN-NEW-01", "ip": "192.0.2.77", "platform": "windows", "os": "Microsoft Windows Server 2025 Datacenter 10.0.26100"}, "192.0.2.77")
assert not err and q("SELECT org_id FROM assets WHERE id=?", (res["asset_id"],), one=True)["org_id"] == did, err
print("PASS a newly enrolled agent host joins the default org at once")
mem = {r["username"] for r in q("SELECT username FROM org_members WHERE org_id=?", (did,))}
assert mem == {"eng1"}, mem
sc = ten.scope_for_user("eng1"); assert not sc["deny"] and did in sc["allowed"]
print("PASS no orgs -> 'My Organization' created, org-less asset + ticket moved in, staff (not customers/admins/no-role) made members")
a2 = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('NEW-01','Server','192.0.2.51','up',0)")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES('eng2','x','e','e2@lab.invalid','Network')")
assert ten.ensure_default_org() == did and q("SELECT org_id FROM assets WHERE id=?", (a2,), one=True)["org_id"] == did
assert q("SELECT 1 FROM org_members WHERE username='eng2'", one=True) and len(q("SELECT id FROM orgs")) == 1
print("PASS new assets and new staff users join the install's organization on the next tick (idempotent, one org)")
ex("INSERT INTO orgs(name) VALUES('Tenant B')")
a3 = ex("INSERT INTO assets(name,type,ip,status,demo) VALUES('MSP-01','Server','192.0.2.52','up',0)")
assert ten.ensure_default_org() is None and q("SELECT org_id FROM assets WHERE id=?", (a3,), one=True)["org_id"] is None
print("PASS a second organization switches it off: multi-tenant installs keep explicit assignment")
from app.main_p3 import _order_org
u = {"username": "eng1", "is_platform_admin": False}
try: _order_org(u, [a3]); raise SystemExit("expected 404")
except HTTPException as e: assert e.status_code == 404 and "organization" in e.detail and "admin" in e.detail, e.detail
assert _order_org(u, [aid]) == did
print("PASS out-of-scope asset gives a plain-English 404 (no existence leak); in-scope asset resolves to the org")
try: ten.require_org_access(u, None); raise SystemExit("expected 403")
except HTTPException as e: assert e.status_code == 403 and "Ask an admin" in e.detail
print("ALL DEFAULT ORG PASS")

# changes opened from drift/findings/certs (no org on the insert) adopt their asset's org so the opener can see them at once
from app.p4 import chgctl
cid = ex("INSERT INTO changes(title,description,change_type,risk,requester,status,backout) VALUES('Review config drift','d','Emergency','Medium','eng1','Pending Approval','b')")
ex("INSERT INTO change_items(change_id,kind,ref_id,label) VALUES(?,?,?,?)", (cid, "asset", aid, "LAB-SRV-01"))
chgctl.set_steps(cid, "Network")
assert ten.q_raw("SELECT org_id FROM changes WHERE id=?", (cid,))[0]["org_id"] == did
assert ten.q_raw("SELECT COUNT(*) n FROM change_approvals WHERE change_id=?", (cid,))[0]["n"] >= 1
print("PASS drift/finding changes adopt the asset's org and get approval steps")

# a renewed certificate's deploy change belongs to the cert's org
from app import certs as _certs
if not _certs.ca_exists(): _certs.ca_create("Unit Test CA")
_certs.ca_issue("w3-unit.lab.invalid", "w3-unit.lab.invalid", owner_group="Network", asset_id=aid)
_c = q("SELECT * FROM certs WHERE name='w3-unit.lab.invalid' ORDER BY id DESC LIMIT 1", one=True) or ten.q_raw("SELECT * FROM certs WHERE name='w3-unit.lab.invalid' ORDER BY id DESC LIMIT 1")[0]
ex("UPDATE certs SET org_id=? WHERE id=?", (did, _c["id"])); _c = ten.q_raw("SELECT * FROM certs WHERE id=?", (_c["id"],))[0]
_chg = _certs.renew(_c, "eng1")
assert ten.q_raw("SELECT org_id FROM changes WHERE id=?", (_chg,))[0]["org_id"] == did
print("PASS a certificate renewal's deploy change lands in the cert's org")

# agent-stopped alert tells a Windows admin where to look
from app import monitor
_wa = q("SELECT * FROM assets WHERE id=?", (res["asset_id"],), one=True)
assert "'MMIT Agent' scheduled task" in monitor.down_message(_wa, "agent-timeout")
assert "systemctl status mmit-agent" in monitor.down_message({"id": aid, "name": "x", "ip": "192.0.2.1"}, "agent-timeout")
print("PASS agent-stopped alert names the Windows scheduled task / Linux service")
