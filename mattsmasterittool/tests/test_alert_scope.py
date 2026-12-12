"""Alert ownership + delivery isolation with FAKE transports (no network): A events never reach B or tenant hooks ambiguously."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-alertscope-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    if "vrf" not in {r[1] for r in c.execute("PRAGMA table_info(subnets)")}: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)", ("admin", hashpw("AdminPass1234!"), "A", "a@e", "Admin"))
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import tenancy as ten, licenses as lic
ten.migrate(); lic.migrate(); lic.migrate()
def ok(m): print("PASS", m)
ten.migrate(); lic.migrate()
import re, json, app.alerts as AL, app.cloud as cloud
def ok(m): print("PASS", m)
SENT = []
class FakeResp: status_code = 200
def fake_post(url, **k): SENT.append((url, k.get("json") or json.loads(k.get("content") or b"{}"))); return FakeResp()
class FakeSMTP:
    def __init__(self, *a, **k): pass
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def starttls(self): pass
    def login(self, *a): pass
    def send_message(self, m): SENT.append(("smtp:" + m["To"], {"message": m.get_content()}))
class Inline:
    def __init__(self, target=None, args=(), kwargs=None, daemon=None, **k): self.t, self.a, self.k = target, args, kwargs or {}
    def start(self): self.t(*self.a, **self.k)
import httpx, smtplib, threading
httpx.post = fake_post; AL.httpx.post = fake_post; ten.httpx.post = fake_post; AL.smtplib.SMTP = FakeSMTP
AL.threading.Thread = Inline; ten.threading.Thread = Inline; ten.time.sleep = lambda s: None
assert "org_id" in {r["name"] for r in ten.q_raw("PRAGMA table_info(alerts)")}; ok("alerts.org_id added by migrate")
O = {}
for n in ("A", "B", "C"):
    ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Al" + n, None, now())); O[n] = q("SELECT id FROM orgs WHERE name=?", ("Al" + n,), one=True)["id"]
def hook(org, url):
    with conn() as c: c.execute("INSERT INTO webhooks(org_id,url,secret_enc,events,active,ts) VALUES(?,?,?,?,1,?)", (org, url, cloud.enc({"s": "x"}), "*", now()))
hook(O["A"], "https://hook-a.invalid"); hook(O["B"], "https://hook-b.invalid"); hook(None, "https://msp-central.invalid")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('webhook_url','https://msp-sink.invalid')")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('smtp_host','smtp.invalid')"); ex("INSERT OR REPLACE INTO settings(k,v) VALUES('alert_emails','noc@msp.invalid')")
def urls(): return {u for u, _ in SENT}
def scope(roles, job=None):
    allowed = set(ten.subtree(list(roles)))
    return ten._forced_scope.set({"allowed": allowed, "roles": roles, "admin_orgs": set(), "deny": False, **({"job_org_id": job} if job else {})})
SENT.clear(); AL.fire("TEST", "info", "event-for-A", org_id=O["A"])
assert "https://hook-a.invalid" in urls() and "https://hook-b.invalid" not in urls(); ok("explicit A event -> A hook only (never B hook)")
assert {"https://msp-central.invalid", "https://msp-sink.invalid", "smtp:noc@msp.invalid"} <= urls(); ok("platform-managed MSP sinks (global settings + org-NULL hook) receive tenant event")
assert any(p.get("org_id") == O["A"] for u, p in SENT if u == "https://msp-sink.invalid"); ok("MSP sink payload carries owner org_id for central routing")
SENT.clear(); tok = scope({O["A"]: "isso", O["B"]: "isso"})
try: oid = AL.fire("TEST", "info", "ambiguous-multi-tenant")
finally: ten._forced_scope.reset(tok)
assert oid is None and not ({"https://hook-a.invalid", "https://hook-b.invalid"} & urls()); ok("multi-tenant session w/o explicit org -> platform-owned; no tenant hook (fail closed)")
SENT.clear(); tok = scope({O["B"]: "operator"})
try: oid = AL.fire("TEST", "info", "single-tenant-session")
finally: ten._forced_scope.reset(tok)
assert oid == O["B"] and "https://hook-b.invalid" in urls() and "https://hook-a.invalid" not in urls(); ok("single-tenant session -> owned by that tenant")
SENT.clear()
with ten.as_org_scope(O["A"]): oid = AL.fire("TEST", "info", "job-for-A")
assert oid == O["A"] and "https://hook-b.invalid" not in urls(); ok("trusted job scope -> owner = job org")
SENT.clear(); AL.fire("TEST", "info", "background-unscoped")
assert not ({"https://hook-a.invalid", "https://hook-b.invalid"} & urls()); ok("unscoped background -> platform-owned only")
SENT.clear(); ten.emit("esign.created", {"x": 1}, org_id=str(O["A"]), sync=True)
assert "https://hook-a.invalid" in urls() and "https://hook-b.invalid" not in urls(); ok("emit with string org id stays subtree-matched")
tok = scope({O["A"]: "readonly"})
try:
    vis = {r["message"] for r in q("SELECT message FROM alerts")}
finally: ten._forced_scope.reset(tok)
assert "event-for-A" in vis and "job-for-A" in vis and "single-tenant-session" not in vis and "background-unscoped" not in vis and "ambiguous-multi-tenant" not in vis
ok("tenant A alert list (SCOPE_HOOK) shows only A-owned alerts; platform-owned hidden")
tok = scope({O["C"]: "tenant_admin"})
try: assert q("SELECT * FROM alerts") == []
finally: ten._forced_scope.reset(tok)
ok("tenant C sees no alerts")
assert len(q("SELECT * FROM alerts")) == 5; ok("global admin sees all alerts")
tok = scope({O["A"]: "tenant_admin"})
try:
    from app import exports
    try: exports.export("audit", "csv"); raise SystemExit("audit export leaked")
    except Exception as e: assert getattr(e, "status_code", None) == 403
    cols, rows = exports.REPORTS["alerts"]()
    msgs = {r[cols.index("message")] for r in rows}
    assert "event-for-A" in msgs and "single-tenant-session" not in msgs and "background-unscoped" not in msgs
finally: ten._forced_scope.reset(tok)
ok("tenant audit export denied; alerts export scoped to A")
SENT.clear(); AL.fire("TEST", "info", "event-for-A", org_id=O["B"])
assert "https://hook-b.invalid" in urls(); ok("dedupe is per owner (same text for B still delivered to B)")
# license per-org check passes owner
W = lic._W; p = W("INSERT INTO sam_products(name,match_re,metric) VALUES('X','^Xapp','device')")
W("INSERT INTO sam_inventory(source,host,software,seen,org_id) VALUES('import','h','Xapp',?,?)", (now(), O["B"]))
SENT.clear(); lic.check(orgs=[O["B"]], legacy=False)
assert "https://hook-b.invalid" in urls() and "https://hook-a.invalid" not in urls()
assert ten.q_raw("SELECT org_id FROM alerts WHERE kind='LICENSE'")[0]["org_id"] == O["B"]; ok("license check alert owned by B, delivered to B hook only")
print("ALL PASS test_alert_scope")
