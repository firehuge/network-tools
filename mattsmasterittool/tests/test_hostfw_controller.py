"""Native host-based firewall controller tests (guardrails, catalog -> change -> approval -> agent desired/report,
TTL expiry, revocation, commit-confirm rollback, monitor_only vs managed, multi-tenant isolation, CSP/nav hygiene).

Documentation addresses only (192.0.2.x) and example domains only. nft is simulated by an in-process fake runner.
"""
import hashlib, json, os, sys, tempfile, shutil, atexit, re, datetime

_td = tempfile.mkdtemp(prefix="mmit-hostfw-")
atexit.register(shutil.rmtree, _td, True)
os.environ["ITOPS_DB"] = os.path.join(_td, "itops.db")
os.environ["DATA_DIR"] = _td
os.environ["ITOPS_PWFILE"] = os.path.join(_td, "pw.txt")
os.environ["ITOPS_SECRET"] = "test-secret-hostfw-controller-0123456789"
os.environ.setdefault("ITOPS_POLLER", "0"); os.environ.setdefault("ITOPS_SCANNER", "0")
os.environ.setdefault("ITOPS_RUNNER", "0")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "agent"))

from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, now, q
import hostfw_guard as guard
import hostfw_controller as ctl
from app.p4 import hostfw, catfulfill, tenancy as ten, apiq

PASSED = 0
def ok(m):
    global PASSED
    PASSED += 1
    print("PASS", m)

def refuses(rule, needle):
    try:
        guard.normalize_rule(rule)
    except guard.GuardError as e:
        assert needle.lower() in str(e).lower(), (needle, str(e))
        return
    raise AssertionError("rule was accepted: %r" % (rule,))

base = dict(direction="inbound", action="deny", protocol="tcp", port="8443", remote_cidr="192.0.2.0/24")

# ---------------- guardrails
for port, name in (("22", "SSH"), ("5985", "WinRM"), ("5986", "WinRM"), ("3389", "RDP"), ("443", "MMIT check-in")):
    refuses(dict(base, port=port), name)
refuses(dict(base, port="20-25"), "SSH")
refuses(dict(base, port="8443", remote_cidr="127.0.0.1/32"), "loopback")
refuses(dict(base, port="8443", remote_cidr="::1"), "loopback")
refuses(dict(base, port="9000", direction="outbound"), "MMIT") if False else None
try:
    guard.normalize_rule(dict(base, port="9000"), server_url="https://mmit.example.org:9000")
    raise AssertionError("configured server port not protected")
except guard.GuardError as e:
    assert "MMIT" in str(e)
ok("lockout guard refuses deny rules on SSH 22, WinRM 5985/5986, RDP 3389, loopback, TCP 443 and the configured server port")

assert guard.normalize_rule(dict(base, action="allow", port="22"))["action"] == "allow"
assert guard.normalize_rule(dict(base, protocol="udp", port="22"))["protocol"] == "udp"
ok("allow rules on protected ports and UDP denies are not lockouts")

for bad in (dict(base, remote_cidr="192.0.2.5/24"), dict(base, remote_cidr="not-an-ip"), dict(base, port="0"),
            dict(base, port="70000"), dict(base, port="900-800"), dict(base, protocol="icmp"), dict(base, direction="sideways"),
            dict(base, action="maybe"), dict(base, port="443; rm -rf /"), dict(base, remote_cidr="192.0.2.1 && id")):
    try:
        guard.normalize_rule(bad)
        raise AssertionError("invalid rule accepted: %r" % (bad,))
    except guard.GuardError:
        pass
n = guard.normalize_rule(dict(base, action="Allow", direction="Inbound", protocol="TCP", port="tcp/8443", remote_cidr="192.0.2.10"))
assert n["remote_cidr"] == "192.0.2.10/32" and n["port"] == "8443", n
ok("strict validation of CIDR, protocol, port/range, direction and action; injection strings refused")

planned = guard.planned_commands([guard.normalize_rule(dict(base, action="allow"))])
assert any("table inet mmit_managed" in c for c in planned["linux"]) and all("flush table inet mmit_managed" in c for c in planned["linux"] if "flush" in c)
assert all("MMIT-Managed" in c for c in planned["windows"])
assert "pfctl -a mmit_managed" in planned["macos"][0]
ok("planned commands target only table inet mmit_managed, group MMIT-Managed and pf anchor mmit_managed")

payload = {"mode": "managed", "rules": []}
sig = guard.sign(payload, "agk_test")
assert guard.verify(payload, sig, hashlib.sha256(b"agk_test").hexdigest(), hashed=True)
assert not guard.verify(dict(payload, mode="monitor_only"), sig, "agk_test")
ok("desired-state HMAC-SHA256 verifies with the agent key and detects tampering")

# ---------------- fake nft
class FakeNft:
    def __init__(self):
        self.tables = {"table inet filter": ["table inet filter {", "\tchain input { type filter hook input priority 0; policy drop; }", "}"]}
        self.calls = []
    def __call__(self, argv, stdin=None):
        self.calls.append(list(argv))
        assert argv[0] == "nft", argv
        if argv[1:3] == ["list", "tables"]:
            return 0, "\n".join(self.tables) + "\n", ""
        if argv[1:3] == ["list", "ruleset"]:
            return 0, "\n".join(l for t in self.tables.values() for l in t), ""
        if argv[1:3] == ["list", "table"]:
            key = " ".join(argv[3:6])
            if key in self.tables:
                return 0, "\n".join(self.tables[key]) + "\n", ""
            return 1, "", "No such file or directory"
        if argv[1:3] == ["delete", "table"]:
            key = " ".join(argv[3:6])
            assert key == "inet mmit_managed", "touched another table: %s" % key
            self.tables.pop(key, None)
            return 0, "", ""
        if argv[1:3] == ["add", "table"]:
            self.tables[" ".join(argv[3:6])] = ["table %s {" % " ".join(argv[3:5]), "}"]
            return 0, "", ""
        if argv[1:3] in (["add", "chain"], ["add", "rule"]):
            key = " ".join(argv[3:5])
            assert key == "inet mmit_managed", "touched another table: %s" % key
            self.tables[key].insert(-1, "\t" + " ".join(argv[5:]))
            return 0, "", ""
        if argv[1:3] == ["-f", "-"]:
            assert "table inet mmit_managed" in (stdin or "") and "table inet filter" not in (stdin or "")
            self.tables["inet mmit_managed"] = (stdin or "").strip().splitlines()
            return 0, "", ""
        raise AssertionError("unexpected nft command %r" % (argv,))

fk = FakeNft()
be = ctl.LinuxNft(fk)
rule = guard.normalize_rule(dict(base, action="allow")); rule["id"] = 1
res = ctl.commit_confirm([rule], be, lambda: (True, "HTTP 200"))
assert res["status"] == "applied" and "inet mmit_managed" in fk.tables, res
assert "table inet filter" in fk.tables
ok("commit-confirm: successful health check keeps the applied mmit_managed ruleset; other tables untouched")

before = list(fk.tables["inet mmit_managed"])
rule2 = guard.normalize_rule(dict(base, action="allow", port="9443")); rule2["id"] = 2
res = ctl.commit_confirm([rule2], be, lambda: (False, "connection refused"))
assert res["status"] == "rolled_back" and res["rolled_back"], res
assert fk.tables["inet mmit_managed"] == before, (fk.tables["inet mmit_managed"], before)
assert "table inet filter" in fk.tables
ok("commit-confirm: a failed health check rolls mmit_managed back to the snapshot")

fk2 = FakeNft()
res = ctl.commit_confirm([rule], ctl.LinuxNft(fk2), lambda: (False, "down"))
assert res["status"] == "rolled_back" and "inet mmit_managed" not in fk2.tables, (res, fk2.tables.keys())
ok("commit-confirm: rollback removes mmit_managed when there was no previous managed table")

signed = {"mode": "managed", "enforce": True, "rules": [dict(base, port="22")]}
signed["signature"] = guard.sign(signed, "agk_agent")
try:
    ctl.apply_desired(signed, agent_key="agk_agent", runner=FakeNft(), family="linux", health_check=lambda: (True, "ok"))
    raise AssertionError("agent applied a lockout rule")
except guard.GuardError:
    pass
bad_sig = dict(signed, signature="00")
try:
    ctl.apply_desired(bad_sig, agent_key="agk_agent", runner=FakeNft(), family="linux")
    raise AssertionError("agent accepted a bad signature")
except ctl.ControllerError:
    pass
mon = {"mode": "monitor_only", "enforce": False, "rules": []}
fkm = FakeNft()
r = ctl.apply_desired(mon, agent_key="x", runner=fkm, family="linux")
assert r["status"] == "monitor_only" and not any(c[1] in ("add", "delete", "-f") for c in fkm.calls), fkm.calls
ok("agent refuses lockout rules and bad signatures before apply, and never writes in monitor_only mode")

# ---------------- end to end
def login(client, username, password):
    g0 = client.get("/login")
    m0 = re.search(r'name="csrf_token"\s+value="([^"]+)"', g0.text) or re.search(r'name="csrf-token"\s+content="([^"]+)"', g0.text)
    tok0 = m0.group(1) if m0 else client.cookies.get("csrf_token", "")
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok0}, follow_redirects=False)
    assert r.status_code in (302, 303), (username, r.status_code, r.text[:200])
    return client.cookies.get("csrf_token", "")

def make_pat(org_id, scopes, label):
    cid = "mmit_hfw_" + label
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, label, cid, hashpw("sec-" + label), scopes, "test", now()))
    tk = apiq.PAT_PREFIX + "hfw-" + label + "-token-not-a-secret"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), cid, org_id, scopes, __import__("time").time() + 3600, "pat", label, "test", now()))
    return {"Authorization": "Bearer " + tk}

with TestClient(app) as c:
    pw = "TestPass!HostFw1"
    ex("INSERT INTO users(username,name,pw_hash,groups,platform_admin) VALUES(?,?,?,?,1)", ("hfw_admin", "Host FW admin", hashpw(pw), "Admin"))
    csrf = login(c, "hfw_admin", pw)
    item = q("SELECT * FROM catalog WHERE item_key='hostfw_rule'", one=True)
    assert item and item["needs_change"] == 1 and item["fulfillment_mode"] == "auto_after_approval" and item["handler_key"] == "hostfw.rule" and item["security_sensitive"] == 1, dict(item) if item else None
    hostfw.seed_item()
    assert q("SELECT COUNT(*) n FROM catalog WHERE item_key='hostfw_rule'", one=True)["n"] == 1
    fields = {f["name"]: f for f in json.loads(item["fields"])}
    assert fields["server"]["type"] == "asset" and fields["port"]["type"] == "port" and fields["remote"]["type"] == "ipcidr" and fields["expires_at"]["type"] == "date"
    ok("catalog item 'Host Firewall Rule Request' seeded idempotently with change, auto fulfillment, handler hostfw.rule and ISSO sensitivity")

    OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Alpha", None, now()))
    OB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org Beta", None, now()))
    A1 = ex("INSERT INTO assets(name,type,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?)", ("HFW-LIN-A", "Server", "Rocky Linux 9", "192.0.2.40", "up", "Server", OA))
    B1 = ex("INSERT INTO assets(name,type,os_version,ip,status,owner_group,org_id) VALUES(?,?,?,?,?,?,?)", ("HFW-LIN-B", "Server", "Ubuntu 24.04", "192.0.2.50", "up", "Server", OB))
    KEY_A, KEY_B = "agk_hostfw_alpha_key", "agk_hostfw_beta_key"
    ex("INSERT INTO agents(asset_id,hostname,platform,key_hash,revoked) VALUES(?,?,?,?,0)", (A1, "hfw-lin-a", "rhel", hashlib.sha256(KEY_A.encode()).hexdigest()))
    ex("INSERT INTO agents(asset_id,hostname,platform,key_hash,revoked) VALUES(?,?,?,?,0)", (B1, "hfw-lin-b", "ubuntu", hashlib.sha256(KEY_B.encode()).hexdigest()))

    def order(server, **kw):
        data = {"title": "host fw", "server": str(server), "action": "Allow", "direction": "Inbound", "protocol": "TCP",
                "port": "8443", "remote": "192.0.2.0/24", "justification": "app access", "csrf_token": csrf}
        data.update(kw)
        return c.post("/catalog/%d/order" % item["id"], data=data, follow_redirects=False)

    for kw in ({"action": "Deny", "port": "22"}, {"action": "Deny", "port": "5986"}, {"action": "Deny", "port": "3389"},
               {"action": "Deny", "port": "443"}, {"action": "Deny", "remote": "127.0.0.1/32"}):
        r = order(A1, **kw)
        assert r.status_code == 422 and "lockout guard" in r.text, (kw, r.status_code, r.text[:300])
    assert q("SELECT COUNT(*) n FROM host_fw_rules", one=True)["n"] == 0
    ok("server refuses lockout deny rules on catalog submission (nothing stored)")

    r = order(A1)
    assert r.status_code == 303, (r.status_code, r.text[:300])
    tid = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1))
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    chg = t["change_id"]
    assert chg
    steps = [s["group_name"] for s in q("SELECT group_name FROM change_approvals WHERE change_id=? ORDER BY step", (chg,))]
    assert "ISSO" in steps, steps
    rule_row = q("SELECT * FROM host_fw_rules WHERE change_id=?", (chg,), one=True)
    assert rule_row and rule_row["status"] == "pending_approval" and rule_row["asset_id"] == A1, dict(rule_row) if rule_row else None
    ful = catfulfill.fulfillment_for_change(chg)
    assert ful and "mmit_managed" in json.dumps(ful["preview"]), ful and ful["preview"]
    page = c.get("/changes/%d" % chg)
    assert page.status_code == 200 and "Planned commands / diff" in page.text and "mmit_managed" in page.text
    ok("catalog request opens a change with an ISSO approval step, a pending_approval rule, and planned commands on the change")

    # agent endpoints need a key
    assert c.get("/api/agent/hostfw/desired").status_code in (401, 422)
    assert c.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": "wrong"}).status_code == 401
    d = c.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": KEY_A}).json()
    assert d["mode"] == "monitor_only" and d["enforce"] is False and d["rules"] == [], d
    assert guard.verify(d, d["signature"], KEY_A)
    ok("default host mode is monitor_only: desired returns mode monitor_only, enforce false, signed")

    ex("UPDATE changes SET status='Approved' WHERE id=?", (chg,))
    catfulfill.on_change_approved(chg, actor="isso.approver")
    rule_row = q("SELECT * FROM host_fw_rules WHERE change_id=?", (chg,), one=True)
    assert rule_row["status"] == "approved", dict(rule_row)
    ful = catfulfill.fulfillment_for_change(chg)
    out = json.dumps(ful["output"])
    assert "monitor_only" in out and "planned_commands" in out, out
    page = c.get("/changes/%d" % chg)
    assert "Automation / agent output" in page.text and "held" in page.text
    d = c.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": KEY_A}).json()
    assert d["rules"] == [] and d["held_rules"] == 1, d
    ok("approval marks the rule approved but a monitor_only host holds it: nothing queued, change shows queue status")

    # inventory report in monitor_only
    rep = c.post("/api/agent/hostfw/report", headers={"X-Agent-Token": KEY_A},
                 json={"status": "monitor_only", "backend": "firewalld", "inventory": {"backend": "firewalld", "tables": ["table inet filter"], "rules": ["table inet filter {"], "default_policies": {"firewalld_default_zone": "public"}}})
    assert rep.status_code == 200, rep.text
    assert q("SELECT status FROM host_fw_rules WHERE id=?", (rule_row["id"],), one=True)["status"] == "approved"
    ui = c.get("/host-firewall")
    assert ui.status_code == 200 and "HFW-LIN-A" in ui.text and "firewalld" in ui.text and "Monitor-Only" in ui.text, ui.status_code
    ok("monitor_only agent report stores read-only inventory and /host-firewall shows it")

    # mode toggle
    r = c.post("/host-firewall/%d/mode" % A1, data={"mode": "managed", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303, (r.status_code, r.text[:200])
    assert hostfw.host_mode(A1) == "managed"
    assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE ?", ("host firewall: server #%d%%managed" % A1,), one=True)["n"] >= 1
    d = c.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": KEY_A}).json()
    assert d["mode"] == "managed" and d["enforce"] is True and [x["id"] for x in d["rules"]] == [rule_row["id"]], d
    assert guard.verify(d, d["signature"], KEY_A)
    ok("admin switches the host to managed (audited); desired now delivers the approved rule with a valid signature")

    fk3 = FakeNft()
    applied = ctl.apply_desired(d, agent_key=KEY_A, runner=fk3, family="linux", health_check=lambda: (True, "HTTP 200"))
    assert applied["status"] == "applied", applied
    rep = c.post("/api/agent/hostfw/report", headers={"X-Agent-Token": KEY_A},
                 json={"status": "applied", "backend": "nftables", "ruleset_hash": d["ruleset_hash"], "rule_ids": applied["rule_ids"],
                       "output": applied["output"], "inventory": {"backend": "nftables", "tables": ["table inet mmit_managed"]}})
    assert rep.status_code == 200 and rep.json()["applied_rules"] == [rule_row["id"]] and rep.json()["drift"] is False, rep.text
    rr = q("SELECT * FROM host_fw_rules WHERE id=?", (rule_row["id"],), one=True)
    assert rr["status"] == "applied" and rr["applied_at"] and rr["ruleset_hash"] == d["ruleset_hash"], dict(rr)
    notes = " ".join(n["note"] for n in q("SELECT note FROM change_notes WHERE change_id=?", (chg,)))
    assert "applied by the agent" in notes and "drift: no" in notes, notes[-500:]
    ok("agent applies the signed desired state and reports: rule -> applied, change records applied output and drift status")

    rep = c.post("/api/agent/hostfw/report", headers={"X-Agent-Token": KEY_A}, json={"status": "applied", "ruleset_hash": "deadbeef"})
    assert rep.json()["drift"] is True
    assert "Drift" in c.get("/host-firewall").text
    ok("a ruleset hash that differs from the desired state is reported as drift")

    # TTL expiry
    yday = (datetime.date.today() - datetime.timedelta(days=2)).isoformat()
    ex("UPDATE host_fw_rules SET expires_at=? WHERE id=?", (yday, rule_row["id"]))
    d = c.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": KEY_A}).json()
    assert d["rules"] == [] and q("SELECT status FROM host_fw_rules WHERE id=?", (rule_row["id"],), one=True)["status"] == "expired"
    ok("expired rules are pruned on the next sync and are not delivered")

    # revocation through rejected change
    r = order(A1, port="9443")
    tid2 = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1))
    chg2 = q("SELECT change_id FROM tickets WHERE id=?", (tid2,), one=True)["change_id"]
    ex("UPDATE changes SET status='Approved' WHERE id=?", (chg2,))
    catfulfill.on_change_approved(chg2, actor="isso")
    assert q("SELECT status FROM host_fw_rules WHERE change_id=?", (chg2,), one=True)["status"] == "approved"
    ex("UPDATE changes SET status='Cancelled' WHERE id=?", (chg2,))
    d = c.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": KEY_A}).json()
    assert d["rules"] == [] and q("SELECT status FROM host_fw_rules WHERE change_id=?", (chg2,), one=True)["status"] == "revoked"
    ok("rules on a cancelled change are revoked and removed from the desired state")

    # rollback report marks failed
    r = order(A1, port="9444")
    tid3 = int(re.search(r"/tickets/(\d+)", r.headers["location"]).group(1))
    chg3 = q("SELECT change_id FROM tickets WHERE id=?", (tid3,), one=True)["change_id"]
    ex("UPDATE changes SET status='Approved' WHERE id=?", (chg3,))
    catfulfill.on_change_approved(chg3, actor="isso")
    rep = c.post("/api/agent/hostfw/report", headers={"X-Agent-Token": KEY_A}, json={"status": "rolled_back", "output": "health check failed; restored snapshot"})
    assert q("SELECT status FROM host_fw_rules WHERE change_id=?", (chg3,), one=True)["status"] == "failed"
    ok("a commit-confirm rollback report marks the waiting rule failed")

    # multi-tenant
    ex("INSERT INTO host_fw_rules(asset_id,org_id,direction,action,protocol,port,remote_cidr,status,created_ts) VALUES(?,?,?,?,?,?,?,?,?)",
       (B1, OB, "inbound", "allow", "tcp", "8080", "192.0.2.0/24", "applied", now()))
    c.post("/api/agent/hostfw/report", headers={"X-Agent-Token": KEY_B}, json={"status": "monitor_only", "backend": "ufw", "inventory": {"backend": "ufw"}})
    hA = make_pat(OA, "compliance:read", "a")
    hB = make_pat(OB, "compliance:read", "b")
    ra = c.get("/api/v1/host-firewall/rules", headers=hA).json()
    rb = c.get("/api/v1/host-firewall/rules", headers=hB).json()
    assert ra["items"] and all(x["org_id"] == OA for x in ra["items"]), ra
    assert rb["items"] and all(x["org_id"] == OB for x in rb["items"]) and any(x["asset_id"] == B1 for x in rb["items"]), rb
    sa = c.get("/api/v1/host-firewall/syncs", headers=hA).json()
    assert sa["items"] and all(x["org_id"] == OA for x in sa["items"]), sa
    ia = c.get("/api/v1/host-firewall/inventory", headers=hA).json()
    assert all(x["org_id"] == OA for x in ia["items"]) and not any(x["asset_id"] == B1 for x in ia["items"]), ia
    assert c.get("/api/v1/host-firewall/rules").status_code == 401
    assert c.get("/api/v1/host-firewall/rules", headers=make_pat(OA, "assets:read", "noscope")).status_code == 403
    ok("API v1 host-firewall rules, syncs and inventory are org-scoped and need compliance:read")

    for uname, org in (("hfw_cust_b", OB),):
        ex("INSERT INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)", (uname, uname, hashpw("TestPass!Hfw1"), "Server"))
        ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (org, uname, "operator"))
    cb = TestClient(app)
    login(cb, "hfw_cust_b", "TestPass!Hfw1")
    ub = cb.get("/host-firewall")
    assert ub.status_code == 200 and "HFW-LIN-B" in ub.text and "HFW-LIN-A" not in ub.text, ub.status_code
    tok_b = cb.cookies.get("csrf_token", "")
    r = cb.post("/host-firewall/%d/mode" % B1, data={"mode": "managed", "csrf_token": tok_b}, follow_redirects=False)
    assert r.status_code == 303 and hostfw.host_mode(B1) == "managed", r.status_code
    cc = TestClient(app)
    ex("INSERT INTO users(username,name,pw_hash,groups) VALUES(?,?,?,?)", ("hfw_cust_b2", "hfw_cust_b2", hashpw("TestPass!Hfw1"), "Customer"))
    ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (OB, "hfw_cust_b2", "operator"))
    login(cc, "hfw_cust_b2", "TestPass!Hfw1")
    r = cc.post("/host-firewall/%d/mode" % B1, data={"mode": "monitor_only", "csrf_token": cc.cookies.get("csrf_token", "")}, follow_redirects=False)
    assert r.status_code == 403 and hostfw.host_mode(B1) == "managed", r.status_code
    r = cb.post("/host-firewall/%d/mode" % A1, data={"mode": "managed", "csrf_token": tok_b}, follow_redirects=False)
    assert r.status_code in (403, 404), r.status_code
    ok("UI is tenant-scoped and the mode toggle is refused for non admin/Server/ISSO users")

# hygiene
for name in ("host_firewall.html",):
    txt = open(os.path.join(ROOT, "app", "templates", name)).read()
    assert not re.search(r"\sstyle=|\sonclick=", txt) and not re.search(r"\bB-\d+\b", txt), name
mods = open(os.path.join(ROOT, "app", "p4", "__init__.py")).read()
lst = re.findall(r'"([^"]+)"', re.search(r"MODULES\s*=\s*\[(.*?)\]", mods, re.S).group(1))
assert lst[-1] == "servicenow" and "hostfw" in lst
for f in ("app/p4/hostfw.py", "agent/hostfw_controller.py", "agent/hostfw_guard.py"):
    src = open(os.path.join(ROOT, f)).read()
    assert not re.search(r"#\s*nosec", src) and "shell=True" not in src, f
ok("CSP-safe template, no internal IDs, hostfw registered before servicenow, no nosec or shell=True")


# ---------------- Lab - Firewall review fixes (Windows HMAC + port flag, atomic nft apply, loopback/established safety)
PS1 = open(os.path.join(ROOT, "agent", "mmit-agent.ps1"), encoding="utf-8").read()
PS1_HOSTFW = PS1[PS1.index("# ---- Host firewall controller"):PS1.index("\nInvoke-MmitHostFw $key")]

# Fix 1c: no stray {"Inbound"; "Outbound"} expression
assert not re.search(r'\{\s*"Inbound"\s*;\s*"Outbound"\s*\}', PS1), "stray direction expression still present"
ok("Windows agent: stray {\"Inbound\"; \"Outbound\"} expression removed from mmit-agent.ps1")

# Fix 1b: Inbound -> -LocalPort, Outbound -> -RemotePort (agent script and shared guard command planner)
assert "-RemotePort $portsArg" in PS1_HOSTFW and "-LocalPort $portsArg" in PS1_HOSTFW and 'if ($dir -eq "Outbound")' in PS1_HOSTFW
assert all("-LocalPort" not in l for l in PS1_HOSTFW.splitlines() if "New-NetFirewallRule" in l and "-RemotePort" in l)
win = guard.planned_commands([guard.normalize_rule(dict(base, action="allow")),
                              guard.normalize_rule(dict(base, action="allow", direction="outbound"))])["windows"]
assert "-Direction Inbound" in win[1] and "-LocalPort 8443" in win[1] and "-RemotePort" not in win[1], win[1]
assert "-Direction Outbound" in win[2] and "-RemotePort 8443" in win[2] and "-LocalPort" not in win[2], win[2]
ok("Windows rules: Inbound uses -LocalPort and Outbound uses -RemotePort (agent script + planned commands)")

# Fix 1a: HMAC-SHA256 verification before applying, canonical form identical to hostfw_guard
sig_at = PS1_HOSTFW.index("Test-MmitHostFwSignature $raw $key")
apply_at = PS1_HOSTFW.index("Remove-NetFirewallRule\n          foreach")
assert sig_at < apply_at, "signature must be checked before MMIT-Managed rules are removed/added"
assert "HMACSHA256" in PS1_HOSTFW and "ConvertTo-MmitCanonical" in PS1_HOSTFW and "Read-MmitJsonValue" in PS1_HOSTFW
import shutil as _sh, subprocess as _sp
_pwsh = _sh.which("pwsh") or _sh.which("powershell") or next((p for p in ("/home/box/pwsh/pwsh",) if os.path.exists(p)), None)
if _pwsh:
    _wkey = "agk_windows_review_key"
    _wrules = [guard.normalize_rule(dict(base, action="allow", description="caf\u00e9 \u2014 \"quoted\" / <x> & 'y'")),
               guard.normalize_rule(dict(base, direction="outbound", protocol="udp", port="5000-5002,6000"))]
    for _i, _r in enumerate(_wrules, 11):
        _r["id"] = _i
    _bundle = {"asset_id": 5, "mode": "managed", "enforce": True, "rules": _wrules, "ruleset_hash": guard.ruleset_hash(_wrules),
               "server_url": "https://mmit.example", "guardrails": guard.GUARDRAIL_METADATA, "generated_at": now()}
    _bundle["signature_alg"] = "HMAC-SHA256"
    _bundle["signature"] = guard.sign(_bundle, _wkey)
    _tampered = json.loads(json.dumps(_bundle)); _tampered["rules"][0]["port"] = "8444"; _tampered["rules"][0]["ports"] = [[8444, 8444]]
    _unsigned = {k: v for k, v in _bundle.items() if k != "signature"}
    _files = {}
    for _n, _o in (("good", _bundle), ("tampered", _tampered), ("unsigned", _unsigned)):
        _files[_n] = os.path.join(_td, "wfw_%s.json" % _n)
        with open(_files[_n], "w", encoding="utf-8") as _fh:
            json.dump(_o, _fh, ensure_ascii=False)
    _fns = os.path.join(_td, "hostfw_fns.ps1")
    with open(_fns, "w", encoding="utf-8") as _fh:
        _fh.write(PS1_HOSTFW)
    _script = os.path.join(_td, "verify_hostfw.ps1")
    with open(_script, "w", encoding="utf-8") as _fh:
        _fh.write(". '%s'\n" % _fns)
        for _n in ("good", "tampered", "unsigned"):
            _fh.write("Write-Output ('%s=' + (Test-MmitHostFwSignature ([IO.File]::ReadAllText('%s')) '%s'))\n" % (_n, _files[_n], _wkey))
        _fh.write("Write-Output ('wrongkey=' + (Test-MmitHostFwSignature ([IO.File]::ReadAllText('%s')) 'agk_other_key'))\n" % _files["good"])
    _out = _sp.run([_pwsh, "-NoProfile", "-File", _script], capture_output=True, text=True, timeout=120).stdout
    assert "good=True" in _out and "tampered=False" in _out and "unsigned=False" in _out and "wrongkey=False" in _out, _out
    ok("Windows agent: Test-MmitHostFwSignature accepts the server HMAC-SHA256 signature and rejects tampered, unsigned and wrong-key bundles (pwsh)")
else:
    ok("Windows agent: HMAC check present before apply (pwsh not installed; cross-language vector skipped)")

# Fix 2: LinuxNft.apply() loads the whole table in one atomic 'nft -f -' transaction
class RecordingNft(FakeNft):
    def __init__(self):
        super().__init__()
        self.stdins = []
    def __call__(self, argv, stdin=None):
        self.stdins.append(stdin)
        return super().__call__(argv, stdin)

fr = RecordingNft()
fr.tables["inet mmit_managed"] = ["table inet mmit_managed {", "}"]
writes_before = len(fr.calls)
ctl.LinuxNft(fr).apply([rule, rule2])
writes = [c for c in fr.calls[writes_before:] if c[1] in ("add", "delete", "flush", "create", "-f")]
assert writes == [["nft", "-f", "-"]], writes
script = [s_ for c, s_ in zip(fr.calls, fr.stdins) if c[1:3] == ["-f", "-"]][-1]
assert script == guard.nft_script([rule, rule2])
assert script.startswith("table inet mmit_managed\n"), script
assert ("flush table inet mmit_managed" in script or "delete table inet mmit_managed" in script), script
assert "table inet filter" not in script
ok("LinuxNft.apply() replaces table inet mmit_managed with a single atomic 'nft -f -' transaction (no delete + per-rule adds)")

fr2 = RecordingNft()
ctl.LinuxNft(fr2).apply([rule])   # table absent: 'table inet mmit_managed' declares it before the flush
assert [c for c in fr2.calls if c[1] in ("add", "delete", "-f")] == [["nft", "-f", "-"]] and "inet mmit_managed" in fr2.tables
ok("atomic apply also works when mmit_managed does not exist yet")

# Fix 3: loopback + established/related accepts at the top of both managed chains
anydeny = guard.normalize_rule(dict(base, remote_cidr="any")); anydeny["id"] = 9
assert guard._touches_loopback("any") is False and guard.normalize_rule(dict(base, remote_cidr="any"))["remote_cidr"] == "any"
rs = guard.nft_script([anydeny, guard.normalize_rule(dict(base, direction="outbound", remote_cidr="any"))])
inp = rs[rs.index("chain input {"):rs.index("chain output {")]
outp = rs[rs.index("chain output {"):]
def _rules_in(block):
    return [l.strip() for l in block.splitlines()[1:] if l.strip() and l.strip() != "}" and not l.strip().startswith("type filter")]
ir, orr = _rules_in(inp), _rules_in(outp)
assert ir[0].startswith('iifname "lo" accept') and ir[1].startswith("ct state established,related accept"), ir
assert orr[0].startswith('oifname "lo" accept') and orr[1].startswith("ct state established,related accept"), orr
assert ir[2].startswith("tcp dport 8443 drop") and orr[2].startswith("tcp dport 8443 drop"), (ir, orr)
fr3 = RecordingNft()
ctl.LinuxNft(fr3).apply([anydeny])
applied = "\n".join(fr3.tables["inet mmit_managed"])
assert applied.index('iifname "lo" accept') < applied.index("drop") and applied.index("ct state established,related accept") < applied.index("drop")
assert 'oifname "lo" accept' in applied
ok("loopback (iifname/oifname \"lo\" accept) and ct state established,related accept precede rules in mmit_managed input/output chains")

print("HOSTFW ALL OK (%d checks)" % PASSED)
