"""Junos NETCONF client, firmware / end-of-life + log collection, and backup + rollback hardening apply-path.
Offline: every NETCONF session uses an in-process mock transport; sockets are blocked. Synthetic data only (192.0.2.x)."""
import os, sys, tempfile, re, hashlib, json, socket, datetime as dt
from urllib.parse import unquote
D = tempfile.mkdtemp(prefix="mmit-junosr2-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
def _no_net(*a, **k): raise AssertionError("network call in offline unit test")
socket.socket.connect = _no_net; socket.create_connection = _no_net
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
from app.p4 import junos_netconf as J, auditlog, apiq
NP = [0]
def ok(m): NP[0] += 1; print("PASS", m)

NC = J.NC
HELLO = f'<hello xmlns="{NC}"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability>{{}}</capabilities></hello>'.encode()
CFG = """set system host-name srx-lab
set system root-authentication encrypted-password "$6$abc$SECRETHASH"
set system services ssh protocol-version v2
set snmp community publicstring authorization read-only
"""

class MockTransport:
    """Scripted Junos NETCONF server. Records every client message; replies per RPC kind."""
    def __init__(s, chunked=False, fail=(), version="21.4R3-S5.4", model="srx345", hello=None, reply_override=None):
        s.chunked_srv = chunked; s.fail = set(fail); s.version = version; s.model = model
        s.out = bytearray((hello if hello is not None else HELLO.replace(b"{}", b"<capability>urn:ietf:params:netconf:base:1.1</capability>" if chunked else b"")) + b"\n]]>]]>\n")
        s.inp = bytearray(); s.msgs = []; s.reply_override = reply_override or {}; s.closed = False; s.committed = False
    def _frame(s, xml):
        b = xml.encode() if isinstance(xml, str) else xml
        if s.chunked_srv: return b"\n#" + str(len(b)).encode() + b"\n" + b + b"\n##\n"
        return b + b"\n]]>]]>\n"
    def _reply(s, body): return f'<rpc-reply xmlns="{NC}" message-id="1">{body}</rpc-reply>'
    def _err(s, msg): return s._reply(f'<rpc-error><error-severity>error</error-severity><error-message>{msg}</error-message></rpc-error>')
    def _handle(s, m):
        s.msgs.append(m)
        if b"<hello" in m[:200]: return
        if s.reply_override.get("all"): s.out += s._frame(s.reply_override["all"]); return
        kind = None
        for k, pat in (("lock", b"<lock>"), ("unlock", b"<unlock>"), ("discard", b"<discard-changes"), ("load", b"<load-configuration"), ("diff", b'compare="rollback"'),
                       ("check", b"<check/>"), ("confirmed", b"<confirmed/>"), ("commit", b"<commit-configuration/>"), ("close", b"<close-session"),
                       ("sw", b"<get-software-information"), ("cfg", b"<get-configuration"), ("log", b"<get-log>")):
            if pat in m: kind = k; break
        if kind in s.fail: s.out += s._frame(s._err(f"{kind} failed on device")); return
        if kind == "sw": body = f"<software-information><host-name>srx-lab</host-name><product-model>{s.model}</product-model><junos-version>{s.version}</junos-version></software-information>"
        elif kind == "cfg": body = f'<configuration-set>{CFG}</configuration-set>'
        elif kind == "log": body = '<file-content>Jan 1 00:00:01 srx-lab sshd: login ok\nJan 1 00:00:02 srx-lab login: password=Sup3rSecret!\n</file-content>'
        elif kind == "diff": body = '<configuration-output>[edit system services]\n-    telnet;\n</configuration-output>'
        else: body = "<ok/>"
        s.out += s._frame(s._reply(body))
    def send(s, data):
        s.inp += data
        while True:
            if b"]]>]]>" in s.inp and (not s.chunked_srv or not s.msgs):
                m, _, rest = bytes(s.inp).partition(b"]]>]]>"); s.inp = bytearray(rest); s._handle(m); continue
            if s.chunked_srv and s.msgs:
                s.inp = bytearray(bytes(s.inp).lstrip(b"\r\n")) if bytes(s.inp).lstrip(b"\r\n").startswith(b"#") else s.inp
                s.inp = bytearray(b"\n" + bytes(s.inp)) if bytes(s.inp).startswith(b"#") else s.inp
                mm = re.match(rb"\n#(\d+)\n", bytes(s.inp))
                if mm:
                    n = int(mm.group(1)); end = mm.end() + n
                    if len(s.inp) >= end + 4:
                        m = bytes(s.inp[mm.end():end]); s.inp = bytearray(s.inp[end + 4:]); s._handle(m); continue
            break
    def recv(s, n=65536):
        if not s.out: return b""
        d = bytes(s.out[:n]); del s.out[:n]; return d
    def close(s): s.closed = True

def client(**kw):
    t = MockTransport(**kw); return J.JunosNetconfClient(transport=t), t

# ---------------- client: framing, XXE, RPCs ----------------
c, t = client()
assert not c.chunked and "urn:ietf:params:netconf:base:1.0" in c.server_caps
assert t.msgs[0].strip().startswith(b"<?xml") and b"<hello" in t.msgs[0]
ok("RFC 6242 base 1.0 framing: server hello read, client hello sent with ]]>]]>")
info = c.get_software_info()
assert info == {"hostname": "srx-lab", "model": "srx345", "version": "21.4R3-S5.4"}, info
assert b'message-id="1"' in t.msgs[-1]
cfg = c.get_config("set"); assert "set system host-name srx-lab" in cfg
ok("RPCs: get-software-information and get-configuration format=set parsed")

c2, t2 = client(chunked=True)
assert c2.chunked
i2 = c2.get_software_info(); assert i2["version"] == "21.4R3-S5.4"
assert b"<get-software-information/>" in t2.msgs[-1]
ok("RFC 6242 chunked 1.1 framing negotiated from hello and used both ways")

for bad in (b'<!DOCTYPE foo [<!ENTITY x "y">]><rpc-reply/>', b'<rpc-reply><!ENTITY a "b"></rpc-reply>', b'<!doctype x><rpc-reply/>'):
    try: J.safe_parse(bad); raise AssertionError("XXE accepted")
    except J.UnsafeXML: pass
cx, tx = client(reply_override={"all": b'<?xml version="1.0"?><!DOCTYPE rpc-reply [<!ENTITY x SYSTEM "file:///etc/passwd">]><rpc-reply>&x;</rpc-reply>'})
try: cx.get_config("set"); raise AssertionError("XXE reply accepted")
except J.UnsafeXML: pass
try: client(hello=b'<!DOCTYPE hello><hello xmlns="' + NC.encode() + b'"/>'); raise AssertionError("XXE hello accepted")
except J.UnsafeXML: pass
ok("XXE: DOCTYPE / ENTITY refused before parsing (reply and hello, any case)")

for bad in ("../../etc/passwd", "messages; rm -rf /", "/var/log/messages", "messages</filename><filename>x", "", "secure"):
    try: c.get_logs(bad); raise AssertionError("bad log name accepted: " + bad)
    except ValueError: pass
lg = c.get_logs("messages", 100)
assert "login ok" in lg and "Sup3rSecret" not in lg and "redacted" in lg, lg
assert b"<filename>messages</filename>" in t.msgs[-1]
c.get_logs("kmd", 99999); assert b"<filename>kmd</filename>" in t.msgs[-1]
ok("logs: allow-list rejects path traversal / injection; secrets redacted")

ce, te = client(fail={"check"})
try: ce.commit_check(); raise AssertionError("rpc-error ignored")
except J.NetconfError as e: assert "check failed" in str(e)
c.lock_candidate(); c.load_set_commands(["set system services ssh root-login deny"]); c.get_candidate_diff(); c.commit_check(); c.commit_confirmed(5); c.commit_confirm(); c.rollback_and_commit(1); c.unlock_candidate()
sent = b"\n".join(t.msgs)
for frag in (b"<lock><target><candidate/></target></lock>", b'format="set" action="set"', b"<check/>", b"<confirmed/><confirm-timeout>5</confirm-timeout>", b'<load-configuration rollback="1"/>'):
    assert frag in sent, frag
try: c.load_set_commands(["configure"]); raise AssertionError("non set-form accepted")
except ValueError: pass
ok("candidate RPCs: lock, load set, diff, commit check, commit confirmed 5, confirm, rollback 1, unlock; rpc-error raises")

# ---------------- EoL ----------------
today = dt.date(2026, 12, 18)
assert J.classify_eol("21.4R3-S5.4", "srx345", today)["status"] == "eol"
assert J.classify_eol("22.4R3", "vsrx", today)["status"] == "eol"
assert J.classify_eol("23.2R2", "ex4300-48t", today)["status"] == "supported"
assert J.classify_eol("24.4R1", "qfx5120-32c", today)["status"] == "supported"
assert J.classify_eol("23.4R1", "", dt.date(2029, 1, 15))["status"] == "approaching_eol"
assert J.classify_eol("19.4R1", "", today)["status"] == "eol"
assert J.classify_eol("", "", today)["status"] == "unknown"
assert J.classify_eol("23.2R2", "ex4300-48t")["model"] == "EX4300" and J.parse_model("vsrx") == "vSRX" and J.parse_model("SRX1500") == "SRX1500"
for b in ("21.2", "21.4", "22.2", "22.4", "23.2", "23.4", "24.2", "24.4"): assert b in J.JUNOS_EOL
ok("end-of-life: branch catalog, model parser, supported / approaching_eol / eol classification")

ap, sk = J.screen_commands(["# comment", "set system services ssh root-login deny", "set interfaces lo0 unit 0 family inet filter input protect-re",
                            "set firewall family inet filter protect-re term 1 then accept", "set system ntp server <ntp-server>", "delete system services telnet"])
assert ap == ["set system services ssh root-login deny", "delete system services telnet"], ap
assert len(sk) == 3, sk
ok("screening: management-interface ACL/filter lines and <placeholders> are never applied automatically")

# ---------------- app ----------------
PW = "Pw-12345678!x"
def login(cl, un):
    tt = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', tt)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def ackall(cl):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=/").text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": "/", "csrf_token": m.group(1)})
def tok(cl):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/").text)
        if m: return m.group(1)
        ackall(cl)
    raise AssertionError("no csrf token")
def post(cl, url, data=None, token=True):
    tk = tok(cl) if token else ""
    return cl.post(url, data={**(data or {}), **({"csrf_token": tk} if token else {})}, headers={"x-csrf-token": tk} if token else {}, follow_redirects=False)

CMDS = ["set system services ssh root-login deny", "delete system services telnet", "set interfaces lo0 unit 0 family inet filter input protect-re"]
def names(t):
    out = []
    for m in t.msgs:
        for k, pat in (("lock", b"<lock>"), ("unlock", b"<unlock>"), ("discard", b"<discard-changes"), ("rb", b'<load-configuration rollback="1"/>'), ("load", b"<load-configuration"), ("diff", b'compare="rollback"'),
                       ("check", b"<check/>"), ("confirmed", b"<confirmed/>"), ("commit", b"<commit-configuration/>"), ("cfg", b"<get-configuration")):
            if pat in m: out.append(k); break
    return out

with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as aua, TestClient(app) as hlp, TestClient(app) as api:
    for un, g, pa in (("padm", "Admin", 1), ("net_a", "Network", 0), ("net_b", "Network", 0), ("aud_a", "ISSO", 0), ("help_a", "Helpdesk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Customer {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("net_a", "A", "tenant_admin"), ("net_b", "B", "tenant_admin"), ("aud_a", "A", "readonly"), ("help_a", "A", "operator")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    A = ex("INSERT INTO assets(name,type,vendor,model,ip,org_id) VALUES(?,?,?,?,?,?)", ("srx-a", "Firewall", "Juniper", "SRX345", "192.0.2.10", O["A"]))
    B = ex("INSERT INTO assets(name,type,vendor,model,ip,org_id) VALUES(?,?,?,?,?,?)", ("srx-b", "Firewall", "Juniper", "SRX340", "192.0.2.20", O["B"]))
    for c_, u_ in ((plat, "padm"), (ta, "net_a"), (tb, "net_b"), (aua, "aud_a"), (hlp, "help_a")): login(c_, u_)
    U = {"username": "net_a"}

    # collection
    c, t = client()
    r = J.collect(A, U, "messages", 50, client=c)
    assert r["classification"]["status"] == "eol" and r["classification"]["model"] == "SRX345"
    row = q("SELECT * FROM junos_eol_snapshots WHERE id=?", (r["eol_id"],), one=True); assert row["org_id"] == O["A"] and row["branch"] == "21.4"
    lr = q("SELECT * FROM junos_logs WHERE id=?", (r["log_id"],), one=True); assert lr["org_id"] == O["A"] and "Sup3rSecret" not in lr["body"]
    ok("collection: software info + EoL snapshot and redacted log stored with the device's org_id")

    # pre-flight backup
    c, t = client(); bid, h = J.preflight_backup(c, A, "net_a")
    bk = q("SELECT * FROM junos_backups WHERE id=?", (bid,), one=True)
    assert bk["sha256"] == hashlib.sha256(CFG.encode()).hexdigest() == h and bk["org_id"] == O["A"]
    assert "SECRETHASH" not in bk["body_enc"] and J.backup_body(bid, A) == CFG
    ok("pre-flight backup: running config pulled over NETCONF, SHA-256 recorded, stored encrypted")

    # dry run
    c, t = client(); r = J.dry_run(A, U, CMDS, client=c)
    seq = names(t)
    assert r["ok"] and seq.index("cfg") < seq.index("lock") < seq.index("load") < seq.index("diff") < seq.index("check"), seq
    assert "commit" not in seq and "confirmed" not in seq and seq[-2:] == ["discard", "unlock"], seq
    assert "telnet" in r["diff"] and len(r["skipped"]) == 1
    assert b"protect-re" not in b"".join(t.msgs)
    ok("dry run: backup -> lock -> load -> candidate diff -> commit check -> discard -> unlock, nothing committed")

    # happy path apply
    c, t = client(); r = J.safe_apply(A, U, CMDS, client=c)
    seq = names(t)
    assert r["ok"] and r["status"] == "applied", r
    assert seq.index("cfg") < seq.index("lock") < seq.index("load") < seq.index("check") < seq.index("confirmed") < seq.index("commit") and seq[-1] == "unlock", seq
    ok("safe apply: backup -> lock -> load -> commit check -> commit confirmed 5 -> health check -> confirm -> unlock")

    # commit check failure -> discard
    c, t = client(fail={"check"}); r = J.safe_apply(A, U, CMDS, client=c)
    seq = names(t)
    assert not r["ok"] and r["status"] == "failed_discarded" and "confirmed" not in seq and "discard" in seq and seq[-1] == "unlock", (r, seq)
    assert "unchanged" in r["rollback_status"]
    ok("auto-rollback: commit check failure discards the candidate and unlocks; nothing committed")

    # post-commit health failure -> rollback 1
    c, t = client(); r = J.safe_apply(A, U, CMDS, client=c, health_check=lambda cl: False)
    seq = names(t)
    assert not r["ok"] and r["status"] == "failed_rolled_back" and "confirmed" in seq and "rb" in seq and seq.index("rb") > seq.index("confirmed") and seq[-1] == "unlock", (r, seq)
    assert "commit" not in seq[:seq.index("rb")][seq.index("confirmed") + 1:]
    ok("auto-rollback: post-commit health check failure runs rollback 1 + commit, then unlocks")
    c, t = client(); r = J.safe_apply(A, U, CMDS, client=c, health_check=lambda cl: (_ for _ in ()).throw(RuntimeError("lost session")))
    assert not r["ok"] and "rb" in names(t)
    ok("auto-rollback: exception during post-commit health check also rolls back")

    # explicit rollback
    c, t = client(); r = J.explicit_rollback(A, U, client=c)
    assert r["ok"] and "rb" in names(t)
    c, t = client(); r = J.explicit_rollback(A, U, bid, client=c)
    assert r["ok"] and b'action="override"' in b"".join(t.msgs) and b"host-name srx-lab" in b"".join(t.msgs)
    c, t = client(); r = J.explicit_rollback(A, U, 999999, client=c); assert not r["ok"]
    ok("explicit rollback: rollback 1, restore stored backup (load override), unknown backup refused")

    # audit chain
    auditlog.seal()
    acts = [x["action"] for x in q("SELECT action FROM audit WHERE action LIKE 'Junos %' ORDER BY id")]
    assert any("apply on asset" in a and "applied" in a for a in acts) and any("failed_rolled_back" in a for a in acts) and any("rollback on asset" in a for a in acts), acts
    v = auditlog.verify(); assert v.get("ok", True) is not False and not q("SELECT 1 FROM audit WHERE hash IS NULL", one=True), v
    ok("audit: apply, failure/rollback and explicit rollback events written and sealed into the hash chain")

    # web: page, CSRF, RBAC, tenancy
    TSRC = open(os.path.join(ROOT, "app", "templates", "junos_netconf.html")).read()
    pg = ta.get(f"/netcfg/{A}/junos")
    assert pg.status_code == 200 and "Junos configuration over NETCONF" in pg.text and 'style="' not in TSRC and "<script" not in TSRC, pg.status_code
    for m in re.finditer(r'<label(?![^>]*\bfor=)([^>]*)>', pg.text): assert "<input" in pg.text[m.end():m.end() + 200] or "<select" in pg.text[m.end():m.end() + 200], m.group(0)
    assert 'scope="col"' in pg.text and "B-61" not in pg.text and "B-62" not in pg.text
    assert f'href="/netcfg/{A}/junos"' in ta.get(f"/harden/{A}").text
    ok("page: renders for the owning tenant, linked from hardening checks, no inline style/script, labels and column scopes present")
    for path in ("collect", "backup", "dry-run", "apply", "rollback"):
        rr = post(ta, f"/netcfg/{A}/junos/{path}", {"confirm": "yes"}, token=False)
        assert rr.status_code in (400, 403), (path, rr.status_code)
    ok("CSRF: every mutation without a token is refused")
    assert tb.get(f"/netcfg/{A}/junos").status_code == 404 and post(tb, f"/netcfg/{A}/junos/rollback", {"confirm": "yes"}).status_code == 404
    assert hlp.get(f"/netcfg/{A}/junos").status_code == 403
    assert post(aua, f"/netcfg/{A}/junos/apply", {"confirm": "yes"}).status_code in (403, 404)
    ok("RBAC + tenancy: other tenant 404, non-network role 403, read-only tenant role cannot apply")
    rr = post(ta, f"/netcfg/{A}/junos/apply", {}); assert rr.status_code == 303 and "Confirm" in unquote(rr.headers["location"])
    rr = post(ta, f"/netcfg/{A}/junos/collect", {"log_file": "../etc/passwd"}); assert "Choose one" in unquote(rr.headers["location"])
    J.open_client = lambda aid: client()[0]
    rr = post(ta, f"/netcfg/{A}/junos/dry-run", {}); assert rr.status_code == 303
    rr = post(ta, f"/netcfg/{A}/junos/rollback", {"confirm": "yes"}); assert rr.status_code == 303 and "Rolled back" in unquote(rr.headers["location"])
    assert post(ta, f"/netcfg/{A}/junos/rollback", {"confirm": "yes", "backup_id": "424242"}).status_code == 404
    ok("web actions: confirmation required, bad log file refused, dry run and rollback run through the mocked client")

    # API
    c, t = client(version="23.2R2"); J.collect(B, {"username": "net_b"}, "kmd", 20, client=c)
    def mktok(org, scopes, name):
        ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)", (org, name, "mmit_" + name, hashpw("x"), scopes, name, now()))
        tk = apiq.PAT_PREFIX + name + "-token-not-a-secret"
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
           (apiq._hash(tk), "mmit_" + name, org, scopes, __import__("time").time() + 3600, "pat", name, name, now()))
        return {"Authorization": "Bearer " + tk}
    ha = mktok(O["A"], "inventory:read", "ka"); hn = mktok(O["A"], "assets:read", "kn")
    rr = api.get("/api/v1/network/junos/eol", headers=ha); assert rr.status_code == 200, rr.text
    items = rr.json()["items"]; assert items and all(i["org_id"] == O["A"] for i in items) and items[0]["status"] == "eol", items
    assert set(items[0]) <= {c_[0] for c_ in J.COLS_EOL}
    rr = api.get("/api/v1/network/junos/logs", headers=ha); items = rr.json()["items"]
    assert rr.status_code == 200 and items and all(i["org_id"] == O["A"] for i in items) and all("Sup3rSecret" not in i["content"] for i in items), items
    assert "SECRETHASH" not in rr.text
    assert api.get("/api/v1/network/junos/eol", headers=hn).status_code == 403
    assert api.get("/api/v1/network/junos/logs").status_code == 401
    assert api.get("/api/v1/network/junos/logs", headers=ha, params={"limit": 1}).json()["count"] == 1
    assert api.get("/api/v1/network/junos/eol", headers=ha, params={"asset_id": B}).json()["items"] == []
    ok("/api/v1 Junos eol + logs: inventory:read required, tenant-scoped, allow-listed fields, redacted, paged")
print(f"ALL PASS ({NP[0]})")


def test_paramiko_transport_opens_channel_subsystem(monkeypatch):
    import paramiko
    from app import sshpin
    from app.p4 import junos_netconf as jn

    calls = []

    class FakeChan:
        def settimeout(self, t): calls.append(("settimeout", t))
        def invoke_subsystem(self, name): calls.append(("invoke_subsystem", name))
        def close(self): calls.append(("chan_close",))

    class FakeTransport:
        def open_session(self, timeout=None):
            calls.append(("open_session", timeout))
            return FakeChan()

    class FakeSSHClient:
        def connect(self, *a, **k): calls.append(("connect", a[0], k.get("port")))
        def get_transport(self): return FakeTransport()
        def close(self): calls.append(("client_close",))

    monkeypatch.setattr(paramiko, "SSHClient", FakeSSHClient)
    monkeypatch.setattr(sshpin, "apply", lambda client, host, port: calls.append(("sshpin", host, port)))

    tr = jn.ParamikoTransport("192.0.2.10", 830, "netops", "dummy", timeout=15)
    assert ("sshpin", "192.0.2.10", 830) in calls
    assert ("open_session", 15) in calls
    assert ("invoke_subsystem", "netconf") in calls
    tr.close()
    assert ("chan_close",) in calls and ("client_close",) in calls
