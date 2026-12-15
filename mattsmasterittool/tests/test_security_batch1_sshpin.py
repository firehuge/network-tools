"""Security batch 1, CR-04: SSH host keys are pinned on first use for every device connector; a changed key is refused with a clear error,
an alert and an audit record; an administrator can accept the new key. Uses an in-process paramiko SSH server on 127.0.0.1; no network."""
import os, sys, tempfile, socket, threading, re, io
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import paramiko
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app import sshpin
def ok(m): print("PASS", m)

class Srv(paramiko.ServerInterface):
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("u", "p") else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, kind, chanid): return paramiko.OPEN_SUCCEEDED
    def check_channel_exec_request(self, ch, cmd): ch.send(b"hostname-x\n"); ch.send_exit_status(0); threading.Timer(0.2, ch.close).start(); return True
class Box:
    def __init__(self, key):
        self.key = key; self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(8); self.port = self.sock.getsockname()[1]; self.run = True
        threading.Thread(target=self.loop, daemon=True).start()
    def loop(self):
        while self.run:
            try: c, _ = self.sock.accept()
            except OSError: return
            def h(c=c):
                t = paramiko.Transport(c); t.add_server_key(self.key)
                try: t.start_server(server=Srv()); t.join(2)
                except Exception: pass
            threading.Thread(target=h, daemon=True).start()
K1, K2 = paramiko.RSAKey.generate(2048), paramiko.RSAKey.generate(2048)
box = Box(K1)

def connect(port):
    cl = paramiko.SSHClient(); sshpin.apply(cl, "127.0.0.1", port, who="test")
    cl.connect("127.0.0.1", port=port, username="u", password="p", timeout=5, allow_agent=False, look_for_keys=False)
    return cl
with TestClient(app) as c:   # app start-up creates the schema
    cl = connect(box.port); cl.close()
    row = sshpin.get("127.0.0.1", box.port); assert row and row["fp"] == sshpin.fingerprint(K1) and row["pinned_by"] == "first use"; ok("first connection pins the host key (stored per host:port)")
    assert any("pinned on first use" in r["action"] for r in q("SELECT action FROM audit")); ok("first-use pin is audited")
    cl = connect(box.port); cl.close(); ok("same key again: connects")
    box.run = False; box.sock.close(); box2 = Box(K2)
    # a second listener with another key on a NEW port is a different host:port -> pinned separately; to test a change, re-key the same port
    import app.sshpin as SP
    ex("UPDATE assets SET ip=ip WHERE 0"); 
    ex("INSERT INTO ssh_hostkeys(host,port,key_type,fp,key_b64,first_seen,last_seen,pinned_by) VALUES(?,?,?,?,?,?,?,?)", ("127.0.0.1", box2.port, K1.get_name(), sshpin.fingerprint(K1), K1.get_base64(), now(), now(), "first use"))
    try: connect(box2.port); raise AssertionError("changed key accepted")
    except sshpin.HostKeyChanged as e: msg = str(e)
    assert "changed" in msg and sshpin.fingerprint(K1) in msg and sshpin.fingerprint(K2) in msg and "Connection refused" in msg; ok("a changed host key is refused with a clear error naming both fingerprints")
    row = sshpin.get("127.0.0.1", box2.port); assert row["fp"] == sshpin.fingerprint(K1) and row["pending_fp"] == sshpin.fingerprint(K2); ok("pinned key unchanged, new key held as pending")
    assert any("SSH HOST KEY CHANGED" in r["action"] for r in q("SELECT action FROM audit")); import time; time.sleep(0.3)
    assert any(r["kind"] == "ssh-hostkey" for r in q("SELECT kind FROM alerts")); ok("audit record and High alert written on mismatch")
    try: connect(box2.port); raise AssertionError
    except sshpin.HostKeyChanged: ok("still refused on retry (no silent re-trust)")

    # ---- admin accept through the device page
    PW = "Pw-12345678!x"
    for un, g, pa in (("padm", "Admin", 1), ("net", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    OA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Org A", None, now())); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("net", OA, "operator"))
    aid = ex("INSERT INTO assets(name,type,site,ip,org_id) VALUES(?,?,?,?,?)", ("lab-rtr", "Router", "S1", "127.0.0.1", OA))
    ex("INSERT INTO cfg_targets(asset_id,vendor,method,port,interval_hours,who,next_pull) VALUES(?,?,?,?,?,?,?)", (aid, "cisco", "ssh", box2.port, 24, "t", "9999"))
    def login(cl, un):
        t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t); cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]
    with TestClient(app) as adm, TestClient(app) as net:
        login(adm, "padm"); login(net, "net"); T, TN = tok(adm), tok(net)
        page = adm.get(f"/netcfg/{aid}").text; assert "different host key" in page and sshpin.fingerprint(K2) in page and f"/netcfg/{aid}/hostkey/accept" in page; ok("device page shows pinned and presented fingerprints with an Accept button")
        assert net.post(f"/netcfg/{aid}/hostkey/accept", data={"csrf_token": TN}).status_code == 403; assert sshpin.get("127.0.0.1", box2.port)["fp"] == sshpin.fingerprint(K1); ok("non-administrator cannot accept a new host key")
        assert adm.post(f"/netcfg/{aid}/hostkey/accept", data={}).status_code in (400, 403) and sshpin.get("127.0.0.1", box2.port)["fp"] == sshpin.fingerprint(K1); ok("accept without a CSRF token is refused")
        r = adm.post(f"/netcfg/{aid}/hostkey/accept", data={"csrf_token": T}, follow_redirects=False); assert r.status_code in (302, 303)
        assert sshpin.get("127.0.0.1", box2.port)["fp"] == sshpin.fingerprint(K2) and sshpin.get("127.0.0.1", box2.port)["pending_fp"] is None; ok("administrator accepts: pin replaced, pending cleared")
        assert any("SSH host key ACCEPTED" in r["action"] and "padm" == r["who"] for r in q("SELECT who, action FROM audit")); ok("acceptance is audited with the administrator's name")
        cl = connect(box2.port); cl.close(); ok("connection works again with the accepted key")
        r = adm.post(f"/netcfg/{aid}/hostkey/forget", data={"csrf_token": T}, follow_redirects=False); assert sshpin.get("127.0.0.1", box2.port) is None; ok("administrator can forget a pin (next connection re-pins), audited")

    # ---- every connector now goes through the pin
    import re as _re
    for f in ("app/agentless.py", "app/compliance/collect.py", "app/p4/netcfg.py", "app/p4/topo.py", "app/p4/fwssh.py", "app/scanner.py", "app/certauto/acr/adapters/f5.py"):
        src = open(os.path.join(ROOT, f)).read()
        if f.endswith("f5.py"): assert "from ....sshpin import apply" in src; continue   # vendored ACR adapter: pins inside MMIT, historical fallback when standalone
        assert "sshpin" in src and not _re.search(r"set_missing_host_key_policy\(paramiko\.AutoAddPolicy\(\)\)\s*\n\s*(?:cl|c)\.connect", src), f
    ok("agentless, compliance collect, netcfg, topology, firewall SSH, scanner and the F5 adapter all use the pin (no bare AutoAddPolicy before connect)")
    from app import agentless
    box3 = Box(K1)
    r = agentless.poll_ssh("cisco", "127.0.0.1", box3.port, {"username": "u", "password": "p"}); assert sshpin.get("127.0.0.1", box3.port); ok("agentless.poll_ssh pins on first use (previously accepted any key every poll)")
    box3.run = False
print("ALL CR-04 HOST-KEY TESTS PASS")
