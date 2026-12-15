"""PAN-OS FIPS follow-ups: legacy SHA-1 KEX opt-in policy, PAN-18 SHA-1-only management SSH KEX, PAN-09 REVIEW on stored backups.
Synthetic fixtures, documentation addresses only (192.0.2.0/24)."""
import os, sys, tempfile, socket, threading
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import paramiko
from app.db import conn, SCHEMA, init2, init3, init4
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
from app.agents import init5; init5()
from app.agentless import init7; init7()
import app.main
from app.scanner import init9; init9()
from app.p4 import init13; init13()
from app import sshpin
from app.compliance.evaluate import evaluate_vendor_config, pan_ssh_kex
from app.p4 import panos

def ok(m): print("PASS", m)
def results(cfg): return {r.id: r for r in evaluate_vendor_config("paloalto", cfg)}

def cfg(kex, extra=""):
    k = "".join(f"<member>{x}</member>" for x in kex)
    return ('<response status="success"><result><config version="11.1.0"><devices><entry name="localhost.localdomain"><deviceconfig><system>'
            '<hostname>fw-doc</hostname><ip-address>192.0.2.10</ip-address><service><disable-telnet>yes</disable-telnet><disable-http>yes</disable-http></service>'
            '<ssh><profiles><mgmt-profiles><server-profiles><entry name="Mgmt_SSH"><ciphers><member>aes256-gcm</member></ciphers>'
            f'<kex>{k}</kex><mac><member>hmac-sha2-256</member></mac></entry></server-profiles></mgmt-profiles></profiles>'
            '<mgmt><server-profile>Mgmt_SSH</server-profile></mgmt></ssh>'
            '</system></deviceconfig><vsys><entry name="vsys1"/></vsys></entry></devices></config></result></response>\n' + "<!-- pad -->" * 600 + extra)

# ---- PAN-18
assert results(cfg(["diffie-hellman-group14-sha1"]))["PAN-18"].result == "MISMATCH"; ok("PAN-18: management SSH profile with only group14-sha1 is MISMATCH")
assert "ecdh-sha2-nistp256" in " ".join(results(cfg(["diffie-hellman-group14-sha1"]))["PAN-18"].lines); ok("PAN-18: recommends SHA-2 key exchange")
assert results(cfg(["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"]))["PAN-18"].result == "MISMATCH"; ok("PAN-18: all-SHA-1 list is MISMATCH")
assert results(cfg(["diffie-hellman-group14-sha1", "ecdh-sha2-nistp384"]))["PAN-18"].result == "MATCH"; ok("PAN-18: SHA-1 plus nistp384 is MATCH")
assert results(cfg(["diffie-hellman-group14-sha256"]))["PAN-18"].result == "MATCH"; ok("PAN-18: group14-sha256 is MATCH")
assert pan_ssh_kex("<config><devices/></config>")[0] == "NA"; ok("PAN-18: no SSH profile -> NA")

# ---- PAN-09 stored backup
assert results(cfg(["ecdh-sha2-nistp256"]))["PAN-09"].result == "REVIEW"; ok("PAN-09: stored config without mode supplement -> REVIEW")
assert "run a live pull" in " ".join(results(cfg(["ecdh-sha2-nistp256"]))["PAN-09"].lines); ok("PAN-09: REVIEW explains 'FIPS state not in config; run a live pull'")
INFO_F = "<system><operational-mode>fips-cc</operational-mode></system>"; INFO_N = "<system><operational-mode>normal</operational-mode></system>"
assert results(cfg(["ecdh-sha2-nistp256"]) + panos.fips_supplement(INFO_F))["PAN-09"].result == "MATCH"; ok("PAN-09: live pull, fips-cc -> MATCH")
assert results(cfg(["ecdh-sha2-nistp256"]) + panos.fips_supplement(INFO_N))["PAN-09"].result == "MISSING"; ok("PAN-09: live pull, normal mode -> MISSING")

# ---- legacy KEX opt-in against a local paramiko server that offers only group14-sha1
import hashlib
from paramiko.kex_group14 import KexGroup14SHA256
class K1(KexGroup14SHA256):
    name = "diffie-hellman-group14-sha1"; hash_algo = hashlib.sha1
HOSTKEY = paramiko.ECDSAKey.generate(bits=256)

class Srv(paramiko.ServerInterface):
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL if (u, p) == ("doc", "doc-pw") else paramiko.AUTH_FAILED
    def get_allowed_auths(self, u): return "password"
    def check_channel_request(self, k, i): return paramiko.OPEN_SUCCEEDED

def serve():
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", 0)); ls.listen(20)
    port = ls.getsockname()[1]
    def loop():
        while True:
            try: c, _ = ls.accept()
            except OSError: return
            t = paramiko.Transport(c); t.add_server_key(HOSTKEY)
            t._kex_info = dict(t._kex_info, **{K1.name: K1}); t._preferred_kex = (K1.name,)
            try:
                t.start_server(server=Srv()); ch = t.accept(5)
                if ch: ch.recv(10); ch.close()
            except Exception: pass
    threading.Thread(target=loop, daemon=True).start()
    return port

PORT = serve()
H = "127.0.0.1"
def setopt(on):
    with conn() as c:
        c.execute("DELETE FROM device_creds")
        c.execute("INSERT INTO device_creds(asset_id,method,vendor,host,port,legacy_sha1_kex) VALUES(1,'ssh','paloalto',?,22,?)", (H, 1 if on else 0))
STRICT = {"on": False}
sshpin._strict = lambda: STRICT["on"]
def client():
    cl = paramiko.SSHClient(); cl.set_missing_host_key_policy(paramiko.AutoAddPolicy()); return cl

setopt(False)
try: sshpin.connect(client(), H, PORT, username="doc", password="doc-pw", timeout=5, allow_agent=False, look_for_keys=False); raise SystemExit("should fail")
except sshpin.LegacyKexRefused as e: assert "API" in str(e); ok("default (opt-in off): SHA-1-only server refused, error points to the API path")

setopt(True)
cl = client(); sshpin.connect(cl, H, PORT, username="doc", password="doc-pw", timeout=5, allow_agent=False, look_for_keys=False)
assert cl.get_transport().mmit_kex == "diffie-hellman-group14-sha1"; cl.close(); ok("opt-in outside strict mode: group14-sha1 negotiated")
assert "diffie-hellman-group14-sha1" not in paramiko.Transport._kex_info and "diffie-hellman-group14-sha1" not in paramiko.Transport._preferred_kex; ok("opt-in does not change paramiko's global algorithm lists")

STRICT["on"] = True
try: sshpin.connect(client(), H, PORT, username="doc", password="doc-pw", timeout=5, allow_agent=False, look_for_keys=False); raise SystemExit("strict must refuse")
except sshpin.LegacyKexRefused as e: assert "FIPS-strict" in str(e) and "API" in str(e); ok("FIPS-strict + opt-in: refused with a clear error naming the API path")
STRICT["on"] = False
print("ALL PASS")
