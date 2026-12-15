"""Security batch 1, CR-05 (Splunk HEC and new-device TLS defaults) and CR-06 (decrypted SSH keys never left on disk). No network."""
import os, sys, tempfile, re, stat, time
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now, DATA_DIR
from app import scanner, alerts
import app.p4.syslogd as syslogd
def ok(m): print("PASS", m)

# ---------------- CR-06
KD = os.path.join(DATA_DIR, "tmp_keys"); os.makedirs(KD, mode=0o700, exist_ok=True)
legacy = os.path.join(KD, "k7"); open(legacy, "w").write("OLD DECRYPTED KEY\n"); old = time.time() - 7 * 3600; os.utime(legacy, (old, old))
fresh_other = os.path.join(KD, "kother"); open(fresh_other, "w").write("another running scan's key\n")
class Job:
    seen = {}
    def __init__(self, fail=False): self.fail = fail
    def run(self, argv, timeout=0, env=None):
        opt = env["SSH_ADDITIONAL_OPTIONS"]; p = opt.split(" -i ")[1] if " -i " in opt else None
        Job.seen = {"path": p, "mode": stat.S_IMODE(os.stat(p).st_mode) if p else None, "dir": stat.S_IMODE(os.stat(KD).st_mode), "body": open(p).read() if p else None, "argv": argv}
        if self.fail: raise RuntimeError("scan blew up")
        return 0, "", ""
cred = {"id": 7, "kind": "ssh_key", "secret": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", "username": "u", "port": 22}
scanner.oscap_cmd(Job(), {"ip": "198.51.100.20"}, cred, ["xccdf", "eval"], 60)
s = Job.seen; assert s["mode"] == 0o600 and s["dir"] == 0o700 and "AAAA" in s["body"]; ok("key file is 0600 in a 0700 directory while the scan runs")
assert not os.path.exists(s["path"]); ok("key file is removed as soon as the scan finishes")
try: scanner.oscap_cmd(Job(fail=True), {"ip": "198.51.100.20"}, cred, ["x"], 60); raise AssertionError
except RuntimeError: pass
assert not os.path.exists(Job.seen["path"]); ok("key file is removed even when the scan raises")
assert not os.path.exists(legacy) and os.path.exists(fresh_other); ok("stale leftovers (including old fixed-name k<id> files) are swept; a recent file of another run is left alone")
names = {Job.seen["path"]}; scanner.oscap_cmd(Job(), {"ip": "198.51.100.20"}, cred, ["x"], 60); names.add(Job.seen["path"]); assert len(names) == 2; ok("each run gets its own random file name")
env, pre, kf = scanner._oscap_ssh_env({"id": 1, "kind": "password", "secret": "pw"}); assert kf is None and pre == ["sshpass", "-e"] and not [f for f in os.listdir(KD) if f not in ("kother",)]; ok("password credentials write nothing to disk")

# ---------------- CR-05
_boot = TestClient(app); _boot.__enter__()   # start-up creates the schema
import httpx
CALL = {}
def fake_post(url, **k): CALL.update(k); CALL["url"] = url; return type("R", (), {"status_code": 200, "raise_for_status": lambda self: None})()
httpx.post = fake_post; alerts.httpx.post = fake_post; syslogd.httpx.post = fake_post
def set_(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
set_("splunk_hec_url", "https://splunk.invalid:8088/services/collector"); set_("splunk_hec_token", "tok-not-real")
alerts._deliver(1, "TEST", "info", "m"); assert CALL["verify"] is True; ok("Splunk HEC alert forwarding verifies the server certificate by default")
set_("splunk_hec_verify", "0"); alerts._deliver(1, "TEST", "info", "m"); assert CALL["verify"] is False; ok("an administrator can opt out (explicit setting)")
set_("syslog_fwd_hec", "1"); set_("syslog_fwd_hec_url", "https://splunk.invalid:8088/services/collector"); set_("syslog_fwd_hec_token", "tok-not-real")
batch = [{"ts": "2026-12-15 01:00:00", "host": "h", "app": "a", "msg": "m", "severity": 6, "facility": 1, "src_ip": "198.51.100.3"}]
CALL.clear(); syslogd._forward(batch); assert CALL.get("verify") is True; ok("syslog HEC forwarder verifies the certificate by default")
ex("DELETE FROM settings WHERE k='splunk_hec_verify'")
PW = "Pw-12345678!x"
ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)", ("padm", hashpw(PW), "p", "p@x.invalid", "Admin"))
with TestClient(app) as c:
    t = c.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t); c.post("/login", data={"username": "padm", "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    tok = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/about").text).group(1)
    page = c.get("/settings").text; assert 'name="splunk_hec_verify"' in page and "on (recommended)" in page; ok("settings page shows the HEC verification switch, on by default")
    r = c.post("/settings", data={"csrf_token": tok, "splunk_hec_verify": "0"}, follow_redirects=False); assert r.status_code in (302, 303)
    assert q("SELECT v FROM settings WHERE k='splunk_hec_verify'", one=True)["v"] == "0" and any("HEC TLS certificate verification DISABLED" in x["action"] for x in q("SELECT action FROM audit")); ok("turning verification off is saved and audited as a SECURITY event")
    nc = c.get("/netcfg").text; assert re.search(r'name="verify_tls"[^>]*checked', nc); ok("new config-backup connections default to TLS verification on")
print("ALL CR-05/CR-06 TESTS PASS")
