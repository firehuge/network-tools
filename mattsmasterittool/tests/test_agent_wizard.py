"""0.37 Add Agent wizard (Wazuh-style): live preview templates (no token minted), JSON generate + Use an existing token,
live enrollment status, Revoke unused tokens, platform enforcement, enroll rate limit + audit, pinned TLS (ca.pem endpoint,
fingerprint, python agent pinned context against a real self-signed HTTPS server, installer fingerprint check executed for real),
offline bundles, Server URL validation and RFC1918 / private-host detection."""
import os, sys, tempfile, re, pathlib, subprocess, threading, ssl, json, io, tarfile, zipfile, hashlib, http.server, shutil
D = tempfile.mkdtemp(prefix="mmit-wiz-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ["MMIT_ENROLL_FAIL_MAX"] = "4"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "agent"))
# self-signed certificate WITHOUT an IP SAN: proves the pinned agent does not depend on the host name
CRT, KEY = D + "/mmit.crt", D + "/mmit.key"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mmit-test.invalid", "-keyout", KEY, "-out", CRT], check=True, capture_output=True)
os.environ["MMIT_AGENT_CA_FILE"] = CRT
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q
from app import agents as ag
from app import main_p2 as M
def ok(m): print("PASS", m)

# ---- pure helpers
assert ag.valid_url("https://mmit.example.com:8443/x/") == "https://mmit.example.com:8443/x" and ag.valid_url("http://[fd00::1]:8080")
for bad in ("ftp://x", "https://a b", "https://x;rm -rf /", "https://x'y", "javascript:alert(1)", "https://", "https://x/$(id)"):
    assert not ag.valid_url(bad), bad
ok("Server URL validation: http(s) host[:port][/path] only; spaces, quotes and shell metacharacters refused")
for h in ("https://10.1.2.3", "https://172.16.0.9:8443", "https://172.31.255.1", "https://192." + "168.5.5", "https://localhost:8443", "https://mmit", "https://mmit.corp", "https://box.lan", "https://[fd00::5]"):
    assert ag.is_private_host(h), h
for h in ("https://172." + "32.0.1", "https://8.8.8.8", "https://mmit.example.com"):
    assert not ag.is_private_host(h), h
ok("private-host detection: all RFC1918 ranges (incl. 172.16-31), loopback, ULA, localhost, single-label and .corp/.lan names; public stays public")
assert ag.platform_ok("ubuntu", "rhel") and ag.platform_ok("any", "windows") and not ag.platform_ok("windows", "ubuntu") and not ag.platform_ok("api", "macos") and ag.platform_ok("api", "api")
ok("platform families: Linux DEB/RPM share one installer; Windows / macOS / API enforced; 'any' accepts all")

ca = ag.ca_info()
fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(CRT).read())).hexdigest()
assert ca and ca["sha256"] == fp and ca["self_signed"] and ca["source"] == CRT, ca
ok("ca_info: MMIT_AGENT_CA_FILE read, SHA-256 equals the DER fingerprint, self-signed detected")

# ---- generated commands: valid shell, pin carries the fingerprint and the installer hash
for plat in ("ubuntu", "rhel", "macos"):
    for tls in ("system", "pin", "skip"):
        for title, cmd in M.install_cmds("https://10.0.0.5:8443", "enr_TESTTOKENabcdefghijkl", plat, tls=tls, ca_sha=fp):
            if title.startswith("If SELinux"): continue
            r = subprocess.run(["bash", "-n", "-c", cmd], capture_output=True, text=True); assert r.returncode == 0, (plat, tls, cmd, r.stderr)
        main = M.install_cmds("https://10.0.0.5:8443", "enr_T", plat, tls=tls, ca_sha=fp)[0][1]
        assert ("MMIT_CA_SHA256=" + fp in main) == (tls == "pin") and ((" -k" in main and "MMIT_INSECURE=1" in main) == (tls == "skip")), (tls, main)
        if tls == "pin":
            inst = "install-macos.sh" if plat == "macos" else "install-linux.sh"
            assert ag.file_sha(inst) in main and "mktemp" in main and "| sudo" not in main, main
w = M.install_cmds("https://10.0.0.5", "enr_T", "windows", tls="pin", ca_sha=fp)[0][1]
assert ag.file_sha("install-windows.ps1").upper() in w and "MMIT_CA_SHA256='" + fp in w and "Get-FileHash" in w
assert M.install_cmds("https://x", "enr_T", "ubuntu", True)[0][1].startswith("curl -fsSL -k ")   # legacy positional insecure still works
ok("install commands: bash -n clean for every platform x TLS mode; pinned = SHA-256-verified bootstrap + MMIT_CA_SHA256, never piped; skip = -k only")

def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": "Pw-12345678!x", **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return (re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text) or [None, ""])[1]

with TestClient(app) as c:
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('padm',?,'A','a@x.invalid','Admin',1)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES('ro1',?,'R','r@x.invalid','',0)", (hashpw("Pw-12345678!x"),))
    ex("INSERT INTO settings(k,v) VALUES('base_url','https://10.9.8.7:8443') ON CONFLICT(k) DO UPDATE SET v=excluded.v")
    with TestClient(app) as a:
        login(a, "padm"); h = {"X-CSRF-Token": tok(a)}
        n0 = q("SELECT COUNT(*) n FROM agent_enrollments", one=True)["n"]
        page = a.get("/monitoring/agents").text
        assert q("SELECT COUNT(*) n FROM agent_enrollments", one=True)["n"] == n0
        labels = re.findall(r'class="pcard" data-plat="(\w+)"', page); assert labels == ["api", "ubuntu", "rhel", "macos", "windows"], labels
        tpl = json.loads(re.search(r'<script[^>]*id="agent-tpl"[^>]*>(.*?)<\/script>', page, re.S).group(1))
        assert "ubuntu|pin" in tpl and "__TOKEN__" in tpl["ubuntu|pin"][0][1] and fp in tpl["ubuntu|pin"][0][1]
        assert 'value="pin" checked' in page and ca["sha256_colon"] in page and "/agent/download/ca.pem" in page and "/static/agents.js" in page
        ok("wizard page: platform cards API, Linux DEB, Linux RPM, macOS, Windows; templates for live preview; pinned TLS preselected for a private self-signed URL; no token minted by viewing")
        r = a.get("/static/agents.js"); assert r.status_code == 200 and "execCommand('copy')" in r.text and "setInterval(" in r.text and "tick()" in r.text and ",5000)" in r.text
        ok("/static/agents.js served locally (Copy fallback, 5 s polling)")
        r = a.post("/monitoring/agents/generate", json={"platform": "windows", "base_override": "https://bad host"}, headers=h); assert r.status_code == 400
        r = a.post("/monitoring/agents/generate", json={"platform": "nope"}, headers=h); assert r.status_code == 400
        r = a.post("/monitoring/agents/generate", json={"platform": "ubuntu"}); assert r.status_code == 403   # CSRF
        r = a.post("/monitoring/agents/generate", json={"platform": "ubuntu", "tls": "pin", "max_uses": "2", "hours": "2", "base_override": "https://mmit-alt.lan:9443"}, headers=h)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store", r.text
        j = r.json(); token = j["token"]; eid = j["eid"]
        assert j["base"] == "https://mmit-alt.lan:9443" and j["tls"] == "pin" and token in j["commands"][0]["cmd"] and fp in j["commands"][0]["cmd"] and "Offline bundle" in j["commands"][1]["title"]
        ok("generate (JSON): CSRF required, override validated, token minted only on click, pinned command for the override URL")
        st = a.get(j["status_url"]); assert st.status_code == 200 and st.headers["cache-control"] == "no-store"
        assert st.json()["state"] == "active" and st.json()["agents"] == [] and st.json()["max_uses"] == 2
        with TestClient(app) as ro:
            login(ro, "ro1"); assert ro.get(j["status_url"]).status_code == 403
            assert ro.post("/monitoring/agents/generate", json={"platform": "ubuntu"}, headers={"X-CSRF-Token": tok(ro)}).status_code == 403
        ok("status endpoint: no-store, active / 0 agents; role-checked (403 for a user without Server/Network/ISSO)")
        chk = a.post("/monitoring/agents/token-check", json={"token": token}, headers=h).json(); assert chk["ok"] and chk["eid"] == eid
        assert not a.post("/monitoring/agents/token-check", json={"token": "enr_" + "x" * 30}, headers=h).json()["ok"]
        assert not a.post("/monitoring/agents/token-check", json={"token": "rm -rf /"}, headers=h).json()["ok"]
        ok("Use an existing token: looked up by hash; unknown / malformed tokens refused")
        # platform enforcement + live status
        r = c.post("/api/agent/enroll", json={"token": token, "hostname": "win-01", "platform": "windows", "version": "2.4.2"}); assert r.status_code == 403 and "platform mismatch" in r.json()["detail"]
        r = c.post("/api/agent/enroll", json={"token": token, "hostname": "web-01.lab", "platform": "rhel", "os": "Rocky Linux 9.9", "version": "2.4.2"}); assert r.status_code == 200, r.text
        s = a.get(j["status_url"]).json(); assert s["uses"] == 1 and s["state"] == "active" and s["agents"][0]["hostname"] == "web-01.lab" and s["agents"][0]["asset_url"].startswith("/assets/")
        c.post("/api/agent/enroll", json={"token": token, "hostname": "web-02", "platform": "ubuntu", "version": "2.4.2"})
        s = a.get(j["status_url"]).json(); assert s["state"] == "used" and s["done"] and [x["hostname"] for x in s["agents"]] == ["web-01.lab", "web-02"]
        ok("platform enforced (Linux token refuses a Windows agent with a clear 403); status shows 1 of 2, then used/done with both hosts and CMDB links")
        anyj = a.post("/monitoring/agents/generate", json={"platform": "any"}, headers=h).json()
        assert c.post("/api/agent/enroll", json={"token": anyj["token"], "hostname": "mac-1", "platform": "macos", "version": "2.4.2"}).status_code == 200
        ok("'Any platform' token accepts a macOS agent")
        # revoke unused
        for _ in range(3): a.post("/monitoring/agents/generate", json={"platform": "ubuntu"}, headers=h)
        page = a.get("/monitoring/agents").text; assert "3 unused active enrollment tokens" in page and "Revoke unused tokens" in page
        assert a.post("/monitoring/agents/enrollments/revoke-unused", follow_redirects=False).status_code == 403
        r = a.post("/monitoring/agents/enrollments/revoke-unused", data={"csrf_token": h["X-CSRF-Token"]}); assert r.status_code == 200
        assert not ag.unused_active() and q("SELECT COUNT(*) n FROM agent_enrollments WHERE revoked=0 AND uses>0", one=True)["n"] == 2
        assert q("SELECT 1 FROM audit WHERE action LIKE 'revoked 3 unused enrollment token(s)%'")
        ok("Revoke unused tokens: banner count, CSRF-protected, revokes only unused active tokens, audited")
        # ca endpoint + bundles
        r = a.get("/agent/download/ca.pem"); assert r.status_code == 200 and r.headers["x-mmit-ca-sha256"] == fp and "BEGIN CERTIFICATE" in r.text
        r = a.get("/agent/download/linux"); assert r.content == open(ROOT / "agent/install-linux.sh", "rb").read() and r.headers["x-mmit-sha256"] == ag.file_sha("install-linux.sh")
        r = a.get("/monitoring/agents/bundle/linux"); assert r.status_code == 200 and 'mmit-agent-linux.tar.gz' in r.headers["content-disposition"]
        tf = tarfile.open(fileobj=io.BytesIO(r.content)); names = sorted(tf.getnames())
        assert names == ["mmit-agent/README.txt", "mmit-agent/SHA256SUMS", "mmit-agent/ca.pem", "mmit-agent/install-linux.sh", "mmit-agent/mmit_agent.py"], names
        sums = dict(l.split("  ")[::-1] for l in tf.extractfile("mmit-agent/SHA256SUMS").read().decode().split("\n") if l)
        for n in ("install-linux.sh", "mmit_agent.py", "ca.pem"): assert hashlib.sha256(tf.extractfile("mmit-agent/" + n).read()).hexdigest() == sums[n]
        assert "enr_" not in tf.extractfile("mmit-agent/README.txt").read().decode().replace("<enr_ token>", "")
        z = zipfile.ZipFile(io.BytesIO(a.get("/monitoring/agents/bundle/windows").content)); assert sorted(z.namelist()) == ["README.txt", "SHA256SUMS", "ca.pem", "install-windows.ps1", "mmit-agent.ps1"]
        assert a.get("/monitoring/agents/bundle/evil").status_code == 404
        with TestClient(app) as ro:
            login(ro, "ro1"); assert ro.get("/monitoring/agents/bundle/linux").status_code == 403
        ok("ca.pem (public, X-MMIT-CA-SHA256), installers served byte-for-byte with X-MMIT-SHA256, offline tar.gz / zip bundles with SHA256SUMS + ca.pem and no token; role-checked")
        # settings: base URL validation + pasted CA
        a.post("/settings/base-url", data={"base_url_v": "https://x;reboot", "csrf_token": h["X-CSRF-Token"]})
        assert q("SELECT v FROM settings WHERE k='base_url'", one=True)["v"] == "https://10.9.8.7:8443"
        ok("Settings > Server URL refuses a URL with shell metacharacters")
        # no-JS fallback still renders the command page
        r = a.post("/monitoring/agents/new", data={"platform": "rhel", "hours": "1", "max_uses": "1", "csrf_token": h["X-CSRF-Token"]})
        assert r.status_code == 200 and re.search(r"MMIT_TOKEN=(enr_[\w-]+)", r.text) and "MMIT_CA_SHA256=" + fp in r.text and "/enrollments/" in r.text
        r = a.post("/monitoring/agents/new", data={"platform": "ubuntu", "insecure": "1", "csrf_token": h["X-CSRF-Token"]}); assert "curl -fsSL -k " in r.text
        ok("no-JS POST /monitoring/agents/new: pinned by default for a private self-signed URL, legacy 'insecure' checkbox still gives -k, live status panel")
    # rate limit (MMIT_ENROLL_FAIL_MAX=4)
    ex("DELETE FROM agent_enroll_fail")   # the platform-mismatch refusal above counted too
    codes = [c.post("/api/agent/enroll", json={"token": "enr_wrong" + str(i), "platform": "ubuntu"}).status_code for i in range(6)]
    assert codes[:4] == [401] * 4 and codes[4] == 429, codes
    r = c.post("/api/agent/enroll", json={"token": "enr_x", "platform": "ubuntu"}); assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    assert len(q("SELECT 1 FROM audit WHERE who='agent-enroll' AND action LIKE 'agent enrollment refused%'")) >= 4
    ok("enroll rate limit: 4 failures -> 429 with Retry-After; every refusal audited (who=agent-enroll)")

# ---- real TLS: python agent pinned context vs a self-signed HTTPS server reached by IP (cert names mmit-test.invalid)
import mmit_agent as A
class Hd(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/agent/download/ca.pem": b = open(CRT, "rb").read()
        elif self.path == "/agent/download/py": b = open(ROOT / "agent/mmit_agent.py", "rb").read()
        else: b = b"{}"
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); self.rfile.read(n); b = json.dumps({"ok": True}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hd)
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(CRT, KEY); srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
threading.Thread(target=srv.serve_forever, daemon=True).start(); S = f"https://127.0.0.1:{srv.server_port}"
assert A.post(S, "/api/agent/ingest", {"x": 1}, A.pinned_context(CRT)) == {"ok": True}
try: A.post(S, "/api/agent/ingest", {}, None); raise SystemExit("system CA store must reject the self-signed cert")
except SystemExit: raise
except Exception as e: assert "CERTIFICATE_VERIFY_FAILED" in str(e) and "Trust MMIT's certificate" in A.explain(S, e), e
OTHER = D + "/other.crt"; subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=evil", "-keyout", D + "/o.key", "-out", OTHER], check=True, capture_output=True)
try: A.post(S, "/x", {}, A.pinned_context(OTHER)); raise SystemExit("a different pinned cert must be rejected")
except SystemExit: raise
except Exception as e: assert "CERTIFICATE_VERIFY_FAILED" in str(e)
ok("python agent: pinned context trusts the self-signed MMIT cert by IP (no SAN needed); system store and a wrong pin are refused with a clear hint")

# ---- installer: fingerprint check executed for real (needs root for the installer's sudo guard)
runner = [] if os.geteuid() == 0 else (["sudo", "-n"] if shutil.which("sudo") and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0 else None)
if runner is None:
    print("SKIP installer fingerprint run: needs root or passwordless sudo")
else:
    base_env = ["env", f"MMIT_SERVER={S}", "MMIT_CA_VERIFY_ONLY=1", "PATH=" + os.environ.get("PATH", "")]
    r = subprocess.run(runner + base_env + [f"MMIT_CA_SHA256={ca['sha256_colon']}", "bash", str(ROOT / "agent/install-linux.sh")], capture_output=True, text=True)
    assert r.returncode == 0 and "CA fingerprint verified" in r.stdout, (r.stdout, r.stderr)
    r = subprocess.run(runner + base_env + ["MMIT_CA_SHA256=" + "0" * 64, "bash", str(ROOT / "agent/install-linux.sh")], capture_output=True, text=True)
    assert r.returncode == 1 and "does not match MMIT_CA_SHA256" in r.stderr, (r.stdout, r.stderr)
    ok("install-linux.sh downloads ca.pem from a live self-signed HTTPS server, accepts the right SHA-256 (colon form) and refuses a wrong one")
srv.shutdown()
shutil.rmtree(D, ignore_errors=True)
print("ALL agent wizard tests passed")
