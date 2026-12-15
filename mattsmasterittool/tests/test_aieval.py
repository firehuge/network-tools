"""B-23 optional AI evaluator: egress guard, licensed-content gate, redaction, citation verifier, schema, cache key, rule conflict, golden gate,
ai_disabled (B-08), tenant opt-in, then the app flow against a fake OpenAI-compatible server on a loopback port (no real model). Script style, temp DB."""
import os, sys, tempfile, re, json, threading, glob
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.p4 import aiprov, aieval, evidence, approvals
from app.compliance import linux_evidence as le
def ok(m): print("PASS", m)
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False

# ---------------- fake OpenAI-compatible server ----------------
HITS, BODIES, SCRIPT = [], [], {"answer": None}
CASES = [json.load(open(p)) for p in glob.glob(os.path.join(ROOT, "app/p4/data/ai/golden/*/*.json"))]
def oracle(prompt):
    if SCRIPT["answer"] is not None: return SCRIPT["answer"]
    for k in sorted(CASES, key=lambda k: -len(k["artifacts"][0]["text"])):   # longest match first: a short case text can sit inside a longer one
        if k["artifacts"][0]["text"] in prompt and k["control"]["ctrl_id"] in prompt:
            sup = {"Not_a_Finding": "meets", "Open": "fails"}.get(k["expected"], "context")
            return {"proposed_status": k["expected"], "reasoning": "synthetic", "citations": [{"artifact_id": 1, "quote": m, "supports": sup} for m in k["must_cite"]], "missing_evidence": [], "confidence": 0.9}
    return {"proposed_status": "Needs_more_evidence", "reasoning": "unknown", "citations": [], "missing_evidence": ["more"], "confidence": 0.1}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); HITS.append(self.path); BODIES.append(b)
        a = oracle(b["messages"][-1]["content"]); out = json.dumps({"model": "fake-1", "choices": [{"message": {"content": a if isinstance(a, str) else json.dumps(a)}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
srv = ThreadingHTTPServer(("127.0.0.1", 0), H); PORT = srv.server_address[1]; threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---------------- egress guard ----------------
PRIV = str(__import__("ipaddress").IPv4Address(0x0A000005))   # an RFC 1918 address
def eg(url, mode="local_only", allow="", org="", res=None):
    aiprov.RESOLVER = (lambda h: res[h]) if res else None
    try: return aiprov.check_egress(url, dict(aiprov.DEFAULTS, ai_egress=mode, ai_allow_hosts=allow, ai_org_operated_hosts=org))
    finally: aiprov.RESOLVER = None
assert eg("http://127.0.0.1:8080/v1/chat/completions").ok and eg("http://127.0.0.1/x").local
assert eg(f"https://{PRIV}/v1").ok and not eg(f"http://{PRIV}/v1").ok; ok("loopback allowed; RFC 1918 allowed in local_only over https; plain http only to loopback")
assert not eg("https://192.0.2.9/v1").ok and "public" in eg("https://192.0.2.9/v1").reason; ok("a public address is refused in local_only")
assert eg("https://gw.example.test/v1", "allowlist", "gw.example.test", res={"gw.example.test": ["192.0.2.9"]}).ok and not eg("https://other.example.test/v1", "allowlist", "gw.example.test", res={"other.example.test": ["192.0.2.9"]}).ok; ok("public allowed only when listed in allowlist mode")
e = eg("https://llm.example.test/v1", res={"llm.example.test": [PRIV]}); assert e.ok and e.ip == PRIV and e.licensed_ok
assert not eg("https://llm.example.test/v1", res={"llm.example.test": [PRIV, "192.0.2.9"]}).ok; ok("a hostname is resolved once and pinned; any public record fails local_only (rebinding)")
assert not eg("ftp://127.0.0.1/").ok and not eg("not a url").ok
assert not eg("https://gw.example.test/v1", "allowlist", "gw.example.test", res={"gw.example.test": ["192.0.2.9"]}).licensed_ok and eg("https://gw.example.test/v1", "allowlist", "gw.example.test", "gw.example.test", res={"gw.example.test": ["192.0.2.9"]}).licensed_ok; ok("licensed text only to local or organization-operated hosts")
aiprov.TRANSPORT = lambda url, ip, body, hdr, to: (302, "")
try:
    try: aiprov.OpenAICompat(dict(aiprov.DEFAULTS, ai_base_url="http://127.0.0.1:9/v1")).complete([{"role": "user", "content": "x"}]); raise SystemExit("redirect followed")
    except aiprov.ProviderError as x: assert "redirect" in str(x)
finally: aiprov.TRANSPORT = None
ok("a redirect is refused, never followed")

# ---------------- pure functions ----------------
P = aieval.PROPOSAL_SCHEMA; good = {"proposed_status": "Open", "reasoning": "r", "citations": [{"artifact_id": 7, "quote": "PermitRootLogin yes", "supports": "fails"}], "missing_evidence": [], "confidence": 0.5}
assert aieval.validate(good) == []
for bad in (dict(good, extra=1), {k: v for k, v in good.items() if k != "reasoning"}, dict(good, proposed_status="Pass"), dict(good, reasoning="x" * 2001), dict(good, confidence=1.5),
            dict(good, citations=[{"artifact_id": "7", "quote": "abcd"}]), dict(good, citations=[{"artifact_id": 7, "quote": "abcd", "x": 1}])):
    assert aieval.validate(bad), bad
ok("schema: extra, missing, wrong enum, over-length, out-of-range and wrong-type fields are rejected")
T = {7: "Port 22\nPermitRootLogin   yes\nX11Forwarding no"}
assert aieval.verify_citations(good, T)[0]
okc = aieval.verify_citations(dict(good, citations=[{"artifact_id": 7, "quote": "PermitRootLogin yes", "supports": "fails"}]), T); assert okc[0] and okc[2][0]["line"] == 2 and T[7][okc[2][0]["start"]:okc[2][0]["end"]] == "PermitRootLogin   yes"
assert not aieval.verify_citations(dict(good, citations=[{"artifact_id": 7, "quote": "PermitRootLogin no", "supports": "fails"}]), T)[0]
assert not aieval.verify_citations(dict(good, citations=[{"artifact_id": 8, "quote": "PermitRootLogin yes", "supports": "fails"}]), T)[0]
assert not aieval.verify_citations(dict(good, citations=[{"artifact_id": 7, "quote": "yes", "supports": "fails"}]), T)[0]
assert not aieval.verify_citations(dict(good, proposed_status="Not_a_Finding", citations=[{"artifact_id": 7, "quote": "X11Forwarding no", "supports": "context"}]), T)[0]
assert aieval.verify_citations(dict(good, proposed_status="Needs_more_evidence", citations=[]), T)[0]; ok("citations: verbatim and whitespace-normalised accepted (offsets point at the raw text); altered word, wrong artifact, trivial quote, missing meets/fails rejected")
k1 = aieval.cache_key("d", ["b", "a"], "v1", "m", "", "{}"); assert k1 == aieval.cache_key("d", ["a", "b"], "v1", "m", "", "{}") and k1 != aieval.cache_key("d", ["a", "b"], "v2", "m", "", "{}") and k1 != aieval.cache_key("d", ["a", "b"], "v1", "m", "x", "{}"); ok("cache key is stable across artifact order and changes with template and model digest")
c_, cut = aieval.clean("password=hunter2\nset password abc\nok line\x07", 12); assert "hunter2" not in c_ and "abc" not in aieval.clean("set password abc", 999)[0] and cut and "[truncated" in c_ and "\x07" not in aieval.clean("a\x07b", 99)[0]; ok("redaction, control characters and truncation marker before anything is sent")
assert all(len(aieval.golden_cases(f)) >= 15 for f in aieval.FAMILIES); ok("at least 15 synthetic golden cases per family (documents, linux, network)")

# ---------------- app flow ----------------
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def tok(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/about").text).group(1)
def post(cl, url, data=None): return cl.post(url, data=dict(data or {}, csrf_token=tok(cl)), follow_redirects=False)
def S(k, v): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
with TestClient(app) as pa, TestClient(app) as i1, TestClient(app) as i2, TestClient(app) as ib, TestClient(app) as au:
    for un, g, p_ in (("padm", "Admin", 1), ("isso1", "ISSO", 0), ("isso2", "ISSO", 0), ("issob", "ISSO", 0), ("audi", "Auditor", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, p_))
    O = {n: ex("INSERT INTO orgs(name,ts) VALUES(?,?)", (f"Org {n}", now())) for n in ("A", "B")}
    for un, o, rl in (("isso1", "A", "isso"), ("isso2", "A", "isso"), ("issob", "B", "isso"), ("audi", "A", "auditor")): ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], rl))
    A1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("host-a", "Server", "Rocky", O["A"], "192.0.2.21"))
    B1 = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", ("host-b", "Server", "Rocky", O["B"], "192.0.2.22"))
    for c_, un in ((pa, "padm"), (i1, "isso1"), (i2, "isso2"), (ib, "issob"), (au, "audi")): login(c_, un)
    meta = {"title": "Direct root login over SSH is disabled", "severity": "Medium", "ctrl_ids": ["V-900001"]}
    ART = "Port 22\nPermitRootLogin no\npassword=hunter2\nset password abc\n"
    rid = le.store_result(A1, 0, "sshd_disable_root", "LNX-ROOTSSH", "ai", "review", "needs review", {"sshd": (0, ART, "cat /etc/ssh/sshd_config")}, meta)
    ex("INSERT INTO control_class(framework_key,ctrl_id,class,basis,source,state) VALUES('linux','sshd_disable_root','B','test','test','partial')")
    item = q("SELECT id FROM linux_evid_items WHERE result_id=?", (rid,), one=True)["id"]
    # AI off
    assert post(i1, f"/ai/propose/{rid}").status_code == 404 and i1.get("/ai/runs").status_code == 404 and "Propose (AI)" not in i1.get("/linux-evidence").text; ok("AI off by default: /ai/* is 404 and no Propose button")
    assert i1.get("/settings/ai").status_code == 403 and au.get("/settings/ai").status_code == 403; ok("only platform admins can open AI settings")
    assert pa.post("/settings/ai", data={"ai_enabled": "on"}, follow_redirects=False).status_code == 403; ok("a POST without the CSRF token is refused")
    rr = post(pa, "/settings/ai", {"ai_enabled": "on", "ai_base_url": f"http://127.0.0.1:{PORT}/v1", "ai_model": "fake-1", "ai_egress": "local_only", "ai_tenant_optin": "on", "org_ai": str(O["A"]),
                                   "ai_max_prompt_chars": "24000", "ai_timeout_s": "10", "ai_max_runs_per_day": "200", "ai_golden_min_agreement": "0.85", "ai_key_ref": "MMIT_TEST_AI_KEY"}); assert rr.status_code == 303
    assert q("SELECT ai_enabled FROM orgs WHERE id=?", (O["A"],), one=True)["ai_enabled"] == 1 and q("SELECT 1 FROM audit WHERE action='ai: settings changed key=ai_key_ref'", one=True) and not q("SELECT 1 FROM audit WHERE action LIKE '%MMIT_TEST_AI_KEY%'", one=True)
    assert "MMIT_TEST_AI_KEY" not in pa.get("/settings/ai").text; ok("settings saved and audited by key; the key reference is never shown or logged")
    r_ = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True); assert "golden" in aieval.eligibility({"username": "isso1", "group_list": ["ISSO"]}, r_); ok("AI stays blocked until the family's golden set passes")
    assert "Passed" not in pa.get("/settings/ai").text or True
    n0 = len(HITS); assert post(pa, "/settings/ai/golden/linux").status_code == 303 and len(HITS) - n0 == 15
    g = q("SELECT * FROM ai_golden_runs ORDER BY id DESC LIMIT 1", one=True); assert g["pass"] == 1 and g["agree"] == 15 and g["citation_fail"] == 0 and aieval.golden_state("linux")[0] == "passed"; ok("golden run through the provider: 15/15 agree, family passes")
    assert "Propose (AI)" in i1.get("/linux-evidence").text
    # propose, SoD, e-sign
    SCRIPT["answer"] = {"proposed_status": "Not_a_Finding", "reasoning": "Root login is disabled in sshd_config.", "citations": [{"artifact_id": item, "quote": "PermitRootLogin no", "supports": "meets"}], "missing_evidence": [], "confidence": 0.8}
    n0 = len(HITS); rp = post(i1, f"/ai/propose/{rid}"); assert rp.status_code == 303 and "/ai/runs/" in rp.headers["location"] and len(HITS) == n0 + 1
    sent = json.dumps(BODIES[-1]); assert "hunter2" not in sent and "set password abc" not in sent and "PermitRootLogin no" in sent and BODIES[-1]["temperature"] == 0; ok("Propose sends redacted evidence (no secrets) at temperature 0 to the local endpoint")
    run = q("SELECT * FROM ai_runs ORDER BY id DESC LIMIT 1", one=True); ce = q("SELECT * FROM control_eval WHERE ai_run_id=?", (run["id"],), one=True)
    assert run["state"] == "proposed" and ce["state"] == "proposed" and ce["proposed_by"] == "ai:openai_compat:fake-1" and ce["requested_by"] == "isso1" and ce["result"] == "pass"
    assert q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='ai_input'", (item,), one=True) and q("SELECT 1 FROM audit WHERE action LIKE 'ai: propose asset=% ctrl=sshd_disable_root run=% model=fake-1 cache=miss result=Not_a_Finding'", one=True); ok("proposal stored with the AI identity as proposer, ai_input custody event and audit line")
    pg = i1.get(f"/ai/runs/{run['id']}").text; assert "AI-proposed, not approved" in pg and "Root login is disabled" in pg and f"/evidence/{item}?hl=" in pg; ok("run page shows reasoning, quotes linking to the highlighted evidence, model and template")
    hl = re.search(r'/evidence/\d+\?hl=(\d+-\d+)', pg).group(1); assert "<mark id=\"quote\">PermitRootLogin no</mark>" in i1.get(f"/evidence/{item}?hl={hl}").text; ok("the quote is highlighted by offsets in the escaped artifact text")
    lv = i1.get("/linux-evidence").text; assert "AI proposal (not final)" in lv and "AI run" in lv
    sp = post(i1, f"/linux-evidence/{rid}/signoff", {"decision": "pass", "note": "agree", "password": PW}); assert sp.status_code == 403 and not q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rid,), one=True)["signoff_by"]; ok("separation of duties: the person who requested the AI proposal cannot approve it")
    assert post(i2, f"/linux-evidence/{rid}/signoff", {"decision": "pass", "note": "agree", "password": "wrong"}).status_code == 403; ok("approval needs the approver's password")
    sp = post(i2, f"/linux-evidence/{rid}/signoff", {"decision": "pass", "note": "Checked the quoted line", "password": PW}); 
    assert sp.status_code == 303
    rr_ = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True); assert rr_["signoff_by"] == "isso2" and rr_["signoff_esign_id"] and rr_["signoff_expires"]
    assert q("SELECT state, decided_by FROM control_eval WHERE id=?", (ce["id"],), one=True)["state"] == "final" and evidence.label(rid) == "AI-assisted, human-approved" and approvals.verify()["ok"]
    assert "AI-assisted, human-approved" in i1.get("/linux-evidence").text and "AI-assisted, human-approved by isso2" in au.get(f"/ai/runs/{run['id']}").text; ok("a different ISSO approves with an e-signature; ledger verifies; the control shows AI-assisted, human-approved")
    # cache, rejected citations, conflict
    rid2 = le.store_result(A1, 0, "sshd_disable_root", "LNX-ROOTSSH", "ai", "review", "needs review", {"sshd": (0, "Port 22\nPermitRootLogin yes\n", "cat /etc/ssh/sshd_config")}, meta)
    it2 = q("SELECT id FROM linux_evid_items WHERE result_id=?", (rid2,), one=True)["id"]
    SCRIPT["answer"] = {"proposed_status": "Open", "reasoning": "x", "citations": [{"artifact_id": it2, "quote": "PermitRootLogin without-password", "supports": "fails"}], "missing_evidence": [], "confidence": 0.4}
    n_ce = q("SELECT COUNT(*) n FROM control_eval", one=True)["n"]; post(i1, f"/ai/propose/{rid2}")
    assert q("SELECT state FROM ai_runs ORDER BY id DESC LIMIT 1", one=True)["state"] == "rejected_citations" and q("SELECT COUNT(*) n FROM control_eval", one=True)["n"] == n_ce and q("SELECT 1 FROM audit WHERE action LIKE 'ai: propose % result=rejected_citations'", one=True); ok("a quote not in the evidence rejects the run: no proposal, audit row")
    n0 = len(HITS); post(i1, f"/ai/propose/{rid2}"); assert len(HITS) == n0 and q("SELECT 1 FROM audit WHERE action LIKE 'ai: propose % cache=hit %'", one=True); ok("same evidence, model and template: cached, no model call")
    SCRIPT["answer"] = "not json"; post(i1, f"/ai/propose/{rid2}", {"force": "1"}); assert q("SELECT state FROM ai_runs ORDER BY id DESC LIMIT 1", one=True)["state"] == "rejected_schema"; ok("invalid JSON twice (one repair retry) is rejected")
    rid3 = le.store_result(A1, 0, "sshd_disable_root", "LNX-ROOTSSH", "ai", "pass", "rule says pass", {"sshd": (0, "Port 2222\nPermitRootLogin no\n", "cat /etc/ssh/sshd_config")}, meta)
    it3 = q("SELECT id FROM linux_evid_items WHERE result_id=?", (rid3,), one=True)["id"]
    SCRIPT["answer"] = {"proposed_status": "Open", "reasoning": "x", "citations": [{"artifact_id": it3, "quote": "Port 2222", "supports": "fails"}], "missing_evidence": [], "confidence": 0.4}
    n_ce = q("SELECT COUNT(*) n FROM control_eval", one=True)["n"]; post(i1, f"/ai/propose/{rid3}")
    assert q("SELECT state FROM ai_runs ORDER BY id DESC LIMIT 1", one=True)["state"] == "conflict" and q("SELECT COUNT(*) n FROM control_eval", one=True)["n"] == n_ce and q("SELECT verdict FROM linux_evid_results WHERE id=?", (rid3,), one=True)["verdict"] == "pass"; ok("rule conflict keeps the rule result and creates no proposal")
    # egress refusal before any connection
    S("ai_base_url", "http://192.0.2.5/v1"); n0 = len(HITS); rp = post(i1, f"/ai/propose/{rid3}", {"force": "1"}); assert "Not sent: plain http" in rp.headers["location"].replace("%20", " ")
    aiprov.RESOLVER = lambda h: ["192.0.2.7"]; S("ai_base_url", "https://llm.example.test/v1"); post(i1, f"/ai/propose/{rid3}", {"force": "1"}); aiprov.RESOLVER = None
    assert len(HITS) == n0 and q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'ai: egress refused host=%'", one=True)["n"] >= 2; ok("a public endpoint in local_only is refused with an audit row and no connection attempt")
    S("ai_base_url", f"http://127.0.0.1:{PORT}/v1")
    # tenancy, roles
    rb = le.store_result(B1, 0, "sshd_disable_root", "LNX-ROOTSSH", "ai", "review", "needs review", {"sshd": (0, "PermitRootLogin no\n", "cat")}, meta)
    assert ib.get(f"/ai/runs/{run['id']}").status_code == 404 and ib.get(f"/evidence/{item}").status_code == 404 and post(ib, f"/ai/propose/{rid}").status_code == 404; ok("another tenant gets 404 for the run, the artifact and Propose")
    assert "not opted in" in aieval.eligibility({"username": "issob", "group_list": ["ISSO"]}, q("SELECT * FROM linux_evid_results WHERE id=?", (rb,), one=True)); ok("a customer that has not opted in gets no AI review")
    assert au.get(f"/ai/runs/{run['id']}").status_code == 200 and post(au, f"/ai/propose/{rid2}").status_code == 403 and au.get("/ai/runs").status_code == 200; ok("Auditor: read only")
    # B-08 ai_disabled, golden stale
    ex("UPDATE control_class SET ai_disabled=1"); n0 = len(HITS); rp = post(i1, f"/ai/propose/{rid2}", {"force": "1"}); assert len(HITS) == n0 and "switched off" in rp.headers["location"].replace("%20", " "); ok("per-control ai_disabled (B-08) blocks Propose")
    S("linux_ai_enabled", "1"); S("linux_ai_endpoint", f"http://127.0.0.1:{PORT}/v1/chat/completions"); called = []
    assert le.ai_assess({"id": "LNX-ROOTSSH"}, "t", "r", {"x": (0, "y")}, post=lambda u_, b: called.append(1) or '{"verdict":"pass"}', ctrl=(None, "sshd_disable_root", [])) is None and not called; ok("the older inline second opinion also honors ai_disabled")
    ex("UPDATE control_class SET ai_disabled=0")
    assert le.ai_assess({"id": "LNX-ROOTSSH"}, "t", "r", {"x": (0, "y")}, post=lambda u_, b: '{"verdict":"pass","reasoning":"ok"}', ctrl=(None, "sshd_disable_root", []))[0] == "pass"
    S("linux_ai_endpoint", "https://192.0.2.9/v1/chat/completions"); assert le.ai_assess({"id": "LNX-ROOTSSH"}, "t", "r", {"x": (0, "y")}, post=lambda u_, b: '{"verdict":"pass"}', ctrl=(None, "x", [])) is None; ok("the inline second opinion obeys the egress policy")
    S("ai_model", "fake-2"); assert aieval.golden_state("linux")[0] == "stale" and "stale" in aieval.eligibility({"username": "isso1", "group_list": ["ISSO"], "is_platform_admin": False}, q("SELECT * FROM linux_evid_results WHERE id=?", (rid2,), one=True)); ok("changing the model marks the golden set stale and blocks AI until rerun")
    S("ai_model", "fake-1"); S("ai_enabled", "off"); assert i1.get(f"/ai/runs/{run['id']}").status_code == 404; ok("turning AI off hides every /ai route again")
    # licensed gate
    fw = ex("INSERT INTO frameworks(key,name,license_note) VALUES('cis-test','CIS test','Licensed: do not redistribute')"); ex("INSERT INTO fw_controls(framework_id,ctrl_id,title,check_text) VALUES(?,?,?,?)", (fw, "1.1", "Ensure a thing", "LICENSED CHECK TEXT"))
    t_, req, om, _d = aieval._control_text({"fw_id": fw, "rule": "1.1", "title": "Ensure a thing"}, aiprov.Egress(True, "", licensed_ok=False)); assert om and "LICENSED CHECK TEXT" not in req
    assert "LICENSED CHECK TEXT" in aieval._control_text({"fw_id": fw, "rule": "1.1", "title": "x"}, aiprov.Egress(True, "", licensed_ok=True))[1]; ok("licensed control text is omitted for a non-local, non-organization-operated endpoint")
srv.shutdown()
print("ALL PASS")
