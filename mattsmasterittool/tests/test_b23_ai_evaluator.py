"""B-23 comprehensive test suite: optional off-by-default AI compliance evaluator,
instant kill switch, deterministic pre-egress redaction & preview, egress policy,
verbatim-quote citation verification, human-in-UI attestation guard, content-hash caching,
offline deterministic golden-set harness, tenancy/RBAC, CSRF, and /api/v1/ai/* endpoints.
Own temp DB, 100% offline (loopback fake provider only)."""
import os, sys, re, json, tempfile, threading, http.server

D = tempfile.mkdtemp(prefix="mmit_b23_")
os.environ["ITOPS_DB"] = os.path.join(D, "b23.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
import app.main as M
from app.db import q, ex, now, hashpw
from app.compliance import linux_evidence as le
from app.p4 import aiprov, aieval, tenancy as ten, mfa as _mfa

_mfa.user_needs_mfa_enroll = lambda u: False
with TestClient(M.app):
    pass

# ---- Local loopback OpenAI-compatible fake provider (zero external network calls) ----
HITS = []
MODE = ["good"]  # "good" | "hallucinate" | "golden"

class _FakeHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(ln) or b"{}")
        HITS.append(body)
        prompt_text = body["messages"][-1]["content"]
        if MODE[0] == "golden":
            out = _answer_golden(prompt_text)
        elif MODE[0] == "hallucinate":
            aid = _first_aid(prompt_text)
            out = {
                "proposed_status": "Not_a_Finding",
                "reasoning": "Claiming root login disabled with fabricated quote.",
                "citations": [{"artifact_id": aid, "quote": "PermitRootLogin completely-fabricated-line-999", "supports": "meets"}],
                "missing_evidence": [],
                "confidence": 0.99,
            }
        else:
            aid = _first_aid(prompt_text)
            out = {
                "proposed_status": "Not_a_Finding",
                "reasoning": "SSH root login is explicitly disabled in the redacted sshd config.",
                "citations": [{"artifact_id": aid, "quote": "PermitRootLogin no", "supports": "meets"}],
                "missing_evidence": [],
                "confidence": 0.91,
            }
        resp = {
            "id": "chatcmpl-b23-test",
            "model": body.get("model") or "local-stub-1",
            "system_fingerprint": "sha256:stubdigest001",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps(out)}}],
            "usage": {"prompt_tokens": 120, "completion_tokens": 48},
        }
        raw = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

def _first_aid(prompt_text):
    m = re.search(r"\[artifact (\d+)\]", prompt_text)
    return int(m.group(1)) if m else 1

_ALL_GOLDEN = [k for fam in aieval.FAMILIES for k in aieval.golden_cases(fam)]

def _answer_golden(prompt_text):
    for k in sorted(_ALL_GOLDEN, key=lambda x: -len(x["artifacts"][0]["text"])):
        first_txt = aieval.clean(k["artifacts"][0]["text"], 4000)[0]
        if first_txt in prompt_text and k["control"]["ctrl_id"] in prompt_text:
            sup = {"Not_a_Finding": "meets", "Open": "fails"}.get(k["expected"], "context")
            cites = [{"artifact_id": k["artifacts"][0]["id"], "quote": m, "supports": sup} for m in k.get("must_cite") or []]
            return {
                "proposed_status": k["expected"],
                "reasoning": f"Deterministic golden stub verdict for {k['id']}.",
                "citations": cites,
                "missing_evidence": ["Additional evidence needed"] if k["expected"] == "Needs_more_evidence" else [],
                "confidence": 0.9,
            }
    return {
        "proposed_status": "Needs_more_evidence",
        "reasoning": "Unmatched golden prompt.",
        "citations": [],
        "missing_evidence": ["More evidence"],
        "confidence": 0.1,
    }

_SRV = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeHandler)
_PORT = _SRV.server_address[1]
threading.Thread(target=_SRV.serve_forever, daemon=True).start()
FAKE_URL = f"http://127.0.0.1:{_PORT}/v1"

PW = "TestPass!2026x"

def _set(k, v):
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

def _mk_user(uname, role, platform_admin=0, org_id=None, org_role=None):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
       (uname, hashpw(PW), uname, f"{uname}@example.invalid", role, platform_admin))
    if org_id is not None:
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (uname, org_id, org_role or role.lower()))

def _login(uname):
    c = TestClient(M.app)
    t = c.get("/login").text
    m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    r = c.post("/login", data={"username": uname, "password": PW, **({"csrf_token": m.group(1)} if m else {})}, follow_redirects=False)
    assert r.status_code in (302, 303), r.text
    return c

def _csrf(client):
    return re.search(r'name="csrf-token" content="([^"]+)"', client.get("/about").text).group(1)

def _mk_token(org_id, scopes, name, created_by="b23_isso"):
    cid = f"b23_{name}"
    sec = f"sec_{name}_secret_value_12345"
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, name, cid, hashpw(sec), " ".join(scopes), created_by, now()))
    c = TestClient(M.app)
    r = c.post("/oauth/token", data={"grant_type": "client_credentials", "client_id": cid, "client_secret": sec})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]

ORG_A = ex("INSERT INTO orgs(name,ts,ai_enabled) VALUES('Tenant Alpha',?,1)", (now(),))
ORG_B = ex("INSERT INTO orgs(name,ts,ai_enabled) VALUES('Tenant Beta',?,1)", (now(),))
_mk_user("b23_padm", "Admin", platform_admin=1, org_id=ORG_A, org_role="admin")
_mk_user("b23_isso", "ISSO", platform_admin=0, org_id=ORG_A, org_role="isso")
_mk_user("b23_audi", "Auditor", platform_admin=0, org_id=ORG_A, org_role="auditor")

ASSET_A = ex("INSERT INTO assets(name,type,vendor,ip,site,status,org_id) VALUES('srv-alpha-01','Server','Ubuntu','192.0.2.21','HQ','up',?)", (ORG_A,))
ASSET_B = ex("INSERT INTO assets(name,type,vendor,ip,site,status,org_id) VALUES('srv-beta-01','Server','Ubuntu','192.0.2.22','HQ','up',?)", (ORG_B,))

ex("INSERT INTO control_class(framework_key,ctrl_id,class,basis,source,state,ai_disabled) VALUES('linux','sshd_disable_root','B','test','test','partial',0)")

EVID_WITH_SECRETS = (
    "# sshd_config excerpt\n"
    "PermitRootLogin no\n"
    "PasswordAuthentication no\n"
    "AuthorizedKeysFile .ssh/authorized_keys\n"
    "# accidental sensitive data in log\n"
    "contact=alice.operator@example.org\n"
    "ssn=123-45-6789\n"
    "aws_key=AKIAIOSFODNN7EXAMPLE\n"
    "Authorization: Bearer super_secret_bearer_token_987654321\n"
    "ntp server 192.0.2.11\n"
)
_META = {"title": "Direct root login over SSH is disabled", "severity": "Medium", "ctrl_ids": ["V-900001"]}
RID_A = le.store_result(ASSET_A, 0, "sshd_disable_root", "LNX-ROOTSSH", "ai", "review", "needs review", {"sshd": (0, EVID_WITH_SECRETS, "cat /etc/ssh/sshd_config")}, _META)
RID_B = le.store_result(ASSET_B, 0, "sshd_disable_root", "LNX-ROOTSSH", "ai", "review", "needs review", {"sshd": (0, "PermitRootLogin no\n", "cat /etc/ssh/sshd_config")}, _META)

TOK_PLAT = _mk_token(ORG_A, ["ai:read", "ai:write"], "plat", created_by="b23_padm")
TOK_A_RW = _mk_token(ORG_A, ["ai:read", "ai:write"], "a_rw")
TOK_A_RO = _mk_token(ORG_A, ["ai:read"], "a_ro")
TOK_A_NO = _mk_token(ORG_A, ["assets:read"], "a_noai")
TOK_B_RW = _mk_token(ORG_B, ["ai:read", "ai:write"], "b_rw")

API = TestClient(M.app)
_IDEM = [0]

def _hdr(tok, idem=False):
    h = {"Authorization": f"Bearer {tok}"}
    if idem:
        _IDEM[0] += 1
        h["Idempotency-Key"] = f"b23-idem-{_IDEM[0]}"
    return h


def test_01_off_by_default_and_status_api():
    r = API.get("/api/v1/ai/status", headers=_hdr(TOK_A_RO))
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["enabled"] is False
    assert j["killed"] is False
    assert j["egress_mode"] == "local_only"
    assert j["attestation_policy"] == "human_in_ui_only"
    assert len(j["golden_families"]) == 3
    assert all(f["cases"] >= 15 for f in j["golden_families"])

    isso = _login("b23_isso")
    assert isso.get("/ai/runs").status_code == 404

    n0 = len(HITS)
    r2 = API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RW, idem=True), json={"result_id": RID_A})
    assert r2.status_code == 409
    assert len(HITS) == n0


def test_02_deterministic_redaction_and_preview():
    sample = (
        "PermitRootLogin no\n"
        "owner=jane.doe@example.org\n"
        "ssn=123-45-6789\n"
        "Social Security: 987654321\n"
        "card=4111-1111-1111-1111\n"
        "aws=AKIAIOSFODNN7EXAMPLE\n"
        "gh=ghp_1234567890abcdefghij1234567890\n"
        "Authorization: Bearer my_secret_token_abcdef1234\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
        "ntp server 192.0.2.11\n"
    )
    red, summary = aieval.redact_for_egress(sample)
    assert "PermitRootLogin no" in red
    assert "ntp server 192.0.2.11" in red
    for secret in ("jane.doe@example.org", "123-45-6789", "987654321", "4111-1111-1111-1111",
                   "AKIAIOSFODNN7EXAMPLE", "ghp_1234567890", "my_secret_token_abcdef1234", "MIIEowIBAAKCAQEA"):
        assert secret not in red, f"secret leaked: {secret}"
    assert summary["ssn"] == 2
    assert summary["card"] == 1
    assert summary["email"] == 1
    assert summary["aws_key"] == 1
    assert summary["private_key"] == 1
    assert summary["token"] >= 1

    n0 = len(HITS)
    rp = API.post("/api/v1/ai/redact-preview", headers=_hdr(TOK_A_RO, idem=True), json={"text": sample})
    assert rp.status_code == 200, rp.text
    rj = rp.json()
    assert rj["total_redacted"] >= 7
    assert "123-45-6789" not in rj["redacted_text"]
    assert len(HITS) == n0


def test_03_egress_policy_enforcement():
    eg1 = aiprov.check_egress(f"http://127.0.0.1:{_PORT}/v1/chat/completions", {"ai_egress": "local_only"})
    assert eg1.ok and eg1.local and eg1.licensed_ok

    eg2 = aiprov.check_egress("https://192.0.2.50/v1/chat/completions", {"ai_egress": "local_only"})
    assert not eg2.ok and "local only" in eg2.reason

    eg3 = aiprov.check_egress("https://192.0.2.50/v1/chat/completions", {"ai_egress": "allowlist", "ai_allow_hosts": "192.0.2.50"})
    assert eg3.ok and not eg3.local and not eg3.licensed_ok

    eg4 = aiprov.check_egress(
        "https://192.0.2.50/v1/chat/completions",
        {"ai_egress": "allowlist", "ai_allow_hosts": "192.0.2.50", "ai_org_operated_hosts": "192.0.2.50"},
    )
    assert eg4.ok and eg4.licensed_ok

    eg5 = aiprov.check_egress("http://10.20.30.40/v1/chat/completions", {"ai_egress": "local_only"})
    assert not eg5.ok and "loopback" in eg5.reason


def test_04_golden_set_harness_via_api():
    _set("ai_base_url", FAKE_URL)
    _set("ai_model", "local-stub-1")
    _set("ai_egress", "local_only")
    _set("ai_tenant_optin", "on")
    _set("ai_enabled", "on")

    r_forbid = API.post("/api/v1/ai/golden/linux/run", headers=_hdr(TOK_A_RW, idem=True), json={})
    assert r_forbid.status_code == 403

    MODE[0] = "golden"
    r_go = API.post("/api/v1/ai/golden/linux/run", headers=_hdr(TOK_PLAT, idem=True), json={"note": "ci"})
    assert r_go.status_code == 201, r_go.text
    gj = r_go.json()
    assert gj["family"] == "linux"
    assert gj["cases"] >= 15
    assert gj["agree"] == gj["cases"]
    assert gj["citation_fail"] == 0
    assert gj["pass"] is True

    r_list = API.get("/api/v1/ai/golden", headers=_hdr(TOK_A_RO))
    assert r_list.status_code == 200
    items = {x["family"]: x for x in r_list.json()["items"]}
    assert items["linux"]["state"] == "passed" and items["linux"]["pass"] is True


def test_05_evaluate_human_attestation_guard_redaction_and_caching():
    MODE[0] = "good"

    # Human-in-UI attestation guard: attempting auto_attest via API is strictly refused with 403
    n0 = len(HITS)
    r_bad = API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RW, idem=True), json={"result_id": RID_A, "auto_attest": True})
    assert r_bad.status_code == 403, r_bad.text
    assert "human-in-UI only" in r_bad.text
    assert len(HITS) == n0

    # Valid advisory evaluation via API
    r_ev = API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RW, idem=True), json={"result_id": RID_A})
    assert r_ev.status_code == 201, r_ev.text
    ej = r_ev.json()
    assert ej["state"] == "proposed"
    assert ej["advisory_only"] is True
    assert ej["attestation_required"] == "human_in_ui"
    assert ej["cached"] is False
    assert ej["citations_count"] == 1
    assert ej["redaction_summary"].get("ssn") == 1
    assert sum(ej["redaction_summary"].values()) >= 2
    run_id = ej["run_id"]

    # Raw secrets never reached the fake provider
    sent_prompt = HITS[-1]["messages"][-1]["content"]
    assert "123-45-6789" not in sent_prompt
    assert "alice.operator@example.org" not in sent_prompt
    assert "AKIAIOSFODNN7EXAMPLE" not in sent_prompt
    assert "super_secret_bearer_token_987654321" not in sent_prompt
    assert "PermitRootLogin no" in sent_prompt

    # Strictly proposed, never auto-signed/auto-attested
    ce = q("SELECT * FROM control_eval WHERE ai_run_id=?", (run_id,), one=True)
    assert ce and ce["state"] == "proposed" and ce["proposed_by"].startswith("ai:")
    lr = q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (RID_A,), one=True)
    assert not lr["signoff_by"]

    # Content-hash cache hit on repeat call -> zero new provider calls
    n1 = len(HITS)
    r_hit = API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RW, idem=True), json={"result_id": RID_A, "force": False})
    assert r_hit.status_code == 201, r_hit.text
    assert r_hit.json()["cached"] is True
    assert r_hit.json()["run_id"] == run_id
    assert len(HITS) == n1

    # Detail & list API endpoints
    r_det = API.get(f"/api/v1/ai/runs/{run_id}", headers=_hdr(TOK_A_RO))
    assert r_det.status_code == 200, r_det.text
    dj = r_det.json()
    assert dj["id"] == run_id
    assert dj["attestation_required"] == "human_in_ui"
    assert dj["citations"][0]["quote"] == "PermitRootLogin no"
    assert dj["redaction_summary"]["ssn"] == 1

    r_runs = API.get("/api/v1/ai/runs", headers=_hdr(TOK_A_RO))
    assert r_runs.status_code == 200
    assert any(x["id"] == run_id for x in r_runs.json()["items"])


def test_06_citation_hallucination_rejected():
    MODE[0] = "hallucinate"
    r_hal = API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RW, idem=True), json={"result_id": RID_A, "force": True})
    assert r_hal.status_code == 201, r_hal.text
    hj = r_hal.json()
    assert hj["state"] == "rejected_citations"
    assert hj["citations_count"] == 0
    ce = q("SELECT * FROM control_eval WHERE ai_run_id=?", (hj["run_id"],), one=True)
    assert ce is None


def test_07_tenancy_rbac_scopes_and_csrf():
    assert API.get("/api/v1/ai/status", headers=_hdr(TOK_A_NO)).status_code == 403
    assert API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RO, idem=True), json={"result_id": RID_A}).status_code == 403

    runs_a = API.get("/api/v1/ai/runs", headers=_hdr(TOK_A_RO)).json()["items"]
    assert len(runs_a) >= 1
    aid_run = runs_a[0]["id"]
    assert API.get(f"/api/v1/ai/runs/{aid_run}", headers=_hdr(TOK_B_RW)).status_code == 404
    assert API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_B_RW, idem=True), json={"result_id": RID_A}).status_code == 404
    runs_b = API.get("/api/v1/ai/runs", headers=_hdr(TOK_B_RW)).json()["items"]
    assert all(x["id"] != aid_run for x in runs_b)

    padm = _login("b23_padm")
    isso = _login("b23_isso")
    assert padm.post("/settings/ai/kill", data={"reason": "no csrf"}, follow_redirects=False).status_code == 403
    assert padm.post("/settings/ai/redact-preview", data={"sample": "123-45-6789"}, follow_redirects=False).status_code == 403
    tok_csrf = _csrf(padm)
    assert isso.post("/settings/ai/kill", data={"csrf_token": _csrf(isso), "reason": "not admin"}, follow_redirects=False).status_code == 403

    rp = padm.post("/settings/ai/redact-preview", data={"csrf_token": tok_csrf, "sample": "ssn=123-45-6789"}, follow_redirects=False)
    assert rp.status_code == 200 and "&lt;redacted-ssn&gt;" in rp.text and "123-45-6789" not in rp.text


def test_08_instant_kill_switch_halts_everything():
    assert API.post("/api/v1/ai/kill", headers=_hdr(TOK_A_RW, idem=True), json={"reason": "tenant"}).status_code == 403

    rk = API.post("/api/v1/ai/kill", headers=_hdr(TOK_PLAT, idem=True), json={"reason": "incident drill"})
    assert rk.status_code == 200, rk.text
    kj = rk.json()
    assert kj["killed"] is True and kj["enabled"] is False and kj["reason"] == "incident drill"

    st = API.get("/api/v1/ai/status", headers=_hdr(TOK_A_RO)).json()
    assert st["killed"] is True and st["enabled"] is False and st["kill_reason"] == "incident drill"

    MODE[0] = "good"
    n0 = len(HITS)
    r_ev = API.post("/api/v1/ai/evaluate", headers=_hdr(TOK_A_RW, idem=True), json={"result_id": RID_A, "force": True})
    assert r_ev.status_code == 409
    assert "kill switch" in r_ev.text.lower()
    assert len(HITS) == n0

    isso = _login("b23_isso")
    assert isso.get("/ai/runs").status_code == 404

    assert q("SELECT 1 FROM audit WHERE action LIKE 'ai: kill switch activated%'", one=True)

    padm = _login("b23_padm")
    tok_csrf = _csrf(padm)
    rs = padm.post(
        "/settings/ai",
        data={
            "csrf_token": tok_csrf,
            "ai_enabled": "on",
            "ai_base_url": FAKE_URL,
            "ai_model": "local-stub-1",
            "ai_egress": "local_only",
            "ai_tenant_optin": "on",
        },
        follow_redirects=False,
    )
    assert rs.status_code == 303
    st2 = API.get("/api/v1/ai/status", headers=_hdr(TOK_A_RO)).json()
    assert st2["killed"] is False and st2["enabled"] is True
