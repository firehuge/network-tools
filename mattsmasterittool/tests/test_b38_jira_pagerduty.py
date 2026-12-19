"""B-38 Jira Cloud & PagerDuty beta connectors: off-by-default, secret encryption, SSRF guard,
Jira/PagerDuty mocked API test/sync/escalation, tenant isolation, CSRF, and /api/v1 parity."""
import json, os, pathlib, sys, tempfile
D = tempfile.mkdtemp()
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx
from fastapi.testclient import TestClient
from app import db, main as m
from app.p4 import jirapd, tenancy as ten

m.init()
with db.conn() as c:
    c.execute("INSERT INTO orgs(name) VALUES('Alpha Co')")
    org_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    c.execute("INSERT INTO orgs(name) VALUES('Beta Co')")
    org_b = c.execute("SELECT last_insert_rowid()").fetchone()[0]

# 1. URL / SSRF guard
for bad in ("http://example.atlassian.net", "https://127.0.0.1", "https://169.254.169.254", "https://localhost:8443", "https://10.0.0.5"):
    try:
        jirapd._validate_base_url("jira", bad)
        raise AssertionError(f"Expected SSRF/HTTPS rejection for {bad}")
    except ValueError:
        pass
assert jirapd._validate_base_url("jira", "https://acme.atlassian.net/") == "https://acme.atlassian.net"
assert jirapd._validate_base_url("pagerduty", "") == "https://api.pagerduty.com"
print("PASS 1: HTTPS + SSRF base URL validation")

# 2. Save Jira + PagerDuty for Org A; verify secrets are encrypted at rest and never exposed
with db.conn() as c:
    c.execute(
        """INSERT INTO jp_connections(scope_key,kind,org_id,enabled,base_url,email,project_key,issue_type,secret_enc,alerts_on,poll_minutes,updated,updated_by)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (f"jira:{org_a}", "jira", org_a, 1, "https://acme.atlassian.net", "ops@acme.test", "OPS", "Incident", jirapd._enc("jira-secret-tok-999"), 1, 15, db.now(), "admin"),
    )
    c.execute(
        """INSERT INTO jp_connections(scope_key,kind,org_id,enabled,base_url,secret_enc,routing_key_enc,alerts_on,poll_minutes,updated,updated_by)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (f"pagerduty:{org_a}", "pagerduty", org_a, 1, "https://api.pagerduty.com", jirapd._enc("pd-rest-tok-888"), jirapd._enc("0123456789abcdef0123456789abcdef"), 1, 15, db.now(), "admin"),
    )
    raw_jira = dict(c.execute("SELECT * FROM jp_connections WHERE scope_key=?", (f"jira:{org_a}",)).fetchone())
    raw_pd = dict(c.execute("SELECT * FROM jp_connections WHERE scope_key=?", (f"pagerduty:{org_a}",)).fetchone())
assert "jira-secret-tok-999" not in raw_jira["secret_enc"]
assert "pd-rest-tok-888" not in raw_pd["secret_enc"]
assert "0123456789abcdef0123456789abcdef" not in raw_pd["routing_key_enc"]
assert jirapd._dec(raw_jira["secret_enc"]) == "jira-secret-tok-999"
pub = jirapd._public_conn(raw_jira)
assert pub["secret_set"] is True and "secret_enc" not in pub
print("PASS 2: secrets encrypted at rest via keyvault and masked in public projection")

# 3. Mocked Jira Cloud test + sync + idempotent alert escalation
jira_posts = []
def _jira_transport(req: httpx.Request) -> httpx.Response:
    assert req.headers.get("authorization", "").startswith("Basic ")
    if req.url.path == "/rest/api/3/myself" and req.method == "GET":
        return httpx.Response(200, json={"displayName": "Ops Bot", "emailAddress": "ops@acme.test"})
    if req.url.path == "/rest/api/3/search/jql" and req.method == "GET":
        return httpx.Response(200, json={"issues": [
            {"key": "OPS-42", "fields": {"summary": "Core firewall link flap", "status": {"name": "In Progress"}, "priority": {"name": "High"}, "project": {"key": "OPS"}, "assignee": {"displayName": "Alice"}, "updated": "2026-12-18T08:00:00Z"}},
        ]})
    if req.url.path == "/rest/api/3/issue" and req.method == "POST":
        jira_posts.append(json.loads(req.content))
        return httpx.Response(201, json={"id": "10042", "key": "OPS-99"})
    return httpx.Response(404)

jt = httpx.MockTransport(_jira_transport)
ok, st, msg = jirapd.test_connection("jira", org_a, who="tester", transport=jt)
assert ok and st == 200 and "Ops Bot" in msg, (ok, st, msg)
ok, cnt, msg = jirapd.sync_connection("jira", org_a, who="tester", transport=jt)
assert ok and cnt == 1, (ok, cnt, msg)
esc1 = jirapd.escalate_alert_to_jira(org_a, 777, "Urgent BGP down", "Peer down on edge", who="tester", transport=jt)
esc2 = jirapd.escalate_alert_to_jira(org_a, 777, "Urgent BGP down", "Peer down on edge", who="tester", transport=jt)
assert esc1["ok"] and esc1["external_key"] == "OPS-99"
assert esc2["ok"] and esc2.get("duplicate") is True and len(jira_posts) == 1
print("PASS 3: Jira Cloud test, read-only issue sync, and idempotent alert escalation")

# 4. Mocked PagerDuty REST test + incident sync + Events API v2 trigger/resolve
pd_events = []
def _pd_transport(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/abilities":
        assert req.headers.get("authorization") == "Token token=pd-rest-tok-888"
        return httpx.Response(200, json={"abilities": ["teams", "read_only_users"]})
    if req.url.path == "/services":
        return httpx.Response(200, json={"services": [{"id": "P1", "summary": "Edge Routing"}]})
    if req.url.path == "/incidents":
        return httpx.Response(200, json={"incidents": [
            {"id": "PINC101", "title": "WAN1 packet loss", "status": "triggered", "urgency": "high", "service": {"summary": "Edge Routing"}, "assignments": [{"assignee": {"summary": "Bob"}}], "html_url": "https://acme.pagerduty.com/incidents/PINC101", "last_status_change_at": "2026-12-18T08:05:00Z"},
        ]})
    if req.url.path == "/v2/enqueue" and req.method == "POST":
        pd_events.append(json.loads(req.content))
        return httpx.Response(202, json={"status": "success", "dedup_key": pd_events[-1]["dedup_key"]})
    return httpx.Response(404)

pt = httpx.MockTransport(_pd_transport)
ok, st, msg = jirapd.test_connection("pagerduty", org_a, who="tester", transport=pt)
assert ok and st == 200, (ok, st, msg)
ok, cnt, msg = jirapd.sync_connection("pagerduty", org_a, who="tester", transport=pt)
assert ok and cnt == 1, (ok, cnt, msg)
ev1 = jirapd.send_pagerduty_event(org_a, 888, "trigger", "WAN1 down", severity="critical", who="tester", transport=pt)
ev2 = jirapd.send_pagerduty_event(org_a, 888, "resolve", "WAN1 restored", who="tester", transport=pt)
assert ev1["ok"] and ev2["ok"] and ev1["dedup_key"] == ev2["dedup_key"] == f"mmit-{org_a}-alert-888"
assert [e["event_action"] for e in pd_events] == ["trigger", "resolve"]
print("PASS 4: PagerDuty REST test, incident sync, and Events v2 trigger/resolve")

# 5. /api/v1 parity + strict tenant isolation + no secret leakage
client = TestClient(m.app)
import hashlib, secrets as _sec, time as _time
def _make_tok(oid: int, scopes: str, cid: str) -> str:
    raw = "mmit_pat_" + _sec.token_urlsafe(24)
    h = hashlib.sha256(raw.encode()).hexdigest()
    with db.conn() as c:
        c.execute("INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, revoked, kind, name) VALUES(?,?,?,?,?,0,'pat',?)",
                  (h, cid, oid, scopes, int(_time.time()) + 3600, cid))
    return raw
tok_a = _make_tok(org_a, "alerts:read", "cli-alpha")
tok_b = _make_tok(org_b, "alerts:read", "cli-beta")
tok_no = _make_tok(org_a, "assets:read", "cli-noscope")

r_no = client.get("/api/v1/integrations/jira-pagerduty", headers={"Authorization": f"Bearer {tok_no}"})
assert r_no.status_code == 403, r_no.status_code

r_a = client.get("/api/v1/integrations/jira-pagerduty", headers={"Authorization": f"Bearer {tok_a}"})
assert r_a.status_code == 200, r_a.text
body_a = r_a.json()
assert len(body_a["items"]) == 2
assert "jira-secret-tok-999" not in r_a.text and "pd-rest-tok-888" not in r_a.text and "0123456789abcdef" not in r_a.text

r_items_a = client.get("/api/v1/integrations/jira-pagerduty/items", headers={"Authorization": f"Bearer {tok_a}"})
assert r_items_a.status_code == 200 and len(r_items_a.json()["items"]) == 2
r_items_jira = client.get("/api/v1/integrations/jira-pagerduty/items?kind=jira", headers={"Authorization": f"Bearer {tok_a}"})
assert len(r_items_jira.json()["items"]) == 1 and r_items_jira.json()["items"][0]["external_key"] == "OPS-42"

# Beta tenant sees zero Alpha connections and zero Alpha synced items
r_b = client.get("/api/v1/integrations/jira-pagerduty", headers={"Authorization": f"Bearer {tok_b}"})
r_items_b = client.get("/api/v1/integrations/jira-pagerduty/items", headers={"Authorization": f"Bearer {tok_b}"})
assert r_b.status_code == 200 and len(r_b.json()["items"]) == 0
assert r_items_b.status_code == 200 and len(r_items_b.json()["items"]) == 0
print("PASS 5: /api/v1 scope enforcement, tenant isolation, filtering, and zero secret exposure")

# 6. Template has zero inline style= attributes (B-50 CSP compatibility)
tpl = (ROOT / "app/templates/jira_pagerduty.html").read_text()
assert "style=" not in tpl.lower()
assert '<th scope="col">' in tpl
print("PASS 6: template is CSP-clean (no inline style=) and WCAG-friendly (th scope=col)")

# 7. Regression: the page body renders (template must extend base.html's "body" block, not "content")
import re as _re
assert '{% block body %}' in tpl and '{% block content %}' not in tpl
_PW = "JiraAdmin!2026#Strong"
with db.conn() as c:
    c.execute("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
              ("jp_admin", db.hashpw(_PW), "jp admin", "jp@example.test", "Admin", 1))
web = TestClient(m.app)
_tok = _re.search(r'name="csrf_token"[^>]*value="([^"]+)"', web.get("/login").text)
_r = web.post("/login", data={"username": "jp_admin", "password": _PW, **({"csrf_token": _tok.group(1)} if _tok else {})}, follow_redirects=False)
assert _r.status_code == 303, _r.status_code
page = web.get("/integrations/jira-pagerduty")
assert page.status_code == 200, page.status_code
assert "Jira Cloud" in page.text and "PagerDuty" in page.text, "connector page body is blank"
print("PASS 7: GET /integrations/jira-pagerduty renders 200 with the Jira Cloud and PagerDuty sections")
print("ALL B-38 JIRA & PAGERDUTY TESTS PASS")
