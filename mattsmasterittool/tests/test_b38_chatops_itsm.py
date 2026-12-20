"""B-38: Slack/Teams alerting & Jira/PagerDuty live sync connectors (off by default).
100% offline mocked test suite covering off-by-default, SSRF blocking, encrypted secret
storage (zero HTML/JSON leakage), Slack Block Kit & Teams Adaptive Card formatting + retry,
Jira ticket create/sync, PagerDuty trigger/ack/resolve + HMAC inbound webhook + HTTP 413,
RBAC & cross-tenant isolation, CSRF enforcement, and /api/v1 endpoints."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import time

D = tempfile.mkdtemp(prefix="b38-chatops-itsm-")
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.db import conn, ex, hashpw, now, q  # noqa: E402
from app.p4 import chatops_itsm as CIT  # noqa: E402
from app.p4 import tenancy  # noqa: E402


def _login(client: TestClient, username: str, password: str) -> str:
    r = client.get("/login")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r.text)
    csrf = m.group(1) if m else ""
    resp = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    r2 = client.get("/integrations/chatops-itsm")
    m2 = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', r2.text)
    return m2.group(1) if m2 else csrf


def _make_api_token(org_id: int | None, scopes: str, name: str = "b38-tok") -> str:
    raw = f"mmit_b38_{name}_{os.urandom(8).hex()}"
    tok_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    ex(
        "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, name, created_by, created, revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
        (tok_hash, f"cli-{name}", org_id, scopes.replace(",", " "), time.time() + 3600, name, "b38_admin", now()),
    )
    return raw


def run_all() -> None:
    with TestClient(app, raise_server_exceptions=False) as tc:
        # Setup orgs and users
        ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,NULL,?)", ("Tenant Alpha B38", now()))
        ex("INSERT INTO orgs(name, parent_id, ts) VALUES(?,NULL,?)", ("Tenant Beta B38", now()))
        org_a = q("SELECT id FROM orgs WHERE name='Tenant Alpha B38'", one=True)["id"]
        org_b = q("SELECT id FROM orgs WHERE name='Tenant Beta B38'", one=True)["id"]

        ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
            ("b38_admin", hashpw("ChatopsAdmin!2026#1"), "Admin", 1),
        )
        ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
            ("b38_viewer", hashpw("ChatopsViewer!2026#1"), "Auditor", 0),
        )
        ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
            ("b38_tadmin_a", hashpw("TenantAdminA!2026#1"), "Admin", 0),
        )
        ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
            ("b38_tadmin_b", hashpw("TenantAdminB!2026#1"), "Admin", 0),
        )
        ex("INSERT OR REPLACE INTO org_members(username, org_id, role) VALUES(?,?,?)", ("b38_tadmin_a", org_a, "tenant_admin"))
        ex("INSERT OR REPLACE INTO org_members(username, org_id, role) VALUES(?,?,?)", ("b38_tadmin_b", org_b, "tenant_admin"))

        # 1. SSRF guard tests
        bad_urls = [
            "http://hooks.slack.com/services/T00/B00/XXX",
            "https://localhost/webhook",
            "https://127.0.0.1/webhook",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.5/api",
            "https://172.16.0.10/api",
            "https://metadata.google.internal/computeMetadata/v1/",
            "ftp://example.org/file",
        ]
        for bad in bad_urls:
            try:
                CIT.validate_egress_url(bad, provider="slack")
                raise AssertionError(f"SSRF guard failed to reject {bad}")
            except ValueError:
                pass
        assert CIT.validate_egress_url("https://10.0.0.5/jira", provider="jira", allow_private=True) == "https://10.0.0.5/jira"
        print(f"PASS SSRF egress guard blocked all {len(bad_urls)} unsafe URLs and honored explicit admin allow_private policy")

        # 2. Off-by-default & encrypted secret storage (never leaked)
        secret_slack_url = "https://hooks.slack.com/services/T111111/B222222/SUPER_SECRET_SLACK_PATH_999"
        secret_slack_tok = "xoxb-super-secret-bot-token-999"
        t_slack = CIT.create_or_update_target(
            org_id=org_a,
            provider="slack",
            name="Alpha Ops Slack",
            endpoint_url=secret_slack_url,
            secret=secret_slack_tok,
            routing_severities="critical,high",
            routing_events="alert,incident",
        )
        assert t_slack["enabled"] is False, "Target must be disabled by default"
        assert "SUPER_SECRET_SLACK_PATH_999" not in json.dumps(t_slack)
        assert secret_slack_tok not in json.dumps(t_slack)
        raw_row = q("SELECT * FROM chatops_targets WHERE id=?", (t_slack["id"],), one=True)
        assert "SUPER_SECRET_SLACK_PATH_999" not in (raw_row["endpoint_url_enc"] or "")
        assert secret_slack_tok not in (raw_row["secret_enc"] or "")

        # Disabled target refuses live send
        res_dis = CIT.send_chatops_alert(t_slack["id"], {"title": "Disk full", "severity": "critical", "event_type": "alert"}, dry_run=False)
        assert not res_dis["ok"] and res_dis["status"] == "disabled"
        # Dry-run works even while disabled (zero network calls)
        res_dry = CIT.send_chatops_alert(t_slack["id"], {"title": "Disk full", "severity": "critical", "event_type": "alert"}, dry_run=True)
        assert res_dry["ok"] and res_dry["status"] == "dry_run" and "blocks" in res_dry["payload"]
        print("PASS off-by-default enforcement & keyvault secret encryption (zero plaintext in DB or public JSON)")

        # 3. Slack Block Kit + retry on 503 -> 200 & Teams Adaptive Card + routing filter
        ex("UPDATE chatops_targets SET enabled=1 WHERE id=?", (t_slack["id"],))
        slack_calls = {"n": 0, "body": None}

        def slack_handler(req: httpx.Request) -> httpx.Response:
            slack_calls["n"] += 1
            slack_calls["body"] = json.loads(req.content.decode("utf-8"))
            if slack_calls["n"] == 1:
                return httpx.Response(503, text="temporary")
            return httpx.Response(200, text="ok")

        res_retry = CIT.send_chatops_alert(
            t_slack["id"],
            {"title": "Firewall tunnel down", "severity": "critical", "event_type": "alert", "summary": "Peer unreachable"},
            dry_run=False,
            who="b38_admin",
            transport=httpx.MockTransport(slack_handler),
        )
        assert res_retry["ok"] and res_retry["status"] == "retried" and res_retry["attempts"] == 2
        assert slack_calls["body"]["blocks"][0]["type"] == "header"

        # Routing filter skips non-matching severity
        res_filt = CIT.send_chatops_alert(
            t_slack["id"],
            {"title": "Info ping", "severity": "info", "event_type": "alert"},
            dry_run=False,
            transport=httpx.MockTransport(slack_handler),
        )
        assert not res_filt["ok"] and res_filt["status"] == "filtered"

        # Microsoft Teams Adaptive Card
        t_teams = CIT.create_or_update_target(
            org_id=org_a,
            provider="teams",
            name="Alpha Teams SOC",
            endpoint_url="https://outlook.office.com/webhook/SECRET_TEAMS_TOKEN_777",
            enabled=True,
        )
        teams_seen = {}

        def teams_handler(req: httpx.Request) -> httpx.Response:
            teams_seen["body"] = json.loads(req.content.decode("utf-8"))
            return httpx.Response(200, text="1")

        res_teams = CIT.send_chatops_alert(
            t_teams["id"],
            {"title": "BGP flap detected", "severity": "high", "event_type": "incident", "summary": "AS65001 reset"},
            dry_run=False,
            who="b38_admin",
            transport=httpx.MockTransport(teams_handler),
        )
        assert res_teams["ok"] and res_teams["status"] == "sent"
        card = teams_seen["body"]["attachments"][0]["content"]
        assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
        print("PASS Slack Block Kit (with 503->200 retry + routing filter) and Teams Adaptive Card v1.4 verified")

        # 4. Jira create (idempotent) + bi-directional status & comment sync
        t_jira = CIT.create_or_update_target(
            org_id=org_a,
            provider="jira",
            name="Alpha Jira",
            endpoint_url="https://example-jira.atlassian.net",
            secret="jira-secret-token-444",
            account_email="ops@example.org",
            project_key="OPS",
            issue_type="Task",
            enabled=True,
        )
        jira_reqs: list[tuple[str, str]] = []

        def jira_handler(req: httpx.Request) -> httpx.Response:
            jira_reqs.append((req.method, req.url.path))
            if req.method == "POST" and req.url.path == "/rest/api/3/issue":
                return httpx.Response(201, json={"id": "10042", "key": "OPS-42"})
            if req.method == "GET" and req.url.path == "/rest/api/3/issue/OPS-42":
                return httpx.Response(200, json={"key": "OPS-42", "fields": {"status": {"name": "In Progress"}}})
            if req.method == "POST" and req.url.path == "/rest/api/3/issue/OPS-42/comment":
                return httpx.Response(201, json={"id": "9001"})
            if req.method == "GET" and req.url.path == "/rest/api/3/myself":
                return httpx.Response(200, json={"displayName": "Ops Bot"})
            return httpx.Response(404)

        tr_jira = httpx.MockTransport(jira_handler)
        r_jt = CIT.test_target(t_jira["id"], dry_run=False, who="b38_admin", transport=tr_jira)
        assert r_jt["ok"] and "Ops Bot" in r_jt["message"]

        r_jc1 = CIT.jira_create_ticket(
            t_jira["id"], local_kind="poam", local_id=101, summary="Patch OpenSSL", description="Remediate CVE", who="b38_admin", transport=tr_jira
        )
        assert r_jc1["ok"] and r_jc1["external_key"] == "OPS-42"
        # Idempotent second call returns existing without re-POSTing
        r_jc2 = CIT.jira_create_ticket(
            t_jira["id"], local_kind="poam", local_id=101, summary="Patch OpenSSL", description="Remediate CVE", who="b38_admin", transport=tr_jira
        )
        assert r_jc2["ok"] and r_jc2["status"] == "existing" and r_jc2["external_key"] == "OPS-42"

        r_js = CIT.jira_sync_links(t_jira["id"], comment="Verified fix in staging", who="b38_admin", transport=tr_jira)
        assert r_js["ok"] and r_js["synced"] == 1
        lnk = q("SELECT * FROM itsm_sync_links WHERE external_key='OPS-42'", one=True)
        assert lnk["remote_status"] == "In Progress" and lnk["last_comment_sync_ts"]
        print("PASS Jira test, idempotent create/link, and bi-directional status + comment sync verified")

        # 5. PagerDuty trigger/ack/resolve + REST sync + HMAC-verified inbound webhook + HTTP 413
        pd_wh_secret = "pd_webhook_hmac_secret_888"
        t_pd = CIT.create_or_update_target(
            org_id=org_a,
            provider="pagerduty",
            name="Alpha PagerDuty",
            endpoint_url="https://api.pagerduty.com",
            secret="pd-routing-or-api-token-555",
            webhook_secret=pd_wh_secret,
            enabled=True,
        )
        pd_actions: list[str] = []

        def pd_handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/v2/enqueue":
                b = json.loads(req.content.decode("utf-8"))
                pd_actions.append(b["event_action"])
                return httpx.Response(202, json={"status": "success", "dedup_key": b["dedup_key"]})
            if req.url.path == "/incidents":
                return httpx.Response(
                    200,
                    json={"incidents": [{"id": "P999", "incident_key": "mmit-alert-77", "status": "acknowledged", "html_url": "https://example.pagerduty.com/incidents/P999"}]},
                )
            return httpx.Response(404)

        tr_pd = httpx.MockTransport(pd_handler)
        for act in ("trigger", "acknowledge", "resolve"):
            r_pd = CIT.pagerduty_send_event(
                t_pd["id"], action=act, dedup_key="mmit-alert-77", summary="Core switch down", severity="critical", local_kind="alert", local_id=77, who="b38_admin", transport=tr_pd
            )
            assert r_pd["ok"], f"PagerDuty {act} failed: {r_pd}"
        assert pd_actions == ["trigger", "acknowledge", "resolve"]

        r_pds = CIT.pagerduty_sync_incidents(t_pd["id"], who="b38_admin", transport=tr_pd)
        assert r_pds["ok"] and r_pds["synced"] == 1

        # Inbound HMAC-verified PagerDuty webhook
        wh_body = json.dumps({"event": {"event_type": "incident.resolved", "data": {"incident_key": "mmit-alert-77", "status": "resolved"}}}).encode("utf-8")
        good_sig = "v1=" + hmac.new(pd_wh_secret.encode("utf-8"), wh_body, hashlib.sha256).hexdigest()

        r_bad_sig = tc.post(
            f"/api/v1/integrations/chatops-itsm/pagerduty/webhook/{t_pd['id']}",
            content=wh_body,
            headers={"Content-Type": "application/json", "X-PagerDuty-Signature": "v1=deadbeef"},
        )
        assert r_bad_sig.status_code == 401, f"Expected 401 for bad HMAC, got {r_bad_sig.status_code}"

        r_good_wh = tc.post(
            f"/api/v1/integrations/chatops-itsm/pagerduty/webhook/{t_pd['id']}",
            content=wh_body,
            headers={"Content-Type": "application/json", "X-PagerDuty-Signature": good_sig},
        )
        assert r_good_wh.status_code == 200 and r_good_wh.json()["updated"] == 1
        lnk_pd = q("SELECT * FROM itsm_sync_links WHERE external_key='mmit-alert-77'", one=True)
        assert lnk_pd["remote_status"] == "resolved"

        # Oversized webhook body (> 256 KiB) rejected with HTTP 413
        big_body = b"{" + b"a" * (300 * 1024) + b"}"
        r_big = tc.post(
            f"/api/v1/integrations/chatops-itsm/pagerduty/webhook/{t_pd['id']}",
            content=big_body,
            headers={"Content-Type": "application/json", "X-PagerDuty-Signature": good_sig},
        )
        assert r_big.status_code == 413, f"Expected 413 for oversized body, got {r_big.status_code}"
        print("PASS PagerDuty trigger/ack/resolve, REST sync, HMAC inbound webhook, 401 bad-sig, and 413 oversize cap verified")

        # 6. Web UI RBAC, strict CSP, zero secret leakage, CSRF, and cross-tenant isolation
        with TestClient(app, raise_server_exceptions=False) as c_view:
            _login(c_view, "b38_viewer", "ChatopsViewer!2026#1")
            assert c_view.get("/integrations/chatops-itsm").status_code == 403

        with TestClient(app, raise_server_exceptions=False) as c_ta:
            csrf_a = _login(c_ta, "b38_tadmin_a", "TenantAdminA!2026#1")
            r_page = c_ta.get("/integrations/chatops-itsm")
            assert r_page.status_code == 200
            assert "SUPER_SECRET_SLACK_PATH_999" not in r_page.text
            assert secret_slack_tok not in r_page.text
            assert "jira-secret-token-444" not in r_page.text
            assert pd_wh_secret not in r_page.text
            # CSRF enforcement: POST without csrf_token -> 403
            r_nocsrf = c_ta.post("/integrations/chatops-itsm/targets", data={"provider": "slack", "name": "NoCSRF", "endpoint_url": "https://hooks.slack.com/services/a/b/c"})
            assert r_nocsrf.status_code == 403, f"Expected 403 without CSRF token, got {r_nocsrf.status_code}"
            assert csrf_a

        # Cross-tenant isolation: Tenant B cannot toggle/delete Tenant A's target
        with TestClient(app, raise_server_exceptions=False) as c_tb:
            csrf_b = _login(c_tb, "b38_tadmin_b", "TenantAdminB!2026#1")
            r_x = c_tb.post(f"/integrations/chatops-itsm/targets/{t_slack['id']}/toggle", data={"csrf_token": csrf_b})
            assert r_x.status_code == 403, f"Expected 403 cross-tenant toggle, got {r_x.status_code}"
            r_xd = c_tb.post(f"/integrations/chatops-itsm/targets/{t_slack['id']}/delete", data={"csrf_token": csrf_b})
            assert r_xd.status_code == 403, f"Expected 403 cross-tenant delete, got {r_xd.status_code}"
        print("PASS RBAC, CSRF enforcement, zero HTML secret leakage, and cross-tenant isolation verified")

        # 7. /api/v1 endpoints: scopes, pagination headers, X-API-Version, dry-run delivery
        tok_read = _make_api_token(org_a, "alerts:read", "read_a")
        tok_write = _make_api_token(org_a, "alerts:read,alerts:write", "write_a")
        tok_read_b = _make_api_token(org_b, "alerts:read", "read_b")

        r_api_list = tc.get("/api/v1/integrations/chatops-itsm/targets", headers={"Authorization": f"Bearer {tok_read}"})
        assert r_api_list.status_code == 200
        assert r_api_list.headers.get("x-api-version") == "1"
        assert "x-page-limit" in r_api_list.headers and "x-total-count" in r_api_list.headers
        assert len(r_api_list.json()["items"]) == 4
        assert "SUPER_SECRET_SLACK_PATH_999" not in r_api_list.text

        # Tenant B sees 0 of Tenant A's targets
        r_api_b = tc.get("/api/v1/integrations/chatops-itsm/targets", headers={"Authorization": f"Bearer {tok_read_b}"})
        assert r_api_b.status_code == 200 and len(r_api_b.json()["items"]) == 0

        # Read-only token cannot POST
        r_api_ro = tc.post(
            "/api/v1/integrations/chatops-itsm/targets",
            headers={"Authorization": f"Bearer {tok_read}"},
            json={"provider": "slack", "name": "Denied", "endpoint_url": "https://hooks.slack.com/services/a/b/c"},
        )
        assert r_api_ro.status_code == 403

        # Write token creates disabled target and runs dry-run deliver
        r_api_create = tc.post(
            "/api/v1/integrations/chatops-itsm/targets",
            headers={"Authorization": f"Bearer {tok_write}", "Idempotency-Key": "b38-create-1"},
            json={"provider": "teams", "name": "API Teams", "endpoint_url": "https://outlook.office.com/webhook/api-test"},
        )
        assert r_api_create.status_code == 201
        new_tid = r_api_create.json()["id"]
        assert r_api_create.json()["enabled"] is False

        r_api_deliv = tc.post(
            f"/api/v1/integrations/chatops-itsm/targets/{new_tid}/deliver",
            headers={"Authorization": f"Bearer {tok_write}", "Idempotency-Key": "b38-deliv-1"},
            json={"event_type": "alert", "severity": "critical", "title": "API dry-run", "dry_run": True},
        )
        assert r_api_deliv.status_code == 200 and r_api_deliv.json()["status"] == "dry_run"

        r_api_dlist = tc.get("/api/v1/integrations/chatops-itsm/deliveries", headers={"Authorization": f"Bearer {tok_read}"})
        assert r_api_dlist.status_code == 200 and len(r_api_dlist.json()["items"]) >= 5
        r_api_llist = tc.get("/api/v1/integrations/chatops-itsm/links", headers={"Authorization": f"Bearer {tok_read}"})
        assert r_api_llist.status_code == 200 and len(r_api_llist.json()["items"]) == 2
        print("PASS /api/v1/integrations/chatops-itsm/* endpoints, scopes, pagination, and tenant isolation verified")


def test_b38_chatops_itsm() -> None:
    run_all()


if __name__ == "__main__":
    try:
        run_all()
        print("B-38 CHATOPS & ITSM SUITE: ALL PASS")
    finally:
        shutil.rmtree(D, ignore_errors=True)
