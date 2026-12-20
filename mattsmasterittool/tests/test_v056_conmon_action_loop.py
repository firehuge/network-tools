"""Comprehensive test suite for ConMon Action Loop: Finding-to-POA&M Auto-Promotion & SLA Tracker (0.56.0-beta.1)."""
from __future__ import annotations

import atexit
import os
import re
import shutil
import sys
import tempfile
from types import SimpleNamespace

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "conmon-al-test", db.now()),
        )
    r = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _login_client(app, username: str, password: str):
    from fastapi.testclient import TestClient

    cl = TestClient(app)
    r = cl.get("/login")
    m = re.search(r'name="csrf-token" content="([^"]+)"', r.text)
    csrf = m.group(1) if m else ""
    resp = cl.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    return cl


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m2 = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    return m2.group(1) if m2 else ""


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert ths, "Expected at least one <th> table header"
    for th in ths:
        assert 'scope="col"' in th or "scope='col'" in th, f"Missing scope='col' on {th}"
    body = re.sub(r"<head.*?</head>", "", html, flags=re.S | re.I)
    assert not re.search(r"\b(?:B-\d{2}|E-\d{2}|RS-\d{3})\b", body), "Internal tracker ID leaked into visible HTML"


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v056-conmon-al-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import conmon
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    with db.conn() as c:
        conmon._ensure_action_loop_schema(c)
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(701, 'ConMon Loop Alpha')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(702, 'ConMon Loop Beta')")

        for uname, groups, is_plat, auditor, org_id, mrole in (
            ("al_admin", "ISSO", 0, 0, 701, "tenant_admin"),
            ("al_auditor", "Auditor", 0, 1, 701, "readonly"),
            ("al_viewer", "Help Desk", 0, 0, 701, "readonly"),
            ("al_beta_admin", "Admin", 0, 0, 702, "tenant_admin"),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw("ConMonLoop#2026!"), uname, f"{uname}@example.test", groups, is_plat, auditor),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            c.execute(
                "INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?,?,?)",
                (org_id, uname, mrole),
            )

        # Seed RFC 5737 assets for Alpha (701) and Beta (702)
        c.execute(
            "INSERT OR REPLACE INTO assets(id, name, ip, type, org_id, status) VALUES(70101, 'alpha-fw-01', '192.0.2.10', 'firewall', 701, 'Up')"
        )
        c.execute(
            "INSERT OR REPLACE INTO assets(id, name, ip, type, org_id, status) VALUES(70201, 'beta-fw-01', '198.51.100.20', 'firewall', 702, 'Up')"
        )

        # Seed control for network compliance table
        c.execute(
            "INSERT OR REPLACE INTO controls(id, framework, control_id, title, device_type, severity) "
            "VALUES(70101, 'DISA STIG', 'NET-SSH-01', 'Disable Telnet management on border firewall', 'firewall', 'High')"
        )

    tok_read_701 = _make_token(client, db, "al_read_701", 701, "compliance:read")
    tok_write_701 = _make_token(client, db, "al_write_701", 701, "compliance:read compliance:write")
    tok_write_702 = _make_token(client, db, "al_write_702", 702, "compliance:read compliance:write")
    tok_wrong_scope = _make_token(client, db, "al_wrong_701", 701, "assets:read")

    yield SimpleNamespace(
        app=main_mod.app,
        client=client,
        db=db,
        conmon=conmon,
        tok_read_701=tok_read_701,
        tok_write_701=tok_write_701,
        tok_write_702=tok_write_702,
        tok_wrong_scope=tok_wrong_scope,
    )
    client.__exit__(None, None, None)


def _reset_org_data(db, org_id: int) -> None:
    with db.conn() as c:
        c.execute("DELETE FROM conmon_sla_policies WHERE org_id=?", (org_id,))
        c.execute("DELETE FROM conmon_poam_links WHERE org_id=?", (org_id,))
        c.execute("DELETE FROM poam_items WHERE org_id=?", (org_id,))
        c.execute("DELETE FROM poam_plans WHERE org_id=?", (org_id,))
        c.execute("DELETE FROM cloud_inv_posture_findings WHERE org_id=?", (org_id,))
        c.execute("DELETE FROM findings WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?)", (org_id,))
        c.execute("DELETE FROM vs_findings WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?)", (org_id,))
        c.execute("DELETE FROM compliance WHERE asset_id IN (SELECT id FROM assets WHERE org_id=?)", (org_id,))


def test_sla_policy_defaults_customization_and_isolation(env):
    _reset_org_data(env.db, 701)
    _reset_org_data(env.db, 702)

    with env.db.conn() as c:
        pol = env.conmon.get_conmon_sla_policy(c, 701)
        assert pol["critical_days"] == 15
        assert pol["high_days"] == 30
        assert pol["medium_days"] == 90
        assert pol["auto_promote_enabled"] is False

        # Customize org 701 with out-of-range values to test clamping (1..365)
        saved = env.conmon.save_conmon_sla_policy(
            c,
            701,
            critical_days=0,
            high_days=21,
            medium_days=999,
            auto_promote_enabled=True,
            updated_by="al_admin",
            as_of="2026-12-20T12:00:00Z",
        )
        assert saved["critical_days"] == 1
        assert saved["high_days"] == 21
        assert saved["medium_days"] == 365
        assert saved["auto_promote_enabled"] is True

        # Org 702 stays at defaults (strict org isolation)
        pol_beta = env.conmon.get_conmon_sla_policy(c, 702)
        assert pol_beta["critical_days"] == 15
        assert pol_beta["high_days"] == 30
        assert pol_beta["medium_days"] == 90
        assert pol_beta["auto_promote_enabled"] is False


def test_sla_status_breach_approaching_and_within_calculations(env):
    _reset_org_data(env.db, 701)
    as_of = "2026-12-20T12:00:00Z"

    with env.db.conn() as c:
        cur = c.execute(
            "INSERT INTO poam_plans(org_id, system_name, org_display, created, updated, created_by) VALUES(?,?,?,?,?,?)",
            (701, "Alpha Core", "ConMon Loop Alpha", "2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z", "al_admin"),
        )
        pid = cur.lastrowid
        # 1) Breached Critical POA&M (due 2026-12-10, 10d overdue, age 30d)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (pid, 701, "POAM-701-1", "Critical patch overdue", "SI-2", "2026-12-10", "Critical", "Ongoing", "2026-11-20T00:00:00Z", as_of, "al_admin"),
        )
        # 2) Approaching-due High POA&M (due 2026-12-23, 3d left <= 5d, age 10d)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (pid, 701, "POAM-701-2", "High TLS cipher remediation", "SC-8", "2026-12-23", "High", "Ongoing", "2026-12-10T00:00:00Z", as_of, "al_admin"),
        )
        # 3) Within-SLA Medium POA&M (due 2027-02-15, >5d left, age 5d)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (pid, 701, "POAM-701-3", "Medium logging tuning", "AU-6", "2027-02-15", "Med", "Ongoing", "2026-12-15T00:00:00Z", as_of, "al_admin"),
        )
        # 4) Closed POA&M (must be excluded)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (pid, 701, "POAM-701-4", "Already resolved", "CM-6", "2026-11-01", "Critical", "Completed", "2026-10-01T00:00:00Z", as_of, "al_admin"),
        )

        st = env.conmon.build_conmon_sla_status(c, 701, as_of=as_of)
        assert st["open_poam_count"] == 3
        assert st["total_tracked"] == 3
        assert st["breached_count"] == 1
        assert st["approaching_due_count"] == 1
        assert st["within_sla_count"] == 1
        assert st["average_age_days"] == 15.0  # (30 + 10 + 5) / 3
        assert st["compliance_pct"] == 66.7
        assert st["by_severity"]["critical"]["breached"] == 1
        assert st["by_severity"]["high"]["approaching_due"] == 1
        assert st["by_severity"]["medium"]["within_sla"] == 1


def test_idempotent_promotion_dry_run_and_closure_suggestions(env):
    _reset_org_data(env.db, 701)
    _reset_org_data(env.db, 702)
    as_of = "2026-12-20T12:00:00Z"

    with env.db.conn() as c:
        # Seed 3 open High/Critical findings for Alpha (701): cloud + scan + network compliance
        c.execute(
            "INSERT INTO cloud_inv_posture_findings(run_id, org_id, provider, account_or_project, region, resource_type, resource_id, "
            "rule_id, domain, severity, status, nist_controls, summary, evaluated_at) "
            "VALUES(1, 701, 'aws', '111122223333', 'us-east-1', 's3_bucket', 'alpha-public-bucket', "
            "'AWS-S3-01', 'public_exposure', 'critical', 'fail', 'SC-7,AC-3', 'Public S3 bucket', ?)",
            (as_of,),
        )
        cloud_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, ts) "
            "VALUES(70101, 'nessus', 'REF-701', 'Critical OpenSSL RCE', 'Critical', 'Open', 'CVE-2026-9999', ?)",
            (as_of,),
        )
        finding_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        c.execute(
            "INSERT INTO compliance(asset_id, control_pk, status, ts, who) VALUES(70101, 70101, 'Fail', ?, 'stig-eval')",
            (as_of,),
        )

        # Seed 1 finding for Beta (702) to verify org isolation
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, ts) "
            "VALUES(70201, 'nessus', 'REF-702', 'Beta High Finding', 'High', 'Open', 'CVE-2026-8888', ?)",
            (as_of,),
        )

        # 1. Dry-run preview must write nothing
        preview = env.conmon.promote_findings_to_poam(c, 701, actor="al_admin", dry_run=True, as_of=as_of)
        assert preview["dry_run"] is True
        assert preview["promoted"] == 0
        assert preview["would_promote"] == 3
        assert len(preview["items"]) == 3
        assert c.execute("SELECT COUNT(*) FROM poam_items WHERE org_id=701").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM conmon_poam_links WHERE org_id=701").fetchone()[0] == 0

        # 2. Real promotion creates exact 3 POA&M items with default SLA due dates (Critical=15d -> 2027-01-04, High=30d -> 2027-01-19)
        first = env.conmon.promote_findings_to_poam(c, 701, actor="al_admin", dry_run=False, as_of=as_of)
        assert first["dry_run"] is False
        assert first["promoted"] == 3
        assert first["skipped_existing"] == 0
        assert len(first["items"]) == 3
        by_key = {it["source_key"]: it for it in first["items"]}
        assert by_key[f"cloud_inv:{cloud_id}"]["due_date"] == "2027-01-04"
        assert by_key[f"finding:{finding_id}"]["due_date"] == "2027-01-04"
        assert by_key["compliance:70101:70101"]["due_date"] == "2027-01-19"
        # Beta untouched
        assert c.execute("SELECT COUNT(*) FROM poam_items WHERE org_id=702").fetchone()[0] == 0

        # 3. Second run is strictly idempotent (0 new duplicates, 3 skipped)
        second = env.conmon.promote_findings_to_poam(c, 701, actor="al_admin", dry_run=False, as_of=as_of)
        assert second["promoted"] == 0
        assert second["skipped_existing"] == 3
        assert c.execute("SELECT COUNT(*) FROM poam_items WHERE org_id=701").fetchone()[0] == 3

        # 4. Clear the cloud finding -> detect closure suggestion (POA&M must NOT be silently closed!)
        c.execute("UPDATE cloud_inv_posture_findings SET status='pass' WHERE id=?", (cloud_id,))
        suggs = env.conmon.detect_poam_closure_suggestions(c, 701, as_of="2026-12-21T08:00:00Z")
        assert len(suggs) == 1
        s0 = suggs[0]
        assert s0["source_key"] == f"cloud_inv:{cloud_id}"
        assert s0["status"] == "closure_suggested"
        # Backing POA&M item is STILL Ongoing until human approves
        poam_st = c.execute("SELECT status FROM poam_items WHERE id=?", (s0["poam_id"],)).fetchone()[0]
        assert poam_st == "Ongoing"

        # 5. Accept closure -> POA&M transitions to Completed and link transitions to closed
        closed = env.conmon.accept_poam_closure_suggestion(c, 701, s0["id"], actor="al_admin", as_of="2026-12-21T09:00:00Z")
        assert closed["status"] == "closed"
        poam_st_after = c.execute("SELECT status FROM poam_items WHERE id=?", (s0["poam_id"],)).fetchone()[0]
        assert poam_st_after == "Completed"


def test_ui_strict_csp_actions_and_rbac(env):
    _reset_org_data(env.db, 701)
    with env.db.conn() as c:
        c.execute(
            "INSERT INTO cloud_inv_posture_findings(run_id, org_id, provider, account_or_project, region, resource_type, resource_id, "
            "rule_id, domain, severity, status, nist_controls, summary, evaluated_at) "
            "VALUES(1, 701, 'azure', 'sub-1', 'eastus', 'storage_account', 'acct-open-01', "
            "'AZ-ENC-01', 'encryption_at_rest', 'high', 'fail', 'SC-28', 'Unencrypted storage', '2026-12-20T00:00:00Z')"
        )
        cid = c.execute("SELECT last_insert_rowid()").fetchone()[0]

    admin_cl = _login_client(env.app, "al_admin", "ConMonLoop#2026!")
    r = admin_cl.get("/compliance/conmon")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    assert "SLA Tracker" in r.text
    assert "Finding-to-POA&amp;M Action Loop" in r.text
    csrf = _extract_csrf(r.text)
    assert csrf

    # Update SLA policy via UI form
    r_sla = admin_cl.post(
        "/compliance/conmon/sla",
        data={"csrf_token": csrf, "critical_days": "10", "high_days": "25", "medium_days": "60", "auto_promote_enabled": "1"},
        follow_redirects=False,
    )
    assert r_sla.status_code in (302, 303)

    # Promote via UI form
    r_prom = admin_cl.post(
        "/compliance/conmon/promote-poam",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_prom.status_code in (302, 303)

    # Clear finding so closure suggestion renders on page, then accept closure via UI
    with env.db.conn() as c:
        c.execute("UPDATE cloud_inv_posture_findings SET status='pass' WHERE id=?", (cid,))
    r2 = admin_cl.get("/compliance/conmon")
    assert r2.status_code == 200
    _assert_strict_csp_and_wcag(r2.text)
    assert "Accept Closure" in r2.text
    m_link = re.search(r'action="/compliance/conmon/poam-links/(\d+)/close"', r2.text)
    assert m_link, "Expected Accept Closure form action"
    link_id = int(m_link.group(1))
    csrf2 = _extract_csrf(r2.text)
    r_close = admin_cl.post(
        f"/compliance/conmon/poam-links/{link_id}/close",
        data={"csrf_token": csrf2},
        follow_redirects=False,
    )
    assert r_close.status_code in (302, 303)

    # RBAC: Auditor (read-only) can GET /compliance/conmon but gets 403 on POST mutations
    aud_cl = _login_client(env.app, "al_auditor", "ConMonLoop#2026!")
    ra_get = aud_cl.get("/compliance/conmon")
    assert ra_get.status_code == 200
    _assert_strict_csp_and_wcag(ra_get.text)
    aud_csrf = _extract_csrf(ra_get.text)
    assert aud_cl.post("/compliance/conmon/sla", data={"csrf_token": aud_csrf, "critical_days": "5"}).status_code == 403
    assert aud_cl.post("/compliance/conmon/promote-poam", data={"csrf_token": aud_csrf}).status_code == 403
    assert aud_cl.post(f"/compliance/conmon/poam-links/{link_id}/close", data={"csrf_token": aud_csrf}).status_code == 403

    # RBAC: Viewer gets 403 on GET /compliance/conmon
    view_cl = _login_client(env.app, "al_viewer", "ConMonLoop#2026!")
    assert view_cl.get("/compliance/conmon").status_code == 403


def test_api_sla_and_promote_poam_auth_idempotency_and_isolation(env):
    _reset_org_data(env.db, 701)
    _reset_org_data(env.db, 702)
    with env.db.conn() as c:
        c.execute(
            "INSERT INTO cloud_inv_posture_findings(run_id, org_id, provider, account_or_project, region, resource_type, resource_id, "
            "rule_id, domain, severity, status, nist_controls, summary, evaluated_at) "
            "VALUES(1, 701, 'gcp', 'proj-alpha', 'us-central1', 'gcs_bucket', 'alpha-gcs-01', "
            "'GCP-PUB-01', 'public_exposure', 'critical', 'fail', 'SC-7', 'Public GCS bucket', '2026-12-20T00:00:00Z')"
        )

    # 1. GET /api/v1/compliance/conmon/sla — auth & scope checks
    r_noauth = env.client.get("/api/v1/compliance/conmon/sla")
    assert r_noauth.status_code == 401
    assert "error" in r_noauth.json()

    r_wrong = env.client.get("/api/v1/compliance/conmon/sla", headers={"Authorization": f"Bearer {env.tok_wrong_scope}"})
    assert r_wrong.status_code == 403
    assert "error" in r_wrong.json()

    r_cross = env.client.get(
        "/api/v1/compliance/conmon/sla?org_id=702",
        headers={"Authorization": f"Bearer {env.tok_read_701}"},
    )
    assert r_cross.status_code == 403
    assert "error" in r_cross.json()

    r_sla = env.client.get(
        "/api/v1/compliance/conmon/sla?org_id=701",
        headers={"Authorization": f"Bearer {env.tok_read_701}", "X-Request-Id": "req-conmon-sla-01"},
    )
    assert r_sla.status_code == 200, r_sla.text
    assert r_sla.headers.get("X-API-Version") == "1"
    assert r_sla.headers.get("X-Request-Id") == "req-conmon-sla-01"
    sla_body = r_sla.json()
    assert sla_body["org_id"] == 701
    assert sla_body["policy"]["critical_days"] == 15
    assert sla_body["policy"]["high_days"] == 30
    assert sla_body["policy"]["medium_days"] == 90
    assert sla_body["unlinked_findings_count"] == 1

    # 2. POST /api/v1/compliance/conmon/promote-poam — scope, Idempotency-Key, org isolation, replay & reuse
    r_ro = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 701, "severities": ["critical", "high"], "dry_run": False},
        headers={"Authorization": f"Bearer {env.tok_read_701}", "Idempotency-Key": "conmon-prom-ro-001"},
    )
    assert r_ro.status_code == 403
    assert "error" in r_ro.json()

    r_noidem = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 701, "severities": ["critical", "high"], "dry_run": False},
        headers={"Authorization": f"Bearer {env.tok_write_701}"},
    )
    assert r_noidem.status_code == 400
    assert r_noidem.json()["error"]["code"] == "idempotency_key_required"

    r_cross_w = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 702, "severities": ["critical", "high"], "dry_run": False},
        headers={"Authorization": f"Bearer {env.tok_write_701}", "Idempotency-Key": "conmon-prom-cross-001"},
    )
    assert r_cross_w.status_code == 403
    assert "error" in r_cross_w.json()

    # Valid promote with Idempotency-Key
    idem_key = f"conmon-prom-{os.urandom(6).hex()}"
    r_ok = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 701, "severities": ["critical", "high"], "dry_run": False},
        headers={
            "Authorization": f"Bearer {env.tok_write_701}",
            "Idempotency-Key": idem_key,
            "X-Request-Id": "req-conmon-prom-01",
        },
    )
    assert r_ok.status_code == 201, r_ok.text
    assert r_ok.headers.get("X-API-Version") == "1"
    assert r_ok.headers.get("X-Request-Id") == "req-conmon-prom-01"
    body = r_ok.json()
    assert body["promoted"] == 1
    assert body["skipped_existing"] == 0
    assert len(body["items"]) == 1

    # Exact replay returns stored response with Idempotent-Replayed: true
    r_replay = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 701, "severities": ["critical", "high"], "dry_run": False},
        headers={"Authorization": f"Bearer {env.tok_write_701}", "Idempotency-Key": idem_key},
    )
    assert r_replay.status_code == 201
    assert r_replay.headers.get("Idempotent-Replayed") == "true"
    assert r_replay.json()["promoted"] == 1

    # Same Idempotency-Key with different payload -> 422 idempotency_key_reuse
    r_reuse = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 701, "severities": ["critical"], "dry_run": True},
        headers={"Authorization": f"Bearer {env.tok_write_701}", "Idempotency-Key": idem_key},
    )
    assert r_reuse.status_code == 422
    assert r_reuse.json()["error"]["code"] == "idempotency_key_reuse"

    # New Idempotency-Key on same org -> 0 new promoted, 1 skipped_existing
    r_second = env.client.post(
        "/api/v1/compliance/conmon/promote-poam",
        json={"org_id": 701, "severities": ["critical", "high"], "dry_run": False},
        headers={"Authorization": f"Bearer {env.tok_write_701}", "Idempotency-Key": f"conmon-prom-2-{os.urandom(6).hex()}"},
    )
    assert r_second.status_code == 201
    assert r_second.json()["promoted"] == 0
    assert r_second.json()["skipped_existing"] == 1
