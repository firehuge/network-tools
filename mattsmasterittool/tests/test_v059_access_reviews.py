"""Comprehensive test suite for Privileged Access Review & Entitlement Campaigns (NIST AC-2(3) / AC-6, 0.59.0-beta.1)."""
from __future__ import annotations

import atexit
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_token(client, db, name: str, org_id: int, scopes: str, created_by: str = "ar-test") -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, created_by, db.now()),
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


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v059-ar-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import access_reviews
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    ts = db.now()
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Org Alpha', ?)", (ts,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Org Beta', ?)", (ts,))

        # Users across Org 1 and Org 2
        users_seed = [
            ("ar_isso1", "IssoPass1!23", "Alpha ISSO", "ISSO", 0),
            ("ar_isso1b", "IssoPass1b!23", "Alpha Secondary ISSO", "ISSO", 0),
            ("ar_auditor1", "AudPass1!23", "Alpha Auditor", "Auditor", 0),
            ("ar_helpdesk1", "HelpPass1!23", "Alpha Helpdesk", "Help Desk", 0),
            ("ar_net1", "NetPass1!23", "Alpha NetEng", "Network", 0),
            ("ar_isso2", "IssoPass2!23", "Beta ISSO", "ISSO", 0),
        ]
        for uname, pw, name, grp, pa in users_seed:
            c.execute("DELETE FROM users WHERE username=?", (uname,))
            c.execute(
                "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, active) "
                "VALUES(?,?,?,?,?,'local',?,1)",
                (uname, db.hashpw(pw), name, f"{uname}@example.local", grp, pa),
            )

        c.execute("DELETE FROM org_members WHERE username LIKE 'ar_%'")
        for uname, oid, role in [
            ("ar_isso1", 1, "isso"),
            ("ar_isso1b", 1, "isso"),
            ("ar_auditor1", 1, "readonly"),
            ("ar_helpdesk1", 1, "operator"),
            ("ar_net1", 1, "operator"),
            ("ar_isso2", 2, "isso"),
        ]:
            c.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (uname, oid, role))

        # Seed API PATs in Org 1 and Org 2 with distinct token_hash values to ensure ZERO hash leakage
        c.execute("DELETE FROM api_tokens WHERE client_id LIKE 'pat_seed_%'")
        c.execute(
            "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, name, created_by, created, revoked) "
            "VALUES(?,?,?,?,?,?,?,?,?,0)",
            ("SUPER_SECRET_HASH_ORG1_OWN_PAT_9999", "pat_seed_isso1", 1, "compliance:read compliance:write", 1999999999.0, "pat", "Alpha ISSO Automation PAT", "ar_isso1", ts),
        )
        c.execute(
            "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, name, created_by, created, revoked) "
            "VALUES(?,?,?,?,?,?,?,?,?,0)",
            ("SUPER_SECRET_HASH_ORG1_NET_PAT_8888", "pat_seed_net1", 1, "assets:read compliance:write", 1999999999.0, "pat", "Alpha NetEng PAT", "ar_net1", ts),
        )
        c.execute(
            "INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, name, created_by, created, revoked) "
            "VALUES(?,?,?,?,?,?,?,?,?,0)",
            ("SUPER_SECRET_HASH_ORG2_BETA_PAT_7777", "pat_seed_beta", 2, "compliance:read", 1999999999.0, "pat", "Beta Org PAT", "ar_isso2", ts),
        )

        # Seed directory / RBAC permissions in Org 1
        c.execute("DELETE FROM rbac_perms WHERE username LIKE 'ar_%'")
        c.execute(
            "INSERT INTO rbac_perms(username, perm, org_id, ts, by_user) VALUES(?,?,?,?,?)",
            ("ar_net1", "firewall.admin", 1, ts, "ar_isso1"),
        )

    yield {
        "app": main_mod.app,
        "client": client,
        "db": db,
        "mod": access_reviews,
    }
    client.__exit__(None, None, None)


def test_campaign_snapshot_zero_secret_leakage_and_sod(env):
    mod = env["mod"]
    db = env["db"]

    camp = mod.create_campaign(
        1,
        title="Q4 2026 Privileged Access Review",
        cadence="quarterly",
        scope_types="users,pats,directory",
        due_date="2026-12-31",
        actor="ar_isso1",
    )
    assert camp["org_id"] == 1
    assert camp["status"] == "open"
    assert camp["items_total"] >= 7  # 5 Org-1 users + 2 Org-1 PATs + 1 rbac_perm

    # Ensure zero Org-2 users/PATs leaked into Org-1 campaign
    raw_dump = json.dumps(camp)
    assert "ar_isso2" not in raw_dump
    assert "Beta Org PAT" not in raw_dump
    # Ensure zero token hashes or password hashes leaked
    assert "SUPER_SECRET_HASH_ORG1_OWN_PAT_9999" not in raw_dump
    assert "SUPER_SECRET_HASH_ORG1_NET_PAT_8888" not in raw_dump
    assert "pw_hash" not in raw_dump
    assert "$2b$" not in raw_dump and "pbkdf2:" not in raw_dump

    # Check subject types present
    stypes = {it["subject_type"] for it in camp["items"]}
    assert {"user", "api_pat", "directory_role"}.issubset(stypes)

    # Separation of duties: ar_isso1 CANNOT approve own user account
    own_user = next(it for it in camp["items"] if it["subject_type"] == "user" and it["principal_username"] == "ar_isso1")
    with pytest.raises(mod.SeparationOfDutiesError):
        mod.decide_item(1, own_user["id"], decision="approved", rationale="self-approve", actor="ar_isso1")

    # Separation of duties: ar_isso1 CANNOT approve own API PAT
    own_pat = next(it for it in camp["items"] if it["subject_type"] == "api_pat" and it["principal_username"] == "ar_isso1")
    with pytest.raises(mod.SeparationOfDutiesError):
        mod.decide_item(1, own_pat["id"], decision="approved", rationale="self-pat", actor="ar_isso1")

    # Another reviewer (ar_isso1b) CAN approve ar_isso1's account and PAT
    d1 = mod.decide_item(1, own_user["id"], decision="approved", rationale="Verified by peer ISSO", actor="ar_isso1b")
    assert d1["decision"] == "approved"
    assert d1["decided_by"] == "ar_isso1b"

    d2 = mod.decide_item(1, own_pat["id"], decision="approved", rationale="PAT scope verified", actor="ar_isso1b")
    assert d2["decision"] == "approved"

    # Safe revoke enforcement on non-self PAT
    net_pat = next(it for it in camp["items"] if it["subject_type"] == "api_pat" and it["principal_username"] == "ar_net1")
    d3 = mod.decide_item(
        1,
        net_pat["id"],
        decision="revoked",
        rationale="Unused write token",
        actor="ar_isso1",
        apply_revoke=True,
    )
    assert d3["decision"] == "revoked"
    assert d3["applied"] is True
    # Verify api_tokens row was actually revoked
    with db.conn() as c:
        rev_row = c.execute("SELECT revoked FROM api_tokens WHERE client_id='pat_seed_net1'").fetchone()
    assert rev_row and int(rev_row[0]) == 1

    # Cannot complete campaign while pending items remain
    with pytest.raises(ValueError, match="remain pending"):
        mod.complete_campaign(1, camp["id"], actor="ar_isso1")

    # Decide all remaining pending items
    for it in camp["items"]:
        if it["id"] in (own_user["id"], own_pat["id"], net_pat["id"]):
            continue
        mod.decide_item(
            1,
            it["id"],
            decision="flagged" if it["subject_type"] == "directory_role" else "approved",
            rationale="Reviewed",
            actor="ar_isso1",
        )

    # Now complete campaign -> emits SHA-256 AC-2 / AC-2(3) / AC-6 evidence
    completed = mod.complete_campaign(1, camp["id"], notes="Q4 attestation complete", actor="ar_isso1")
    assert completed["status"] == "completed"
    assert completed["completed_by"] == "ar_isso1"
    assert completed["evidence_artifact_id"] is not None
    assert len(completed["report_sha256"]) == 64

    # Verify evidence_vault_artifacts, evidence_vault_links (AC-2, AC-2(3), AC-6), and auto_evidence_events
    with db.conn() as c:
        art = c.execute(
            "SELECT id, sha256 FROM evidence_vault_artifacts WHERE id=?",
            (completed["evidence_artifact_id"],),
        ).fetchone()
        assert art is not None
        assert art[1] == completed["report_sha256"]

        links = c.execute(
            "SELECT framework_key, control_id FROM evidence_vault_links WHERE artifact_id=?",
            (completed["evidence_artifact_id"],),
        ).fetchall()
        linked_controls = {(r[0], r[1]) for r in links}
        assert ("nist-800-53", "AC-2") in linked_controls
        assert ("nist-800-53", "AC-2(3)") in linked_controls
        assert ("nist-800-53", "AC-6") in linked_controls

        ev = c.execute(
            "SELECT event_type, sha256, evidence_artifact_id FROM auto_evidence_events "
            "WHERE org_id=1 AND event_type='access_review' AND source_id=?",
            (f"access-review-campaign-{camp['id']}",),
        ).fetchone()
        assert ev is not None
        assert ev[1] == completed["report_sha256"]
        assert int(ev[2]) == completed["evidence_artifact_id"]


def test_web_ui_sod_403_csrf_rbac_csp_wcag_and_exports(env):
    app = env["app"]
    db = env["db"]

    # Help Desk user lacks ISSO/Auditor -> 403
    hd = _login_client(app, "ar_helpdesk1", "HelpPass1!23")
    assert hd.get("/security/access-reviews").status_code == 403

    # Auditor can read, cannot create campaign (POST -> 403)
    aud = _login_client(app, "ar_auditor1", "AudPass1!23")
    r_aud = aud.get("/security/access-reviews")
    assert r_aud.status_code == 200
    _assert_strict_csp_and_wcag(r_aud.text)
    aud_csrf = _extract_csrf(r_aud.text)
    r_aud_post = aud.post(
        "/security/access-reviews/campaigns",
        data={"title": "Unauthorized", "csrf_token": aud_csrf},
        follow_redirects=False,
    )
    assert r_aud_post.status_code == 403

    # ISSO 1 logs in, verifies CSP/WCAG, CSRF enforcement, campaign creation, and SoD 403 + audit log
    isso1 = _login_client(app, "ar_isso1", "IssoPass1!23")
    page = isso1.get("/security/access-reviews")
    assert page.status_code == 200
    _assert_strict_csp_and_wcag(page.text)
    csrf = _extract_csrf(page.text)
    assert csrf

    # Missing CSRF token -> rejected (403)
    no_csrf = isso1.post(
        "/security/access-reviews/campaigns",
        data={"title": "No CSRF"},
        follow_redirects=False,
    )
    assert no_csrf.status_code == 403

    # Create campaign with formula-injection title to test CSV neutralization
    created = isso1.post(
        "/security/access-reviews/campaigns",
        data={
            "org_id": "1",
            "title": "=CMD|' /C calc'!A0",
            "cadence": "ad_hoc",
            "scope_users": "1",
            "scope_pats": "1",
            "scope_directory": "1",
            "notes": "+SUM(1,2)",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert created.status_code == 303
    loc = created.headers["location"]
    m_cid = re.search(r"campaign_id=(\d+)", loc)
    assert m_cid
    cid = int(m_cid.group(1))

    # Add external directory/SSO item via UI
    add_dir = isso1.post(
        f"/security/access-reviews/campaigns/{cid}/directory-item",
        data={
            "org_id": "1",
            "subject_name": "@Okta Global Admins",
            "principal_username": "ar_net1",
            "role_or_scopes": "SSO:SuperAdmin",
            "is_privileged": "1",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert add_dir.status_code == 303

    # Find ar_isso1's own user item in this campaign and verify HTTP 403 on self-approval + audit log
    with db.conn() as c:
        own_row = c.execute(
            "SELECT id FROM access_review_items WHERE campaign_id=? AND subject_type='user' AND principal_username='ar_isso1'",
            (cid,),
        ).fetchone()
    assert own_row is not None
    sod_resp = isso1.post(
        f"/security/access-reviews/items/{own_row[0]}/decide",
        data={
            "org_id": "1",
            "campaign_id": str(cid),
            "decision": "approved",
            "rationale": "trying self-approval",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert sod_resp.status_code == 403
    with db.conn() as c:
        sod_aud = c.execute(
            "SELECT action FROM audit WHERE action LIKE '%sod_violation%' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert sod_aud is not None

    # CSV export: formula injection neutralized
    csv_r = isso1.get("/security/access-reviews/export.csv?org_id=1")
    assert csv_r.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_r.text)))
    assert rows
    formula_rows = [r for r in rows if "CMD" in r["campaign_title"]]
    assert formula_rows and formula_rows[0]["campaign_title"].startswith("'=")
    dir_rows = [r for r in rows if "Okta Global Admins" in r["subject_name"]]
    assert dir_rows and dir_rows[0]["subject_name"].startswith("'@")

    # JSON export: valid JSON with deterministic report_sha256
    json_r = isso1.get("/security/access-reviews/export.json?org_id=1")
    assert json_r.status_code == 200
    jdata = json_r.json()
    assert jdata["schema"] == "mmit.access_reviews.export.v1"
    assert len(jdata["report_sha256"]) == 64
    check_copy = dict(jdata)
    digest = check_copy.pop("report_sha256")
    expected = hashlib.sha256(json.dumps(check_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected

    # PDF export: valid %PDF- bytes
    pdf_r = isso1.get(f"/security/access-reviews/campaigns/{cid}/report.pdf?org_id=1")
    assert pdf_r.status_code == 200
    assert pdf_r.content.startswith(b"%PDF-")

    # Cross-tenant isolation: Org 2 ISSO cannot access Org 1 campaign or exports
    isso2 = _login_client(app, "ar_isso2", "IssoPass2!23")
    assert isso2.get("/security/access-reviews?org_id=1").status_code == 403
    assert isso2.get(f"/security/access-reviews/campaigns/{cid}/report.pdf?org_id=2").status_code == 404
    assert isso2.get("/security/access-reviews/export.csv?org_id=1").status_code == 403


def test_rest_api_v1_tenancy_idempotency_scopes_and_sod(env):
    client = env["client"]
    db = env["db"]

    tok_read_1 = _make_token(client, db, "ar_read_1", 1, "compliance:read", created_by="ar_isso1")
    tok_write_1 = _make_token(client, db, "ar_write_1", 1, "compliance:read compliance:write", created_by="ar_isso1")
    tok_read_2 = _make_token(client, db, "ar_read_2", 2, "compliance:read", created_by="ar_isso2")
    tok_wrong = _make_token(client, db, "ar_wrong_1", 1, "assets:read", created_by="ar_net1")

    # Scope enforcement
    assert client.get("/api/v1/security/access-reviews", headers={"Authorization": f"Bearer {tok_wrong}"}).status_code == 403
    assert client.post(
        "/api/v1/security/access-reviews",
        headers={"Authorization": f"Bearer {tok_read_1}", "Idempotency-Key": "ar-read-only-fail-1"},
        json={"action": "create_campaign", "title": "Denied"},
    ).status_code == 403

    # POST create_campaign with Idempotency-Key replay
    idem = "ar-v059-idem-campaign-001"
    r1 = client.post(
        "/api/v1/security/access-reviews",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": idem},
        json={"action": "create_campaign", "title": "API Quarterly Review", "cadence": "quarterly"},
    )
    assert r1.status_code == 201, r1.text
    assert r1.headers.get("x-api-version") == "1"
    assert r1.headers.get("x-request-id")
    camp1 = r1.json()["campaign"]
    assert camp1["org_id"] == 1

    r1_rep = client.post(
        "/api/v1/security/access-reviews",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": idem},
        json={"action": "create_campaign", "title": "API Quarterly Review", "cadence": "quarterly"},
    )
    assert r1_rep.status_code == 200
    assert r1_rep.headers.get("idempotent-replayed") == "true"
    assert r1_rep.json()["idempotent_replay"] is True
    assert r1_rep.json()["campaign"]["id"] == camp1["id"]

    # POST add_directory_item
    r_dir = client.post(
        "/api/v1/security/access-reviews",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": "ar-v059-dir-001"},
        json={
            "action": "add_directory_item",
            "campaign_id": camp1["id"],
            "subject_name": "Azure AD Security Admin",
            "principal_username": "ar_net1",
            "role_or_scopes": "Entra:SecurityAdmin",
            "is_privileged": True,
        },
    )
    assert r_dir.status_code == 201, r_dir.text
    dir_item = r_dir.json()["item"]
    assert dir_item["subject_type"] == "directory_role"

    # POST decide_item: non-self succeeds, self-approval rejected with 403
    r_ok = client.post(
        "/api/v1/security/access-reviews",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": "ar-v059-dec-ok-001"},
        json={"action": "decide_item", "item_id": dir_item["id"], "decision": "approved", "rationale": "Peer reviewed"},
    )
    assert r_ok.status_code == 201, r_ok.text
    assert r_ok.json()["item"]["decision"] == "approved"

    own_user = next(it for it in camp1["items"] if it["subject_type"] == "user" and it["principal_username"] == "ar_isso1")
    r_sod = client.post(
        "/api/v1/security/access-reviews",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": "ar-v059-dec-sod-001"},
        json={"action": "decide_item", "item_id": own_user["id"], "decision": "approved", "rationale": "self"},
    )
    assert r_sod.status_code == 403

    # GET listing + summary + tenant isolation
    g1 = client.get("/api/v1/security/access-reviews?limit=10", headers={"Authorization": f"Bearer {tok_read_1}"})
    assert g1.status_code == 200
    assert g1.headers.get("x-api-version") == "1"
    body1 = g1.json()
    assert "items" in body1 and "summary" in body1
    assert body1["summary"]["campaigns_total"] >= 1
    assert all(c["org_id"] == 1 for c in body1["items"])

    # Org 2 token cannot read Org 1 campaigns
    g2_forbid = client.get("/api/v1/security/access-reviews?org_id=1", headers={"Authorization": f"Bearer {tok_read_2}"})
    assert g2_forbid.status_code == 403
    g2 = client.get("/api/v1/security/access-reviews", headers={"Authorization": f"Bearer {tok_read_2}"})
    assert g2.status_code == 200
    assert all(c["org_id"] == 2 for c in g2.json()["items"])
