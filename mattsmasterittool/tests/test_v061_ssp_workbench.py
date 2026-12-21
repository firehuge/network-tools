"""Comprehensive test suite for System Security Plan (SSP) Control Narrative & Inheritance Workbench (NIST PL-2 / FedRAMP, 0.61.0-beta.1)."""
from __future__ import annotations

import atexit
import csv
import io
import os
import re
import shutil
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_token(client, db, name: str, org_id: int, scopes: str, created_by: str = "ssp-api-test") -> str:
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
        tmp = tempfile.mkdtemp(prefix="mmit-v061-ssp-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import ssp_workbench
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    ts = db.now()
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Org Alpha', ?)", (ts,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Org Beta', ?)", (ts,))

        users_seed = [
            ("ssp_isso1", "IssoPass1!23", "Alpha ISSO", "ISSO", 0),
            ("ssp_auditor1", "AudPass1!23", "Alpha Auditor", "Auditor", 0),
            ("ssp_helpdesk1", "HelpPass1!23", "Alpha Helpdesk", "Help Desk", 0),
            ("ssp_isso2", "IssoPass2!23", "Beta ISSO", "ISSO", 0),
        ]
        for uname, pw, name, grp, pa in users_seed:
            c.execute("DELETE FROM users WHERE username=?", (uname,))
            c.execute(
                "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, active) "
                "VALUES(?,?,?,?,?,'local',?,1)",
                (uname, db.hashpw(pw), name, f"{uname}@example.local", grp, pa),
            )

        c.execute("DELETE FROM org_members WHERE username LIKE 'ssp_%'")
        for uname, oid, role in [
            ("ssp_isso1", 1, "isso"),
            ("ssp_auditor1", 1, "readonly"),
            ("ssp_helpdesk1", 1, "operator"),
            ("ssp_isso2", 2, "isso"),
        ]:
            c.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (uname, oid, role))

        c.execute("DELETE FROM ssp_narrative_revisions")
        c.execute("DELETE FROM ssp_control_narratives")
        c.execute("DELETE FROM ssp_system_profiles")

        cur_ev1 = c.execute(
            "INSERT INTO evidence_vault_artifacts("
            "org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, "
            "framework_key, control_id, uploaded_by, uploaded_ts"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (1, "Org1 AC-2 Review", "ac2.json", "application/json", "json", 42, "a" * 64, "1/ac2.json",
             "nist-800-53", "AC-2", "ssp_isso1", ts),
        )
        ev1_id = int(cur_ev1.lastrowid)
        c.execute(
            "INSERT INTO evidence_vault_links(org_id, artifact_id, framework_key, control_id, linked_by, linked_ts) "
            "VALUES(?,?,?,?,?,?)",
            (1, ev1_id, "nist-800-53", "AC-2", "ssp_isso1", ts),
        )

        cur_ev2 = c.execute(
            "INSERT INTO evidence_vault_artifacts("
            "org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, "
            "framework_key, control_id, uploaded_by, uploaded_ts"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (2, "Org2 Secret Evidence", "org2.json", "application/json", "json", 42, "b" * 64, "2/org2.json",
             "nist-800-53", "AC-2", "ssp_isso2", ts),
        )
        ev2_id = int(cur_ev2.lastrowid)

        cur_plan1 = c.execute(
            "INSERT INTO poam_plans(org_id, system_name, created, updated, created_by) VALUES(?,?,?,?,?)",
            (1, "Alpha Core", ts, ts, "ssp_isso1"),
        )
        plan1_id = int(cur_plan1.lastrowid)
        cur_poam1 = c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control) VALUES(?,?,?,?,?)",
            (plan1_id, 1, "POAM-ALPHA-1", "Pending MFA rollout on legacy console", "AC-2"),
        )
        poam1_id = int(cur_poam1.lastrowid)

        cur_plan2 = c.execute(
            "INSERT INTO poam_plans(org_id, system_name, created, updated, created_by) VALUES(?,?,?,?,?)",
            (2, "Beta Core", ts, ts, "ssp_isso2"),
        )
        plan2_id = int(cur_plan2.lastrowid)
        cur_poam2 = c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control) VALUES(?,?,?,?,?)",
            (plan2_id, 2, "POAM-BETA-1", "Beta-only finding", "AC-2"),
        )
        poam2_id = int(cur_poam2.lastrowid)

    ssp_workbench.migrate()
    yield {
        "app": main_mod.app,
        "client": client,
        "db": db,
        "mod": ssp_workbench,
        "ev1_id": ev1_id,
        "ev2_id": ev2_id,
        "poam1_id": poam1_id,
        "poam2_id": poam2_id,
    }
    client.__exit__(None, None, None)


def test_profile_versioning_inheritance_and_cross_tenant_link_rejection(env):
    mod = env["mod"]

    prof = mod.save_system_profile(
        1,
        system_name="Alpha Mission Enclave",
        system_acronym="AME",
        impact_level="high",
        authorization_boundary="Production VPC, Palo Alto firewalls, and identity cluster.",
        system_owner="Jane Owner",
        isso_owner="ssp_isso1",
        cloud_providers="AWS GovCloud",
        updated_by="ssp_isso1",
    )
    assert prof["system_name"] == "Alpha Mission Enclave"
    assert prof["system_acronym"] == "AME"
    assert prof["impact_level"] == "high"

    n1, r1, rep1 = mod.upsert_narrative(
        1,
        control_id="ac-2",
        framework="fedramp-high",
        implementation_status="partially_implemented",
        origination="hybrid",
        responsible_roles="ISSO, IAM Team",
        inherited_provider="AWS GovCloud",
        inheritance_reference="FR-AWS-GC-2026",
        narrative_text="Accounts are provisioned via Okta SSO with quarterly recertification.",
        linked_evidence_ids=[env["ev1_id"]],
        linked_poam_ids=[env["poam1_id"]],
        change_summary="Initial AC-2 statement",
        actor="ssp_isso1",
    )
    assert rep1 is False
    assert n1["control_id"] == "AC-2"
    assert n1["version"] == 1
    assert n1["linked_evidence_ids"] == [env["ev1_id"]]
    assert n1["linked_poam_ids"] == [env["poam1_id"]]
    assert n1["live_evidence_count"] >= 1
    assert n1["live_poam_count"] >= 1
    assert r1["version"] == 1
    assert r1["change_summary"] == "Initial AC-2 statement"

    n2, r2, rep2 = mod.upsert_narrative(
        1,
        control_id="AC-2",
        framework="fedramp-high",
        implementation_status="implemented",
        origination="hybrid",
        responsible_roles="ISSO, IAM Team",
        inherited_provider="AWS GovCloud",
        inheritance_reference="FR-AWS-GC-2026",
        narrative_text="Accounts are provisioned via Okta SSO with automated 90-day inactivity lock and MFA.",
        linked_evidence_ids=[env["ev1_id"]],
        linked_poam_ids=[],
        change_summary="Completed MFA enforcement on legacy console",
        actor="ssp_isso1",
    )
    assert rep2 is False
    assert n2["id"] == n1["id"]
    assert n2["version"] == 2
    assert r2["version"] == 2

    loaded = mod.load_narrative_for_orgs(n2["id"], {1})
    assert loaded is not None
    assert [rv["version"] for rv in loaded["revisions"]] == [2, 1]
    assert loaded["revisions"][1]["implementation_status"] == "partially_implemented"
    assert loaded["revisions"][0]["implementation_status"] == "implemented"

    with pytest.raises(ValueError, match="Inherited provider"):
        mod.upsert_narrative(
            1,
            control_id="PE-3",
            framework="fedramp-high",
            implementation_status="inherited",
            origination="inherited",
            narrative_text="Physical access controls inherited from CSP.",
            actor="ssp_isso1",
        )

    with pytest.raises(ValueError, match="Evidence artifact"):
        mod.upsert_narrative(
            1,
            control_id="SC-7",
            framework="nist-800-53",
            implementation_status="implemented",
            narrative_text="Boundary firewalls enforce default-deny.",
            linked_evidence_ids=[env["ev2_id"]],
            actor="ssp_isso1",
        )
    with pytest.raises(ValueError, match="POA&M item"):
        mod.upsert_narrative(
            1,
            control_id="SC-7",
            framework="nist-800-53",
            implementation_status="implemented",
            narrative_text="Boundary firewalls enforce default-deny.",
            linked_poam_ids=[env["poam2_id"]],
            actor="ssp_isso1",
        )


def test_oscal_123_markdown_csv_pdf_exports_and_formula_safety(env):
    mod = env["mod"]

    mod.upsert_narrative(
        1,
        control_id="PL-2",
        framework="nist-800-53",
        implementation_status="implemented",
        origination="organization",
        responsible_roles="ISSO",
        narrative_text='=HYPERLINK("http://evil.invalid","SSP reviewed annually")',
        actor="ssp_isso1",
    )

    profile = mod.get_system_profile(1)
    data = mod.list_org_narratives({1}, target_org=1)
    oscal1 = mod.build_oscal_ssp(1, profile, data["narratives"])
    oscal2 = mod.build_oscal_ssp(1, profile, data["narratives"])

    assert oscal1["report_sha256"] == oscal2["report_sha256"]
    assert len(oscal1["report_sha256"]) == 64

    ssp = oscal1["system-security-plan"]
    assert ssp["metadata"]["oscal-version"] == "1.2.3"
    reqs = ssp["control-implementation"]["implemented-requirements"]
    assert len(reqs) >= 2
    ac2_req = next(r for r in reqs if r["control-id"] == "ac-2")
    prop_map = {p["name"]: p["value"] for p in ac2_req["props"]}
    assert prop_map["implementation-status"] == "implemented"
    assert prop_map["control-origination"] == "hybrid"
    assert prop_map["inherited-provider"] == "AWS GovCloud"
    assert ac2_req["statements"][0]["statement-id"] == "ac-2_smt"
    assert ac2_req["by-components"][0]["implementation-status"]["state"] == "implemented"

    md = mod.build_markdown_export(1, profile, data["narratives"], data["summary"], oscal1)
    assert "Alpha Mission Enclave" in md
    assert oscal1["report_sha256"] in md
    assert "OSCAL Version: " + chr(96) + "1.2.3" + chr(96) in md

    csv_text = mod.build_csv_export(data["narratives"])
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    pl2_row = next(r for r in rows if r["control_id"] == "PL-2")
    assert pl2_row["narrative_text"].startswith("'="), f"CSV formula not neutralized: {pl2_row['narrative_text']}"

    pdf_bytes = mod.build_pdf_export(1, profile, data["narratives"], oscal1, actor="ssp_isso1")
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 800


def test_ui_csp_wcag_csrf_rbac_tenancy_and_pl2_evidence(env):
    app = env["app"]
    db = env["db"]

    isso1 = _login_client(app, "ssp_isso1", "IssoPass1!23")
    aud1 = _login_client(app, "ssp_auditor1", "AudPass1!23")
    hd1 = _login_client(app, "ssp_helpdesk1", "HelpPass1!23")
    isso2 = _login_client(app, "ssp_isso2", "IssoPass2!23")

    assert hd1.get("/compliance/ssp-workbench").status_code == 403

    r_aud = aud1.get("/compliance/ssp-workbench?org_id=1")
    assert r_aud.status_code == 200
    _assert_strict_csp_and_wcag(r_aud.text)
    assert "Alpha Mission Enclave" in r_aud.text
    csrf_aud = _extract_csrf(r_aud.text)
    r_aud_post = aud1.post(
        "/compliance/ssp-workbench/narratives",
        data={
            "csrf_token": csrf_aud,
            "org_id": "1",
            "control_id": "AU-2",
            "narrative_text": "Auditor cannot write",
        },
        follow_redirects=False,
    )
    assert r_aud_post.status_code == 403

    r_isso1 = isso1.get("/compliance/ssp-workbench?org_id=1")
    assert r_isso1.status_code == 200
    _assert_strict_csp_and_wcag(r_isso1.text)
    r_nocsrf = isso1.post(
        "/compliance/ssp-workbench/publish-evidence",
        data={"org_id": "1"},
        follow_redirects=False,
    )
    assert r_nocsrf.status_code == 403

    csrf1 = _extract_csrf(r_isso1.text)
    r_pub = isso1.post(
        "/compliance/ssp-workbench/publish-evidence",
        data={"csrf_token": csrf1, "org_id": "1"},
        follow_redirects=False,
    )
    assert r_pub.status_code == 303
    assert "Published+PL-2+evidence" in r_pub.headers["location"]

    with db.conn() as c:
        ev_art = c.execute(
            "SELECT * FROM evidence_vault_artifacts WHERE org_id=1 AND title LIKE 'System Security Plan%' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert ev_art is not None
        ev_link = c.execute(
            "SELECT * FROM evidence_vault_links WHERE org_id=1 AND artifact_id=? AND control_id='PL-2'",
            (ev_art["id"],),
        ).fetchone()
        assert ev_link is not None
        ev_auto = c.execute(
            "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='ssp_control_narrative' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert ev_auto is not None

    assert isso1.get("/compliance/ssp-workbench/export.oscal.json?org_id=1").json()["system-security-plan"]["metadata"]["oscal-version"] == "1.2.3"
    assert isso1.get("/compliance/ssp-workbench/export.md?org_id=1").status_code == 200
    assert isso1.get("/compliance/ssp-workbench/export.csv?org_id=1").status_code == 200
    r_pdf = isso1.get("/compliance/ssp-workbench/export.pdf?org_id=1")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")

    assert isso2.get("/compliance/ssp-workbench?org_id=1").status_code == 403
    assert isso2.get("/compliance/ssp-workbench/export.oscal.json?org_id=1").status_code == 403
    assert isso2.get("/compliance/ssp-workbench/export.md?org_id=1").status_code == 403
    assert isso2.get("/compliance/ssp-workbench/export.csv?org_id=1").status_code == 403
    assert isso2.get("/compliance/ssp-workbench/export.pdf?org_id=1").status_code == 403
    r_org2 = isso2.get("/compliance/ssp-workbench?org_id=2")
    assert r_org2.status_code == 200
    assert "Alpha Mission Enclave" not in r_org2.text


def test_rest_api_v1_pagination_oscal_idempotency_and_scopes(env):
    client = env["client"]
    db = env["db"]

    tok_r1 = _make_token(client, db, "ssp_r1", 1, "compliance:read")
    tok_w1 = _make_token(client, db, "ssp_w1", 1, "compliance:read compliance:write")
    tok_r2 = _make_token(client, db, "ssp_r2", 2, "compliance:read")

    r_forbid = client.post(
        "/api/v1/compliance/ssp-workbench",
        headers={"Authorization": f"Bearer {tok_r1}"},
        json={"control_id": "CM-2", "narrative_text": "Should fail with 403"},
    )
    assert r_forbid.status_code == 403

    r_human = client.post(
        "/api/v1/compliance/ssp-workbench",
        headers={"Authorization": f"Bearer {tok_w1}"},
        json={"control_id": "CM-2", "narrative_text": "Baseline config", "publish_evidence": True},
    )
    assert r_human.status_code == 403

    idem = "ssp-idem-cm2-v1"
    payload = {
        "control_id": "CM-2",
        "framework": "nist-800-53",
        "implementation_status": "implemented",
        "origination": "organization",
        "responsible_roles": "Platform Engineering",
        "narrative_text": "Golden baseline images are rebuilt monthly via CI.",
        "change_summary": "Initial CM-2 via API",
    }
    r_create = client.post(
        "/api/v1/compliance/ssp-workbench",
        headers={"Authorization": f"Bearer {tok_w1}", "Idempotency-Key": idem},
        json=payload,
    )
    assert r_create.status_code == 201, r_create.text
    j1 = r_create.json()
    assert j1["replayed"] is False
    assert j1["item"]["control_id"] == "CM-2"
    assert j1["item"]["version"] == 1
    assert j1["revision"]["version"] == 1

    r_replay = client.post(
        "/api/v1/compliance/ssp-workbench",
        headers={"Authorization": f"Bearer {tok_w1}", "Idempotency-Key": idem},
        json=payload,
    )
    assert r_replay.status_code == 200, r_replay.text
    assert r_replay.headers.get("Idempotency-Replayed") == "true"
    assert r_replay.json()["replayed"] is True
    assert r_replay.json()["item"]["version"] == 1

    r_get = client.get(
        "/api/v1/compliance/ssp-workbench?format=oscal&limit=2",
        headers={"Authorization": f"Bearer {tok_r1}"},
    )
    assert r_get.status_code == 200, r_get.text
    assert r_get.headers.get("X-API-Version") == "1"
    assert r_get.headers.get("X-Request-Id")
    body = r_get.json()
    assert len(body["items"]) == 2
    assert body["summary"]["total"] >= 3
    assert body["system_profile"]["system_name"] == "Alpha Mission Enclave"
    assert body["oscal_preview"]["system-security-plan"]["metadata"]["oscal-version"] == "1.2.3"

    r_cross = client.get(
        "/api/v1/compliance/ssp-workbench?org_id=1",
        headers={"Authorization": f"Bearer {tok_r2}"},
    )
    assert r_cross.status_code == 403
