"""Comprehensive test suite for Configuration Baseline Drift & Golden-Image Attestation (NIST CM-2 / CM-6)."""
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
from datetime import datetime, timedelta, timezone

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "baseline-test", db.now()),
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


def _ensure_user(db, username: str, password: str, org_id: int, group_name: str, member_role: str = "tenant_admin") -> None:
    with db.conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
            "VALUES(?,?,?,?,?,'local',0,0,0,1)",
            (username, db.hashpw(password), username, f"{username}@example.test", group_name),
        )
        c.execute("DELETE FROM org_members WHERE username=?", (username,))
        c.execute(
            "INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?,?,?)",
            (org_id, username, member_role),
        )


@pytest.fixture(scope="module")
def bl_env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit_v062_cfgbl_")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    from fastapi.testclient import TestClient
    from app import db, main, p4
    from app.p4 import config_baselines, tenancy

    db.init()
    p4.init13()
    config_baselines.migrate()

    org_a = 941
    org_b = 942
    today = datetime.now(timezone.utc).date()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Baseline Alpha Org')", (org_a,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Baseline Beta Org')", (org_b,))
        c.execute("DELETE FROM config_baseline_checks WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM config_baselines WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM conmon_poam_links WHERE org_id IN (?, ?) AND source_key LIKE 'baseline:%'", (org_a, org_b))

        # Seed org-scoped assets + cfg_versions for Org A and Org B
        cur_a = c.execute(
            "INSERT INTO assets(name, type, ip, org_id) VALUES('edge-fw-alpha', 'firewall', '192.0.2.10', ?)",
            (org_a,),
        )
        asset_a = int(cur_a.lastrowid)
        cur_b = c.execute(
            "INSERT INTO assets(name, type, ip, org_id) VALUES('edge-fw-beta', 'firewall', '198.51.100.10', ?)",
            (org_b,),
        )
        asset_b = int(cur_b.lastrowid)

        sha_net_pinned = _sha("edge-fw-alpha-golden-v1")
        sha_net_drifted = _sha("edge-fw-alpha-unauthorized-edit")
        sha_beta_cfg = _sha("edge-fw-beta-cfg")

        c.execute(
            "INSERT INTO cfg_versions(asset_id, ts, sha, size, body, source, who, note) VALUES(?,?,?,?,?,?,?,?)",
            (asset_a, db.now(), sha_net_drifted, 128, "set system host-name edge-fw-alpha-changed", "ssh", "poller", "drift pull"),
        )
        c.execute(
            "INSERT INTO cfg_versions(asset_id, ts, sha, size, body, source, who, note) VALUES(?,?,?,?,?,?,?,?)",
            (asset_b, db.now(), sha_beta_cfg, 64, "set system host-name edge-fw-beta", "ssh", "poller", "beta pull"),
        )

        # 1. Server baseline — aligned (with formula injection payload in name for CSV test)
        sha_srv = _sha("rhel9-web-server-v2")
        b_srv = config_baselines.create_config_baseline(
            c,
            org_a,
            name="=CMD|'/C calc'!A0 Web Server",
            target_type="server",
            pinned_sha256=sha_srv,
            baseline_version="2.0",
            owner_name="Platform Team",
            review_cadence_days=90,
            last_attested_at=(today - timedelta(days=10)).isoformat(),
            observed_sha256=sha_srv,
            observed_source="host_fim",
            observed_source_ref="fim:/etc/ssh/sshd_config",
            actor="seed",
        )["baseline"]

        # 2. Network device baseline — linked to asset_a (live cfg_versions drift!)
        b_net = config_baselines.create_config_baseline(
            c,
            org_a,
            name="Alpha Edge Firewall Baseline",
            target_type="network_device",
            asset_id=asset_a,
            cfg_source_id=asset_a,
            pinned_sha256=sha_net_pinned,
            baseline_version="1.4",
            owner_name="NetOps",
            review_cadence_days=60,
            last_attested_at=today.isoformat(),
            actor="seed",
        )["baseline"]

        # 3. Golden image baseline — drifted via manual/FIM check (critical severity)
        sha_img_pin = _sha("golden-ami-2026-12")
        sha_img_obs = _sha("golden-ami-tampered")
        b_img = config_baselines.create_config_baseline(
            c,
            org_a,
            name="Hardened Golden AMI 2026.12",
            target_type="golden_image",
            image_ref="registry.example.test/golden/rhel9:2026.12",
            pinned_sha256=sha_img_pin,
            baseline_version="2026.12",
            owner_name="Cloud Engineering",
            review_cadence_days=90,
            last_attested_at=today.isoformat(),
            observed_sha256=sha_img_obs,
            observed_source="host_fim",
            observed_source_ref="image-scanner:ami-0123456789",
            actor="seed",
        )["baseline"]

        # 4. Container baseline — stale attestation (> review_cadence_days)
        sha_ctr = _sha("app-container-oci-v3")
        b_ctr = config_baselines.create_config_baseline(
            c,
            org_a,
            name="API Gateway Container Image",
            target_type="container",
            image_ref="oci://registry.example.test/apps/gateway:3.1",
            pinned_sha256=sha_ctr,
            baseline_version="3.1",
            owner_name="AppSec",
            review_cadence_days=30,
            last_attested_at=(today - timedelta(days=45)).isoformat(),
            observed_sha256=sha_ctr,
            observed_source="manual",
            actor="seed",
        )["baseline"]

        # 5. Unchecked server baseline in Org A
        b_unchk = config_baselines.create_config_baseline(
            c,
            org_a,
            name="Standby Worker Baseline",
            target_type="server",
            pinned_sha256=_sha("standby-worker-v1"),
            baseline_version="1.0",
            owner_name="SRE",
            review_cadence_days=90,
            last_attested_at=today.isoformat(),
            actor="seed",
        )["baseline"]

        # 6. Org B baseline (tenant isolation sentinel)
        b_beta = config_baselines.create_config_baseline(
            c,
            org_b,
            name="Beta Tenant Secret Baseline",
            target_type="network_device",
            asset_id=asset_b,
            pinned_sha256=sha_beta_cfg,
            baseline_version="9.9",
            owner_name="Beta Ops",
            actor="seed",
        )["baseline"]

    _ensure_user(db, "bl_isso_a", "BaselinePass!2026", org_a, "ISSO")
    _ensure_user(db, "bl_unauth_a", "BaselinePass!2026", org_a, "Helpdesk")

    client = TestClient(main.app)
    tok_a = _make_token(client, db, "bl_org_a", org_a, "compliance:read compliance:write")
    tok_b = _make_token(client, db, "bl_org_b", org_b, "compliance:read compliance:write")

    return {
        "db": db,
        "app": main.app,
        "client": client,
        "mod": config_baselines,
        "tenancy": tenancy,
        "org_a": org_a,
        "org_b": org_b,
        "asset_a": asset_a,
        "asset_b": asset_b,
        "b_srv": b_srv,
        "b_net": b_net,
        "b_img": b_img,
        "b_ctr": b_ctr,
        "b_unchk": b_unchk,
        "b_beta": b_beta,
        "tok_a": tok_a,
        "tok_b": tok_b,
        "today": today,
    }


def test_org_tables_registered_and_servicenow_last(bl_env):
    from app import p4

    assert p4.MODULES[-1] == "servicenow", "servicenow MUST remain LAST in app/p4/__init__.py MODULES"
    assert "config_baselines" in p4.MODULES
    assert "config_baselines" in bl_env["tenancy"].ORG_TABLES
    assert "config_baseline_checks" in bl_env["tenancy"].ORG_TABLES


def test_sha256_validation_and_cross_org_asset_rejection(bl_env):
    db, mod = bl_env["db"], bl_env["mod"]
    with db.conn() as c:
        with pytest.raises(ValueError, match="64-character hexadecimal SHA-256"):
            mod.create_config_baseline(c, bl_env["org_a"], name="Bad Hash", pinned_sha256="not-a-sha")
        with pytest.raises(ValueError, match="64-character hexadecimal SHA-256"):
            mod.create_config_baseline(c, bl_env["org_a"], name="Short Hash", pinned_sha256="a" * 63)
        with pytest.raises(ValueError, match="not found in organization"):
            mod.create_config_baseline(
                c,
                bl_env["org_a"],
                name="Cross Org Asset",
                asset_id=bl_env["asset_b"],
                pinned_sha256=_sha("valid"),
            )


def test_deterministic_drift_evaluation_and_cfg_versions_correlation(bl_env):
    db, mod = bl_env["db"], bl_env["mod"]
    with db.conn() as c:
        reg = mod.build_baseline_register(c, bl_env["org_a"], as_of=bl_env["today"])

    by_id = {b["id"]: b for b in reg["all_baselines"]}
    assert bl_env["b_beta"]["id"] not in by_id, "Org B baseline must never appear in Org A register"

    # Server aligned
    srv = by_id[bl_env["b_srv"]["id"]]
    assert srv["drift_status"] == "aligned"
    assert srv["severity"] == "info"
    assert srv["priority"] == "P3-Aligned"

    # Network device live drift from cfg_versions (critical)
    net = by_id[bl_env["b_net"]["id"]]
    assert net["drift_status"] == "drifted"
    assert net["severity"] == "critical"
    assert net["priority"] == "P0-Drifted"
    assert net["observed_source"] == "cfg_versions"

    # Golden image drifted via FIM (critical)
    img = by_id[bl_env["b_img"]["id"]]
    assert img["drift_status"] == "drifted"
    assert img["severity"] == "critical"
    assert img["priority"] == "P0-Drifted"

    # Container stale attestation
    ctr = by_id[bl_env["b_ctr"]["id"]]
    assert ctr["drift_status"] == "stale_attestation"
    assert ctr["severity"] == "medium"
    assert ctr["priority"] == "P1-Stale"
    assert ctr["days_since_attested"] == 45

    # Unchecked baseline
    unchk = by_id[bl_env["b_unchk"]["id"]]
    assert unchk["drift_status"] == "unchecked"
    assert unchk["severity"] == "low"
    assert unchk["priority"] == "P2-Unchecked"

    # Filters
    with db.conn() as c:
        at_risk = mod.build_baseline_register(c, bl_env["org_a"], drift_status="at_risk", as_of=bl_env["today"])
        assert {b["id"] for b in at_risk["baselines"]} == {
            bl_env["b_net"]["id"],
            bl_env["b_img"]["id"],
            bl_env["b_ctr"]["id"],
        }
        only_img = mod.build_baseline_register(c, bl_env["org_a"], target_type="golden_image", as_of=bl_env["today"])
        assert len(only_img["baselines"]) == 1 and only_img["baselines"][0]["id"] == bl_env["b_img"]["id"]


def test_sync_cfg_versions_and_acknowledge_drift(bl_env):
    db, mod = bl_env["db"], bl_env["mod"]
    with db.conn() as c:
        # Sync live cfg_versions into config_baseline_checks
        chk = mod.record_baseline_check(
            c,
            bl_env["org_a"],
            baseline_id=bl_env["b_net"]["id"],
            source="cfg_versions",
            sync_cfg_versions=True,
            actor="bl_isso_a",
        )
        assert chk["drift_status"] == "drifted"
        assert chk["source"] == "cfg_versions"
        assert chk["source_ref"].startswith("cfg_versions:")

        # Empty ack_reason rejected
        with pytest.raises(ValueError, match="ack_reason"):
            mod.acknowledge_baseline_drift(
                c, bl_env["org_a"], baseline_id=bl_env["b_net"]["id"], ack_reason="   ", actor="bl_isso_a"
            )

        # Valid acknowledgement transitions drifted -> acknowledged
        ack = mod.acknowledge_baseline_drift(
            c,
            bl_env["org_a"],
            baseline_id=bl_env["b_net"]["id"],
            check_id=chk["id"],
            ack_reason="Approved emergency ACL change CHG-2026-041",
            actor="bl_isso_a",
        )
        assert ack["drift_status"] == "acknowledged"
        reg = mod.build_baseline_register(c, bl_env["org_a"], as_of=bl_env["today"])
        net = next(b for b in reg["all_baselines"] if b["id"] == bl_env["b_net"]["id"])
        assert net["drift_status"] == "acknowledged"
        assert net["severity"] == "low"
        assert net["priority"] == "P2-Acknowledged"
        assert net["ack_by"] == "bl_isso_a"


def test_poam_promotion_and_dedupe(bl_env):
    db, mod = bl_env["db"], bl_env["mod"]
    with db.conn() as c:
        res1 = mod.promote_baseline_to_poam(c, bl_env["org_a"], baseline_id=bl_env["b_img"]["id"], actor="bl_isso_a")
        assert res1["promoted_count"] == 1
        assert res1["skipped_existing"] == 0
        skey = res1["promoted"][0]["source_key"]
        assert skey.startswith(f"baseline:{bl_env['b_img']['id']}:")

        # Second call must idempotently dedupe via conmon_poam_links
        res2 = mod.promote_baseline_to_poam(c, bl_env["org_a"], baseline_id=bl_env["b_img"]["id"], actor="bl_isso_a")
        assert res2["promoted_count"] == 0
        assert res2["skipped_existing"] == 1

        # Stale attestation can also be promoted individually
        res3 = mod.promote_baseline_to_poam(c, bl_env["org_a"], baseline_id=bl_env["b_ctr"]["id"], actor="bl_isso_a")
        assert res3["promoted_count"] == 1
        assert res3["promoted"][0]["source_key"] == f"baseline:{bl_env['b_ctr']['id']}:stale"


def test_cm2_cm6_evidence_emission_and_reattestation(bl_env):
    db, mod = bl_env["db"], bl_env["mod"]
    ev = mod.emit_baseline_evidence(bl_env["org_a"], actor="bl_isso_a", as_of=bl_env["today"])
    assert ev["sha256"] and len(ev["sha256"]) == 64
    assert ev["evidence_artifact_id"]
    assert ev["re_attested_count"] >= 1

    with db.conn() as c:
        art = c.execute(
            "SELECT id, sha256 FROM evidence_vault_artifacts WHERE id=? AND org_id=?",
            (ev["evidence_artifact_id"], bl_env["org_a"]),
        ).fetchone()
        assert art is not None
        assert art["sha256"] == ev["sha256"]

        links = c.execute(
            "SELECT control_id FROM evidence_vault_links WHERE artifact_id=?",
            (ev["evidence_artifact_id"],),
        ).fetchall()
        ctrl_ids = {r["control_id"] for r in links}
        assert {"CM-2", "CM-6"}.issubset(ctrl_ids)

        ae = c.execute(
            "SELECT event_type, sha256 FROM auto_evidence_events WHERE org_id=? AND event_type='config_baseline' ORDER BY id DESC LIMIT 1",
            (bl_env["org_a"],),
        ).fetchone()
        assert ae is not None
        assert ae["sha256"] == ev["sha256"]

        # Aligned server baseline had last_attested_at refreshed to today
        srv_row = c.execute(
            "SELECT last_attested_at FROM config_baselines WHERE id=?",
            (bl_env["b_srv"]["id"],),
        ).fetchone()
        assert srv_row["last_attested_at"] == bl_env["today"].isoformat()


def test_ui_rbac_strict_csp_and_exports(bl_env):
    app = bl_env["app"]

    # Unauthorized role gets 403
    unauth = _login_client(app, "bl_unauth_a", "BaselinePass!2026")
    r_403 = unauth.get("/compliance/config-baselines")
    assert r_403.status_code == 403

    # Authorized ISSO gets 200 with strict CSP + WCAG
    isso = _login_client(app, "bl_isso_a", "BaselinePass!2026")
    r = isso.get("/compliance/config-baselines")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    assert "Hardened Golden AMI 2026.12" in r.text
    assert "Beta Tenant Secret Baseline" not in r.text

    # Compliance hub links to /compliance/config-baselines
    r_hub = isso.get("/compliance")
    assert r_hub.status_code == 200
    assert "/compliance/config-baselines" in r_hub.text

    # Formula-safe CSV export
    r_csv = isso.get("/compliance/config-baselines/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert any(row["name"].startswith("'=CMD|") for row in rows), "Formula injection must be escaped with leading apostrophe"
    assert all("Beta Tenant Secret Baseline" not in row["name"] for row in rows)

    # Canonical SHA-256 JSON export
    r_json = isso.get("/compliance/config-baselines/export.json")
    assert r_json.status_code == 200
    j = r_json.json()
    digest = j.pop("sha256")
    recomputed = hashlib.sha256(
        json.dumps(j, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    assert digest == recomputed
    assert j["nist_controls"] == ["CM-2", "CM-6"]

    # Offline ReportLab PDF export
    r_pdf = isso.get("/compliance/config-baselines/export.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 1000

    # UI POST create with CSRF
    csrf = _extract_csrf(r.text)
    r_post = isso.post(
        "/compliance/config-baselines/create",
        data={
            "csrf_token": csrf,
            "name": "UI Pinned Server Baseline",
            "target_type": "server",
            "pinned_sha256": _sha("ui-pinned-server-v1"),
            "baseline_version": "1.0",
            "review_cadence_days": "90",
        },
        follow_redirects=False,
    )
    assert r_post.status_code == 303
    assert "msg=" in r_post.headers["location"]


def test_api_v1_list_create_idempotency_and_tenant_isolation(bl_env):
    cl = bl_env["client"]
    hdr_a = {"Authorization": f"Bearer {bl_env['tok_a']}"}
    hdr_b = {"Authorization": f"Bearer {bl_env['tok_b']}"}

    # GET list (Org A)
    r_get = cl.get("/api/v1/compliance/config-baselines", headers=hdr_a)
    assert r_get.status_code == 200, r_get.text
    body = r_get.json()
    assert "items" in body and "summary" in body
    assert all(it["org_id"] == bl_env["org_a"] for it in body["items"])

    # Cross-org filter forbidden
    r_cross = cl.get(f"/api/v1/compliance/config-baselines?org_id={bl_env['org_b']}", headers=hdr_a)
    assert r_cross.status_code == 403

    # POST invalid SHA-256 -> 422 ErrorEnvelope
    r_bad = cl.post(
        "/api/v1/compliance/config-baselines",
        headers=hdr_a,
        json={"name": "Bad API Baseline", "target_type": "server", "pinned_sha256": "z" * 64},
    )
    assert r_bad.status_code == 422
    assert "error" in r_bad.json()

    # POST valid + Idempotency-Key replay
    idem = f"idem-cfgbl-{os.urandom(6).hex()}"
    payload = {
        "name": "API Golden Container Baseline",
        "target_type": "container",
        "image_ref": "oci://registry.example.test/api/worker:1.2",
        "pinned_sha256": _sha("api-golden-container-1.2"),
        "observed_sha256": _sha("api-golden-container-1.2"),
        "baseline_version": "1.2",
        "owner_name": "API CI",
    }
    r_c1 = cl.post(
        "/api/v1/compliance/config-baselines",
        headers={**hdr_a, "Idempotency-Key": idem},
        json=payload,
    )
    assert r_c1.status_code == 201, r_c1.text
    j1 = r_c1.json()
    assert j1["idempotent_replay"] is False
    assert j1["baseline"]["drift_status"] == "aligned"
    assert j1["initial_check"] is not None

    r_c2 = cl.post(
        "/api/v1/compliance/config-baselines",
        headers={**hdr_a, "Idempotency-Key": idem},
        json=payload,
    )
    assert r_c2.status_code == 200, r_c2.text
    assert r_c2.headers.get("Idempotent-Replayed") == "true"
    j2 = r_c2.json()
    assert j2["idempotent_replay"] is True
    assert j2["baseline"]["id"] == j1["baseline"]["id"]

    # Org B token only sees Org B baselines
    r_b = cl.get("/api/v1/compliance/config-baselines", headers=hdr_b)
    assert r_b.status_code == 200
    items_b = r_b.json()["items"]
    assert len(items_b) >= 1
    assert all(it["org_id"] == bl_env["org_b"] for it in items_b)
