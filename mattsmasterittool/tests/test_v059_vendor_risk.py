"""Comprehensive test suite for Third-Party Vendor Risk & TPRM Assessment Tracker (NIST SR-6 / SA-9)."""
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
            (org_id, name, cid, db.hashpw(sec), scopes, "tprm-test", db.now()),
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
    m = re.search(r'name="csrf_token"s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m2 = re.search(r'name="csrf-token"s+content="([^"]+)"', html)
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
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v059-tprm-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import conmon, tenancy, vendor_risk
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    now_dt = datetime.now(timezone.utc)
    expired_dt = (now_dt - timedelta(days=15)).strftime("%Y-%m-%d")
    exp30_dt = (now_dt + timedelta(days=12)).strftime("%Y-%m-%d")
    exp90_dt = (now_dt + timedelta(days=60)).strftime("%Y-%m-%d")
    current_dt = (now_dt + timedelta(days=240)).strftime("%Y-%m-%d")
    issued_dt = (now_dt - timedelta(days=200)).strftime("%Y-%m-%d")

    with db.conn() as c:
        vendor_risk._ensure_schema(c)
        conmon._ensure_action_loop_schema(c)
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(911, 'TPRM Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(912, 'TPRM Beta Org')")
        org_a = 911
        org_b = 912

        # Org A vendors covering all 5 buckets + CSV formula injection test
        v_expired = vendor_risk.create_vendor_profile(
            c, org_a,
            vendor_name="Acme Cloud Holdings",
            category="cloud",
            criticality="critical",
            data_sensitivity_csv="CUI,PII",
            owner_name="Alice Ops",
            owner_email="alice@example.test",
            contract_ref="MSA-2026-101",
            actor="seed",
            initial_attestation={
                "attestation_type": "fedramp_mod",
                "issuer": "Independent 3PAO",
                "report_ref": "FR-MOD-2025-99",
                "issued_date": issued_dt,
                "expires_date": expired_dt,
            },
        )
        v_exp30 = vendor_risk.create_vendor_profile(
            c, org_a,
            vendor_name="Northwind SaaS Corp",
            category="saas",
            criticality="high",
            data_sensitivity_csv="PHI",
            owner_name="Bob Sec",
            contract_ref="MSA-2026-102",
            actor="seed",
            initial_attestation={
                "attestation_type": "soc2_type2",
                "issuer": "Independent CPA",
                "report_ref": "SOC2-2025-11",
                "issued_date": issued_dt,
                "expires_date": exp30_dt,
            },
        )
        v_exp90 = vendor_risk.create_vendor_profile(
            c, org_a,
            vendor_name="Contoso Data Services",
            category="msp",
            criticality="medium",
            data_sensitivity_csv="FTI",
            owner_name="Cara Eng",
            contract_ref="MSA-2026-103",
            actor="seed",
            initial_attestation={
                "attestation_type": "iso27001",
                "issuer": "ISO Registrar",
                "report_ref": "ISO-2025-42",
                "issued_date": issued_dt,
                "expires_date": exp90_dt,
            },
        )
        v_missing = vendor_risk.create_vendor_profile(
            c, org_a,
            vendor_name="Fabrikam Managed Ops",
            category="subcontractor",
            criticality="high",
            data_sensitivity_csv="PII",
            owner_name="Dan Risk",
            contract_ref="SUB-2026-201",
            actor="seed",
        )
        v_current = vendor_risk.create_vendor_profile(
            c, org_a,
            vendor_name="Tailspin Analytics LLC",
            category="saas",
            criticality="low",
            data_sensitivity_csv="NONE",
            owner_name="Eve PM",
            contract_ref="MSA-2026-104",
            actor="seed",
            initial_attestation={
                "attestation_type": "hecvat",
                "issuer": "Self-Attested Review",
                "report_ref": "HEC-2026-07",
                "issued_date": issued_dt,
                "expires_date": current_dt,
            },
        )
        v_formula = vendor_risk.create_vendor_profile(
            c, org_a,
            vendor_name="=CMD|'/C calc'!A0",
            category="other",
            criticality="low",
            data_sensitivity_csv="NONE",
            owner_name="+SUM(A1:A2)",
            actor="seed",
        )

        # Org B vendor (must stay isolated from Org A)
        v_org_b = vendor_risk.create_vendor_profile(
            c, org_b,
            vendor_name="Adventure Hardware Inc",
            category="hardware",
            criticality="critical",
            data_sensitivity_csv="CUI",
            owner_name="Zed Beta",
            actor="seed",
            initial_attestation={
                "attestation_type": "cmmc",
                "issuer": "C3PAO Beta",
                "report_ref": "CMMC-B-01",
                "issued_date": issued_dt,
                "expires_date": expired_dt,
            },
        )

    isso_pw = "TprmIsso!2026#9"
    hd_pw = "TprmHelp!2026#9"
    _ensure_user(db, "tprm_isso_a", isso_pw, org_a, "ISSO", member_role="tenant_admin")
    _ensure_user(db, "tprm_helpdesk_a", hd_pw, org_a, "Help Desk", member_role="readonly")

    tok_a_read = _make_token(client, db, "tprm_a_read", org_a, "compliance:read")
    tok_a_write = _make_token(client, db, "tprm_a_write", org_a, "compliance:read compliance:write")
    tok_b_read = _make_token(client, db, "tprm_b_read", org_b, "compliance:read")

    ns = SimpleNamespace(
        app=main_mod.app,
        client=client,
        db=db,
        conmon=conmon,
        tenancy=tenancy,
        vendor_risk=vendor_risk,
        org_a=org_a,
        org_b=org_b,
        v_expired=v_expired,
        v_exp30=v_exp30,
        v_exp90=v_exp90,
        v_missing=v_missing,
        v_current=v_current,
        v_formula=v_formula,
        v_org_b=v_org_b,
        isso_pw=isso_pw,
        hd_pw=hd_pw,
        tok_a_read=tok_a_read,
        tok_a_write=tok_a_write,
        tok_b_read=tok_b_read,
        now_dt=now_dt,
        current_dt=current_dt,
    )
    yield ns
    client.__exit__(None, None, None)


def test_tenancy_registration_and_classification_and_filters(env):
    for tbl in ("vendor_risk_profiles", "vendor_attestations", "vendor_risk_reviews"):
        assert tbl in env.tenancy.ORG_TABLES

    reg = env.vendor_risk.load_org_vendor_risk(env.org_a, as_of=env.now_dt)
    by_name = {i["vendor_name"]: i for i in reg["items"]}

    # Org B vendor must NEVER appear in Org A
    assert "Adventure Hardware Inc" not in by_name

    # Deterministic bucket, priority, and severity checks
    assert by_name["Acme Cloud Holdings"]["bucket"] == "expired"
    assert by_name["Acme Cloud Holdings"]["priority"] == "P0-Expired"
    assert by_name["Acme Cloud Holdings"]["severity"] == "critical"

    assert by_name["Northwind SaaS Corp"]["bucket"] == "expiring_30d"
    assert by_name["Northwind SaaS Corp"]["priority"] == "P1-30d"
    assert by_name["Northwind SaaS Corp"]["severity"] == "high"

    assert by_name["Contoso Data Services"]["bucket"] == "expiring_90d"
    assert by_name["Contoso Data Services"]["priority"] == "P2-90d"
    assert by_name["Contoso Data Services"]["severity"] == "medium"

    assert by_name["Fabrikam Managed Ops"]["bucket"] == "missing_attestation"
    assert by_name["Fabrikam Managed Ops"]["priority"] == "P0-Missing"
    assert by_name["Fabrikam Managed Ops"]["severity"] == "high"

    assert by_name["Tailspin Analytics LLC"]["bucket"] == "current"
    assert by_name["Tailspin Analytics LLC"]["priority"] == "P3-Current"
    assert by_name["Tailspin Analytics LLC"]["severity"] == "info"

    # Sensitivity filter (PII / PHI / CUI / FTI)
    cui_only = env.vendor_risk.load_org_vendor_risk(env.org_a, sensitivity="CUI", as_of=env.now_dt)
    assert [i["vendor_name"] for i in cui_only["items"]] == ["Acme Cloud Holdings"]

    phi_only = env.vendor_risk.load_org_vendor_risk(env.org_a, sensitivity="PHI", as_of=env.now_dt)
    assert [i["vendor_name"] for i in phi_only["items"]] == ["Northwind SaaS Corp"]

    fti_only = env.vendor_risk.load_org_vendor_risk(env.org_a, sensitivity="FTI", as_of=env.now_dt)
    assert [i["vendor_name"] for i in fti_only["items"]] == ["Contoso Data Services"]

    # Bucket filter at_risk
    at_risk = env.vendor_risk.load_org_vendor_risk(env.org_a, bucket="at_risk", as_of=env.now_dt)
    assert len(at_risk["items"]) == 4


def test_poam_promotion_conmon_sla_and_idempotency(env):
    with env.db.conn() as c:
        res1 = env.vendor_risk.promote_vendor_risk_to_poam(
            c, env.org_a, actor="tprm_isso_a", as_of=env.now_dt
        )
    # Promotes expired (Acme), expiring_30d (Northwind), and missing_attestation (Fabrikam)
    assert res1["promoted"] == 3
    assert res1["skipped_existing"] == 0
    promoted_keys = {i["source_key"] for i in res1["items"]}
    assert any(k.endswith(":missing") for k in promoted_keys)

    # Verify poam_items and conmon_poam_links written with SR-6 / SA-9
    with env.db.conn() as c:
        links = c.execute(
            "SELECT * FROM conmon_poam_links WHERE org_id=? AND source_table='tprm'",
            (env.org_a,),
        ).fetchall()
        assert len(links) == 3
        poam_row = c.execute(
            "SELECT security_control, scheduled_completion FROM poam_items WHERE id=?",
            (int(links[0]["poam_id"]),),
        ).fetchone()
        assert poam_row["security_control"] == "SR-6 / SA-9"
        assert re.match(r"^\d{4}-\d{2}-\d{2}$", poam_row["scheduled_completion"])

        # Audit log written
        aud = c.execute(
            "SELECT action FROM audit WHERE org_id=? AND action LIKE '%vendor risk finding%'",
            (env.org_a,),
        ).fetchall()
        assert len(aud) >= 1

        # Second call is idempotent (0 promoted, 3 skipped)
        res2 = env.vendor_risk.promote_vendor_risk_to_poam(
            c, env.org_a, actor="tprm_isso_a", as_of=env.now_dt
        )
    assert res2["promoted"] == 0
    assert res2["skipped_existing"] == 3


def test_review_and_sha256_sr6_sa9_evidence_emission(env):
    vid = int(env.v_expired["id"])
    rev = env.vendor_risk.record_vendor_review(
        env.org_a,
        vid,
        reviewer="tprm_isso_a",
        decision="conditional",
        risk_score=78,
        findings_summary="FedRAMP Moderate package expired; POA&M tracking renewal.",
        actor="tprm_isso_a",
    )
    assert rev["decision"] == "conditional"
    assert rev["risk_score"] == 78
    assert rev["evidence_artifact_id"] is not None
    assert re.fullmatch(r"[0-9a-f]{64}", rev["evidence_sha256"])

    with env.db.conn() as c:
        art = c.execute(
            "SELECT id, sha256, org_id FROM evidence_vault_artifacts WHERE id=?",
            (int(rev["evidence_artifact_id"]),),
        ).fetchone()
        assert art is not None
        assert int(art["org_id"]) == env.org_a
        links = c.execute(
            "SELECT control_id FROM evidence_vault_links WHERE artifact_id=?",
            (int(rev["evidence_artifact_id"]),),
        ).fetchall()
        ctrl_ids = {str(r["control_id"]).upper() for r in links}
        assert "SR-6" in ctrl_ids
        assert "SA-9" in ctrl_ids

        ae = c.execute(
            "SELECT event_type, sha256 FROM auto_evidence_events WHERE org_id=? AND source_id=?",
            (env.org_a, f"tprm-review-{rev['id']}"),
        ).fetchone()
        assert ae is not None
        assert ae["event_type"] == "vendor_risk_review"
        assert ae["sha256"] == rev["evidence_sha256"]

    # Snapshot evidence is idempotent on same day
    snap1 = env.vendor_risk.emit_vendor_snapshot_evidence(env.org_a, vid, actor="tprm_isso_a", as_of=env.now_dt)
    snap2 = env.vendor_risk.emit_vendor_snapshot_evidence(env.org_a, vid, actor="tprm_isso_a", as_of=env.now_dt)
    assert snap1["evidence_artifact_id"] == snap2["evidence_artifact_id"]
    assert snap2.get("deduplicated") is True


def test_ui_rbac_strict_csp_wcag_and_exports(env):
    # Unauthorized role (Help Desk) receives 403
    hd_cl = _login_client(env.app, "tprm_helpdesk_a", env.hd_pw)
    r403 = hd_cl.get("/compliance/vendor-risk")
    assert r403.status_code == 403

    # Authorized ISSO receives 200 with strict CSP + WCAG
    isso_cl = _login_client(env.app, "tprm_isso_a", env.isso_pw)
    r200 = isso_cl.get("/compliance/vendor-risk")
    assert r200.status_code == 200
    assert "Acme Cloud Holdings" in r200.text
    assert "Adventure Hardware Inc" not in r200.text
    _assert_strict_csp_and_wcag(r200.text)

    # Formula-safe CSV export
    rcsv = isso_cl.get("/compliance/vendor-risk/export.csv")
    assert rcsv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(rcsv.text)))
    formula_rows = [r for r in rows if "calc" in r["vendor_name"]]
    assert len(formula_rows) == 1
    assert formula_rows[0]["vendor_name"].startswith("'=CMD")
    assert formula_rows[0]["owner_name"].startswith("'+SUM")
    assert all(r["vendor_name"] != "Adventure Hardware Inc" for r in rows)

    # Canonical SHA-256 JSON export
    rjson = isso_cl.get("/compliance/vendor-risk/export.json")
    assert rjson.status_code == 200
    doc = rjson.json()
    digest = doc.pop("sha256")
    expected = hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    assert digest == expected
    assert doc["nist_controls"] == ["SR-6", "SA-9"]


def test_rest_api_v1_contract_idempotency_and_isolation(env):
    # GET list for Org A
    r = env.client.get(
        "/api/v1/compliance/vendor-risk",
        params={"org_id": env.org_a, "bucket": "at_risk"},
        headers={"Authorization": f"Bearer {env.tok_a_read}"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert "items" in body and "summary" in body
    assert all(i["org_id"] == env.org_a for i in body["items"])
    assert body["summary"]["expired_count"] == 1

    # Cross-tenant GET must be rejected with 403
    r_cross = env.client.get(
        "/api/v1/compliance/vendor-risk",
        params={"org_id": env.org_b},
        headers={"Authorization": f"Bearer {env.tok_a_read}"},
    )
    assert r_cross.status_code == 403

    # POST create with Idempotency-Key + replay
    idem = f"tprm-idem-{os.urandom(4).hex()}"
    payload = {
        "vendor_name": "Woodgrove Storage Corp",
        "category": "cloud",
        "criticality": "high",
        "data_sensitivity_csv": "PII,CUI",
        "owner_name": "Grace API",
        "contract_ref": "MSA-2026-999",
        "initial_attestation": {
            "attestation_type": "soc2_type2",
            "issuer": "Independent Auditor",
            "report_ref": "SOC2-WG-2026",
            "expires_date": env.current_dt,
        },
    }
    p1 = env.client.post(
        "/api/v1/compliance/vendor-risk",
        params={"org_id": env.org_a},
        json=payload,
        headers={
            "Authorization": f"Bearer {env.tok_a_write}",
            "Idempotency-Key": idem,
        },
    )
    assert p1.status_code == 201, p1.text
    d1 = p1.json()
    assert d1["idempotent_replay"] is False
    assert d1["vendor"]["vendor_name"] == "Woodgrove Storage Corp"
    assert len(d1["attestations"]) == 1

    # Replay returns 200 with Idempotent-Replayed: true and exact same vendor id
    p2 = env.client.post(
        "/api/v1/compliance/vendor-risk",
        params={"org_id": env.org_a},
        json=payload,
        headers={
            "Authorization": f"Bearer {env.tok_a_write}",
            "Idempotency-Key": idem,
        },
    )
    assert p2.status_code == 200, p2.text
    assert p2.headers.get("Idempotent-Replayed") == "true"
    assert p2.json()["vendor"]["id"] == d1["vendor"]["id"]

    # Validation error returns 422 ErrorEnvelope
    p_bad = env.client.post(
        "/api/v1/compliance/vendor-risk",
        params={"org_id": env.org_a},
        json={"vendor_name": "Invalid Tier Corp", "criticality": "extreme"},
        headers={"Authorization": f"Bearer {env.tok_a_write}"},
    )
    assert p_bad.status_code == 422
    assert "error" in p_bad.json()

    # Org B token only sees Org B vendor
    rb = env.client.get(
        "/api/v1/compliance/vendor-risk",
        params={"org_id": env.org_b},
        headers={"Authorization": f"Bearer {env.tok_b_read}"},
    )
    assert rb.status_code == 200
    assert [i["vendor_name"] for i in rb.json()["items"]] == ["Adventure Hardware Inc"]
