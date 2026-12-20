"""Comprehensive tests for Audit Evidence Automation (Evidence Vault + Local OCR/SHA-256,
Guided Class-C Evidence Capture + Renewal Reminders, and OSCAL assessment-results Diffing)."""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import shutil
import sys
import tempfile

import pytest
from fastapi.testclient import TestClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _sample_png() -> bytes:
    return b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 17 + b"IEND\xaeB\x60\x82"


def _sample_jpeg() -> bytes:
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def _sample_webp() -> bytes:
    return b"RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x00" + b"\x00" * 12


def _sample_pdf(text: str = "Firewall Rule Audit 198.51.100.10 Approved") -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length 64 >> stream\nBT /F1 12 Tf (" + text.encode("latin-1") + b") Tj ET\nendstream endobj\n"
        b"%%EOF\n"
    )


def _oscal_ar(findings: list[tuple[str, str, str, str]]) -> dict:
    return {
        "assessment-results": {
            "uuid": "11111111-2222-3333-4444-555555555555",
            "metadata": {
                "title": "Lab Assessment Results",
                "last-modified": "2026-12-19T00:00:00Z",
                "version": "1.0",
                "oscal-version": "1.1.2",
            },
            "results": [
                {
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "title": "Host 192.0.2.10 Assessment",
                    "start": "2026-12-19T00:00:00Z",
                    "findings": [
                        {
                            "uuid": f"f-{idx}",
                            "title": title,
                            "description": f"Control {cid} evaluated on 192.0.2.10",
                            "target": {
                                "type": "objective-id",
                                "target-id": cid,
                                "status": {"state": state, "reason": reason},
                            },
                        }
                        for idx, (cid, title, state, reason) in enumerate(findings, 1)
                    ],
                }
            ],
        }
    }


@pytest.fixture(scope="module")
def app_env():
    """Boot MMIT against an isolated temporary SQLite DB and DATA_DIR."""
    tmpdir = tempfile.mkdtemp(prefix="mmit-evauto-test-")
    old_db = os.environ.get("ITOPS_DB")
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "itops.db")

    import app.db as db
    db.DB_PATH = os.environ["ITOPS_DB"]
    db.DATA_DIR = tmpdir

    import app.main as main
    import app.p4 as p4
    import app.p4.evidence_auto as ea
    import app.p4.tenancy as ten

    db.init()
    p4.init13()
    ea.migrate()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Tenant')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta Tenant')")


    def _mk_user(username: str, groups: str, org_id: int):
        pw = db.hashpw("Str0ngTestPass!2026")
        db.ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source) VALUES(?,?,?,?,?,'local')",
            (username, pw, username, f"{username}@example.test", groups),
        )
        db.ex("DELETE FROM org_members WHERE username=?", (username,))
        db.ex("INSERT OR REPLACE INTO org_members(org_id, username, role) VALUES(?,?,?)", (org_id, username, "member"))
        return username

    _mk_user("isso_a", "ISSO", 1)
    _mk_user("auditor_a", "Auditor", 1)
    _mk_user("isso_b", "ISSO", 2)

    def _mk_token(tok_str: str, org_id: int, scopes: str, client_id: str):
        th = hashlib.sha256(tok_str.encode()).hexdigest()
        db.ex(
            "INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, created) VALUES(?,?,?,?,?,'pat',?)",
            (th, client_id, org_id, scopes, 4102444800.0, db.now()),
        )
        return tok_str

    tok_org1_rw = _mk_token("mmit_pat_org1_rw_token_test_001", 1, "compliance:read compliance:write", "cli-org1-rw")
    tok_org1_ro = _mk_token("mmit_pat_org1_ro_token_test_002", 1, "compliance:read", "cli-org1-ro")
    tok_org2_rw = _mk_token("mmit_pat_org2_rw_token_test_003", 2, "compliance:read compliance:write", "cli-org2-rw")

    client = TestClient(main.app)
    yield {
        "client": client,
        "db": db,
        "ea": ea,
        "ten": ten,
        "tmpdir": tmpdir,
        "tok_org1_rw": tok_org1_rw,
        "tok_org1_ro": tok_org1_ro,
        "tok_org2_rw": tok_org2_rw,
    }

    if old_db is None:
        os.environ.pop("ITOPS_DB", None)
    else:
        os.environ["ITOPS_DB"] = old_db
    shutil.rmtree(tmpdir, ignore_errors=True)


def _login(client: TestClient, username: str) -> str:
    r = client.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r.text)
    csrf = m.group(1) if m else ""
    resp = client.post(
        "/login",
        data={"username": username, "password": "Str0ngTestPass!2026", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), resp.text
    r2 = client.get("/evidence/vault")
    m2 = re.search(r'name="csrf_token"\s+value="([^"]+)"', r2.text)
    return m2.group(1) if m2 else csrf


def test_b24_magic_bytes_and_validation(app_env):
    ea = app_env["ea"]
    assert ea.validate_evidence_bytes("shot.png", _sample_png()) == ("png", "image/png")
    assert ea.validate_evidence_bytes("photo.jpg", _sample_jpeg()) == ("jpeg", "image/jpeg")
    assert ea.validate_evidence_bytes("cap.webp", _sample_webp()) == ("webp", "image/webp")
    assert ea.validate_evidence_bytes("report.pdf", _sample_pdf()) == ("pdf", "application/pdf")
    assert ea.validate_evidence_bytes("notes.txt", b"Plain text audit note\n") == ("txt", "text/plain")

    with pytest.raises(ValueError, match="empty"):
        ea.validate_evidence_bytes("empty.png", b"")
    with pytest.raises(ValueError, match="limit"):
        ea.validate_evidence_bytes("big.txt", b"a" * (ea.MAX_EVIDENCE_BYTES + 1))
    with pytest.raises(ValueError, match="magic bytes"):
        ea.validate_evidence_bytes("fake.png", b"<html><script>alert(1)</script></html>")
    with pytest.raises(ValueError, match="allowed evidence format"):
        ea.validate_evidence_bytes("evil.txt", b"MZ\x90\x00\x03\x00binary")
    with pytest.raises(ValueError, match="does not match"):
        ea.validate_evidence_bytes("mismatch.pdf", _sample_png())


def test_b24_ingest_sha256_path_safety_pdf_ocr_and_verify(app_env, monkeypatch):
    ea = app_env["ea"]
    tmpdir = app_env["tmpdir"]

    pdf_bytes = _sample_pdf("NIST AC-2 Quarterly Access Review Approved")
    art_pdf = ea.ingest_evidence_artifact(
        org_id=1,
        filename="../../etc/passwd_review.pdf",
        data=pdf_bytes,
        uploaded_by="isso_a",
        title="Quarterly Access Review PDF",
        framework_key="nist-800-53",
        control_id="AC-2",
        assessment_ref="ATO-2026-Q4",
    )
    assert art_pdf["sha256"] == hashlib.sha256(pdf_bytes).hexdigest()
    assert art_pdf["file_kind"] == "pdf"
    assert art_pdf["ocr_status"] == "ok"
    assert "Quarterly Access Review" in art_pdf["extracted_text"]
    assert len(art_pdf["links"]) == 1
    assert art_pdf["links"][0]["control_id"] == "AC-2"

    expected_disk = os.path.join(tmpdir, "evidence_vault", "1", f"{art_pdf['id']}.pdf")
    assert os.path.isfile(expected_disk)
    assert os.path.realpath(expected_disk).startswith(os.path.realpath(tmpdir))

    monkeypatch.setattr(shutil, "which", lambda _cmd: None)
    png_bytes = _sample_png()
    art_png = ea.ingest_evidence_artifact(
        org_id=1,
        filename="console.png",
        data=png_bytes,
        uploaded_by="isso_a",
        title="Console Screenshot",
    )
    assert art_png["sha256"] == hashlib.sha256(png_bytes).hexdigest()
    assert art_png["ocr_engine"] == "unavailable"
    assert art_png["ocr_status"] == "unavailable"
    assert art_png["extracted_text"] == ""

    v_ok = ea.verify_artifact_integrity(art_pdf["id"], allowed_orgs={1}, actor="isso_a")
    assert v_ok["verified_ok"] is True
    assert v_ok["reason"] == "ok"

    with open(expected_disk, "ab") as fh:
        fh.write(b"X")
    v_bad = ea.verify_artifact_integrity(art_pdf["id"], allowed_orgs={1}, actor="isso_a")
    assert v_bad["verified_ok"] is False
    assert v_bad["reason"] == "sha256_mismatch"

    with open(expected_disk, "wb") as fh:
        fh.write(pdf_bytes)
    assert ea.verify_artifact_integrity(art_pdf["id"], allowed_orgs={1}, actor="isso_a")["verified_ok"] is True

    assert ea.get_artifact(art_pdf["id"], allowed_orgs={2}) is None
    with pytest.raises(LookupError):
        ea.verify_artifact_integrity(art_pdf["id"], allowed_orgs={2}, actor="isso_b")


def test_b25_class_c_guided_capture_expiry_and_reminders(app_env):
    ea = app_env["ea"]
    ref_now = dt.datetime(2026, 12, 19, 12, 0, 0, tzinfo=dt.timezone.utc)

    overdue = ea.create_class_c_capture(
        org_id=1,
        framework_key="nist-800-53",
        control_id="PE-2",
        title="Physical Access Roster Review",
        attestation_prompt="Confirm physical access list matches active staff.",
        checklist=["Signed cage log", "Badge audit export"],
        owner="isso_a",
        cadence_days=90,
        due_soon_days=14,
        next_due_ts=(ref_now - dt.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        created_by="isso_a",
    )
    due_soon = ea.create_class_c_capture(
        org_id=1,
        framework_key="nist-800-53",
        control_id="AT-2",
        title="Annual Security Awareness Training",
        checklist=["Training completion CSV"],
        owner="isso_a",
        cadence_days=365,
        due_soon_days=14,
        next_due_ts=(ref_now + dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        created_by="isso_a",
    )
    current = ea.create_class_c_capture(
        org_id=1,
        framework_key="nist-800-53",
        control_id="CP-4",
        title="Contingency Plan Tabletop Exercise",
        checklist=["After-action report"],
        owner="isso_a",
        cadence_days=180,
        due_soon_days=14,
        next_due_ts=(ref_now + dt.timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        created_by="isso_a",
    )

    assert ea.get_class_c_capture(overdue["id"], {1}, now_dt=ref_now)["status"] == "Overdue"
    assert ea.get_class_c_capture(due_soon["id"], {1}, now_dt=ref_now)["status"] == "Due Soon"
    assert ea.get_class_c_capture(current["id"], {1}, now_dt=ref_now)["status"] == "Current"

    reminders = ea.list_renewal_reminders({1}, now_dt=ref_now)
    rem_ids = [r["id"] for r in reminders]
    assert overdue["id"] in rem_ids
    assert due_soon["id"] in rem_ids
    assert current["id"] not in rem_ids
    assert rem_ids.index(overdue["id"]) < rem_ids.index(due_soon["id"])

    art = ea.ingest_evidence_artifact(
        org_id=1,
        filename="cage_log.txt",
        data=b"2026-12-19 Physical access log verified by ISSO.\n",
        uploaded_by="isso_a",
        title="Cage Log Dec 2026",
    )
    updated = ea.record_class_c_capture(
        capture_id=overdue["id"],
        allowed_orgs={1},
        actor="isso_a",
        checked_labels=["Signed cage log", "Badge audit export"],
        attestation_note="All badges verified against active roster.",
        attach_artifact_ids=[art["id"]],
        now_dt=ref_now,
    )
    assert updated["status"] == "Current"
    assert updated["checklist_done"] == 2
    assert updated["artifact_count"] == 1
    assert updated["last_captured_ts"] == "2026-12-19T12:00:00Z"

    assert ea.get_class_c_capture(overdue["id"], {2}, now_dt=ref_now) is None
    with pytest.raises(LookupError):
        ea.record_class_c_capture(capture_id=overdue["id"], allowed_orgs={2}, actor="isso_b")


def test_b26_oscal_diff_and_csv_formula_safety(app_env):
    ea = app_env["ea"]
    base = _oscal_ar([
        ("AC-2", "Account Management", "not-satisfied", "Stale accounts present"),
        ("AU-2", "Event Logging", "satisfied", "Syslog verified"),
        ("SC-7", "Boundary Protection", "satisfied", "Firewall rules current"),
        ("CM-6", "Configuration Settings", "not-satisfied", "Legacy setting"),
    ])
    curr = _oscal_ar([
        ("AC-2", "Account Management", "satisfied", "Stale accounts removed"),
        ("AU-2", "Event Logging", "not-satisfied", "=cmd|' /C calc'!A0"),
        ("SC-7", "Boundary Protection", "satisfied", "Firewall rules current"),
        ("IA-2", "+SUM(A1:A5) Multifactor Auth", "satisfied", "@IMPORTXML('http://198.51.100.5/x')"),
    ])

    saved = ea.save_oscal_diff(
        org_id=1,
        title="Q3 vs Q4 Assessment",
        baseline_doc=base,
        current_doc=curr,
        baseline_label="Q3-2026",
        current_label="Q4-2026",
        created_by="isso_a",
    )
    assert saved["newly_passing_count"] == 1
    assert saved["newly_failing_count"] == 1
    assert saved["unchanged_count"] == 1
    assert saved["added_count"] == 1
    assert saved["removed_count"] == 1
    assert [r["control_id"] for r in saved["newly_passing"]] == ["AC-2"]
    assert [r["control_id"] for r in saved["newly_failing"]] == ["AU-2"]
    assert [r["control_id"] for r in saved["added"]] == ["IA-2"]
    assert [r["control_id"] for r in saved["removed"]] == ["CM-6"]
    assert saved["summary"]["baseline_pass_rate"] == 50.0
    assert saved["summary"]["current_pass_rate"] == 75.0
    assert saved["summary"]["pass_rate_delta"] == 25.0

    csv_text = ea.oscal_diff_to_csv(saved)
    assert "'=cmd|' /C calc'!A0" in csv_text
    assert "'+SUM(A1:A5) Multifactor Auth" in csv_text
    assert "'@IMPORTXML('http://198.51.100.5/x')" in csv_text

    with pytest.raises(ValueError, match="results"):
        ea.diff_oscal_assessment_results({"invalid": True}, curr)

    assert ea.get_oscal_diff(saved["id"], {2}) is None


def test_ui_csp_safety_and_rbac(app_env):
    client = app_env["client"]

    csrf_aud = _login(client, "auditor_a")
    for path in ("/evidence/vault", "/evidence/class-c", "/evidence/oscal-diff"):
        r = client.get(path)
        assert r.status_code == 200, f"{path} returned {r.status_code}"
        assert not re.search(r"\bB-(?:24|25|26)\b", r.text), f"Internal build ID leaked in {path}"

    for tmpl in ("evidence_vault.html", "evidence_class_c.html", "evidence_oscal_diff.html"):
        raw = open(os.path.join(ROOT, "app", "templates", tmpl)).read()
        assert "<script" not in raw.lower(), f"Inline script in {tmpl}"
        assert 'style="' not in raw.lower(), f"Inline style in {tmpl}"
        assert not re.search(r"\b(?:B-\d{2,3}|E-\d{2,3}|RS-\d{3})\b", raw), f"Internal ID in {tmpl}"

    r_forbid = client.post(
        "/evidence/class-c/create",
        data={
            "csrf_token": csrf_aud,
            "framework_key": "nist-800-53",
            "control_id": "PE-3",
            "title": "Blocked Auditor Create",
            "owner": "auditor_a",
            "cadence_days": "90",
            "due_soon_days": "14",
        },
        follow_redirects=False,
    )
    assert r_forbid.status_code == 403


def test_api_v1_endpoints_and_tenant_isolation(app_env):
    client = app_env["client"]
    h1_rw = {"Authorization": f"Bearer {app_env['tok_org1_rw']}"}
    h1_ro = {"Authorization": f"Bearer {app_env['tok_org1_ro']}"}
    h2_rw = {"Authorization": f"Bearer {app_env['tok_org2_rw']}"}

    r_list = client.get("/api/v1/evidence/artifacts", headers=h1_ro)
    assert r_list.status_code == 200, r_list.text
    items = r_list.json()["items"]
    assert len(items) >= 1
    aid = items[0]["id"]

    r_get = client.get(f"/api/v1/evidence/artifacts/{aid}", headers=h1_ro)
    assert r_get.status_code == 200
    assert r_get.json()["id"] == aid

    r_ver = client.post(f"/api/v1/evidence/artifacts/{aid}/verify", json={"confirm": True}, headers=h1_ro)
    assert r_ver.status_code == 200
    assert r_ver.json()["verified_ok"] is True

    assert client.get(f"/api/v1/evidence/artifacts/{aid}", headers=h2_rw).status_code == 404
    assert client.post(f"/api/v1/evidence/artifacts/{aid}/verify", json={"confirm": True}, headers=h2_rw).status_code == 404

    payload_cc = {
        "framework_key": "nist-800-53",
        "control_id": "PS-4",
        "title": "Personnel Termination Checklist",
        "owner": "isso_a",
        "cadence_days": 30,
        "due_soon_days": 14,
        "checklist": ["AD account disabled", "Badge collected"],
    }
    assert client.post("/api/v1/evidence/class-c", json=payload_cc, headers=h1_ro).status_code == 403
    r_cc = client.post("/api/v1/evidence/class-c", json=payload_cc, headers=h1_rw)
    assert r_cc.status_code == 201, r_cc.text
    assert r_cc.json()["control_id"] == "PS-4"

    assert client.post("/api/v1/evidence/class-c", json={**payload_cc, "org_id": 2}, headers=h1_rw).status_code == 403

    r_cc_list = client.get("/api/v1/evidence/class-c", headers=h1_ro)
    assert r_cc_list.status_code == 200
    assert any(x["control_id"] == "PS-4" for x in r_cc_list.json()["items"])

    r_rem = client.get("/api/v1/evidence/class-c/reminders", headers=h1_ro)
    assert r_rem.status_code == 200
    assert all(x["status"] in ("Overdue", "Due Soon") for x in r_rem.json()["items"])

    diff_body = {
        "title": "API OSCAL Diff",
        "baseline_label": "Run 1",
        "current_label": "Run 2",
        "baseline_doc": _oscal_ar([("AC-2", "Account Mgmt", "not-satisfied", "Open")]),
        "current_doc": _oscal_ar([("AC-2", "Account Mgmt", "satisfied", "Fixed")]),
    }
    assert client.post("/api/v1/oscal/diffs", json=diff_body, headers=h1_ro).status_code == 403
    r_diff = client.post("/api/v1/oscal/diffs", json=diff_body, headers=h1_rw)
    assert r_diff.status_code == 201, r_diff.text
    did = r_diff.json()["id"]
    assert r_diff.json()["newly_passing_count"] == 1

    assert client.get(f"/api/v1/oscal/diffs/{did}", headers=h1_ro).status_code == 200
    assert client.get(f"/api/v1/oscal/diffs/{did}", headers=h2_rw).status_code == 404
    assert client.get("/api/v1/oscal/diffs", headers=h1_ro).status_code == 200


def test_oscal_diff_export_routes(app_env):
    client = app_env["client"]
    h1_rw = {"Authorization": f"Bearer {app_env['tok_org1_rw']}"}
    diff_body = {
        "title": "Export Route Diff",
        "baseline_label": "Baseline",
        "current_label": "Current",
        "baseline_doc": _oscal_ar([("AU-2", "Event Logging", "not-satisfied", "Open")]),
        "current_doc": _oscal_ar([("AU-2", "Event Logging", "satisfied", "Closed")]),
    }
    r_diff = client.post("/api/v1/oscal/diffs", json=diff_body, headers=h1_rw)
    assert r_diff.status_code == 201, r_diff.text
    did = r_diff.json()["id"]

    _login(client, "auditor_a")
    r_html = client.get(f"/evidence/oscal-diff/{did}")
    assert r_html.status_code == 200
    assert "Export Route Diff" in r_html.text

    r_json = client.get(f"/evidence/oscal-diff/{did}.json")
    assert r_json.status_code == 200, r_json.text
    assert r_json.json()["id"] == did
    assert r_json.json()["newly_passing_count"] == 1

    r_csv = client.get(f"/evidence/oscal-diff/{did}.csv")
    assert r_csv.status_code == 200, r_csv.text
    assert "text/csv" in r_csv.headers.get("content-type", "")
    assert "AU-2" in r_csv.text
