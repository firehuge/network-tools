"""Comprehensive test suite for B-30 (Import-Only SCSEM & Custom Agency Checklist Importer).

Own isolated temp DB, synthetic fictional fixtures only (zero bundled licensed text),
RFC 5737 addresses only, zero network calls, full temp-dir cleanup.
"""
from __future__ import annotations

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


@pytest.fixture(scope="module")
def env_app():
    tmpdir = tempfile.mkdtemp(prefix="mmit-b30-")
    old_env = {k: os.environ.get(k) for k in (
        "ITOPS_DB", "DATA_DIR", "ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4",
    )}
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "t.db")
    os.environ["DATA_DIR"] = tmpdir
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    from fastapi.testclient import TestClient
    from app.main import app
    from app import db
    from app.p4 import agency_checklists as agchk, tenancy as ten

    with TestClient(app) as client:
        with db.conn() as c:
            if not c.execute("SELECT 1 FROM orgs WHERE id=1").fetchone():
                c.execute("INSERT INTO orgs(id, name) VALUES(1, 'Alpha Agency')")
            if not c.execute("SELECT 1 FROM orgs WHERE id=2").fetchone():
                c.execute("INSERT INTO orgs(id, name) VALUES(2, 'Beta Agency')")

            pw = db.hashpw("TestPass!2026LongEnough")
            users_spec = [
                ("b30_admin", "B30 Admin", "Admin,ISSO", 1, 1, "tenant_admin"),
                ("b30_org1_isso", "Org1 ISSO", "ISSO", 0, 1, "isso"),
                ("b30_org1_auditor", "Org1 Auditor", "Auditor", 0, 1, "readonly"),
                ("b30_org2_isso", "Org2 ISSO", "ISSO", 0, 2, "isso"),
            ]
            for uname, name, grps, pa, oid, role in users_spec:
                if not c.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
                    c.execute(
                        "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw) VALUES(?,?,?,?,?,?,?,0)",
                        (uname, pw, name, f"{uname}@example.com", grps, "local", pa),
                    )
                if not c.execute("SELECT 1 FROM org_members WHERE username=? AND org_id=?", (uname, oid)).fetchone():
                    c.execute(
                        "INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)",
                        (uname, oid, role),
                    )

        tok_org1_rw = _make_token(client, db, "b30-org1-rw", 1, "compliance:read compliance:write")
        tok_org1_ro = _make_token(client, db, "b30-org1-ro", 1, "compliance:read")
        tok_org2_rw = _make_token(client, db, "b30-org2-rw", 2, "compliance:read compliance:write")

        yield {
            "tmpdir": tmpdir,
            "client": client,
            "app": app,
            "db": db,
            "agchk": agchk,
            "ten": ten,
            "pw": "TestPass!2026LongEnough",
            "tok_org1_rw": tok_org1_rw,
            "tok_org1_ro": tok_org1_ro,
            "tok_org2_rw": tok_org2_rw,
        }

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    shutil.rmtree(tmpdir, ignore_errors=True)


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "b30-test", db.now()),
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
    resp = cl.post("/login", data={"username": username, "password": password, "csrf_token": csrf}, follow_redirects=False)
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    r2 = cl.get("/compliance/agency-checklists")
    m2 = re.search(r'name="csrf-token" content="([^"]+)"', r2.text)
    csrf2 = m2.group(1) if m2 else ""
    return cl, csrf2


def test_csv_bom_import_and_formula_safe_export(env_app):
    agchk = env_app["agchk"]
    csv_text = (
        "\ufeffcontrol_id,title,severity,status,category,description,fix_text,nist_controls\n"
        "SYN-01,=CMD|' /C calc'!A0,CAT I,open,Access Control,+verify lockout,@remediate,AC-7; AC-2\n"
        "SYN-02,Audit log integrity check,low,not_a_finding,Audit,-check hash,Enable immutability,AU-9\n"
    )
    chk = agchk.import_checklist(
        1,
        csv_text.encode("utf-8"),
        fmt="csv",
        name="Synthetic BOM Baseline",
        agency_label="Example Agency",
        source_type="scsem",
        version="2.1",
        filename="../weird/path/baseline.csv",
        actor="b30_org1_isso",
    )
    assert chk["item_count"] == 2
    assert chk["source_type"] == "scsem"
    assert chk["source_format"] == "csv"
    assert chk["filename"] == "baseline.csv"
    assert chk["fail_count"] == 1
    assert chk["pass_count"] == 1
    assert chk["linked_checklist_id"] is not None

    items = agchk.list_items(chk["id"], 1)
    assert items[0]["control_id"] == "SYN-01"
    assert items[0]["severity"] == "high"
    assert items[0]["status"] == "fail"
    assert items[0]["nist_controls"] == "AC-7, AC-2"

    exported = agchk.export_csv_bytes(chk, items).decode("utf-8")
    rows = list(csv.DictReader(io.StringIO(exported)))
    assert rows[0]["title"].startswith("'=")
    assert rows[0]["description"].startswith("'+")
    assert rows[0]["fix_text"].startswith("'@")
    assert rows[1]["description"].startswith("'-")


def test_json_import_and_schema_validation(env_app):
    agchk = env_app["agchk"]
    payload = {
        "name": "Synthetic JSON Agency Pack",
        "agency": "Example Department",
        "version": "1.4",
        "source_type": "agency_custom",
        "items": [
            {
                "control_id": "J-01",
                "title": "Synthetic encryption at rest check",
                "severity": "high",
                "category": "System Protection",
                "description": "Verify storage volumes use approved encryption.",
                "fix_text": "Enable volume encryption.",
                "nist_controls": ["SC-28"],
            }
        ],
    }
    chk = agchk.import_checklist(1, json.dumps(payload).encode("utf-8"), fmt="json", actor="b30_org1_isso")
    assert chk["name"] == "Synthetic JSON Agency Pack"
    assert chk["agency_label"] == "Example Department"
    assert chk["item_count"] == 1
    assert chk["not_reviewed_count"] == 1

    for bad in [
        "{not valid json",
        json.dumps([1, 2, 3]),
        json.dumps({"name": "Empty", "items": []}),
        json.dumps({"name": "BadItem", "items": ["not-an-object"]}),
        json.dumps({"name": "MissingTitle", "items": [{"control_id": "X-1"}]}),
    ]:
        with pytest.raises(ValueError):
            agchk.import_checklist(1, bad.encode("utf-8"), fmt="json", actor="b30_org1_isso")


def test_cklb_v3_import(env_app):
    agchk = env_app["agchk"]
    cklb = {
        "title": "Synthetic CKLB Host Review",
        "stigs": [
            {
                "stig_id": "SYNTH_OS_V1",
                "display_name": "Synthetic OS Baseline",
                "version": "1",
                "rules": [
                    {
                        "group_id": "V-900001",
                        "rule_id": "SV-900001r1_rule",
                        "rule_title": "Synthetic SSH banner requirement",
                        "severity": "medium",
                        "status": "open",
                        "discussion": "Banner must be displayed prior to login.",
                        "check_content": "Inspect sshd configuration for Banner.",
                        "fix_text": "Set Banner /etc/issue.net in sshd_config.",
                        "ccis": ["CCI-000048"],
                    },
                    {
                        "group_id": "V-900002",
                        "rule_id": "SV-900002r1_rule",
                        "rule_title": "Synthetic NTP sync requirement",
                        "severity": "low",
                        "status": "not_a_finding",
                        "discussion": "System clocks must synchronize.",
                        "check_content": "Verify chrony is active.",
                        "fix_text": "Enable chronyd.",
                        "ccis": ["CCI-001891"],
                    },
                ],
            }
        ],
    }
    chk = agchk.import_checklist(1, json.dumps(cklb).encode("utf-8"), fmt="cklb", filename="host.cklb", actor="b30_org1_isso")
    assert chk["source_type"] == "cklb"
    assert chk["source_format"] == "cklb"
    assert chk["item_count"] == 2
    assert chk["fail_count"] == 1
    assert chk["pass_count"] == 1
    items = agchk.list_items(chk["id"], 1)
    assert items[0]["control_id"] == "V-900001"
    assert items[0]["nist_controls"] == "CCI-000048"
    assert "Banner must be displayed" in items[0]["description"]


def test_xccdf_import_and_xxe_rejection(env_app):
    agchk = env_app["agchk"]
    xccdf = """<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_example_benchmark_1">
  <title>Synthetic XCCDF Baseline</title>
  <version>3.0</version>
  <Group id="G-100">
    <title>Access Control</title>
    <Rule id="xccdf_example_rule_01" severity="high">
      <title>Synthetic MFA check</title>
      <description>Require MFA for privileged accounts.</description>
      <ident system="http://cyber.mil/cci">CCI-000765</ident>
      <fixtext>Enable MFA on all admin accounts.</fixtext>
      <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5">
        <check-content>Verify MFA policy is enforced.</check-content>
      </check>
    </Rule>
  </Group>
</Benchmark>"""
    chk = agchk.import_checklist(1, xccdf.encode("utf-8"), fmt="xccdf", filename="bench.xml", actor="b30_org1_isso")
    assert chk["name"] == "Synthetic XCCDF Baseline"
    assert chk["version"] == "3.0"
    assert chk["source_format"] == "xccdf"
    assert chk["item_count"] == 1
    items = agchk.list_items(chk["id"], 1)
    assert items[0]["control_id"] == "xccdf_example_rule_01"
    assert items[0]["severity"] == "high"
    assert items[0]["nist_controls"] == "CCI-000765"
    assert "Verify MFA policy" in items[0]["description"]

    xxe_doctype = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Benchmark><Rule id="R1"><title>&xxe;</title></Rule></Benchmark>'
    with pytest.raises(ValueError, match="XXE"):
        agchk.import_checklist(1, xxe_doctype.encode("utf-8"), fmt="xccdf", actor="b30_org1_isso")

    xxe_entity = '<?xml version="1.0"?><!ENTITY lol "lol"><Benchmark><Rule id="R1"><title>t</title></Rule></Benchmark>'
    with pytest.raises(ValueError, match="XXE"):
        agchk.import_checklist(1, xxe_entity.encode("utf-8"), fmt="xccdf", actor="b30_org1_isso")


def test_oversized_payload_and_max_items_rejection(env_app):
    agchk = env_app["agchk"]
    oversized = b"control_id,title\n" + (b"A,B\n" * (1400 * 1024))
    assert len(oversized) > agchk.MAX_UPLOAD_BYTES
    with pytest.raises(ValueError, match="maximum size"):
        agchk.import_checklist(1, oversized, fmt="csv", name="Too Big", actor="b30_org1_isso")

    many_rows = "control_id,title\n" + "".join(f"C-{i},Check {i}\n" for i in range(agchk.MAX_ITEMS + 2))
    with pytest.raises(ValueError, match="maximum of"):
        agchk.import_checklist(1, many_rows.encode("utf-8"), fmt="csv", name="Too Many", actor="b30_org1_isso")


def test_ui_flow_rbac_tenant_isolation_and_strict_csp(env_app):
    app = env_app["app"]
    pw = env_app["pw"]
    db = env_app["db"]

    cl_org1, csrf1 = _login_client(app, "b30_org1_isso", pw)
    cl_aud, csrf_aud = _login_client(app, "b30_org1_auditor", pw)
    cl_org2, csrf2 = _login_client(app, "b30_org2_isso", pw)

    r_list = cl_org1.get("/compliance/agency-checklists")
    assert r_list.status_code == 200
    assert "does <strong>not</strong> bundle" in r_list.text
    assert 'style="' not in r_list.text
    assert not re.search(r'\sonclick=', r_list.text)

    assert cl_org1.get("/compliance/agency-checklists/template.csv").status_code == 200
    assert "EX-01" in cl_org1.get("/compliance/agency-checklists/template.csv").text
    assert cl_org1.get("/compliance/agency-checklists/template.json").json()["items"][0]["control_id"] == "EX-01"

    r_aud_imp = cl_aud.post(
        "/compliance/agency-checklists/import",
        data={"name": "Nope", "format": "csv", "content": "control_id,title\nA-1,Test\n", "csrf_token": csrf_aud},
        follow_redirects=False,
    )
    assert r_aud_imp.status_code == 403

    csv_body = "control_id,title,severity,nist_controls\nUI-01,First check,high,AC-2\nUI-02,Second check,low,AU-6\n"
    r_imp = cl_org1.post(
        "/compliance/agency-checklists/import",
        data={"name": "Org1 UI Pack", "agency_label": "Org1 Agency", "source_type": "scsem", "version": "1.0", "format": "csv", "content": csv_body, "csrf_token": csrf1},
        follow_redirects=False,
    )
    assert r_imp.status_code in (302, 303)
    m = re.search(r"/compliance/agency-checklists/(\d+)", r_imp.headers["location"])
    assert m
    cid = int(m.group(1))

    r_det = cl_org1.get(f"/compliance/agency-checklists/{cid}")
    assert r_det.status_code == 200
    assert "Org1 UI Pack" in r_det.text
    assert 'style="' not in r_det.text
    assert not re.search(r'\sonclick=', r_det.text)

    items = env_app["agchk"].list_items(cid, 1)
    iid = items[0]["id"]

    assert cl_aud.get(f"/compliance/agency-checklists/{cid}").status_code == 200
    assert cl_aud.get(f"/compliance/agency-checklists/{cid}/export.csv").status_code == 200
    assert cl_aud.post(
        f"/compliance/agency-checklists/{cid}/items/{iid}",
        data={"status": "pass", "notes": "no", "csrf_token": csrf_aud},
        follow_redirects=False,
    ).status_code == 403
    assert cl_aud.post(
        f"/compliance/agency-checklists/{cid}/delete",
        data={"csrf_token": csrf_aud},
        follow_redirects=False,
    ).status_code == 403

    assert cl_org2.get(f"/compliance/agency-checklists/{cid}").status_code == 404
    assert cl_org2.get(f"/compliance/agency-checklists/{cid}/export.json").status_code == 404
    assert cl_org2.post(
        f"/compliance/agency-checklists/{cid}/items/{iid}",
        data={"status": "pass", "notes": "cross-org", "csrf_token": csrf2},
        follow_redirects=False,
    ).status_code == 404
    assert cl_org2.post(
        f"/compliance/agency-checklists/{cid}/delete",
        data={"csrf_token": csrf2},
        follow_redirects=False,
    ).status_code == 404

    r_upd = cl_org1.post(
        f"/compliance/agency-checklists/{cid}/items/{iid}",
        data={"status": "pass", "notes": "Verified via config review", "csrf_token": csrf1},
        follow_redirects=False,
    )
    assert r_upd.status_code in (302, 303)
    exp_json = cl_org1.get(f"/compliance/agency-checklists/{cid}/export.json").json()
    assert exp_json["checklist"]["pass_count"] == 1
    assert exp_json["checklist"]["not_reviewed_count"] == 1
    assert exp_json["items"][0]["notes"] == "Verified via config review"

    r_del = cl_org1.post(f"/compliance/agency-checklists/{cid}/delete", data={"csrf_token": csrf1}, follow_redirects=False)
    assert r_del.status_code in (302, 303)
    assert cl_org1.get(f"/compliance/agency-checklists/{cid}").status_code == 404
    with db.conn() as c:
        left = c.execute("SELECT COUNT(*) FROM controls WHERE framework=?", (f"agency:1:{cid}",)).fetchone()[0]
    assert left == 0


def test_api_import_list_get_idempotency_and_isolation(env_app):
    client = env_app["client"]
    h1_rw = {"Authorization": f"Bearer {env_app['tok_org1_rw']}", "Idempotency-Key": "b30-api-json-import-001"}
    h1_ro = {"Authorization": f"Bearer {env_app['tok_org1_ro']}"}
    h2_rw = {"Authorization": f"Bearer {env_app['tok_org2_rw']}", "Idempotency-Key": "b30-api-org2-import-001"}

    body = {
        "format": "csv",
        "name": "API Imported SCSEM",
        "agency_label": "Example Tax Agency",
        "source_type": "scsem",
        "version": "2026.1",
        "filename": "scsem-example.csv",
        "content": "control_id,title,severity,nist_controls\nAPI-01,API check one,high,AC-3\nAPI-02,API check two,medium,AU-2\n",
    }

    r_ro = client.post("/api/v1/compliance/checklists/import", json=body, headers={**h1_ro, "Idempotency-Key": "b30-ro-attempt-001"})
    assert r_ro.status_code == 403

    r_xorg = client.post("/api/v1/compliance/checklists/import", json={**body, "org_id": 2}, headers={**h1_rw, "Idempotency-Key": "b30-xorg-attempt-001"})
    assert r_xorg.status_code == 403

    r_ok = client.post("/api/v1/compliance/checklists/import", json=body, headers=h1_rw)
    assert r_ok.status_code == 201, r_ok.text
    created = r_ok.json()
    cid = created["id"]
    assert created["org_id"] == 1
    assert created["item_count"] == 2
    assert created["sha256"] == hashlib.sha256(body["content"].encode("utf-8")).hexdigest()
    assert r_ok.headers.get("location") == f"/api/v1/compliance/checklists/imported/{cid}"

    r_replay = client.post("/api/v1/compliance/checklists/import", json=body, headers=h1_rw)
    assert r_replay.status_code == 201
    assert r_replay.headers.get("idempotent-replayed") == "true"
    assert r_replay.json()["id"] == cid

    r_mp = client.post(
        "/api/v1/compliance/checklists/import",
        data={"format": "csv", "name": "API Multipart Pack", "agency_label": "Example Agency", "source_type": "agency_custom", "version": "1.0"},
        files={"file": ("mp.csv", b"control_id,title\nMP-01,Multipart check\n", "text/csv")},
        headers={"Authorization": f"Bearer {env_app['tok_org1_rw']}", "Idempotency-Key": "b30-api-multipart-001"},
    )
    assert r_mp.status_code == 201, r_mp.text
    assert r_mp.json()["filename"] == "mp.csv"

    r_xxe = client.post(
        "/api/v1/compliance/checklists/import",
        json={"format": "xccdf", "name": "Bad XML", "content": '<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><Benchmark/>'},
        headers={"Authorization": f"Bearer {env_app['tok_org1_rw']}", "Idempotency-Key": "b30-api-xxe-001"},
    )
    assert r_xxe.status_code == 422

    r_list = client.get("/api/v1/compliance/checklists/imported", headers=h1_ro)
    assert r_list.status_code == 200
    ids1 = [x["id"] for x in r_list.json()["items"]]
    assert cid in ids1

    r_get = client.get(f"/api/v1/compliance/checklists/imported/{cid}", headers=h1_ro)
    assert r_get.status_code == 200
    det = r_get.json()
    assert det["id"] == cid
    assert len(det["items"]) == 2
    assert det["items"][0]["control_id"] == "API-01"

    r_list2 = client.get("/api/v1/compliance/checklists/imported", headers=h2_rw)
    assert r_list2.status_code == 200
    assert cid not in [x["id"] for x in r_list2.json()["items"]]
    assert client.get(f"/api/v1/compliance/checklists/imported/{cid}", headers=h2_rw).status_code == 404
