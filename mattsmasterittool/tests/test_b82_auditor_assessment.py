"""Tests for time-bounded read-only auditor assessment windows and the provided-by-client checklist.

Offline, own temp DB, 192.0.2.x fixture IPs only, temp directory removed in finally:.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile

D = tempfile.mkdtemp(prefix="mmit_b82_")
os.environ["ITOPS_DB"] = os.path.join(D, "test.db")
os.environ["DATA_DIR"] = D
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient  # noqa: E402
import app.main as M  # noqa: E402
from app.db import ex, now  # noqa: E402
from app.compliance import auditor_export  # noqa: E402
from app.p4 import auditview as AV, tenancy as ten  # noqa: E402

PW = "TestPass!234567"


def ok(m):
    print("PASS", m)


def token(org_id, scopes, cid):
    raw = f"tok_{cid}_{time.time_ns()}"
    ex("INSERT INTO api_tokens(token_hash, client_id, org_id, scopes, exp, revoked, kind, name) VALUES(?,?,?,?,?,0,'pat',?)",
       (hashlib.sha256(raw.encode()).hexdigest(), cid, org_id, scopes, time.time() + 3600, cid))
    return raw


def seed_user(username, groups, org_id, role="readonly", *, auditor=0, platform_admin=0):
    ex("INSERT INTO users(username, pw_hash, name, groups, platform_admin, active, auditor) VALUES(?,?,?,?,?,1,?)",
       (username, M.hashpw(PW), username, groups, platform_admin, auditor))
    if org_id:
        ex("INSERT INTO org_members(org_id, username, role) VALUES(?,?,?)", (org_id, username, role))


def login(username):
    c = TestClient(M.app)
    g = c.get("/login")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', g.text) or re.search(r'name="csrf-token"\s+content="([^"]+)"', g.text)
    tok = m.group(1) if m else ""
    r = c.post("/login", data={"username": username, "password": PW, "csrf_token": tok}, headers={"X-CSRF-Token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code}"
    g2 = c.get("/compliance/audit-windows")
    m2 = re.search(r'name="csrf-token"\s+content="([^"]+)"', g2.text)
    if m2:
        c.headers.update({"X-CSRF-Token": m2.group(1)})
    return c


def day(offset):
    import datetime as dt
    return (dt.date.today() + dt.timedelta(days=offset)).isoformat()


def run_all():
    from app import db as _db, p4 as _p4
    _db.init()
    _p4.init13()
    ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Alpha Org', NULL, ?)", (now(),))
    ex("INSERT INTO orgs(name, parent_id, ts) VALUES('Beta Org', NULL, ?)", (now(),))
    A = ten.q_raw("SELECT id FROM orgs WHERE name='Alpha Org'")[0]["id"]
    B = ten.q_raw("SELECT id FROM orgs WHERE name='Beta Org'")[0]["id"]
    seed_user("padm", "Admin,ISSO", 0, platform_admin=1)
    seed_user("isso_a", "ISSO", A, "isso")
    seed_user("isso_b", "ISSO", B, "isso")
    seed_user("aud_a", "Auditor", A, auditor=1)
    seed_user("aud_other", "Auditor", A, auditor=1)
    seed_user("aud_b", "Auditor", B, auditor=1)
    ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('srv-alpha-01','192.0.2.10','server','up',?)", (A,))
    ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('srv-alpha-02','192.0.2.11','server','up',?)", (A,))
    ex("INSERT INTO assets(name, ip, type, status, org_id) VALUES('srv-beta-01','192.0.2.20','server','up',?)", (B,))
    a1 = ten.q_raw("SELECT id FROM assets WHERE name='srv-alpha-01'")[0]["id"]

    adm = login("padm")
    isso_b = login("isso_b")

    # ---- creation & validation
    r = adm.post("/compliance/audit-windows", data={"org_id": A, "title": "Annual assessment", "starts_at": day(-1), "ends_at": day(10),
                                                     "framework_keys": ["nist-800-53-r5", "fedramp_rev5_moderate"], "auditor_usernames": ["aud_a"],
                                                     "scope_asset_ids": [str(a1)]}, follow_redirects=False)
    assert r.status_code == 303, (r.status_code, r.text[:300])
    w1 = ten.q_raw("SELECT * FROM audit_window WHERE title='Annual assessment'")[0]
    W1 = w1["id"]
    assert AV.effective_status(dict(w1)) == "active"
    r = adm.post("/compliance/audit-windows", data={"org_id": A, "title": "Bad", "starts_at": day(5), "ends_at": day(1)}, follow_redirects=False)
    assert r.status_code == 400
    # future window
    adm.post("/compliance/audit-windows", data={"org_id": A, "title": "Future window", "starts_at": day(5), "ends_at": day(9), "auditor_usernames": ["aud_a"]}, follow_redirects=False)
    WF = ten.q_raw("SELECT id FROM audit_window WHERE title='Future window'")[0]["id"]
    # other org window
    adm.post("/compliance/audit-windows", data={"org_id": B, "title": "Beta window", "starts_at": day(-1), "ends_at": day(9), "auditor_usernames": ["aud_b"]}, follow_redirects=False)
    WB = ten.q_raw("SELECT id FROM audit_window WHERE title='Beta window'")[0]["id"]
    # ISSO of B cannot create in A
    r = isso_b.post("/compliance/audit-windows", data={"org_id": A, "title": "Sneaky", "starts_at": day(0), "ends_at": day(2)}, follow_redirects=False)
    assert r.status_code in (403, 404, 405)
    assert adm.get("/compliance/audit-windows").status_code == 200
    ok("assessment windows created with framework/asset scope and assigned auditors; validation and staff RBAC enforced")

    # ---- auditor access: assigned active window
    aud = login("aud_a")
    r = aud.get(f"/compliance/audit-windows/{W1}")
    assert r.status_code == 200 and "Annual assessment" in r.text, (r.status_code, r.text[:300])
    r = aud.get("/compliance/audit-windows")
    assert r.status_code == 200 and "Annual assessment" in r.text and "Beta window" not in r.text
    # before start
    r = aud.get(f"/compliance/audit-windows/{WF}")
    assert r.status_code == 403 and "opens on" in r.text
    # cross-tenant
    assert aud.get(f"/compliance/audit-windows/{WB}").status_code == 404
    audb = login("aud_b")
    assert audb.get(f"/compliance/audit-windows/{W1}").status_code == 404
    # unassigned auditor in same org
    audx = login("aud_other")
    assert audx.get(f"/compliance/audit-windows/{W1}").status_code == 404
    assert isso_b.get(f"/compliance/audit-windows/{W1}").status_code == 404
    ok("auditor sees only assigned windows; before-start, unassigned and cross-tenant access denied")

    # ---- isolation from live ops for assigned auditor-only accounts
    for p in ("/tickets", "/changes", "/assets", "/catalog", "/settings", "/compliance/workspace", "/orgs"):
        r = aud.get(p, follow_redirects=False)
        assert r.status_code == 403, f"auditor reached {p}: {r.status_code}" if p != "NOPE" else None
    r = aud.post("/tickets", data={"title": "x"}, follow_redirects=False)
    assert r.status_code in (403, 404, 405)
    # unassigned auditor keeps normal read access
    assert audx.get("/tickets", follow_redirects=False).status_code != 403
    ok("assigned auditor-only account is confined to the assessment view (live ops routes return 403)")

    # ---- PBC workflow
    r = adm.post(f"/compliance/audit-windows/{W1}/pbc", data={"title": "Access review report", "control_id": "AC-2", "due_date": day(3)}, follow_redirects=False)
    assert r.status_code == 303, (r.status_code, r.text[:200])
    p1 = ten.q_raw("SELECT * FROM audit_pbc_item WHERE window_id=?", (W1,))[0]
    assert p1["ref_code"] == "PBC-001" and p1["status"] == "requested"
    # auditor creates a request
    r = aud.post(f"/compliance/audit-windows/{W1}/pbc", data={"title": "Firewall rule export"}, follow_redirects=False)
    assert r.status_code == 303, (r.status_code, r.text[:200])
    # auditor cannot upload/mark provided
    r = aud.post(f"/compliance/audit-windows/{W1}/pbc/{p1['id']}", data={"status": "provided"}, follow_redirects=False)
    assert r.status_code == 400
    # auditor cannot accept before provided
    r = aud.post(f"/compliance/audit-windows/{W1}/pbc/{p1['id']}", data={"status": "accepted"}, follow_redirects=False)
    assert r.status_code == 400
    # staff uploads evidence -> provided
    r = adm.post(f"/compliance/audit-windows/{W1}/pbc/{p1['id']}", data={"note": "Attached Q4 report"},
                 files={"evidence": ("access_review.txt", b"access review evidence", "text/plain")}, follow_redirects=False)
    assert r.status_code == 303, (r.status_code, r.text[:200])
    p1b = ten.q_raw("SELECT * FROM audit_pbc_item WHERE id=?", (p1["id"],))[0]
    assert p1b["status"] == "provided" and p1b["evidence_sha256"] == hashlib.sha256(b"access review evidence").hexdigest()
    r = aud.get(f"/compliance/audit-windows/{W1}/pbc/{p1['id']}/evidence")
    assert r.status_code == 200 and r.content == b"access review evidence"
    # auditor accepts with note
    r = aud.post(f"/compliance/audit-windows/{W1}/pbc/{p1['id']}", data={"status": "accepted", "note": "Looks complete"}, follow_redirects=False)
    assert r.status_code == 303
    assert ten.q_raw("SELECT status, auditor_note FROM audit_pbc_item WHERE id=?", (p1["id"],))[0]["status"] == "accepted"
    # other tenant cannot touch
    r = isso_b.post(f"/compliance/audit-windows/{W1}/pbc", data={"title": "x"}, follow_redirects=False)
    assert r.status_code == 404
    page = aud.get(f"/compliance/audit-windows/{W1}").text
    assert "PBC-001" in page and "Firewall rule export" in page
    ok("PBC checklist: staff create/upload/provide, auditor request + review, evidence download, tenant isolation")

    # ---- scoped export
    r = aud.get(f"/compliance/audit-windows/{W1}/export/zip")
    assert r.status_code == 200 and r.content[:2] == b"PK"
    v = auditor_export.verify_zip(r.content)
    assert v["ok"], v
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert "assessment-window.json" in zf.namelist() and "pbc-checklist.json" in zf.namelist()
        import json
        devs = json.loads(zf.read("devices.json"))
        assert [d["name"] for d in devs] == ["srv-alpha-01"], devs
    r = aud.get(f"/compliance/audit-windows/{W1}/export/pdf")
    assert r.status_code == 200 and r.content[:4] == b"%PDF"
    ok("scoped auditor evidence ZIP (asset-scoped, signed, verified) and PDF download")

    # ---- expiry and early close
    ex("UPDATE audit_window SET ends_at=? WHERE id=?", (day(-1) + " 00:00:00", WF))
    ex("UPDATE audit_window SET starts_at=? WHERE id=?", (day(-3) + " 00:00:00", WF))
    r = aud.get(f"/compliance/audit-windows/{WF}")
    assert r.status_code == 403 and "closed on" in r.text, (r.status_code, r.text[:200])
    assert aud.get(f"/compliance/audit-windows/{WF}/export/zip").status_code == 403
    # staff can still open expired window
    assert adm.get(f"/compliance/audit-windows/{WF}").status_code == 200
    r = adm.post(f"/compliance/audit-windows/{W1}/close", follow_redirects=False)
    assert r.status_code == 303
    r = aud.get(f"/compliance/audit-windows/{W1}")
    assert r.status_code == 403 and "closed" in r.text
    assert aud.post(f"/compliance/audit-windows/{W1}/pbc", data={"title": "late"}, follow_redirects=False).status_code == 403
    ok("expired and early-closed windows block auditor access with a closed message")

    # ---- audit log
    acts = [r["action"] for r in ten.q_raw("SELECT action FROM audit WHERE action LIKE 'auditview:%'")]
    assert any("view window=" in a for a in acts)
    assert any("pbc_update" in a for a in acts)
    assert any("download window=" in a for a in acts)
    assert any("window closed" in a for a in acts)
    ok("auditor views, PBC updates, downloads and window changes are audit logged")

    # ---- API
    api = TestClient(M.app)
    ta = token(A, "compliance:read", "cli-a-ro")
    taw = token(A, "compliance:read compliance:write", "cli-a-rw")
    tb = token(B, "compliance:read compliance:write", "cli-b-rw")
    assert api.get("/api/v1/compliance/audit-windows").status_code == 401
    r = api.get("/api/v1/compliance/audit-windows", headers={"Authorization": f"Bearer {ta}"})
    assert r.status_code == 200 and r.json()["total"] == 2, r.text
    r = api.get("/api/v1/compliance/audit-windows?limit=1", headers={"Authorization": f"Bearer {ta}"})
    assert len(r.json()["items"]) == 1
    r = api.get(f"/api/v1/compliance/audit-windows/{WB}", headers={"Authorization": f"Bearer {ta}"})
    assert r.status_code == 404
    r = api.get(f"/api/v1/compliance/audit-windows/{W1}", headers={"Authorization": f"Bearer {ta}"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "window_closed", r.text
    r = api.get(f"/api/v1/compliance/audit-windows/{WB}", headers={"Authorization": f"Bearer {tb}"})
    assert r.status_code == 200 and "frameworks" in r.json()
    r = api.get(f"/api/v1/compliance/audit-windows/{WB}/pbc", headers={"Authorization": f"Bearer {tb}"})
    assert r.status_code == 200 and r.json()["total"] == 0
    hdr = {"Authorization": f"Bearer {tb}", "Idempotency-Key": "pbc-create-0001"}
    r = api.post(f"/api/v1/compliance/audit-windows/{WB}/pbc", json={"title": "Policy set"}, headers=hdr)
    assert r.status_code == 403 and r.json()["error"]["code"] == "write_api_disabled", r.text
    ex("INSERT OR REPLACE INTO api_write_toggles(org_id, scope, enabled) VALUES(?, ?, 1)", (B, "compliance:write"))
    r = api.post(f"/api/v1/compliance/audit-windows/{WB}/pbc", json={"title": "Policy set"}, headers={"Authorization": f"Bearer {tb}"})
    assert r.status_code == 400  # idempotency key required
    r = api.post(f"/api/v1/compliance/audit-windows/{WB}/pbc", json={"title": "Policy set"}, headers={"Authorization": f"Bearer {token(B, 'compliance:read', 'cli-b-ro')}", "Idempotency-Key": "pbc-create-0002"})
    assert r.status_code in (403, 404, 405)
    r1 = api.post(f"/api/v1/compliance/audit-windows/{WB}/pbc", json={"title": "Policy set"}, headers=hdr)
    assert r1.status_code == 201 and r1.json()["status"] == "requested", r1.text
    r2 = api.post(f"/api/v1/compliance/audit-windows/{WB}/pbc", json={"title": "Policy set"}, headers=hdr)
    assert r2.status_code == 201 and r2.headers.get("Idempotent-Replayed") == "true"
    ex("INSERT OR REPLACE INTO api_write_toggles(org_id, scope, enabled) VALUES(?, ?, 1)", (A, "compliance:write"))
    r = api.post(f"/api/v1/compliance/audit-windows/{WB}/pbc", json={"title": "Cross"}, headers={"Authorization": f"Bearer {taw}", "Idempotency-Key": "pbc-create-0003"})
    assert r.status_code == 404
    assert any("auditview: pbc_update" in r["action"] for r in ten.q_raw("SELECT action FROM audit"))
    ok("/api/v1 audit windows + PBC: scopes, paging, tenant isolation, closed windows, write toggle, idempotency")

    # ---- FTI marking
    ex("UPDATE orgs SET data_class='FTI' WHERE id=?", (B,))
    page = adm.get(f"/compliance/audit-windows/{WB}").text
    assert "FEDERAL TAX INFORMATION" in page
    r = adm.get(f"/compliance/audit-windows/{WB}/export/zip")
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert b"FEDERAL TAX INFORMATION" in zf.read("README.txt")
    assert auditor_export.verify_zip(r.content)["ok"]
    r = api.get(f"/api/v1/compliance/audit-windows/{WB}", headers={"Authorization": f"Bearer {tb}"})
    assert "FEDERAL TAX INFORMATION" in (r.json().get("classification_marking") or "")
    assert "FEDERAL TAX INFORMATION" not in adm.get(f"/compliance/audit-windows/{WF}").text
    ok("FTI marking shown on assessment view, scoped export and API for FTI orgs only")

    print("ALL AUDITOR ASSESSMENT TESTS PASS")


if __name__ == "__main__":
    try:
        run_all()
    finally:
        shutil.rmtree(D, ignore_errors=True)
