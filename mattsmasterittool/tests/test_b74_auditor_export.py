"""Tests for B-74 Auditor Compliance ZIP & PDF export + Server's two post-0.42 API security fixes.
Own isolated temp DB, 100% offline."""
import io, json, os, shutil, sys, tempfile, time, zipfile

D = tempfile.mkdtemp(prefix="mmit-b74-exp-", dir=os.environ.get("TMPDIR") or None)
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4",
          "ITOPS_SYSLOG_PORT", "ITOPS_SYSLOG_TLS_PORT", "ITOPS_NETFLOW_PORT", "ITOPS_SFLOW_PORT"):
    os.environ[k] = "0"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
import app.main as M
from app.db import ex, q, hashpw, now
from app.p4 import apiq, certmon, cmppack, tenancy as ten
from app.compliance import auditor_export as AE, cstatus, devicecomp, linux_evidence as le

def ok(msg): print("PASS", msg)

def _mk_token(org_id, scopes, name="tok"):
    cid = f"mmit_{name}_{int(time.time()*1000)%100000}"
    ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by,ts) VALUES(?,?,?,?,?,?,?)",
       (org_id, name, cid, hashpw("sec-" + name), scopes, "admin", now()))
    tk = apiq.PAT_PREFIX + f"test-{name}-{int(time.time()*1000)%100000}"
    ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created_by,created,use_count,revoked) VALUES(?,?,?,?,?,?,?,?,?,0,0)",
       (apiq._hash(tk), cid, org_id, scopes, time.time() + 3600, "pat", name, "admin", now()))
    return tk

def _mk_user(username, groups, pw="TestPass!123456", org_id=None, is_admin=0):
    ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
       (username, hashpw(pw), username, f"{username}@example.invalid", groups, is_admin))
    if org_id is not None:
        ex("INSERT INTO org_members(org_id,username,role) VALUES(?,?,?)", (org_id, username, "member"))
    return pw

def _login(client, username, pw):
    import re as _re
    g = client.get("/login")
    m = _re.search(r'name="csrf_token" value="([^"]+)"', g.text)
    data = {"username": username, "password": pw}
    if m: data["csrf_token"] = m.group(1)
    r = client.post("/login", data=data, follow_redirects=True)
    assert r.status_code == 200 and "Sign out" in r.text, (username, r.status_code)

try:
    with TestClient(M.app) as api:
        cstatus.migrate()
        # ------------------------------------------------------------------
        # 1. Server's 1-liner #2: cmppack.snapshot_html minified HTML edge case
        # ------------------------------------------------------------------
        minified = (
            '<html><body><pre>password=SuperSecretValue999!</pre>'
            '<section data-pii="1"><h2>Contact</h2><p>Jane SecretPerson jane@example.com</p></section>'
            '</body></html>'
        )
        snap = {"html": minified, "who": "isso-user", "created": "2026-12-17 12:00:00"}
        out_no_pii = cmppack.snapshot_html(snap, pii=False)
        assert "SuperSecretValue999!" not in out_no_pii, out_no_pii
        assert "Jane SecretPerson" not in out_no_pii and "data-pii" not in out_no_pii, out_no_pii
        out_pii = cmppack.snapshot_html(snap, pii=True)
        assert "SuperSecretValue999!" not in out_pii, out_pii
        assert "Jane SecretPerson" in out_pii and "isso-user" in out_pii, out_pii
        ok("cmppack.snapshot_html strips data-pii before cfgredact on minified HTML")

        # ------------------------------------------------------------------
        # 2. Seed two orgs, assets, evidence with a secret, and exceptions
        # ------------------------------------------------------------------
        orgA = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Alpha Corp", None, now()))
        orgB = ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", ("Beta Corp", None, now()))

        # Server's 1-liner #1: certs_expiring_api hides org_id=None items from narrowed keys
        def _fake_provider():
            return [
                {"kind": "license", "name": "unscoped-global-item", "use": "test", "asset_id": None, "aname": "",
                 "expires": "2026-12-25", "days": 8, "status": "warning", "where": "global", "alerting": True, "org_id": None},
                {"kind": "license", "name": "alpha-scoped-item", "use": "test", "asset_id": None, "aname": "",
                 "expires": "2026-12-25", "days": 8, "status": "warning", "where": "alpha", "alerting": True, "org_id": orgA},
            ]
        certmon._PROVIDERS.append(_fake_provider)
        try:
            tk_certs = _mk_token(orgA, "certs:read", "certsA")
            rc = api.get("/api/v1/certs/expiring", headers={"Authorization": "Bearer " + tk_certs})
            assert rc.status_code == 200, rc.text
            names = [x["name"] for x in rc.json()["items"]]
            assert "alpha-scoped-item" in names, names
            assert "unscoped-global-item" not in names, f"org_id=None item leaked to narrowed key: {names}"
            ok("certs_expiring_api hides org_id=None provider items from narrowed keys")
        finally:
            certmon._PROVIDERS.remove(_fake_provider)

        a1 = ex("INSERT INTO assets(name,type,os_version,ip,status,org_id) VALUES(?,?,?,?,?,?)",
                ("alpha-fw-01", "Firewall", "PAN-OS 11.1", "192.0.2.10", "up", orgA))
        a2 = ex("INSERT INTO assets(name,type,os_version,ip,status,org_id) VALUES(?,?,?,?,?,?)",
                ("alpha-srv-01", "Server", "Rocky Linux 9", "192.0.2.11", "up", orgA))
        b1 = ex("INSERT INTO assets(name,type,os_version,ip,status,org_id) VALUES(?,?,?,?,?,?)",
                ("beta-fw-01", "Firewall", "PAN-OS 11.1", "192.0.2.20", "up", orgB))

        # Evidence artifacts with an embedded secret on alpha-fw-01
        le.store_result(
            a1, None, "sshd_permit_root", "P-1", "auto", "fail",
            "PermitRootLogin yes found (password=SuperSecretPassword123!)",
            {"sshd_config": (0, "PermitRootLogin yes\npassword=SuperSecretPassword123!\nProtocol 2\n", "cat /etc/ssh/sshd_config")},
            {"ctrl_ids": ["V-230296"], "title": "Disable root SSH login", "severity": "High"},
        )
        le.store_result(
            a1, None, "sshd_protocol", "P-1", "auto", "pass",
            "Protocol 2 configured",
            {"sshd_config": (0, "Protocol 2\n", "cat /etc/ssh/sshd_config")},
            {"ctrl_ids": ["V-230297"], "title": "Use SSH protocol 2", "severity": "Medium"},
        )

        # Compliance table checks on alpha-srv-01: one active dated exception, one undated exception -> Needs review
        c_exc = ex("INSERT INTO controls(framework,control_id,title,severity) VALUES(?,?,?,?)",
                   ("CIS", "CIS-5.2.1", "Ensure SSH access is limited", "Medium"))
        c_und = ex("INSERT INTO controls(framework,control_id,title,severity) VALUES(?,?,?,?)",
                   ("CIS", "CIS-5.2.2", "Ensure SSH MaxAuthTries is set", "Medium"))
        ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)", (a2, c_exc, "Fail", now(), "isso_a"))
        ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)", (a2, c_und, "Fail", now(), "isso_a"))

        # Active dated approved exception for CIS-5.2.1
        f_exc = ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,isso_status,isso_by,disp_just,milestone,owner,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (a2, "manual", "CIS-5.2.1", "CIS-5.2.1 exception", "Medium", "Accepted Risk", "Risk Accepted", "alice.isso", "Compensating firewall rule", "2027-12-31", "alice.isso", now(), now()))
        cstatus.map_finding(f_exc, "CIS", "CIS-5.2.1", source="manual", who="alice.isso")

        # Undated approved exception for CIS-5.2.2 -> must become Needs review with UNDATED_NOTE
        f_und = ex("INSERT INTO findings(asset_id,source,ref,title,severity,status,isso_status,isso_by,disp_just,milestone,owner,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (a2, "manual", "CIS-5.2.2", "CIS-5.2.2 undated", "Medium", "Accepted Risk", "Risk Accepted", "bob.isso", "Legacy approval", "", "bob.isso", now(), now()))
        cstatus.map_finding(f_und, "CIS", "CIS-5.2.2", source="manual", who="bob.isso")

        # Beta Corp device check (must never leak into Alpha exports)
        ex("INSERT INTO compliance(asset_id,control_pk,status,ts,who) VALUES(?,?,?,?,?)", (b1, c_exc, "Fail", now(), "isso_b"))

        # ------------------------------------------------------------------
        # 3. Direct bundle, PDF, ZIP + manifest + determinism + tamper check
        # ------------------------------------------------------------------
        bundle = AE.collect(org_id=orgA, allowed_orgs=[orgA], include_pii=False, requester="alice.isso")
        counts = bundle["summary"]["counts"]
        assert counts == {"Exception": 1, "Fail": 1, "Needs review": 1, "Pass": 1, "N/A": 0}, counts
        # Score = round(100 * 1 / (1 + 1 + 1)) = 33
        assert bundle["summary"]["score_percent"] == 33, bundle["summary"]
        assert bundle["summary"]["totals"]["undated_exceptions"] == 1
        assert "prepared_by" not in bundle["summary"]
        assert all(d["name"] != "beta-fw-01" for d in bundle["devices"])
        ok("bundle counts and score match single cstatus rule and exclude other orgs")

        z1, man1 = AE.build_zip(bundle)
        z2, _ = AE.build_zip(bundle)
        assert z1 == z2, "ZIP output is not deterministic"
        vr = AE.verify_zip(z1)
        assert vr["ok"] and vr["signature_ok"] and not vr["problems"], vr
        ok("deterministic ZIP built and verified (manifest.json + manifest.sig + SHA256SUMS)")

        # Tamper detection
        tampered = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(z1), "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
            for nm in zin.namelist():
                data = zin.read(nm)
                if nm == "summary.json": data += b" "
                zout.writestr(nm, data)
        vr_bad = AE.verify_zip(tampered.getvalue())
        assert not vr_bad["ok"] and any("hash mismatch: summary.json" in p for p in vr_bad["problems"]), vr_bad
        ok("tampered ZIP detected by verify_zip")

        with zipfile.ZipFile(io.BytesIO(z1), "r") as zf:
            names = set(zf.namelist())
            for req in ("README.txt", "SHA256SUMS", "manifest.json", "manifest.sig", "executive-summary.pdf",
                        "summary.json", "devices.csv", "devices.json", "controls.csv", "controls.json",
                        "findings.csv", "findings.json", "exceptions-poam.csv", "exceptions-poam.json"):
                assert req in names, f"missing {req}"
            ev_files = [n for n in names if n.startswith("evidence/")]
            assert ev_files, "expected redacted evidence proof files"
            for ef in ev_files:
                txt = zf.read(ef).decode("utf-8")
                assert "SuperSecretPassword123!" not in txt, f"secret leaked in {ef}: {txt}"
            pdf_bytes = zf.read("executive-summary.pdf")
            assert pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 1500
            assert b"SuperSecretPassword123!" not in pdf_bytes
            assert b"B-74" not in pdf_bytes and b"RS-" not in pdf_bytes
            readme_txt = zf.read("README.txt").decode("utf-8")
            assert "B-74" not in readme_txt and "RS-" not in readme_txt
            ex_json = json.loads(zf.read("exceptions-poam.json"))
            assert all("by" not in row for row in ex_json), ex_json
            assert "alice.isso" not in zf.read("exceptions-poam.csv").decode("utf-8")
        ok("ZIP contents, PDF header, secret redaction, no internal IDs, and PII omission verified")

        # ------------------------------------------------------------------
        # 4. API endpoints: scopes, PII gating, tenancy isolation
        # ------------------------------------------------------------------
        tk_noscope = _mk_token(orgA, "assets:read", "noscope")
        tk_comp = _mk_token(orgA, "compliance:read", "compA")
        tk_pii = _mk_token(orgA, "compliance:read pii:read", "compApii")

        assert api.get("/api/v1/compliance/export/zip").status_code == 401
        assert api.get("/api/v1/compliance/export/pdf").status_code == 401
        assert api.get("/api/v1/compliance/export/zip", headers={"Authorization": "Bearer " + tk_noscope}).status_code == 403
        assert api.get("/api/v1/compliance/export/pdf", headers={"Authorization": "Bearer " + tk_noscope}).status_code == 403

        # Narrowed key blocked from Org B
        assert api.get(f"/api/v1/compliance/export/zip?org_id={orgB}", headers={"Authorization": "Bearer " + tk_comp}).status_code == 404
        assert api.get(f"/api/v1/compliance/export/pdf?asset_id={b1}", headers={"Authorization": "Bearer " + tk_comp}).status_code == 404
        assert api.get("/api/v1/compliance/export/zip?org_id=abc", headers={"Authorization": "Bearer " + tk_comp}).status_code == 400

        # Valid ZIP without pii:read
        rz = api.get("/api/v1/compliance/export/zip", headers={"Authorization": "Bearer " + tk_comp})
        assert rz.status_code == 200 and rz.headers["content-type"].startswith("application/zip"), (rz.status_code, rz.text[:200])
        assert rz.headers.get("x-export-sha256") and rz.headers.get("x-ratelimit-limit")
        assert AE.verify_zip(rz.content)["ok"]
        with zipfile.ZipFile(io.BytesIO(rz.content), "r") as zf:
            s_no = json.loads(zf.read("summary.json"))
            assert s_no["pii_included"] is False and "prepared_by" not in s_no
            assert all(d["name"] != "beta-fw-01" for d in json.loads(zf.read("devices.json")))

        # Valid ZIP with pii:read
        rzp = api.get("/api/v1/compliance/export/zip", headers={"Authorization": "Bearer " + tk_pii})
        assert rzp.status_code == 200
        with zipfile.ZipFile(io.BytesIO(rzp.content), "r") as zf:
            s_yes = json.loads(zf.read("summary.json"))
            assert s_yes["pii_included"] is True and s_yes.get("prepared_by")
            ex_yes = json.loads(zf.read("exceptions-poam.json"))
            assert any(r.get("by") == "alice.isso" for r in ex_yes), ex_yes

        # Valid PDF (org-scoped and device-scoped)
        rp = api.get(f"/api/v1/compliance/export/pdf?asset_id={a1}", headers={"Authorization": "Bearer " + tk_comp})
        assert rp.status_code == 200 and rp.headers["content-type"].startswith("application/pdf")
        assert rp.content.startswith(b"%PDF-") and b"SuperSecretPassword123!" not in rp.content
        ok("API endpoints enforce auth, compliance:read scope, pii:read gating, and strict tenancy")

        # ------------------------------------------------------------------
        # 5. Web UI RBAC & tenancy
        # ------------------------------------------------------------------
        pw_isso = _mk_user("isso_a", "ISSO", org_id=orgA)
        pw_cust = _mk_user("cust_a", "Customer", org_id=orgA)
        pw_net = _mk_user("net_a", "Network", org_id=orgA)

        c_isso = TestClient(M.app); _login(c_isso, "isso_a", pw_isso)
        r_hub = c_isso.get("/compliance/hub")
        assert r_hub.status_code == 200 and "export-compliance-zip" in r_hub.text and "export-compliance-pdf" in r_hub.text
        r_exp = c_isso.get("/compliance/export")
        assert r_exp.status_code == 200 and "download-compliance-zip" in r_exp.text and "download-compliance-pdf" in r_exp.text
        assert c_isso.get("/compliance/export/zip").status_code == 200
        assert c_isso.get(f"/compliance/export/pdf?asset_id={a1}").status_code == 200
        # Org-scoped ISSO blocked from Org B
        assert c_isso.get(f"/compliance/export/zip?org_id={orgB}").status_code in (403, 404)
        assert c_isso.get(f"/compliance/export/pdf?asset_id={b1}").status_code in (403, 404)

        c_net = TestClient(M.app); _login(c_net, "net_a", pw_net)
        r_nhub = c_net.get("/compliance/hub")
        assert "export-compliance-zip" not in r_nhub.text and "export-compliance-pdf" not in r_nhub.text
        assert c_net.get("/compliance/export/zip").status_code == 403
        assert c_net.get("/compliance/export/pdf").status_code == 403

        c_cust = TestClient(M.app); _login(c_cust, "cust_a", pw_cust)
        assert c_cust.get("/compliance/export/zip").status_code == 403
        assert c_cust.get("/compliance/export/pdf").status_code == 403
        ok("Web UI RBAC and tenancy verified (hidden for non-ISSO/Auditor, 403 on direct download)")

    print("ALL B74 AUDITOR EXPORT PASS")
finally:
    shutil.rmtree(D, ignore_errors=True)
