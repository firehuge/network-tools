"""HR case audits are available only to signed-in HR members and stay out of general compliance results."""
import atexit, hashlib, io, json, os, pathlib, re, shutil, sqlite3, sys, tempfile, time, zipfile

D = tempfile.mkdtemp(prefix="mmit-hr-privacy-")
atexit.register(shutil.rmtree, D, ignore_errors=True)
os.environ["ITOPS_DB"] = os.path.join(D, "t.db")
os.environ["DATA_DIR"] = D
os.environ.pop("MMIT_E2E", None)
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException
from fastapi.testclient import TestClient
from app.main import app
from app import db, exports

PW = "Test-Password-12345!"
PATHS = {
    "/api/v1/compliance/server-hr-case-open-it-ticket-linkage-audit": "HR_CASE_MISSING_IT_TICKET",
    "/api/v1/compliance/server-hr-activity-audit": "HR_ACT_ORPHAN_CASE",
    "/api/v1/compliance/server-hr-notes-audit": "HR_NOTE_BAD_VISIBILITY",
    "/api/v1/compliance/hr-case-sla-hygiene-audit": "HR-001",
}
AGG = "/api/v1/compliance/enterprise-server-posture"
HR_PILLARS = {"hr_case_sla_hygiene", "server_hr_case_open_it_ticket_linkage_audit", "server_hr_activity", "server_hr_notes"}
MARKERS = ("HR-PRIVATE-7391", "HR-PRIVATE-7392", "hr-private-owner", "hr-private-author",
           "HR_CASE_", "HR_ACT_", "HR_NOTE_", "hr-activity-", "hr-note-", "Open termination HR case",
           "hr_case:", "offboarding/termination HR cases")


def clean(label, value):
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    found = [m for m in MARKERS if m in text]
    assert not found, (label, found, text[:1500])


def login(username):
    c = TestClient(app, raise_server_exceptions=False)
    t = c.get("/login").text
    m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    c.post("/login", data={"username": username, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
    return c


def main():
    with TestClient(app, raise_server_exceptions=False) as anon:
        from app import auditrec, p4
        from app.p4 import apispec, evidencepkg, exec_scorecard, grc, hr, report_builder, tenancy as ten

        bad = [p.name for p in (ROOT / "app").rglob("*.py")
               if p.name != "hr.py" and re.search(r"\bhr_(cases|notes|activity)\b", p.read_text(errors="replace"))]
        assert not bad, bad
        assert p4.MODULES[-1] == "servicenow"

        oid = ten.ensure_default_org()
        users = {
            "privacy_admin": ("Admin", 1),
            "privacy_auditor": ("Auditor", 0),
            "privacy_isso": ("ISSO", 0),
            "privacy_staff": ("Network", 0),
            "privacy_hr": ("HR", 0),
            "privacy_preview": ("Admin,HR", 1),
        }
        with db.conn() as c:
            for un, (groups, admin) in users.items():
                c.execute("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
                          (un, db.hashpw(PW), un, un + "@example.invalid", groups, admin))
            c.execute("INSERT INTO hr_cases(case_no,requester,category,status,assigned_hr,effective_date,created,updated) "
                      "VALUES('HR-PRIVATE-7391','privacy_staff','termination','New','','2020-01-01','2020-01-01','2020-01-01')")
            c.execute("INSERT INTO hr_cases(case_no,requester,category,status,assigned_hr,effective_date,created,updated) "
                      "VALUES('HR-PRIVATE-7392','privacy_staff','Offboarding','New','hr-private-owner','2020-01-01','2020-01-01','2020-01-01')")
            c.execute("INSERT INTO hr_activity(case_id,ts,who,action_enc) VALUES(NULL,'','','')")
            c.execute("INSERT INTO hr_notes(case_id,author,ts,note_enc,visibility) VALUES(NULL,'hr-private-author','2020-01-01','','public')")
            c.execute("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes,created_by) VALUES(?,?,?,?,?,?)",
                      (oid, "privacy test", "privacy-client", "unused", "compliance:read", "privacy_hr"))
            tokens = {}
            for name, scopes in {
                "compliance": "compliance:read",
                "broad": "compliance:read pii:read reports:read exec:read audit:read",
            }.items():
                raw = "test-token-" + name
                tokens[name] = {"Authorization": "Bearer " + raw}
                c.execute("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp) VALUES(?,?,?,?,?)",
                          (hashlib.sha256(raw.encode()).hexdigest(), "privacy-client", oid, scopes, time.time() + 3600))
            for i, entity in enumerate(sorted(hr.SENSITIVE_REPORT_ENTITIES), 1):
                c.execute("INSERT INTO custom_reports(id,org_id,name,base_entity,columns_json,visibility,allowed_roles_json,created_by,created_at,updated_at) "
                          "VALUES(?,?,?,?, '[]','public','[]','privacy_admin','2020-01-01','2020-01-01')",
                          (i, oid, "restricted-report-" + str(i), entity))
            tables = sorted(hr.SENSITIVE_REPORT_ENTITIES)

        assert auditrec.record("privacy_staff", "hr: HR-PRIVATE-7391 submitted")

        clients = {un: login(un) for un in users}
        preview = clients["privacy_preview"]
        page = preview.get("/about").text
        csrf = re.search(r'name="csrf-token" content="([^"]+)"', page)
        assert csrf, page[:500]
        from app.p4 import qol
        role = next(k for k, _ in qol.PREVIEW_ROLES if k != "customer")
        r = preview.post("/preview/start", data={"role": role, "csrf_token": csrf.group(1)}, follow_redirects=False)
        assert r.status_code == 303, (r.status_code, r.text)

        denied = [
            ("anonymous", anon, {}, 401),
            ("admin", clients["privacy_admin"], {}, 404),
            ("auditor", clients["privacy_auditor"], {}, 404),
            ("isso", clients["privacy_isso"], {}, 404),
            ("requester", clients["privacy_staff"], {}, 404),
            ("preview", preview, {}, 404),
            ("compliance token", anon, tokens["compliance"], 403),
            ("broad token", anon, tokens["broad"], 403),
            ("invalid token with HR session", clients["privacy_hr"], {"Authorization": "Bearer invalid"}, 403),
            ("valid token with HR session", clients["privacy_hr"], tokens["compliance"], 403),
        ]
        for label, client, headers, status in denied:
            for path in PATHS:
                for fmt in ("json", "md", "markdown"):
                    r = client.get(path, params={"format": fmt}, headers=headers, follow_redirects=False)
                    assert r.status_code == status, (label, path, fmt, r.status_code, r.text[:500])
                    clean((label, path, fmt), r.text)

        for path, code in PATHS.items():
            r = clients["privacy_hr"].get(path, params={"format": "json"})
            assert r.status_code == 200, (path, r.status_code, r.text)
            assert code in r.text, (path, r.text)
            assert r.headers.get("cache-control") == "no-store"
            if "/server-hr-activity" not in path and "/server-hr-notes" not in path:
                assert "HR-PRIVATE-7391" in r.text
            rmd = clients["privacy_hr"].get(path, params={"format": "md"})
            assert rmd.status_code == 200, (path, rmd.status_code, rmd.text)
            assert rmd.headers["content-type"].startswith("text/markdown")
            assert code in rmd.text
            assert rmd.headers.get("cache-control") == "no-store"

        checks = (hr.audit_hr_case_sla_hygiene, hr.audit_server_hr_case_open_it_ticket_linkage_audit,
                  hr.audit_server_hr_activity, hr.audit_server_hr_notes)
        for fn in checks:
            for u in (None, {"username": "privacy_admin", "group_list": ["Admin"], "is_platform_admin": True},
                      {"username": "privacy_auditor", "group_list": ["Auditor"]},
                      {"username": "privacy_hr", "group_list": ["HR"], "preview_role": "Auditor"}):
                try:
                    fn(u)
                except HTTPException as e:
                    assert e.status_code == 404
                else:
                    raise AssertionError((fn.__name__, u))
            assert fn({"username": "privacy_hr", "group_list": ["HR"]})["findings"]
            assert not hasattr(grc, fn.__name__), fn.__name__

        # General compliance checks must not quote HR events from the audit log either.
        audit_checks = [
            "audit_server_identity_rbac_session_audit",
            "audit_server_audit_hash_chain_and_auth_failures_audit",
            "audit_server_ops_audit_hash_chain_gap",
            "audit_server_ops_audit_failed_auth_or_deny",
            "audit_server_ops_audit_unattributed_action",
            "audit_server_ops_1000p_1100_combined_landmark_meta_audit",
            "audit_server_ops_audit_chain_missing_hash_or_prev",
        ]
        with db.conn() as c:
            c.execute("INSERT INTO audit(ts,who,action,event_type,outcome,src_ip) VALUES(?,?,?,?,?,?)",
                      (db.now(), "", "hr: HR-PRIVATE-7392 denied", "access", "denied", ""))
            c.execute("INSERT INTO audit(ts,who,action,event_type,outcome,src_ip) VALUES(?,?,?,?,?,?)",
                      (db.now(), "", "normal-audit-marker", "", "success", "192.0.2.10"))
        for name in audit_checks:
            result = getattr(grc, name)()
            clean(name, result)
        result = grc.audit_server_audit_hash_chain_and_auth_failures_audit()
        assert "hr: confidential event" in json.dumps(result)
        assert "normal-audit-marker" in json.dumps(result)

        # Each route below uses a fresh aggregate first; later requests reuse that same result to save time.
        real_aggregate = grc.audit_enterprise_server_posture
        cache = {}
        def cached_aggregate(top_n=15):
            if "r" not in cache:
                cache["r"] = real_aggregate(top_n=50)
            return cache["r"]

        for entity in tables:
            try:
                report_builder.execute_report(base_entity=entity, joins=None, columns=None, calc_columns=None,
                                              filters=None, sort=None, allowed_orgs={oid}, allow_sensitive=True)
            except report_builder.ReportBuilderError:
                pass
            else:
                raise AssertionError("report builder exposed " + entity)
        findings = report_builder.audit_custom_report_builder()["findings"]
        sensitive = next(f for f in findings if f.get("id") == "RBLD-001")
        for i in range(1, len(tables) + 1):
            assert "restricted-report-" + str(i) in sensitive["detail"], sensitive

        grc.audit_enterprise_server_posture = cached_aggregate
        try:
            aggregate_denied = [
                ("admin", clients["privacy_admin"], {}),
                ("auditor", clients["privacy_auditor"], {}),
                ("isso", clients["privacy_isso"], {}),
                ("token", anon, tokens["compliance"]),
            ]
            for label, client, headers in aggregate_denied:
                for fmt in ("json", "md"):
                    r = client.get(AGG, params={"top_n": 50, "format": fmt}, headers=headers, follow_redirects=False)
                    if headers and fmt == "md":
                        # Bearer-token Markdown is withheld by the API response field policy.
                        assert r.status_code in (200, 500), (label, fmt, r.status_code, r.text[:500])
                        if r.status_code == 500:
                            assert r.json()["error"]["code"] == "field_policy_missing"
                    else:
                        assert r.status_code == 200, (label, fmt, r.status_code, r.text[:500])
                    clean((label, AGG, fmt), r.text)
                    if fmt == "json":
                        assert not ({p["key"] for p in r.json()["pillars"]} & HR_PILLARS)
            assert cache, "aggregate did not run"
        finally:
            grc.audit_enterprise_server_posture = real_aggregate

        scorecard = anon.get("/api/v1/exec/enterprise-certification-pack", headers=tokens["compliance"])
        assert scorecard.status_code == 200, (scorecard.status_code, scorecard.text[:500])
        clean("executive scorecard", scorecard.text)

        for un in ("privacy_admin", "privacy_auditor"):
            c = clients[un]
            for path in ("/api/search/quick?q=HR-PRIVATE-7391", "/api/activity/drawer", "/hr/1", "/people", "/export/people?fmt=csv"):
                r = c.get(path, follow_redirects=False)
                assert r.status_code < 500, (un, path, r.status_code, r.text[:500])
                if path in ("/api/search/quick?q=HR-PRIVATE-7391", "/api/activity/drawer"):
                    assert r.status_code == 200, (un, path, r.status_code, r.text[:500])
                if path.startswith("/api/search/quick"):
                    assert r.json()["results"] == [], (un, r.json())
                    clean((un, path), r.json()["results"])
                else:
                    clean((un, path), r.text)
            assert not [k for k in exports.REPORTS if k.startswith("hr")]

        manifest = anon.get("/api/v1/mcp")
        clean("MCP manifest", manifest.text)

        admin = db.q("SELECT * FROM users WHERE username='privacy_admin'", one=True)
        admin.update(group_list=["Admin"], is_platform_admin=True, is_admin=True)
        package, _, _ = evidencepkg.build(admin, oid, include_artifacts=False)
        with zipfile.ZipFile(io.BytesIO(package)) as z:
            for name in z.namelist():
                if name == "audit/audit-log.csv":
                    continue  # The append-only audit log retains its documented case-number and action entries.
                data = z.read(name)
                clean(("evidence", name), data.decode("utf-8", errors="ignore"))

        # Running and serving the checks must not copy their results into other tables.
        con = sqlite3.connect(db.DB_PATH)
        try:
            for line in con.iterdump():
                m = re.match(r'INSERT INTO "([^"]+)" VALUES', line)
                if not m:
                    continue
                table = m.group(1)
                if table in ("hr_cases", "hr_notes", "hr_activity", "audit"):
                    continue
                stored = re.sub(r"/api/v1/compliance/server-hr-(activity|notes)-audit", "[endpoint]", line)
                clean(("stored", table), stored)
        finally:
            con.close()

        spec = apispec.spec()
        for path in PATHS:
            op = spec["paths"][path]["get"]
            assert op["security"] == [{"session": []}], (path, op["security"])
        assert spec["paths"][AGG]["get"]["security"][0] == {"oauth2": ["compliance:read"]}
        assert not apispec.check_routes(), apispec.check_routes()

        db.ex("UPDATE users SET groups='Network' WHERE username='privacy_hr'")
        for path in PATHS:
            r = clients["privacy_hr"].get(path, follow_redirects=False)
            assert r.status_code == 404, (path, r.status_code, r.text)
            clean("removed from HR", r.text)
    print("PASS HR audits are restricted to signed-in HR members")


if __name__ == "__main__":
    main()
