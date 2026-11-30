import re

from fastapi.testclient import TestClient

from app.web import create_app


def _login(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    c.post("/login", data={"username": "admin", "password": (tmp_path / "initial_admin_password").read_text().strip()})
    return app, c


def test_bindings_policies_and_renew_now_gui(cfg, tmp_path):
    app, c = _login(cfg, tmp_path)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test")
    svc.add_device("sim1", "simulated", "sim1")
    tid = svc.add_target("web", "sim1", {"type": "service", "name": "https"}, dry_run=False)
    svc.issue(cid); svc.deploy(tid)
    page = c.get("/bindings").text
    assert "web.example.test" in page and "lab-test-ca" in page and "internal" in page and "Renew now" in page
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    assert c.post("/policies/window", data={"csrf": csrf, "name": "sun", "spec": '{"kind":"recurring","tz":"America/Chicago","days":["sun"],"start":"01:00","duration_minutes":60}'}).status_code == 200
    assert c.post("/policies/group", data={"csrf": csrf, "name": "sims", "rules": '{"device_kind":["simulated"]}'}).status_code == 200
    assert c.post("/policies/set", data={"csrf": csrf, "scope": "group", "ref": "sims", "data": '{"windows":["sun"],"renew_before_days":20}'}).status_code == 200
    pol = c.get("/policies").text
    assert "sun" in pol and "sims" in pol and "binding &gt; cert &gt; group &gt; device &gt; global" in pol
    b = c.get("/bindings?group=sims").text
    assert "sims" in b and "sun" in b
    v_before = svc.latest_version(cid)["id"]
    conf = c.post("/renew-now", data={"csrf": csrf, "targets": [str(tid)]})
    assert "Yes, renew and deploy now" in conf.text and svc.latest_version(cid)["id"] == v_before
    done = c.post("/renew-now", data={"csrf": csrf, "targets": [str(tid)], "confirm": "yes"})
    assert "binding %d: ok" % tid in done.text and svc.latest_version(cid)["id"] != v_before
    assert c.post("/renew-now", data={"csrf": "bad", "targets": [str(tid)], "confirm": "yes"}).status_code == 400


def test_sched_api(cfg, tmp_path):
    app, _ = _login(cfg, tmp_path)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_cert("web", "lab", "web.example.test")
    svc.add_device("sim1", "simulated", "sim1")
    tid = svc.add_target("web", "sim1", {"type": "service", "name": "https"}, dry_run=False)
    h = {"Authorization": "Bearer " + (tmp_path / "api_token").read_text().strip()}
    api = TestClient(app)
    assert api.post("/api/windows", json={"name": "w", "spec": {"kind": "recurring", "tz": "UTC", "cron": "0 2 * * *", "duration_minutes": 60}}, headers=h).json()["id"]
    assert api.post("/api/groups", json={"name": "g", "targets": [tid], "policy": {"windows": ["w"]}}, headers=h).json()["id"]
    assert api.put("/api/policies/cert", json={"ref": "web", "policy": {"renew_before_days": 25}}, headers=h).json()["ok"]
    rows = api.get("/api/bindings?group=g", headers=h).json()
    assert rows[0]["policy"]["renew_before_days"] == 25 and rows[0]["windows"] == ["w"]
    assert api.post("/api/renew-now", json={"group": "g"}, headers=h).json()["status"] == "confirm-required"
    out = api.post("/api/renew-now", json={"group": "g", "confirm": True}, headers=h).json()
    assert out["deployed"][0]["status"] == "ok"


def test_web_rbac_approval(cfg, tmp_path):
    app, admin = _login(cfg, tmp_path)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test")
    svc.add_device("sim1", "simulated", "sim1")
    tid = svc.add_target("web", "sim1", {"type": "service", "name": "https"}, dry_run=False)
    svc.issue(cid)
    svc.add_team("net"); svc.set_owner("cert", "web", "net")
    svc.add_user("olga", "operator-pass-1", "operator", ["net"])
    svc.add_user("abe", "approver-pass-1", "approver", ["net"])
    csrf = re.search(r'name="csrf" value="([^"]+)"', admin.get("/users").text).group(1)
    admin.post("/settings/access", data={"csrf": csrf, "rbac": "on", "approvals": "on"})

    def login(name, pw):
        c = TestClient(app)
        c.post("/login", data={"username": name, "password": pw})
        return c, re.search(r'name="csrf" value="([^"]+)"', c.get("/bindings").text).group(1)
    olga, oc = login("olga", "operator-pass-1")
    assert olga.get("/users").status_code == 403
    conf = olga.post("/renew-now", data={"csrf": oc, "targets": [str(tid)]}).text
    assert "Request approval" in conf
    r = olga.post("/renew-now", data={"csrf": oc, "targets": [str(tid)], "confirm": "yes", "reason": "test"}, follow_redirects=False)
    assert r.status_code == 303 and "approval" in r.headers["location"]
    aid = svc.db.q("SELECT id FROM approvals", one=True)["id"]
    abe, ac = login("abe", "approver-pass-1")
    abe.post(f"/approvals/{aid}", data={"csrf": ac, "decision": "approve", "note": "fine"})
    a = svc.db.q("SELECT * FROM approvals WHERE id=?", (aid,), one=True)
    assert a["status"] == "approved" and a["decided_by"] == "abe" and '"status": "ok"' in a["result"]
