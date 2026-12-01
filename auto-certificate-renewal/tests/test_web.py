from fastapi.testclient import TestClient

from app.web import create_app


def test_login_pages_api(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    assert c.get("/healthz").json()["ok"] is True
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    assert c.post("/login", data={"username": "admin", "password": "nope"}).text.count("Wrong username") == 1
    r = c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    assert r.status_code == 303
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("web", "lab", "web.example.test")
    did = svc.add_device("sim1", "simulated", "sim1")
    tid = svc.add_target("web", "sim1", {"type": "service", "name": "https"}, dry_run=False)
    svc.issue(cid)
    svc.deploy(tid)
    svc.inventory(did)
    for path in ("/", f"/certs/{cid}", "/devices", f"/devices/{did}", "/audit", "/about"):
        r = c.get(path)
        assert r.status_code == 200, path
        assert "Get the latest version" in r.text and "build" in r.text
    home = c.get("/").text
    assert "web.example.test" in home and "Lab test CA" in home and "sim1" in home and "installed" in home
    dev = c.get(f"/devices/{did}").text
    assert "acr-web-" in dev and "https" in dev
    tok = (tmp_path / "api_token").read_text().strip()
    api = TestClient(app)
    certs = api.get("/api/certs", headers={"Authorization": f"Bearer {tok}"}).json()
    assert certs[0]["installed_on"][0]["device"] == "sim1" and certs[0]["installed_on"][0]["status"] == "ok"
    assert api.get("/api/certs").status_code in (303, 200) and api.get("/api/certs", follow_redirects=False).status_code == 303
    assert api.get("/api/version").json()["version"]
    # CSRF: form posts without the token are refused
    assert c.post(f"/certs/{cid}/issue", data={"csrf": "bad"}).status_code == 400


def test_fips_badge_and_guidance_on_device_pages(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    svc = app.state.svc
    did = svc.add_device("fw-fips", "simulated", "sim2", settings={"fips_cc": True})
    plain = svc.add_device("fw-plain", "simulated", "sim3")
    assert "FIPS-CC" in c.get("/devices").text
    page = c.get(f"/devices/{did}").text
    assert "FIPS-CC mode" in page and "extra_ca_pem" in page and "factory reset" in page
    assert "FIPS-CC mode</h2>" not in c.get(f"/devices/{plain}").text
