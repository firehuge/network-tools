"""GUI redesign: hierarchy + filters, wizards, expiring report, crypto mode, admin Settings (sources / DNS accounts)."""
import csv
import io
import json
import re

import pytest
from fastapi.testclient import TestClient

from app import fips_guidance as fg
from app import inventory as inv
from app import levels
from app.db import DB
from app.issuers.base import IssuerError
from app.web import create_app

PW = "correct horse battery"


def _login(app, tmp_path, user="admin", pw=None):
    c = TestClient(app)
    pw = pw or (tmp_path / "initial_admin_password").read_text().strip()
    assert c.post("/login", data={"username": user, "password": pw}, follow_redirects=False).status_code == 303
    return c


def _csrf(c, path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


@pytest.fixture
def env(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = _login(app, tmp_path)
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    a = svc.add_device("acme-fw", "simulated", "192.0.2.10", settings={"crypto_mode": "fips-cc"})
    b = svc.add_device("contoso-web", "simulated", "198.51.100.20")
    svc.db.ex("UPDATE devices SET customer='Acme Corp', device_type='Firewall' WHERE id=?", (a,))
    svc.db.ex("UPDATE devices SET customer='Contoso', device_type='Web server' WHERE id=?", (b,))
    cid = svc.add_cert("vpn", "lab", "vpn.acme.example")
    svc.db.ex("UPDATE certificates SET customer='Acme Corp' WHERE id=?", (cid,))
    tid = svc.add_target("vpn", "acme-fw", {"type": "service", "name": "https"}, dry_run=False)
    svc.issue(cid); svc.deploy(tid)
    return app, c, svc, a, b, cid


def test_migration_defaults_customer_and_new_columns(cfg):
    db = DB(cfg.db_path)
    cols = {r["name"]: r for r in db.q("PRAGMA table_info(devices)")}
    assert "customer" in cols and "device_type" in cols and "Default" in (cols["customer"]["dflt_value"] or "")
    assert "customer" in {r["name"] for r in db.q("PRAGMA table_info(certificates)")}
    assert "enabled" in {r["name"] for r in db.q("PRAGMA table_info(issuers)")}
    db.ex("INSERT INTO devices(name,kind,host,settings,created) VALUES('x','simulated','h','{}','2026-01-01')")
    assert db.q("SELECT customer FROM devices WHERE name='x'", one=True)["customer"] == "Default"
    DB(cfg.db_path)  # migrations are idempotent


def test_new_pages_render_with_version_and_update_button(env):
    app, c, svc, a, b, cid = env
    for p in ("/", "/devices", "/devices/new", "/certs", "/certs/new", f"/certs/new?cert={cid}", f"/certs/new?device={a}",
              "/reports/expiring", "/reports/expiring?within=7", "/settings", "/settings/sources/new", "/settings/sources/new?kind=acme",
              "/settings/sources/new?kind=adcs", "/settings/dns/new", "/settings/dns/new?kind=route53", f"/devices/{a}", f"/certs/{cid}",
              "/audit", "/about", "/policies", "/approvals", "/users"):
        r = c.get(p)
        assert r.status_code == 200, p
        assert "Get the latest version" in r.text and "Check for updates" in r.text and "build" in r.text, p
    home = c.get("/").text
    for word in ("Healthy", "Expiring soon", "Expired", "Needs attention", "Next renewals", "Recent activity"):
        assert word in home
    # every older feature stays reachable from the sidebar's Advanced section
    for href in ("/policies", "/approvals", "/users", "/audit", "/api/docs" if "/api/docs" in home else "/docs"):
        assert f'href="{href}' in home, href
    assert "cdn" not in home.lower() and "https://" not in re.sub(r'href="https://github\.com[^"]*"', "", home).split("<body")[0]


def test_hierarchy_and_filters(env):
    app, c, svc, a, b, cid = env
    tree = c.get("/api/inventory").json()["tree"]
    assert [t["customer"] for t in tree] == ["Acme Corp", "Contoso"]
    assert tree[0]["types"][0]["type"] == "Firewall" and tree[0]["types"][0]["vendors"][0]["devices"] == [a]
    ids = lambda q: [d["id"] for d in c.get("/api/inventory" + q).json()["devices"]]
    assert ids("?type=Firewall") == [a]
    assert ids("?type=Web+server") == [b]
    assert ids("?customer=Contoso") == [b]
    assert ids("?mode=fips") == [a] and a not in ids("?mode=normal")
    assert sorted(ids("?q=192.0.2")) == [a]
    assert inv.qs({"customer": "Acme Corp", "type": "", "mode": "fips"}) in ("?customer=Acme+Corp&mode=fips", "?customer=Acme%20Corp&mode=fips")
    page = c.get("/devices?type=Firewall&mode=fips").text
    assert "acme-fw" in page and "contoso-web" not in page and "Copy link to this view" in page
    assert "FIPS devices only" in c.get("/devices").text
    f = inv.parse_filters({"within": "30", "days_custom": "45"})
    assert f["within"] == "45"


def test_report_filters_csv_and_injection_guard(env):
    app, c, svc, a, b, cid = env
    svc.db.ex("UPDATE certificates SET customer='=HYPERLINK(\"x\")' WHERE id=?", (cid,))
    r = c.get("/api/reports/expiring?within=")
    assert r.status_code == 200 and r.json()["count"] >= 1
    assert c.get("/api/reports/expiring?within=7").json()["count"] == 0  # localca 30-day cert is not inside 7 days
    out = c.get("/reports/expiring.csv?within=")
    assert out.status_code == 200 and out.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(out.text)))
    assert rows and "crypto_mode" in rows[0]
    assert all(not v.startswith(("=", "+", "-", "@")) for row in rows for v in row.values() if v)
    assert any(x["action"] == "report.export" for x in svc.db.q("SELECT action FROM audit"))
    assert "Print / Save as PDF" in c.get("/reports/expiring").text


def test_device_wizard_add_and_test_connection(env):
    app, c, svc, a, b, cid = env
    tok = _csrf(c, "/devices/new")
    ok = c.post("/devices/test", data={"csrf": tok, "kind": "simulated", "host": "192.0.2.50"}).json()
    assert ok["ok"] is True and "Connected" in ok["message"]
    bad = c.post("/devices/test", data={"csrf": tok, "kind": "simulated", "host": "192.0.2.51", "settings": '{"fail": "preflight"}'}).json()
    assert bad["ok"] is False and bad["message"]
    assert c.post("/devices/test", data={"csrf": "bad", "kind": "simulated", "host": "x"}).status_code == 400
    r = c.post("/devices", data={"csrf": tok, "name": "fab-lb", "kind": "simulated", "host": "203.0.113.5", "customer": "Fabrikam",
                                 "device_type": "Load balancer", "binding_type": "service", "binding_name": "https"}, follow_redirects=False)
    assert r.status_code == 303
    d = svc.db.q("SELECT * FROM devices WHERE name='fab-lb'", one=True)
    assert d["customer"] == "Fabrikam" and d["device_type"] == "Load balancer"
    assert json.loads(d["settings"])["default_binding"] == {"type": "service", "name": "https"}
    dup = c.post("/devices", data={"csrf": tok, "name": "fab-lb", "kind": "simulated", "host": "203.0.113.6"})
    assert dup.status_code == 400 and "already exists" in dup.text
    assert any(x["action"] == "device.test" for x in svc.db.q("SELECT action FROM audit"))


def test_cert_wizard_create_update_levels_and_safe_mode(env):
    app, c, svc, a, b, cid = env
    tok = _csrf(c, "/certs/new")
    svc.set_device_settings(b, {"default_binding": {"type": "service", "name": "https"}})
    r = c.post("/certs/wizard", data={"csrf": tok, "devices": [str(b)], "issuer": "lab", "common_name": "www.contoso.example",
                                      "level": "ec256", "customer": "Contoso", "schedule": "days", "renew_days": "20"}, follow_redirects=False)
    assert r.status_code == 303 and "/certs/" in r.headers["location"]
    new = svc.db.q("SELECT * FROM certificates WHERE common_name='www.contoso.example'", one=True)
    assert new["customer"] == "Contoso" and new["key_type"] == "ec256"
    t = svc.db.q("SELECT * FROM targets WHERE cert_id=?", (new["id"],), one=True)
    assert t["device_id"] == b and t["dry_run"] == 1  # safe mode: practice installs unless asked
    assert svc.get_policy("cert", new["id"])["renew_before_days"] == 20
    # update the existing cert: strength + customer
    r = c.post("/certs/wizard", data={"csrf": tok, "cert_id": str(new["id"]), "devices": [str(b)], "level": "ec384", "customer": "Contoso"}, follow_redirects=False)
    assert r.status_code == 303 and svc._cert(new["id"])["key_type"] == "ec384"
    # FIPS device refuses ML-DSA (UI greys it, server enforces)
    pan = svc.add_device("acme-pa", "panos", "192.0.2.11", settings={"crypto_mode": "fips-cc"})
    no = c.post("/certs/wizard", data={"csrf": tok, "devices": [str(pan)], "issuer": "lab", "common_name": "pq.acme.example", "level": "mldsa65"})
    assert no.status_code == 400 and "acme-pa" in no.text
    # IOS XE refuses ECDSA
    rtr = svc.add_device("contoso-rtr", "cisco-iosxe", "198.51.100.1")
    no = c.post("/certs/wizard", data={"csrf": tok, "devices": [str(rtr)], "issuer": "lab", "common_name": "r.contoso.example", "level": "ec256"})
    assert no.status_code == 400 and "IOS XE" in no.text
    # Let's Encrypt only issues RSA / P-256 / P-384
    svc.add_issuer("le", "acme", {"directory": "letsencrypt-staging"})
    no = c.post("/certs/wizard", data={"csrf": tok, "devices": [str(b)], "issuer": "le", "common_name": "x.contoso.example", "level": "ec521"})
    assert no.status_code == 400 and "Let's Encrypt" in no.text
    # issue now
    r = c.post("/certs/wizard", data={"csrf": tok, "devices": [str(b)], "issuer": "lab", "common_name": "now.contoso.example", "level": "ec256",
                                      "issue_now": "1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("msg=issuing")


def test_organize_and_crypto_mode_override(env):
    app, c, svc, a, b, cid = env
    tok = _csrf(c, f"/devices/{b}")
    c.post(f"/devices/{b}/organize", data={"csrf": tok, "customer": "Fabrikam", "device_type": "Router", "crypto_mode": "fips"})
    d = svc.db.q("SELECT * FROM devices WHERE id=?", (b,), one=True)
    s = json.loads(d["settings"])
    assert d["customer"] == "Fabrikam" and d["device_type"] == "Router" and s["crypto_mode"] == "fips" and s["fips_cc"] is True
    assert [x["id"] for x in c.get("/api/inventory?mode=fips").json()["devices"]] == sorted([a, b])
    c.post(f"/devices/{b}/organize", data={"csrf": tok, "customer": "", "device_type": "", "crypto_mode": "auto"})
    d = svc.db.q("SELECT * FROM devices WHERE id=?", (b,), one=True)
    assert d["customer"] == "Default" and d["device_type"] is None and "crypto_mode" not in json.loads(d["settings"])
    c.post(f"/certs/{cid}/organize", data={"csrf": tok, "customer": "Contoso"})
    assert svc._cert(cid)["customer"] == "Contoso"
    assert c.post(f"/devices/{b}/organize", data={"csrf": "bad"}).status_code == 400


def test_crypto_mode_detection_and_formats():
    assert fg.crypto_mode({"operational_mode": "fips-cc"}, {}) == ("fips-cc", "detected")
    assert fg.crypto_mode({"operational_mode": "normal"}, {"crypto_mode": "fips"})[0] == "fips"
    assert fg.crypto_mode({}, {"fips_cc": True})[0] == "fips-cc"
    assert fg.crypto_mode(None, None)[0] == "unknown"
    f = {x[0]: x for x in fg.import_formats("panos", "fips-cc")}
    assert f["pkcs12"][1] == "no" and f["pem-key"][1] == "yes"
    assert {x[0]: x for x in fg.import_formats("panos", "normal")}["pkcs12"][1] == "yes"
    st, why = levels.support("panos", "mldsa65", {"fips_cc": True})
    assert st == levels.NO and why


def test_api_backward_compatible(env, tmp_path):
    app, c, svc, a, b, cid = env
    api = TestClient(app)
    h = {"Authorization": "Bearer " + (tmp_path / "api_token").read_text().strip()}
    cert = api.get("/api/certs", headers=h).json()[0]
    for k in ("id", "name", "common_name", "installed_on"):
        assert k in cert
    assert cert["customer"] == "Acme Corp"
    dev = {d["name"]: d for d in api.get("/api/devices", headers=h).json()}
    assert dev["acme-fw"]["crypto_mode"] == "fips-cc" and dev["acme-fw"]["device_type"] == "Firewall"
    for k in ("id", "name", "kind", "host"):
        assert k in dev["acme-fw"]


# ---------------- Settings: certificate sources and DNS & cloud accounts ----------------

def test_settings_admin_only_with_rbac(env, tmp_path):
    app, c, svc, a, b, cid = env
    svc.add_user("vic", PW, "viewer"); svc.add_user("olga", PW, "operator")
    svc.set_setting("rbac", "on")
    for who in ("vic", "olga"):
        u = _login(app, tmp_path, who, PW)
        assert u.get("/settings").status_code == 403
        assert u.get("/settings/sources/new").status_code == 403
        tok = _csrf(u, "/")
        assert u.post("/settings/sources", data={"csrf": tok, "kind": "localca", "name": "evil"}).status_code == 403
        assert u.post("/settings/dns", data={"csrf": tok, "kind": "challtestsrv", "name": "evil"}).status_code == 403
        assert 'href="/settings"' not in u.get("/").text
    assert c.get("/settings").status_code == 200 and 'href="/settings"' in c.get("/").text


def test_getting_started_checklist_on_first_login(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = _login(app, tmp_path)
    home = c.get("/").text
    assert "Getting started" in home and "/devices/new" in home and "/certs/new" in home
    tok = _csrf(c, "/")
    c.post("/getting-started", data={"csrf": tok, "show": "hidden"})
    assert "Getting started" not in c.get("/").text


def test_settings_sources_write_only_secrets_audit_and_enable(env, monkeypatch):
    app, c, svc, a, b, cid = env
    tok = _csrf(c, "/settings")
    assert c.post("/settings/sources", data={"csrf": "bad", "kind": "localca", "name": "x"}).status_code == 400
    secret = "Sup3r-Secret-Value-123"
    r = c.post("/settings/sources", data={"csrf": tok, "kind": "adcs", "name": "corp-ca", "transport": "winrm", "host": "ca01.corp.example.com",
                                          "port": "5986", "ca_config": "ca01.corp.example.com\\Example CA", "template": "WebServer",
                                          "username": "CORP\\svc-acr", "password": secret}, follow_redirects=False)
    assert r.status_code == 303
    row = svc.db.q("SELECT * FROM issuers WHERE name='corp-ca'", one=True)
    assert secret not in (row["settings"] or "") and row["secret_enc"] and secret in json.dumps(svc.vault.open_json(row["secret_enc"]))
    for p in ("/settings", f"/settings/sources/{row['id']}"):
        assert secret not in c.get(p).text
    audits = svc.db.q("SELECT * FROM audit WHERE action LIKE 'issuer.%'")
    assert audits and all(secret not in json.dumps(dict(x)) for x in audits)
    # empty secret on edit keeps the stored value; clear_ removes it
    c.post("/settings/sources", data={"csrf": tok, "id": str(row["id"]), "kind": "adcs", "name": "corp-ca", "transport": "winrm",
                                      "host": "ca02.corp.example.com", "ca_config": "ca02\\CA", "username": "", "password": ""})
    sec = svc.vault.open_json(svc.db.q("SELECT secret_enc FROM issuers WHERE name='corp-ca'", one=True)["secret_enc"])
    assert sec["password"] == secret and json.loads(svc.db.q("SELECT settings FROM issuers WHERE name='corp-ca'", one=True)["settings"])["host"] == "ca02.corp.example.com"
    # required fields are checked
    miss = c.post("/settings/sources", data={"csrf": tok, "kind": "adcs", "name": "half-ca"})
    assert miss.status_code in (200, 400) and svc.db.q("SELECT 1 FROM issuers WHERE name='half-ca'", one=True) is None
    # disable blocks issuance; enable restores it
    lab = svc.db.q("SELECT id FROM issuers WHERE name='lab'", one=True)["id"]
    c.post(f"/settings/sources/{lab}/enabled", data={"csrf": tok, "enabled": "0"})
    with pytest.raises(IssuerError):
        svc.issuer_obj(lab)
    c.post(f"/settings/sources/{lab}/enabled", data={"csrf": tok, "enabled": "1"})
    svc.issuer_obj(lab)
    # Test button: localca check is local and friendly
    t = c.post(f"/settings/sources/{lab}/test", data={"csrf": tok})
    assert t.status_code == 200 and "It works" in t.text
    assert any(x["action"] == "issuer.test" for x in svc.db.q("SELECT action FROM audit"))


def test_settings_dns_accounts_env_origin_and_resolve(env, monkeypatch):
    app, c, svc, a, b, cid = env
    monkeypatch.setenv("ACR_ROUTE53_ZONE_ID", "ZENVEXAMPLE")
    page = c.get("/settings").text
    assert "ACR_ROUTE53_ZONE_ID" in page and "set in the environment" in page
    tok = _csrf(c, "/settings")
    key = "AKIAEXAMPLE"
    sk = "fake/secret/key/for/tests/only/0000000000"
    r = c.post("/settings/dns", data={"csrf": tok, "kind": "route53", "name": "r53", "zone_id": "Z0EXAMPLE", "region": "us-east-1",
                                      "aws_access_key_id": key, "aws_secret_access_key": sk}, follow_redirects=False)
    assert r.status_code == 303
    for p in ("/settings", "/settings/dns/1"):
        txt = c.get(p).text
        assert key not in txt and sk not in txt
    assert all(sk not in json.dumps(dict(x)) and key not in json.dumps(dict(x)) for x in svc.db.q("SELECT * FROM audit"))
    # an ACME source that uses the account gets the provider + secret at run time, never persisted on the issuer
    iid = svc.save_issuer("acme", "le-stg", {"directory": "letsencrypt-staging", "email": "pki@example.com", "dns_account": "r53"})
    s = json.loads(svc.db.q("SELECT settings FROM issuers WHERE id=?", (iid,), one=True)["settings"])
    assert "dns_secret" not in s and s["dns_account"] == "r53"
    rs, rsec = svc.resolve_dns_account(s, {})
    assert rs["dns"] == "route53" and rsec.get("dns_secret") or rs.get("dns_settings")
    # renaming the account follows into the issuer
    aid = svc.db.q("SELECT id FROM dns_accounts WHERE name='r53'", one=True)["id"]
    c.post("/settings/dns", data={"csrf": tok, "id": str(aid), "kind": "route53", "name": "r53-main", "zone_id": "Z0EXAMPLE"})
    assert json.loads(svc.db.q("SELECT settings FROM issuers WHERE id=?", (iid,), one=True)["settings"])["dns_account"] == "r53-main"
    # Test with challtestsrv pointing at a closed port: friendly failure, audited
    c.post("/settings/dns", data={"csrf": tok, "kind": "challtestsrv", "name": "pebble", "url": "http://127.0.0.1:9"})
    pid = svc.db.q("SELECT id FROM dns_accounts WHERE name='pebble'", one=True)["id"]
    t = c.post(f"/settings/dns/{pid}/test", data={"csrf": tok})
    assert t.status_code == 200 and "Test of pebble" in t.text
    assert any(x["action"] == "dns_account.test" for x in svc.db.q("SELECT action FROM audit"))
