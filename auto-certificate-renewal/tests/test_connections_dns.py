"""Device connection methods + token retrieval, provider guides, DNS readiness / Fix-it, Settings sections."""
import json
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from app import connections as conn
from app import dns_readiness as dr
from app import guides
from app.dns.cloudflare import Cloudflare
from app.web import create_app

PW = "correct horse battery"
SECRET = "S3cr3t-never-shown-9f2c"


def _login(app, tmp_path, user="admin", pw=None):
    c = TestClient(app)
    pw = pw or (tmp_path / "initial_admin_password").read_text().strip()
    assert c.post("/login", data={"username": user, "password": pw}, follow_redirects=False).status_code == 303
    return c


def _csrf(c, path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


def _audit_text(svc):
    return json.dumps([dict(r) for r in svc.db.q("SELECT action, subject, detail FROM audit")])


@pytest.fixture
def env(cfg, tmp_path):
    app = create_app(cfg, start_scheduler=False)
    c = _login(app, tmp_path)
    svc = app.state.svc
    pa = svc.add_device("acme-fw", "panos", "192.0.2.10", creds={"username": "acr-cert"})
    fg = svc.add_device("contoso-fgt", "fortigate", "198.51.100.10")
    sim = svc.add_device("lab-sim", "simulated", "192.0.2.99")
    return app, c, svc, pa, fg, sim


# ------------------------------------------------------------------ specs, guides
def test_specs_methods_and_allowed_creds():
    assert [n for n, _ in conn.methods("panos")] == ["api"]
    assert conn.spec("panos").token.stores and conn.spec("panos").token.tested.startswith("lab-verified")
    fg = dict(conn.methods("fortigate"))
    assert fg["api"].status == conn.REQUIRED and fg["ssh"].status == conn.OPTIONAL
    assert {"ssh_username", "ssh_password", "ssh_private_key", "api_key"} <= conn.allowed_creds("fortigate", ("api_key",))
    assert "not lab-tested" in conn.spec("fortigate").token.tested and conn.spec("fortigate").token.warning
    assert not conn.spec("f5").token.stores and conn.spec("cisco-iosxe").token is None and conn.spec("cisco-iosxe").no_token
    assert {m.status for _, m in conn.methods("pfsense")} == {conn.EITHER}
    assert [n for n, _ in conn.methods("nginx", ("username", "private_key"))] == ["ssh"]
    j = conn.as_json("fortigate", ("api_key",))
    assert j["token"]["warning"] and j["guide"] == "fortigate" and not re.search(SECRET, json.dumps(j))


def test_every_adapter_and_dns_provider_has_a_guide():
    from app.adapters import REGISTRY
    from app.sources import DNS_KINDS, GUIDE_ONLY_DNS, ISSUER_KINDS
    for k, c in REGISTRY.items():
        g = conn.spec(k, c.cap.creds).guide
        if k not in ("simulated", "acr-self"):   # acr-self is built in: no device to log in to
            assert guides.guide(g, "device"), k
    for k in list(DNS_KINDS) + list(GUIDE_ONLY_DNS) + ["acme-dns"]:
        assert guides.guide(k, "dns"), k
    for k in ISSUER_KINDS:
        assert guides.guide(k, "ca"), k
    r53 = guides.guide("route53", "dns")
    assert any("route53:ChangeResourceRecordSets" in t for _, t in r53["code"])
    cf = guides.guide("cloudflare", "dns")
    assert "Zone policy" in json.dumps(cf["steps"]) and "live-verified" in cf["verified"].lower()
    assert "50" in json.dumps(guides.guide("acme", "ca"))


# ------------------------------------------------------------------ token retrieval (mock transports)
def _mt(handler):
    return httpx.MockTransport(handler)


def test_retrieve_token_panos_success_and_lab_error_text():
    def ok(req):
        assert req.method == "POST" and b"type=keygen" in req.content and b"user=acr-cert" in req.content
        return httpx.Response(200, text="<response status='success'><result><key>LUFRPT1-example==</key></result></response>")
    r = conn.retrieve_token("panos", "192.0.2.10", None, "acr-cert", "pw", transport=_mt(ok))
    assert r == {"api_key": "LUFRPT1-example==", "stored": True, "message": "Got an API key from the firewall."}
    # the exact body the lab PA-VM 12.1.9 returned for a wrong password
    bad = _mt(lambda req: httpx.Response(403, text="<response status = 'error' code = '403'><result><msg>API Error: Invalid Credential</msg></result></response>"))
    with pytest.raises(conn.TokenError, match="refused the login: API Error: Invalid Credential"):
        conn.retrieve_token("panos", "192.0.2.10", None, "acr-cert", "wrong", transport=bad)
    def down(req):
        raise httpx.ConnectTimeout("timed out", request=req)
    with pytest.raises(conn.TokenError, match="Could not reach"):
        conn.retrieve_token("panos", "192.0.2.10", None, "u", "p", transport=_mt(down))


def test_retrieve_token_f5_ftd_test_only_and_unsupported():
    f5 = _mt(lambda req: httpx.Response(200, json={"token": {"token": "ABC"}}))
    r = conn.retrieve_token("f5", "192.0.2.20", None, "acr", "pw", transport=f5)
    assert r["stored"] is False and r["api_key"] is None and "20 minutes" in r["message"]
    ftd = _mt(lambda req: httpx.Response(200, json={"access_token": "x"}))
    assert conn.retrieve_token("ftd", "192.0.2.21", None, "acr", "pw", transport=ftd)["stored"] is False
    with pytest.raises(conn.TokenError, match="REST API admin"):
        conn.retrieve_token("fortigate", "192.0.2.22", None, "admin", "pw", {})
    with pytest.raises(conn.TokenError, match="SSH login"):
        conn.retrieve_token("cisco-iosxe", "192.0.2.23", None, "u", "p")


# ------------------------------------------------------------------ device connection routes
def test_device_page_connection_card_never_shows_secrets(env):
    app, c, svc, pa, fg, sim = env
    svc.set_device_creds(fg, {"api_key": SECRET})
    t = c.get(f"/devices/{fg}").text
    assert 'id="connection"' in t and "Required" in t and "Optional" in t and "Retrieve API token" in t
    assert "saved" in t and SECRET not in t and "Generating a new key replaces the old one" in t
    t = c.get(f"/devices/{pa}").text
    card = t.split('id="connection"')[1]
    assert "lab-verified (PA-VM 12.1.9" in card and "<h3>API</h3>" in card and "<h3>SSH</h3>" not in card


def test_connection_save_merge_clear_and_audit_names_only(env):
    app, c, svc, pa, fg, sim = env
    tok = _csrf(c, f"/devices/{fg}")
    r = c.post(f"/devices/{fg}/connection/ssh", data={"csrf": tok, "cred_ssh_username": "admin", "cred_ssh_password": SECRET, "port": "2222"}, follow_redirects=False)
    assert r.status_code == 303
    d = svc._device(fg)
    creds = svc.vault.open_json(d["creds_enc"])
    assert creds == {"ssh_username": "admin", "ssh_password": SECRET} and json.loads(d["settings"])["ssh_port"] == 2222
    c.post(f"/devices/{fg}/connection/api", data={"csrf": tok, "cred_api_key": "k1", "api_user": "acr-api"})
    c.post(f"/devices/{fg}/connection/ssh", data={"csrf": tok, "cred_ssh_username": "", "clear_ssh_password": "1"})  # empty keeps, clear removes
    creds = svc.vault.open_json(svc._device(fg)["creds_enc"])
    assert creds == {"ssh_username": "admin", "api_key": "k1"} and json.loads(svc._device(fg)["settings"])["api_user"] == "acr-api"
    # a key from another method's list is ignored
    c.post(f"/devices/{fg}/connection/api", data={"csrf": tok, "cred_password": "x"})
    assert "password" not in svc.vault.open_json(svc._device(fg)["creds_enc"])
    a = _audit_text(svc)
    assert "device.connection" in a and "ssh_password" in a and SECRET not in a and "k1" not in a
    assert c.post(f"/devices/{fg}/connection/ssh", data={"csrf": "bad"}).status_code in (400, 403)
    assert c.post(f"/devices/{pa}/connection/ssh", data={"csrf": tok}).status_code == 404  # PAN-OS: SSH not used


def test_connection_test_route_json(env):
    app, c, svc, pa, fg, sim = env
    tok = _csrf(c, f"/devices/{sim}")
    j = c.post(f"/devices/{sim}/connection/api/test", data={"csrf": tok}).json()
    assert j["ok"] and "Connected over API" in j["message"]
    assert "device.connection.test" in _audit_text(svc)


def test_token_route_stores_key_drops_password_unless_kept(env, monkeypatch):
    app, c, svc, pa, fg, sim = env
    seen = {}

    def fake(kind, host, port, username, password, settings=None, ssh=None, transport=None, timeout=20):
        seen.update(kind=kind, username=username)
        if password != SECRET:
            raise conn.TokenError("The firewall refused the login: API Error: Invalid Credential.")
        return {"api_key": "NEWKEY-123", "stored": True, "message": "Got an API key from the firewall."}
    monkeypatch.setattr(conn, "retrieve_token", fake)
    tok = _csrf(c, f"/devices/{pa}")
    j = c.post(f"/devices/{pa}/token", data={"csrf": tok, "username": "acr-cert", "password": "nope"}).json()
    assert not j["ok"] and "Invalid Credential" in j["message"] and j["guide"] == "panos"
    j = c.post(f"/devices/{pa}/token", data={"csrf": tok, "username": "acr-cert", "password": SECRET}).json()
    assert j["ok"] and j["stored"] and "password was not kept" in j["message"] and "NEWKEY" not in json.dumps(j)
    creds = svc.vault.open_json(svc._device(pa)["creds_enc"])
    assert creds["api_key"] == "NEWKEY-123" and "password" not in creds
    j = c.post(f"/devices/{pa}/token", data={"csrf": tok, "username": "acr-cert", "password": SECRET, "keep_password": "1"}).json()
    assert svc.vault.open_json(svc._device(pa)["creds_enc"])["password"] == SECRET
    a = _audit_text(svc)
    assert "device.token" in a and SECRET not in a and "NEWKEY" not in a
    j = c.post(f"/devices/{sim}/token", data={"csrf": tok, "username": "u", "password": "p"}).json()
    assert not j["ok"]


def test_wizard_token_handle_stays_server_side(env, monkeypatch, tmp_path):
    app, c, svc, pa, fg, sim = env
    monkeypatch.setattr(conn, "retrieve_token", lambda *a, **k: {"api_key": "WIZKEY-9", "stored": True, "message": "Got an API key from the firewall."})
    tok = _csrf(c, "/devices/new")
    j = c.post("/devices/token", data={"csrf": tok, "kind": "panos", "host": "192.0.2.12", "username": "acr-cert", "password": SECRET}).json()
    assert j["ok"] and j["handle"] and "WIZKEY" not in json.dumps(j)
    # another user cannot redeem the handle
    from app import web_conn
    assert web_conn.peek_token(j["handle"], "olga") is None
    r = c.post("/devices", data={"csrf": tok, "name": "acme-fw-03", "kind": "panos", "host": "192.0.2.12", "username": "acr-cert",
                                 "password": SECRET, "token_handle": j["handle"]}, follow_redirects=False)
    assert r.status_code == 303
    did = int(r.headers["location"].split("/")[2].split("?")[0])
    creds = svc.vault.open_json(svc._device(did)["creds_enc"])
    assert creds["api_key"] == "WIZKEY-9" and "password" not in creds
    assert web_conn.peek_token(j["handle"], "admin") is None  # one use
    j = c.post("/devices/token", data={"csrf": tok, "kind": "cisco-iosxe", "host": "h", "username": "u", "password": "p"}).json()
    assert not j["ok"] and "SSH" in j["message"]


def test_wizard_renders_methods_map_and_guides(env):
    app, c, svc, pa, fg, sim = env
    t = c.get("/devices/new").text
    m = json.loads(re.search(r'<script type="application/json" id="conn-map">(.*?)</script>', t, re.S).group(1))
    assert m["fortigate"]["methods"][1]["id"] == "ssh" and m["panos"]["token"]["stores"]
    assert 'data-guide="panos"' in t and 'name="cred_ssh_username"' in t and 'name="token_handle"' in t


# ------------------------------------------------------------------ DNS readiness (fakes)
class FakeLookup:
    can_query_servers = False
    url = "fake"

    def __init__(self, recs=None):
        self.recs = recs or {}

    def query(self, name, rtype, server_ip=None):
        return list(self.recs.get((name.rstrip("."), rtype), []))

    def zone_of(self, name):
        return "example.com"


class FakeProvider:
    def __init__(self, lk, zone="example.com", ns=("ns1.dns.example", "ns2.dns.example"), caa=None):
        self.lk, self.zone, self.ns, self.added, self.cleared = lk, zone, list(ns), [], []
        self.caa = caa or {}

    def zone_name(self):
        return self.zone

    def nameservers(self):
        return self.ns

    def get_records(self, name, rtype):
        return list(self.caa.get(name, [])) if rtype == "CAA" else []

    def set_txt(self, records, log=print):
        for n, v in records:
            self.lk.recs[(n, "TXT")] = [v]

    def clear_txt(self, records, log=print):
        for n, v in records:
            self.lk.recs.pop((n, "TXT"), None); self.cleared.append(n)

    def add_values(self, name, rtype, values, ttl=300, log=print):
        self.added.append((name, rtype, tuple(values)))


NS = {("example.com", "NS"): ["ns1.dns.example", "ns2.dns.example"]}


def test_caa_parse_allow_deny_issuewild_and_critical():
    assert dr.caa_allows(['0 issue "letsencrypt.org"'], "letsencrypt.org", False)[0]
    assert not dr.caa_allows(['0 issue "pki.goog"'], "letsencrypt.org", False)[0]
    assert dr.caa_allows(['0 issuewild "letsencrypt.org"', '0 issue ";"'], "letsencrypt.org", True)[0]
    assert not dr.caa_allows(['0 issue "letsencrypt.org"', '0 issuewild ";"'], "letsencrypt.org", True)[0]
    assert dr.caa_allows(['0 iodef "mailto:x@example.com"'], "letsencrypt.org", False)[0]
    assert not dr.caa_allows(['128 tbs "x"'], "letsencrypt.org", False)[0]
    assert dr.ca_identifier("acme", {"directory": "https://acme-staging-v02.api.letsencrypt.org/directory"}) == "letsencrypt.org"
    assert dr.ca_identifier("acme", {"directory": "letsencrypt"}) == "letsencrypt.org" and dr.ca_identifier("acme", {"directory": "https://ca.lab.example/acme"}) is None
    assert dr.ca_identifier("adcs", {}) is None
    assert dr.find_caa("a.b.example.com", FakeLookup({("example.com", "CAA"): ['0 issue "x"']})) == ("example.com", ['0 issue "x"'])


def test_readiness_full_pass_with_test_txt_cleanup():
    lk = FakeLookup(dict(NS))
    p = FakeProvider(lk)
    res = dr.run("vpn.example.com", "letsencrypt.org", provider=p, provider_kind="route53", lk=lk, sleep=lambda s: None)
    st = {c.id: c.status for c in res.checks}
    assert st == {"caa": "ok", "ns": "ok", "cname": "info", "txt": "ok"} and res.ready and not res.plan
    assert p.cleared and p.cleared[0].startswith("_acme-challenge.acr-check-") and not any(k[1] == "TXT" for k in lk.recs)


def test_readiness_caa_fail_plan_from_provider_and_apply_add_only():
    lk = FakeLookup(dict(NS))
    p = FakeProvider(lk, caa={"vpn.example.com": ['0 issue "pki.goog"', '0 issuewild "pki.goog"']})
    res = dr.run("*.vpn.example.com", "letsencrypt.org", provider=p, provider_kind="route53", lk=lk, test_txt=False)
    caa = next(c for c in res.checks if c.id == "caa")
    assert caa.status == "fail" and "read from your DNS account" in caa.detail
    assert [(r.type, r.value) for r in res.plan] == [("CAA", '0 issue "letsencrypt.org"'), ("CAA", '0 issuewild "letsencrypt.org"')]
    assert res.plan[0].zone_line() == 'vpn.example.com. 300 IN CAA 0 issue "letsencrypt.org"'
    done = dr.apply(p, res.plan)
    assert len(done) == 2 and all(a[1] == "CAA" for a in p.added) and not hasattr(p, "deleted")
    with pytest.raises(ValueError, match="CNAME"):
        dr.apply(p, [dr.Record("_acme-challenge.x.example.com", "CNAME", "abc.auth.acme-dns.io.", "")])
    with pytest.raises(ValueError, match="copy-paste"):
        dr.apply(None, res.plan)


def test_readiness_ns_mismatch_txt_failure_and_no_provider():
    lk = FakeLookup({("example.com", "NS"): ["ns1.old-host.example"]})
    p = FakeProvider(lk)
    p.set_txt = lambda records, log=print: None  # record never shows up
    res = dr.run("vpn.example.com", "letsencrypt.org", provider=p, provider_kind="route53", lk=lk, propagation_timeout=0, sleep=lambda s: None)
    st = {c.id: c.status for c in res.checks}
    assert st["ns"] == "fail" and st["txt"] == "fail" and res.manual and "registrar" in res.manual[0]
    res = dr.run("vpn.example.com", "letsencrypt.org", lk=FakeLookup(dict(NS)))
    assert {c.id: c.status for c in res.checks}["txt"] == "skip"
    res = dr.run("vpn.example.com", None, lk=FakeLookup(dict(NS)))
    assert {c.id: c.status for c in res.checks}["caa"] == "info"


def test_doh_lookup_parses_answers():
    def h(req):
        t = req.url.params["type"]
        ans = {"CAA": [{"type": 257, "data": '0 issue "letsencrypt.org"'}], "NS": [{"type": 2, "data": "NS1.Example.NET."}],
               "TXT": [{"type": 16, "data": '"abc"'}]}.get(t, [])
        return httpx.Response(200, json={"Answer": ans})
    lk = dr.DohLookup("https://doh.example/resolve", transport=httpx.MockTransport(h))
    assert lk.query("example.com", "CAA") == ['0 issue "letsencrypt.org"']
    assert lk.query("example.com", "NS") == ["ns1.example.net"] and lk.query("x.example.com", "TXT") == ["abc"]


def test_cloudflare_mock_add_values_never_duplicates_and_check():
    calls = []

    def h(req):
        calls.append((req.method, req.url.path))
        if req.url.path.endswith("/tokens/verify"):
            return httpx.Response(200, json={"success": True, "result": {"status": "active"}})
        if req.method == "GET" and req.url.path.endswith("/dns_records"):
            return httpx.Response(200, json={"success": True, "result": [{"type": "CAA", "data": {"flags": 0, "tag": "issue", "value": "pki.goog"}}]})
        if req.method == "GET" and req.url.path == "/client/v4/zones/Z1":
            return httpx.Response(200, json={"success": True, "result": {"name": "example.com", "name_servers": ["ada.ns.cloudflare.com"]}})
        if req.method == "POST":
            return httpx.Response(200, json={"success": True, "result": {"id": "r1"}})
        return httpx.Response(404, json={"success": False, "errors": [{"code": 7003, "message": "no route"}]})
    Cloudflare.transport = httpx.MockTransport(h)
    try:
        cf = Cloudflare({"zone_id": "Z1"}, {"api_token": SECRET})
        assert cf.check()["ok"] and cf.nameservers() == ["ada.ns.cloudflare.com"]
        cf.add_values("example.com", "CAA", ['0 issue "pki.goog"', '0 issue "letsencrypt.org"'], log=lambda m: None)
        assert [c for c in calls if c[0] == "POST"] == [("POST", "/client/v4/zones/Z1/dns_records")]
        assert not [c for c in calls if c[0] == "DELETE"]
    finally:
        Cloudflare.transport = None


# ------------------------------------------------------------------ Settings: sections, guides, domains
def test_settings_sections_extensible_and_guides_in_forms(env):
    app, c, svc, pa, fg, sim = env
    from app import web_settings
    web_settings.add_section("smtp-test", "Email (SMTP)", "/settings/smtp-test", "mail", 40)
    try:
        t = c.get("/settings").text
        assert "Domains &amp; readiness" in t and "Email (SMTP)" in t and 'class="subnav"' in t
    finally:
        web_settings.SECTIONS[:] = [s for s in web_settings.SECTIONS if s["id"] != "smtp-test"]
    t = c.get("/settings/integrations").text
    assert 'class="subnav"' in t and "Domains &amp; readiness" in t and 'href="/settings/integrations" class="on"' in t
    assert 'href="/settings/integrations"' in c.get("/settings").text
    t = c.get("/settings/dns/new").text
    assert "Azure DNS" in t and "/settings/dns/guide/namecheap" in t
    t = c.get("/settings/dns/new?kind=cloudflare").text
    assert "Zone policy" in t and "live-verified" in t.lower()
    t = c.get("/settings/dns/guide/namecheap").text
    assert "acme-dns" in t and "not lab-verified" in t
    assert c.get("/settings/dns/guide/nope").status_code == 404
    t = c.get("/settings/dns/new?kind=route53").text
    assert 'details class="guide"' in t and "route53:ChangeResourceRecordSets" in t
    assert 'details class="guide"' in c.get("/settings/sources/new?kind=acme").text


def test_domains_check_fix_confirm_audit_and_rbac(env, monkeypatch, tmp_path):
    app, c, svc, pa, fg, sim = env
    lk = FakeLookup(dict(NS))
    prov = FakeProvider(lk, caa={"vpn.example.com": ['0 issue "pki.goog"']})
    monkeypatch.setattr(dr, "default_lookup", lambda: lk)
    aid = svc.save_dns("challtestsrv", "fake-dns", {"url": "http://127.0.0.1:1"}, None, actor="t")
    monkeypatch.setattr(svc, "dns_provider", lambda i: prov)
    iid = svc.add_issuer("le", "acme", {"directory": "https://acme-staging-v02.api.letsencrypt.org/directory"})
    tok = _csrf(c, "/settings/domains")
    form = {"csrf": tok, "domain": "vpn.example.com", "account": str(aid), "issuer": str(iid)}
    t = c.post("/settings/domains/check", data={**form, "quick": "1"}).text
    assert "needs attention" in t and "Add required records" in t and 'IN CAA 0 issue &#34;letsencrypt.org&#34;' in t
    t = c.post("/settings/domains/fix", data=form).text  # no confirm: shows the plan only
    assert "Yes, add these records" in t and not prov.added
    t = c.post("/settings/domains/fix", data={**form, "confirm": "yes"}).text
    assert "Added 1 record(s)" in t and prov.added == [("vpn.example.com", "CAA", ('0 issue "letsencrypt.org"',))]
    a = _audit_text(svc)
    assert "dns.readiness" in a and "dns.fix" in a
    assert c.post("/settings/domains/check", data={**form, "csrf": "bad"}).status_code in (400, 403)
    svc.add_user("vic", PW, "operator"); svc.set_setting("rbac", "on")
    v = _login(app, tmp_path, "vic", PW)
    assert v.get("/settings/domains").status_code == 403
    assert v.post("/settings/domains/fix", data={**form, "csrf": _csrf(v), "confirm": "yes"}).status_code == 403
    assert len(prov.added) == 1


# ------------------------------------------------------------------ public vs internal names
def test_name_scope_rules():
    from app import inventory as inv
    assert inv.name_scope("vpn.example.com") == ("external", "")
    assert inv.name_scope("*.example.com")[0] == "external" and inv.name_scope("8.8.8.8")[0] == "external"
    for n in ("fw01", "dc01.corp", "nas.local", "10.0.0.5", "192.0.2.1", "printer.home.arpa", "fd00::1", "app.internal"):
        assert inv.name_scope(n)[0] == "internal", n
    assert inv.names_scope(["vpn.example.com", "fw01"])[0] == "internal"


def test_public_ca_refuses_internal_names_and_scope_filter(env):
    app, c, svc, pa, fg, sim = env
    svc.add_issuer("le", "acme", {"directory": "letsencrypt-staging"})
    svc.add_issuer("lab", "localca", {"days": 30})
    le = svc.db.q("SELECT id FROM issuers WHERE name='le'", one=True)["id"]
    lab = svc.db.q("SELECT id FROM issuers WHERE name='lab'", one=True)["id"]
    tok = _csrf(c, "/certs/new")
    t = c.get("/certs/new").text
    assert 'data-public="1"' in t and "public names only" in t
    r = c.post("/certs/wizard", data={"csrf": tok, "issuer": str(le), "common_name": "fw01.corp", "level": "ec256", "schedule": "auto"})
    assert r.status_code == 400 or "public CA and will not issue for internal names" in r.text
    assert not svc.db.q("SELECT 1 FROM certificates WHERE common_name='fw01.corp'", one=True)
    r = c.post("/certs/wizard", data={"csrf": tok, "issuer": str(lab), "common_name": "fw01.corp", "level": "ec256", "schedule": "auto"}, follow_redirects=False)
    assert r.status_code in (302, 303)
    svc.add_cert("pub", "lab", "vpn.example.com")
    t = c.get("/certs?scope=internal").text
    assert "<b>fw01.corp</b>" in t and "<b>pub</b>" not in t and "Internal name" in t
    t = c.get("/certs?scope=external").text
    assert "<b>pub</b>" in t and "<b>fw01.corp</b>" not in t
    csv_text = c.get("/export/certs.csv?scope=internal").text
    assert "Name scope" in csv_text and "Internal" in csv_text and "vpn.example.com" not in csv_text


def test_revocation_badge_ok_base_only_is_a_warning():
    from app.web import TEMPLATES
    t = TEMPLATES.env.get_template("_revocation_badge.html")
    row = {"checked": "2026-12-06T12:00:00", "status": "good", "code": "ok_base_only", "method": "crl", "next_update": "", "detail": "delta CRL not applied",
           "reason": "", "revoked_at": ""}
    html = t.render(c={"id": 1}, revocation_for=lambda cid: row)
    assert 'class="pill warn"' in html and "delta CRL not applied" in html
    html = t.render(c={"id": 1}, revocation_for=lambda cid: {**row, "code": "ok"})
    assert 'class="pill ok"' in html
