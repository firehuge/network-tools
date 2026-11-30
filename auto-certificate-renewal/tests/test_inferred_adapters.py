"""Inferred adapters: mocked HTTP checks that the documented calls are sent. This does NOT prove a real device accepts them."""
import json

import httpx
import pytest

from app.adapters import REGISTRY
from app.adapters.inferred import INFERRED
from app import certs
from app.issuers.localca import LocalCaIssuer


@pytest.fixture(autouse=True)
def _cfg(cfg):
    global CFG
    CFG = cfg


def _bundle():
    iss = LocalCaIssuer("lab", {"days": 30}, {}, CFG, lambda s: None)
    key = certs.new_key("rsa3072")
    out = iss.issue(certs.make_csr(key, "t.example.test", ["t.example.test"]), ["t.example.test"])
    return certs.Bundle("acr-t-v1", out.cert_pem, out.chain_pem, certs.key_pem(key))


class Rec:
    def __init__(self, routes):
        self.calls, self.routes = [], routes

    def __call__(self, req: httpx.Request):
        body = req.content.decode() if req.content else ""
        self.calls.append((req.method, req.url.path, dict(req.url.params), body))
        for (m, frag), resp in self.routes.items():
            if req.method == m and frag in req.url.path:
                status, j = resp(req) if callable(resp) else resp
                return httpx.Response(status, json=j)
        return httpx.Response(200, json={})


def mk(kind, routes, settings=None, creds=None):
    rec = Rec(routes)
    ad = REGISTRY[kind]("dev.example.test", creds=creds or {"username": "u", "password": "p"},
                        settings={"_transport": httpx.MockTransport(rec), **(settings or {})}, log=lambda *a: None)
    return ad, rec


def test_all_inferred_are_marked_untested_with_citations():
    for c in INFERRED:
        assert c.cap.status == "inferred" and "untested" in c.cap.label
        assert c.cap.limitations[0].startswith("UNTESTED")
        assert any(l.startswith("Docs: http") for l in c.cap.limitations), c.cap.kind


def test_netscaler_rotates_existing_certkey_and_saves():
    b = _bundle()
    ad, rec = mk("netscaler", {("GET", "/sslcertkey/"): (200, {"sslcertkey": [{"certkey": "gw", "cert": "old.crt"}]})}, {"certkey": "gw"})
    ad.install(b)
    prev = ad.bind(b.name, {})
    ad.commit()
    posts = [(m, p, q.get("action")) for m, p, q, _ in rec.calls if m == "POST"]
    assert ("POST", "/nitro/v1/config/systemfile", None) in posts
    assert ("POST", "/nitro/v1/config/sslcertkey", "update") in posts
    assert ("POST", "/nitro/v1/config/nsconfig", "save") in posts
    assert prev == "file:old.crt"
    upd = next(json.loads(bd) for m, p, q, bd in rec.calls if q.get("action") == "update")
    assert upd["sslcertkey"]["cert"] == f"{b.name}.crt" and upd["sslcertkey"]["nodomaincheck"] is True


def test_vcenter_replaces_machine_ssl():
    b = _bundle()
    ad, rec = mk("vcenter", {("POST", "/api/session"): (201, "sess-1")})
    ad.install(b)
    ad.bind(b.name, {})
    m, p, _, body = rec.calls[-1]
    assert (m, p) == ("PUT", "/api/vcenter/certificate-management/vcenter/tls")
    j = json.loads(body)
    assert "BEGIN CERTIFICATE" in j["cert"] and "PRIVATE KEY" in j["key"]


def test_ontap_creates_and_binds_cluster_cert():
    b = _bundle()
    ad, rec = mk("netapp-ontap", {("GET", "/api/security/certificates"): (200, {"records": [{"uuid": "u-1"}]}),
                                  ("GET", "/api/cluster"): (200, {"certificate": {"uuid": "old"}})})
    ad.install(b)
    assert ad.bind(b.name, {}) == "old"
    assert ("PATCH", "/api/cluster") in [(m, p) for m, p, *_ in rec.calls]


def test_scm_token_import_push():
    b = _bundle()
    ad, rec = mk("strata-cloud-manager", {("POST", "/oauth2/access_token"): (200, {"access_token": "t"})},
                 creds={"client_id": "c", "client_secret": "s", "tsg_id": "123"})
    ad.install(b)
    ad.commit("x")
    paths = [p for _, p, *_ in rec.calls]
    assert "/sse/config/v1/certificates:import" in paths and "/sse/config/v1/config-versions/candidate:push" in paths


def test_checkpoint_login_add_publish():
    b = _bundle()
    ad, rec = mk("checkpoint", {("POST", "/login"): (200, {"sid": "s"}), ("POST", "/show-server-certificate"): (404, {})})
    ad.install(b)
    ad.commit()
    paths = [p for _, p, *_ in rec.calls]
    assert "/web_api/add-server-certificate" in paths and "/web_api/publish" in paths


def test_kubernetes_secret_update_and_rollback():
    b = _bundle()
    state = {"data": {"tls.crt": "b2xk"}, "metadata": {"resourceVersion": "7"}}
    ad, rec = mk("kubernetes", {("GET", "/secrets/web"): (200, state)}, {"namespace": "apps"}, creds={"token": "x"})
    ad.install(b)
    prev = ad.bind(b.name, {"secret": "web"})
    put = json.loads([bd for m, p, q, bd in rec.calls if m == "PUT"][0])
    assert put["type"] == "kubernetes.io/tls" and put["metadata"]["resourceVersion"] == "7"
    ad.rollback(prev, {"secret": "web"})
    assert json.loads([bd for m, p, q, bd in rec.calls if m == "PUT"][-1])["data"] == {"tls.crt": "b2xk"}


def test_haproxy_combined_pem_and_tomcat_needs_password():
    b = _bundle()
    h = REGISTRY["haproxy"]("h", settings={})
    (path, data, mode), = h._files(b)
    assert b"BEGIN CERTIFICATE" in data and b"PRIVATE KEY" in data and mode == "600"
    with pytest.raises(Exception):
        REGISTRY["tomcat"]("h", creds={}, settings={})._files(b)
    (p, ks, _), = REGISTRY["tomcat"]("h", creds={"keystore_password": "test-only"}, settings={})._files(b)
    from cryptography.hazmat.primitives.serialization import pkcs12
    assert pkcs12.load_key_and_certificates(ks, b"test-only")[1].fingerprint(__import__("cryptography").hazmat.primitives.hashes.SHA256()).hex() == b.sha256
