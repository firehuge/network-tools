"""New placement vs rotate-in-place for the bindings added in 0.3.0-beta.3: FortiGate 'user-peer' (PKI user CA) and
F5 'server-ssl'. Live evidence: docs/PLACEMENT.md."""
import json, time
import re

import httpx
import pytest

from app.adapters import fortigate as F
from app.adapters.base import AdapterError
from app.adapters.f5 import BigIP
from tests.test_fortigate import FakeFGT
from tests.test_fortigate_util import chained_bundle


class FakePeers(FakeFGT):
    def __init__(self):
        super().__init__()
        self.peer = {"corp-pki": {"name": "corp-pki", "ca": "Old_Issuing_CA", "subject": "O=Lab"}}

    def __call__(self, req):
        m, p = req.method, req.url.path
        body = json.loads(req.content) if req.content else {}
        ok = lambda res=None: httpx.Response(200, json={"status": "success", "results": res if res is not None else {}})
        if p == "/api/v2/cmdb/user/peer" and m == "POST":
            self.peer[body["name"]] = dict(body); return ok()
        mm = re.match(r"^/api/v2/cmdb/user/peer/(.+)$", p)
        if mm:
            n = mm.group(1)
            if n not in self.peer:
                return httpx.Response(404, json={"status": "error"})
            if m == "PUT":
                self.peer[n].update(body)
            if m == "DELETE":
                del self.peer[n]; return ok()
            return ok([self.peer[n]])
        return super().__call__(req)


@pytest.fixture
def fgt(monkeypatch):
    fake = FakePeers()
    monkeypatch.setattr(F.FortiGate, "_c", lambda self: httpx.Client(transport=httpx.MockTransport(fake), base_url="https://fgt.test"))
    return fake


def _a():
    return F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)


def test_user_peer_new_placement_then_rollback_deletes(fgt):
    a, b = _a(), chained_bundle("acr-peer-v1")
    a.install(b)
    binding = {"type": "user-peer", "name": "acr-lab-peer", "create": True}
    assert a.bind(b.name, binding) is None
    assert fgt.peer["acr-lab-peer"]["ca"] == "CA_Cert_1" and a.bound_ok(b, binding)
    a.rollback(None, binding)
    assert "acr-lab-peer" not in fgt.peer


def test_user_peer_rotate_in_place_and_rollback(fgt):
    a, b = _a(), chained_bundle("acr-peer-v2")
    a.install(b)
    binding = {"type": "user-peer", "name": "corp-pki"}
    prev = a.bind(b.name, binding)
    assert prev == "ca:Old_Issuing_CA" and fgt.peer["corp-pki"]["ca"] == "CA_Cert_1"
    assert fgt.peer["corp-pki"]["subject"] == "O=Lab"            # only the CA moves
    a.rollback(prev, binding)
    assert fgt.peer["corp-pki"]["ca"] == "Old_Issuing_CA"


def test_user_peer_guards(fgt):
    a, b = _a(), chained_bundle("acr-peer-v3")
    a.install(b)
    with pytest.raises(AdapterError, match="does not exist"):
        a.bind(b.name, {"type": "user-peer", "name": "missing"})
    with pytest.raises(AdapterError, match="refusing"):
        a.bind(b.name, {"type": "user-peer", "name": "not-acr", "create": True})


class FakeF5:
    """iControl stand-in. Built-in default.crt is paired with default.key (not default.crt as a key),
    which is what live BIG-IP returns with HTTP 400 'File object ... is missing' if you get it wrong."""
    def __init__(self, profile=None, keys=None, certs=None):
        self.ss = profile or {"pool-mtls": {"cert": "/Common/default.crt", "key": "/Common/default.key", "chain": "none"}}
        self.keys = set(keys or ("/Common/default.key",))
        self.certs = set(certs or ("/Common/default.crt",))
        self.calls = []

    def __call__(self, req):
        m, path = req.method, req.url.path
        self.calls.append((m, path))
        body = json.loads(req.content) if req.content else {}
        ck = re.match(r"^/mgmt/tm/sys/crypto/(cert|key)/~Common~(.+)$", path)
        if ck:
            typ, name = ck.group(1), ck.group(2)
            store = self.certs if typ == "cert" else self.keys
            exists = f"/Common/{name}" in store or name in store
            return httpx.Response(200 if exists else 404, json={})
        if path == "/mgmt/tm/ltm/profile/server-ssl" and m == "POST":
            miss = self._missing(body)
            if miss:
                return httpx.Response(400, json={"message": f"0107134a:3: File object by name ({miss}) is missing."})
            self.ss[body["name"]] = body
            self._remember(body)
            return httpx.Response(200, json=body)
        mm = re.match(r"^/mgmt/tm/ltm/profile/server-ssl/~Common~(.+)$", path)
        if mm:
            n = mm.group(1)
            if n not in self.ss:
                return httpx.Response(404, json={})
            if m == "PATCH":
                miss = self._missing(body)
                if miss:
                    return httpx.Response(400, json={"message": f"0107134a:3: File object by name ({miss}) is missing."})
                self.ss[n].update(body)
            if m == "DELETE":
                del self.ss[n]
            return httpx.Response(200, json=self.ss.get(n, {}))
        if path == "/mgmt/shared/authn/login":
            return httpx.Response(200, json={"token": {"token": "t", "name": "tok-test"}})
        if path.startswith("/mgmt/shared/authz/tokens/") and m == "DELETE":
            return httpx.Response(200, json={})
        return httpx.Response(200, json={})

    def _missing(self, body):
        for field in ("cert", "key"):
            v = body.get(field)
            if not v or v == "none":
                continue
            store = self.certs if field == "cert" else self.keys
            if v not in store and v.split("/")[-1] not in store:
                return v
        return None

    def _remember(self, body):
        if body.get("cert") and body["cert"] != "none":
            self.certs.add(body["cert"])
        if body.get("key") and body["key"] != "none":
            self.keys.add(body["key"])
        if body.get("chain") and body["chain"] != "none":
            self.certs.add(body["chain"])


def _f5(fake):
    ad = BigIP("f5", creds={}, settings={"config_sync": False}, log=lambda m: None)
    tr = httpx.MockTransport(fake)
    ad._httpx_transport = tr
    ad._cl = httpx.Client(base_url="https://f5", transport=tr)
    ad._ssh_exec = lambda command: (_ for _ in ()).throw(AdapterError("ssh disabled in unit tests"))
    return ad


def test_f5_server_ssl_new_and_rollback():
    f = FakeF5(profile={}); ad = _f5(f)
    # ACR objects exist as cert+key of the same name plus a -chain cert
    f.certs.update({"/Common/acr-x-v1", "/Common/acr-x-v1-chain"})
    f.keys.add("/Common/acr-x-v1")
    b = {"type": "server-ssl", "name": "acr-lab-serverssl", "create": True}
    assert ad.bind("acr-x-v1", b) is None
    assert f.ss["acr-lab-serverssl"]["cert"] == "/Common/acr-x-v1" and f.ss["acr-lab-serverssl"]["chain"] == "/Common/acr-x-v1-chain"
    assert f.ss["acr-lab-serverssl"]["key"] == "/Common/acr-x-v1"
    assert f.ss["acr-lab-serverssl"]["defaultsFrom"] == "/Common/serverssl"
    ad.rollback(None, b)
    assert "acr-lab-serverssl" not in f.ss


def test_f5_server_ssl_rotate_in_place_and_rollback():
    f = FakeF5(); ad = _f5(f)
    f.certs.update({"/Common/acr-x-v2", "/Common/acr-x-v2-chain"})
    f.keys.add("/Common/acr-x-v2")
    b = {"type": "server-ssl", "name": "pool-mtls"}
    prev = json.loads(ad.bind("acr-x-v2", b))
    assert prev == {"cert": "/Common/default.crt", "key": "/Common/default.key", "chain": "none"}
    assert f.ss["pool-mtls"]["cert"] == "/Common/acr-x-v2" and f.ss["pool-mtls"]["key"] == "/Common/acr-x-v2"
    ad.rollback(json.dumps(prev), b)
    assert f.ss["pool-mtls"]["cert"] == "/Common/default.crt"
    assert f.ss["pool-mtls"]["key"] == "/Common/default.key"
    assert f.ss["pool-mtls"]["chain"] == "none"
    with pytest.raises(AdapterError, match="does not exist"):
        ad.bind("acr-x-v2", {"type": "server-ssl", "name": "nope"})


def test_f5_server_ssl_rollback_legacy_cert_name_finds_default_key():
    """prev_binding written before the snapshot fix was only the cert leaf (default.crt)."""
    f = FakeF5(); ad = _f5(f)
    f.certs.update({"/Common/acr-x-v3", "/Common/acr-x-v3-chain"})
    f.keys.add("/Common/acr-x-v3")
    b = {"type": "server-ssl", "name": "pool-mtls"}
    ad.bind("acr-x-v3", b)
    assert f.ss["pool-mtls"]["key"] == "/Common/acr-x-v3"
    ad.rollback("default.crt", b)
    assert f.ss["pool-mtls"]["cert"] == "/Common/default.crt"
    assert f.ss["pool-mtls"]["key"] == "/Common/default.key"


def test_f5_server_ssl_same_name_key_still_used_for_acr_objects():
    f = FakeF5(profile={"pool-mtls": {"cert": "/Common/acr-x-v1", "key": "/Common/acr-x-v1", "chain": "/Common/acr-x-v1-chain"}})
    f.certs.update({"/Common/acr-x-v1", "/Common/acr-x-v1-chain", "/Common/acr-x-v2", "/Common/acr-x-v2-chain"})
    f.keys.update({"/Common/acr-x-v1", "/Common/acr-x-v2"})
    ad = _f5(f)
    b = {"type": "server-ssl", "name": "pool-mtls"}
    prev = json.loads(ad.bind("acr-x-v2", b))
    assert prev["cert"] == "/Common/acr-x-v1" and prev["key"] == "/Common/acr-x-v1"
    ad.rollback(json.dumps(prev), b)
    assert f.ss["pool-mtls"]["cert"] == "/Common/acr-x-v1" and f.ss["pool-mtls"]["key"] == "/Common/acr-x-v1"


class FakeF5Httpd(FakeF5):
    def __init__(self):
        super().__init__(profile={})
        self.httpd = {"sslCertfile": "/etc/httpd/conf/ssl.crt/server.crt",
                      "sslCertkeyfile": "/etc/httpd/conf/ssl.key/server.key",
                      "sslCertchainfile": "none"}
        self.bash = []
        self.uploads = {}

    def __call__(self, req):
        m, path = req.method, req.url.path
        if "/mgmt/shared/file-transfer/uploads/" in path and m == "POST":
            self.uploads[path.split("/")[-1]] = req.content
            return httpx.Response(200, json={})
        body = json.loads(req.content) if req.content else {}
        if path == "/mgmt/tm/sys/httpd":
            if m == "PATCH":
                self.httpd.update({k: body[k] for k in ("sslCertfile", "sslCertkeyfile", "sslCertchainfile") if k in body})
            return httpx.Response(200, json=dict(self.httpd))
        if path == "/mgmt/tm/sys/service" and m == "POST":
            return httpx.Response(200, json={"command": "restart"})
        if path == "/mgmt/tm/util/bash" and m == "POST":
            args = body.get("utilCmdArgs") or ""
            self.bash.append(args)
            if "tmsh modify sys httpd" in args or "modify sys httpd" in args:
                def grab(flag):
                    m2 = re.search(rf"{flag}\s+(\S+)", args)
                    return m2.group(1) if m2 else None
                if grab("ssl-certfile"):
                    self.httpd["sslCertfile"] = grab("ssl-certfile")
                if grab("ssl-certkeyfile"):
                    self.httpd["sslCertkeyfile"] = grab("ssl-certkeyfile")
                if grab("ssl-certchainfile"):
                    self.httpd["sslCertchainfile"] = grab("ssl-certchainfile")
                out = "ok"
            elif "test -s" in args:
                out = "OK"
            elif "sha256sum" in args:
                out = "bb" + "0"*62 + "  -\n"
            elif "bigstart status httpd" in args:
                out = "httpd (pid 1) is running..."
            elif "ps -ef" in args:
                out = "root 1 0 0 00:00 ? Ss 0:00 /usr/sbin/httpd -DTrafficShield -DAVRUI\n"
            else:
                out = "ok"
            return httpx.Response(200, json={"commandResult": out})
        return super().__call__(req)


def test_f5_httpd_bind_and_rollback(monkeypatch):
    f = FakeF5Httpd(); ad = _f5(f)
    monkeypatch.setattr(ad, "_wait_httpd", lambda timeout=90, expect_sha256=None, not_sha256=None: {"serial": "abc", "sha256": "aa"})
    prev = json.loads(ad.bind("acr-f5-httpd-v1", {"type": "httpd"}))
    assert prev["sslCertfile"].endswith("server.crt") and prev["sslCertkeyfile"].endswith("server.key")
    assert f.httpd["sslCertfile"] == "/config/httpd/conf/ssl.crt/acr-f5-httpd-v1.crt"
    assert f.httpd["sslCertkeyfile"] == "/config/httpd/conf/ssl.key/acr-f5-httpd-v1.key"
    ad.rollback(json.dumps(prev), {"type": "httpd"})
    assert f.httpd["sslCertfile"] == "/etc/httpd/conf/ssl.crt/server.crt"
    assert f.httpd["sslCertkeyfile"] == "/etc/httpd/conf/ssl.key/server.key"


def test_f5_httpd_management_alias_and_auto_rollback(monkeypatch):
    f = FakeF5Httpd(); ad = _f5(f)
    def wait(timeout=90, expect_sha256=None, not_sha256=None):
        # new ACR path is treated as "443 down"; restored factory path comes back
        if f.httpd["sslCertfile"].endswith("acr-f5-httpd-v2.crt"):
            return None
        return {"serial": "9", "sha256": "bb"}
    monkeypatch.setattr(ad, "_wait_httpd", wait)
    with pytest.raises(AdapterError, match="did not present the new certificate"):
        ad.bind("acr-f5-httpd-v2", {"type": "management"})
    assert f.httpd["sslCertfile"].endswith("server.crt")
    assert f.httpd["sslCertkeyfile"].endswith("server.key")


def test_f5_httpd_stage_files_and_refuse_default_names(monkeypatch):
    f = FakeF5Httpd(); ad = _f5(f)
    class B:
        name = "acr-x-v1"
        cert_pem = b"cert-pem-placeholder\n"
        chain_pem = b"chain-pem-placeholder\n"
        def key_pem_traditional(self):
            return b"key-pem-placeholder\n"
    paths = ad._httpd_stage_files(B())
    assert paths["sslCertfile"].endswith("/acr-x-v1.crt")
    assert paths["sslCertkeyfile"].endswith("/acr-x-v1.key")
    assert "httpd.crt" in "".join(f.bash)
    with pytest.raises(AdapterError, match="default httpd"):
        ad._httpd_safe("server.crt")


def test_f5_httpd_wait_requires_new_leaf(monkeypatch):
    f = FakeF5Httpd(); ad = _f5(f)
    seq = [{"serial": "old", "sha256": "aa"}, {"serial": "old", "sha256": "aa"}, {"serial": "new", "sha256": "bb"}]
    monkeypatch.setattr(ad, "_httpd_up", lambda timeout=15: seq.pop(0) if seq else {"serial": "new", "sha256": "bb"})
    monkeypatch.setattr(time, "sleep", lambda s: None)
    got = ad._wait_httpd(timeout=30, expect_sha256="bb")
    assert got["sha256"] == "bb" and not seq

def test_f5_httpd_wait_rejects_unchanged_leaf(monkeypatch):
    f = FakeF5Httpd(); ad = _f5(f)
    clock = {"t": 0}
    monkeypatch.setattr(time, "time", lambda: clock["t"])
    def sleep(s):
        clock["t"] += s
    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(ad, "_httpd_up", lambda timeout=15: {"serial": "old", "sha256": "aa"})
    assert ad._wait_httpd(timeout=10, not_sha256="aa") is None
