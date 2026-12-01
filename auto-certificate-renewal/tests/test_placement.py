"""New placement vs rotate-in-place for the bindings added in 0.3.0-beta.3: FortiGate 'user-peer' (PKI user CA) and
F5 'server-ssl'. Live evidence: docs/PLACEMENT.md."""
import json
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
    def __init__(self):
        self.ss = {"pool-mtls": {"cert": "/Common/old-client", "key": "/Common/old-client", "chain": "none"}}
        self.calls = []

    def __call__(self, req):
        m, path = req.method, req.url.path
        self.calls.append((m, path))
        body = json.loads(req.content) if req.content else {}
        if path.endswith("-chain") and "/sys/crypto/cert/" in path:
            return httpx.Response(200, json={})
        if path == "/mgmt/tm/ltm/profile/server-ssl" and m == "POST":
            self.ss[body["name"]] = body; return httpx.Response(200, json=body)
        mm = re.match(r"^/mgmt/tm/ltm/profile/server-ssl/~Common~(.+)$", path)
        if mm:
            n = mm.group(1)
            if n not in self.ss:
                return httpx.Response(404, json={})
            if m == "PATCH":
                self.ss[n].update(body)
            if m == "DELETE":
                del self.ss[n]
            return httpx.Response(200, json=self.ss.get(n, {}))
        return httpx.Response(200, json={})


def _f5(fake):
    ad = BigIP("f5", creds={}, settings={"config_sync": False}, log=lambda m: None)
    ad._cl = httpx.Client(base_url="https://f5", transport=httpx.MockTransport(fake))
    return ad


def test_f5_server_ssl_new_and_rollback():
    f = FakeF5(); ad = _f5(f)
    b = {"type": "server-ssl", "name": "acr-lab-serverssl", "create": True}
    assert ad.bind("acr-x-v1", b) is None
    assert f.ss["acr-lab-serverssl"]["cert"] == "/Common/acr-x-v1" and f.ss["acr-lab-serverssl"]["chain"] == "/Common/acr-x-v1-chain"
    assert f.ss["acr-lab-serverssl"]["defaultsFrom"] == "/Common/serverssl"
    ad.rollback(None, b)
    assert "acr-lab-serverssl" not in f.ss


def test_f5_server_ssl_rotate_in_place_and_rollback():
    f = FakeF5(); ad = _f5(f)
    b = {"type": "server-ssl", "name": "pool-mtls"}
    prev = ad.bind("acr-x-v2", b)
    assert prev == "old-client" and f.ss["pool-mtls"]["cert"] == "/Common/acr-x-v2"
    ad.rollback(prev, b)
    assert f.ss["pool-mtls"]["cert"] == "/Common/old-client"
    with pytest.raises(AdapterError, match="does not exist"):
        ad.bind("acr-x-v2", {"type": "server-ssl", "name": "nope"})
