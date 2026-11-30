"""'cert-references' on PAN-OS and F5: only references to the old certificate move; rollback restores each one."""
import json
import xml.etree.ElementTree as ET

import httpx

from app.adapters.f5 import BigIP
from app.adapters.panos import PanOS


class FakePan:
    def __init__(self, profiles):
        self.p, self.commits = dict(profiles), 0

    def api(self, params=None, files=None, check=True):
        p = params or {}
        ok = lambda inner="": ET.fromstring(f"<response status='success'><result>{inner}</result></response>")  # noqa: E731
        if p.get("type") == "commit":
            self.commits += 1
            return ET.fromstring("<response status='success'><result><msg>There are no changes to commit.</msg></result></response>")
        if p.get("type") == "op":
            return ok()
        xp = p.get("xpath", "")
        if xp.endswith("/ssl-tls-service-profile") and p["action"] == "get":
            return ok("<ssl-tls-service-profile>" + "".join(f"<entry name='{k}'><certificate>{v}</certificate></entry>" for k, v in self.p.items()) + "</ssl-tls-service-profile>")
        if xp.endswith("/certificate") and p["action"] == "edit":
            name = xp.split("entry[@name=")[-1].split("]")[0].strip("\"'")
            self.p[name] = ET.fromstring(p["element"]).text
        return ok()


def test_panos_swaps_only_profiles_using_old_cert_and_rolls_back():
    f = FakePan({"mp-1": "old", "mp-2": "old", "mp-3": "old", "mp-other": "different"})
    ad = PanOS("fw", creds={"api_key": "k"}, settings={"admin": "acr"}, log=lambda m: None)
    ad._api = f.api
    b = {"type": "cert-references", "match_cert": "old"}
    prev = ad.bind("new", b)
    assert f.p == {"mp-1": "new", "mp-2": "new", "mp-3": "new", "mp-other": "different"}
    assert len(json.loads(prev)["refs"]) == 3
    ad.rollback(prev, b)
    assert f.p == {"mp-1": "old", "mp-2": "old", "mp-3": "old", "mp-other": "different"} and f.commits == 1
    # next renewal: the target's current object is matched automatically
    ad.bind("new", b); prev2 = ad.bind("newer", {**b, "_current": "new"})
    assert set(f.p.values()) == {"newer", "different"} and len(json.loads(prev2)["refs"]) == 3


def test_f5_swaps_shared_and_sni_profiles_only():
    profiles = {
        "/Common/vip-a-ssl": [{"name": "default", "cert": "/Common/old", "key": "/Common/old"}],
        "/Common/vip-b-ssl": [{"name": "default", "cert": "/Common/old", "key": "/Common/old"}, {"name": "ec", "cert": "/Common/ec-other", "key": "/Common/ec-other"}],
        "/Common/other-ssl": [{"name": "default", "cert": "/Common/unrelated", "key": "/Common/unrelated"}],
    }

    def h(req):
        path = req.url.path
        if path == "/mgmt/tm/ltm/profile/client-ssl" and req.method == "GET":
            return httpx.Response(200, json={"items": [{"fullPath": k, "name": k.split("/")[-1], "certKeyChain": v} for k, v in profiles.items()]})
        if path.startswith("/mgmt/tm/ltm/profile/client-ssl/") and req.method == "PATCH":
            profiles[path.split("/")[-1].replace("~", "/")] = json.loads(req.content)["certKeyChain"]
            return httpx.Response(200, json={})
        if "/sys/crypto/cert/" in path:
            return httpx.Response(404, json={})
        return httpx.Response(200, json={})
    ad = BigIP("f5", creds={}, settings={}, log=lambda m: None)
    ad._cl = httpx.Client(base_url="https://f5", transport=httpx.MockTransport(h))
    b = {"type": "cert-references", "match_cert": "old"}
    prev = ad.bind("acr-new", b)
    assert profiles["/Common/vip-a-ssl"][0]["cert"] == "/Common/acr-new"
    assert profiles["/Common/vip-b-ssl"][0]["cert"] == "/Common/acr-new" and profiles["/Common/vip-b-ssl"][1]["cert"] == "/Common/ec-other"
    assert profiles["/Common/other-ssl"][0]["cert"] == "/Common/unrelated"
    ad.rollback(prev, b)
    assert profiles["/Common/vip-a-ssl"][0]["cert"] == "/Common/old" and profiles["/Common/vip-b-ssl"][0]["cert"] == "/Common/old"


def test_f5_add_new_creates_profile_when_missing():
    calls = []

    def h(req):
        calls.append((req.method, req.url.path, req.content.decode() if req.content else ""))
        if req.method == "GET" and req.url.path.startswith("/mgmt/tm/ltm/profile/client-ssl/"):
            return httpx.Response(404, json={})
        if "/sys/crypto/cert/" in req.url.path and req.url.path.endswith("-chain"):
            return httpx.Response(200, json={})
        return httpx.Response(200, json={})
    ad = BigIP("f5", creds={}, settings={}, log=lambda m: None)
    ad._cl = httpx.Client(base_url="https://f5", transport=httpx.MockTransport(h))
    assert ad.bind("acr-x-v1", {"type": "client-ssl", "name": "new-prof", "create": True}) is None
    post = next(json.loads(b) for m, p, b in calls if m == "POST" and p == "/mgmt/tm/ltm/profile/client-ssl")
    assert post["name"] == "new-prof" and post["certKeyChain"][0]["cert"] == "/Common/acr-x-v1" and post["certKeyChain"][0]["chain"] == "/Common/acr-x-v1-chain"
    import pytest
    with pytest.raises(Exception):
        ad.bind("acr-x-v1", {"type": "client-ssl", "name": "new-prof"})  # without create: clear error, nothing created


def test_panos_add_new_profile_requires_create_flag():
    import pytest
    f = FakePan({})
    ad = PanOS("fw", creds={"api_key": "k"}, settings={"admin": "acr"}, log=lambda m: None)
    ad._api = lambda params=None, files=None, check=True: (ET.fromstring("<response status='success'><result/></response>"))
    with pytest.raises(Exception, match="does not exist"):
        ad.bind("acr-x-v1", {"type": "ssl-tls-profile", "name": "nope"})
