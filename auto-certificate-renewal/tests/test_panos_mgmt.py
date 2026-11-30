"""PAN-OS 'management' binding: profile create + management reference + rollback, against a fake XML API."""
import json
import xml.etree.ElementTree as ET

from app.adapters.panos import PanOS


class FakeConfig:
    def __init__(self, mgmt=None, profile_cert=None):
        self.mgmt, self.profile_cert, self.calls, self.commits = mgmt, profile_cert, [], 0

    def api(self, params=None, files=None, check=True):
        p = params or {}
        self.calls.append((p.get("type"), p.get("action"), p.get("xpath", ""), p.get("element", "")))
        ok = lambda inner="": ET.fromstring(f"<response status='success'><result>{inner}</result></response>")  # noqa: E731
        if p.get("type") == "commit":
            self.commits += 1
            return ET.fromstring("<response status='success'><result><msg>There are no changes to commit.</msg></result></response>")
        if p.get("type") == "op":
            return ok()
        xp, act = p["xpath"], p["action"]
        if "ssl-tls-service-profile/entry" in xp:
            if act == "get":
                return ok(f"<entry name='x'><certificate>{self.profile_cert}</certificate></entry>" if self.profile_cert else "")
            if act == "edit":
                self.profile_cert = ET.fromstring(p["element"]).text
            if act == "delete":
                self.profile_cert = None
            return ok()
        if xp.endswith("/ssl-tls-service-profile") and act == "set" and "<entry" in p.get("element", ""):
            self.profile_cert = ET.fromstring(p["element"]).findtext("certificate")
            return ok()
        if xp.endswith("deviceconfig/system/ssl-tls-service-profile"):
            if act == "get":
                return ok(f"<ssl-tls-service-profile>{self.mgmt}</ssl-tls-service-profile>" if self.mgmt else "")
            if act == "delete":
                self.mgmt = None
            return ok()
        if xp.endswith("deviceconfig/system") and act == "set":
            self.mgmt = ET.fromstring(p["element"]).text
            return ok()
        return ok()


def mk(fake, **settings):
    ad = PanOS("fw", creds={"api_key": "k", "username": "acr"}, settings={"admin": "acr", **settings}, log=lambda m: None)
    ad._api = fake.api
    return ad


def test_management_add_new_then_rollback_to_default():
    f = FakeConfig()
    ad = mk(f)
    b = {"type": "management", "name": "acr-mgmt", "create": True}
    prev = ad.bind("acr-pa-v1", b)
    assert f.mgmt == "acr-mgmt" and f.profile_cert == "acr-pa-v1"
    assert json.loads(prev) == {"cert": None, "profile_existed": False, "mgmt": None}
    ad.rollback(prev, b)
    assert f.mgmt is None and f.profile_cert is None and f.commits == 1


def test_management_existing_profile_rollback_restores_previous():
    f = FakeConfig(mgmt="old-prof", profile_cert="old-cert")
    ad = mk(f)
    b = {"type": "management", "name": "acr-mgmt", "create": True}
    prev = ad.bind("acr-pa-v2", b)
    assert f.mgmt == "acr-mgmt"
    ad.rollback(prev, b)
    assert f.mgmt == "old-prof" and f.profile_cert == "old-cert"


def test_mgmt_xpaths_per_mode():
    assert PanOS("h", settings={}).mgmt_xpath == "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ssl-tls-service-profile"
    assert PanOS("h", settings={"mode": "panorama-local"}).base == "/config/panorama"
    t = PanOS("h", settings={"mode": "panorama", "template": "TPL"}).mgmt_xpath
    assert t.endswith("template/entry[@name=\"TPL\"]/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ssl-tls-service-profile")


def test_ssl_tls_profile_rollback_rebinds_previous_cert():
    f = FakeConfig(profile_cert="acr-x-v1")
    ad = mk(f)
    b = {"type": "ssl-tls-profile", "name": "gp"}
    prev = ad.bind("acr-x-v2", b)
    assert prev == "acr-x-v1" and f.profile_cert == "acr-x-v2"
    ad.rollback(prev, b)
    assert f.profile_cert == "acr-x-v1"
