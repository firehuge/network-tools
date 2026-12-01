"""PAN-OS GlobalProtect placements: gp-portal / gp-gateway SSL/TLS profile references and certificate-profile CA lists
(new placement, rotation, rollback) against a small fake XML config store."""
import json
import xml.etree.ElementTree as ET

import pytest

from app.adapters.base import AdapterError
from app.adapters.panos import PanOS

VS = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name=\"vsys1\"]"
PORTAL = VS + "/global-protect/global-protect-portal/entry[@name=\"gp1\"]"
GW = VS + "/global-protect/global-protect-gateway/entry[@name=\"gw1\"]"


class Store:
    """xpath -> XML text of the node; enough for the paths the GP bindings use."""
    def __init__(self, nodes):
        self.n, self.commits = dict(nodes), 0

    def api(self, params=None, files=None, check=True):
        p = params or {}
        ok = lambda inner="": ET.fromstring(f"<response status='success'><result>{inner}</result></response>")  # noqa: E731
        if p.get("type") == "commit":
            self.commits += 1
            return ok("<msg>There are no changes to commit.</msg>")
        if p.get("type") == "op":
            return ok()
        xp, act = p["xpath"], p["action"]
        if act == "get":
            if xp in self.n:
                return ok(self.n[xp])
            return ok()
        if act == "delete":
            self.n.pop(xp, None)
            for k in [k for k in self.n if k.startswith(xp + "/")]:
                self.n.pop(k)
            return ok()
        el = ET.fromstring(p["element"])
        if act == "set" and el.tag == "entry":
            self.n[f"{xp}/entry[@name=\"{el.get('name')}\"]"] = p["element"]
            ca = el.find("CA")
            if ca is not None:
                self.n[f"{xp}/entry[@name=\"{el.get('name')}\"]/CA"] = ET.tostring(ca, encoding="unicode")
            cert = el.findtext("certificate")
            if cert:
                self.n[f"{xp}/entry[@name=\"{el.get('name')}\"]"] = f"<entry name='{el.get('name')}'><certificate>{cert}</certificate></entry>"
            return ok()
        if act in ("set", "edit"):
            path = xp if act == "edit" else f"{xp}/{el.tag}"
            self.n[path] = p["element"]
            if path.endswith("/CA"):   # keep the parent entry readable with its CA list
                parent = path[:-3]
                name = parent.rsplit('"', 2)[1]
                self.n[parent] = f"<entry name='{name}'>{p['element']}</entry>"
            if path.endswith("/certificate"):
                parent = path[: -len("/certificate")]
                name = parent.rsplit('"', 2)[1]
                self.n[parent] = f"<entry name='{name}'>{p['element']}</entry>"
        return ok()

    def ca_names(self, prof):
        x = self.n.get(f"/config/shared/certificate-profile/entry[@name=\"{prof}\"]")
        return [e.get("name") for e in ET.fromstring(x).iter("entry") if e.get("name") != prof] if x else None


def mk(store, cas):
    ad = PanOS("fw", creds={"api_key": "k"}, settings={"admin": "acr"}, log=lambda m: None)
    ad._api = store.api
    ad._last_ca_names = cas
    return ad


def test_certificate_profile_new_placement_and_rollback_deletes_it():
    s = Store({})
    ad = mk(s, ["acr-ca-root1", "acr-ca-int1"])
    b = {"type": "certificate-profile", "name": "gp-certprof", "create": True}
    prev = ad.bind("leaf-v1", b)
    assert s.ca_names("gp-certprof") == ["acr-ca-root1", "acr-ca-int1"]
    assert ad.bound_ok(None, b) is True
    ad.rollback(prev, b)
    assert s.ca_names("gp-certprof") is None and s.commits == 1


def test_certificate_profile_missing_without_create_is_refused():
    with pytest.raises(AdapterError, match="does not exist"):
        mk(Store({}), ["acr-ca-x"]).bind("leaf", {"type": "certificate-profile", "name": "nope"})


def test_certificate_profile_rotates_expiring_ca_keeps_others_and_ocsp_and_rolls_back():
    xp = "/config/shared/certificate-profile/entry[@name=\"gp-certprof\"]"
    ca = ("<CA><entry name='old-int'><default-ocsp-url>http://o</default-ocsp-url></entry>"
          "<entry name='partner-root'><default-ocsp-url>http://p</default-ocsp-url></entry><entry name='acr-ca-oldacr'/></CA>")
    s = Store({xp: f"<entry name='gp-certprof'>{ca}</entry>", xp + "/CA": ca})
    ad = mk(s, ["acr-ca-root1", "acr-ca-int2"])
    b = {"type": "certificate-profile", "name": "gp-certprof", "match_ca": ["old-int"]}
    prev = ad.bind("leaf-v2", b)
    assert s.ca_names("gp-certprof") == ["partner-root", "acr-ca-root1", "acr-ca-int2"]
    assert "http://p" in s.n[xp + "/CA"] and "http://o" not in s.n[xp + "/CA"]
    ad.rollback(prev, b)
    assert s.ca_names("gp-certprof") == ["old-int", "partner-root", "acr-ca-oldacr"] and "http://o" in s.n[xp + "/CA"]


def test_gp_portal_new_profile_then_rollback_restores_previous_reference():
    s = Store({PORTAL: "<entry name='gp1'/>", PORTAL + "/portal-config/ssl-tls-service-profile":
               "<ssl-tls-service-profile>lab-portal-prof</ssl-tls-service-profile>"})
    ad = mk(s, [])
    b = {"type": "gp-portal", "portal": "gp1", "name": "acr-gp-portal", "create": True}
    prev = ad.bind("leaf-v1", b)
    assert "acr-gp-portal" in s.n[PORTAL + "/portal-config/ssl-tls-service-profile"]
    assert json.loads(prev) == {"cert": None, "profile_existed": False, "mgmt": "lab-portal-prof"}
    ad.rollback(prev, b)
    assert "lab-portal-prof" in s.n[PORTAL + "/portal-config/ssl-tls-service-profile"]
    assert "/config/shared/ssl-tls-service-profile/entry[@name=\"acr-gp-portal\"]" not in s.n


def test_gp_gateway_rotation_inside_existing_profile():
    prof = "/config/shared/ssl-tls-service-profile/entry[@name=\"gw-prof\"]"
    s = Store({GW: "<entry name='gw1'/>", GW + "/ssl-tls-service-profile": "<ssl-tls-service-profile>gw-prof</ssl-tls-service-profile>",
               prof: "<entry name='gw-prof'><certificate>old-cert</certificate></entry>"})
    ad = mk(s, [])
    b = {"type": "gp-gateway", "gateway": "gw1", "name": "gw-prof"}
    prev = ad.bind("leaf-v2", b)
    assert "leaf-v2" in s.n[prof] and json.loads(prev)["cert"] == "old-cert"
    ad.rollback(prev, b)
    assert "old-cert" in s.n[prof] and "gw-prof" in s.n[GW + "/ssl-tls-service-profile"]


def test_gp_portal_must_exist():
    with pytest.raises(AdapterError, match="not found"):
        mk(Store({}), []).bind("leaf", {"type": "gp-portal", "portal": "missing", "name": "p", "create": True})


def test_certificate_profile_when_keypair_was_already_installed():
    """Deploy after a rollback: installed_ok() is true so install() is skipped; bind still finds the chain."""
    from tests.test_fortigate_util import chained_bundle
    s = Store({})
    ad = mk(s, None)
    ad.settings["fips_cc"] = False
    imported = []
    ad._import_ca = lambda ca: imported.append(ca) or False
    ad._last_bundle = chained_bundle("leaf-v3")
    b = {"type": "certificate-profile", "name": "gp-certprof", "create": True}
    ad.bind("leaf-v3", b)
    assert s.ca_names("gp-certprof") == [PanOS._ca_name(imported[0])] and len(imported) == 1


def test_certificate_profile_ignores_unrelated_extra_root():
    """extra_ca_pem (e.g. ISRG Root X1 for ACME) must not end up trusted in a client-cert profile for an AD CS chain."""
    from tests.test_fortigate_util import chained_bundle
    other = chained_bundle("other")
    s = Store({})
    ad = mk(s, None)
    ad.settings["extra_ca_pem"] = other.chain_pem.decode()
    ad._import_ca = lambda ca: False
    b = chained_bundle("leaf-v4")
    ad._last_bundle = b
    ad.bind("leaf-v4", {"type": "certificate-profile", "name": "gp-certprof", "create": True})
    assert s.ca_names("gp-certprof") == [PanOS._ca_name(b.chain[0])]
