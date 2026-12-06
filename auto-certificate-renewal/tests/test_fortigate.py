"""FortiGate adapter against a fake FortiOS 7.4 REST API (httpx.MockTransport). Live evidence: docs/TESTING-STATUS.md."""
import base64
import json
import re

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12, Encoding

from app.adapters import fortigate as F
from app.adapters.base import AdapterError


class FakeFGT:
    def __init__(self, ha_mode="standalone", peers=None, sums=None, fips=False):
        self.fips = fips
        self.cas = []  # subjects of imported CA certs, in import order
        self.ca_pems = []
        self.local = {"Fortinet_Factory": b"-----BEGIN CERTIFICATE-----\nZmFjdG9yeQ==\n-----END CERTIFICATE-----\n", "Existing GUI": b"x"}
        self.glob = {"admin-server-cert": "Existing GUI", "hostname": "fgt1"}
        self.sslvpn = {"servercert": "Fortinet_Factory"}
        self.profiles = {"no-inspection": {"name": "no-inspection", "server-cert": [], "mode": "re-sign", "https": "disable", "exempt": []},
                         "deep-inspection": {"name": "deep-inspection", "server-cert": [], "mode": "re-sign", "https": "deep-inspection",
                                             "exempt": [{"id": 1, "type": "fortiguard-category"}]}}
        self.ha = {"mode": ha_mode}
        self.peers = peers if peers is not None else [{"hostname": "fgt1", "primary": True}]
        self.sums = sums or ["abc"]
        self.calls = []
        self.drop_next_put_global = False
        self.fail_profile_put = False

    def __call__(self, req: httpx.Request):
        m, p = req.method, req.url.path
        self.calls.append((m, p))
        body = json.loads(req.content) if req.content else {}
        ok = lambda res=None: httpx.Response(200, json={"status": "success", "results": res if res is not None else {}})
        if p == "/api/v2/monitor/system/status":
            return httpx.Response(200, json={"status": "success", "serial": "FGT61ETEST000000", "version": "v7.4.9",
                                             "results": {"hostname": self.glob["hostname"], "model_name": "FortiGate", "model_number": "61E"}})
        if p == "/api/v2/cmdb/system/ha":
            return ok(self.ha)
        if p == "/api/v2/monitor/system/ha-peer":
            return ok(self.peers)
        if p == "/api/v2/monitor/system/ha-checksums":
            return ok([{"checksum": {"all": s}} for s in self.sums])
        if p == "/api/v2/monitor/vpn-certificate/local/import":
            der = base64.b64decode(body["file_content"])
            key, cert, _ = pkcs12.load_key_and_certificates(der, body["password"].encode())
            assert key is not None and body["type"] == "pkcs12"
            if self.fips:
                try:
                    cert.extensions.get_extension_for_class(x509.BasicConstraints)
                except x509.ExtensionNotFound:
                    return httpx.Response(500, json={"status": "error", "error": -329})
                if cert.issuer.rfc4514_string() not in self.cas:
                    return httpx.Response(500, json={"status": "error", "error": -329})
            self.local[body["certname"]] = cert.public_bytes(Encoding.PEM)
            return ok()
        if p == "/api/v2/monitor/vpn-certificate/ca/import":
            raw = base64.b64decode(body["file_content"])
            if raw in self.ca_pems:
                return httpx.Response(500, json={"status": "error", "error": -5})
            ca = x509.load_pem_x509_certificate(raw)
            self.cas.append(ca.subject.rfc4514_string())
            self.ca_pems.append(raw)
            return ok()
        if p == "/api/v2/cmdb/system/fips-cc":
            return ok({"status": "enable" if self.fips else "disable"})
        if p == "/api/v2/cmdb/vpn.certificate/ca":
            return ok([{"name": f"CA_Cert_{i + 1}", "source": "user", "ca": ""} for i in range(len(self.ca_pems))])
        if p == "/api/v2/monitor/system/certificate/download":
            if req.url.params.get("type") == "ca":
                i = int(req.url.params["mkey"].rsplit("_", 1)[1]) - 1
                return httpx.Response(200, content=self.ca_pems[i])
            pem = self.local.get(req.url.params["mkey"])
            return httpx.Response(200, content=pem) if pem else httpx.Response(404, json={"status": "error"})
        if p == "/api/v2/cmdb/vpn.certificate/local":
            return ok([{"name": n, "source": "user"} for n in self.local])
        if p.startswith("/api/v2/cmdb/vpn.certificate/local/") and m == "DELETE":
            n = p.rsplit("/", 1)[1]
            refs = [self.glob["admin-server-cert"], self.sslvpn["servercert"]] + [c["name"] for pr in self.profiles.values() for c in pr["server-cert"]]
            if n in refs:
                return httpx.Response(500, json={"status": "error", "cli_error": "entry is used"})
            self.local.pop(n, None); return ok()
        if p == "/api/v2/cmdb/system/global":
            if m == "PUT":
                assert body["admin-server-cert"] in self.local
                self.glob.update(body)
                if self.drop_next_put_global:
                    self.drop_next_put_global = False
                    raise httpx.ReadError("connection reset (admin HTTPS restart)", request=req)
            return ok(self.glob)
        if p == "/api/v2/cmdb/vpn.ssl/settings":
            if m == "PUT":
                self.sslvpn.update(body)
            return ok(self.sslvpn)
        if p == "/api/v2/cmdb/firewall/ssl-ssh-profile":
            if m == "POST":  # FortiOS 7.4: a plain create fails validation but the object is saved anyway
                self.profiles[body["name"]] = {"name": body["name"], "server-cert": body.get("server-cert", []), "mode": "re-sign",
                                               "https": "deep-inspection", "exempt": []}
                return httpx.Response(500, json={"status": "error", "cli_error": ["Must set at least one port for HTTP3(QUIC)."]})
            return ok(list(self.profiles.values()))
        mc = re.match(r"^/api/v2/cmdb/firewall/ssl-ssh-profile/([^/]+)$", p)
        if mc and m == "POST" and req.url.params.get("action") == "clone":
            src, new = mc.group(1), req.url.params["nkey"]
            if src not in self.profiles or new in self.profiles:
                return httpx.Response(500, json={"status": "error", "error": -5})
            self.profiles[new] = json.loads(json.dumps(self.profiles[src])) | {"name": new}
            return ok()
        mm = re.match(r"^/api/v2/cmdb/firewall/ssl-ssh-profile/(.+)$", p)
        if mm:
            n = mm.group(1)
            if n not in self.profiles:
                return httpx.Response(404, json={"status": "error", "http_status": 404})
            if m == "PUT":
                if self.fail_profile_put:
                    return httpx.Response(500, json={"status": "error", "error": -651})
                pr = self.profiles[n]
                if "ssl-exempt" in body:
                    pr["exempt"] = body["ssl-exempt"]
                if body.get("server-cert-mode") == "replace":
                    if pr["exempt"]:
                        return httpx.Response(500, json={"status": "error", "cli_error": ["The server certificate 'replace' mode can't support category exempt."]})
                    if pr["https"] == "deep-inspection":  # FortiOS ignores the mode otherwise, and still says success
                        pr["mode"] = "replace"
                if "server-cert" in body:
                    pr["server-cert"] = body["server-cert"]
            if m == "DELETE":
                del self.profiles[n]
                return ok()
            pr = self.profiles[n]
            return ok([{"name": n, "server-cert": pr["server-cert"], "server-cert-mode": pr["mode"], "ssl-exempt": pr["exempt"],
                        "https": {"status": pr["https"]}}])
        return httpx.Response(404, json={"status": "error"})


@pytest.fixture
def fgt(monkeypatch):
    fake = FakeFGT()
    monkeypatch.setattr(F.FortiGate, "_c", lambda self: httpx.Client(transport=httpx.MockTransport(fake), base_url="https://fgt.test"))
    return fake


def _bundle(name="acr-fgt-20261130-v1"):
    from tests.test_fortigate_util import bundle
    return bundle(name)


def test_import_readback_bind_profile_and_rollback(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    assert a.preflight()["ha"]["primary"]
    b = _bundle()
    a.install(b)
    assert a.installed_ok(b)
    binding = {"type": "ssl-ssh-profile", "name": "acr-test-profile", "create": True}
    assert a.bind(b.name, binding) is None and a.bound_ok(b, binding) is True      # read-back, no listener
    a.rollback(None, binding)                                                       # ACR-created profile is deleted ...
    assert "acr-test-profile" not in fgt.profiles
    a.remove(b.name)                                                                # ... so the import is unreferenced
    assert b.name not in fgt.local


def test_create_refuses_non_acr_profile_name(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    with pytest.raises(AdapterError, match="refusing"):
        a.bind("acr-x", {"type": "ssl-ssh-profile", "name": "deep-inspection-copy", "create": True})


def test_admin_gui_survives_https_restart_and_rebinds_previous(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    b = _bundle()
    a.install(b)
    fgt.drop_next_put_global = True                      # the PUT applies, then the listener restarts
    prev = a.bind(b.name, {"type": "admin-gui"})
    assert prev == "Existing GUI" and fgt.glob["admin-server-cert"] == b.name
    assert a.bound_ok(b, {"type": "admin-gui"}) is True
    a.rollback(prev, {"type": "admin-gui"})
    assert fgt.glob["admin-server-cert"] == "Existing GUI"


def test_bound_ok_false_when_readback_differs(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    assert a.bound_ok(_bundle(), {"type": "sslvpn"}) is False


def test_ha_secondary_refused_and_sync_wait(monkeypatch):
    fake = FakeFGT(ha_mode="a-p", peers=[{"hostname": "fgt1", "primary": False}, {"hostname": "fgt2", "primary": True}])
    monkeypatch.setattr(F.FortiGate, "_c", lambda self: httpx.Client(transport=httpx.MockTransport(fake), base_url="https://fgt.test"))
    with pytest.raises(AdapterError, match="not the HA primary"):
        F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None).preflight()
    fake.peers = [{"hostname": "fgt1", "primary": True}, {"hostname": "fgt2", "primary": False}]
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {"ha_sync_wait": 0}, False, lambda m: None)
    assert a.preflight()["ha"]["members"] == 2
    fake.sums = ["a", "a"]
    a.commit()                                           # in sync
    fake.sums = ["a", "b"]
    with pytest.raises(AdapterError, match="checksum"):
        a.commit()


def test_inventory_marks_usage(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    b = _bundle(); a.install(b); a.bind(b.name, {"type": "ssl-ssh-profile", "name": "acr-p", "create": True})
    rows = {r["name"]: r for r in a.inventory()}
    assert rows["Fortinet_Factory"]["used_by"] == ["sslvpn"] and rows[b.name]["used_by"] == ["ssl-ssh-profile:acr-p"]


def test_service_deploy_renew_rollback_and_failed_verify(svc, fgt, monkeypatch):
    monkeypatch.setattr(type(svc), "_mgmt_check", lambda self, d, binding, log: None)
    svc.add_issuer("lab", "localca", {"days": 30})
    cid = svc.add_cert("fgt", "lab", "fgt.example.test", key_type="ec256")
    svc.add_device("fgt1", "fortigate", "fgt.test", creds={"api_key": "k"})
    tid = svc.add_target("fgt", "fgt1", {"type": "ssl-ssh-profile", "name": "acr-test-profile", "create": True}, dry_run=False)
    svc.issue(cid)
    r1 = svc.deploy(tid); assert r1["status"] == "ok", r1
    svc.issue(cid)
    r2 = svc.deploy(tid); assert r2["status"] == "ok", r2                       # renew: new object rebound, old kept
    assert fgt.profiles["acr-test-profile"]["server-cert"][0]["name"] == r2["object"] and r1["object"] in fgt.local
    rb = svc.rollback_target(tid, actor="test")
    assert rb["status"] == "rolled back" and fgt.profiles["acr-test-profile"]["server-cert"][0]["name"] == r1["object"]
    # a deploy whose verification fails is rolled back automatically: profile back on the previous cert, new import removed
    tid2 = svc.add_target("fgt", "fgt1", {"type": "ssl-ssh-profile", "name": "acr-test-profile", "verify_port": 1, "verify_wait": 0}, dry_run=False)
    monkeypatch.setattr("app.adapters.base.tls_leaf_sha256", lambda *a, **k: "0" * 64)
    svc.issue(cid)
    r3 = svc.deploy(tid2)
    assert r3["status"] == "failed" and r3["rolled_back"], r3
    assert fgt.profiles["acr-test-profile"]["server-cert"][0]["name"] == r1["object"]


def test_fips_cc_imports_chain_root_first_then_leaf(fgt):
    from tests.test_fortigate_util import chained_bundle
    fgt.fips = True
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    assert a.preflight()["fips_cc"] is True
    b = chained_bundle("acr-fgt-20261130-v1")
    a.install(b)
    posts = [p for m, p in fgt.calls if m == "POST"]
    assert posts.index("/api/v2/monitor/vpn-certificate/ca/import") < posts.index("/api/v2/monitor/vpn-certificate/local/import")
    assert a.installed_ok(b)
    n = len(fgt.calls)
    from app import certs
    again = certs.Bundle("acr-fgt-20261130-v2", b.cert.public_bytes(Encoding.PEM), b.chain[0].public_bytes(Encoding.PEM), b.key_pem)
    a.install(again)  # next version under the same root: the CA is recognised and not imported again
    assert ("POST", "/api/v2/monitor/vpn-certificate/ca/import") not in fgt.calls[n:]


def test_fips_cc_refuses_leaf_without_basic_constraints_before_any_change(fgt):
    from tests.test_fortigate_util import chained_bundle
    fgt.fips = True
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    with pytest.raises(AdapterError, match="Basic Constraints"):
        a.install(chained_bundle("acr-fgt-20261130-v1", basic_constraints=False))
    assert not [c for c in fgt.calls if c[0] == "POST"]


def test_fips_cc_accepts_noncritical_basic_constraints_ca_false(fgt):
    """AD CS with a policy module (TameMyCerts) emits CA:FALSE Basic Constraints as non-critical."""
    from tests.test_fortigate_util import chained_bundle
    fgt.fips = True
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    b = chained_bundle("acr-fgt-20261130-v1", bc_critical=False)
    a.install(b)
    assert a.installed_ok(b)
    assert any(m == "POST" and p.endswith("/vpn-certificate/local/import") for m, p in fgt.calls)


def test_fips_cc_missing_root_needs_extra_ca_pem(fgt):
    from tests.test_fortigate_util import chained_bundle
    from app import certs
    fgt.fips = True
    full = chained_bundle("acr-fgt-20261130-v1")
    root_pem = full.chain[0].public_bytes(Encoding.PEM).decode()
    leaf_only = certs.Bundle(full.name, full.cert.public_bytes(Encoding.PEM), b"", full.key_pem)   # ACME-style: root not in the chain
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    with pytest.raises(AdapterError, match="extra_ca_pem"):
        a.install(leaf_only)
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {"extra_ca_pem": root_pem}, False, lambda m: None)
    a.install(leaf_only)
    assert a.installed_ok(leaf_only)


def test_profile_create_uses_clone_and_leaves_nothing_on_failure(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    b = _bundle()
    a.install(b)
    binding = {"type": "ssl-ssh-profile", "name": "acr-test-profile", "create": True}
    fgt.fail_profile_put = True
    with pytest.raises(AdapterError):
        a.bind(b.name, binding)
    assert "acr-test-profile" not in fgt.profiles                       # half-made clone was deleted
    assert not [c for c in fgt.calls if c == ("POST", "/api/v2/cmdb/firewall/ssl-ssh-profile")]   # never the plain create
    fgt.fail_profile_put = False
    assert a.bind(b.name, binding) is None and fgt.profiles["acr-test-profile"]["server-cert"] == [{"name": b.name}]


def test_profile_in_resign_mode_is_refused_before_change_and_readback_needs_replace(fgt):
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    b = _bundle()
    a.install(b)
    with pytest.raises(AdapterError, match="replace mode"):
        a.bind(b.name, {"type": "ssl-ssh-profile", "name": "no-inspection"})
    assert fgt.profiles["no-inspection"]["server-cert"] == []
    binding = {"type": "ssl-ssh-profile", "name": "acr-test-profile", "create": True, "clone_from": "no-inspection"}
    a.bind(b.name, binding)                      # FortiOS keeps re-sign on a profile without deep inspection ...
    assert a.bound_ok(b, binding) is False       # ... and the read-back catches it
    a.rollback(None, binding)
    binding = {"type": "ssl-ssh-profile", "name": "acr-test-profile", "create": True}
    a.bind(b.name, binding)                      # default: clone deep-inspection, drop exemptions, replace mode
    assert fgt.profiles["acr-test-profile"]["mode"] == "replace" and a.bound_ok(b, binding) is True


def test_preflight_operational_mode_for_the_crypto_badge(fgt):
    from app import fips_guidance as fg
    a = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    fgt.fips = True
    ident = a.preflight()
    assert ident["operational_mode"] == "fips-cc" and fg.crypto_mode(ident, {}) == ("fips-cc", "detected")
    fgt.fips = False
    b = F.FortiGate("fgt.test", None, {"api_key": "k"}, {}, False, lambda m: None)
    assert b.preflight()["operational_mode"] == "normal"
