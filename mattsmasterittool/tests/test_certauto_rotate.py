"""Tests for 1-click multi-vendor certificate rotation, live TLS verification, rollback, and AD CS / ACME signers."""
import datetime as dt
import json
import types

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.certauto import push as P, signing


def _make_bundle(name="mmit-test-rot"):
    ca_k, ca_c = signing.new_ca("MMIT Test Root CA")
    k = ec.generate_private_key(ec.SECP384R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{name}.example.test")]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{name}.example.test")]), critical=False)
        .sign(k, hashes.SHA384())
    )
    leaf, chain = signing.sign_csr(ca_k, ca_c, csr.public_bytes(serialization.Encoding.PEM), days=90)
    key_pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return P.bundle(name, leaf, chain, key_pem)


class _FakeAdapter:
    def __init__(self, fail_readback=False, prev_cert="old-vip-cert"):
        self.settings = {}
        self.certs = {}
        self.bindings = {"vip-ssl-a": prev_cert}
        self.committed = []
        self.fail_readback = fail_readback

    def preflight(self):
        return {"hostname": "fw-test-01", "version": "1.0", "fips_cc": True}

    def install(self, bundle):
        self.certs[bundle.name] = bundle.sha256

    def bind(self, cert_name, binding):
        prev = self.bindings.get(binding["name"])
        self.bindings[binding["name"]] = cert_name
        return prev

    def rollback(self, previous_cert, binding):
        self.bindings[binding["name"]] = previous_cert

    def remove(self, name):
        self.certs.pop(name, None)

    def commit(self, note):
        self.committed.append(note)

    def list_certs(self):
        if self.fail_readback:
            return []
        return [{"name": n, "sha256": h} for n, h in self.certs.items()]


def test_rotate_and_rollback_simulated_adapter(monkeypatch):
    b = _make_bundle("mmit-rot-ok")
    a = _FakeAdapter(prev_cert="prior-prod-cert")
    monkeypatch.setattr(P, "readback", lambda ad, kind, name, expected_sha256=None, bundle=None: {"candidate_present": name in ad.certs, "running_present": name in ad.certs, "candidate": (name in ad.certs) and (not expected_sha256 or ad.certs.get(name) == expected_sha256), "running": (name in ad.certs) and (not expected_sha256 or ad.certs.get(name) == expected_sha256), "candidate_sha256": ad.certs.get(name, ""), "running_sha256": ad.certs.get(name, "")})
    monkeypatch.setattr(P, "verify_live_tls", lambda host, port, sha, sni=None, timeout=6.0, retries=3: {"ok": True, "got_sha256": sha, "attempts": 1})

    res = P.rotate(
        a,
        "f5",
        b,
        binding={"type": "client-ssl", "name": "vip-ssl-a"},
        note="test rotate",
        verify_host="192.0.2.10",
        verify_port=443,
        verify_sni="mmit-rot-ok.example.test",
    )
    assert res["verified"] is True
    assert res["tls_verify"]["ok"] is True
    assert res["previous"]["prev_binding"] == "prior-prod-cert"
    assert a.bindings["vip-ssl-a"] == "mmit-rot-ok"

    rb = P.rollback(a, "f5", "mmit-rot-ok", res["previous"], "test rollback")
    assert rb["rebound"] is True
    assert rb["verified_gone"] is True
    assert a.bindings["vip-ssl-a"] == "prior-prod-cert"
    assert "mmit-rot-ok" not in a.certs


def test_rotate_auto_rolls_back_on_tls_mismatch(monkeypatch):
    b = _make_bundle("mmit-rot-mismatch")
    a = _FakeAdapter(prev_cert="safe-old-cert")
    monkeypatch.setattr(P, "readback", lambda ad, kind, name, expected_sha256=None, bundle=None: {"candidate_present": name in ad.certs, "running_present": name in ad.certs, "candidate": (name in ad.certs) and (not expected_sha256 or ad.certs.get(name) == expected_sha256), "running": (name in ad.certs) and (not expected_sha256 or ad.certs.get(name) == expected_sha256), "candidate_sha256": ad.certs.get(name, ""), "running_sha256": ad.certs.get(name, "")})
    monkeypatch.setattr(P, "verify_live_tls", lambda host, port, sha, sni=None, timeout=6.0, retries=3: {"ok": False, "got_sha256": "deadbeef", "error": "sha256 mismatch"})

    res = P.rotate(
        a,
        "f5",
        b,
        binding={"type": "client-ssl", "name": "vip-ssl-a"},
        note="test mismatch",
        verify_host="192.0.2.10",
        verify_port=443,
    )
    assert res["verified"] is False
    assert res["tls_verify"]["ok"] is False
    assert res["auto_rollback"] is not None
    assert res["auto_rollback"]["rebound"] is True
    # Binding must be restored to prior cert and candidate cert removed
    assert a.bindings["vip-ssl-a"] == "safe-old-cert"
    assert "mmit-rot-mismatch" not in a.certs


def test_signing_hooks_wired_and_validate_config():
    assert set(signing.HOOKS) == {"acme", "adcs"}
    b = _make_bundle("mmit-sign-val")
    k = ec.generate_private_key(ec.SECP384R1())
    csr_pem = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.test")]))
        .sign(k, hashes.SHA384())
        .public_bytes(serialization.Encoding.PEM)
    )
    with pytest.raises(signing.SignerNotWired, match="Upload signed certificate"):
        signing.sign_adcs({"name": "adcs-empty", "settings": {}}, {"name": "app.example.test", "csr_pem": csr_pem}, secret={})
    with pytest.raises(signing.SignerNotWired, match="Upload signed certificate"):
        signing.sign_acme({"name": "acme-empty", "settings": {}}, {"name": "app.example.test", "csr_pem": csr_pem}, secret={})


def test_adcs_configuration_name_alias(monkeypatch):
    seen = {}

    class _FakeAdcsIssuer:
        def __init__(self, name, settings, secret, cfg, save):
            seen["settings"] = dict(settings)
            seen["secret"] = dict(secret)

        def issue(self, csr_pem, domains):
            b = _make_bundle("mmit-adcs-alias")
            return types.SimpleNamespace(cert_pem=b.cert_pem, chain_pem=b.chain_pem)

    import app.certauto.acr.issuers.adcs as adcs_mod
    monkeypatch.setattr(adcs_mod, "AdcsIssuer", _FakeAdcsIssuer)

    k = ec.generate_private_key(ec.SECP384R1())
    csr_pem = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fw.example.test")]))
        .sign(k, hashes.SHA384())
        .public_bytes(serialization.Encoding.PEM)
    )
    leaf, chain = signing.sign_adcs(
        {"name": "adcs-jea", "settings": {"host": "192.0.2.5", "ca_config": r"ca.example.test\RootCA", "configuration_name": "ACR.CertReq"}},
        {"name": "fw.example.test", "csr_pem": csr_pem},
        secret={"username": r"EXAMPLE\svc-cert", "password": "test-only-placeholder"},
    )
    assert seen["settings"]["jea_configuration"] == "ACR.CertReq"
    assert b"BEGIN CERTIFICATE" in leaf
    assert b"BEGIN CERTIFICATE" in chain


def test_iosxe_ikev2_profile_bind_and_validation():
    import pytest
    from app.certauto.acr.adapters.cisco_iosxe import IosXE
    from app.certauto.acr.adapters.base import AdapterError

    calls = []
    class _FakeSh:
        def send(self, cmd, expect=None, timeout=10):
            calls.append(cmd.strip())
            return "(config-ikev2-profile)#"
    class _FakeS:
        def close(self): pass

    ad = IosXE("192.0.2.34", 22, {"username": "u", "password": "p"}, {}, False, lambda *a, **k: None)
    ad._exec = lambda cmd, timeout=60: "crypto ikev2 profile CORP-VPN\n pki trustpoint mmit-old-tp\n"
    ad._open = lambda: (_FakeS(), _FakeSh())

    prev = ad.bind("mmit-new-tp", {"type": "ikev2-profile", "target": "CORP-VPN"})
    assert prev == "mmit-old-tp"
    assert "crypto ikev2 profile CORP-VPN" in calls
    assert "pki trustpoint mmit-new-tp" in calls

    with pytest.raises(AdapterError):
        ad.bind("mmit-new-tp", {"type": "ikev2-profile", "target": "BAD;reload"})


def test_fortigate_ipsec_phase1_bind_and_rollback():
    from app.certauto.acr.adapters.fortigate import FortiGate
    from app.certauto.acr.adapters.base import AdapterError
    import pytest

    state = {"authmethod": "signature", "certificate": [{"name": "old-ipsec-cert"}]}

    class _Resp:
        def __init__(self, code, data):
            self.status_code = code
            self._data = data
        def json(self):
            return self._data

    fgt = FortiGate({"host": "198.51.100.10", "verify_tls": False}, {"api_key": "k"})
    def fake_req(method, path, **kw):
        if method == "GET" and path.endswith("/vpn.ipsec/phase1-interface/tun1"):
            return _Resp(200, {"results": [dict(state)]})
        if method == "PUT" and path.endswith("/vpn.ipsec/phase1-interface/tun1"):
            state["certificate"] = kw["json"]["certificate"]
            return _Resp(200, {"status": "success"})
        return _Resp(404, {})

    fgt._req = fake_req
    prev = fgt.bind("acr-new-ipsec", {"type": "ipsec-phase1", "name": "tun1"})
    assert prev == "old-ipsec-cert"
    assert fgt._read_binding({"type": "ipsec-phase1", "name": "tun1"}) == "acr-new-ipsec"

    fgt.bind(prev, {"type": "ipsec-phase1", "name": "tun1"})
    assert fgt._read_binding({"type": "ipsec-phase1", "name": "tun1"}) == "old-ipsec-cert"

    state["authmethod"] = "psk"
    with pytest.raises(AdapterError):
        fgt.bind("acr-new-ipsec", {"type": "ipsec-phase1", "name": "tun1"})


def test_panos_ike_gateway_bind_and_rollback():
    import xml.etree.ElementTree as ET
    from types import SimpleNamespace
    import pytest
    from app.certauto.acr.adapters.panos import PanOS
    from app.certauto.acr.adapters.base import AdapterError

    pan = PanOS({"host": "198.51.100.20", "verify_tls": False}, {"api_key": "k"})
    state = {"cert": "old-ike-cert", "mode": "certificate", "commits": 0}

    def fake_api(params, check=True):
        act = params.get("action")
        xp = params.get("xpath", "")
        if act == "get":
            if state["mode"] == "certificate":
                if xp.endswith("/name"):
                    return ET.fromstring(f"<response><result><name>{state['cert']}</name></result></response>")
                return ET.fromstring(
                    f"<response><result><entry name='gw1'><authentication><certificate>"
                    f"<local-certificate><name>{state['cert']}</name></local-certificate>"
                    f"</certificate></authentication></entry></result></response>"
                )
            return ET.fromstring("<response><result><entry name='gw1'><authentication><pre-shared-key/></authentication></entry></result></response>")
        if act == "edit":
            el = ET.fromstring(params["element"])
            state["cert"] = el.text
            return ET.fromstring("<response status='success'/>")
        return ET.fromstring("<response status='success'/>")

    pan._api = fake_api
    pan.commit = lambda reason="": state.__setitem__("commits", state["commits"] + 1)

    prev = pan.bind("acr-new-ike", {"type": "ike-gateway", "name": "gw1"})
    assert prev == "old-ike-cert"
    assert pan.bound_ok(SimpleNamespace(name="acr-new-ike"), {"type": "ike-gateway", "name": "gw1"}) is True

    pan.rollback(prev, {"type": "ike-gateway", "name": "gw1"})
    assert state["cert"] == "old-ike-cert"
    assert state["commits"] == 1

    state["mode"] = "psk"
    with pytest.raises(AdapterError):
        pan.bind("acr-new-ike", {"type": "ike-gateway", "name": "gw1"})


def test_pfsense_ipsec_phase1_bind_and_readback():
    from types import SimpleNamespace
    from app.certauto.acr.adapters.pfsense import PfSense

    pf = PfSense({"host": "198.51.100.30", "verify_tls": False}, {"username": "u", "password": "p"})
    pf._get = lambda n: ("ref-new" if n == "acr-pf-ipsec" else "ref-old", b"pem")
    calls = []
    def fake_run(code, what):
        calls.append(what)
        if what == "bind ipsec-phase1":
            return "old-pf-cert"
        if what == "read ipsec-phase1":
            return "ref-new"
        return ""
    pf._run = fake_run

    prev = pf.bind("acr-pf-ipsec", {"type": "ipsec-phase1", "name": "site-a"})
    assert prev == "old-pf-cert"
    assert pf.bound_ok(SimpleNamespace(name="acr-pf-ipsec"), {"type": "ipsec-phase1", "name": "site-a"}) is True
    assert calls == ["bind ipsec-phase1", "read ipsec-phase1"]
