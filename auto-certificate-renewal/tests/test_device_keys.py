"""Device-side key generation: device makes key + CSR, ACR's issuer signs, device imports onto its own key."""
import xml.etree.ElementTree as ET

import pytest

from app.adapters.panos import PanOS
from app.adapters.simulated import STORES


def _svc(cfg):
    from app.db import DB
    from app.service import Service
    from app.vault import Vault
    return Service(DB(cfg.db_path), Vault.from_settings(cfg), cfg)


def test_device_key_deploy_never_holds_key(cfg):
    svc = _svc(cfg)
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_cert("dk", "lab", "dk.example.test", sans=["alt.example.test"])
    svc.add_device("simdk", "simulated", "simdk")
    tid = svc.add_target("dk", "simdk", {"type": "service", "name": "https", "key_location": "device"}, dry_run=False)
    r = svc.deploy(tid)
    assert r["status"] == "ok", r
    v = svc.latest_version(svc._cert("dk")["id"])
    assert v["key_enc"] == "device:simdk"
    assert STORES["simdk"]["bound"]["https"] == r["object"] and r["object"] in STORES["simdk"]["keys"]
    from app.export import ExportDenied, Exporter
    ex = Exporter(svc)
    p = svc.principal("cli")
    assert b"BEGIN CERTIFICATE" in ex.export(p, "dk", "fullchain")[1]
    with pytest.raises(ExportDenied, match="never left"):
        ex.export(p, "dk", "pkcs12", "correct-horse-battery")
    r2 = svc.deploy(tid)  # renewal: a fresh device key each time
    assert r2["status"] == "ok" and r2["object"] != r["object"]


def test_device_key_unsupported_adapter_fails_cleanly(cfg):
    svc = _svc(cfg)
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.add_cert("dk2", "lab", "dk2.example.test")
    svc.add_device("ng", "nginx", "127.0.0.1", creds={"username": "u", "password": "p"}, settings={"cert_path": "/x", "key_path": "/y"})
    tid = svc.add_target("dk2", "ng", {"type": "service", "key_location": "device"}, dry_run=False)
    r = svc.deploy(tid)
    assert r["status"] == "failed"


def test_panos_device_csr_request():
    calls = []
    ad = PanOS("fw", creds={"api_key": "k"}, settings={}, log=lambda m: None)
    ad._op = lambda cmd: calls.append(cmd) or ET.fromstring("<response status='success'><result/></response>")
    ad._cert_entry = lambda n: ET.fromstring("<entry><csr>-----BEGIN CERTIFICATE REQUEST-----\nAA\n-----END CERTIFICATE REQUEST-----</csr></entry>")
    csr = ad.device_csr("acr-x-v1", "x.example.test", ["x.example.test", "y.example.test"], "rsa3072")
    assert csr.startswith(b"-----BEGIN CERTIFICATE REQUEST")
    c = calls[0]
    assert "<signed-by>external</signed-by>" in c and "<rsa-nbits>3072</rsa-nbits>" in c and "<member>y.example.test</member>" in c
    pano = PanOS("p", creds={"api_key": "k"}, settings={"mode": "panorama", "template": "T"}, log=lambda m: None)
    with pytest.raises(Exception, match="template"):
        pano.device_csr("a", "b", ["b"], "ec256")


def test_f5_device_csr_rejects_rsa3072():
    from app.adapters.f5 import BigIP as F5
    from app.adapters.base import AdapterError
    ad = F5.__new__(F5)
    ad.log = lambda m: None
    with pytest.raises(AdapterError, match="cannot be generated"):
        ad.device_csr("acr-x-v1", "x.example.test", ["x.example.test"], "rsa3072")
