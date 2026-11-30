import base64
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from app import vault as V
from app.db import DB

K1 = base64.b64encode(os.urandom(32))
K2 = base64.b64encode(os.urandom(32))


def _v2(key, data: bytes) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    n = os.urandom(12)
    return "v2:" + base64.urlsafe_b64encode(n + AESGCM(V._decode_key(key)).encrypt(n, data, V.AAD)).decode()


def test_envelope_roundtrip_unique_deks_and_kek_separation():
    v = V.Vault(K1)
    a, b = v.seal("x"), v.seal("x")
    assert a != b and v.open(a) == b"x"
    with pytest.raises(ValueError, match="KEK"):
        V.Vault(K2).open(a)
    assert v.describe()["cipher"].startswith("AES-256-GCM")


def test_legacy_v2_still_opens_and_rewrap_rotates(tmp_path):
    db = DB(str(tmp_path / "a.db"))
    old = V.Vault(K1)
    db.ex("INSERT INTO issuers(name,kind,settings,secret_enc,created) VALUES('i','localca','{}',?,'t')", (_v2(K1, b"legacy"),))
    db.ex("INSERT INTO devices(name,kind,host,settings,creds_enc,created) VALUES('d','simulated','h','{}',?,'t')", (old.seal("creds"),))
    assert old.open(db.q("SELECT secret_enc FROM issuers", one=True)["secret_enc"]) == b"legacy"
    new = V.Vault(K2)
    assert V.rewrap(db, old, new) == 2 and V.rewrap(db, old, new) == 0
    assert new.open(db.q("SELECT secret_enc FROM issuers", one=True)["secret_enc"]) == b"legacy"
    assert new.open(db.q("SELECT creds_enc FROM devices", one=True)["creds_enc"]) == b"creds"


def test_zeroize():
    b = bytearray(b"secret")
    V.zeroize(b)
    assert b == bytearray(6)


def test_fips_mode_refuses_without_validated_provider(monkeypatch, cfg):
    from app import cryptopolicy
    monkeypatch.setattr(cryptopolicy, "fips_status", lambda: {"validated": False})
    monkeypatch.setenv("ACR_KEY_STORAGE", "fips")
    with pytest.raises(SystemExit):
        V.Vault.from_settings(cfg)
    monkeypatch.setattr(cryptopolicy, "fips_status", lambda: {"validated": True})
    assert V.Vault.from_settings(cfg).mode == "fips"


def test_tpm_mode_unseals_with_systemd_creds(monkeypatch, cfg):
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, K1, b"")
    monkeypatch.setattr(V.subprocess, "run", fake)
    monkeypatch.setenv("ACR_KEY_STORAGE", "tpm")
    v = V.Vault.from_settings(cfg)
    assert v.mode == "tpm" and calls[0][:3] == ["systemd-creds", "decrypt", "--name=acr-kek"]
    assert V.Vault(K1).open(v.seal("t")) == b"t"


SOFTHSM = "/usr/lib/softhsm/libsofthsm2.so"


@pytest.mark.skipif(not (Path(SOFTHSM).exists() and shutil.which("softhsm2-util")), reason="SoftHSM2 not installed")
def test_pkcs11_softhsm(tmp_path, monkeypatch, cfg):
    pytest.importorskip("pkcs11")
    conf = tmp_path / "softhsm2.conf"
    (tmp_path / "tokens").mkdir()
    conf.write_text(f"directories.tokendir = {tmp_path / 'tokens'}\nobjectstore.backend = file\n")
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf))
    subprocess.run(["softhsm2-util", "--init-token", "--free", "--label", "acr", "--pin", "1234", "--so-pin", "5678"],
                   check=True, capture_output=True, env={**os.environ, "SOFTHSM2_CONF": str(conf)})
    V.Pkcs11KEK.create_key(SOFTHSM, "acr", "acr-kek", "1234")
    for k, val in {"ACR_KEY_STORAGE": "pkcs11", "ACR_PKCS11_LIB": SOFTHSM, "ACR_PKCS11_TOKEN": "acr", "ACR_PKCS11_PIN": "1234"}.items():
        monkeypatch.setenv(k, val)
    v = V.Vault.from_settings(cfg)
    t = v.seal("hsm-protected")
    assert v.kek.name == "pkcs11" and v.open(t) == b"hsm-protected"
    with pytest.raises(ValueError):
        V.Vault(K1).open(t)
