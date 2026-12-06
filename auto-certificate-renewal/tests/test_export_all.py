"""Bulk 'export all keys': both protection modes, policy, audit, no plaintext keys in the archive."""
import io
import json
import os
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import pkcs12, load_pem_private_key

from app import backup
from app.export import ExportDenied, Exporter, decrypt_export, header_password
from app.cli import main

ADMIN = {"username": "a", "role": "admin", "teams": []}
OPER = {"username": "o", "role": "operator", "teams": []}
PW = "correct-horse-battery"


@pytest.fixture
def issued(svc):
    svc.add_issuer("lab", "localca", {"days": 30})
    a = svc.add_cert("web", "lab", "web.example.test")
    b = svc.add_cert("vpn", "lab", "vpn.example.test", key_type="rsa3072")
    svc.issue(a)
    svc.issue(b)
    # never issued
    svc.add_cert("pending", "lab", "pending.example.test")
    # issued but the key lives on the device
    d = svc.add_cert("onbox", "lab", "onbox.example.test")
    svc.issue(d)
    v = svc.latest_version(d)
    svc.db.ex("UPDATE cert_versions SET key_enc=? WHERE id=?", ("device:sim-fw", v["id"]))
    return a, b


def _decrypt_zip(blob, password="", key=""):
    hd, zdata = decrypt_export(blob, password, key)
    return hd, zipfile.ZipFile(io.BytesIO(zdata))


def test_password_mode_roundtrip(svc, issued, tmp_path):
    ex = Exporter(svc)
    fname, blob, mime, manifest = ex.export_all(ADMIN, password=PW)
    assert fname.endswith(".acrex") and mime == "application/octet-stream"
    assert manifest["count"] == 2 and manifest["mode"] == "password"
    skipped = {s["name"]: s["reason"] for s in manifest["skipped"]}
    assert "pending" in skipped and "never issued" in skipped["pending"]
    assert "onbox" in skipped and "sim-fw" in skipped["onbox"]
    # outer file is not a zip and has no plaintext key material
    assert not blob.startswith(b"PK") and b"BEGIN PRIVATE KEY" not in blob
    assert b"BEGIN RSA PRIVATE KEY" not in blob and PW.encode() not in blob
    hd, z = _decrypt_zip(blob, PW)
    assert hd["kind"] == "export-all" and hd["mode"] == "password" and hd["kdf"] == "scrypt"
    names = z.namelist()
    assert "manifest.json" in names and "README.txt" in names
    assert any(n.endswith(".pfx") for n in names) and any(n.endswith(".cert.pem") for n in names)
    assert "pfx-password.txt" not in names  # password mode: caller already knows it
    # PFX opens with the archive password; key matches the cert
    pfx_name = next(n for n in names if n.startswith("web-") and n.endswith(".pfx"))
    k, c, chain = pkcs12.load_key_and_certificates(z.read(pfx_name), PW.encode())
    assert k and c and chain is not None
    v = svc.latest_version(issued[0])
    assert c.serial_number == int(v["serial"], 16)
    # rsa3072 cert too
    pfx2 = next(n for n in names if n.startswith("vpn-") and n.endswith(".pfx"))
    assert pkcs12.load_key_and_certificates(z.read(pfx2), PW.encode())[0]
    # inner zip has no unencrypted key PEM
    for n in names:
        if n.endswith(".pem"):
            data = z.read(n)
            assert b"BEGIN PRIVATE KEY" not in data or b"ENCRYPTED" in data
            assert b"BEGIN RSA PRIVATE KEY" not in data


def test_pubkey_mode_roundtrip(svc, issued, tmp_path):
    priv = str(tmp_path / "kek.pem")
    pub = backup.keygen(priv)
    ex = Exporter(svc)
    _, blob, _, manifest = ex.export_all(ADMIN, recipient=pub)
    assert manifest["mode"] == "pubkey" and manifest["count"] == 2
    assert b"BEGIN PRIVATE KEY" not in blob and pub.encode() not in blob
    hd, z = _decrypt_zip(blob, key=priv)
    assert hd["kind"] == "export-all" and hd.get("mode") == "pubkey"
    pfx_pw = z.read("pfx-password.txt").decode().strip()
    assert len(pfx_pw) >= 12
    pfx = next(n for n in z.namelist() if n.endswith(".pfx"))
    assert pkcs12.load_key_and_certificates(z.read(pfx), pfx_pw.encode())[0]


def test_wrong_password_or_key_fails(svc, issued, tmp_path):
    ex = Exporter(svc)
    _, pw_blob, _, _ = ex.export_all(ADMIN, password=PW)
    with pytest.raises(ExportDenied, match="wrong password"):
        decrypt_export(pw_blob, "wrong-password-here")
    priv = str(tmp_path / "a.pem")
    other = str(tmp_path / "b.pem")
    pub = backup.keygen(priv)
    backup.keygen(other)
    _, pk_blob, _, _ = ex.export_all(ADMIN, recipient=pub)
    with pytest.raises(ExportDenied):
        decrypt_export(pk_blob, private_key_path=other)


def test_deny_fips_and_permission(svc, issued):
    ex = Exporter(svc)
    with pytest.raises(ExportDenied, match="may not export"):
        ex.export_all(OPER, password=PW)
    with pytest.raises(ExportDenied, match="at least 12"):
        ex.export_all(ADMIN, password="short")
    svc.set_setting("key_export", "deny")
    with pytest.raises(ExportDenied, match="key_export=deny"):
        ex.export_all(ADMIN, password=PW)
    svc.set_setting("key_export", "allow")
    svc.set_setting("fips_strict", "on")
    with pytest.raises(ExportDenied, match="FIPS-strict"):
        ex.export_all(ADMIN, password=PW)
    svc.set_setting("key_export", "allow-fips")
    _, blob, _, _ = ex.export_all(ADMIN, password=PW)
    assert blob
    # pubkey mode still allowed under allow-fips, still no password required
    import tempfile, os
    fd, path = tempfile.mkstemp(suffix=".pem")
    os.close(fd); os.remove(path)
    pub = backup.keygen(path)
    try:
        assert ex.export_all(ADMIN, recipient=pub)[1]
    finally:
        os.remove(path)
    svc.set_setting("fips_strict", "off")
    svc.set_setting("key_export", "allow")


def test_audit_has_count_and_mode_but_no_secrets(svc, issued, tmp_path):
    ex = Exporter(svc)
    ex.export_all(ADMIN, password=PW)
    priv = str(tmp_path / "kek.pem")
    pub = backup.keygen(priv)
    ex.export_all(ADMIN, recipient=pub)
    rows = svc.db.q("SELECT * FROM audit WHERE action='certs.keys_exported' ORDER BY id")
    assert len(rows) == 2
    d0, d1 = json.loads(rows[0]["detail"]), json.loads(rows[1]["detail"])
    assert d0["count"] == 2 and d0["skipped"] == 2 and d0["mode"] == "password"
    assert d1["mode"] == "pubkey" and "recipient" in d1
    blob = json.dumps([rows[0]["detail"], rows[1]["detail"]])
    assert PW not in blob and "BEGIN" not in blob and "acr-backup-x25519" not in blob


def test_cli_export_all_and_decrypt(svc, issued, cfg, tmp_path, capsys, monkeypatch):
    # cfg fixture already pointed ACR_DATA_DIR at tmp_path
    out = tmp_path / "all.acrex"
    dest = tmp_path / "out"
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    assert main(["export-all", "--out", str(out)]) == 0
    assert out.stat().st_mode & 0o777 == 0o600
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    assert main(["export-decrypt", "--in", str(out), "--out", str(dest)]) == 0
    files = list(dest.iterdir())
    assert any(p.name.endswith(".pfx") for p in files) and (dest / "manifest.json").exists()
    pfx = next(p for p in files if p.name.endswith(".pfx"))
    assert pkcs12.load_key_and_certificates(pfx.read_bytes(), PW.encode())[0]
    # wrong password
    monkeypatch.setattr("sys.stdin", io.StringIO("nope-nope-nope\n"))
    assert main(["export-decrypt", "--in", str(out), "--out", str(tmp_path / "bad")]) == 2


def test_web_export_all(cfg, tmp_path):
    import re
    from fastapi.testclient import TestClient
    from app.web import create_app
    app = create_app(cfg, start_scheduler=False)
    c = TestClient(app)
    c.post("/login", data={"username": "admin", "password": (tmp_path / "initial_admin_password").read_text().strip()})
    svc = app.state.svc
    svc.add_issuer("lab", "localca", {"days": 30})
    svc.issue(svc.add_cert("web", "lab", "web.example.test"))
    page = c.get("/export-all").text
    assert "Export all keys" in page and "Public key" in page
    home = c.get("/").text
    assert "/export-all" in home and "Export all keys" in home
    csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    assert c.post("/export-all", data={"csrf": csrf, "mode": "password", "password": "short"}).status_code == 403
    r = c.post("/export-all", data={"csrf": csrf, "mode": "password", "password": PW})
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert r.content.startswith(b"ACREX1") and b"BEGIN PRIVATE KEY" not in r.content
    hd, z = _decrypt_zip(r.content, PW)
    assert any(n.endswith(".pfx") for n in z.namelist())
    # API
    r = c.post("/api/export-all", json={"password": PW})
    assert r.status_code == 200 and r.headers.get("X-ACR-Exported") == "1"
    assert c.post("/export-all", data={"csrf": "bad", "mode": "password", "password": PW}).status_code == 400
