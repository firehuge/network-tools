"""PAAT click-to-update: admin-only page, only-on-click, offline message, signed download, CLI. Network is mocked."""
from __future__ import annotations

import base64
import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from panlab import __version__, cli, toolupdate as T, updates
from panlab.web import auth, layers

ROOT = Path(__file__).resolve().parents[1]


def test_pinned_keys_match_published_files():
    pub = (ROOT / "packaging/keys/paat-release-ed25519.pub").read_text().split()[0]
    assert updates.PINNED_KEYS["paat-release-2026-1"] == pub
    der = x509.load_pem_x509_certificate((ROOT / "packaging/keys/paat-release-codesign.crt").read_bytes()).public_bytes(ser.Encoding.DER)
    assert hashlib.sha256(der).hexdigest().upper() in updates.CODESIGN_SHA256
    s = updates.spec()
    assert s.tag_prefix == "paat-v" and s.current == __version__ and s.latest_url.endswith("/network-tools/tree/main/paat")
    assert T.pick_asset(s, ["paat-0.4.0-x64.msi", "paat-0.4.0-x64-offline-py3.12.msi", "paat-src-0.4.0.tar.gz"], "msi") == "paat-0.4.0-x64.msi"
    assert T.pick_asset(s, ["paat-0.4.0-x64.msi", "paat-0.4.0-x64-offline-py3.12.msi"], "msi-offline").endswith("py3.12.msi")


@pytest.fixture
def client(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from panlab.web.app import app
    for k in ("PAAT_UPDATE_PROXY", "PAAT_UPDATE_REPO", "PAAT_UPDATE_PRERELEASE", "PAAT_UPDATE_DISABLED", "PAAT_INSTALL_KIND"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PANLAB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PANLAB_USERS_FILE", str(tmp_path / "users.yaml"))
    monkeypatch.setenv("PANLAB_SESSION_KEY_FILE", str(tmp_path / "session.key"))
    monkeypatch.setenv("PANLAB_USER_AUDIT_FILE", str(tmp_path / "ua.jsonl"))
    monkeypatch.setenv("PAAT_INSTALL_KIND", "source")
    for name, lay in (("u-admin", "admin"), ("u-viewer", "viewer")):
        perms = next(x for x in layers.LAYERS if x["id"] == lay)["perms"] if lay != "admin" else sorted(auth.PERMS)
        auth.add_user(name, lay if lay != "admin" else "admin", "pw-synthetic-1234", tmp_path / "users.yaml",
                      permissions=sorted(perms), customers=["*"])
    return TestClient(app)


def _login(c, who):
    r = c.post("/login", data={"username": who, "password": "pw-synthetic-1234"}, follow_redirects=False)
    assert r.status_code in (302, 303)


@pytest.fixture
def no_network(monkeypatch):
    hits = []

    def refuse(self, req, timeout=None):
        hits.append(getattr(req, "full_url", req))
        raise T.urllib.error.URLError(OSError(101, "Network is unreachable"))
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", refuse)
    return hits


def test_page_is_admin_only_and_never_checks_on_its_own(client, no_network):
    _login(client, "u-viewer")
    assert client.get("/admin/updates").status_code == 403
    assert "Check for updates" not in client.get("/home").text
    client.cookies.clear()
    _login(client, "u-admin")
    r = client.get("/admin/updates")
    assert r.status_code == 200 and "Check for updates" in r.text and "Include pre-releases" in r.text
    assert "Get the latest version" in r.text and __version__ in r.text
    assert "/admin/updates" in client.get("/home").text  # admin footer link
    assert no_network == []  # rendering pages made no request


def test_click_offline_shows_message_and_link(client, no_network):
    _login(client, "u-admin")
    r = client.post("/admin/updates/check", data={})
    assert r.status_code == 200 and len(no_network) == 1 and no_network[0].startswith("https://api.github.com/repos/firehuge/network-tools/releases")
    assert "offline or air-gapped" in r.text and "github.com/firehuge/network-tools/tree/main/paat" in r.text
    assert "Download and verify" not in r.text


def test_cross_site_post_refused(client, no_network):
    _login(client, "u-admin")
    r = client.post("/admin/updates/check", data={}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403 and no_network == []


def _fake_release(key, ver, tamper=False):
    files = {}
    pkg = b"paat source " * 50
    names = {f"paat-src-{ver}.tar.gz": pkg, "release.json": json.dumps({"name": "paat", "version": ver}).encode()}
    sums = "".join(f"{hashlib.sha256(v).hexdigest()}  {n}\n" for n, v in names.items()).encode()
    if tamper:
        names[f"paat-src-{ver}.tar.gz"] = b"x"
    names["SHA256SUMS"], names["SHA256SUMS.sig"] = sums, base64.b64encode(key.sign(sums))
    rel = {"tag_name": f"paat-v{ver}", "name": f"PAAT {ver}", "prerelease": False, "draft": False, "body": "What changed",
           "html_url": "https://github.com/firehuge/network-tools/releases/tag/paat-v" + ver,
           "assets": [{"name": n, "browser_download_url": f"https://dl.test/{n}"} for n in names]}
    for n, v in names.items():
        files[f"https://dl.test/{n}"] = v
    files["https://api.github.com/repos/firehuge/network-tools/releases?per_page=100"] = json.dumps([rel]).encode()

    def get(url, accept="", sink=None):
        if sink is not None:
            sink.write(files[url]); return b""
        return files[url]
    return get


def test_gui_download_verifies_and_shows_install_steps(client, monkeypatch):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    monkeypatch.setattr(updates, "PINNED_KEYS", {"test": base64.b64encode(raw).decode()})
    get = _fake_release(key, "99.0.0")
    monkeypatch.setattr(T, "make_http_get", lambda spec, timeout=20: get)
    _login(client, "u-admin")
    r = client.post("/admin/updates/check", data={})
    assert "99.0.0 is available" in r.text and "What changed" in r.text and "Download and verify" in r.text
    r = client.post("/admin/updates/download", data={})
    assert "downloaded and verified" in r.text and "paat update --install" in r.text


def test_gui_download_hash_mismatch_refused(client, monkeypatch, tmp_path):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    monkeypatch.setattr(updates, "PINNED_KEYS", {"test": base64.b64encode(raw).decode()})
    monkeypatch.setattr(T, "make_http_get", lambda spec, timeout=20: _fake_release(key, "99.0.0", tamper=True))
    _login(client, "u-admin")
    r = client.post("/admin/updates/download", data={})
    assert "Download refused" in r.text and "SHA-256 does not match" in r.text
    assert not list((tmp_path / "data" / "_updates").rglob("*.tar.gz"))


def test_cli_check_offline_and_from_dir(tmp_path, monkeypatch, no_network, capsys):
    monkeypatch.setenv("PAAT_INSTALL_KIND", "source")
    assert cli.main(["update"]) == 1
    out = capsys.readouterr().out
    assert "offline or air-gapped" in out and "Get the latest version" in out
    assert cli.main(["update", "--from", str(tmp_path)]) == 2  # empty folder: refused, unsigned


def test_cli_install_needs_admin(monkeypatch, capsys):
    monkeypatch.setattr(updates, "_is_admin", lambda: False)
    assert cli.main(["update", "--install", "--from", "."]) == 2
    assert "elevated" in capsys.readouterr().out


def test_msi_install_hands_off_to_system_task(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    monkeypatch.setattr(updates, "PINNED_KEYS", {"test": base64.b64encode(raw).decode()})
    d = tmp_path / "rel"
    d.mkdir()
    (d / "paat-99.0.0-x64.msi").write_bytes(b"msi")
    (d / "release.json").write_text(json.dumps({"name": "paat", "version": "99.0.0"}))
    sums = "".join(f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in ("paat-99.0.0-x64.msi", "release.json")).encode()
    (d / "SHA256SUMS").write_bytes(sums)
    (d / "SHA256SUMS.sig").write_bytes(base64.b64encode(key.sign(sums)))
    launched = []
    rc = updates.install(d, "msi", run=subprocess.run, launch=launched.append, log=lambda *_: None)
    assert rc == 0 and len(launched) == 1
    runner = launched[0].read_text()
    assert "msiexec.exe" in runner and "install.ps1" in runner and "paat-99.0.0-x64.msi" in runner
    assert "/Delete /TN 'PAAT update'" in runner  # the one-shot task removes itself


def test_system_task_is_created_then_run_and_errors_surface():
    calls = []

    def run(cmd, **_):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0 if len(calls) == 1 else 1, "", "access denied")
    with pytest.raises(T.UpdateError, match="schtasks /Run"):
        updates._launch_task(Path("C:/x/run-update.ps1"), run=run)
    assert calls[0][:2] == ["schtasks.exe", "/Create"] and "SYSTEM" in calls[0] and 'run-update.ps1"' in calls[0][-1]


def test_prerelease_install_page_starts_with_prereleases_ticked(client, no_network, monkeypatch):
    # lab find (0.4.0-rc.1 on Windows): an unticked box made a pre-release install look for stable releases only
    from panlab import updates
    _login(client, "u-admin")
    assert "name='pre' value='1' checked" not in client.get("/admin/updates").text
    monkeypatch.setattr(updates, "__version__", "0.4.0-rc.1")
    assert "name='pre' value='1' checked" in client.get("/admin/updates").text
