"""About page "Check for updates": admins only, CSRF, only on click, offline message, signed download. Network mocked."""
import base64
import hashlib
import json
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import toolupdate as T, update as U
from app.web import create_app


def _client(cfg, tmp_path):
    c = TestClient(create_app(cfg, start_scheduler=False))
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    return c


def _csrf(c):
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/about").text).group(1)


def _refuse(monkeypatch):
    hits = []
    def refuse(self, req, timeout=None):
        hits.append(req.full_url)
        raise T.urllib.error.URLError(OSError(101, "Network is unreachable"))
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", refuse)
    return hits


def test_about_shows_button_without_calling_out(cfg, tmp_path, monkeypatch):
    hits = _refuse(monkeypatch)
    c = _client(cfg, tmp_path)
    t = c.get("/about").text
    assert "Check for updates" in t and "Include pre-releases" in t and "Get the latest version" in t
    assert hits == []
    assert c.post("/about/updates", data={"csrf": "bad"}).status_code == 400 and hits == []


def test_click_offline(cfg, tmp_path, monkeypatch):
    monkeypatch.delenv("ACR_UPDATE_PROXY", raising=False)
    hits = _refuse(monkeypatch)
    c = _client(cfg, tmp_path)
    r = c.post("/about/updates", data={"csrf": _csrf(c)})
    assert r.status_code == 200 and len(hits) == 1 and "/repos/firehuge/network-tools/releases" in hits[0]
    assert "offline or air-gapped" in r.text and "Download and verify" not in r.text


def test_click_download_verified_and_tampered(cfg, tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(U, "PINNED_KEYS", {"t": base64.b64encode(pub).decode()})
    monkeypatch.setenv("ACR_INSTALL_KIND", "deb")

    def release(tamper):
        files = {}
        art = "auto-certificate-renewal_99.0.0-1_all.deb"
        names = {art: b"deb" * 20, "release.json": json.dumps({"name": "auto-certificate-renewal", "version": "99.0.0"}).encode()}
        sums = "".join(f"{hashlib.sha256(v).hexdigest()}  {n}\n" for n, v in names.items()).encode()
        if tamper:
            names[art] = b"evil"
        names["SHA256SUMS"], names["SHA256SUMS.sig"] = sums, base64.b64encode(key.sign(sums))
        rel = {"tag_name": "acr-v99.0.0", "name": "ACR 99", "body": "Notes 99", "html_url": "https://x/acr-v99.0.0",
               "assets": [{"name": n, "browser_download_url": f"https://dl.test/{n}"} for n in names]}
        files.update({f"https://dl.test/{n}": v for n, v in names.items()})
        files["https://api.github.com/repos/firehuge/network-tools/releases?per_page=100"] = json.dumps([rel]).encode()

        def get(url, accept="", sink=None):
            if sink is not None:
                sink.write(files[url]); return b""
            return files[url]
        return get

    c = _client(cfg, tmp_path)
    monkeypatch.setattr(T, "make_http_get", lambda spec, timeout=20: release(False))
    r = c.post("/about/updates", data={"csrf": _csrf(c)})
    assert "99.0.0 is available" in r.text and "Notes 99" in r.text and "Download and verify" in r.text
    r = c.post("/about/updates", data={"csrf": _csrf(c), "action": "download"})
    assert "downloaded and verified" in r.text and "acr update --version 99.0.0" in r.text
    monkeypatch.setattr(T, "make_http_get", lambda spec, timeout=20: release(True))
    r = c.post("/about/updates", data={"csrf": _csrf(c), "action": "download"})
    assert "Download refused" in r.text and "SHA-256 does not match" in r.text


def test_spec_pins_match_published_keys():
    from pathlib import Path
    from cryptography import x509
    root = Path(__file__).resolve().parents[1]
    der = x509.load_pem_x509_certificate((root / "packaging/keys/acr-release-codesign.crt").read_bytes()).public_bytes(serialization.Encoding.DER)
    assert hashlib.sha256(der).hexdigest().upper() in U.CODESIGN_SHA256
    s = U.spec()
    assert s.tag_prefix == "acr-v" and s.env == "ACR" and "network-tools" in s.latest_url
    assert T.pick_asset(s, ["auto-certificate-renewal-1.0.0-x64.msi", "acr-src-1.0.0.tar.gz"], "msi").endswith(".msi")


def test_prerelease_install_starts_with_prereleases_ticked(cfg, tmp_path, monkeypatch):
    # an unticked box made a pre-release install (this beta) look for stable releases only
    from app import version
    _refuse(monkeypatch)
    c = _client(cfg, tmp_path)
    monkeypatch.setattr(version, "VERSION", "0.3.0-beta.10")
    assert 'name="pre" value="1" checked' in c.get("/about").text
    monkeypatch.setattr(version, "VERSION", "1.0.0")
    assert 'name="pre" value="1" checked' not in c.get("/about").text
