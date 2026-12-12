"""MMIT click-to-update unit tests (no server, network mocked)."""
import base64, hashlib, json
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import meta, toolupdate as T, updates

ROOT = Path(__file__).resolve().parents[1]


def test_spec_and_pinned_key():
    s = updates.spec()
    assert s.tag_prefix == "mmit-v" and s.current == meta.APP_VERSION and s.env == "MMIT"
    assert updates.PINNED_KEYS["mmit-release-2026-1"] == (ROOT / "install/keys/mmit-release-ed25519.pub").read_text().split()[0]
    assert (ROOT / "VERSION").read_text().strip() == meta.APP_VERSION


def test_offline_message(monkeypatch):
    def refuse(self, req, timeout=None):
        raise T.urllib.error.URLError(OSError(101, "Network is unreachable"))
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", refuse)
    r = updates.check()
    assert r["status"] == "offline" and updates.LATEST_URL in r["message"] and "--from" in r["message"]


def test_download_verified_and_tampered(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    monkeypatch.setattr(updates, "PINNED_KEYS", {"t": base64.b64encode(raw).decode()})
    monkeypatch.setenv("MMIT_INSTALL_KIND", "server")
    monkeypatch.delenv("MMIT_UPDATE_API", raising=False)  # run_all.sh points this at its e2e stub; this test fakes GitHub itself

    def release(tamper):
        files, art = {}, "mmit-src-99.0.0.tar.gz"
        names = {art: b"src" * 30, "release.json": json.dumps({"name": "mmit", "version": "99.0.0"}).encode()}
        sums = "".join(f"{hashlib.sha256(v).hexdigest()}  {n}\n" for n, v in names.items()).encode()
        if tamper:
            names[art] = b"evil"
        names["SHA256SUMS"], names["SHA256SUMS.sig"] = sums, base64.b64encode(key.sign(sums))
        files.update({f"https://dl.test/{n}": v for n, v in names.items()})
        files["https://api.github.com/repos/firehuge/network-tools/releases?per_page=100"] = json.dumps(
            [{"tag_name": "mmit-v99.0.0", "name": "MMIT 99", "body": "n", "html_url": "u",
              "assets": [{"name": n, "browser_download_url": f"https://dl.test/{n}"} for n in names]}]).encode()

        def get(url, accept="", sink=None):
            if sink is not None:
                sink.write(files[url]); return b""
            return files[url]
        return get
    r = updates.download_latest(http_get=release(False), dest=tmp_path / "a")
    assert r["status"] == "downloaded" and "upgrade.sh" in " ".join(r["verified"]["steps"])
    r = updates.download_latest(http_get=release(True), dest=tmp_path / "b")
    assert r["status"] == "refused" and "SHA-256 does not match" in r["message"]


def test_no_background_update_code():
    src = "".join(p.read_text() for p in (ROOT / "app").rglob("*.py"))
    assert "update_check_enabled" not in src and "fetch_latest_release" not in src


if __name__ == "__main__":  # MMIT runs tests/test_*.py as scripts
    import pytest
    raise SystemExit(pytest.main([__file__, "-q"]))
