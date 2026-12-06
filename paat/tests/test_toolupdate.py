"""Shared click-to-update tests (identical in every app tool; see toolupdate.py). Network is always mocked."""
import base64
import hashlib
import io
import json
import socket
import ssl
import urllib.error

import pytest

try:
    from panlab import toolupdate as T
except ImportError:  # app/ layout (Auto-Certificate-Renewal and others)
    from app import toolupdate as T

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

API = "https://api.github.com/repos/firehuge/network-tools/releases?per_page=100"


def _raw(k):
    return k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


@pytest.fixture
def kit(tmp_path, monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith("DEMO_UPDATE_"):
            monkeypatch.delenv(k)
    key = Ed25519PrivateKey.generate()
    spec = T.ToolSpec(name="demo", display="Demo", tag_prefix="demo-v", current="1.0.0", env="DEMO",
                      latest_url="https://github.com/firehuge/network-tools/tree/main/demo", cli="demo update",
                      assets={"msi": r"demo-[0-9][^/]*-x64\.msi", "source": r"demo-src-.*\.tar\.gz"},
                      pinned_keys={"demo-1": base64.b64encode(_raw(key)).decode()},
                      codesign_sha256=(hashlib.sha256(b"CERT").hexdigest(),),
                      steps={"source": ["tar -xzf {path}", "sudo ./install.sh  # {version}"]})
    files = {}

    def publish(ver, pre=False, tamper=False, sign_with=None, extra=None):
        pkg = f"demo-src-{ver}.tar.gz".encode() * 10
        rel = json.dumps({"name": "demo", "version": ver}).encode()
        names = {f"demo-src-{ver}.tar.gz": pkg, "release.json": rel}
        sums = "".join(f"{hashlib.sha256(v).hexdigest()}  {n}\n" for n, v in names.items()).encode()
        sig = base64.b64encode((sign_with or key).sign(sums)) + b"\n"
        if tamper:
            names[f"demo-src-{ver}.tar.gz"] = b"evil"
        names.update({"SHA256SUMS": sums, "SHA256SUMS.sig": sig})
        names.update(extra or {})
        for n, v in names.items():
            files[f"https://dl.example/{ver}/{n}"] = v
        return {"tag_name": f"demo-v{ver}", "name": f"Demo {ver}", "prerelease": pre, "draft": False,
                "html_url": f"https://github.com/x/releases/tag/demo-v{ver}", "body": f"Notes for {ver} <script>",
                "assets": [{"name": n, "browser_download_url": f"https://dl.example/{ver}/{n}", "url": f"https://api/x/{n}"}
                           for n in names]}

    calls = []

    def http_get(url, accept="application/octet-stream", sink=None):
        calls.append(url)
        data = files[url]
        if sink is not None:
            sink.write(data)
            return b""
        return data
    return {"spec": spec, "key": key, "files": files, "publish": publish, "get": http_get, "calls": calls, "tmp": tmp_path}


def _api(kit, releases):
    kit["files"][API] = json.dumps(releases + [{"tag_name": "other-v9.9.9", "assets": []}]).encode()


def test_shared_ed25519_rfc8032_vector():
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert T.ed25519_verify_pure(pub, b"", sig)
    assert not T.ed25519_verify_pure(pub, b"x", sig)


def test_versions_and_prerelease_order():
    assert T.newer("0.4.0", "0.4.0-rc.1") and T.newer("0.3.0-beta.10", "0.3.0-beta.9.1")
    assert not T.newer("0.3.2", "0.3.3") and T.is_prerelease("1.0.0-beta.1")
    assert T.parse_version("acr-v0.3.0-beta.7") == T.parse_version("0.3.0-beta.7")


def test_check_mock_api_update_available_with_notes(kit):
    _api(kit, [kit["publish"]("1.1.0"), kit["publish"]("1.0.0")])
    r = T.check(kit["spec"], http_get=kit["get"])
    assert r["status"] == "update-available" and r["latest"]["version"] == "1.1.0" and r["signed"]
    assert [n["version"] for n in r["newer"]] == ["1.1.0"] and "Notes for 1.1.0" in r["newer"][0]["notes"]
    h = T.render_html(r)
    assert "&lt;script&gt;" in h and "<script>" not in h  # release notes are escaped


def test_prereleases_are_opt_in(kit):
    _api(kit, [kit["publish"]("1.2.0-rc.1", pre=True), kit["publish"]("1.1.0", pre=True), kit["publish"]("1.0.0")])
    r = T.check(kit["spec"], http_get=kit["get"])
    assert r["status"] == "up-to-date"
    r = T.check(kit["spec"], pre=True, http_get=kit["get"])
    assert r["status"] == "update-available" and r["latest"]["version"] == "1.2.0-rc.1"
    kit["spec"].current = "1.0.1-beta.1"  # running a beta = already on the pre-release channel
    assert T.check(kit["spec"], http_get=kit["get"])["latest"]["version"] == "1.2.0-rc.1"


def test_no_release_and_hidden_prerelease_message(kit):
    _api(kit, [kit["publish"]("1.1.0", pre=True)])
    r = T.check(kit["spec"], http_get=kit["get"])
    assert r["status"] == "no-release" and "pre-release" in r["message"]


def test_offline_fails_gracefully_with_latest_link(kit, monkeypatch):
    def boom(req, timeout=None):
        raise urllib.error.URLError(socket.gaierror(-3, "Temporary failure in name resolution"))
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", lambda self, req, timeout=None: boom(req))
    r = T.check(kit["spec"])  # real http path, no network
    assert r["status"] == "offline"
    assert kit["spec"].latest_url in r["message"] and "--from" in r["message"]
    assert "Get the latest version" in T.render_html(r)


def _cert_failure():
    return urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed: unable to get local issuer certificate"))


def test_windows_root_store_warmup_then_one_retry(kit, monkeypatch):
    # lab find: Python failed on a fresh Windows Server (root not in the store yet) while curl.exe/schannel worked
    calls, warmed = [], []

    def opener_open(self, req, timeout=None):
        calls.append(req.full_url)
        if not warmed:
            raise _cert_failure()
        raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)  # reached the server after the warm-up
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", opener_open)
    monkeypatch.setattr(T, "_is_windows", lambda: True)
    monkeypatch.setattr(T, "_warm_windows_roots", lambda url, proxy="": warmed.append(url))
    r = T.check(kit["spec"])
    assert len(warmed) == 1 and len(calls) == 2 and "api.github.com" in warmed[0]
    assert r["status"] == "error" and "not found" in r["message"]  # got past TLS


def test_cert_error_is_not_retried_off_windows_and_gives_a_hint(kit, monkeypatch):
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", lambda self, req, timeout=None: (_ for _ in ()).throw(_cert_failure()))
    monkeypatch.setattr(T, "_is_windows", lambda: False)
    monkeypatch.setattr(T, "_warm_windows_roots", lambda *a, **k: pytest.fail("must not run off Windows"))
    r = T.check(kit["spec"])
    assert r["status"] == "offline" and "DEMO_UPDATE_CAFILE" in r["message"]


def test_windows_warmup_only_once_per_host(kit, monkeypatch):
    n = []
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", lambda self, req, timeout=None: (_ for _ in ()).throw(_cert_failure()))
    monkeypatch.setattr(T, "_is_windows", lambda: True)
    monkeypatch.setattr(T, "_warm_windows_roots", lambda url, proxy="": n.append(url))
    r = T.check(kit["spec"])
    assert len(n) == 1 and r["status"] == "offline"


def test_disabled_makes_no_request(kit, monkeypatch):
    monkeypatch.setenv("DEMO_UPDATE_DISABLED", "true")
    r = T.check(kit["spec"], http_get=kit["get"])
    assert r["status"] == "disabled" and kit["calls"] == []


def test_download_verifies_signature_and_hash(kit):
    rel = kit["publish"]("1.1.0")
    _api(kit, [rel])
    latest = T.list_releases(kit["spec"], kit["get"])[0]
    v = T.download(kit["spec"], latest, "source", kit["tmp"] / "dl", http_get=kit["get"])
    assert v["version"] == "1.1.0" and v["key_id"] == "demo-1" and v["asset"] == "demo-src-1.1.0.tar.gz"
    assert v["steps"][0].startswith("tar -xzf ") and v["steps"][0].endswith("demo-src-1.1.0.tar.gz")
    # offline install of the same folder passes the same checks without any network
    assert T.verify_dir(kit["spec"], kit["tmp"] / "dl", "source")["sha256"] == v["sha256"]


def test_hash_mismatch_is_rejected_and_not_kept(kit):
    _api(kit, [kit["publish"]("1.1.0", tamper=True)])
    latest = T.list_releases(kit["spec"], kit["get"])[0]
    with pytest.raises(T.UpdateError, match="SHA-256 does not match"):
        T.download(kit["spec"], latest, "source", kit["tmp"] / "dl", http_get=kit["get"])
    assert not (kit["tmp"] / "dl" / "demo-src-1.1.0.tar.gz").exists()


def test_wrong_signing_key_and_unsigned_release_refused(kit):
    _api(kit, [kit["publish"]("1.1.0", sign_with=Ed25519PrivateKey.generate())])
    latest = T.list_releases(kit["spec"], kit["get"])[0]
    with pytest.raises(T.UpdateError, match="pinned release key"):
        T.download(kit["spec"], latest, "source", kit["tmp"] / "a", http_get=kit["get"])
    latest["assets"].pop("SHA256SUMS.sig")
    with pytest.raises(T.UpdateError, match="unsigned"):
        T.download(kit["spec"], latest, "source", kit["tmp"] / "b", http_get=kit["get"])


def test_offline_dir_tampered_after_download_refused(kit):
    _api(kit, [kit["publish"]("1.1.0")])
    latest = T.list_releases(kit["spec"], kit["get"])[0]
    T.download(kit["spec"], latest, "source", kit["tmp"] / "dl", http_get=kit["get"])
    (kit["tmp"] / "dl" / "demo-src-1.1.0.tar.gz").write_bytes(b"changed")
    with pytest.raises(T.UpdateError, match="SHA-256"):
        T.verify_dir(kit["spec"], kit["tmp"] / "dl", "source")


class _Run:
    def __init__(self, status, cert=b"CERT"):
        self.out = json.dumps({"Status": status, "Cert": base64.b64encode(cert).decode() if cert else ""})
        self.cmd = None

    def __call__(self, cmd, **kw):
        self.cmd = cmd
        return type("R", (), {"stdout": self.out, "returncode": 0})()


def test_authenticode_pinned_signer_required(kit, tmp_path):
    msi = tmp_path / "demo-1.1.0-x64.msi"
    msi.write_bytes(b"x")
    assert "Authenticode OK" in T.authenticode_check(kit["spec"], msi, _Run("UnknownError"), is_windows=True)
    for bad in (_Run("HashMismatch"), _Run("NotSigned", cert=b"")):
        with pytest.raises(T.UpdateError, match="Authenticode check failed"):
            T.authenticode_check(kit["spec"], msi, bad, is_windows=True)
    with pytest.raises(T.UpdateError, match="not pinned"):
        T.authenticode_check(kit["spec"], msi, _Run("Valid", cert=b"OTHER"), is_windows=True)
    assert "not Windows" in T.authenticode_check(kit["spec"], msi, _Run("HashMismatch"), is_windows=False)
    # a path with a quote cannot break out of the PowerShell string
    q = tmp_path / "it's.msi"
    q.write_bytes(b"x")
    run = _Run("Valid")
    T.authenticode_check(kit["spec"], q, run, is_windows=True)
    assert "it''s.msi" in run.cmd[-1]


def test_proxy_setting_and_https_only(kit, monkeypatch):
    monkeypatch.setenv("DEMO_UPDATE_PROXY", "http://proxy.example:3128")
    op = T._opener(kit["spec"])
    ph = [h for h in op.handlers if isinstance(h, T.urllib.request.ProxyHandler)]
    assert ph and ph[0].proxies["https"] == "http://proxy.example:3128"
    with pytest.raises(T.UpdateError, match="non-HTTPS"):
        T.make_http_get(kit["spec"])("http://example.com/x")


def test_token_is_never_forwarded_on_redirect(kit, monkeypatch, tmp_path):
    tf = tmp_path / "tok"
    tf.write_text("secret-token")
    monkeypatch.setenv("DEMO_UPDATE_TOKEN_FILE", str(tf))
    seen = []

    def fake_open(self, req, timeout=None):
        seen.append((req.full_url, req.headers.get("Authorization"), req.unredirected_hdrs.get("Authorization")))
        return io.BytesIO(b"[]")
    monkeypatch.setattr(T.urllib.request.OpenerDirector, "open", fake_open)
    T.list_releases(kit["spec"])
    url, redirected, own = seen[0]
    assert redirected is None and own == "Bearer secret-token"


def test_bad_repo_setting_refused(kit, monkeypatch):
    monkeypatch.setenv("DEMO_UPDATE_REPO", "../../etc")
    assert T.check(kit["spec"], http_get=kit["get"])["status"] == "error"


if __name__ == "__main__":  # some tools run tests/test_*.py as scripts
    raise SystemExit(pytest.main([__file__, "-q"]))
