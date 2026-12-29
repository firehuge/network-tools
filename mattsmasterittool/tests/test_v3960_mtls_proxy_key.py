"""Client-certificate sign-in requires a trusted proxy address and the shared proxy key."""
import base64
import datetime
import os
import re
import tempfile
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_TMP = tempfile.mkdtemp(prefix="mmit-mtls-key-")
os.environ["ITOPS_DB"] = os.path.join(_TMP, "t.db")
os.environ["DATA_DIR"] = _TMP
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from app import db  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import init13, oidc, sso  # noqa: E402

NGINX_FILES = [
    "install/server/nginx-mmit.conf",
    "install/server/nginx-mmit-hardened.conf.template",
    "install/container/nginx.conf.template",
    "deploy/nginx/mmit-tls13.conf",
]
CERT_HEADERS = [
    "X-SSL-Client-Verify",
    "X-SSL-Client-S-DN",
    "X-SSL-Client-Cert",
    "X-SSL-Client-SAN-UPN",
    "X-MMIT-Proxy-Key",
]
IDENTITY = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-S-DN": "CN=keytestadmin"}


_initialized = False


@pytest.fixture(autouse=True)
def setup_db(monkeypatch):
    global _initialized
    if not _initialized:
        db.init()
        init13()
        _initialized = True
    if not db.q("SELECT id FROM users WHERE username='keytestadmin'"):
        db.ex(
            "INSERT INTO users(username,pw_hash,name,email,groups,platform_admin,active,source) VALUES(?,?,?,?,?,1,1,'local')",
            ("keytestadmin", db.hashpw("Test-password-12345!"), "Key Test Admin", "keytestadmin@example.com", "Admin"),
        )
    oidc._set("ent_mtls_enabled", "on")
    monkeypatch.setenv("MMIT_TRUSTED_PROXY_CIDRS", "198.51.100.0/24")


def login(key=None, peer="198.51.100.10", extra=None):
    h = list(IDENTITY.items()) if extra is None else list(extra.items())
    if key is not None:
        h.append(("X-MMIT-Proxy-Key", key))
    c = TestClient(app, client=(peer, 54000))
    try:
        return c.get("/auth/mtls/login", headers=h, follow_redirects=False)
    finally:
        c.close()


@pytest.mark.parametrize("key", [None, b"", b"wrong-key", b"non-ascii-\xe9"])
def test_missing_or_wrong_proxy_key_is_refused_and_audited(key):
    before = db.q("SELECT COUNT(*) AS n FROM audit WHERE action LIKE '%missing or invalid proxy key%'", one=True)["n"]
    r = login(key)
    assert r.status_code == 403
    rows = db.q("SELECT action FROM audit WHERE action LIKE '%missing or invalid proxy key%'")
    assert len(rows) == before + 1
    assert sso.cac_key() not in rows[-1]["action"]


def test_correct_proxy_key_works_only_with_trusted_address(monkeypatch):
    key = sso.cac_key()
    r = login(key)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert login(key, peer="203.0.113.9").status_code == 403
    with TestClient(app, client=("198.51.100.10", 54000)) as c:
        r = c.get("/auth/mtls/login", headers=list(IDENTITY.items()) + [("X-MMIT-Proxy-Key", key), ("X-MMIT-Proxy-Key", key)], follow_redirects=False)
        assert r.status_code == 403
    monkeypatch.delenv("MMIT_TRUSTED_PROXY_CIDRS")
    assert login(key).status_code == 403


def test_empty_or_unreadable_stored_proxy_key_fails_closed(monkeypatch):
    monkeypatch.setattr(sso, "cac_key", lambda: "")
    assert login("anything").status_code == 403

    def unreadable():
        raise PermissionError("unreadable")

    monkeypatch.setattr(sso, "cac_key", unreadable)
    assert login("anything").status_code == 403


def certificate():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID, ObjectIdentifier

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Different Certificate Name")])
    now = datetime.datetime.now(datetime.timezone.utc)
    upn = b"keytestadmin@example.com"
    other = x509.OtherName(ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), bytes([0x0C, len(upn)]) + upn)
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([other]), critical=False)
        .sign(key, hashes.SHA256())
    )


@pytest.mark.parametrize("encoding", ["pem", "der"])
def test_upn_is_read_from_verified_forwarded_certificate(encoding):
    from cryptography.hazmat.primitives import serialization

    cert = certificate()
    if encoding == "pem":
        value = urllib.parse.quote(cert.public_bytes(serialization.Encoding.PEM).decode(), safe="")
    else:
        value = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    h = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-S-DN": "CN=Different Certificate Name", "X-SSL-Client-Cert": value}
    assert login(extra=h).status_code == 403
    assert login(sso.cac_key(), extra=h).status_code == 303
    assert login(sso.cac_key(), extra=dict(h, **{"X-SSL-Client-Verify": "NONE"})).status_code == 401


@pytest.mark.parametrize("which", ["none", "wrong", "correct"])
def test_csrf_is_enforced_regardless_of_proxy_key(which):
    h = {"Accept": "application/json"}
    if which == "wrong":
        h["X-MMIT-Proxy-Key"] = "wrong-key"
    elif which == "correct":
        h["X-MMIT-Proxy-Key"] = sso.cac_key()
    with TestClient(app) as c:
        page = c.get("/login")
        r = c.post("/users/1/cac", data={"edipi": "1234567890"}, headers=h, follow_redirects=False)
        assert r.status_code == 403
        assert r.json()["detail"] == "CSRF validation failed"
        tokens = re.findall(r'name=["\'](?:csrf_token|_csrf)["\'][^>]*value=["\']([^"\']+)', page.text)
        assert tokens
        ok = c.post("/users/1/cac", data={"edipi": "1234567890"}, headers={"X-CSRF-Token": tokens[0]}, follow_redirects=False)
        assert "CSRF validation failed" not in ok.text


def nginx_locations(text):
    """Return (selector, body) for each nginx location block."""
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    text = text.replace("co[n]f", "conf")
    out = []
    stack = []
    start = 0
    current = ""
    for i, ch in enumerate(text):
        if ch == "{":
            stack.append((current.strip(), i + 1))
            current = ""
        elif ch == "}":
            head, start = stack.pop()
            if head.startswith("location "):
                out.append((head[len("location "):].strip(), text[start:i]))
            current = ""
        elif ch == ";":
            current = ""
        else:
            current += ch
    return out


def nginx_headers(body):
    return {m.group(1).lower(): m.group(2).strip() for m in re.finditer(r"proxy_set_header\s+(\S+)\s+([^;]+);", body)}


@pytest.mark.parametrize("rel", NGINX_FILES)
def test_nginx_replaces_all_certificate_headers(rel):
    locations = [(s, b) for s, b in nginx_locations((ROOT / rel).read_text()) if "proxy_pass" in b]
    assert locations
    expected = {
        "x-ssl-client-verify": {'""', "$ssl_client_verify"},
        "x-ssl-client-s-dn": {'""', "$ssl_client_s_dn"},
        "x-ssl-client-cert": {'""', "$ssl_client_escaped_cert"},
        "x-ssl-client-san-upn": {'""'},
        "x-mmit-proxy-key": {'""'},
    }
    for selector, body in locations:
        headers = nginx_headers(body)
        for h in CERT_HEADERS:
            assert headers.get(h.lower()) in expected[h.lower()], (rel, selector, h)
            assert headers.get(h.replace("-", "_").lower()) == '""', (rel, selector, h)
        if "include /etc/nginx/mmit-proxy-key" in body:
            assert body.index('proxy_set_header X-MMIT-Proxy-Key ""') < body.index("include /etc/nginx/mmit-proxy-key")


def test_caddy_replaces_all_certificate_headers():
    text = (ROOT / "deploy/caddy/Caddyfile").read_text()
    active = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    snippet = active.split("(mmit_proxy_headers) {", 1)[1].split("\n}", 1)[0]
    active = active.replace("import mmit_proxy_headers", snippet)
    blocks = re.findall(r"reverse_proxy\s+\S+\s*\{\n(.*?)\n\s*\}", active, flags=re.S)
    assert len(blocks) == active.count("reverse_proxy ")
    assert blocks
    for b in blocks:
        directives = [line.strip() for line in b.splitlines()]
        for h in CERT_HEADERS:
            assert any(d.startswith("header_up " + h + " ") or d == "header_up -" + h for d in directives), h
            assert "header_up -" + h.replace("-", "_") in directives
    assert "http.request.tls.client.verified" not in active
    assert re.search(r"default\s+NONE\b", active)
    assert "map {env.MMIT_CADDY_CLIENT_CERT_AUTH}:{http.request.tls.client.fingerprint}" in active
