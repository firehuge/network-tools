"""ACR's own web UI certificate: validation, atomic swap, live reload without a restart, verify + automatic rollback,
managed auto-renew through the scheduler, the CLI and the Settings page. A real uvicorn server on a free port is used so the
served fingerprint is what a browser would get."""
import asyncio
import datetime as dt
import hashlib
import io
import json
import os
import re
import socket
import ssl
import stat
import threading
import time

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app import certs, cryptopolicy, web_webcert, webcert
from app.cryptopolicy import TLS12_CIPHERS
from app.web import create_app
from app.webcert import WebCertError

HERE = os.path.dirname(__file__)


# ----------------------------------------------------------------------------------------------- helpers
def _ca(name="Test Root CA"):
    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=3000))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(k, hashes.SHA384()))
    return k, c


def _leaf(ca_key, ca_cert, names=("acr.example.test",), key=None, days=30, nb_delta=-1, ca=False, eku=True):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])).issuer_name(ca_cert.subject)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(days=nb_delta)).not_valid_after(now + dt.timedelta(days=days) if days > 0 else now - dt.timedelta(hours=1))
         .add_extension(x509.SubjectAlternativeName(certs.san_entries(list(names))), False)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False)
    return key, b.sign(ca_key, hashes.SHA256())


def pem(c):
    return c.public_bytes(serialization.Encoding.PEM)


def sha(c):
    return c.fingerprint(hashes.SHA256()).hex()


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _asgi(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.fixture
def server(tmp_path, monkeypatch):
    """A real HTTPS server with the same hot-swap hook ACR uses, serving a first self-signed pair from tmp_path/tls."""
    tls = tmp_path / "tls"
    tls.mkdir(mode=0o700)
    cert, key = webcert.self_signed(["acr.example.test", "127.0.0.1"], "ec384")
    (tls / "fullchain.pem").write_bytes(cert)
    (tls / "key.pem").write_bytes(key)
    os.chmod(tls / "key.pem", 0o600)
    port = _free_port()
    monkeypatch.setenv("ACR_TLS_CERT", str(tls / "fullchain.pem"))
    monkeypatch.setenv("ACR_TLS_KEY", str(tls / "key.pem"))
    monkeypatch.setenv("ACR_PORT", str(port))
    monkeypatch.setenv("ACR_BIND", "127.0.0.1")
    monkeypatch.delenv("ACR_WEBCERT_FAULT", raising=False)
    monkeypatch.delenv("ACR_WEB_CERT_MANAGE", raising=False)
    webcert._FAULTS_USED.clear()
    live = webcert.Live()
    monkeypatch.setattr(webcert, "LIVE", live)
    cfg = uvicorn.Config(_asgi, host="127.0.0.1", port=port, ssl_certfile=str(tls / "fullchain.pem"), ssl_keyfile=str(tls / "key.pem"),
                         ssl_ciphers=TLS12_CIPHERS, log_level="error")
    cfg.load()
    cfg.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    live.attach(cfg.ssl, webcert.paths())
    srv = uvicorn.Server(cfg)
    srv.install_signal_handlers = lambda: None
    th = threading.Thread(target=lambda: asyncio.run(srv.serve()), daemon=True)
    th.start()
    for _ in range(50):
        try:
            webcert.serve_sha(timeout=0.5)
            break
        except WebCertError:
            time.sleep(0.1)
    yield webcert.paths(), live, port
    live._stop.set()
    srv.should_exit = True
    th.join(5)


@pytest.fixture
def svc2(svc):
    return svc


def _served(port):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s, ctx.wrap_socket(s) as t:
        return hashlib.sha256(t.getpeercert(True)).hexdigest()


def _new_pair(names=("acr.example.test",), key=None, **kw):
    ca_k, ca_c = _ca()
    k, c = _leaf(ca_k, ca_c, names, key, **kw)
    return pem(c) + pem(ca_c), certs.key_pem(k), sha(c), ca_c


# ----------------------------------------------------------------------------------------------- validation
def test_validate_accepts_good_chain_and_orders_it():
    ca_k, ca_c = _ca()
    k, c = _leaf(ca_k, ca_c)
    v = webcert.validate(pem(c) + pem(ca_c), certs.key_pem(k))
    assert v["info"]["sha256"] == sha(c) and v["info"]["chain_len"] == 1 and v["info"]["sans"] == ["acr.example.test"]


def test_validate_rejects_key_mismatch_expired_incomplete_and_misordered():
    ca_k, ca_c = _ca()
    k, c = _leaf(ca_k, ca_c)
    other = certs.key_pem(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(WebCertError, match="does not belong"):
        webcert.validate(pem(c) + pem(ca_c), other)
    k2, c2 = _leaf(ca_k, ca_c, days=0, nb_delta=-5)
    with pytest.raises(WebCertError, match="expired"):
        webcert.validate(pem(c2) + pem(ca_c), certs.key_pem(k2))
    with pytest.raises(WebCertError, match="chain is incomplete"):
        webcert.validate(pem(c), certs.key_pem(k))
    other_ca_k, other_ca = _ca("Another CA")
    with pytest.raises(WebCertError, match="does not fit"):
        webcert.validate(pem(c) + pem(other_ca), certs.key_pem(k))
    k3, c3 = _leaf(ca_k, ca_c, nb_delta=3)
    with pytest.raises(WebCertError, match="not valid yet"):
        webcert.validate(pem(c3) + pem(ca_c), certs.key_pem(k3))
    k4, c4 = _leaf(ca_k, ca_c, eku=False, ca=True)
    with pytest.raises(WebCertError, match="CA certificate"):
        webcert.validate(pem(c4) + pem(ca_c), certs.key_pem(k4))


def test_rsa2048_needs_written_exception():
    ca_k, ca_c = _ca()
    rk = rsa.generate_private_key(65537, 2048)
    k, c = _leaf(ca_k, ca_c, key=rk)
    with pytest.raises(WebCertError, match="RSA 2048"):
        webcert.validate(pem(c) + pem(ca_c), certs.key_pem(k))
    v = webcert.validate(pem(c) + pem(ca_c), certs.key_pem(k), key_exception=True)
    assert any("RSA-2048" in w for w in v["warnings"])


def test_reordered_chain_is_fixed_and_chain_without_root_is_noted():
    ca_k, ca_c = _ca()
    ik = ec.generate_private_key(ec.SECP384R1())
    inter_n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Inter")])
    now = dt.datetime.now(dt.timezone.utc)
    inter = (x509.CertificateBuilder().subject_name(inter_n).issuer_name(ca_c.subject).public_key(ik.public_key()).serial_number(5)
             .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=900))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(ca_k, hashes.SHA384()))
    k, c = _leaf(ik, inter)
    v = webcert.validate(pem(c) + pem(inter), certs.key_pem(k))   # root not supplied: normal
    assert any("root is not included" in w for w in v["warnings"])
    assert webcert.describe(v["fullchain"])["chain_len"] == 1


def test_parse_names_and_public_ca_guard():
    assert webcert.parse_names("ACR.Example.com, 10.1.2.3\n[::1]") == ["acr.example.com", "10.1.2.3", "::1"]
    with pytest.raises(WebCertError):
        webcert.parse_names("bad name!")
    with pytest.raises(WebCertError):
        webcert.parse_names("  ")
    with pytest.raises(WebCertError, match="public CA"):
        webcert.check_issuer_names("acme", {"directory": "letsencrypt"}, ["acr.corp.local"])
    with pytest.raises(WebCertError, match="IP address"):
        webcert.check_issuer_names("acme", {"directory": "letsencrypt"}, ["acr.example.com", "203.0.113.9"])
    webcert.check_issuer_names("acme", {"directory": "letsencrypt"}, ["acr.example.com"])
    webcert.check_issuer_names("localca", {}, ["acr.corp.local", "10.0.0.5"])   # a private CA may sign internal names and IPs


def test_selfsigned_and_csr_include_ips_and_honor_key_type():
    for lvl, want in (("ec384", ec.EllipticCurvePublicKey), ("ec256", ec.EllipticCurvePublicKey), ("rsa3072", rsa.RSAPublicKey)):
        c, k = webcert.self_signed(["a.example.test", "10.0.0.9"], lvl)
        d = webcert.describe(c)
        assert d["sans"] == ["a.example.test", "10.0.0.9"] and d["self_signed"]
        assert isinstance(x509.load_pem_x509_certificate(c).public_key(), want)
        assert certs.key_matches(c, certs.load_key(k))
    csr, key = webcert.make_csr(["b.example.test", "192.0.2.7"], "ec384")
    san = x509.load_pem_x509_csr(csr).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(i) for i in san.get_values_for_type(x509.IPAddress)] == ["192.0.2.7"]
    with pytest.raises(WebCertError, match="RSA 2048|policy"):
        webcert.self_signed(["a.example.test"], "rsa2048")
    with pytest.raises(WebCertError):
        webcert.self_signed(["a.example.test"], "ec521")


def test_pfx_roundtrip():
    ca_k, ca_c = _ca()
    k, c = _leaf(ca_k, ca_c)
    blob = pkcs12.serialize_key_and_certificates(b"x", k, c, [ca_c], serialization.BestAvailableEncryption(b"pw12345"))
    chain, key = webcert.from_pfx(blob, "pw12345")
    assert webcert.validate(chain, key)["info"]["sha256"] == sha(c)
    with pytest.raises(WebCertError, match="PFX"):
        webcert.from_pfx(blob, "wrong")


# ----------------------------------------------------------------------------------------------- swap, reload, verify, rollback
def test_apply_swaps_live_without_restart_and_keeps_bak(server, svc):
    p, live, port = server
    before = _served(port)
    chain, key, new_sha, _ = _new_pair(("acr.example.test", "127.0.0.1"))
    r = webcert.apply(svc, chain, key, actor="admin", source="import")
    assert r["verified"] and r["reload"] == "in-process" and r["to"] == new_sha
    assert _served(port) == new_sha != before            # a NEW connection gets the new leaf, same process
    assert p.cert_bak.exists() and p.key_bak.exists() and webcert._leaf_sha(p.cert_bak) == before
    for f in (p.cert, p.key, p.cert_bak, p.key_bak):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    # key type change RSA: the old EC certificate must not linger in another slot
    rk = rsa.generate_private_key(65537, 3072)
    ca_k, ca_c = _ca()
    k, c = _leaf(ca_k, ca_c, ("acr.example.test", "127.0.0.1"), key=rk)
    r2 = webcert.apply(svc, pem(c) + pem(ca_c), certs.key_pem(k), actor="admin", source="import")
    assert _served(port) == sha(c) and r2["verified"]
    acts = [a["action"] for a in svc.db.q("SELECT action FROM audit ORDER BY id")]
    assert acts.count("webcert.applied") == 2
    assert [h["ok"] for h in webcert.history(svc)] == [True, True]


def test_failed_serve_check_rolls_back_to_previous_pair(server, svc, monkeypatch):
    p, live, port = server
    before = _served(port)
    chain, key, new_sha, _ = _new_pair(("acr.example.test", "127.0.0.1"))
    monkeypatch.setenv("ACR_WEBCERT_FAULT", "serve")
    with pytest.raises(WebCertError, match="previous certificate was restored"):
        webcert.apply(svc, chain, key, actor="admin", source="import")
    assert _served(port) == before and webcert._leaf_sha(p.cert) == before
    h = webcert.history(svc)[0]
    assert h["ok"] is False and h["rolled_back"] is True
    assert svc.db.q("SELECT 1 FROM audit WHERE action='webcert.failed'", one=True)


def test_failed_reload_rolls_back(server, svc, monkeypatch):
    p, live, port = server
    before = _served(port)
    chain, key, *_ = _new_pair(("acr.example.test", "127.0.0.1"))
    monkeypatch.setenv("ACR_WEBCERT_FAULT", "reload")
    with pytest.raises(WebCertError, match="restored"):
        webcert.apply(svc, chain, key, actor="admin", source="import")
    assert _served(port) == before


def test_manual_rollback_and_undo(server, svc):
    p, live, port = server
    first = _served(port)
    chain, key, second, _ = _new_pair(("acr.example.test", "127.0.0.1"))
    webcert.apply(svc, chain, key, actor="admin", source="import")
    assert _served(port) == second
    r = webcert.rollback(svc, actor="admin")
    assert r["verified"] and _served(port) == first
    webcert.rollback(svc, actor="admin")          # the certificate we left became the new .bak, so rollback can be undone
    assert _served(port) == second


def test_validation_failure_changes_nothing(server, svc):
    p, live, port = server
    before = (p.cert.read_bytes(), p.key.read_bytes())
    chain, key, *_ = _new_pair()
    with pytest.raises(WebCertError):
        webcert.apply(svc, chain, certs.key_pem(ec.generate_private_key(ec.SECP256R1())), actor="admin", source="import")
    assert (p.cert.read_bytes(), p.key.read_bytes()) == before and not p.cert_bak.exists()


def test_cli_process_reload_request_file(server, svc):
    """The CLI is another process: it writes a request file and the server's watcher answers it."""
    p, live, port = server
    live.attached = False                     # behave like a separate process (no direct access to the server)
    chain, key, new_sha, _ = _new_pair(("acr.example.test", "127.0.0.1"))
    r = webcert.apply(svc, chain, key, actor="cli", source="import")
    assert r["reload"] == "request" and r["verified"] and _served(port) == new_sha
    assert not p.req.exists()


def test_no_running_server_keeps_files_and_says_so(tmp_path, svc, monkeypatch):
    tls = tmp_path / "t"
    tls.mkdir()
    c, k = webcert.self_signed(["a.example.test"], "ec384")
    (tls / "fullchain.pem").write_bytes(c)
    (tls / "key.pem").write_bytes(k)
    monkeypatch.setenv("ACR_TLS_CERT", str(tls / "fullchain.pem"))
    monkeypatch.setenv("ACR_TLS_KEY", str(tls / "key.pem"))
    monkeypatch.setattr(webcert, "LIVE", webcert.Live())
    monkeypatch.setattr(webcert, "reload_server", lambda p, e, wait=25.0: {"mode": "none", "served": None})
    chain, key, new_sha, _ = _new_pair()
    r = webcert.apply(svc, chain, key, actor="cli", source="import")
    assert not r["verified"] and "next time the server starts" in r["note"]
    assert webcert._leaf_sha(tls / "fullchain.pem") == new_sha


def test_startup_guard_restores_bak_when_pair_is_damaged(tmp_path, monkeypatch):
    tls = tmp_path / "t"
    tls.mkdir()
    c, k = webcert.self_signed(["a.example.test"], "ec384")
    p = webcert.Paths(str(tls / "fullchain.pem"), str(tls / "key.pem"))
    p.cert_bak.write_bytes(c); p.key_bak.write_bytes(k)
    p.cert.write_bytes(c); p.key.write_bytes(webcert.certs.key_pem(ec.generate_private_key(ec.SECP256R1())))   # mismatched pair
    assert "restored" in webcert.startup_guard(p)
    assert webcert.pair_loads(p.cert, p.key)
    assert webcert.startup_guard(p) is None


def test_manage_status_disabled_for_proxy_and_off(tmp_path, monkeypatch):
    monkeypatch.delenv("ACR_TLS_CERT", raising=False)
    monkeypatch.delenv("ACR_TLS_KEY", raising=False)
    st = webcert.manage_status()
    assert not st["enabled"] and st["why"] == "proxy" and "reverse proxy" in st["reason"]
    monkeypatch.setenv("ACR_TLS_CERT", str(tmp_path / "c.pem"))
    monkeypatch.setenv("ACR_TLS_KEY", str(tmp_path / "k.pem"))
    monkeypatch.setenv("ACR_WEB_CERT_MANAGE", "off")
    assert webcert.manage_status()["why"] == "off"
    with pytest.raises(WebCertError):
        webcert.apply(None, b"", b"", actor="x", source="import")


# ----------------------------------------------------------------------------------------------- managed certificate + scheduler
def _managed(svc, minutes=0, renew_days=None):
    svc.add_issuer("lab", "localca", {"days": 30, **({"minutes": minutes} if minutes else {})})
    cid, tid = webcert.ensure_managed(svc, "lab", ["acr.example.test", "127.0.0.1"], "ec256", actor="admin", autorenew=True)
    if renew_days:
        svc.db.ex("UPDATE certificates SET renew_before_days=? WHERE id=?", (renew_days, cid))
    return cid, tid


def test_issue_and_apply_from_local_ca_with_ip_san(server, svc):
    p, live, port = server
    _managed(svc)
    r = webcert.issue_and_apply(svc, actor="admin")
    assert r["ok"]
    d = webcert.current(p)
    assert d["sans"] == ["acr.example.test", "127.0.0.1"] and "ACR Lab Test CA" in d["issuer"] and not d["self_signed"]
    assert _served(port) == d["sha256"]
    m = webcert.managed(svc)
    assert m["version"]["sha256"] == d["sha256"] and m["target"]["last_status"] == "ok"
    # it is a normal certificate: reports/inventory know it, device is the built-in kind
    assert svc.db.q("SELECT kind FROM devices WHERE name=?", (webcert.WEB_DEVICE,), one=True)["kind"] == "acr-self"


def test_global_dry_run_does_not_block_own_cert(server, svc):
    p, live, port = server
    svc.cfg.dry_run_only = True
    _managed(svc)
    assert webcert.issue_and_apply(svc, actor="admin")["ok"]
    assert _served(port) == webcert.managed(svc)["version"]["sha256"]


def test_auto_renew_is_opt_in_and_scheduler_renews(server, svc):
    p, live, port = server
    cid, tid = _managed(svc, renew_days=3650)        # renew window already reached
    webcert.set_autorenew(svc, False, actor="admin")
    assert not [c for c, _ in svc.due() if c["name"] == webcert.WEB_CERT]
    rep = svc.run_once()
    assert not rep["issued"]
    webcert.set_autorenew(svc, True, actor="admin")
    assert any(c["name"] == webcert.WEB_CERT for c, _ in svc.due())
    rep = svc.run_once()
    assert rep["issued"] and rep["deployed"] and not rep["errors"], rep
    v1 = webcert.managed(svc)["version"]["sha256"]
    assert _served(port) == v1
    rep = svc.run_once()                              # renewed again (window still open) -> another new version, still served
    assert _served(port) == webcert.managed(svc)["version"]["sha256"] != v1


def test_short_lived_cert_renews_on_schedule(server, svc):
    p, live, port = server
    _managed(svc, minutes=10)                          # 10-minute certificate: 2/3 of life is ~6.7 minutes
    assert webcert.issue_and_apply(svc, actor="admin")["ok"]
    v = webcert.managed(svc)["version"]
    life = dt.datetime.fromisoformat(v["not_after"]) - dt.datetime.fromisoformat(v["not_before"])
    assert life < dt.timedelta(minutes=20)
    svc.db.ex("UPDATE cert_versions SET renew_at=? WHERE id=?", ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat(), v["id"]))
    rep = svc.run_once()
    assert rep["issued"] and _served(port) == webcert.managed(svc)["version"]["sha256"] != v["sha256"]


def test_failed_renew_deploy_rolls_back_and_keeps_serving(server, svc, monkeypatch):
    p, live, port = server
    _managed(svc)
    webcert.issue_and_apply(svc, actor="admin")
    good = _served(port)
    monkeypatch.setenv("ACR_WEBCERT_FAULT", "serve")
    webcert._FAULTS_USED.clear()
    with pytest.raises(WebCertError):
        webcert.issue_and_apply(svc, actor="admin")
    assert _served(port) == good
    t = webcert.managed(svc)["target"]
    assert t["last_status"].startswith("failed")


def test_csr_flow_with_outside_ca(server, svc):
    p, live, port = server
    text = webcert.csr_create(svc, ["acr.example.test", "10.9.8.7"], "ec384", actor="admin")
    csr = x509.load_pem_x509_csr(text.encode())
    assert webcert.csr_pending(svc)["names"] == ["acr.example.test", "10.9.8.7"]
    ca_k, ca_c = _ca("Outside CA")
    now = dt.datetime.now(dt.timezone.utc)
    leaf = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca_c.subject).public_key(csr.public_key()).serial_number(77)
            .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=60))
            .add_extension(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value, False).sign(ca_k, hashes.SHA256()))
    with pytest.raises(WebCertError, match="chain is incomplete"):
        webcert.csr_finish(svc, pem(leaf), actor="admin")
    assert webcert.csr_pending(svc)                        # a failed upload keeps the request
    r = webcert.csr_finish(svc, pem(leaf) + pem(ca_c), actor="admin")
    assert r["verified"] and _served(port) == sha(leaf) and webcert.csr_pending(svc) is None
    with pytest.raises(WebCertError, match="no certificate request"):
        webcert.csr_finish(svc, pem(leaf) + pem(ca_c), actor="admin")


def test_csr_signed_for_other_key_is_refused(server, svc):
    webcert.csr_create(svc, ["acr.example.test"], "ec256", actor="admin")
    chain, key, *_ = _new_pair()
    with pytest.raises(WebCertError, match="does not belong"):
        webcert.csr_finish(svc, chain, actor="admin")


# ----------------------------------------------------------------------------------------------- the Settings page
def _login(app, tmp_path):
    c = TestClient(app)
    pw = (tmp_path / "initial_admin_password").read_text().strip()
    assert c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False).status_code == 303
    return c


def _csrf(c, path="/"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


@pytest.fixture
def gui(cfg, tmp_path, monkeypatch):
    """Settings page against a tls dir with no live server (the reload step is stubbed to 'serves what is on disk')."""
    tls = tmp_path / "tls"
    tls.mkdir()
    c, k = webcert.self_signed(["acr.example.test"], "ec384")
    (tls / "fullchain.pem").write_bytes(c)
    (tls / "key.pem").write_bytes(k)
    monkeypatch.setenv("ACR_TLS_CERT", str(tls / "fullchain.pem"))
    monkeypatch.setenv("ACR_TLS_KEY", str(tls / "key.pem"))
    lsn = socket.socket()
    lsn.bind(("127.0.0.1", 0))
    lsn.listen(8)                      # something to answer the post-change "management still answers" check
    monkeypatch.setenv("ACR_PORT", str(lsn.getsockname()[1]))
    monkeypatch.setenv("ACR_BIND", "127.0.0.1")
    web_webcert.JOB.update(running=False, what="", started=None, result=None)
    live = webcert.Live()
    live.hook = lambda p, exp: {"mode": "in-process", "served": webcert._leaf_sha(p.cert)}
    monkeypatch.setattr(webcert, "LIVE", live)
    from app.adapters import acrself
    monkeypatch.setattr(acrself, "tls_leaf_sha256", lambda host, port, sni=None, timeout=15: webcert._leaf_sha(webcert.paths().cert))
    app = create_app(cfg, start_scheduler=False)
    cl = _login(app, tmp_path)
    yield app, cl, app.state.svc, webcert.paths()
    lsn.close()


def test_page_shows_current_cert_and_policy(gui):
    app, c, svc, p = gui
    t = c.get("/settings/web-certificate").text
    assert "Current certificate" in t and "acr.example.test" in t and "setup certificate (self-signed)" in t
    assert "self-signed (browsers" in t and "TLS 1.2 and 1.3" in t
    assert c.get("/settings").status_code == 200 and "Web certificate" in c.get("/settings").text   # nav link


def test_guided_step_suggests_matching_sources(gui):
    app, c, svc, p = gui
    svc.add_issuer("company-ca", "localca", {})
    svc.add_issuer("le", "acme", {"directory": "letsencrypt-staging"})
    internal = c.get("/settings/web-certificate?reach=internal").text
    assert "Use your internal CA" in internal and 'value="1"' in internal and "company-ca" in internal and ">le<" not in internal
    public = c.get("/settings/web-certificate?reach=public").text
    assert "public CA" in public and ">le<" in public and "company-ca" not in public and "reverse proxy" in public
    both = c.get("/settings/web-certificate?reach=both").text
    assert "split-horizon" in both and ">le<" in both


def test_guided_step_without_a_source_points_to_adding_one(gui):
    app, c, svc, p = gui
    assert "No internal certificate source is connected yet" in c.get("/settings/web-certificate?reach=internal").text
    assert "No public ACME source" in c.get("/settings/web-certificate?reach=public").text


def test_issue_is_csrf_protected_and_blocks_public_ca_for_internal_names(gui):
    app, c, svc, p = gui
    iid = svc.add_issuer("le", "acme", {"directory": "letsencrypt"})
    assert c.post("/settings/web-certificate/issue", data={"issuer": iid, "names": "a.example.com", "csrf": "bad", "ack": "1"}).status_code == 400
    tok = _csrf(c, "/settings/web-certificate")
    r = c.post("/settings/web-certificate/issue", data={"csrf": tok, "issuer": iid, "names": "acr.corp.local", "ack": "1", "key_type": "ec384"})
    assert "public CA and will not sign internal names" in r.text
    r = c.post("/settings/web-certificate/issue", data={"csrf": tok, "issuer": iid, "names": "acr.example.com 203.0.113.4", "ack": "1"})
    assert "IP address" in r.text
    r = c.post("/settings/web-certificate/issue", data={"csrf": tok, "issuer": iid, "names": "acr.example.com", "key_type": "rsa2048"})
    assert "confirm" in r.text.lower()                    # needs the acknowledgement first
    assert not svc.db.q("SELECT 1 FROM certificates WHERE name=?", (webcert.WEB_CERT,), one=True)


def test_issue_from_local_ca_via_page(gui):
    app, c, svc, p = gui
    iid = svc.add_issuer("company-ca", "localca", {})
    tok = _csrf(c, "/settings/web-certificate")
    r = c.post("/settings/web-certificate/issue", data={"csrf": tok, "issuer": iid, "names": "acr.corp.local 10.1.1.1", "ack": "1", "key_type": "ec384", "autorenew": "1"},
               follow_redirects=False)
    assert r.status_code == 303
    for _ in range(300):
        if web_webcert.JOB["result"]:
            break
        time.sleep(0.1)
    assert web_webcert.JOB["result"]["ok"], web_webcert.JOB
    d = webcert.current(p)
    assert "ACR Lab Test CA" in d["issuer"] and "10.1.1.1" in d["sans"]
    assert webcert.autorenew_on(svc)
    t = c.get("/settings/web-certificate").text
    assert "Automatic renewal is" in t and "ON" in t


def test_import_pem_and_pfx_through_page_and_non_admin_forbidden(gui):
    app, c, svc, p = gui
    ca_k, ca_c = _ca()
    k, leaf = _leaf(ca_k, ca_c, ("acr.example.test",))
    tok = _csrf(c, "/settings/web-certificate")
    r = c.post("/settings/web-certificate/import", data={"csrf": tok}, files={"cert_file": ("c.pem", pem(leaf) + pem(ca_c)), "key_file": ("k.pem", certs.key_pem(k))})
    assert r.status_code == 200 and "Done." in r.text and webcert._leaf_sha(p.cert) == sha(leaf)
    r = c.post("/settings/web-certificate/import", data={"csrf": tok}, files={"cert_file": ("c.pem", pem(leaf) + pem(ca_c)), "key_file": ("k.pem", certs.key_pem(ec.generate_private_key(ec.SECP256R1())))})
    assert "does not belong" in r.text
    k2, leaf2 = _leaf(ca_k, ca_c, ("acr.example.test",))
    blob = pkcs12.serialize_key_and_certificates(b"w", k2, leaf2, [ca_c], serialization.BestAvailableEncryption(b"secret99"))
    r = c.post("/settings/web-certificate/import", data={"csrf": tok, "password": "secret99"}, files={"cert_file": ("w.pfx", blob)})
    assert "Done." in r.text and webcert._leaf_sha(p.cert) == sha(leaf2)
    r = c.post("/settings/web-certificate/rollback", data={"csrf": tok, "ack": "1"})
    assert "Done." in r.text and webcert._leaf_sha(p.cert) == sha(leaf)
    # not admin: an RBAC viewer is refused
    svc.set_setting("rbac", "on")
    svc.add_user("viewer1", "pw-viewer-123-x", "viewer")
    v = TestClient(app)
    assert v.post("/login", data={"username": "viewer1", "password": "pw-viewer-123-x"}, follow_redirects=False).status_code == 303
    assert v.get("/settings/web-certificate").status_code == 403
    vt = re.search(r'name="csrf" value="([^"]+)"', v.get("/").text).group(1)
    assert v.post("/settings/web-certificate/selfsign", data={"csrf": vt, "names": "x.example.test", "ack": "1"}).status_code == 403
    assert "Replace the setup certificate" not in v.get("/").text


def test_csr_and_selfsign_through_page(gui):
    app, c, svc, p = gui
    tok = _csrf(c, "/settings/web-certificate")
    r = c.post("/settings/web-certificate/csr", data={"csrf": tok, "names": "acr.example.test", "key_type": "ec384"})
    assert "BEGIN CERTIFICATE REQUEST" in r.text
    assert "Certificate request waiting" in c.get("/settings/web-certificate").text
    r = c.post("/settings/web-certificate/selfsign", data={"csrf": tok, "names": "acr2.example.test 10.0.0.3", "key_type": "rsa3072", "days": "100", "ack": "1"})
    assert "Done." in r.text
    d = webcert.current(p)
    assert d["key"] == "RSA 3072" and "10.0.0.3" in d["sans"] and d["self_signed"]


def test_dashboard_banner_shows_dismisses_and_hides(gui):
    app, c, svc, p = gui
    assert "Replace the setup certificate" not in c.get("/").text          # no source connected yet
    svc.add_issuer("company-ca", "localca", {})
    assert "Replace the setup certificate" in c.get("/").text
    tok = _csrf(c, "/")
    assert c.post("/settings/web-certificate/dismiss", data={"csrf": "bad"}).status_code == 400
    c.post("/settings/web-certificate/dismiss", data={"csrf": tok}, follow_redirects=False)
    assert "Replace the setup certificate" not in c.get("/").text
    assert svc.db.q("SELECT 1 FROM audit WHERE action='webcert.banner_dismissed'", one=True)


def test_banner_hidden_once_cert_is_not_self_signed(gui):
    app, c, svc, p = gui
    svc.add_issuer("company-ca", "localca", {})
    chain, key, *_ = _new_pair(("acr.example.test",))
    webcert.apply(svc, chain, key, actor="admin", source="import")
    assert "Replace the setup certificate" not in c.get("/").text
    assert "issued by" in c.get("/settings/web-certificate").text


def test_page_when_behind_reverse_proxy(cfg, tmp_path, monkeypatch):
    monkeypatch.delenv("ACR_TLS_CERT", raising=False)
    monkeypatch.delenv("ACR_TLS_KEY", raising=False)
    app = create_app(cfg, start_scheduler=False)
    c = _login(app, tmp_path)
    t = c.get("/settings/web-certificate").text
    assert "Managed outside ACR" in t and "reverse proxy" in t and "Replace it" not in t
    tok = _csrf(c, "/settings/web-certificate")
    assert "plain HTTP" in c.post("/settings/web-certificate/selfsign", data={"csrf": tok, "names": "a.example.test", "ack": "1"}).text
    assert "Replace the setup certificate" not in c.get("/").text


# ----------------------------------------------------------------------------------------------- CLI
def test_cli_show_selfsign_import_csr_rollback(server, cfg, capsys):
    from app import cli
    p, live, port = server
    live.attached = False

    def go(*a):
        capsys.readouterr()
        cli.main(list(a))
        out = capsys.readouterr().out
        return json.loads(out[out.index("{"):])
    show = go("web-cert", "show")
    assert show["managed_here"] and show["current"]["self_signed"]
    r = go("web-cert", "selfsign", "--name", "cli.example.test,10.2.2.2", "--key", "ec256")
    assert r["verified"] and _served(port) == r["to"]
    assert go("web-cert", "rollback")["verified"]
    out = go("web-cert", "csr", "--name", "cli.example.test", "--out", str(p.dir / "x.csr"))
    assert "csr_written" in out and (p.dir / "x.csr").read_text().startswith("-----BEGIN CERTIFICATE REQUEST")


def test_manual_install_turns_auto_renew_off(server, svc):
    p, live, port = server
    webcert.set_autorenew(svc, True, actor="admin")
    assert webcert.autorenew_on(svc)
    chain, key, s, _ = _new_pair()
    r = webcert.apply(svc, chain, key, actor="admin", source="import")
    assert r["verified"] and not webcert.autorenew_on(svc)
    assert any("Automatic renewal was turned off" in w for w in r["warnings"])
