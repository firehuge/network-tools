import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp

from app import audit, revcheck
from app.certdata import collect
from app.mailer import Mailer
from app.revcheck import RevCheck, check_cert, check_crl, check_ocsp
from tests import integ_pki as P


@pytest.fixture(autouse=True)
def _clear():
    revcheck.CRL_CACHE.clear()


@pytest.fixture
def pki():
    ca = P.CA()
    return ca, ca.leaf()


def fx(ca, leaf, **kw):
    return P.FakeFetch({P.OCSP_URL: P.responder(ca, leaf, **kw), P.CRL_URL: ca.crl()})


# ------------------------------------------------------------------ OCSP
def test_ocsp_good_with_nonce_echo(pki):
    ca, leaf = pki
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, fx(ca, leaf))
    assert (r["status"], r["method"], r["code"], r["nonce"]) == ("good", "ocsp", "ok", True) and r["next_update"]


def test_ocsp_revoked_has_reason_and_time(pki):
    ca, leaf = pki
    f = fx(ca, leaf, status=ocsp.OCSPCertStatus.REVOKED, reason=x509.ReasonFlags.key_compromise)
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, f)
    assert r["status"] == "revoked" and r["reason"] == "key_compromise" and r["revoked_at"]


def test_ocsp_unknown_status(pki):
    ca, leaf = pki
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, fx(ca, leaf, status=ocsp.OCSPCertStatus.UNKNOWN))
    assert (r["status"], r["code"]) == ("unknown", "ocsp_unknown")


def test_ocsp_responder_error_status_is_unknown(pki):
    ca, leaf = pki
    bad = ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.TRY_LATER).public_bytes(__import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).Encoding.DER)
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: bad}))
    assert (r["status"], r["code"]) == ("unknown", "ocsp_try_later")


def test_ocsp_nonce_mismatch_is_an_error(pki):
    ca, leaf = pki
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda data: ca.ocsp(leaf, nonce=b"x" * 16)}))
    assert (r["status"], r["code"]) == ("error", "nonce_mismatch")


def test_ocsp_without_nonce_echo_is_accepted_but_recorded(pki):
    ca, leaf = pki
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda data: ca.ocsp(leaf, echo_nonce=False)}))
    assert r["status"] == "good" and r["nonce"] is False and "nonce" in r["detail"]


def test_ocsp_signed_by_wrong_key_is_not_trusted(pki):
    ca, leaf = pki
    ok_, oc = P.CA("Other").delegated()
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda d: ca.ocsp(leaf, signer=ok_, responder_cert=oc)}))
    assert (r["status"], r["code"]) == ("unknown", "bad_signature")


def test_ocsp_delegated_responder_ok_and_unauthorised_delegate_refused(pki):
    ca, leaf = pki
    k, c = ca.delegated()
    ok = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda d: ca.ocsp(leaf, signer=k, resp_certs=[c], responder_cert=c)}))
    assert ok["status"] == "good"
    rogue = P.CA("Rogue CA")
    rk, rc = rogue.delegated()  # certificate issued by someone else, not by the issuer
    bad = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda d: ca.ocsp(leaf, signer=rk, resp_certs=[rc], responder_cert=rc)}))
    assert (bad["status"], bad["code"]) == ("unknown", "bad_signature")


def test_ocsp_expired_and_future_responses_are_stale(pki):
    ca, leaf = pki
    t = P.NOW()
    old = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda d: ca.ocsp(leaf, this_update=t - dt.timedelta(days=3), next_update=t - dt.timedelta(days=1))}))
    fut = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda d: ca.ocsp(leaf, this_update=t + dt.timedelta(days=1), next_update=t + dt.timedelta(days=2))}))
    assert old["code"] == "stale" and fut["code"] == "stale" and old["status"] == fut["status"] == "unknown"


def test_ocsp_response_for_another_certificate_is_refused(pki):
    ca, leaf = pki
    other = ca.leaf(serial=999)
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: lambda d: ca.ocsp(leaf, wrong_serial_cert=other)}))
    assert (r["status"], r["code"]) == ("unknown", "wrong_certificate")


def test_ocsp_unreachable(pki):
    ca, leaf = pki
    r = check_ocsp(leaf, ca.cert, P.OCSP_URL, P.FakeFetch({P.OCSP_URL: OSError("connection refused")}))
    assert (r["status"], r["code"]) == ("error", "unreachable")


# ------------------------------------------------------------------ CRL
def test_crl_good_and_revoked_with_reason(pki):
    ca, leaf = pki
    assert check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl()}))["status"] == "good"
    revcheck.CRL_CACHE.clear()
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl([4242], reason=x509.ReasonFlags.superseded)}))
    assert r["status"] == "revoked" and r["reason"] == "superseded" and r["revoked_at"]


def test_crl_signature_issuer_and_staleness_are_enforced(pki):
    ca, leaf = pki
    other = ec.generate_private_key(ec.SECP256R1())
    assert check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl(key=other)}))["code"] == "bad_signature"
    revcheck.CRL_CACHE.clear()
    t = P.NOW()
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl(last=t - dt.timedelta(days=3), nxt=t - dt.timedelta(days=1))}))
    assert (r["status"], r["code"]) == ("unknown", "stale")
    revcheck.CRL_CACHE.clear()
    assert check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl()}), at=t)["status"] == "good"
    assert check_crl(leaf, P.CA("Different Issuer").cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl()}))["code"] == "wrong_certificate"


def test_crl_cache_honours_next_update(pki):
    ca, leaf = pki
    f = P.FakeFetch({P.CRL_URL: ca.crl()})
    t = P.NOW()
    for _ in range(3):
        check_crl(leaf, ca.cert, P.CRL_URL, f, at=t)
    assert f.calls.count(P.CRL_URL) == 1                        # cached until nextUpdate
    check_crl(leaf, ca.cert, P.CRL_URL, f, at=t + dt.timedelta(hours=13))  # past the 12 h cap: fetched again
    assert f.calls.count(P.CRL_URL) == 2


def test_crl_short_next_update_is_refetched():
    ca = P.CA()
    leaf = ca.leaf()
    t = P.NOW()
    f = P.FakeFetch({P.CRL_URL: ca.crl(nxt=t + dt.timedelta(minutes=30))})
    check_crl(leaf, ca.cert, P.CRL_URL, f, at=t)
    check_crl(leaf, ca.cert, P.CRL_URL, f, at=t + dt.timedelta(minutes=10))
    assert f.calls.count(P.CRL_URL) == 1
    f.routes[P.CRL_URL] = ca.crl([4242], nxt=t + dt.timedelta(days=1))
    assert check_crl(leaf, ca.cert, P.CRL_URL, f, at=t + dt.timedelta(minutes=40))["status"] == "revoked"


# ------------------------------------------------------------------ one certificate: OCSP, fallback, overrides, none
def test_ocsp_answer_wins_and_crl_is_the_fallback(pki):
    ca, leaf = pki
    f = fx(ca, leaf)
    assert check_cert(leaf, [ca.cert], f)["method"] == "ocsp" and P.CRL_URL not in f.calls
    f2 = P.FakeFetch({P.OCSP_URL: OSError("down"), P.CRL_URL: ca.crl([4242])})
    r = check_cert(leaf, [ca.cert], f2)
    assert r["status"] == "revoked" and r["method"] == "crl" and "OCSP gave no answer" in r["detail"]


def test_crl_only_certificate_like_lets_encrypt():
    ca = P.CA()
    leaf = ca.leaf(ocsp_url=None)
    r = check_cert(leaf, [ca.cert], P.FakeFetch({P.CRL_URL: ca.crl()}))
    assert (r["status"], r["method"]) == ("good", "crl")


def test_no_endpoint_and_short_lived_are_explained():
    ca = P.CA()
    r = check_cert(ca.leaf(ocsp_url=None, crl_url=None, days=6), [ca.cert], P.FakeFetch({}))
    assert (r["status"], r["code"]) == ("unknown", "no_endpoint") and "short-lived" in r["detail"]
    assert "no OCSP URL" in check_cert(ca.leaf(ocsp_url=None, crl_url=None, days=90), [ca.cert], P.FakeFetch({}))["detail"]


def test_missing_issuer_and_override_urls(pki):
    ca, leaf = pki
    assert check_cert(leaf, [], P.FakeFetch({}))["code"] == "issuer_missing"
    f = P.FakeFetch({"http://override.test/ocsp": P.responder(ca, leaf, status=ocsp.OCSPCertStatus.REVOKED, reason=x509.ReasonFlags.unspecified)})
    r = check_cert(leaf, [ca.cert], f, {"ocsp_url": "http://override.test/ocsp"})
    assert r["status"] == "revoked" and f.calls == ["http://override.test/ocsp"]


def test_url_guard_blocks_metadata_range_and_non_http():
    assert revcheck.url_ok("http://169.254.169.254/latest") and revcheck.url_ok("ftp://x.test/a")
    assert revcheck.url_ok("http://192.0.2.190/certsrv") is None


def test_proxy_is_used_for_fetching(monkeypatch):
    seen = {}
    real = revcheck.httpx.Client
    monkeypatch.setattr(revcheck.httpx, "Client", lambda **kw: (seen.update(kw), real())[1])
    revcheck.Fetcher("http://proxy.test:3128")
    assert seen["proxy"] == "http://proxy.test:3128"


# ------------------------------------------------------------------ managed certificates in the database
def _managed(svc, ca_serial_revoked=False, days=30):
    """A localca-issued cert checked through a per-issuer CRL override signed with the real lab CA key."""
    svc.add_issuer("lab", "localca", {"days": days})
    cid = svc.add_cert("web", "lab", "web.example.test")
    svc.add_device("sim1", "simulated", "sim1")
    tid = svc.add_target("web", "sim1", {"type": "service", "name": "https"}, dry_run=False)
    vid = svc.issue(cid)
    svc.deploy(tid)
    v = svc.db.q("SELECT * FROM cert_versions WHERE id=?", (vid,), one=True)
    sec = svc.vault.open_json(svc.db.q("SELECT secret_enc FROM issuers WHERE name='lab'", one=True)["secret_enc"])
    from cryptography.hazmat.primitives import serialization as S
    ca = P.CA()
    ca.key = S.load_pem_private_key(sec["ca_key"].encode(), None)
    ca.cert = x509.load_pem_x509_certificate(sec["ca_cert"].encode())
    ca.name = ca.cert.subject
    serial = int(v["serial"], 16) if all(c in "0123456789abcdef" for c in v["serial"]) else None
    return cid, tid, vid, ca, serial


def _enable(svc, **kw):
    rc = RevCheck(svc)
    rc.set_config("tester", enabled=True, **kw)
    rc.set_override("tester", "lab", crl_url=P.CRL_URL)
    return rc


def test_managed_check_stores_result_shows_in_certdata_and_audits(svc):
    cid, tid, vid, ca, serial = _managed(svc)
    rc = _enable(svc)
    out = rc.check_managed("tester", P.FakeFetch({P.CRL_URL: ca.crl()}))
    assert out[0]["status"] == "good"
    row = collect(svc.db)[0]
    assert row["revocation_status"] == "good" and row["revocation_method"] == "crl"
    out = rc.check_managed("tester", P.FakeFetch({P.CRL_URL: ca.crl([serial], reason=x509.ReasonFlags.key_compromise)}), at=P.NOW() + dt.timedelta(hours=13))
    assert out[0]["status"] == "revoked"
    row = collect(svc.db)[0]
    assert row["revocation_status"] == "revoked" and row["revocation_reason"] == "key_compromise" and row["revoked_at"]
    acts = [(a["action"], json.loads(a["detail"])) for a in svc.db.q("SELECT action, detail FROM audit WHERE action='revocation.status' ORDER BY id")]
    assert [d["to"] for _, d in acts] == ["good", "revoked"] and acts[1][1]["reason"] == "key_compromise"
    assert audit.verify(svc.db)["ok"]


def test_run_summary_audited_and_due_interval(svc):
    cid, tid, vid, ca, serial = _managed(svc)
    rc = _enable(svc, interval_hours=6)
    assert rc.due()
    res = rc.run("tester", P.FakeFetch({P.CRL_URL: ca.crl()}))
    assert res["counts"]["good"] == 1 and not rc.due()
    assert svc.db.q("SELECT 1 FROM audit WHERE action='revocation.run'", one=True)
    assert not RevCheck(svc).set_config("t", enabled=False) ["enabled"] and not RevCheck(svc).due()


def test_alert_email_once_on_revoked_and_on_unknown_but_not_no_endpoint(svc, monkeypatch):
    sent = []
    from app import mailer
    monkeypatch.setattr(mailer, "SENDER", lambda r, pw, msg, rcpts: sent.append((msg["Subject"], list(rcpts), msg.get_content())))
    Mailer(svc).save("t", host="smtp.test", from_addr="acr@example.test", recipients="ops@example.test")
    cid, tid, vid, ca, serial = _managed(svc)
    rc = _enable(svc, alert=True)
    rc.check_managed("t", P.FakeFetch({P.CRL_URL: ca.crl([serial])}))
    rc.check_managed("t", P.FakeFetch({P.CRL_URL: ca.crl([serial])}))  # same state: no second mail
    assert len(sent) == 1 and "revoked" in sent[0][0] and sent[0][1] == ["ops@example.test"]
    assert "ACR ALERT" in sent[0][0] and "BEGIN" not in sent[0][2]
    # unknown (stale CRL) alerts too; "no endpoint" does not
    svc.db.ex("DELETE FROM revocation_status")
    revcheck.CRL_CACHE.clear()
    t = P.NOW()
    rc.check_managed("t", P.FakeFetch({P.CRL_URL: ca.crl(last=t - dt.timedelta(days=3), nxt=t - dt.timedelta(days=1))}))
    assert len(sent) == 2 and "unknown" in sent[1][0]
    svc.db.ex("DELETE FROM revocation_status")
    RevCheck(svc).set_override("t", "lab")  # remove override: localca certs carry no AIA/CDP
    rc.check_managed("t", P.FakeFetch({}))
    assert len(sent) == 2 and svc.db.q("SELECT code FROM revocation_status", one=True)["code"] == "no_endpoint"


def test_auto_renew_is_off_by_default_and_works_once_when_on(svc):
    cid, tid, vid, ca, serial = _managed(svc)
    rc = _enable(svc)
    rc.check_managed("t", P.FakeFetch({P.CRL_URL: ca.crl([serial])}))
    assert svc.latest_version(cid)["id"] == vid  # off: nothing re-issued
    svc.db.ex("DELETE FROM revocation_status")
    rc.set_config("t", auto_renew=True)
    rc.check_managed("t", P.FakeFetch({P.CRL_URL: ca.crl([serial])}), at=P.NOW() + dt.timedelta(hours=13))
    newv = svc.latest_version(cid)
    assert newv["id"] != vid
    t = svc.db.q("SELECT * FROM targets WHERE id=?", (tid,), one=True)
    assert t["deployed_version"] == newv["id"]                    # redeployed
    rc.check_managed("t", P.FakeFetch({P.CRL_URL: ca.crl([serial])}), at=P.NOW() + dt.timedelta(hours=26))
    assert svc.latest_version(cid)["id"] == newv["id"]            # the old version does not trigger another renewal
    acts = [r["action"] for r in svc.db.q("SELECT action FROM audit WHERE action LIKE 'revocation.auto_renew%'")]
    assert acts == ["revocation.auto_renew"]


def test_served_endpoint_check(svc):
    """Checks the certificate a live TLS listener really presents (local test server)."""
    import ssl
    import socket
    import tempfile
    import threading
    from cryptography.hazmat.primitives import serialization as S
    ca = P.CA()
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(P.name("served.test")).issuer_name(ca.name).public_key(leaf_key.public_key()).serial_number(555)
            .not_valid_before(P.NOW() - dt.timedelta(hours=1)).not_valid_after(P.NOW() + dt.timedelta(days=30))
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(P.CRL_URL)], None, None, None)]), False)
            .sign(ca.key, __import__("cryptography.hazmat.primitives.hashes", fromlist=["x"]).SHA256()))
    with tempfile.TemporaryDirectory() as d:
        open(f"{d}/c.pem", "w").write(P.pem(leaf) + P.pem(ca.cert))
        open(f"{d}/k.pem", "wb").write(leaf_key.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        stop = []

        def serve():
            srv.settimeout(0.2)
            while not stop:
                try:
                    c, _ = srv.accept()
                except OSError:
                    continue
                try:
                    ctx.wrap_socket(c, server_side=True).close()
                except Exception:
                    pass
        th = threading.Thread(target=serve, daemon=True)
        th.start()
        try:
            svc.add_issuer("lab", "localca", {})
            svc.add_cert("web", "lab", "web.example.test")
            svc.add_device("fw1", "simulated", "127.0.0.1")
            svc.add_target("web", "fw1", {"type": "service", "name": "https", "verify_port": port}, dry_run=False)
            rc = RevCheck(svc)
            rc.set_config("t", check_endpoints=True)
            out = rc.check_endpoints("t", P.FakeFetch({P.CRL_URL: ca.crl([555])}))
        finally:
            stop.append(1)
            th.join(2)
            srv.close()
    assert out[0]["status"] == "revoked" and "did not issue" in out[0]["detail"]
    row = svc.db.q("SELECT * FROM revocation_status WHERE source='endpoint'", one=True)
    assert row["status"] == "revoked" and row["device"] == "fw1"


def test_settings_validation(svc):
    rc = RevCheck(svc)
    with pytest.raises(ValueError):
        rc.set_config("t", proxy="http://user:secret@proxy.test:3128")
    with pytest.raises(ValueError):
        rc.set_config("t", interval_hours=0)
    with pytest.raises(ValueError):
        rc.set_override("t", "nope", crl_url="http://x.test/a.crl")
    assert rc.set_config("t", proxy="http://proxy.test:3128", interval_hours=12)["proxy"] == "http://proxy.test:3128"


# ------------------------------------------------------------------ delta CRLs (AD CS publishes a weekly base + a daily delta)
def test_delta_crl_revocation_newer_than_the_base_is_seen(pki):
    ca, leaf = pki
    routes = {P.CRL_URL: ca.crl(number=10, freshest=P.DELTA_URL), P.DELTA_URL: ca.crl([4242], number=11, delta_of=10, reason=x509.ReasonFlags.key_compromise)}
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch(routes))
    assert (r["status"], r["reason"]) == ("revoked", "key_compromise") and "delta" in r["detail"]


def test_delta_crl_not_listing_the_cert_keeps_good(pki):
    ca, leaf = pki
    routes = {P.CRL_URL: ca.crl(number=10, freshest=P.DELTA_URL), P.DELTA_URL: ca.crl([999], number=11, delta_of=10)}
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch(routes))
    assert (r["status"], r["code"]) == ("good", "ok") and "+ delta" in r["detail"]


def test_missing_or_invalid_delta_is_flagged_not_hidden(pki):
    ca, leaf = pki
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl(number=10, freshest=P.DELTA_URL)}))
    assert (r["status"], r["code"]) == ("good", "ok_base_only") and "not visible" in r["detail"]
    revcheck.CRL_CACHE.clear()
    other = ec.generate_private_key(ec.SECP256R1())
    forged = ca.crl([4242], number=11, delta_of=10, key=other)               # revoked entry, but signed by the wrong key: ignored
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl(number=10, freshest=P.DELTA_URL), P.DELTA_URL: forged}))
    assert r["code"] == "ok_base_only" and "signature" in r["detail"]
    revcheck.CRL_CACHE.clear()
    newer = ca.crl([4242], number=13, delta_of=12)                            # delta built on a newer base than ours: not applied
    r = check_crl(leaf, ca.cert, P.CRL_URL, P.FakeFetch({P.CRL_URL: ca.crl(number=10, freshest=P.DELTA_URL), P.DELTA_URL: newer}))
    assert r["code"] == "ok_base_only"


def test_ldap_issuer_url_is_not_fetched(pki):
    ca, leaf = pki
    f = P.FakeFetch({})
    assert revcheck.find_issuer(leaf, [], f, ["ldap:///CN=x,DC=y"]) is None and f.calls == []
