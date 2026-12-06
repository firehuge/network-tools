"""Central revocation checking, run from the ACR server so it works even when the device itself cannot reach the CA.

For every managed certificate (newest version, plus any older version still deployed), and optionally the certificate each
binding's device actually serves (bindings with verify_port / verify_endpoints), ACR checks:

  1. OCSP, from the AIA extension (or the per-issuer override URL). The request carries a nonce. The response is trusted only if
     it is a successful response for exactly this certificate (serial, issuer name hash, issuer key hash), the signature verifies
     against the issuer or a delegated responder certificate (issued by that issuer, id-kp-OCSPSigning, valid now), thisUpdate is
     not in the future and nextUpdate has not passed, and the nonce matches when the responder echoes it.
  2. CRL, if OCSP gave no answer (Let's Encrypt ended OCSP in 2025 and is CRL-only), from the CRL distribution points (or the
     override URL). The CRL signature is verified against the issuer, its issuer name must match, thisUpdate/nextUpdate are
     enforced, and it is cached in memory until nextUpdate (capped at 12 h so a new revocation is never hidden for long).
     Only HTTP(S) distribution points can be fetched; ldap:// is skipped. Delta CRLs and indirect CRLs are not used.

Results: good | revoked (with reason and time) | unknown | error, each with a `code` saying why:
  no_endpoint (certificate has no OCSP/CRL URL: normal for short-lived certificates), issuer_missing, unreachable, bad_signature,
  stale, nonce_mismatch, wrong_certificate, ocsp_<responder status>, ...

Outbound requests go through the optional HTTP proxy, time out, are size-capped and never target link-local/metadata addresses.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, ExtensionOID

from . import audit, integ_db
from .util import now, now_iso, parse_iso

SKEW = timedelta(minutes=5)
CRL_CACHE_CAP = timedelta(hours=12)
MAX_BYTES = 64 * 1024 * 1024
CRL_CACHE: dict[str, dict] = {}
_LOCK = threading.Lock()
_FETCH_TYPES = {"ocsp": "application/ocsp-request"}


def _res(status, code="", method="", url="", detail="", reason="", revoked_at=None, this_update=None, next_update=None, nonce=None) -> dict:
    return {"status": status, "code": code, "method": method, "url": url, "detail": detail[:300], "reason": reason, "revoked_at": revoked_at,
            "this_update": this_update, "next_update": next_update, "nonce": nonce}


def _utc(d) -> datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _iso(d) -> str | None:
    d = _utc(d)
    return d.isoformat(timespec="seconds") if d else None


# ------------------------------------------------------------------------------------------------ fetching
def url_ok(url: str) -> str | None:
    """None if fine, else why not. OCSP/CRL URLs are plain HTTP by design, so only the scheme and 'never the metadata/link-local range' are enforced."""
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return "only http(s) URLs can be fetched"
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 80, proto=socket.IPPROTO_TCP)
    except OSError:
        return None  # name does not resolve here (a proxy may resolve it): let the fetch report it
    for i in infos:
        ip = ipaddress.ip_address(i[4][0].split("%")[0])
        if ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return f"{u.hostname} resolves to a link-local or unspecified address"
    return None


class Fetcher:
    def __init__(self, proxy: str = "", timeout: float = 15.0):
        kw = {"proxy": proxy} if proxy else {}
        self.client = httpx.Client(timeout=timeout, follow_redirects=False, headers={"User-Agent": "ACR-revocation/1"}, **kw)

    def _do(self, method, url, **kw) -> bytes:
        for _ in range(4):
            bad = url_ok(url)
            if bad:
                raise OSError(bad)
            with self.client.stream(method, url, **kw) as r:
                if r.is_redirect and r.headers.get("location"):
                    url = str(r.url.join(r.headers["location"]))
                    continue
                r.raise_for_status()
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > MAX_BYTES:
                        raise OSError("response too large")
                return bytes(buf)
        raise OSError("too many redirects")

    def get(self, url):
        return self._do("GET", url)

    def post(self, url, data, ctype):
        return self._do("POST", url, content=data, headers={"Content-Type": ctype})

    def close(self):
        self.client.close()


# ------------------------------------------------------------------------------------------------ certificate helpers
def endpoints(cert: x509.Certificate) -> dict:
    ocsp_u, crl_u, ca_u = [], [], []
    try:
        for d in cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value:
            if isinstance(d.access_location, x509.UniformResourceIdentifier):
                if d.access_method == AuthorityInformationAccessOID.OCSP:
                    ocsp_u.append(d.access_location.value)
                elif d.access_method == AuthorityInformationAccessOID.CA_ISSUERS:
                    ca_u.append(d.access_location.value)
    except x509.ExtensionNotFound:
        pass
    skipped = []
    try:
        for dp in cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value:
            if dp.crl_issuer:
                skipped.append("indirect CRL")
                continue
            for n in dp.full_name or []:
                if isinstance(n, x509.UniformResourceIdentifier):
                    (crl_u if n.value.lower().startswith(("http://", "https://")) else skipped).append(n.value)
    except x509.ExtensionNotFound:
        pass
    return {"ocsp": ocsp_u, "crl": crl_u, "ca_issuers": ca_u, "skipped": skipped}


def find_issuer(cert, chain: list[x509.Certificate], fetch=None, ca_urls=()) -> x509.Certificate | None:
    for c in chain:
        if c.subject == cert.issuer:
            try:
                cert.verify_directly_issued_by(c)
                return c
            except Exception:
                continue
    for u in [x for x in ca_urls if x.lower().startswith(("http://", "https://"))][:2]:  # AIA caIssuers (DER or PEM); ldap:// is skipped
        if not fetch:
            break
        try:
            raw = fetch.get(u)
            c = x509.load_pem_x509_certificate(raw) if raw.lstrip().startswith(b"-----") else x509.load_der_x509_certificate(raw)
            cert.verify_directly_issued_by(c)
            return c
        except Exception:
            continue
    return None


def _verify_sig(pub, signature: bytes, data: bytes, hash_alg, params=None) -> bool:
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(signature, data, params if isinstance(params, padding.AsymmetricPadding) else padding.PKCS1v15(), hash_alg)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(signature, data, ec.ECDSA(hash_alg))
        elif isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(signature, data)
        else:
            return False
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _key_hash(issuer: x509.Certificate, alg) -> bytes:
    """OCSP issuerKeyHash covers the contents of the subjectPublicKey BIT STRING, not the whole SubjectPublicKeyInfo."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    k = issuer.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        raw = k.public_bytes(Encoding.DER, PublicFormat.PKCS1)
    elif isinstance(k, ec.EllipticCurvePublicKey):
        raw = k.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    else:
        raw = k.public_bytes(Encoding.Raw, PublicFormat.Raw)
    h = hashes.Hash(alg)
    h.update(raw)
    return h.finalize()


def _name_hash(issuer: x509.Certificate, alg) -> bytes:
    h = hashes.Hash(alg)
    h.update(issuer.subject.public_bytes())
    return h.finalize()


# ------------------------------------------------------------------------------------------------ OCSP
def check_ocsp(cert, issuer, url, fetch, at: datetime | None = None, use_nonce: bool = True) -> dict:
    at = at or now()
    nonce = os.urandom(16) if use_nonce else None
    b = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1())
    if nonce:
        b = b.add_extension(x509.OCSPNonce(nonce), critical=False)
    try:
        raw = fetch.post(url, b.build().public_bytes(serialization.Encoding.DER), _FETCH_TYPES["ocsp"])
    except Exception as e:
        return _res("error", "unreachable", "ocsp", url, f"{type(e).__name__}: {str(e)[:120]}")
    try:
        resp = ocsp.load_der_ocsp_response(raw)
    except Exception:
        return _res("error", "bad_response", "ocsp", url, "responder did not return a valid OCSP response")
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return _res("unknown", f"ocsp_{resp.response_status.name.lower()}", "ocsp", url, f"responder answered {resp.response_status.name}")
    # 1. signature: the issuer itself, or a delegated responder certificate issued by it
    keys = [issuer]
    for rc in resp.certificates:
        try:
            rc.verify_directly_issued_by(issuer)
            eku = rc.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            nb, na = _utc(rc.not_valid_before_utc), _utc(rc.not_valid_after_utc)
            if ExtendedKeyUsageOID.OCSP_SIGNING in eku and nb - SKEW <= at <= na + SKEW:
                keys.append(rc)
        except Exception:
            continue
    try:
        params = resp.signature_algorithm_parameters  # type: ignore[attr-defined]
    except Exception:
        params = None
    if not any(_verify_sig(k.public_key(), resp.signature, resp.tbs_response_bytes, resp.signature_hash_algorithm, params) for k in keys):
        return _res("unknown", "bad_signature", "ocsp", url, "OCSP response signature does not verify against the issuer or a valid delegated responder")
    # 2. it must be about this certificate
    ha = resp.hash_algorithm
    if resp.serial_number != cert.serial_number or resp.issuer_key_hash != _key_hash(issuer, ha) or resp.issuer_name_hash != _name_hash(issuer, ha):
        return _res("unknown", "wrong_certificate", "ocsp", url, "OCSP response is for a different certificate")
    # 3. freshness
    tu, nu = _utc(resp.this_update_utc), _utc(resp.next_update_utc)
    if tu and tu > at + SKEW:
        return _res("unknown", "stale", "ocsp", url, f"OCSP thisUpdate {tu.isoformat()} is in the future")
    if nu and nu < at - SKEW:
        return _res("unknown", "stale", "ocsp", url, f"OCSP response expired at {nu.isoformat()}")
    # 4. nonce (many CDN-cached responders do not echo it: accepted, but recorded)
    echoed = None
    if nonce:
        try:
            got = resp.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
            if got != nonce:
                return _res("error", "nonce_mismatch", "ocsp", url, "OCSP nonce does not match the request (possible replay)")
            echoed = True
        except x509.ExtensionNotFound:
            echoed = False
    st = resp.certificate_status
    common = dict(method="ocsp", url=url, this_update=_iso(tu), next_update=_iso(nu), nonce=echoed)
    if st == ocsp.OCSPCertStatus.REVOKED:
        rr = resp.revocation_reason
        return _res("revoked", "revoked", reason=rr.name if rr else "unspecified", revoked_at=_iso(resp.revocation_time_utc),
                    detail=f"revoked {_iso(resp.revocation_time_utc)} ({rr.name if rr else 'unspecified'})", **common)
    if st == ocsp.OCSPCertStatus.GOOD:
        return _res("good", "ok", detail="OCSP: good" + ("" if echoed in (None, True) else " (responder does not echo the nonce)"), **common)
    return _res("unknown", "ocsp_unknown", detail="responder does not know this certificate", **common)


# ------------------------------------------------------------------------------------------------ CRL
def _load_crl(url, fetch, at) -> dict:
    with _LOCK:
        hit = CRL_CACHE.get(url)
    if hit and hit["expires"] > at:
        return hit
    raw = fetch.get(url)
    crl = x509.load_pem_x509_crl(raw) if raw.lstrip().startswith(b"-----") else x509.load_der_x509_crl(raw)
    nu = _utc(crl.next_update_utc)
    expires = min(nu or at + timedelta(hours=1), at + CRL_CACHE_CAP)
    hit = {"crl": crl, "expires": expires, "fetched": at, "verified_for": set()}
    with _LOCK:
        if len(CRL_CACHE) >= 32:
            CRL_CACHE.pop(next(iter(CRL_CACHE)))
        CRL_CACHE[url] = hit
    return hit


def check_crl(cert, issuer, url, fetch, at: datetime | None = None) -> dict:
    at = at or now()
    if not url.lower().startswith(("http://", "https://")):
        return _res("error", "not_checkable", "crl", url, "only HTTP(S) CRL distribution points can be fetched")
    try:
        hit = _load_crl(url, fetch, at)
    except Exception as e:
        return _res("error", "unreachable", "crl", url, f"{type(e).__name__}: {str(e)[:120]}")
    crl = hit["crl"]
    if crl.issuer != issuer.subject:
        return _res("unknown", "wrong_certificate", "crl", url, "CRL issuer does not match the certificate's issuer")
    if not crl.is_signature_valid(issuer.public_key()):
        with _LOCK:
            CRL_CACHE.pop(url, None)
        return _res("unknown", "bad_signature", "crl", url, "CRL signature does not verify against the issuer")
    tu, nu = _utc(crl.last_update_utc), _utc(crl.next_update_utc)
    if tu and tu > at + SKEW:
        return _res("unknown", "stale", "crl", url, f"CRL thisUpdate {tu.isoformat()} is in the future")
    if nu and nu < at - SKEW:
        with _LOCK:
            CRL_CACHE.pop(url, None)
        return _res("unknown", "stale", "crl", url, f"CRL expired at {nu.isoformat()} (nextUpdate passed)")
    common = dict(method="crl", url=url, this_update=_iso(tu), next_update=_iso(nu))
    base = _crl_entry(crl, cert, common)
    return _apply_delta(cert, issuer, crl, base, fetch, at)


def _crl_entry(crl, cert, common) -> dict:
    rc = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
    if rc is not None:
        try:
            reason = rc.extensions.get_extension_for_class(x509.CRLReason).value.reason
        except x509.ExtensionNotFound:
            reason = None
        if reason is not None and reason == x509.ReasonFlags.remove_from_crl:
            return _res("good", "ok", detail="CRL: removed from CRL", **common)
        r = reason.name if reason else "unspecified"
        return _res("revoked", "revoked", reason=r, revoked_at=_iso(rc.revocation_date_utc), detail=f"revoked {_iso(rc.revocation_date_utc)} ({r})", **common)
    nu = common.get("next_update")
    return _res("good", "ok", detail=f"CRL: not listed (next update {nu or 'unspecified'})", **common)


def _delta_urls(crl, cert) -> list[str]:
    out = []
    for holder in (crl, cert):
        try:
            for dp in holder.extensions.get_extension_for_class(x509.FreshestCRL).value:
                for n in dp.full_name or []:
                    if isinstance(n, x509.UniformResourceIdentifier) and n.value.lower().startswith(("http://", "https://")) and n.value not in out:
                        out.append(n.value)
        except x509.ExtensionNotFound:
            continue
    return out[:2]


def _crl_number(crl):
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return None


def _apply_delta(cert, issuer, base_crl, base: dict, fetch, at) -> dict:
    """Delta CRLs (RFC 5280 5.2.4, used by AD CS: weekly base + daily delta): revocations since the base CRL only appear in the delta.
    A base CRL that advertises a delta must be combined with it; if the delta cannot be fetched or verified the answer is the base result with
    code ok_base_only (status unchanged), so the cert page and reports say the result may be a few hours old."""
    urls = _delta_urls(base_crl, cert)
    if not urls or base["status"] == "revoked":
        return base
    why = []
    for u in urls:
        try:
            d = _load_crl(u, fetch, at)["crl"]
            if d.issuer != issuer.subject or not d.is_signature_valid(issuer.public_key()):
                why.append("delta CRL signature/issuer did not verify")
                continue
            nu = _utc(d.next_update_utc)
            if nu and nu < at - SKEW:
                with _LOCK:
                    CRL_CACHE.pop(u, None)
                why.append(f"delta CRL expired at {nu.isoformat()}")
                continue
            try:
                ind = d.extensions.get_extension_for_class(x509.DeltaCRLIndicator).value.crl_number
            except x509.ExtensionNotFound:
                why.append("not a delta CRL")
                continue
            bn = _crl_number(base_crl)
            if bn is not None and ind > bn:
                why.append("delta CRL is based on a newer base CRL than the one cached")
                with _LOCK:
                    CRL_CACHE.pop(base["url"], None)
                continue
            rc = d.get_revoked_certificate_by_serial_number(cert.serial_number)
            tag = f" + delta (next update {_iso(nu) or 'unspecified'})"
            if rc is not None:
                try:
                    reason = rc.extensions.get_extension_for_class(x509.CRLReason).value.reason
                except x509.ExtensionNotFound:
                    reason = None
                if reason == x509.ReasonFlags.remove_from_crl:
                    return {**base, "detail": base["detail"] + tag}
                r = reason.name if reason else "unspecified"
                return {**base, "status": "revoked", "code": "revoked", "reason": r, "revoked_at": _iso(rc.revocation_date_utc), "detail": f"revoked {_iso(rc.revocation_date_utc)} ({r}) per delta CRL"}
            return {**base, "detail": base["detail"] + tag, "next_update": min(filter(None, [base.get("next_update"), _iso(nu)]), default=None)}
        except Exception as e:
            why.append(f"{type(e).__name__}: {str(e)[:80]}")
    return {**base, "code": "ok_base_only", "detail": (base["detail"] + f"; delta CRL not applied ({'; '.join(why)[:120]}): revocations newer than the base CRL are not visible")[:300]}


# ------------------------------------------------------------------------------------------------ one certificate
def check_cert(cert, chain, fetch, override: dict | None = None, at: datetime | None = None) -> dict:
    at = at or now()
    ov = override or {}
    ep = endpoints(cert)
    ocsp_urls = [ov["ocsp_url"]] if ov.get("ocsp_url") else ep["ocsp"]
    crl_urls = [ov["crl_url"]] if ov.get("crl_url") else ep["crl"]
    if not ocsp_urls and not crl_urls:
        life = _utc(cert.not_valid_after_utc) - _utc(cert.not_valid_before_utc)
        why = ("short-lived certificate (no revocation endpoint by design)" if life <= timedelta(days=10) else "certificate has no OCSP URL or CRL distribution point")
        if ep["skipped"]:
            why += f"; skipped non-HTTP endpoints: {', '.join(ep['skipped'])[:100]}"
        return _res("unknown", "no_endpoint", "none", "", why)
    issuer = find_issuer(cert, chain, fetch, ep["ca_issuers"])
    if issuer is None:
        return _res("unknown", "issuer_missing", "none", "", "issuer certificate not found in the chain or at the AIA caIssuers URL")
    tried = []
    for u in ocsp_urls[:2]:
        r = check_ocsp(cert, issuer, u, fetch, at)
        if r["status"] in ("good", "revoked"):
            return r
        tried.append(r)
    for u in crl_urls[:3]:
        r = check_crl(cert, issuer, u, fetch, at)
        if r["status"] in ("good", "revoked"):
            if tried:
                r["detail"] = f"{r['detail']} (OCSP gave no answer: {tried[-1]['code']})"[:300]
            return r
        tried.append(r)
    pick = next((t for t in tried if t["status"] == "unknown"), tried[-1])
    return {**pick, "detail": "; ".join(f"{t['method']}: {t['detail']}" for t in tried)[:300]}


# ------------------------------------------------------------------------------------------------ orchestration
DEFAULTS = {"revcheck.enabled": "off", "revcheck.interval_hours": "24", "revcheck.proxy": "", "revcheck.endpoints": "off", "revcheck.overrides": "{}",
            "revcheck.alert": "off", "revcheck.alert_recipients": "", "revcheck.auto_renew": "off"}


def served_chain(host: str, port: int, sni: str | None = None, timeout: float = 10.0) -> tuple[x509.Certificate, list[x509.Certificate]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as s:
        with ctx.wrap_socket(s, server_hostname=sni or host) as t:
            leaf = x509.load_der_x509_certificate(t.getpeercert(binary_form=True))
            chain = []
            try:
                chain = [x509.load_der_x509_certificate(d) for d in t.get_unverified_chain()]  # Python 3.13+
            except Exception:
                chain = []
    return leaf, chain


class RevCheck:
    def __init__(self, svc):
        self.svc, self.db = svc, svc.db
        integ_db.ensure(self.db)

    # ---- settings (settings_kv; every change audited by Service.set_setting)
    def config(self) -> dict:
        g = lambda k: self.svc.setting(k, DEFAULTS[k])
        try:
            ov = json.loads(g("revcheck.overrides") or "{}")
        except ValueError:
            ov = {}
        last = self.db.q("SELECT max(checked) t FROM revocation_status", one=True)
        return {"enabled": g("revcheck.enabled") == "on", "interval_hours": int(g("revcheck.interval_hours") or 24), "proxy": g("revcheck.proxy"),
                "check_endpoints": g("revcheck.endpoints") == "on", "overrides": ov, "alert": g("revcheck.alert") == "on",
                "alert_recipients": [x for x in g("revcheck.alert_recipients").split(",") if x], "auto_renew": g("revcheck.auto_renew") == "on",
                "last_check": last["t"] if last else None}

    def set_config(self, actor: str, enabled=None, interval_hours=None, proxy=None, check_endpoints=None, alert=None, alert_recipients=None, auto_renew=None) -> dict:
        s = self.svc
        if interval_hours is not None:
            h = int(interval_hours)
            if not 1 <= h <= 24 * 30:
                raise ValueError("interval must be 1 hour to 30 days")
            s.set_setting("revcheck.interval_hours", str(h), actor)
        if proxy is not None:
            p = proxy.strip()
            if p:
                u = urlparse(p)
                if u.scheme not in ("http", "https") or not u.hostname:
                    raise ValueError("proxy must look like http://proxy.example.com:3128")
                if u.username or u.password:
                    raise ValueError("put no credentials in the proxy URL (use an address-allowlisted proxy): a URL with a password would be stored in clear")
            s.set_setting("revcheck.proxy", p, actor)
        if alert_recipients is not None:
            from .mailer import clean_list
            s.set_setting("revcheck.alert_recipients", ",".join(clean_list(alert_recipients)), actor)
        for key, v in (("enabled", enabled), ("endpoints", check_endpoints), ("alert", alert), ("auto_renew", auto_renew)):
            if v is not None:
                s.set_setting(f"revcheck.{key}", "on" if v else "off", actor)
        return self.config()

    def set_override(self, actor: str, issuer: str, ocsp_url: str = "", crl_url: str = "") -> dict:
        if not self.db.q("SELECT 1 FROM issuers WHERE name=?", (issuer,), one=True):
            raise ValueError(f"no issuer named {issuer}")
        for u in (ocsp_url, crl_url):
            if u and url_ok(u):
                raise ValueError(f"{u[:60]}: {url_ok(u)}")
        ov = self.config()["overrides"]
        if ocsp_url or crl_url:
            ov[issuer] = {k: v for k, v in (("ocsp_url", ocsp_url.strip()), ("crl_url", crl_url.strip())) if v}
        else:
            ov.pop(issuer, None)
        self.svc.set_setting("revcheck.overrides", json.dumps(ov, sort_keys=True), actor)
        return ov

    # ---- results
    def _store(self, source, key, cert_id, version_id, subject, device, serial, r, actor) -> dict:
        prev = self.db.q("SELECT status, alerted_status FROM revocation_status WHERE source=? AND key=?", (source, key), one=True)
        self.db.ex("""INSERT INTO revocation_status(source,key,cert_id,version_id,subject,device,serial,status,code,method,reason,revoked_at,this_update,next_update,url,detail,checked)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                      ON CONFLICT(source,key) DO UPDATE SET cert_id=excluded.cert_id, version_id=excluded.version_id, subject=excluded.subject, device=excluded.device,
                      serial=excluded.serial, status=excluded.status, code=excluded.code, method=excluded.method, reason=excluded.reason, revoked_at=excluded.revoked_at,
                      this_update=excluded.this_update, next_update=excluded.next_update, url=excluded.url, detail=excluded.detail, checked=excluded.checked""",
                    (source, key, cert_id, version_id, subject, device, serial, r["status"], r["code"], r["method"], r["reason"], r["revoked_at"],
                     r["this_update"], r["next_update"], r["url"], r["detail"], now_iso()))
        changed = (prev["status"] if prev else None) != r["status"]
        if changed:
            audit.record(self.db, actor, "revocation.status", f"{subject}", {"from": prev["status"] if prev else None, "to": r["status"], "code": r["code"], "method": r["method"],
                                                                               "reason": r["reason"], "revoked_at": r["revoked_at"], "source": source, "device": device})
        return {"changed": changed, "alerted": prev["alerted_status"] if prev else ""}

    def status_rows(self) -> list[dict]:
        return self.db.q("SELECT * FROM revocation_status ORDER BY (status='revoked') DESC, (status!='good') DESC, subject, source")

    def _fetcher(self, fetch=None):
        return fetch or Fetcher(self.config()["proxy"])

    def check_managed(self, actor="scheduler", fetch=None, only: str | None = None, at: datetime | None = None) -> list[dict]:
        cfg = self.config()
        f = self._fetcher(fetch)
        out, at = [], at or now()
        try:
            sql = """SELECT DISTINCT v.id vid, v.cert_pem, v.chain_pem, v.serial, c.id cid, c.name, i.name issuer FROM certificates c JOIN issuers i ON i.id=c.issuer_id
                     JOIN cert_versions v ON (v.id=(SELECT max(id) FROM cert_versions WHERE cert_id=c.id)
                       OR v.id IN (SELECT deployed_version FROM targets WHERE cert_id=c.id AND deployed_version IS NOT NULL))
                     WHERE c.enabled=1"""
            for row in self.db.q(sql):
                if only and only not in (row["name"], str(row["cid"])):
                    continue
                cert = x509.load_pem_x509_certificate(row["cert_pem"].encode())
                if _utc(cert.not_valid_after_utc) < at:
                    continue  # expired: revocation no longer matters
                chain = x509.load_pem_x509_certificates(row["chain_pem"].encode()) if row["chain_pem"] and "BEGIN" in row["chain_pem"] else []
                r = check_cert(cert, chain, f, cfg["overrides"].get(row["issuer"]), at)
                info = self._store("managed", f"v{row['vid']}", row["cid"], row["vid"], row["name"], "", row["serial"], r, actor)
                self._after(row["name"], row["cid"], row["vid"], r, info, actor)
                out.append({"cert": row["name"], "version": row["vid"], **r})
        finally:
            if fetch is None:
                f.close()
        return out

    def check_endpoints(self, actor="scheduler", fetch=None, at: datetime | None = None) -> list[dict]:
        cfg = self.config()
        f = self._fetcher(fetch)
        out, at = [], at or now()
        try:
            for t in self.db.q("""SELECT t.id tid, t.binding, t.cert_id, c.name cname, d.name dname, d.host, d.settings dsettings, i.name issuer FROM targets t JOIN certificates c ON c.id=t.cert_id
                                  JOIN devices d ON d.id=t.device_id JOIN issuers i ON i.id=c.issuer_id WHERE t.enabled=1 AND c.enabled=1"""):
                b, ds = json.loads(t["binding"] or "{}"), json.loads(t["dsettings"] or "{}")
                eps = b.get("verify_endpoints") or ([{"host": b.get("verify_host", t["host"]), "port": b["verify_port"], "sni": b.get("sni")}] if b.get("verify_port") else [])
                if not eps and ds.get("revcheck_endpoint"):
                    h, _, p = str(ds["revcheck_endpoint"]).rpartition(":")
                    eps = [{"host": h, "port": int(p)}] if h and p.isdigit() else []
                for e in eps[:4]:
                    host, port = e.get("host") or t["host"], int(e["port"])
                    subject = f"{t['cname']} @ {t['dname']}:{port}"
                    try:
                        leaf, chain = served_chain(host, port, e.get("sni"))
                    except Exception as ex:
                        r = _res("error", "unreachable", "none", "", f"could not read the served certificate: {type(ex).__name__}: {str(ex)[:100]}")
                        serial = ""
                    else:
                        if _utc(leaf.not_valid_after_utc) < at:
                            r = _res("unknown", "expired", "none", "", "the served certificate has expired")
                        else:
                            r = check_cert(leaf, chain, f, cfg["overrides"].get(t["issuer"]), at)
                        serial = format(leaf.serial_number, "x")
                        known = self.db.q("SELECT id FROM cert_versions WHERE sha256=?", (hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest(),), one=True)
                        r["detail"] = (r["detail"] + ("; serves ACR version %s" % known["id"] if known else "; serves a certificate ACR did not issue"))[:300]
                    info = self._store("endpoint", f"t{t['tid']}:{host}:{port}", t["cert_id"], None, subject, t["dname"], serial, r, actor)
                    self._after(subject, t["cert_id"], None, r, info, actor)
                    out.append({"endpoint": subject, **r})
        finally:
            if fetch is None:
                f.close()
        return out

    def run(self, actor="scheduler", fetch=None, at: datetime | None = None) -> dict:
        """One full pass (managed certificates, plus served endpoints when enabled). Never raises."""
        cfg = self.config()
        res = {"managed": [], "endpoints": [], "errors": []}
        try:
            res["managed"] = self.check_managed(actor, fetch, at=at)
        except Exception as e:
            res["errors"].append(f"managed: {type(e).__name__}: {e}")
        if cfg["check_endpoints"]:
            try:
                res["endpoints"] = self.check_endpoints(actor, fetch, at=at)
            except Exception as e:
                res["errors"].append(f"endpoints: {type(e).__name__}: {e}")
        allr = res["managed"] + res["endpoints"]
        counts = {s: sum(1 for r in allr if r["status"] == s) for s in ("good", "revoked", "unknown", "error")}
        audit.record(self.db, actor, "revocation.run", "", {"checked": len(allr), **counts, "errors": res["errors"][:3]})
        res["counts"] = counts
        return res

    def due(self) -> bool:
        cfg = self.config()
        if not cfg["enabled"]:
            return False
        last = parse_iso(cfg["last_check"]) if cfg["last_check"] else None
        return last is None or now() - last >= timedelta(hours=cfg["interval_hours"])

    # ---- reactions
    def _after(self, subject, cert_id, version_id, r, info, actor):
        cfg = self.config()
        bad = r["status"] == "revoked" or (r["status"] == "unknown" and r["code"] not in ("no_endpoint",))
        if bad and cfg["alert"] and info["alerted"] != r["status"]:
            if self._alert(subject, r, cfg):
                self.db.ex("UPDATE revocation_status SET alerted_status=? WHERE source IN ('managed','endpoint') AND subject=?", (r["status"], subject))
        if not bad:
            self.db.ex("UPDATE revocation_status SET alerted_status='' WHERE subject=?", (subject,))
        if r["status"] == "revoked" and cfg["auto_renew"] and cert_id and version_id:
            self._auto_renew(cert_id, version_id, subject, actor)

    def _alert(self, subject, r, cfg) -> bool:
        from email.message import EmailMessage
        from .mailer import Mailer
        m = EmailMessage()
        m["Subject"] = f"ACR ALERT: certificate {subject} is {r['status']}"
        m.set_content(f"Certificate: {subject}\nRevocation status: {r['status'].upper()} ({r['code']})\nMethod: {r['method']}\nReason: {r['reason'] or '-'}\n"
                      f"Revoked at: {r['revoked_at'] or '-'}\nDetail: {r['detail']}\n\nChecked by the ACR server (central revocation check).\n")
        res = Mailer(self.svc).send("revcheck", "revocation.alert", m, cfg["alert_recipients"] or None, {"cert": subject, "status": r["status"]})
        return res["ok"]

    def _auto_renew(self, cert_id, version_id, subject, actor):
        """Optional (off by default): a revoked certificate is re-issued, then deployed to every live binding that its maintenance window allows.
        Done once per revoked version (the new version is a different one), so it cannot loop."""
        key = f"revcheck.autorenewed.{version_id}"
        if self.svc.setting(key, "") == "done":
            return
        self.svc.set_setting(key, "done", "revcheck")
        try:
            latest = self.svc.latest_version(cert_id)
            vid = self.svc.issue(cert_id, "revcheck") if latest and latest["id"] == version_id else latest["id"]
            audit.record(self.db, "revcheck", "revocation.auto_renew", subject, {"revoked_version": version_id, "new_version": vid})
            for t in self.db.q("SELECT * FROM targets WHERE cert_id=? AND enabled=1 AND dry_run=0", (cert_id,)):
                plan = self.svc.schedule_for(t)
                if plan["deploy_now"]:
                    self.svc.deploy(t["id"], actor="revcheck")
                else:
                    audit.record(self.db, "revcheck", "revocation.auto_renew.deferred", subject, {"target": t["id"], "next_deploy": plan["next_deploy"]})
        except Exception as e:
            audit.record(self.db, "revcheck", "revocation.auto_renew.failed", subject, {"error": f"{type(e).__name__}: {str(e)[:200]}"})
