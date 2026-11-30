"""Revocation: revoke through the issuer (key compromise etc.) and check OCSP / CRL status of managed
and discovered certificates.

check()  OCSP first when the certificate has an AIA OCSP URL (Let's Encrypt removed OCSP in 2025, so for
         those it is CRL only), then the CRL distribution point (HTTP only; ldap:// is reported as
         not-checkable). The CRL signature is verified against the issuer before trusting it.
"""
import datetime as _dt

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID

REASONS = {"unspecified": 0, "keyCompromise": 1, "cACompromise": 2, "affiliationChanged": 3, "superseded": 4,
           "cessationOfOperation": 5, "certificateHold": 6, "removeFromCRL": 8, "privilegeWithdrawn": 9, "aACompromise": 10}
_CRL_CACHE: dict = {}


def _urls(cert):
    ocsp_u, crl_u = [], []
    try:
        for d in cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value:
            if d.access_method == AuthorityInformationAccessOID.OCSP:
                ocsp_u.append(d.access_location.value)
    except x509.ExtensionNotFound:
        pass
    try:
        for dp in cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value:
            for n in dp.full_name or []:
                crl_u.append(n.value)
    except x509.ExtensionNotFound:
        pass
    return ocsp_u, crl_u


def check_ocsp(cert, issuer, url, client):
    req = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1()).build()
    r = client.post(url, content=req.public_bytes(serialization.Encoding.DER), headers={"Content-Type": "application/ocsp-request"})
    resp = ocsp.load_der_ocsp_response(r.content)
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        return {"method": "ocsp", "status": "unknown", "detail": f"responder: {resp.response_status.name}"}
    st = resp.certificate_status
    if st == ocsp.OCSPCertStatus.REVOKED:
        return {"method": "ocsp", "status": "revoked", "detail": f"{resp.revocation_time_utc if hasattr(resp, 'revocation_time_utc') else resp.revocation_time} {resp.revocation_reason}"}
    return {"method": "ocsp", "status": "good" if st == ocsp.OCSPCertStatus.GOOD else "unknown", "detail": url}


def check_crl(cert, issuer, url, client):
    if not url.lower().startswith("http"):
        return {"method": "crl", "status": "not-checkable", "detail": f"non-HTTP CDP {url[:60]}"}
    hit = _CRL_CACHE.get(url)
    if not hit or hit[0] < _dt.datetime.now(_dt.timezone.utc):
        r = client.get(url)
        r.raise_for_status()
        crl = x509.load_der_x509_crl(r.content) if not r.content.startswith(b"-----") else x509.load_pem_x509_crl(r.content)
        if issuer is not None and not crl.is_signature_valid(issuer.public_key()):
            return {"method": "crl", "status": "unknown", "detail": "CRL signature does not verify against the issuer"}
        nu = getattr(crl, "next_update_utc", None) or (crl.next_update and crl.next_update.replace(tzinfo=_dt.timezone.utc))
        hit = (nu or _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(hours=1), crl)
        _CRL_CACHE[url] = hit
    rc = hit[1].get_revoked_certificate_by_serial_number(cert.serial_number)
    if rc is not None:
        return {"method": "crl", "status": "revoked", "detail": f"{url} at {getattr(rc, 'revocation_date_utc', None) or rc.revocation_date}"}
    return {"method": "crl", "status": "good", "detail": url}


def check(cert_pem: bytes, chain_pem: bytes = b"", client=None) -> list[dict]:
    cert = x509.load_pem_x509_certificate(cert_pem)
    issuer = None
    for c in x509.load_pem_x509_certificates(chain_pem) if chain_pem and b"BEGIN" in chain_pem else []:
        if c.subject == cert.issuer:
            issuer = c; break
    ocsp_u, crl_u = _urls(cert)
    c = client or httpx.Client(timeout=20, follow_redirects=True, headers={"User-Agent": "ACR-revocation/1"})
    out = []
    for u in ocsp_u[:1]:
        if issuer is None:
            out.append({"method": "ocsp", "status": "unknown", "detail": "issuer certificate not in chain"}); continue
        try:
            out.append(check_ocsp(cert, issuer, u, c))
        except Exception as e:
            out.append({"method": "ocsp", "status": "error", "detail": f"{type(e).__name__}: {str(e)[:80]}"})
    for u in crl_u[:2]:
        try:
            out.append(check_crl(cert, issuer, u, c))
        except Exception as e:
            out.append({"method": "crl", "status": "error", "detail": f"{u[:60]} {type(e).__name__}: {str(e)[:60]}"})
    if not out:
        out.append({"method": "none", "status": "no-endpoint", "detail": "no OCSP URL or CRL distribution point"})
    return out


def overall(results) -> str:
    st = {r["status"] for r in results}
    return "revoked" if "revoked" in st else "good" if "good" in st else sorted(st)[0]


def check_managed(db, client=None, versions="deployed") -> list[dict]:
    """versions: 'deployed' (what devices serve) or 'latest'."""
    if versions == "deployed":
        rows = db.q("""SELECT DISTINCT v.id, v.serial, v.cert_pem, v.chain_pem, c.name FROM targets t JOIN cert_versions v ON v.id=t.deployed_version
                       JOIN certificates c ON c.id=v.cert_id WHERE t.enabled=1""")
    else:
        rows = db.q("""SELECT v.id, v.serial, v.cert_pem, v.chain_pem, c.name FROM certificates c JOIN cert_versions v
                       ON v.id=(SELECT max(id) FROM cert_versions WHERE cert_id=c.id)""")
    now = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
    out = []
    for r in rows:
        res = check(r["cert_pem"].encode(), (r["chain_pem"] or "").encode(), client)
        for x in res:
            db.ex("""INSERT INTO revocation_checks(subject,serial,source,method,status,detail,ts) VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(source,serial,method) DO UPDATE SET status=excluded.status, detail=excluded.detail, ts=excluded.ts""",
                  (r["name"], r["serial"], f"managed:v{r['id']}", x["method"], x["status"], x["detail"][:300], now))
        out.append({"cert": r["name"], "version": r["id"], "status": overall(res), "checks": res})
    return out
