"""Inferred CA issuers: written from vendor API docs only, never run against the real CA (status "inferred").
Mocked-HTTP unit tests (tests/test_inferred_issuers.py) check the request shapes. Validate against a trial
account before relying on one. The CA connection secret (token, API key, client cert) is kept encrypted in the vault.

All of them take a CSR made by ACR, so the private key never leaves ACR. CAs that issue asynchronously raise
PendingIssue; ACR keeps the order id and the request key and collects the certificate on the next run."""
import base64
import json

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ..certs import split_pem_chain
from ..cryptopolicy import client_context
from .base import Issued, Issuer, IssuerError, PendingIssue

STATUS = "inferred"


def _pem_split(blob: bytes):
    certs = split_pem_chain(blob)
    if not certs:
        raise IssuerError("CA response contained no PEM certificate")
    return certs[0], b"".join(certs[1:])


def _p7_to_pem(der_or_b64) -> bytes:
    from cryptography.hazmat.primitives.serialization import pkcs7
    raw = der_or_b64 if isinstance(der_or_b64, bytes) else base64.b64decode(der_or_b64)
    certs = pkcs7.load_der_pkcs7_certificates(raw) if not raw.startswith(b"-----") else pkcs7.load_pem_pkcs7_certificates(raw)
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


class _RestIssuer(Issuer):
    docs: list[str] = []

    def _client(self, **kw):
        if not hasattr(self, "_cl"):
            t = self.settings.get("_transport")
            opts = {"transport": t} if t else {"verify": self.settings.get("ca_bundle") or client_context(True)}
            self._cl = httpx.Client(base_url=self.settings["url"].rstrip("/"), timeout=60, headers=self._headers(), **opts, **kw)
        return self._cl

    def _headers(self):
        return {}

    def _req(self, method, path, ok=(200, 201, 202), **kw):
        r = self._client().request(method, path, **kw)
        if r.status_code not in ok:
            raise IssuerError(f"{self.kind}: {method} {path} -> HTTP {r.status_code} {r.text[:200]}")
        return r

    def _pending(self, names):
        return self.secret.get("pending", {}).get(",".join(sorted(names)))

    def _set_pending(self, names, oid):
        p = self.secret.setdefault("pending", {})
        k = ",".join(sorted(names))
        if oid is None:
            p.pop(k, None)
        else:
            p[k] = oid
        self._save(self.secret)


class VaultPki(_RestIssuer):
    """HashiCorp Vault / OpenBao PKI secrets engine: POST /v1/<mount>/sign/<role> with the CSR (key stays on ACR)."""
    kind = "vault-pki"
    docs = ["https://developer.hashicorp.com/vault/api-docs/secret/pki#sign-certificate"]

    def _headers(self):
        h = {"X-Vault-Token": self.secret.get("token", "")}
        if self.settings.get("namespace"):
            h["X-Vault-Namespace"] = self.settings["namespace"]
        return h

    def issue(self, csr_pem, names, profile="", log=print):
        mount, role = self.settings.get("mount", "pki"), profile or self.settings["role"]
        body = {"csr": csr_pem.decode(), "common_name": names[0], "alt_names": ",".join(names[1:]), "format": "pem_bundle"}
        if self.settings.get("ttl"):
            body["ttl"] = self.settings["ttl"]
        d = self._req("POST", f"/v1/{mount}/sign/{role}", json=body).json()["data"]
        chain = "".join(c for c in d.get("ca_chain") or [d.get("issuing_ca", "")] if c)
        log(f"vault-pki: signed by {mount}/{role}, serial {d.get('serial_number')}")
        return Issued(d["certificate"].encode(), chain.encode())

    def check(self):
        return {"ok": self._req("GET", "/v1/sys/health", ok=(200, 429, 472, 473)).status_code in (200, 429)}


class AwsPrivateCa(Issuer):
    """AWS Private CA: IssueCertificate with the CSR, wait for certificate_issued, then GetCertificate.
    Uses the same credentials model as the Route 53 DNS provider (boto3)."""
    kind = "aws-pca"
    docs = ["https://docs.aws.amazon.com/privateca/latest/APIReference/API_IssueCertificate.html",
            "https://docs.aws.amazon.com/privateca/latest/APIReference/API_GetCertificate.html"]

    def _pca(self):
        if self.settings.get("_client"):
            return self.settings["_client"]
        import boto3
        kw = {"region_name": self.settings.get("region", "us-east-1")}
        if self.secret.get("aws_access_key_id"):
            kw.update(aws_access_key_id=self.secret["aws_access_key_id"], aws_secret_access_key=self.secret["aws_secret_access_key"])
        return boto3.client("acm-pca", **kw)

    def issue(self, csr_pem, names, profile="", log=print):
        pca, arn = self._pca(), self.settings["ca_arn"]
        r = pca.issue_certificate(CertificateAuthorityArn=arn, Csr=csr_pem, SigningAlgorithm=self.settings.get("signing_algorithm", "SHA384WITHRSA"),
                                  Validity={"Value": int(self.settings.get("days", 365)), "Type": "DAYS"},
                                  TemplateArn=profile or self.settings.get("template_arn", "arn:aws:acm-pca:::template/EndEntityServerAuthCertificate/V1"))
        carn = r["CertificateArn"]
        if not self.settings.get("_client"):
            pca.get_waiter("certificate_issued").wait(CertificateAuthorityArn=arn, CertificateArn=carn, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
        g = pca.get_certificate(CertificateAuthorityArn=arn, CertificateArn=carn)
        log(f"aws-pca: issued {carn.rsplit('/', 1)[-1]}")
        return Issued(g["Certificate"].encode(), g.get("CertificateChain", "").encode())


class Ejbca(_RestIssuer):
    """Keyfactor EJBCA CE/Enterprise REST: POST /ejbca/ejbca-rest-api/v1/certificate/pkcs10enroll, authenticated by
    a client certificate (mTLS) with an EJBCA role. Certificate profile, end-entity profile and CA come from settings."""
    kind = "ejbca"
    docs = ["https://docs.keyfactor.com/ejbca/latest/ejbca-rest-interface",
            "https://docs.keyfactor.com/ejbca/latest/ejbca-rest-api-reference (certificate/pkcs10enroll)"]

    def _client(self, **kw):
        if not hasattr(self, "_cl") and not self.settings.get("_transport"):
            import ssl, tempfile, os
            ctx = client_context(True) if not self.settings.get("ca_bundle") else ssl.create_default_context(cafile=self.settings["ca_bundle"])
            with tempfile.TemporaryDirectory() as d:  # load the client cert from the vault without leaving it on disk
                c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
                open(c, "w").write(self.secret["client_cert_pem"]); os.chmod(c, 0o600)
                open(k, "w").write(self.secret["client_key_pem"]); os.chmod(k, 0o600)
                ctx.load_cert_chain(c, k)
            self._cl = httpx.Client(base_url=self.settings["url"].rstrip("/"), timeout=60, verify=ctx)
        return super()._client()

    def issue(self, csr_pem, names, profile="", log=print):
        body = {"certificate_request": csr_pem.decode(), "certificate_profile_name": profile or self.settings.get("certificate_profile", "SERVER"),
                "end_entity_profile_name": self.settings.get("end_entity_profile", "EMPTY"), "certificate_authority_name": self.settings["ca_name"],
                "username": self.settings.get("username_prefix", "acr-") + names[0], "password": self.secret.get("enrollment_code", "acr"),
                "include_chain": True, "response_format": "DER"}
        j = self._req("POST", "/ejbca/ejbca-rest-api/v1/certificate/pkcs10enroll", json=body).json()
        der = lambda b: x509.load_der_x509_certificate(base64.b64decode(b)).public_bytes(serialization.Encoding.PEM)  # noqa: E731
        log(f"ejbca: issued serial {j.get('serial_number')}")
        return Issued(der(j["certificate"]), b"".join(der(c) for c in j.get("certificate_chain") or []))


class KeyfactorCommand(_RestIssuer):
    """Keyfactor Command: POST /KeyfactorAPI/Enrollment/CSR (x-keyfactor-requested-with, x-certificateformat PEM)."""
    kind = "keyfactor"
    docs = ["https://software.keyfactor.com/Core-OnPrem/Current/Content/WebAPI/KeyfactorAPI/EnrollmentCSRPost.htm"]

    def _headers(self):
        tok = base64.b64encode(f"{self.secret.get('username', '')}:{self.secret.get('password', '')}".encode()).decode()
        return {"Authorization": "Basic " + tok, "x-keyfactor-requested-with": "APIClient", "x-certificateformat": "PEM",
                "x-keyfactor-api-version": "1"}

    def issue(self, csr_pem, names, profile="", log=print):
        body = {"CSR": csr_pem.decode(), "CertificateAuthority": self.settings["ca"], "Template": profile or self.settings["template"],
                "IncludeChain": True, "SANs": {"dns": names}, "Timestamp": "2000-01-01T00:00:00Z"}
        j = self._req("POST", "/KeyfactorAPI/Enrollment/CSR", json=body).json()
        info = j.get("CertificateInformation", {})
        if info.get("RequestDisposition", "ISSUED").upper() not in ("ISSUED",):
            raise PendingIssue(f"Keyfactor request {info.get('KeyfactorRequestId')} is {info.get('RequestDisposition')}", str(info.get("KeyfactorRequestId")))
        leaf, chain = _pem_split("".join(info.get("Certificates") or []).encode())
        return Issued(leaf, chain)


class DigiCertCertCentral(_RestIssuer):
    """DigiCert CertCentral Services API: order (POST /services/v2/order/certificate/<product>), then poll
    GET /services/v2/order/certificate/<id> and download with /services/v2/certificate/<cert_id>/download/format/pem_all.
    OV/EV orders wait for validation and stay pending (PendingIssue) until DigiCert issues them.
    For DV, DigiCert's ACME directory (preset 'digicert' with EAB) is simpler."""
    kind = "digicert"
    docs = ["https://dev.digicert.com/en/certcentral-apis/services-api/orders/order-ov-ev-ssl-certificates.html",
            "https://dev.digicert.com/en/certcentral-apis/services-api/certificates/download-a-certificate/download-a-certificate-by-format.html"]

    def _headers(self):
        return {"X-DC-DEVKEY": self.secret.get("api_key", ""), "Content-Type": "application/json"}

    def _download(self, cert_id):
        return _pem_split(self._req("GET", f"/services/v2/certificate/{cert_id}/download/format/pem_all").content)

    def issue(self, csr_pem, names, profile="", log=print):
        oid = self._pending(names)
        if not oid:
            body = {"certificate": {"common_name": names[0], "dns_names": names[1:], "csr": csr_pem.decode(), "signature_hash": "sha384"},
                    "organization": {"id": int(self.settings["organization_id"])}, "order_validity": {"days": int(self.settings.get("days", 199))},
                    "payment_method": self.settings.get("payment_method", "balance")}
            j = self._req("POST", f"/services/v2/order/certificate/{profile or self.settings.get('product', 'ssl_basic')}", json=body).json()
            oid = j["id"]
            if j.get("certificate_id") and (j.get("certificate_chain") or j.get("status") == "issued"):
                return Issued(*self._download(j["certificate_id"]))
        o = self._req("GET", f"/services/v2/order/certificate/{oid}").json()
        if o.get("status") != "issued":
            self._set_pending(names, oid)
            raise PendingIssue(f"DigiCert order {oid} is {o.get('status')}", str(oid))
        self._set_pending(names, None)
        log(f"digicert: order {oid} issued")
        return Issued(*self._download(o["certificate"]["id"]))


class SectigoScm(_RestIssuer):
    """Sectigo Certificate Manager (SCM) REST: POST /api/ssl/v1/enroll, then GET /api/ssl/v1/collect/<sslId>/x509CO
    (cert + chain PEM). Collect returns 400 while the order is pending. For DV, Sectigo's ACME with EAB is simpler."""
    kind = "sectigo"
    docs = ["https://www.sectigo.com/knowledge-base/detail/Sectigo-Certificate-Manager-SCM-REST-API/kA01N000000XDkE",
            "Sectigo SCM REST API guide (PDF in the SCM admin portal: ssl/v1/enroll, ssl/v1/collect)"]

    def _headers(self):
        return {"login": self.secret.get("login", ""), "password": self.secret.get("password", ""), "customerUri": self.settings.get("customer_uri", ""),
                "Content-Type": "application/json;charset=utf-8"}

    def issue(self, csr_pem, names, profile="", log=print):
        sid = self._pending(names)
        if not sid:
            body = {"orgId": int(self.settings["org_id"]), "csr": csr_pem.decode(), "certType": int(profile or self.settings["cert_type"]),
                    "term": int(self.settings.get("term_days", 365)), "subjAltNames": ",".join(names[1:]), "comments": "ACR"}
            sid = self._req("POST", "/api/ssl/v1/enroll", json=body).json()["sslId"]
        r = self._req("GET", f"/api/ssl/v1/collect/{sid}/x509CO", ok=(200, 400))
        if r.status_code != 200:
            self._set_pending(names, sid)
            raise PendingIssue(f"Sectigo SCM order {sid} is not issued yet", str(sid))
        self._set_pending(names, None)
        return Issued(*_pem_split(r.content))


class VenafiTpp(_RestIssuer):
    """Venafi Trust Protection Platform (CyberArk Certificate Manager Self-Hosted) WebSDK: OAuth bearer token,
    POST /vedsdk/Certificates/Request (PKCS10, PolicyDN), then POST /vedsdk/Certificates/Retrieve (Format Base64, IncludeChain).
    Retrieve returns 202 while the certificate is processing."""
    kind = "venafi-tpp"
    docs = ["https://docs.venafi.com/Docs/current/TopNav/Content/SDK/WebSDK/r-SDK-POST-Certificates-request.php",
            "https://docs.venafi.com/Docs/current/TopNav/Content/SDK/WebSDK/r-SDK-POST-Certificates-Retrieve.php"]

    def _headers(self):
        return {"Authorization": f"Bearer {self.secret.get('access_token', '')}"}

    def issue(self, csr_pem, names, profile="", log=print):
        dn = self._pending(names)
        if not dn:
            j = self._req("POST", "/vedsdk/Certificates/Request", json={"PolicyDN": profile or self.settings["policy_dn"], "PKCS10": csr_pem.decode(),
                                                                       "ObjectName": names[0], "SubjectAltNames": [{"Type": 2, "Name": n} for n in names]}).json()
            dn = j["CertificateDN"]
        r = self._req("POST", "/vedsdk/Certificates/Retrieve", json={"CertificateDN": dn, "Format": "Base64", "IncludeChain": True, "RootFirstOrder": False}, ok=(200, 202))
        if r.status_code == 202:
            self._set_pending(names, dn)
            raise PendingIssue(f"Venafi {dn} is still processing", dn)
        self._set_pending(names, None)
        return Issued(*_pem_split(base64.b64decode(r.json()["CertificateData"])))


INFERRED_ISSUERS = {c.kind: c for c in (VaultPki, AwsPrivateCa, Ejbca, KeyfactorCommand, DigiCertCertCentral, SectigoScm, VenafiTpp)}
