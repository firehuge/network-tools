"""Microsoft AD CS issuer.

transport "winrm" (recommended, live-verified 2026-11-30 against Windows Server 2025 Enterprise Root CA):
  ACR opens WinRM HTTPS to the CA host (listener certificate pinned by SHA-256), writes the CSR to a
  temporary folder and runs `certreq -submit -config <ca_config> -attrib CertificateTemplate:<template>`.
  The private key never leaves ACR. The account needs only: Enroll on the template, Request Certificates
  on the CA (default for Authenticated Users) and WinRM access (Remote Management Users). No admin rights.
  Pending requests (CA manager approval) are collected later with `certreq -retrieve`.

transport "web" (default for backward compatibility): the Certificate Enrollment web pages (certsrv).

Works with any Windows CA that has the 'Certification Authority Web Enrollment' role service:
  POST /certsrv/certfnsh.asp (Mode=newreq, CertAttrib=CertificateTemplate:<template>)
  GET  /certsrv/certnew.cer?ReqID=N&Enc=b64   -> leaf
  GET  /certsrv/certnew.p7b?ReqID=N&Enc=b64   -> chain (PKCS#7)
Authentication: NTLM (default, needs the optional `httpx-ntlm` package) or Basic over HTTPS.
If the template needs CA manager approval the request is 'pending'; ACR keeps the request id and
collects the certificate on a later run once it is approved.
Status (web): written from Microsoft's documented web enrollment flow; not yet tested against a live CA.
Note: certsrv over HTTP with NTLM is the ESC8 relay target; prefer transport "winrm", or HTTPS + EPA.
"""
import base64
import json
import re

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7

from .base import Issued, Issuer, IssuerError, PendingIssue

_REQID = re.compile(r"certnew\.cer\?ReqID=(\d+)", re.I)
_PENDING = re.compile(r"Your Request Id is (\d+)", re.I)
_DISPOSITION = re.compile(r"The disposition message is \"([^\"]+)\"", re.I)


class AdcsIssuer(Issuer):
    kind = "adcs"

    def _http(self):
        base = self.settings["url"].rstrip("/")  # e.g. https://ca01.corp.example/certsrv
        verify = self.settings.get("ca_bundle") or True
        user, pw = self.secret.get("username", ""), self.secret.get("password", "")
        if self.settings.get("auth", "ntlm") == "basic":
            auth = httpx.BasicAuth(user, pw)
        else:
            try:
                from httpx_ntlm import HttpNtlmAuth
            except ImportError as e:
                raise IssuerError("NTLM auth needs the httpx-ntlm package (pip install httpx-ntlm)") from e
            auth = HttpNtlmAuth(user, pw)
        return base, httpx.Client(auth=auth, verify=verify, timeout=60)

    def _collect(self, c, base, req_id) -> Issued:
        r = c.get(f"{base}/certnew.cer", params={"ReqID": req_id, "Enc": "b64"})
        if r.status_code != 200 or b"BEGIN CERTIFICATE" not in r.content:
            raise PendingIssue(f"AD CS request {req_id} is not issued yet", req_id)
        leaf = r.content.replace(b"\r\n", b"\n")
        chain = b""
        p = c.get(f"{base}/certnew.p7b", params={"ReqID": req_id, "Enc": "b64"})
        if p.status_code == 200 and p.content.strip():
            try:
                certs = pkcs7.load_pem_pkcs7_certificates(p.content) if b"BEGIN" in p.content else \
                    pkcs7.load_der_pkcs7_certificates(p.content)
                from cryptography import x509
                leaf_c = x509.load_pem_x509_certificate(leaf)
                chain = b"".join(x.public_bytes(serialization.Encoding.PEM) for x in certs if x != leaf_c)
            except Exception:
                chain = b""
        return Issued(leaf, chain, [f"AD CS request id {req_id}"])

    # ---------------- WinRM + certreq ----------------
    def _winrm(self):
        from ..winrmx import pinned_session
        st = self.settings
        return pinned_session(st["host"], int(st.get("port", 5986)), st.get("winrm_cert_sha256", ""),
                              self.secret.get("username", ""), self.secret.get("password", ""))

    def _certreq(self, s, args: str) -> dict:
        from ..winrmx import WinRMError, run
        try:
            out = run(s, f"""$d = Join-Path $env:TEMP ('acr-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $d | Out-Null
try {{
  {args}
  $id = if ($o -match 'RequestId:\\s*"?(\\d+)') {{ $matches[1] }} else {{ '' }}
  $cer = if (Test-Path "$d\\r.cer") {{ [Convert]::ToBase64String([IO.File]::ReadAllBytes("$d\\r.cer")) }} else {{ '' }}
  $p7 = if (Test-Path "$d\\r.p7b") {{ [Convert]::ToBase64String([IO.File]::ReadAllBytes("$d\\r.p7b")) }} else {{ '' }}
  @{{ out = $o; id = $id; cer = $cer; p7b = $p7 }} | ConvertTo-Json -Compress
}} finally {{ Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue }}""", "AD CS certreq")
        except WinRMError as e:
            raise IssuerError(str(e)) from e
        return json.loads(out)

    @staticmethod
    def _load_any(blob_b64: str):
        from cryptography import x509
        raw = base64.b64decode(blob_b64) if blob_b64 else b""
        if not raw:
            return []
        import warnings
        for loader in (lambda b: pkcs7.load_pem_pkcs7_certificates(b), lambda b: pkcs7.load_der_pkcs7_certificates(b),
                       lambda b: [x509.load_pem_x509_certificate(b)], lambda b: [x509.load_der_x509_certificate(b)],
                       lambda b: pkcs7.load_der_pkcs7_certificates(base64.b64decode(b"".join(l for l in b.splitlines() if b"-----" not in l))),
                       lambda b: [x509.load_der_x509_certificate(base64.b64decode(b"".join(l for l in b.splitlines() if b"-----" not in l)))]):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    return loader(raw)
            except Exception:
                continue
        raise IssuerError("could not parse the certificate returned by AD CS")

    def _result(self, r: dict, template: str, log) -> Issued:
        leafs = self._load_any(r.get("cer", ""))
        if not leafs:
            raise IssuerError(f"AD CS did not issue: {(r.get('out') or '').strip()[:300]}")
        leaf = leafs[0]
        chain = [c for c in self._load_any(r.get("p7b", "")) if c != leaf]
        pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
        log(f"adcs: issued request {r.get('id')} from template {template}")
        return Issued(pem(leaf), b"".join(pem(c) for c in chain), [f"AD CS request id {r.get('id')}", f"template {template}"])

    def _jea(self):
        from ..winrmx import JeaClient
        st = self.settings
        return JeaClient(st["host"], int(st.get("port", 5986)), st.get("winrm_cert_sha256", ""),
                         self.secret.get("username", ""), self.secret.get("password", ""), st["jea_configuration"])

    def _jcall(self, cmd, **params) -> dict:
        from ..winrmx import WinRMError
        try:
            j = self._jea()
            try:
                return json.loads(j.call(cmd, **params) or "{}")
            finally:
                j.close()
        except WinRMError as e:
            raise IssuerError(str(e)) from e

    def _issue_jea(self, csr_pem, names, template, log) -> Issued:
        pending = self.secret.get("pending", {})
        key = ",".join(sorted(names))
        if pending.get(key):
            rid = int(pending[key])
            log(f"adcs: checking pending request {rid} via JEA {self.settings['jea_configuration']}")
            r = self._jcall("Get-AcrIssued", RequestId=rid)
            if not r.get("cer"):
                raise PendingIssue(f"AD CS request {rid} is not issued yet", str(rid))
            pending.pop(key, None); self.secret["pending"] = pending; self._save(self.secret)
            return self._result(r, template, log)
        r = self._jcall("Submit-AcrCsr", Csr=csr_pem.decode(), Template=template)
        if not r.get("cer") and r.get("id") and "pending" in (r.get("out") or "").lower():
            pending[key] = r["id"]; self.secret["pending"] = pending; self._save(self.secret)
            raise PendingIssue(f"AD CS request {r['id']} is waiting for CA manager approval", r["id"])
        return self._result(r, template, log)

    def revoke(self, cert_pem: bytes, reason: str = "unspecified", log=print):
        """certutil -revoke through the ACR.CertReq JEA endpoint (the account needs CA officer rights)."""
        from cryptography import x509
        from ..revocation import REASONS
        if not self.settings.get("jea_configuration"):
            raise IssuerError("AD CS revoke needs the JEA endpoint (settings.jea_configuration)")
        serial = format(x509.load_pem_x509_certificate(cert_pem).serial_number, "x")
        from ..winrmx import WinRMError
        try:
            j = self._jea()
            try:
                out = j.call("Revoke-AcrCert", Serial=serial, Reason=REASONS.get(reason, 0))
            finally:
                j.close()
        except WinRMError as e:
            raise IssuerError(str(e)) from e
        if "command completed successfully" not in out.lower():
            raise IssuerError(f"AD CS revoke failed: {out.strip()[-200:]}")
        log(f"adcs: revoked serial {serial} ({reason})")

    def _issue_winrm(self, csr_pem, names, template, log) -> Issued:
        if self.settings.get("jea_configuration"):
            return self._issue_jea(csr_pem, names, template, log)
        from ..winrmx import ps_quote
        cfg_q = ps_quote(self.settings["ca_config"])
        s = self._winrm()
        pending = self.secret.get("pending", {})
        key = ",".join(sorted(names))
        if pending.get(key):
            rid = int(pending[key])
            log(f"adcs: checking pending request {rid}")
            r = self._certreq(s, f'$o = certreq.exe -retrieve -q -config {cfg_q} {rid} "$d\\r.cer" "$d\\r.p7b" 2>&1 | Out-String')
            if not r.get("cer"):
                raise PendingIssue(f"AD CS request {rid} is not issued yet", str(rid))
            pending.pop(key, None); self.secret["pending"] = pending; self._save(self.secret)
            return self._result(r, template, log)
        csr_q = ps_quote(csr_pem.decode())
        r = self._certreq(s, f"""[IO.File]::WriteAllText("$d\\r.csr", {csr_q})
  $o = certreq.exe -submit -q -config {cfg_q} -attrib {ps_quote('CertificateTemplate:' + template)} "$d\\r.csr" "$d\\r.cer" "$d\\r.p7b" 2>&1 | Out-String""")
        if not r.get("cer") and r.get("id") and "pending" in (r.get("out") or "").lower():
            pending[key] = r["id"]; self.secret["pending"] = pending; self._save(self.secret)
            raise PendingIssue(f"AD CS request {r['id']} is waiting for CA manager approval", r["id"])
        return self._result(r, template, log)

    def issue(self, csr_pem, names, profile="", log=print) -> Issued:
        template = profile or self.settings.get("template", "WebServer")
        if self.settings.get("transport") == "winrm":
            return self._issue_winrm(csr_pem, names, template, log)
        base, c = self._http()
        with c:
            pending = self.secret.get("pending", {})
            key = ",".join(sorted(names))
            if pending.get(key):
                log(f"adcs: checking pending request {pending[key]}")
                out = self._collect(c, base, pending[key])
                pending.pop(key, None)
                self._save(self.secret)
                return out
            r = c.post(f"{base}/certfnsh.asp", data={
                "Mode": "newreq", "CertRequest": csr_pem.decode(), "CertAttrib": f"CertificateTemplate:{template}",
                "TargetStoreFlags": "0", "SaveCert": "yes", "ThumbPrint": ""})
            if r.status_code == 401:
                raise IssuerError("AD CS rejected the login (401)")
            m = _REQID.search(r.text)
            if m:
                log(f"adcs: issued request {m.group(1)} from template {template}")
                return self._collect(c, base, m.group(1))
            p = _PENDING.search(r.text)
            if p:
                pending[key] = p.group(1)
                self.secret["pending"] = pending
                self._save(self.secret)
                raise PendingIssue(f"AD CS request {p.group(1)} is waiting for CA manager approval", p.group(1))
            d = _DISPOSITION.search(r.text)
            raise IssuerError(f"AD CS refused the request: {d.group(1) if d else 'unexpected response'}")

    def check(self):
        if self.settings.get("transport") == "winrm" and self.settings.get("jea_configuration"):
            from ..winrmx import WinRMError
            try:
                j = self._jea()
                try:
                    out = j.call("Test-AcrCa")
                finally:
                    j.close()
            except WinRMError as e:
                raise IssuerError(str(e)) from e
            return {"ok": "interface is alive" in out.lower(), "detail": out.strip()[-200:], "jea": self.settings["jea_configuration"]}
        if self.settings.get("transport") == "winrm":
            from ..winrmx import ps_quote, run
            out = run(self._winrm(), f"certutil -config {ps_quote(self.settings['ca_config'])} -ping 2>&1 | Out-String", "AD CS ping")
            return {"ok": "interface is alive" in out.lower(), "detail": out.strip()[-200:]}
        base, c = self._http()
        with c:
            r = c.get(f"{base}/")
        return {"ok": r.status_code == 200, "status": r.status_code}
