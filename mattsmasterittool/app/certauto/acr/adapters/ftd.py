"""Cisco Secure Firewall Threat Defense managed locally by FDM (Firepower Device Manager) REST API.

Install: POST /api/fdm/latest/object/internalcertificates {certType: UPLOAD, cert, privateKey}
Bind:    mgmt-web: PUT /api/fdm/latest/devicesettings/default/webuicertificates/<id> {certificate: ref}
Commit:  POST /api/fdm/latest/operational/deploy and poll /operational/deploy/<id>
FTDs managed by FMC/cdFMC are not covered by this adapter (FMC has its own API; planned).
"""
import time

import httpx

from ..cryptopolicy import client_context
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .base import Adapter, AdapterError, Capability


class FTD(Adapter):
    cap = Capability(
        kind="ftd", label="Cisco FTD (FDM)", status="live-verified", bindings=["mgmt-web"],
        creds=["username", "password"],
        limitations=[
            "FDM-managed only. FMC-managed FTDs need the FMC API (planned).",
            "Internal certificate objects become active only after a deploy; ACR deploys only when it created changes and no other pending changes exist.",
            "FDM's eval/no-license mode refuses some writes (for example creating local users); certificate objects worked in the lab.",
            "Remote access VPN and SSL decryption bindings are not automated yet.",
        ])

    def _c(self):
        if not hasattr(self, "_cl"):
            c = httpx.Client(base_url=f"https://{self.host}:{self.port or 443}/api/fdm/latest", verify=client_context(self.verify_tls), timeout=120)
            r = c.post("/fdm/token", json={"grant_type": "password", "username": self.creds.get("username"), "password": self.creds.get("password")})
            if r.status_code != 200:
                raise AdapterError(f"FDM login failed (HTTP {r.status_code})")
            self._tok = r.json()["access_token"]
            c.headers["Authorization"] = f"Bearer {self._tok}"
            self._cl = c
        return self._cl

    def close(self):
        if hasattr(self, "_cl"):
            try:
                self._cl.post("/fdm/token", json={"grant_type": "revoke_token", "access_token": self._tok, "token_to_revoke": self._tok})
            except Exception:
                pass

    def _j(self, r, what):
        if r.status_code >= 400:
            try:
                msgs = [m.get("description") for m in r.json().get("error", {}).get("messages", [])]
            except Exception:
                msgs = [r.text[:200]]
            raise AdapterError(f"{what}: HTTP {r.status_code} {'; '.join(m for m in msgs if m)}")
        return r.json() if r.content else {}

    def preflight(self):
        j = self._j(self._c().get("/operational/systeminfo/default"), "system info")
        hn = ""
        r = self._c().get("/devicesettings/default/devicehostnames")
        if r.status_code == 200 and r.json().get("items"):
            hn = r.json()["items"][0].get("hostname", "")
        out = {"hostname": hn, "model": j.get("platformModel", ""), "version": j.get("softwareVersion", ""), "serial": j.get("serialNumber", "")}
        self.log(f"ftd: {out['model']} {out['version']}")
        return out

    def _find(self, name):
        j = self._j(self._c().get("/object/internalcertificates", params={"filter": f"name:{name}", "limit": 50}), "list certificates")
        return next((i for i in j.get("items", []) if i.get("name") == name), None)

    def install(self, bundle):
        body = {"type": "internalcertificate", "name": bundle.name, "certType": "UPLOAD",
                "cert": bundle.fullchain_pem().decode(), "privateKey": bundle.key_pem_traditional().decode()}
        self._j(self._c().post("/object/internalcertificates", json=body), "create internal certificate")
        self.log(f"ftd: created internal certificate {bundle.name}")
    def _ensure_cas(self, bundle):
        """FDM validates the web UI certificate's chain, so the issuing CAs must exist as trusted CA objects."""
        from cryptography.hazmat.primitives import serialization
        have = {o.get("name") for o in self._j(self._c().get("/object/externalcacertificates", params={"limit": 500}), "list CA certificates").get("items", [])}
        added = 0
        chain = _complete_chain(list(bundle.chain), self.log)
        for ca in chain:
            n = f"acr-ca-{ca.fingerprint(hashes.SHA256()).hex()[:12]}"
            if n in have:
                continue
            try:
                self._j(self._c().post("/object/externalcacertificates", json={"type": "externalcacertificate", "name": n,
                        "cert": ca.public_bytes(serialization.Encoding.PEM).decode()}), f"create CA {n}")
                self.log(f"ftd: added trusted CA {n} ({ca.subject.rfc4514_string()[:60]})")
                added += 1
            except AdapterError as e:  # e.g. cross-signed roots FDM cannot parse; the binding check decides
                self.log(f"ftd: skipped CA {n}: {str(e)[:120]}")
        names = [f"acr-ca-{ca.fingerprint(hashes.SHA256()).hex()[:12]}" for ca in chain]
        items = self._j(self._c().get("/object/externalcacertificates", params={"limit": 500}), "list CA certificates").get("items", [])
        byname = {o["name"]: o for o in items}
        return [{"id": byname[n]["id"], "type": byname[n]["type"], "name": n} for n in names if n in byname]

    @staticmethod
    def _meta_matches(o, cert) -> bool:
        """FDM masks the PEM body in API reads, so compare the metadata it does return."""
        from cryptography.x509.oid import NameOID
        cn = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        if (o.get("subjectCommonName") or "") != (cn[0] if cn else ""):
            return False
        end = _parse_fdm_date(o.get("validityEndDate"))
        return end is not None and abs((end - cert.not_valid_after_utc).total_seconds()) < 86400

    def installed_ok(self, bundle):
        self._bundle = bundle
        o = self._find(bundle.name)
        if not o:
            return False
        pem = o.get("cert") or ""
        if "BEGIN CERTIFICATE" in pem:
            from ..certs import split_pem_chain
            leaf = split_pem_chain(pem)[0]
            return x509.load_pem_x509_certificate(leaf).fingerprint(hashes.SHA256()).hex() == bundle.sha256
        ok = self._meta_matches(o, bundle.cert)
        if ok:
            self.log("ftd: FDM masks certificate bodies; read-back matched subject CN + expiry (TLS check confirms the leaf after binding)")
        return ok

    def _wait_web(self, timeout=180):
        end = time.time() + timeout
        while time.time() < end:
            time.sleep(10)
            try:
                for a in ("_cl", "_tok"):
                    if hasattr(self, a):
                        delattr(self, a)
                self._c().get("/operational/systeminfo/default")
                return
            except Exception:
                continue
        raise AdapterError("FDM did not come back after the web certificate swap")

    def pending_changes(self) -> int:
        j = self._j(self._c().get("/operational/pendingchanges", params={"limit": 1}), "pending changes")
        return int(j.get("paging", {}).get("count", len(j.get("items", []))))

    def bind(self, name, binding):
        if binding.get("type") != "mgmt-web":
            return super().bind(name, binding)
        o = self._find(name)
        chain_refs = []
        if getattr(self, "_bundle", None) is not None and self._bundle.name == name:
            chain_refs = self._ensure_cas(self._bundle)
        if self.pending_changes():
            self.log("ftd: deploying pending CA/certificate objects before the web UI swap")
            self.commit("ACR: stage certificate objects")
        lst = self._j(self._c().get("/devicesettings/default/webuicertificates"), "web ui cert")["items"][0]
        prev = (lst.get("certificate") or {}).get("name")
        lst["certificate"] = {"id": o["id"], "type": o["type"], "name": o["name"]}
        lst["trustChain"] = chain_refs
        if prev == name:
            self.log(f"ftd: management web already uses {name}")
            return prev
        try:
            self._j(self._c().put(f"/devicesettings/default/webuicertificates/{lst['id']}", json=lst), "set web ui cert")
        except (httpx.RemoteProtocolError, httpx.ReadError, httpx.ConnectError):
            # FDM restarts its web server as soon as it accepts the new certificate; wait and confirm
            self.log("ftd: web server restarted during the swap; waiting to confirm")
            self._wait_web()
            cur = (self._j(self._c().get("/devicesettings/default/webuicertificates"), "web ui cert")["items"][0].get("certificate") or {}).get("name")
            if cur != name:
                raise AdapterError(f"FDM web UI certificate is {cur}, expected {name}")
        self.log(f"ftd: management web -> {name} (was {prev})")
        return prev

    def commit(self, note=""):
        if not self.settings.get("deploy", True):
            self.log("ftd: deploy disabled in settings; changes stay pending")
            return
        d = self._j(self._c().post("/operational/deploy"), "deploy")
        end = time.time() + 900
        while time.time() < end:
            s = self._j(self._c().get(f"/operational/deploy/{d['id']}"), "deploy status")
            if s.get("state") in ("DEPLOYED", "DEPLOY_FAILED", "DEPLOY_CANCELLED"):
                if s["state"] != "DEPLOYED":
                    raise AdapterError(f"FDM deploy {s['state']}")
                self.log("ftd: deployed")
                return
            time.sleep(10)
        raise AdapterError("FDM deploy timed out")

    def remove(self, name):
        self.guard_name(name)
        o = self._find(name)
        if o:
            self._j(self._c().delete(f"/object/internalcertificates/{o['id']}"), f"delete {name}")
            self.log(f"ftd: deleted {name}")

    def inventory(self):
        from ..certs import split_pem_chain
        from .base import pem_row
        rows = []
        for path, ca in (("/object/internalcertificates", False), ("/object/internalcacertificates", True), ("/object/externalcertificates", False)):
            r = self._c().get(path, params={"limit": 200})
            if r.status_code >= 400:
                continue
            for o in r.json().get("items", []):
                pem = o.get("cert") or ""
                if "BEGIN CERTIFICATE" in pem:
                    rows.append(pem_row(o["name"], split_pem_chain(pem)[0], ca=ca, has_key=not ca, used_by=[], object_type=o.get("type")))
                    continue
                end, start = _parse_fdm_date(o.get("validityEndDate")), _parse_fdm_date(o.get("validityStartDate"))
                issuer = ",".join(f"{k}={o[f]}" for k, f in (("CN", "issuerCommonName"), ("O", "issuerOrganization"), ("C", "issuerCountry")) if o.get(f))
                kt, ks = (o.get("keyType") or "").upper(), o.get("keySize")
                rows.append({"name": o["name"], "subject": o.get("subjectDistinguishedName") or (f"CN={o['subjectCommonName']}" if o.get("subjectCommonName") else ""),
                             "issuer": issuer, "not_before": start.isoformat() if start else "", "not_after": end.isoformat() if end else "",
                             "key": (f"{'EC' if kt.startswith('EC') else kt}-{ks}" if kt and ks else kt), "sig": (o.get("signatureHashType") or "").lower(),
                             "ca": ca, "has_key": not ca, "used_by": [], "object_type": o.get("type"), "system": bool(o.get("isSystemDefined")),
                             "weak": bool(o.get("weakCertificate"))})
        try:
            w = self._j(self._c().get("/devicesettings/default/webuicertificates"), "web ui cert")["items"][0]
            n = (w.get("certificate") or {}).get("name")
            for row in rows:
                if row["name"] == n:
                    row["used_by"] = ["mgmt-web"]
        except Exception:
            pass
        return rows


def _parse_fdm_date(v):
    """FDM returns validity as epoch seconds/ms or a date string depending on version."""
    import datetime as _dt
    if v in (None, ""):
        return None
    try:
        n = float(v)
        if n > 1e11:
            n /= 1000
        return _dt.datetime.fromtimestamp(n, _dt.timezone.utc)
    except (TypeError, ValueError):
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%b %d %H:%M:%S %Y %Z", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            d = _dt.datetime.strptime(str(v).replace("  ", " "), fmt)
            return d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            continue
    return None


def _complete_chain(chain, log=print, max_fetch=3):
    """Extend a chain to a self-signed root by following AIA caIssuers URLs (FDM wants the full trust chain)."""
    import httpx
    from cryptography.x509.oid import AuthorityInformationAccessOID, ExtensionOID
    for _ in range(max_fetch):
        if not chain or chain[-1].issuer == chain[-1].subject:
            break
        try:
            aia = chain[-1].extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_INFORMATION_ACCESS).value
            url = next(d.access_location.value for d in aia if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS)
        except Exception:
            break
        try:
            r = httpx.get(url, timeout=15, follow_redirects=True)
            data = r.content
            c = x509.load_der_x509_certificate(data) if not data.startswith(b"-----") else x509.load_pem_x509_certificate(data)
        except Exception as e:
            log(f"ftd: could not fetch issuer from {url}: {type(e).__name__}")
            break
        log(f"ftd: fetched issuer {c.subject.rfc4514_string()[:60]} from AIA {url}")
        chain.append(c)
    return chain
